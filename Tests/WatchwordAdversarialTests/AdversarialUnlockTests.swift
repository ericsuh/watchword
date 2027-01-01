import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit

/// Milestone 2 adversarial obligations for unlock (docs/04-test-plan.md §6.2).
///
/// Threat model for this suite, from docs/02-architecture.md §2:
/// - **A3, a thief holding the unlocked device while the app is locked.** Has the app, the screen and the device
///   passcode prompt, but not the person's face or finger and not the account password. Must not reach vault
///   contents. Quick unlock is the attack surface: anything that unlocks on a *decision* rather than on key material
///   the OS released after biometrics is a bypass.
/// - **A buggy or compromised biometric/Keychain adapter.** Reports success, cancels, or hands back the wrong bytes.
///   Must fail closed: the only thing that unlocks is a key chain (LUK → AUK → keyset) that verifies at each link.
/// - **Time and lifecycle.** Policy expiry (F5.4) and auto-lock (F5.5) must hold even when events race or the clock
///   is wound back; a lock must actually zeroise keys, and must win against an unlock already in flight.
@Suite("Adversarial: unlock and quick unlock", .tags(.adversarial))
struct AdversarialUnlockTests {
    /// - Parameter invalidatedKey: What the device does with the Local Unlock Key at a change of enrolment. A test that
    ///   changes one runs over every answer (docs/04-test-plan.md §2).
    static func enrolled(
        _ invalidatedKey: EmulatedDevice.InvalidatedKey = .keptAndRefused
    ) async throws -> (TestVault, EmergencyKit) {
        let vault = TestVault(keychain: FakeKeychain(on: EmulatedDevice(invalidatedKey: invalidatedKey)))
        let kit = try await vault.createAccount()
        try await vault.session.enableQuickUnlock(password: TestVault.password)
        await vault.session.lock()
        return (vault, kit)
    }

    // MARK: Boolean bypass

    /// Threat: the "boolean bypass" — a biometric layer that says yes without the Keychain releasing the Local Unlock
    /// Key (a hooked LAContext, a buggy adapter, a jailbreak tweak returning success). Here the gate reports an
    /// unchanged enrolment and the policy allows quick unlock, but the Keychain refuses in every way it can. None of
    /// them may unlock, and no key material may appear in the session.
    @Test(
        "a gate that says yes is not enough: without the Keychain releasing the key, nothing unlocks",
        arguments: [
            (
                FakeKeychain.BiometricOutcome.fail, EmulatedDevice.InvalidatedKey.gone,
                "\(VaultError.biometricAuthenticationFailed)"
            ),
            (.cancel, .gone, "\(KeychainError.userCancelled)"),
            (.invalidated, .gone, "\(VaultError.quickUnlockRefused(.enrolmentChanged))"),
            (.invalidated, .keptAndRefused, "\(VaultError.biometricAuthenticationFailed)"),
        ])
    func gateAloneNeverUnlocks(
        _ outcome: FakeKeychain.BiometricOutcome, _ invalidatedKey: EmulatedDevice.InvalidatedKey, _ expected: String
    ) async throws {
        let (vault, _) = try await Self.enrolled(invalidatedKey)
        #expect(try await vault.session.status().quickUnlock == .allowed)
        await vault.keychain.script(outcome)
        let error = await #expect(throws: (any Error).self) { try await vault.session.quickUnlock() }
        #expect(error.map { "\($0)" } == expected)
        #expect(try await vault.session.state() == .locked)
        #expect(await vault.session.keys == nil)
    }

    /// Threat: a Keychain (or an attacker able to substitute the item) that releases bytes other than the enrolled
    /// Local Unlock Key — random bytes, all zeros, or a key from a previous enrolment. The AEAD on the wrapped AUK
    /// must reject them, the failure must look like any other authentication failure, and the enrolment must be
    /// destroyed so the same trick cannot be retried.
    @Test(
        "bytes other than the enrolled Local Unlock Key fail authentication and destroy the enrolment",
        arguments: zip(
            [
                [UInt8](repeating: 0, count: 32), [UInt8](repeating: 0xA5, count: 32),
                [UInt8](repeating: 1, count: 31),
            ],
            [CryptoError.authenticationFailed, .authenticationFailed, .invalidKeyLength(31)]))
    func wrongKeyMaterial(_ bytes: [UInt8], _ expected: CryptoError) async throws {
        let (vault, kit) = try await Self.enrolled()
        await vault.keychain.script(.releaseBytes(bytes))
        await #expect(throws: expected) { try await vault.session.quickUnlock() }
        #expect(try await vault.session.state() == .locked)
        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
        #expect(!(await vault.keychain.contains(.quickUnlockState(accountID: kit.accountID))))
        await #expect(throws: VaultError.quickUnlockRefused(.notEnabled)) { try await vault.session.quickUnlock() }
    }

    /// Threat: A3 guessing at the biometric sensor (or a look-alike face). After the configured number of failures
    /// the Local Unlock Key is deleted, not merely ignored, so even a later policy bug cannot revive it; only the
    /// password brings quick unlock back (F5.4).
    ///
    /// Cancels count too (review finding U3): with `biometryCurrentSet` and no passcode fallback, the system prompt
    /// retries internally and a run of unrecognised faces usually ends in Cancel, so a counter of hard failures only
    /// would never trip for someone who can clear the OS lockout with the device passcode.
    @Test(
        "after three failed or cancelled biometric attempts the key is destroyed and the password is required",
        arguments: [FakeKeychain.BiometricOutcome.fail, .cancel])
    func failureLimit(_ outcome: FakeKeychain.BiometricOutcome) async throws {
        let (vault, kit) = try await Self.enrolled()
        await vault.keychain.script(outcome, outcome, outcome)
        for _ in 0..<3 {
            await #expect(throws: (any Error).self) { try await vault.session.quickUnlock() }
        }
        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
        await #expect(throws: VaultError.quickUnlockRefused(.tooManyFailedAttempts)) {
            try await vault.session.quickUnlock()
        }
        #expect(await vault.keychain.biometricPrompts == 3, "no prompt is shown once the limit is reached")
        try await vault.session.unlock(password: TestVault.password)
        await vault.session.lock()
        try await vault.session.quickUnlock()
    }

    /// Threat: someone who can present the enrolled biometric but does not know the password (a look-alike, a
    /// coerced or sleeping owner) quick-unlocks just before the 14-day interval ends and re-enables quick unlock to
    /// restart it, forever (review finding U1). Enabling needs the password, re-verified against the stored header,
    /// so the interval still ends 14 days after the password was last entered.
    /// Threat: the adversary of U3 (holds the unlocked device and knows its passcode, so can clear the OS biometric
    /// lockout, but cannot pass the enrolled biometric), killing the app while the system prompt is up instead of
    /// letting it end. The Keychain read then never returns, so a count made after it returns is never made, and the
    /// three-attempt limit of F5.4 never trips (review finding Z7). The attempt is counted before the prompt is
    /// shown.
    @Test("an app killed while the biometric prompt is up has still used an attempt")
    func killedDuringThePrompt() async throws {
        let (vault, kit) = try await Self.enrolled()
        for attempt in 1...3 {
            let launch = vault.relaunched()
            #expect(try await launch.session.status().quickUnlock == .allowed)
            await vault.keychain.script(.neverReturns)
            let prompt = Task { try await launch.session.quickUnlock() }
            await vault.keychain.waitUntilPromptsHeld(attempt)
            // The process is gone: nothing after the read runs.
            prompt.cancel()
            _ = await prompt.result
        }
        let next = vault.relaunched()
        #expect(try await next.session.status().quickUnlock == .requirePassword(.tooManyFailedAttempts))
        await #expect(throws: VaultError.quickUnlockRefused(.tooManyFailedAttempts)) {
            try await next.session.quickUnlock()
        }
        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
        #expect(await vault.keychain.biometricPrompts == 3, "no prompt is shown once the limit is reached")
        // The password brings quick unlock back, and a prompt that ends in the key takes its attempt back.
        try await next.session.unlock(password: TestVault.password)
        await next.session.lock()
        try await next.session.quickUnlock()
        await next.session.lock()
        #expect(try await next.session.status().quickUnlock == .allowed)
        try await next.session.quickUnlock()
    }

    @Test("a quick-unlocked session cannot restart the password interval")
    func cannotExtendInterval() async throws {
        let (vault, _) = try await Self.enrolled()
        await vault.clock.advance(by: 13 * 86_400)
        try await vault.session.quickUnlock()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.session.enableQuickUnlock(password: "a guess at the password")
        }
        await vault.session.lock()
        await vault.clock.advance(by: 2 * 86_400)
        await #expect(throws: VaultError.quickUnlockRefused(.passwordIntervalExpired)) {
            try await vault.session.quickUnlock()
        }
    }

    /// Threat: U1's adversary, who can present the enrolled face or reaches the unlocked app but does not know the
    /// account password, reads out the Secret Key (Z86). The kit is the one thing such a holder can take that still
    /// matters once the device is back with its owner: with the sync store's ciphertext (A1) the password is then the
    /// only barrier, for good. Before the fix `emergencyKit()` needed only unlocked keys. Now it takes the password
    /// in the call, and the unconfirmed kit shown again without one needs keys opened with the password: a quick
    /// unlock, even with the confirmation column cleared (A8), gets neither.
    @Test("a quick-unlocked session cannot read the Emergency Kit without the account password")
    func kitNeedsPassword() async throws {
        let (vault, kit) = try await Self.enrolled()
        try await vault.session.quickUnlock()
        // The account was created and never confirmed: the state a cleared column also produces.
        #expect(try await !vault.session.status().emergencyKitConfirmed)
        await #expect(throws: VaultError.accountPasswordRequired) { try await vault.session.unconfirmedEmergencyKit() }
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.session.emergencyKit(password: "a guess at the password")
        }
        #expect(try await vault.session.emergencyKit(password: TestVault.password) == kit)

        // A password unlock may show the unconfirmed kit again without asking twice; once confirmed, it may not.
        await vault.session.lock()
        try await vault.session.unlock(password: TestVault.password)
        #expect(try await vault.session.unconfirmedEmergencyKit() == kit)
        try await vault.session.confirmEmergencyKitSaved()
        await #expect(throws: VaultError.accountPasswordRequired) { try await vault.session.unconfirmedEmergencyKit() }
        // And a lock ends what the password unlock allowed.
        await vault.session.lock()
        try await vault.session.quickUnlock()
        await #expect(throws: VaultError.accountPasswordRequired) { try await vault.session.unconfirmedEmergencyKit() }
    }

    // MARK: Expiry (F5.4)

    /// Threat: an enrolment outliving the conditions it was granted under. Each F5.4 trigger — interval expiry, an
    /// app update, a biometric re-enrolment (someone adds their own face), a clock wound back to stay inside the
    /// interval — must refuse *before* any biometric prompt, and the session must destroy the Local Unlock Key itself,
    /// whether or not the OS has taken it away. Only a changed enrolment is final; after the others the password enrols
    /// again, from the state.
    @Test(
        "each expiry reason refuses before prompting and destroys the key",
        arguments: EmulatedDevice.InvalidatedKey.allCases)
    func expiryReasons(_ invalidatedKey: EmulatedDevice.InvalidatedKey) async throws {
        let cases: [(String, (TestVault) async -> TestVault, QuickUnlockRefusal)] = [
            (
                "interval",
                { vault in
                    await vault.clock.advance(by: 14 * 86_400)
                    return vault
                }, .passwordIntervalExpired
            ),
            ("update", { vault in vault.relaunched(appVersion: "2.0 (1)") }, .appUpdated),
            (
                "re-enrolment",
                { vault in
                    await vault.biometrics.set(.enrolled(domainState: [9, 9, 9]))
                    return vault
                }, .enrolmentChanged
            ),
            (
                "biometrics off",
                { vault in
                    await vault.biometrics.set(.unavailable)
                    return vault
                }, .biometryUnavailable
            ),
            (
                "clock back",
                { vault in
                    await vault.clock.advance(by: -60)
                    return vault
                }, .clockMovedBackwards
            ),
            (
                "password changed, and no new key could be stored",
                { vault in
                    await #expect(throws: Never.self) {
                        try await vault.session.unlock(password: TestVault.password)
                        let accountID = try #require(await vault.session.account?.accountID)
                        await vault.keychain.refuseStores(of: [.quickUnlockKey(accountID: accountID)])
                        try await vault.session.changePassword(
                            current: TestVault.password, new: "a different long password")
                    }
                    await vault.keychain.refuseStores(of: [])
                    await vault.session.lock()
                    return vault
                }, .credentialsChanged
            ),
        ]
        for (name, change, reason) in cases {
            let (vault, kit) = try await Self.enrolled(invalidatedKey)
            let changed = await change(vault)
            await vault.keychain.forgetChanges()
            await #expect(throws: VaultError.quickUnlockRefused(reason), "\(name)") {
                try await changed.session.quickUnlock()
            }
            #expect(await vault.keychain.biometricPrompts == 0, "\(name): no prompt")
            #expect(await vault.keychain.hasDeleted(.quickUnlockKey(accountID: kit.accountID)), "\(name)")
            #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))), "\(name)")
            let forgotten = await vault.keychain.hasDeleted(.quickUnlockState(accountID: kit.accountID))
            #expect(forgotten == (reason == .enrolmentChanged), "\(name)")
            #expect(try await changed.session.state() == .locked, "\(name)")
        }
    }

    /// Threat: as "re-enrolment" above, met by the password before anybody tried biometrics. The person whose finger
    /// was added must not get quick unlock renewed for them by the owner's own password, and the key is destroyed by
    /// the session, not left to the OS.
    @Test(
        "the password after a changed enrolment forgets quick unlock and destroys its key",
        arguments: EmulatedDevice.InvalidatedKey.allCases)
    func passwordAfterAChangedEnrolment(_ invalidatedKey: EmulatedDevice.InvalidatedKey) async throws {
        let (vault, kit) = try await Self.enrolled(invalidatedKey)
        await vault.biometrics.set(.enrolled(domainState: [9, 9, 9]))
        await vault.keychain.forgetChanges()
        try await vault.session.unlock(password: TestVault.password)
        #expect(await vault.keychain.hasDeleted(.quickUnlockKey(accountID: kit.accountID)))
        #expect(await vault.keychain.hasDeleted(.quickUnlockState(accountID: kit.accountID)))
        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
        #expect(try await vault.session.status().quickUnlock == nil)
    }

    /// Threat: the OS invalidated the item after a biometric enrolment change (`biometryCurrentSet`) but the policy's
    /// inputs say nothing of it. Either they have not caught up, or someone who knows the device's passcode enrolled a
    /// finger of their own while the owner was away and removed it again: they are then what they were. Nothing opens
    /// by quick unlock again under the key of before, whichever way the Keychain refuses it (`InvalidatedKey`). One
    /// that is not there is a changed enrolment: key and state are deleted, and quick unlock is the owner's to turn on.
    /// One that is refused looks like a face not recognised: it counts as such, the third destroys the key, and the
    /// password, which was open to the person all along, enrols the owner again.
    @Test(
        "a key the OS invalidated unlocks nothing, and ends with the password",
        arguments: EmulatedDevice.InvalidatedKey.allCases, [true, false])
    func invalidatedByOS(_ invalidatedKey: EmulatedDevice.InvalidatedKey, enrolmentPutBack: Bool) async throws {
        let (vault, kit) = try await Self.enrolled(invalidatedKey)
        let key = KeychainItem.quickUnlockKey(accountID: kit.accountID)
        let state = KeychainItem.quickUnlockState(accountID: kit.accountID)
        let old = await vault.keychain.raw(key)
        if enrolmentPutBack {
            let enrolled = await vault.biometrics.enrolment()
            await vault.biometrics.set(.enrolled(domainState: [9, 9, 9]))
            await vault.biometrics.set(enrolled)
        } else {
            await vault.keychain.invalidateBiometricItems()
        }
        await vault.keychain.forgetChanges()
        #expect(try await vault.session.status().quickUnlock == .allowed, "the policy has nothing to refuse by")
        switch invalidatedKey {
        case .gone:
            await #expect(throws: VaultError.quickUnlockRefused(.enrolmentChanged)) {
                try await vault.session.quickUnlock()
            }
            #expect(await vault.keychain.hasDeleted(key))
            #expect(await vault.keychain.hasDeleted(state))
            await #expect(throws: VaultError.quickUnlockRefused(.notEnabled)) { try await vault.session.quickUnlock() }
        case .keptAndRefused:
            for attempt in 1...3 {
                #expect(await !vault.keychain.hasDeleted(key), "before attempt \(attempt)")
                await #expect(throws: VaultError.biometricAuthenticationFailed) {
                    try await vault.session.quickUnlock()
                }
            }
            #expect(await vault.keychain.hasDeleted(key))
            #expect(await !vault.keychain.hasDeleted(state))
            await #expect(throws: VaultError.quickUnlockRefused(.tooManyFailedAttempts)) {
                try await vault.session.quickUnlock()
            }
        }
        #expect(!(await vault.keychain.contains(key)))
        #expect(try await vault.session.state() == .locked)
        #expect(await vault.session.keys == nil)

        try await vault.session.unlock(password: TestVault.password)
        #expect(try await (vault.session.status().quickUnlock != nil) == (invalidatedKey == .keptAndRefused))
        #expect(await vault.keychain.raw(key) != old)
        guard invalidatedKey == .keptAndRefused else { return }
        await vault.session.lock()
        try await vault.session.quickUnlock()
    }

    /// Threat: as above, and the person types the password after the first refusal, before anything was deleted. The
    /// key that was refused is replaced, never kept beside a state that would let it be tried again.
    @Test("the password replaces a key the Keychain keeps and refuses, at once")
    func passwordReplacesARefusedKey() async throws {
        let (vault, kit) = try await Self.enrolled(.keptAndRefused)
        let key = KeychainItem.quickUnlockKey(accountID: kit.accountID)
        let old = try #require(await vault.keychain.raw(key))
        await vault.keychain.invalidateBiometricItems()
        await #expect(throws: VaultError.biometricAuthenticationFailed) { try await vault.session.quickUnlock() }
        try await vault.session.unlock(password: TestVault.password)
        #expect(try #require(await vault.keychain.raw(key)) != old)
        await vault.session.lock()
        try await vault.session.quickUnlock()
    }

    /// Threat: replay of a quick-unlock enrolment from before a password change — someone who learned the old
    /// password restores the Keychain items they captured earlier (a backup of the Keychain item, or a test of
    /// whether "change password" really revokes anything). Even with the generation counter edited to match, the
    /// old wrapped AUK is bound to the old generation in its authenticated data and names an AUK the account no
    /// longer uses, so nothing unlocks.
    @Test("a quick-unlock enrolment from before a password change cannot be replayed, even with the counter edited")
    func replayAfterPasswordChange() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        try await vault.session.enableQuickUnlock(password: TestVault.password)
        let oldKey = try #require(await vault.keychain.raw(.quickUnlockKey(accountID: kit.accountID)))
        let oldStateBytes = try #require(await vault.keychain.raw(.quickUnlockState(accountID: kit.accountID)))
        try await vault.session.changePassword(current: TestVault.password, new: "a different long password")
        await vault.session.lock()

        var oldState = try JSONDecoder().decode(QuickUnlockState.self, from: Data(oldStateBytes))
        #expect(oldState.credentialGeneration == 0)
        for generation: UInt64 in [0, 1] {
            oldState.credentialGeneration = generation
            await vault.keychain.overwrite(.quickUnlockKey(accountID: kit.accountID), with: oldKey)
            await vault.keychain.overwrite(
                .quickUnlockState(accountID: kit.accountID), with: Array(try JSONEncoder().encode(oldState)))
            await #expect(throws: (any Error).self, "generation \(generation)") {
                try await vault.session.quickUnlock()
            }
            #expect(try await vault.session.state() == .locked)
        }
    }

    // MARK: Password path

    /// Threat: an oracle. A thief (A3) or a sync-store attacker (A1) who can tell "wrong password" from "wrong Secret
    /// Key" learns which secret to attack; both must surface as the same error. Tampered headers are covered by the
    /// store suite's header-substitution test.
    @Test("a wrong password and a wrong Secret Key are indistinguishable")
    func noOracle() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        await vault.session.lock()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.session.unlock(password: "the wrong password")
        }
        var generator = SeededGenerator(seed: 99)
        let otherKey = SecretKey.generate(using: &generator)
        await vault.keychain.overwrite(.secretKey(accountID: kit.accountID), with: otherKey.bytes.unprotectedCopy())
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.session.unlock(password: TestVault.password)
        }
    }

    /// Threat: phishing the new-device flow — someone hands the person an Emergency Kit setup code for an account
    /// the attacker controls. It must be rejected by account ID before any derivation, not adopted.
    @Test("a setup code for another account is refused")
    func foreignSetupCode() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        await vault.session.lock()
        let foreign = EmergencyKit(accountID: UUID(), secretKey: kit.secretKey, createdAt: kit.createdAt)
        await #expect(throws: VaultError.secretKeyForAnotherAccount) {
            try await vault.session.unlock(password: TestVault.password, secretKey: foreign.setupCode)
        }
    }

    // MARK: Lock and zeroisation (F5.5)

    /// Threat: A3 picking up a phone that was put down unlocked. Backgrounding past the grace period, idling past the
    /// timeout and sleeping must each lock — and locking must zeroise every key buffer, not just drop a reference
    /// (SEC4).
    @Test(
        "auto-lock events lock and zeroise every key",
        arguments: [AutoLockEvent.tick, .systemSleep, .enteringForeground])
    func autoLockZeroises(_ event: AutoLockEvent) async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let keys = try #require(await vault.session.keys)
        await vault.clock.advance(by: 11 * 60)
        let reason = await vault.session.handle(event)
        #expect(reason != nil)
        #expect(try await vault.session.state() == .locked)
        #expect(keys.isZeroised)
    }

    /// Threat: A3 taking a phone the moment it is put down. With no grace period (the iOS default), moving to the
    /// background locks at once, before anyone can bring the app back.
    @Test("backgrounding with no grace period locks immediately")
    func backgroundLocks() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let keys = try #require(await vault.session.keys)
        #expect(await vault.session.handle(.enteredBackground) == .backgrounded)
        #expect(keys.isZeroised)
    }

    /// Threat: an app whose idle timer did not fire — its window was closed (macOS keeps running), it was napping, or
    /// the timer task was suspended — and someone then touches it. Activity after the timeout must lock, not reset
    /// the timer and keep alive a session that should already have ended (review finding A1).
    @Test("activity after the idle timeout locks instead of extending the session")
    func lateActivityLocks() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let keys = try #require(await vault.session.keys)
        await vault.clock.advance(by: 4 * 60)
        #expect(await vault.session.recordActivity() == nil)
        await vault.clock.advance(by: 11 * 60)
        #expect(await vault.session.recordActivity() == .idleTimeout)
        #expect(try await vault.session.state() == .locked)
        #expect(keys.isZeroised)
    }

    /// Threat: the "lock" button (or a screen lock) pressed while an unlock is still deriving keys. Actors are
    /// re-entrant, so without care the unlock would finish *after* the lock and leave the vault open. The lock must
    /// win and the derived keys must be zeroised.
    @Test("a lock that lands during an unlock wins")
    func lockDuringUnlock() async throws {
        let gated = GatedRecordStore()
        let vault = TestVault(store: gated)
        try await vault.createAccount()
        await vault.session.lock()
        await gated.holdNextVaultKeyRead()
        let unlock = Task { try await vault.session.unlock(password: TestVault.password) }
        await gated.waitUntilHeld()
        await vault.session.lock()
        await gated.release()
        await #expect(throws: VaultError.lockedDuringUnlock) { try await unlock.value }
        #expect(try await vault.session.state() == .locked)
    }

    /// Threat: the same race on a write. A save waiting on the store when the vault locks must not then seal with a
    /// zeroised key (which would trap, or — without the trap — seal under an all-zero key everyone knows).
    @Test("a lock that lands during a save fails the save cleanly")
    func lockDuringSave() async throws {
        let gated = GatedRecordStore()
        let vault = TestVault(store: gated)
        try await vault.createAccount()
        let vaultID = try #require(await vault.session.personalVaultID)
        await gated.holdNextItemRead()
        let save = Task {
            try await vault.session.save(
                Item(vaultID: vaultID, title: "x", scopes: [ServiceScope(host: "example.com")], fields: []))
        }
        await gated.waitUntilHeld()
        await vault.session.lock()
        await gated.release()
        await #expect(throws: VaultError.locked) { try await save.value }
        try await vault.session.unlock(password: TestVault.password)
        #expect(try await vault.session.items().items.isEmpty)
    }

    /// Threat: a lock (screen lock, idle timer) landing between a password change being committed and the session
    /// swapping keys. Reporting failure then would tell the person the old password still works when only the new
    /// one does: a lock-out by misinformation, unrecoverable by design (F10.2; review finding U4).
    @Test("a password change that was committed reports success even if the vault locks in between")
    func lockDuringPasswordChange() async throws {
        let gated = GatedRecordStore()
        let vault = TestVault(store: gated)
        try await vault.createAccount()
        await gated.holdAfterNextCommit()
        let change = Task {
            try await vault.session.changePassword(current: TestVault.password, new: "the brand new password")
        }
        await gated.waitUntilHeld()
        await vault.session.lock()
        await gated.release()
        try await change.value
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.session.unlock(password: TestVault.password)
        }
        try await vault.session.unlock(password: "the brand new password")
    }

    /// Threat: deleting someone's vault from an unlocked-but-unattended device. Account deletion re-checks the
    /// password against the stored header and leaves everything intact when it is wrong.
    @Test("account deletion with the wrong password changes nothing")
    func deletionNeedsPassword() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.session.deleteAccount(password: "not my password")
        }
        #expect(try await vault.store.loadAccount() != nil)
        #expect(await vault.keychain.contains(.secretKey(accountID: kit.accountID)))
    }
}

/// A store that can hold one read until the test releases it, to land a `lock()` inside an in-flight operation.
actor GatedRecordStore: RecordStore {
    private let inner = InMemoryRecordStore()
    private var holdKind: EnvelopeKind?
    private var held: CheckedContinuation<Void, Never>?
    private var heldWaiters: [CheckedContinuation<Void, Never>] = []
    private var isHolding = false

    private var holdCommit = false

    func holdNextVaultKeyRead() { holdKind = .vaultKeyWrap }
    func holdAfterNextCommit() { holdCommit = true }
    func holdNextItemRead() { holdKind = .item }

    func waitUntilHeld() async {
        if isHolding { return }
        await withCheckedContinuation { heldWaiters.append($0) }
    }

    func release() {
        held?.resume()
        held = nil
    }

    private func gate(_ kind: EnvelopeKind) async {
        guard holdKind == kind else { return }
        holdKind = nil
        isHolding = true
        for waiter in heldWaiters { waiter.resume() }
        heldWaiters = []
        await withCheckedContinuation { held = $0 }
        isHolding = false
    }

    func loadAccount() async throws -> AccountRecord? { try await inner.loadAccount() }

    func record(_ key: RecordKey) async throws -> StoredRecord? {
        await gate(key.kind)
        return try await inner.record(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await gate(kind)
        return try await inner.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        try await inner.commit(change)
        guard holdCommit else { return }
        holdCommit = false
        isHolding = true
        for waiter in heldWaiters { waiter.resume() }
        heldWaiters = []
        await withCheckedContinuation { held = $0 }
        isHolding = false
    }
    func eraseAll() async throws { try await inner.eraseAll() }
}

// Claims of Z7 that no test held (review finding Z17).
extension AdversarialUnlockTests {
    /// Z7: an attempt is counted before the prompt and taken back only once the released key has opened the keyset.
    /// After two cancels, three quick unlocks in a row must each take their attempt back (counted, the third would
    /// be refused); and a released key that opens nothing destroys the enrolment and takes nothing back.
    @Test("each quick unlock that opens the keyset takes its attempt back; a key that opens nothing does not")
    func attemptsTakenBackOnlyByTheKeyset() async throws {
        let (vault, kit) = try await Self.enrolled()
        await vault.session.lock()
        await vault.keychain.script(.cancel, .cancel)
        for _ in 0..<2 {
            await #expect(throws: KeychainError.userCancelled) { try await vault.session.quickUnlock() }
        }
        for _ in 0..<3 {
            try await vault.session.quickUnlock()
            await vault.session.lock()
        }
        await vault.keychain.script(.cancel, .cancel)
        for _ in 0..<2 {
            await #expect(throws: KeychainError.userCancelled) { try await vault.session.quickUnlock() }
        }
        #expect(try await vault.session.status().quickUnlock == .allowed, "a success did not take its attempt back")

        await vault.keychain.script(.releaseBytes(Array(repeating: 0x5A, count: 32)))
        await #expect(throws: (any Error).self) { try await vault.session.quickUnlock() }
        #expect(try await vault.session.state() == .locked)
        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
    }
}
