import Foundation
import SecureMemory
import Testing
import WatchwordAutoFill
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordHygiene
import WatchwordLinuxServices
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit

/// The app's store, with a hook that runs once before the next commit is made: what another process does between a
/// step's intent and the step.
actor CommitHookRecordStore: RecordStore {
    let base = InMemoryRecordStore()
    private var hook: (@Sendable () async -> Void)?
    private var erasureHook: (@Sendable () async -> Void)?

    func beforeNextCommit(_ hook: @escaping @Sendable () async -> Void) { self.hook = hook }
    /// As `beforeNextCommit`, for the erasure of everything.
    func beforeErasing(_ hook: @escaping @Sendable () async -> Void) { erasureHook = hook }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        if let hook {
            self.hook = nil
            await hook()
        }
        try await base.commit(change)
    }

    func eraseAll() async throws {
        if let erasureHook {
            self.erasureHook = nil
            await erasureHook()
        }
        await base.eraseAll()
    }
}

/// What hooks running in another task saw, for the test to check afterwards.
actor Findings {
    private(set) var list: [String] = []
    func add(_ finding: String) { list.append(finding) }
}

// The AutoFill extension's session (docs/02-architecture.md §10): a second process over the app's database and
// Keychain, which a page can start (A5) and whoever holds the device can keep starting (A3). Its ports here are the
// app's own and refuse nothing, except where a test says so, so what is checked is the session's role.
extension AdversarialUnlockTests {
    /// Everything the two processes share, byte for byte.
    struct Shared: Equatable {
        var account: AccountRecord?
        var rows: Set<StoredRecord>
        var keychain: [KeychainItem: [UInt8]]

        init(_ vault: TestVault) async throws {
            let store = try #require(vault.store as? InMemoryRecordStore)
            account = await store.loadAccount()
            rows = Set(await store.allRecords)
            keychain = await vault.keychain.snapshot
        }
    }

    static func quickUnlockState(_ vault: TestVault, _ accountID: UUID) async throws -> QuickUnlockState? {
        guard let bytes = await vault.keychain.raw(.quickUnlockState(accountID: accountID)) else { return nil }
        return try JSONDecoder().decode(QuickUnlockState.self, from: Data(bytes))
    }

    /// Quick unlock turned on again by another run of the app, with a new Local Unlock Key.
    static func enrolAgain(_ vault: TestVault) async throws {
        let app = vault.relaunched(seed: 99)
        try await app.session.unlock(password: TestVault.password)
        try await app.session.enableQuickUnlock(password: TestVault.password)
        await app.session.lock()
    }

    // MARK: Nothing shared changes

    /// Threat: the extension, started again and again by a page (A5), leaves the app's database or Keychain in a
    /// state only the app may choose, or lengthens an enrolment. Everything an unlock of the app's would write is
    /// due here: an item past its days in the trash, a signing key copy that is gone, a password entered later than
    /// the last one recorded. None of it is written, and quick unlock writes its count twice and no more.
    @Test("an unlock in the extension writes nothing but the attempt count")
    func extensionWritesNothing() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        let personal = try #require(await vault.session.personalVaultID)
        let item = try await vault.session.save(Item(vaultID: personal, title: "Old", scopes: [], fields: []))
        try await vault.session.trash(id: item.id)
        try await vault.session.enableQuickUnlock(password: TestVault.password)
        await vault.session.lock()
        await vault.clock.advance(by: 13 * 86_400)
        try await vault.session.unlock(password: TestVault.password)
        await vault.session.lock()
        await vault.clock.advance(by: 13 * 86_400)
        try await vault.session.unlock(password: TestVault.password)
        await vault.session.lock()
        await vault.clock.advance(by: 5 * 86_400)
        await vault.keychain.delete(.accountSigningKey(accountID: kit.accountID))
        await vault.keychain.forgetChanges()
        let before = try await Shared(vault)

        let byPassword = vault.autoFillSession()
        #expect(try await byPassword.status().quickUnlock == .allowed)
        try await byPassword.unlock(password: TestVault.password)
        _ = try await byPassword.credentialSnapshot()
        try await byPassword.confirmUnlocked()
        await byPassword.lock()
        #expect(await vault.keychain.changes.isEmpty)
        #expect(try await Shared(vault) == before)

        let byBiometrics = vault.autoFillSession()
        try await byBiometrics.quickUnlock()
        _ = try await byBiometrics.credentialSnapshot()
        await byBiometrics.lock()
        let state = KeychainItem.quickUnlockState(accountID: kit.accountID)
        #expect(await vault.keychain.changes == [.replace(state), .replace(state)])
        // The count was taken back; the state's bytes may be ordered otherwise, so it is compared decoded.
        var after = try await Shared(vault)
        let stored = try #require(after.keychain[state])
        #expect(
            try JSONDecoder().decode(QuickUnlockState.self, from: Data(stored))
                == JSONDecoder().decode(QuickUnlockState.self, from: Data(try #require(before.keychain[state]))))
        after.keychain[state] = before.keychain[state]
        #expect(after == before)

        // The same unlock in the app does write: what was due was due.
        try await vault.session.unlock(password: TestVault.password)
        #expect(await vault.keychain.contains(.accountSigningKey(accountID: kit.accountID)))
        #expect(try await Shared(vault).rows != before.rows)
    }

    /// Threat: the calls that change what the processes share, made in the extension by a later mistake. They refuse
    /// before a key is derived. The Secret Key typed here would be stored, and a password change passed over.
    @Test("the calls that change what the processes share are refused in the extension")
    func extensionRefusesCalls() async throws {
        let (vault, kit) = try await Self.enrolled()
        await vault.keychain.forgetChanges()
        let session = vault.autoFillSession()
        await #expect(throws: VaultError.notAvailableInAutoFill) {
            try await session.unlock(password: TestVault.password, secretKey: kit.setupCode)
        }
        await #expect(throws: VaultError.notAvailableInAutoFill) {
            try await session.unlock(password: TestVault.password, ignoringPasswordChange: true)
        }
        try await session.unlock(password: TestVault.password)
        await #expect(throws: VaultError.notAvailableInAutoFill) {
            try await session.enableQuickUnlock(password: TestVault.password)
        }
        await #expect(throws: VaultError.notAvailableInAutoFill) { try await session.disableQuickUnlock() }
        #expect(await vault.keychain.changes.isEmpty)
    }

    /// Threat: hygiene's keys and the prefixes of every password, made resident in a process a page can start.
    @Test("the extension starts no breach checks, even where they are configured")
    func extensionStartsNoHygiene() async throws {
        let (vault, _) = try await Self.enrolled()
        let hygiene = HygieneSettings(
            http: FakeHTTPClient(), userAgent: try #require(HygieneUserAgent(version: "1.0")),
            localStore: InMemoryDeviceLocalStore())
        let session = vault.autoFillSession(hygiene: hygiene)
        try await session.unlock(password: TestVault.password)
        #expect(await session.hygieneRuntime == nil)
    }

    /// Threat: the two layers disagreeing, so that the extension works only while its ports let a write through. Over
    /// the ports that refuse, both ways of unlocking work and the items are read; and what the app alone may do fails
    /// with nothing changed.
    @Test("behind its own ports the extension unlocks and reads, and cannot save, change or erase")
    func extensionOverItsPorts() async throws {
        let (vault, _) = try await Self.enrolled()
        let quick = vault.autoFillSession(overItsPorts: true)
        try await quick.quickUnlock()
        #expect(try await quick.credentialSnapshot().items.isEmpty)
        await quick.lock()

        let before = try await Shared(vault)
        await vault.keychain.forgetChanges()
        let session = vault.autoFillSession(overItsPorts: true)
        try await session.unlock(password: TestVault.password)
        let personal = try #require(await session.personalVaultID)
        await #expect(throws: RecordStoreError.readOnly) {
            try await session.save(Item(vaultID: personal, title: "New", scopes: [], fields: []))
        }
        await #expect(throws: (any Error).self) {
            try await session.changePassword(current: TestVault.password, new: "a different long password")
        }
        await #expect(throws: (any Error).self) { try await session.deleteAccount(password: TestVault.password) }
        #expect(await vault.keychain.changes.isEmpty)
        #expect(try await Shared(vault) == before)
        let app = vault.relaunched()
        try await app.session.unlock(password: TestVault.password)
    }

    // MARK: A refusal deletes nothing

    /// Threat: a page that keeps asking for a fill (A5), or a passer-by with the locked phone (A3), turns quick
    /// unlock off in the app through the extension. Every refusal is the app's own, with the key and the state left
    /// as they were; the app, which meets the same facts, then destroys the key as it always did.
    @Test("each refusal in the extension deletes nothing, and the app still destroys the key for it")
    func extensionRefusalDeletesNothing() async throws {
        let cases: [(name: String, appVersion: String, change: (TestVault) async -> Void, reason: QuickUnlockRefusal)] =
            [
                (
                    "interval", TestVault.appVersion, { await $0.clock.advance(by: 14 * 86_400) },
                    .passwordIntervalExpired
                ),
                ("update", "2.0 (1)", { _ in }, .appUpdated),
                ("clock back", TestVault.appVersion, { await $0.clock.advance(by: -60) }, .clockMovedBackwards),
                (
                    "key invalidated", TestVault.appVersion, { await $0.keychain.invalidateBiometricItems() },
                    .enrolmentChanged
                ),
            ]
        for (name, appVersion, change, reason) in cases {
            // A key that is refused and not gone is a failed attempt, in both processes alike ("foreignDomainState").
            let (vault, kit) = try await Self.enrolled(.gone)
            await change(vault)
            await vault.keychain.forgetChanges()
            let held = await vault.keychain.snapshot.keys
            await #expect(throws: VaultError.quickUnlockRefused(reason), "\(name)") {
                try await vault.autoFillSession(appVersion: appVersion).quickUnlock()
            }
            #expect(await vault.keychain.snapshot.keys == held, "\(name)")
            let state = KeychainItem.quickUnlockState(accountID: kit.accountID)
            #expect(await vault.keychain.changes.allSatisfy { $0 == .replace(state) }, "\(name)")

            await #expect(throws: VaultError.quickUnlockRefused(reason), "\(name)") {
                try await vault.relaunched(appVersion: appVersion).session.quickUnlock()
            }
            #expect(await vault.keychain.hasDeleted(.quickUnlockKey(accountID: kit.accountID)), "\(name)")
        }
    }

    /// Threat: as above, with a Keychain that hands the extension the wrong bytes, or biometrics it cannot use.
    @Test("a wrong key or missing biometrics in the extension refuse and delete nothing")
    func extensionWrongKeyDeletesNothing() async throws {
        let (vault, _) = try await Self.enrolled()
        let held = await vault.keychain.snapshot.keys
        await vault.keychain.script(.releaseBytes(Array(repeating: 0xA5, count: 32)))
        let session = vault.autoFillSession()
        await #expect(throws: CryptoError.authenticationFailed) { try await session.quickUnlock() }
        #expect(try await session.state() == .locked)
        await #expect(throws: VaultError.quickUnlockRefused(.biometryUnavailable)) {
            try await vault.autoFillSession(biometrics: .unavailable).quickUnlock()
        }
        #expect(await vault.keychain.snapshot.keys == held)
        try await vault.relaunched().session.quickUnlock()
    }

    // MARK: The biometric enrolment and the count

    /// Threat: someone adds their own face or finger (A3 with the device passcode). The domain state differs between
    /// processes of one device, so the extension cannot compare it and a difference alone refuses nothing there. What
    /// refuses is the Keychain, which no longer releases the key to a finger or face, whichever way it says so; the
    /// extension deletes nothing for it. The app refuses by the comparison, before it asks the Keychain, and destroys
    /// the key itself. (On a Mac a paired Apple Watch is a second way to the key: docs/02-architecture.md §10.)
    @Test(
        "another domain state refuses nothing in the extension; an invalidated key does, and the app compares",
        arguments: EmulatedDevice.InvalidatedKey.allCases)
    func foreignDomainState(_ invalidatedKey: EmulatedDevice.InvalidatedKey) async throws {
        let (vault, kit) = try await Self.enrolled(invalidatedKey)
        let session = vault.autoFillSession(biometrics: .enrolled(domainState: [9, 9, 9]))
        #expect(try await session.status().quickUnlock == .allowed)
        try await session.quickUnlock()
        await session.lock()

        await vault.biometrics.set(.enrolled(domainState: [9, 9, 9]))
        let app = vault.relaunched()
        #expect(try await app.session.status().quickUnlock == .requirePassword(.enrolmentChanged))
        await vault.keychain.forgetChanges()
        let refusal: VaultError =
            switch invalidatedKey {
            case .gone: .quickUnlockRefused(.enrolmentChanged)
            case .keptAndRefused: .biometricAuthenticationFailed
            }
        await #expect(throws: refusal) { try await session.quickUnlock() }
        #expect(try await session.state() == .locked)
        let state = KeychainItem.quickUnlockState(accountID: kit.accountID)
        #expect(await vault.keychain.changes == [.replace(state)])

        let prompts = await vault.keychain.biometricPrompts
        await #expect(throws: VaultError.quickUnlockRefused(.enrolmentChanged)) { try await app.session.quickUnlock() }
        #expect(await vault.keychain.biometricPrompts == prompts)
        #expect(await vault.keychain.hasDeleted(.quickUnlockKey(accountID: kit.accountID)))
        #expect(await vault.keychain.hasDeleted(state))
    }

    /// Threat: A3 tries a face in the app and in the extension by turns. The count is one, in the Keychain, counted
    /// before each prompt whichever process shows it: three between them, and no fourth prompt in either. The third
    /// was the extension's, which deletes nothing; the app destroys the key at its next look.
    @Test("three failures between the app and the extension are three", arguments: [true, false])
    func countSharedBetweenProcesses(lastInExtension: Bool) async throws {
        let (vault, kit) = try await Self.enrolled()
        let key = KeychainItem.quickUnlockKey(accountID: kit.accountID)
        await vault.keychain.script(.fail, .cancel, .fail)
        for inExtension in [lastInExtension, !lastInExtension, lastInExtension] {
            let session = inExtension ? vault.autoFillSession() : vault.relaunched().session
            await #expect(throws: (any Error).self) { try await session.quickUnlock() }
        }
        #expect(await vault.keychain.biometricPrompts == 3)
        #expect(await vault.keychain.contains(key) == lastInExtension)
        for session in [vault.autoFillSession(), vault.relaunched().session] {
            #expect(try await session.status().quickUnlock == .requirePassword(.tooManyFailedAttempts))
            await #expect(throws: VaultError.quickUnlockRefused(.tooManyFailedAttempts)) {
                try await session.quickUnlock()
            }
        }
        #expect(await vault.keychain.biometricPrompts == 3, "no prompt once the limit is reached")
        #expect(!(await vault.keychain.contains(key)))
    }

    /// Threat: an extension killed while its prompt is up, over and over (A3, as Z7 in the app).
    @Test("an extension killed while its prompt is up has used an attempt the app counts")
    func extensionKilledDuringThePrompt() async throws {
        let (vault, _) = try await Self.enrolled()
        for attempt in 1...3 {
            let session = vault.autoFillSession()
            await vault.keychain.script(.neverReturns)
            let prompt = Task { try await session.quickUnlock() }
            await vault.keychain.waitUntilPromptsHeld(attempt)
            prompt.cancel()
            _ = await prompt.result
        }
        #expect(
            try await vault.relaunched().session.status().quickUnlock == .requirePassword(.tooManyFailedAttempts))
    }

    /// Threat: a prompt left up in one process while the person enrols again in the other. Writing back the state read
    /// before the prompt would put the old enrolment's state beside the new key, which the next quick unlock takes for
    /// a tampered enrolment and destroys; or bring back an enrolment the person has turned off.
    @Test(
        "an enrolment made or turned off during a prompt stands when the prompt succeeds",
        arguments: [SessionRole.app, .autoFillExtension], [true, false])
    func enrolmentDuringThePrompt(_ role: SessionRole, enrolledAgain: Bool) async throws {
        let (vault, kit) = try await Self.enrolled()
        let state = KeychainItem.quickUnlockState(accountID: kit.accountID)
        let old = try #require(try await Self.quickUnlockState(vault, kit.accountID))
        let findings = Findings()
        await vault.keychain.onNextRelease {
            do {
                if enrolledAgain {
                    try await Self.enrolAgain(vault)
                } else {
                    let app = vault.relaunched(seed: 99)
                    try await app.session.unlock(password: TestVault.password)
                    try await app.session.disableQuickUnlock()
                }
                await vault.keychain.forgetChanges()
            } catch { await findings.add("\(error)") }
        }
        let session = role == .app ? vault.session : vault.autoFillSession()
        try await session.quickUnlock()
        await session.lock()
        #expect(await findings.list.isEmpty)
        let changes = await vault.keychain.changes
        #expect(!changes.contains(.store(state)) && !changes.contains(.replace(state)))
        let now = try await Self.quickUnlockState(vault, kit.accountID)
        #expect(now?.unlockKeyID != old.unlockKeyID)
        #expect((now != nil) == enrolledAgain)
        if enrolledAgain { try await vault.relaunched().session.quickUnlock() }
    }

    /// Threat: the same before the prompt: an enrolment that lands while the session is still deciding must not be
    /// overwritten by the count. It lands at the first thing asked after the first look at the state (the anchor) and at
    /// the last thing asked before the count that is not the Keychain's (the biometric gate).
    @Test(
        "an enrolment made before the count is written is the one that is counted and opened",
        arguments: [SessionRole.app, .autoFillExtension], ["anchor", "gate"])
    func enrolmentBeforeTheCount(_ role: SessionRole, moment: String) async throws {
        let (vault, kit) = try await Self.enrolled()
        let findings = Findings()
        let session = role == .app ? vault.session : vault.autoFillSession()
        let land: @Sendable () async -> Void = {
            do {
                try await Self.enrolAgain(vault)
                await findings.add("landed")
            } catch { await findings.add("\(error)") }
        }
        if moment == "gate" {
            let gate = try #require(await session.biometrics as? FakeBiometricGate)
            await gate.onNextEnrolment(land)
        } else {
            let anchor = KeychainItem.deviceRegistryAnchor(accountID: kit.accountID)
            await vault.keychain.onRead { item in
                guard item == anchor else { return }
                await vault.keychain.onRead(nil)
                await land()
            }
        }
        try await session.quickUnlock()
        await session.lock()
        #expect(await findings.list == ["landed"])
        #expect(try await Self.quickUnlockState(vault, kit.accountID)?.failedAttempts == 0)
        try await vault.relaunched().session.quickUnlock()
    }

    /// Threat: quick unlock turned off, in the app, by a person who has just handed the device to someone, while the
    /// other process stands between its read of the state and its write of the count. A write that adds what is not there
    /// puts the state back with no key beside it, and the next password unlock takes it for an enrolment to renew: quick
    /// unlock is on again, unasked. Before the prompt the attempt is refused and no prompt goes up; after it the unlock
    /// stands, since the key opened the keyset, and nothing is written.
    @Test(
        "quick unlock turned off as the count is written stays off",
        arguments: [CountingProcess.app, .extensionOverTheAppsPorts, .extensionOverItsPorts], [true, false])
    func turnedOffBeforeTheCountIsWritten(_ process: CountingProcess, beforeThePrompt: Bool) async throws {
        let (vault, kit) = try await Self.enrolled()
        let state = KeychainItem.quickUnlockState(accountID: kit.accountID)
        let key = KeychainItem.quickUnlockKey(accountID: kit.accountID)
        let findings = Findings()
        // Reached with the write already decided on: every check and comparison before it has passed.
        await vault.keychain.onStore { item in
            guard item == state, await vault.keychain.biometricPrompts == (beforeThePrompt ? 0 : 1) else { return }
            await vault.keychain.onStore(nil)
            do {
                let app = vault.relaunched(seed: 99)
                try await app.session.unlock(password: TestVault.password)
                try await app.session.disableQuickUnlock()
                await app.session.lock()
                await findings.add("turned off")
            } catch { await findings.add("\(error)") }
        }
        let session =
            switch process {
            case .app: vault.session
            case .extensionOverTheAppsPorts: vault.autoFillSession()
            case .extensionOverItsPorts: vault.autoFillSession(overItsPorts: true)
            }
        if beforeThePrompt {
            await #expect(throws: VaultError.quickUnlockRefused(.notEnabled)) { try await session.quickUnlock() }
            #expect(await vault.keychain.biometricPrompts == 0)
        } else {
            try await session.quickUnlock()
            await session.lock()
        }
        #expect(await findings.list == ["turned off"])
        #expect(await vault.keychain.snapshot.keys.filter { $0 == state || $0 == key }.isEmpty)

        let app = vault.relaunched()
        try await app.session.unlock(password: TestVault.password)
        #expect(await vault.keychain.snapshot.keys.filter { $0 == state || $0 == key }.isEmpty)
        #expect(try await app.session.status().quickUnlock == nil)
    }

    enum CountingProcess: Sendable { case app, extensionOverTheAppsPorts, extensionOverItsPorts }

    /// Threat: the person changes the password on another device because the old one is known (A3), and this device
    /// learns of it while a prompt is up. The key it releases opens credentials no longer the account's. As before a prompt:
    /// the app deletes the key and keeps the state, so that the new password enrols again; the extension deletes nothing.
    /// Without `named` the sync has committed the change's entries and not yet named them in the Keychain's anchor.
    @Test(
        "a password change learned during the prompt refuses it, as one learned before does",
        arguments: [SessionRole.app, .autoFillExtension], [true, false])
    func passwordChangeDuringThePrompt(_ role: SessionRole, named: Bool) async throws {
        let f = try await AdversarialAccountTests.fixture()
        let laptop = try await f.enrolled(AdversarialAccountTests.deviceB)
        try await laptop.session.enableQuickUnlock(password: TestVault.password)
        await laptop.session.lock()
        let new = AdversarialAccountTests.newPassword
        try await f.a.session.changePassword(current: TestVault.password, new: new)
        try await f.a.session.sync()
        let findings = Findings()
        let app = laptop.session
        let keychain = laptop.keychain
        let anchor = KeychainItem.deviceRegistryAnchor(accountID: try #require(await app.account).accountID)
        let before = try #require(await keychain.raw(anchor))
        await keychain.onNextRelease {
            // The app's sync while it is locked, which a prompt of its own does not stop.
            do {
                let waiting = try await app.syncAll().awaitingNewPassword
                if !named { await keychain.overwrite(anchor, with: before) }
                await findings.add(waiting ? "learned" : "not learned")
            } catch { await findings.add("\(error)") }
        }
        let session = role == .app ? app : laptop.autoFillSession()
        await #expect(throws: VaultError.quickUnlockRefused(.credentialsChanged)) { try await session.quickUnlock() }
        #expect(await findings.list == ["learned"])
        #expect(try await session.state() == .locked)
        #expect(await session.keys == nil)
        let account = try #require(await app.account).accountID
        #expect(await laptop.keychain.contains(.quickUnlockKey(accountID: account)) == (role == .autoFillExtension))
        #expect(try await Self.quickUnlockState(laptop, account)?.failedAttempts == 0)

        // The new password enrols again, as after the refusal before a prompt.
        let relaunched = laptop.relaunched()
        try await relaunched.session.unlock(password: new)
        await relaunched.session.lock()
        try await relaunched.session.quickUnlock()
    }

    /// Threat: a vault the app has shared since this session was last open, filled from as if it were still the person's
    /// own (A4, Z60). Which vaults are shared is read again after every unlock, by either way: a second private vault is
    /// read and described as private, and once the app has shared it, it is neither, since the extension holds no ledger
    /// for it (Z41).
    @Test("which vaults are shared is read again after either way of unlocking", arguments: [true, false])
    func extensionReadsWhatIsShared(byPassword: Bool) async throws {
        let (vault, _) = try await Self.enrolled()
        let app = vault.session
        try await app.unlock(password: TestVault.password)
        let work = try await app.createVault(name: "Work").id
        let item = try await app.save(
            Item(vaultID: work, title: "Library", scopes: [try ServiceScope(host: "library.example.org")], fields: []))
        await app.lock()

        let session = vault.autoFillSession(overItsPorts: true)
        func snapshot() async throws -> CredentialSnapshot {
            if byPassword {
                try await session.unlock(password: TestVault.password)
            } else {
                try await session.quickUnlock()
            }
            let snapshot = try await session.credentialSnapshot()
            await session.lock()
            return snapshot
        }
        let before = try await snapshot()
        #expect(before.items.map(\.id) == [item.id])
        #expect(before.vaults.first { $0.id == work }?.isShared == false)

        try await app.unlock(password: TestVault.password)
        let account = try #require(await app.account)
        try await app.markShared(work, owner: account.accountID, account: account, epoch: await app.lockEpoch)
        await app.lock()
        let after = try await snapshot()
        #expect(after.items.isEmpty)
        #expect(!after.vaults.contains { $0.id == work })
    }

    // MARK: The registry anchor

    /// Threat: the extension asked for a fill while the app changes the password. Between the intent and the commit
    /// it would take the step for one never made and drop the intent; between the commit and the pin it would move the
    /// anchor itself. If the app then dies, a dropped intent leaves a header no Keychain named: the person's own new
    /// password looks like somebody else's change (Z9). The extension opens with the password that is right at each
    /// moment and leaves the anchor's bytes alone.
    @Test("an extension that unlocks in the middle of a password change leaves the anchor to the app")
    func passwordChangeInterruptedByAnExtension() async throws {
        let store = CommitHookRecordStore()
        let vault = TestVault(store: store)
        let kit = try await vault.createAccount()
        let anchor = KeychainItem.deviceRegistryAnchor(accountID: kit.accountID)
        let new = "a different long password"
        let findings = Findings()
        let extensionUnlocks: @Sendable (String, String) async -> Void = { password, moment in
            let before = await vault.keychain.raw(anchor)
            guard before.flatMap(RegistryAnchor.init(bytes:))?.intent != nil else {
                await findings.add("\(moment): no intent was written")
                return
            }
            do {
                let session = vault.autoFillSession()
                _ = try await session.status()
                try await session.unlock(password: password)
                _ = try await session.credentialSnapshot()
                await session.lock()
            } catch { await findings.add("\(moment): \(error)") }
            if await vault.keychain.raw(anchor) != before { await findings.add("\(moment): the anchor changed") }
        }
        let atThePin = Findings()
        await store.beforeNextCommit {
            await extensionUnlocks(TestVault.password, "before the commit")
            // The next store of the anchor is the app's pin, after its commit.
            await vault.keychain.onStore { item in
                guard item == anchor else { return }
                await vault.keychain.onStore(nil)
                await atThePin.add("reached")
                await extensionUnlocks(new, "after the commit")
            }
        }
        let intent = try await Self.anchorBeforeThePin(vault, anchor) {
            try await vault.session.changePassword(current: TestVault.password, new: new)
        }
        await vault.session.lock()
        #expect(await findings.list.isEmpty)
        #expect(await atThePin.list == ["reached"])

        // The app died before its pin: the next run finds its own step and follows it.
        await vault.keychain.overwrite(anchor, with: intent)
        let app = vault.relaunched()
        try await app.session.unlock(password: new)
        let settled = try #require(await app.session.readAnchor(kit.accountID))
        #expect(settled.intent == nil && settled.generation == 1)
    }

    /// Runs `step` and returns the last anchor stored that held an intent.
    private static func anchorBeforeThePin(
        _ vault: TestVault, _ anchor: KeychainItem, _ step: () async throws -> Void
    ) async throws -> [UInt8] {
        let seen = AnchorLog()
        await vault.keychain.onRead { item in
            guard item == anchor, let bytes = await vault.keychain.raw(anchor) else { return }
            await seen.note(bytes)
        }
        try await step()
        await vault.keychain.onRead(nil)
        return try #require(await seen.withIntent)
    }

    actor AnchorLog {
        private(set) var withIntent: [UInt8]?
        func note(_ bytes: [UInt8]) {
            if RegistryAnchor(bytes: bytes)?.intent != nil { withIntent = bytes }
        }
    }

    /// Threat: A8 takes away or damages the anchor, or the Keychain cannot be read, so that nothing says which
    /// credentials this device follows. The app goes on and repairs it from what the unlocked keys can check, which
    /// the extension does not; so there an account with a published header and no readable anchor does not open, by
    /// password or biometrics, and the attempt is not left counted.
    @Test("the extension does not open an account whose anchor is missing, damaged or unreadable")
    func extensionNeedsTheAnchor() async throws {
        let damage: [(name: String, apply: (TestVault, KeychainItem) async -> Void)] = [
            ("missing", { await $0.keychain.delete($1) }),
            ("damaged", { await $0.keychain.overwrite($1, with: [1, 2, 3]) }),
            ("unreadable", { await $0.keychain.refuseWhileLocked([$1]) }),
        ]
        for (name, apply) in damage {
            let (vault, kit) = try await Self.enrolled()
            await apply(vault, .deviceRegistryAnchor(accountID: kit.accountID))
            await #expect(throws: VaultError.deviceRegistryUnavailable, "\(name)") {
                try await vault.autoFillSession().unlock(password: TestVault.password)
            }
            let quick = vault.autoFillSession()
            await #expect(throws: VaultError.deviceRegistryUnavailable, "\(name)") { try await quick.quickUnlock() }
            #expect(try await quick.state() == .locked, "\(name)")
            #expect(try await Self.quickUnlockState(vault, kit.accountID)?.failedAttempts == 0, "\(name)")
            try await vault.relaunched().session.unlock(password: TestVault.password)
        }
    }

    /// Threat: the check above taken too far. An account made before the registry existed has neither an anchor nor a
    /// header row; it opens in the app (Z16), and so it does here. An unreadable anchor is still no absent one, and a
    /// header row that does not parse is still a header row.
    @Test("an account with neither an anchor nor a header row opens in the extension as it does in the app")
    func extensionOpensAnAccountWithoutARegistry() async throws {
        let (vault, kit) = try await Self.enrolled()
        let store = try #require(vault.store as? InMemoryRecordStore)
        let header = VaultSession.headerKey(kit.accountID)
        var row = try #require(await store.record(header))
        let anchor = KeychainItem.deviceRegistryAnchor(accountID: kit.accountID)
        let anchorBytes = try #require(await vault.keychain.raw(anchor))
        await vault.keychain.delete(anchor)
        try await store.commit(StoreChange(deletions: [header]))
        try await vault.autoFillSession().unlock(password: TestVault.password)
        try await vault.autoFillSession().quickUnlock()

        await vault.keychain.overwrite(anchor, with: anchorBytes)
        await vault.keychain.refuseWhileLocked([anchor])
        await #expect(throws: VaultError.deviceRegistryUnavailable) {
            try await vault.autoFillSession().unlock(password: TestVault.password)
        }
        await vault.keychain.refuseWhileLocked([])
        await vault.keychain.delete(anchor)
        row.envelope = [1, 2, 3]
        await store.tamper(row)
        await #expect(throws: VaultError.deviceRegistryUnavailable) {
            try await vault.autoFillSession().unlock(password: TestVault.password)
        }
    }

    // MARK: A password changed elsewhere

    /// Threat: the extension following a password change made on another device: a revoked device can publish one with
    /// the password it knew (Z1), the person chooses in the app, and following one writes the header, the anchor and
    /// the Keychain. While a change is pending the extension opens nothing and answers the retired, the new and a
    /// wrong password alike. The app then follows the change as before.
    @Test("a pending password change refuses every password in the extension and changes nothing")
    func extensionFollowsNoPasswordChange() async throws {
        let f = try await AdversarialAccountTests.fixture()
        let laptop = try await f.enrolled(AdversarialAccountTests.deviceB)
        try await laptop.session.enableQuickUnlock(password: TestVault.password)
        let new = AdversarialAccountTests.newPassword
        try await f.a.session.changePassword(current: TestVault.password, new: new)
        try await f.a.session.sync()
        #expect(try await laptop.session.syncAll().awaitingNewPassword)
        await laptop.session.lock()

        let before = try await Shared(laptop)
        await laptop.keychain.forgetChanges()
        for password in [TestVault.password, new, "neither of them, a wrong one"] {
            await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
                try await laptop.autoFillSession().unlock(password: password)
            }
        }
        await #expect(throws: VaultError.quickUnlockRefused(.credentialsChanged)) {
            try await laptop.autoFillSession().quickUnlock()
        }
        #expect(await laptop.keychain.changes.isEmpty)
        #expect(try await Shared(laptop) == before)
        try await laptop.relaunched().session.unlock(password: new)
    }

    /// Threat: a wrong password with nothing pending: the one answer there is, and nothing written.
    @Test("a wrong password in the extension is a wrong password")
    func extensionWrongPassword() async throws {
        let (vault, _) = try await Self.enrolled()
        await vault.keychain.forgetChanges()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.autoFillSession().unlock(password: "a guess at the password")
        }
        #expect(await vault.keychain.changes.isEmpty)
    }

    /// Threat: a fork's header planted in the file (A8, with a device that knew the retired password): a change made
    /// beside the one this device follows, of the same generation, so neither older than the anchor nor ahead of it.
    /// The app refuses it while it reconciles the account after an unlock; the extension reconciles nothing, and must
    /// refuse it all the same.
    @Test("a fork's header at the generation this device follows opens neither the app nor the extension")
    func extensionRefusesAForkOfTheSameGeneration() async throws {
        let f = try await AdversarialAccountTests.fixture()
        let laptop = try await f.enrolled(AdversarialAccountTests.deviceB)
        let insider = try await f.enrolled(AdversarialAccountTests.deviceP1)
        let fork = try await AdversarialAccountTests.rogueChange(from: insider, passwords: [TestVault.password])
        try await laptop.session.changePassword(
            current: TestVault.password, new: AdversarialAccountTests.newPassword)
        await laptop.session.lock()
        try await laptop.autoFillSession().unlock(password: AdversarialAccountTests.newPassword)

        try await AdversarialAccountTests.plantOwnHeader(fork.headers[0], entries: fork.entries, in: laptop)
        for session in [laptop.autoFillSession(), laptop.relaunched().session] {
            await #expect(throws: VaultError.accountHeaderRolledBack) {
                try await session.unlock(password: TestVault.password)
            }
            #expect(try await session.state() == .locked)
        }
    }

    /// Threat: the same by quick unlock, whose key belongs to the credentials this device follows: A8 plants the fork's
    /// header row beside the genuine account row, or the whole of the fork's header, or puts the file back to before the
    /// password change. The biometrics are right each time.
    @Test(
        "quick unlock in the extension opens nothing over another header",
        arguments: ["fork's header row", "fork's header", "rolled back"])
    func quickUnlockRefusesAnotherHeader(variant: String) async throws {
        let f = try await AdversarialAccountTests.fixture()
        let laptop = try await f.enrolled(AdversarialAccountTests.deviceB)
        let insider = try await f.enrolled(AdversarialAccountTests.deviceP1)
        let fork = try await AdversarialAccountTests.rogueChange(from: insider, passwords: [TestVault.password])
        let old = try #require(await laptop.backup())
        try await laptop.session.changePassword(
            current: TestVault.password, new: AdversarialAccountTests.newPassword)
        try await laptop.session.enableQuickUnlock(password: AdversarialAccountTests.newPassword)
        await laptop.session.lock()
        try await laptop.autoFillSession().quickUnlock()

        let store = try #require(laptop.store as? InMemoryRecordStore)
        let account = try #require(await store.loadAccount())
        var expected = VaultError.quickUnlockRefused(.credentialsChanged)
        switch variant {
        case "fork's header row":
            await store.tamper(
                VaultSession.headerRow(fork.headers[0], recordID: account.accountID, version: 9))
            for entry in fork.entries { await store.tamper(VaultSession.registryRow(entry, account: account)) }
            expected = .accountHeaderRolledBack
        case "fork's header":
            try await AdversarialAccountTests.plantOwnHeader(fork.headers[0], entries: fork.entries, in: laptop)
        default:
            await store.tamper(account: try #require(await old.store.loadAccount()))
            for row in await old.store.allRecords { await store.tamper(row) }
        }
        let held = await laptop.keychain.snapshot.keys
        let session = laptop.autoFillSession()
        await #expect(throws: expected) { try await session.quickUnlock() }
        #expect(try await session.state() == .locked)
        #expect(await session.keys == nil)
        #expect(await laptop.keychain.snapshot.keys == held)
    }

    // MARK: The refusing ports

    /// Threat: a role check missed in the session. The Keychain the extension is given takes one write: the stored
    /// state replaced by itself with another count. Everything else about the state decides when quick unlock ends
    /// (F5.4), so a changed date, version, generation or enrolment is refused. Where there is no state the answer is that
    /// there is none, and none is added; and nothing is ever stored, the state it would replace included.
    @Test("the extension's Keychain replaces the state by one that differs in its count, and writes nothing else")
    func extensionKeychainStores() async throws {
        let (vault, kit) = try await Self.enrolled()
        let port = AutoFillKeychain(vault.keychain)
        let item = KeychainItem.quickUnlockState(accountID: kit.accountID)
        let stored = try #require(try await Self.quickUnlockState(vault, kit.accountID))
        func encoded(_ change: (inout QuickUnlockState) -> Void) throws -> SecureBytes {
            var state = stored
            change(&state)
            return SecureBytes(copying: Array(try JSONEncoder().encode(state)))
        }
        #expect(try await port.replace(try encoded { $0.failedAttempts = 2 }, for: item))
        #expect(try await Self.quickUnlockState(vault, kit.accountID)?.failedAttempts == 2)

        // Every other item holds a state too, so that only which item it is can refuse the store below.
        let others = KeychainItem.all(accountID: kit.accountID).filter { $0 != item }
        let bytes = try encoded { _ in }.unprotectedCopy()
        for other in others { await vault.keychain.overwrite(other, with: bytes) }
        let before = await vault.keychain.snapshot
        let changes: [(inout QuickUnlockState) -> Void] = [
            { $0.enrolledAt += 1 }, { $0.lastPasswordUnlockAt += 1 }, { $0.appVersion = "9" },
            { $0.credentialGeneration += 1 }, { $0.biometricDomainState = Data([9]) }, { $0.unlockKeyID = UUID() },
            { $0.accountUnlockKeyID = UUID() }, { $0.wrappedAccountUnlockKey.append(1) },
        ]
        for change in changes {
            let value = try encoded(change)
            await #expect(throws: AutoFillRefusal.quickUnlockChanged) { _ = try await port.replace(value, for: item) }
        }
        await #expect(throws: AutoFillRefusal.keychainWrite) {
            _ = try await port.replace(SecureBytes(copying: [1, 2, 3]), for: item)
        }
        for other in others {
            await #expect(throws: AutoFillRefusal.keychainWrite, "\(other)") {
                _ = try await port.replace(try encoded { $0.failedAttempts = 1 }, for: other)
            }
        }
        for each in KeychainItem.all(accountID: kit.accountID) {
            await #expect(throws: AutoFillRefusal.keychainWrite, "\(each)") {
                try await port.store(try encoded { $0.failedAttempts = 1 }, for: each)
            }
        }
        #expect(await vault.keychain.snapshot == before)

        await vault.keychain.delete(item)
        #expect(try await port.replace(try encoded { _ in }, for: item) == false)
        #expect(!(await vault.keychain.contains(item)))
    }

    /// Threat: as above, for the other two operations: nothing is deleted, and the keys the extension has no use for,
    /// with which it could sign as this device or open the device's own records, are not handed to it.
    @Test("the extension's Keychain deletes nothing and does not hand over the device's keys")
    func extensionKeychainReads() async throws {
        let (vault, kit) = try await Self.enrolled()
        let port = AutoFillKeychain(vault.keychain)
        await vault.keychain.overwrite(.deviceLocalSecret(accountID: kit.accountID), with: [1])
        let before = await vault.keychain.snapshot
        for item in KeychainItem.all(accountID: kit.accountID) {
            await #expect(throws: AutoFillRefusal.keychainWrite, "\(item)") { try await port.delete(item) }
            switch item {
            case .deviceSigningKey, .deviceLocalSecret:
                await #expect(throws: AutoFillRefusal.keychainRead, "\(item)") {
                    _ = try await port.read(item, prompt: "")
                }
            default:
                #expect(try await port.read(item, prompt: "")?.unprotectedCopy() == before[item], "\(item)")
            }
        }
        #expect(await vault.keychain.snapshot == before)
    }

    /// Threat: the extension signing as this device, or making it a new one. No member answers, and a session in the
    /// role that is given no device keys gets this store, not the app's over the shared Keychain.
    @Test("the extension's device keys answer nothing, and are what its session gets")
    func extensionDeviceKeys() async throws {
        let (vault, kit) = try await Self.enrolled()
        let account = kit.accountID
        let stores: [any DeviceKeyStore] = [
            RefusingDeviceKeyStore(), await vault.autoFillSession().deviceKeys,
        ]
        for keys in stores {
            await #expect(throws: AutoFillRefusal.deviceKey) { _ = try await keys.createDevice(accountID: account) }
            await #expect(throws: AutoFillRefusal.deviceKey) {
                _ = try await keys.create(accountID: account, deviceID: UUID())
            }
            await #expect(throws: AutoFillRefusal.deviceKey) {
                _ = try await keys.publicKey(accountID: account, deviceID: UUID())
            }
            await #expect(throws: AutoFillRefusal.deviceKey) {
                _ = try await keys.sign([1], accountID: account, deviceID: UUID())
            }
            await #expect(throws: AutoFillRefusal.deviceKey) { try await keys.delete(accountID: account) }
            await #expect(throws: AutoFillRefusal.deviceKey) {
                try await keys.delete(accountID: account, deviceID: UUID())
            }
        }
    }
}
