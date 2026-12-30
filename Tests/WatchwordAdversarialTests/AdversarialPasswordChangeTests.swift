import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordSync

/// Changing the account password (docs/02-architecture.md §7.8, "Changing the password from Settings"): an error means
/// it was not changed, a return that it was, whatever comes between; and `lock()` waits for neither derivation.
extension AdversarialAccountTests {
    /// Runs `meanwhile` while the first derivation at `step` is held, and then lets it go on.
    static func meanwhile(
        _ step: AwayWork, in vault: TestVault, change: @escaping @Sendable () async throws -> Void,
        do meanwhile: () async throws -> Void
    ) async throws -> Result<Void, any Error> {
        let held = HeldStep()
        await vault.session.setAwayWorkHook { current, isolation in
            if current == step { await held.hold(on: isolation) }
        }
        let result = try await held.during(change, do: meanwhile)
        await vault.session.setAwayWorkHook(nil)
        return result
    }

    /// Threat: A3 takes the unlocked device, or the idle timer runs out, while a password change derives a key. Each
    /// derivation costs about a second; on the actor, `lock()` would wait for it with every key resident. It takes
    /// effect at once, the change is refused, and nothing of it is left: the anchor names no step, and the password
    /// the person had is still the one. The same for removing a device, with a change and without.
    @Test("a lock while a password change derives a key takes effect at once, and the password is the old one")
    func lockWinsDuringPasswordChangeDerivations() async throws {
        let f = try await Self.fixture()
        _ = try await f.enrolled(Self.deviceB)
        let session = f.a.session
        let account = try #require(try await f.a.store.loadAccount())
        let anchor = try #require(await session.readAnchor(f.accountID))
        let old = TestVault.password
        let new = Self.newPassword
        let deviceB = Self.deviceB
        let calls: [(AwayWork, @Sendable () async throws -> Void)] = [
            (.passwordChangeCheck, { try await session.changePassword(current: old, new: new) }),
            (.passwordChangeDerivation, { try await session.changePassword(current: old, new: new) }),
            (.passwordChangeCheck, { try await session.revokeDevice(deviceB, password: .keepPassword(current: old)) }),
            (
                .passwordChangeDerivation,
                { try await session.revokeDevice(deviceB, password: .change(current: old, new: new)) }
            ),
        ]
        for (step, call) in calls {
            try await AdversarialSessionInterchangeTests.lockWins(at: step, in: f.a, call)
            #expect(try await f.a.store.loadAccount() == account)
            #expect(await session.readAnchor(f.accountID) == anchor, "a step was named that was never made")
            await #expect(throws: CryptoError.authenticationFailed) { try await session.unlock(password: new) }
            try await session.unlock(password: old)
            #expect(try await f.registryView(f.a).state.standing(of: deviceB) == .active)
        }
    }

    /// Threat: the store fails, or the app dies, as the change is written. The intent is in the Keychain by then. The
    /// person is told that it was not changed: the old password must open the vault, there and after a relaunch, and
    /// nothing may take the change that was never made for one waiting from another device.
    @Test("a change the store refused leaves the old password, here and after a relaunch")
    func refusedCommit() async throws {
        let store = HookedRecordStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        await store.failNextAccountCommit()
        await #expect(throws: RecordStoreError.checkpointIncomplete) {
            try await vault.session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        await vault.session.lock()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await vault.session.unlock(password: Self.newPassword)
        }
        let relaunched = vault.relaunched()
        try await relaunched.session.unlock(password: TestVault.password)
        try await relaunched.session.changePassword(current: TestVault.password, new: Self.newPassword)
        await relaunched.session.lock()
        try await relaunched.session.unlock(password: Self.newPassword)
    }

    /// Threat: another device of the account changed the password (the person's own change, or that of someone who
    /// knows the old one), and this device is to be given that change. A second change made beside it here would
    /// leave the account with two passwords and no device able to tell which one counts. Refused before anything is
    /// derived when it is known already, and before anything is written when it arrives during the derivation.
    @Test("a change waiting from another device is not joined by a second one", arguments: ["before", "during"])
    func besideAnotherChange(arrives: String) async throws {
        let f = try await Self.fixture()
        let b = try await f.enrolled(Self.deviceB)
        try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
        try await f.a.session.sync()
        let account = try #require(try await b.store.loadAccount())
        let derived = LockedValue(0)
        let session = b.session
        if arrives == "before" {
            try await session.sync()
            await session.setDerivedKeyProbe { _, _ in derived.withLock { $0 += 1 } }
            await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
                try await session.changePassword(current: TestVault.password, new: "a third password")
            }
            #expect(derived.withLock { $0 } == 0, "a derivation was spent on a change that could not be made")
        } else {
            let result = try await Self.meanwhile(.passwordChangeDerivation, in: b) {
                try await session.changePassword(current: TestVault.password, new: "a third password")
            } do: {
                try await session.sync()
            }
            #expect(throws: VaultError.passwordChangedOnAnotherDevice) { try result.get() }
        }
        #expect(try await b.store.loadAccount() == account)
        #expect(try await f.registryView(b).state.credential.generation == 0)
        // The way on that the refusal names.
        await session.lock()
        try await session.unlock(password: Self.newPassword)
        try await session.changePassword(current: Self.newPassword, new: "a third password")
    }

    /// Threat: whoever holds a stolen device that knows the password publishes a change, and the person removes the
    /// device with "Keep Password". Its change stays listed. If it stood in the way for good, the holder would have
    /// taken from the person the one thing that shuts them out: a new password. They are asked once, and go on.
    @Test("a change by a device since removed does not keep the person from changing the password")
    func besideARemovedDevicesChange() async throws {
        let f = try await Self.fixture()
        let stolen = try await f.enrolled(Self.deviceX)
        let rogue = try await Self.rogueChange(from: stolen, passwords: ["what the thief chose"])
        await Self.plant(rogue, in: f)
        #expect(try await f.a.session.syncAll().awaitingNewPassword)
        await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
            try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        try await f.a.session.revokeDevice(Self.deviceX, password: .keepPassword(current: TestVault.password))
        try await Self.changedPastTheQuestion(f.a, about: rogue.credentials.map(\.id))
        #expect(try await !f.a.session.isAwaitingNewPassword())
        #expect(try await f.registryView(f.a).state.standing(of: Self.deviceX) == .revoked)
        await f.a.session.lock()
        for password in [TestVault.password, "what the thief chose"] {
            await #expect(throws: CryptoError.authenticationFailed) {
                try await f.a.session.unlock(password: password)
            }
        }
        try await f.a.session.unlock(password: Self.newPassword)
    }

    /// Threat: two changes at once on one device (a double tap that got past a screen, two windows). The first to be
    /// written is the change; the other was derived for an account that is no more, and its call must say it failed,
    /// or a person would be told of a password that opens nothing.
    @Test("a change overtaken by another on the same device fails, and the one that was told of success opens")
    func overtaken() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let session = vault.session
        let result = try await Self.meanwhile(.passwordChangeDerivation, in: vault) {
            try await session.changePassword(current: TestVault.password, new: "the overtaken password")
        } do: {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        #expect(throws: CryptoError.authenticationFailed) { try result.get() }
        #expect(try await vault.store.loadAccount()?.credentialGeneration == 1)
        await session.lock()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await session.unlock(password: "the overtaken password")
        }
        try await session.unlock(password: Self.newPassword)
    }

    /// Threat: none of an adversary's own; what the off-actor derivation could break. A change is a checkpoint, and
    /// seals what it had seen: a device whose registration arrived while the key was derived is known here, and left
    /// outside the seal it could be displaced by an entry back-dated in front of it (W1).
    @Test("a device added while the new key is derived is sealed by the change")
    func sealsWhatArrivedMeanwhile() async throws {
        let f = try await Self.fixture()
        let b = try await f.a.enrolledDevice(deviceID: Self.deviceB, over: f.transport, password: TestVault.password)
        try await b.session.unlock(password: TestVault.password)
        try await b.session.sync()
        let session = f.a.session
        let result = try await Self.meanwhile(.passwordChangeDerivation, in: f.a) {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        } do: {
            try await session.sync()
            #expect(try await f.registryView(f.a).state.standing(of: Self.deviceB) == .active)
        }
        try result.get()
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: Self.deviceB) == .active)
        #expect(state.heads == [state.credential.id], "the change does not follow what this device had seen")
    }

    /// Threat: a person whose password leaked "changes" it to the same one, typed so that it only looks different to
    /// a comparison of strings (a composed and a decomposed accent derive one key), and is told it is changed while
    /// whoever has it can still use it.
    @Test("the same password is refused as a new one, however it is typed", arguments: ["same", "normalised"])
    func samePassword(typed: String) async throws {
        let password = "caf\u{E9} on the corner"
        let vault = TestVault()
        _ = try await vault.session.createAccount(password: password)
        let new = typed == "same" ? password : "cafe\u{301} on the corner"
        await #expect(throws: VaultError.passwordUnchanged) {
            try await vault.session.changePassword(current: password, new: new)
        }
        // It needs an open vault to say even that.
        await vault.session.lock()
        await #expect(throws: VaultError.locked) {
            try await vault.session.changePassword(current: password, new: new)
        }
    }
}
