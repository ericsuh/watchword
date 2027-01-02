import Foundation
import SecureMemory
import Testing
import WatchwordLinuxServices
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// Where setting up quick unlock waits on something else (docs/02-architecture.md §10), in order.
enum SettingUpStep: Int, CaseIterable, Sendable {
    /// The enrolment is asked for: compared with the recorded one or, in Settings, taken as the person's own.
    case asking
    case storingTheKey
    case askingAgain
    case storingTheState
}

/// Runs a closure at each step of one setting up, once per step, before the port answers or stores.
private final class SettingUp: Sendable {
    private let next = LockedValue(SettingUpStep.asking.rawValue)
    private let run: @Sendable (SettingUpStep) async -> Void

    init(_ vault: TestVault, accountID: UUID, _ run: @escaping @Sendable (SettingUpStep) async -> Void) async {
        self.run = run
        await ask(vault)
        await vault.keychain.onStore { item in
            switch item {
            case .quickUnlockKey(accountID): await self.reached(.storingTheKey)
            case .quickUnlockState(accountID): await self.reached(.storingTheState)
            default: break
            }
        }
    }

    private func ask(_ vault: TestVault) async {
        await vault.biometrics.onNextEnrolment {
            await vault.biometrics.onNextEnrolment { await self.reached(.askingAgain) }
            await self.reached(.asking)
        }
    }

    /// A step out of order is somebody else's (the extension writes the state too) or a second one, and is passed over.
    private func reached(_ step: SettingUpStep) async {
        let isNext = next.withLock { next in
            guard step.rawValue >= next else { return false }
            next = step.rawValue + 1
            return true
        }
        if isNext { await run(step) }
    }

    /// The steps that were reached end here; the last of them.
    func end(_ vault: TestVault) async -> SettingUpStep? {
        await vault.keychain.onStore(nil)
        await vault.biometrics.onNextEnrolment {}
        return SettingUpStep(rawValue: next.withLock { $0 } - 1)
    }
}

/// Lets the deletes of the quick-unlock items that one call makes, and no other, happen one at a time: each waits at
/// its start until it is let through.
private actor HeldDeletes {
    @TaskLocal static var areHeld = false

    private var allowed = 0
    private var arrived = 0
    /// Also before `start`: where the setting up never comes to it, the test fails and does not wait.
    private var hasEnded = true
    private var held: CheckedContinuation<Void, Never>?
    private var waiting: CheckedContinuation<Void, Never>?

    /// Starts `call`, and returns when it is at its first delete.
    func start(_ vault: TestVault, _ call: @escaping @Sendable () async -> Void) async {
        hasEnded = false
        await vault.keychain.onDelete { item in
            guard Self.areHeld else { return }
            switch item {
            case .quickUnlockKey, .quickUnlockState: await self.arrive()
            default: break
            }
        }
        Task {
            await Self.$areHeld.withValue(true) { await call() }
            self.end()
        }
        await settle()
    }

    private func arrive() async {
        arrived += 1
        waiting?.resume()
        waiting = nil
        if arrived > allowed { await withCheckedContinuation { held = $0 } }
    }

    private func end() {
        hasEnded = true
        waiting?.resume()
        waiting = nil
    }

    private func settle() async {
        if arrived <= allowed, !hasEnded { await withCheckedContinuation { waiting = $0 } }
    }

    /// Returns when `count` deletes in all have been made, and the call is at the next one or has ended.
    func letThrough(_ count: Int) async {
        while allowed < count, !hasEnded {
            allowed += 1
            held?.resume()
            held = nil
            await settle()
        }
    }

    /// Lets the rest through; how many there were.
    func finish() async -> Int {
        await letThrough(.max)
        return arrived
    }
}

/// Quick unlock set up again for one enrolment, from the comparison to the stored key (PRD F5.3).
///
/// The adversary knows the device's passcode, so can enrol a finger of their own (A3 with the passcode, or somebody at
/// home), and does it while the owner's password is setting quick unlock up again: no comparison made before or after
/// would show it. They may use the app or the AutoFill extension, which cannot compare the enrolment at all, and they
/// may stop the app at any point.
extension AdversarialUnlockTests {
    /// What sets quick unlock up. Only the first is the person asking for it.
    enum SettingUpPath: CaseIterable, Sendable {
        case turnedOn
        case passwordUnlock
        case passwordChange
    }

    struct ChangeWhileSettingUp: Sendable, CustomTestStringConvertible {
        var path: SettingUpPath
        var step: SettingUpStep
        var change: BiometricEnrolment
        var invalidatedKey: EmulatedDevice.InvalidatedKey

        var testDescription: String {
            "\(path), \(step), \(change == .unavailable ? "unavailable" : "a finger"), \(invalidatedKey)"
        }

        static let finger = BiometricEnrolment.enrolled(domainState: [9, 9, 9])

        /// Plain loops, here and below: Xcode's compiler gives up on the same lists as nested maps.
        static let all: [ChangeWhileSettingUp] = {
            var all: [ChangeWhileSettingUp] = []
            for path in SettingUpPath.allCases {
                for step in SettingUpStep.allCases {
                    for change in [finger, BiometricEnrolment.unavailable] {
                        // A finger that is there when the person turns quick unlock on, with their password, is one of
                        // theirs.
                        if path == .turnedOn, step == .asking, change == finger { continue }
                        for key in EmulatedDevice.InvalidatedKey.allCases {
                            all.append(
                                ChangeWhileSettingUp(path: path, step: step, change: change, invalidatedKey: key))
                        }
                    }
                }
            }
            return all
        }()
    }

    static let changedPassword = "a different long password"

    /// Threat: as above. At every later step, as where the app is stopped there, the extension is asked to open for the
    /// new finger; afterwards the extension and then the app are. Neither opens. Where the change came before the last
    /// question, quick unlock is off, and turning it on says why it could not be.
    @Test(
        "an enrolment that changes while quick unlock is set up is never the one it opens for",
        arguments: ChangeWhileSettingUp.all)
    func enrolmentChangesWhileSettingUp(_ change: ChangeWhileSettingUp) async throws {
        let vault = TestVault(keychain: FakeKeychain(on: EmulatedDevice(invalidatedKey: change.invalidatedKey)))
        let accountID = try await vault.createAccount().accountID
        let key = KeychainItem.quickUnlockKey(accountID: accountID)
        let state = KeychainItem.quickUnlockState(accountID: accountID)
        if change.path != .turnedOn { try await vault.session.enableQuickUnlock(password: TestVault.password) }
        if change.path == .passwordUnlock { await vault.session.lock() }
        await vault.keychain.forgetChanges()

        let opened = LockedValue([String]())
        let settingUp = await SettingUp(vault, accountID: accountID) { step in
            if step == change.step { await vault.biometrics.set(change.change) }
            guard step.rawValue > change.step.rawValue else { return }
            if await Self.extensionOpens(vault) { opened.withLock { $0.append("the extension, at \(step)") } }
        }
        var refusal: (any Error)?
        do {
            switch change.path {
            case .turnedOn: try await vault.session.enableQuickUnlock(password: TestVault.password)
            case .passwordUnlock: try await vault.session.unlock(password: TestVault.password)
            case .passwordChange:
                try await vault.session.changePassword(current: TestVault.password, new: Self.changedPassword)
            }
        } catch { refusal = error }
        let last = await settingUp.end(vault)
        #expect(try #require(last).rawValue >= change.step.rawValue, "the change was never made")
        #expect(try await vault.session.state() == .unlocked)

        let decision = try await vault.session.status().quickUnlock
        let reason: QuickUnlockRefusal = change.change == .unavailable ? .biometryUnavailable : .enrolmentChanged
        let neverStored = change.step == .storingTheKey && change.change == .unavailable
        if change.step == .storingTheState {
            #expect(refusal == nil)
            #expect(decision == .requirePassword(reason))
        } else {
            #expect(!(await vault.keychain.contains(key)))
            if neverStored {
                // The device stores no such key then. A state from before stays, for the next password to start from.
                #expect(decision == (change.path == .turnedOn ? nil : .requirePassword(reason)))
            } else {
                #expect(decision == nil, "quick unlock is off")
                #expect(!(await vault.keychain.contains(state)))
                if change.step != .asking {
                    #expect(await vault.keychain.hasDeleted(key))
                    #expect(await vault.keychain.hasDeleted(state))
                }
            }
            switch change.path {
            case .turnedOn where neverStored: #expect(refusal as? KeychainError == .biometryUnavailable)
            case .turnedOn: #expect(refusal as? VaultError == .quickUnlockRefused(reason))
            case .passwordUnlock, .passwordChange: #expect(refusal == nil, "the password did what it was for")
            }
        }

        await vault.session.lock()
        await vault.biometrics.set(ChangeWhileSettingUp.finger)
        if await Self.extensionOpens(vault) { opened.withLock { $0.append("the extension, afterwards") } }
        await #expect(throws: VaultError.self) { try await vault.session.quickUnlock() }
        #expect(try await vault.session.state() == .locked)
        #expect(opened.withLock { $0 } == [])

        // The finger is there to stay, and the person says so.
        let password = change.path == .passwordChange ? Self.changedPassword : TestVault.password
        try await vault.session.unlock(password: password)
        #expect(try await vault.session.status().quickUnlock == nil)
        try await vault.session.enableQuickUnlock(password: password)
        await vault.session.lock()
        #expect(await Self.extensionOpens(vault))
        try await vault.session.quickUnlock()
    }

    /// Whether the extension, just started, opens by the biometrics that are enrolled now.
    private static func extensionOpens(_ vault: TestVault) async -> Bool {
        let session = vault.autoFillSession(overItsPorts: true)
        try? await session.quickUnlock()
        let isOpen = await session.keys != nil
        await session.lock()
        return isOpen
    }

    /// Threat: as above, while this device follows a password changed on another one: the one setting up that no
    /// unlock and no change made here leads to.
    @Test(
        "nor while another device's password change is followed",
        arguments: [SettingUpStep.storingTheKey, .askingAgain])
    func enrolmentChangesWhileAChangeIsFollowed(_ step: SettingUpStep) async throws {
        let f = try await AdversarialAccountTests.fixture()
        let b = try await f.enrolled(UUID(uuidString: "0B000000-0000-4000-8000-00000000000B")!)
        try await b.session.enableQuickUnlock(password: TestVault.password)
        try await f.a.session.changePassword(current: TestVault.password, new: Self.changedPassword)
        try await f.a.session.sync()
        try await b.session.sync()
        await b.session.lock()
        // Not by the old password: that would set quick unlock up before the change is followed.
        try await b.session.unlock(password: TestVault.password, ignoringPasswordChange: true)
        try await b.session.enableQuickUnlock(password: TestVault.password)
        let phone = try #require(await f.a.session.account?.deviceID)
        let settingUp = await SettingUp(b, accountID: f.accountID) {
            if $0 == step { await b.biometrics.set(ChangeWhileSettingUp.finger) }
        }
        try await b.session.followPasswordChange(
            by: phone, current: TestVault.password, password: Self.changedPassword)
        #expect(await settingUp.end(b) == .askingAgain)
        #expect(try await b.session.status().quickUnlock == nil)
        #expect(!(await b.keychain.contains(.quickUnlockKey(accountID: f.accountID))))
        await b.session.lock()
        #expect(await !Self.extensionOpens(b))
        await #expect(throws: VaultError.quickUnlockRefused(.notEnabled)) { try await b.session.quickUnlock() }
    }

    /// Threat: as above, and the owner's app locks (an auto-lock, the screen) while it waits for the second answer. The
    /// lock wins the vault, and must not leave the key of the new finger behind.
    @Test("a lock while the enrolment is asked again keeps no key of another one")
    func lockWhileAskingAgain() async throws {
        let (vault, kit) = try await Self.enrolled()
        let session = vault.session
        let settingUp = await SettingUp(vault, accountID: kit.accountID) { step in
            if step == .storingTheKey { await vault.biometrics.set(ChangeWhileSettingUp.finger) }
            if step == .askingAgain { await session.lock() }
        }
        await #expect(throws: VaultError.lockedDuringUnlock) { try await session.unlock(password: TestVault.password) }
        #expect(await settingUp.end(vault) == .askingAgain)
        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
        #expect(!(await vault.keychain.contains(.quickUnlockState(accountID: kit.accountID))))
    }

    /// Who takes quick unlock away, and how many deletes of its two items that is.
    enum TakenAway: CaseIterable, Sendable {
        case turnedOff
        case accountErased

        var deletes: Int { self == .turnedOff ? 3 : 2 }
    }

    /// Every order of `count` deletes among the steps, the first no earlier than step `first`: for each delete, the
    /// step right before which it is made; 4 is after the last.
    static func orders(of count: Int, from first: Int) -> [[Int]] {
        var orders: [[Int]] = [[]]
        for _ in 0..<count {
            var longer: [[Int]] = []
            for order in orders {
                for step in (order.last ?? first)...4 { longer.append(order + [step]) }
            }
            orders = longer
        }
        return orders
    }

    struct TakenAwayWhileSettingUp: Sendable, CustomTestStringConvertible {
        var how: TakenAway
        /// For each delete, the step right before which it is made; 4 is after the last.
        var deletes: [Int]
        var invalidatedKey: EmulatedDevice.InvalidatedKey

        var testDescription: String { "\(how), \(deletes), \(invalidatedKey)" }

        /// An erasure locks first. Before the keys are read for the new wrap, that ends the setting up there.
        var endsIt: Bool { how == .accountErased && deletes[0] == 0 }

        /// Every order of the deletes among the steps; where the erasure ends the setting up there is one.
        static let all: [TakenAwayWhileSettingUp] = {
            var all: [TakenAwayWhileSettingUp] = []
            for how in TakenAway.allCases {
                for deletes in orders(of: how.deletes, from: 0) {
                    for key in EmulatedDevice.InvalidatedKey.allCases {
                        let order = TakenAwayWhileSettingUp(how: how, deletes: deletes, invalidatedKey: key)
                        if !order.endsIt || deletes == [0, 0] { all.append(order) }
                    }
                }
            }
            return all
        }()
    }

    /// Threat: the person turns quick unlock off, or erases the account, because somebody else has a finger on the
    /// device (F5.3, F10.3), while the password they just gave is setting quick unlock up again. What that stores after
    /// the deletes, or between them, must bring nothing back and leave nothing behind.
    @Test(
        "quick unlock taken away while it is set up again stays off, and nothing of it is left",
        arguments: TakenAwayWhileSettingUp.all)
    func takenAwayWhileSettingUp(_ order: TakenAwayWhileSettingUp) async throws {
        let (vault, kit) = try await Self.enrolled(order.invalidatedKey)
        let session = vault.session
        let deletes = HeldDeletes()
        let settingUp = await SettingUp(vault, accountID: kit.accountID) { step in
            if step == (order.deletes[0] == 0 ? .asking : .storingTheKey) {
                await deletes.start(vault) {
                    await #expect(throws: Never.self) {
                        switch order.how {
                        case .turnedOff: try await session.disableQuickUnlock()
                        case .accountErased: try await session.deleteAccount(password: TestVault.password)
                        }
                    }
                }
            }
            await deletes.letThrough(order.deletes.filter { $0 <= step.rawValue }.count)
        }
        switch order.how {
        case .turnedOff: try await session.unlock(password: TestVault.password)
        case .accountErased:
            await #expect(throws: VaultError.self) { try await session.unlock(password: TestVault.password) }
        }
        #expect(await settingUp.end(vault) == (order.endsIt ? .asking : .storingTheState))
        #expect(await deletes.finish() == order.how.deletes, "every delete is placed")
        await vault.keychain.onDelete(nil)

        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
        #expect(!(await vault.keychain.contains(.quickUnlockState(accountID: kit.accountID))))
        #expect(try await session.status().quickUnlock == nil)
        await session.lock()
        #expect(await !Self.extensionOpens(vault))
        await #expect(throws: VaultError.self) { try await session.quickUnlock() }
        #expect(await vault.keychain.biometricPrompts == 0)
    }

    struct ErasedWhileTurnedOn: Sendable, CustomTestStringConvertible {
        /// For each of the erasure's two deletes, the step right before which it is made; 4 is after the last.
        var deletes: [Int]
        var invalidatedKey: EmulatedDevice.InvalidatedKey

        var testDescription: String { "\(deletes), \(invalidatedKey)" }

        static let all: [ErasedWhileTurnedOn] = {
            var all: [ErasedWhileTurnedOn] = []
            for deletes in orders(of: 2, from: 1) {
                for key in EmulatedDevice.InvalidatedKey.allCases {
                    all.append(ErasedWhileTurnedOn(deletes: deletes, invalidatedKey: key))
                }
            }
            return all
        }()
    }

    /// An account that syncs, so that it can be enrolled on this device again, unlocked and without quick unlock.
    private static func published(
        _ invalidatedKey: EmulatedDevice.InvalidatedKey = .keptAndRefused,
        store: any RecordStore = InMemoryRecordStore()
    ) async throws -> (TestVault, EmergencyKit) {
        let vault = TestVault(
            store: store, keychain: FakeKeychain(on: EmulatedDevice(invalidatedKey: invalidatedKey)),
            sync: SyncSettings(state: InMemorySyncStateStore(), transport: InMemorySyncTransport()))
        let kit = try await vault.createAccount()
        try await vault.session.sync()
        return (vault, kit)
    }

    private static func enrolAgain(_ vault: TestVault, _ kit: EmergencyKit) async throws {
        try await vault.session.enrol(
            password: TestVault.password, secretKey: kit.secretKey, accountID: kit.accountID)
    }

    /// Nothing of quick unlock is on the device, and nothing opens by it, for the account that is enrolled again.
    private static func expectNoQuickUnlock(_ vault: TestVault, _ kit: EmergencyKit) async throws {
        #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
        #expect(!(await vault.keychain.contains(.quickUnlockState(accountID: kit.accountID))))
        #expect(try await vault.session.status().accountID == kit.accountID, "the account was not enrolled again")
        #expect(try await vault.session.status().quickUnlock == nil)
        await vault.session.lock()
        #expect(await !extensionOpens(vault))
        await #expect(throws: VaultError.quickUnlockRefused(.notEnabled)) { try await vault.session.quickUnlock() }
        #expect(await vault.keychain.biometricPrompts == 0)
    }

    /// Threat: the account is erased from a device that changes hands (F10.3), while quick unlock is being turned on
    /// there. Its key and state must not outlive it: whoever is enrolled on the device would open the account with
    /// them once it is enrolled there again, where nobody turned quick unlock on. Every order of the erasure's deletes
    /// and the steps.
    @Test(
        "an account erased while quick unlock is turned on leaves nothing of it to the same account enrolled again",
        arguments: ErasedWhileTurnedOn.all)
    func erasedWhileTurnedOn(_ order: ErasedWhileTurnedOn) async throws {
        let (vault, kit) = try await Self.published(order.invalidatedKey)
        let session = vault.session
        let deletes = HeldDeletes()
        let settingUp = await SettingUp(vault, accountID: kit.accountID) { step in
            if step.rawValue == min(order.deletes[0], SettingUpStep.storingTheState.rawValue) {
                await deletes.start(vault) {
                    await #expect(throws: Never.self) { try await session.deleteAccount(password: TestVault.password) }
                }
            }
            await deletes.letThrough(order.deletes.filter { $0 <= step.rawValue }.count)
        }
        await #expect(throws: VaultError.noAccount) {
            try await session.enableQuickUnlock(password: TestVault.password)
        }
        #expect(await settingUp.end(vault) == .storingTheState)
        #expect(await deletes.finish() == 2, "every delete is placed")
        await vault.keychain.onDelete(nil)
        try await Self.enrolAgain(vault, kit)
        try await Self.expectNoQuickUnlock(vault, kit)
    }

    /// Threat: as above, with the same account enrolled again before turning on has ended: what is asked then must not
    /// take it for the account that quick unlock was turned on for. At the first question the erasure's lock ends it.
    @Test(
        "nor where the same account is enrolled again before turning on has ended",
        arguments: SettingUpStep.allCases, EmulatedDevice.InvalidatedKey.allCases)
    func enrolledAgainWhileTurnedOn(_ step: SettingUpStep, _ invalidatedKey: EmulatedDevice.InvalidatedKey)
        async throws
    {
        let (vault, kit) = try await Self.published(invalidatedKey)
        let settingUp = await SettingUp(vault, accountID: kit.accountID) {
            guard $0 == step else { return }
            await #expect(throws: Never.self) {
                try await vault.session.deleteAccount(password: TestVault.password)
                try await Self.enrolAgain(vault, kit)
            }
        }
        await #expect(throws: step == .asking ? VaultError.locked : .noAccount) {
            try await vault.session.enableQuickUnlock(password: TestVault.password)
        }
        #expect(await settingUp.end(vault) == (step == .asking ? .asking : .storingTheState))
        try await Self.expectNoQuickUnlock(vault, kit)
    }

    /// Threat: as above, with the erasure under way but nothing of it done when turning on ends: that ends as asked,
    /// and the erasure takes what it stored.
    @Test("an erasure that began before quick unlock was on takes it away after")
    func erasedOnceTurnedOn() async throws {
        let store = CommitHookRecordStore()
        let (vault, kit) = try await Self.published(store: store)
        let session = vault.session
        let (begun, hasBegun) = AsyncStream<Void>.makeStream()
        let (goesOn, goOn) = AsyncStream<Void>.makeStream()
        await store.beforeErasing {
            hasBegun.finish()
            for await _ in goesOn {}
        }
        let erasure = LockedValue<Task<Void, any Error>?>(nil)
        let settingUp = await SettingUp(vault, accountID: kit.accountID) {
            guard $0 == .storingTheKey else { return }
            erasure.withLock { $0 = Task { try await session.deleteAccount(password: TestVault.password) } }
            for await _ in begun {}
        }
        try await session.enableQuickUnlock(password: TestVault.password)
        #expect(await settingUp.end(vault) == .storingTheState)
        #expect(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID)))
        #expect(await vault.keychain.contains(.quickUnlockState(accountID: kit.accountID)))
        goOn.finish()
        try await #require(erasure.withLock { $0 }).value
        try await Self.enrolAgain(vault, kit)
        try await Self.expectNoQuickUnlock(vault, kit)
    }

    /// Threat: as above, where the key alone goes after it was stored: the device took it, or a quick unlock that was
    /// refused meanwhile destroyed it and left the state. Nothing says so until it is used (to look would prompt), and
    /// then nothing opens and quick unlock is off.
    @Test("a new key that goes before its state is stored opens nothing, and the next use turns quick unlock off")
    func keyGoneBeforeItsState() async throws {
        let (vault, kit) = try await Self.enrolled()
        let settingUp = await SettingUp(vault, accountID: kit.accountID) {
            if $0 == .storingTheState { await vault.keychain.delete(.quickUnlockKey(accountID: kit.accountID)) }
        }
        try await vault.session.unlock(password: TestVault.password)
        #expect(await settingUp.end(vault) == .storingTheState)
        await vault.session.lock()
        #expect(await !Self.extensionOpens(vault))
        await #expect(throws: VaultError.quickUnlockRefused(.enrolmentChanged)) {
            try await vault.session.quickUnlock()
        }
        #expect(!(await vault.keychain.contains(.quickUnlockState(accountID: kit.accountID))))
    }

    /// Threat: an enrolment the system does not name (a Mac whose domain state is missing). Recorded as empty bytes and
    /// compared with empty bytes, a finger added is no change at all. The state is what a build before this one
    /// recorded there, with its key.
    @Test(
        "an enrolment without a name is never the one quick unlock was set up under",
        arguments: [BiometricEnrolment.unavailable, .enrolled(domainState: [])], EmulatedDevice.InvalidatedKey.allCases)
    func enrolmentWithoutAName(_ answer: BiometricEnrolment, _ invalidatedKey: EmulatedDevice.InvalidatedKey)
        async throws
    {
        for usesThePassword in [false, true] {
            let (vault, kit) = try await Self.enrolled(invalidatedKey)
            let item = KeychainItem.quickUnlockState(accountID: kit.accountID)
            let bytes = try #require(await vault.keychain.raw(item))
            var state = try #require(QuickUnlockState(stored: SecureBytes(copying: bytes)))
            state.biometricDomainState = Data()
            await vault.keychain.overwrite(item, with: try state.encoded())
            await vault.biometrics.set(answer)

            if usesThePassword {
                try await vault.session.unlock(password: TestVault.password)
                #expect(try await vault.session.status().quickUnlock == nil)
                #expect(!(await vault.keychain.contains(item)))
            } else {
                await #expect(throws: VaultError.quickUnlockRefused(.biometryUnavailable)) {
                    try await vault.session.quickUnlock()
                }
            }
            #expect(!(await vault.keychain.contains(.quickUnlockKey(accountID: kit.accountID))))
            #expect(await vault.keychain.biometricPrompts == 0)
            guard usesThePassword else { continue }
            await vault.keychain.forgetChanges()
            await #expect(throws: VaultError.quickUnlockRefused(.biometryUnavailable)) {
                try await vault.session.enableQuickUnlock(password: TestVault.password)
            }
            #expect(await vault.keychain.changes == [])
        }
    }
}
