import Foundation
import Testing
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// Threat: A3 picks the device up just after its owner typed the password, or held up a face, and put it down. An event
/// that would have locked an open vault must not be lost because the vault was not open yet: the unlock would finish
/// behind the locked screen, and whoever comes next finds the vault open (docs/02-architecture.md §10, "Lock wins").
/// In the suite "unlock and quick unlock".
extension AdversarialUnlockTests {
    /// What happens to the device or the app, with the clock moved on before each event.
    struct Happening: Sendable, CustomTestStringConvertible {
        var name: String
        var events: [(after: TimeInterval, event: AutoLockEvent)]
        var settings = AutoLockSettings(idleTimeout: 300)
        /// Why it locks an unlock under way, or `nil` where it must not.
        var reason: LockReason?
        var testDescription: String { name }

        static let grace = AutoLockSettings(idleTimeout: 3600, backgroundGracePeriod: 30)

        static let locking = [
            Happening(name: "the device sleeps", events: [(0, .systemSleep)], reason: .systemSleep),
            Happening(name: "the app is left", events: [(0, .enteredBackground)], reason: .backgrounded),
            Happening(
                name: "the app is left for longer than its grace",
                events: [(0, .enteredBackground), (31, .enteringForeground)], settings: grace, reason: .backgrounded),
        ]
        static let harmless = [
            // The biometric prompt makes the app inactive and active again; nobody touches the app while it is up.
            Happening(name: "the app is active again", events: [(301, .enteringForeground)]),
            Happening(name: "the idle timeout passes", events: [(301, .tick)]),
            Happening(
                name: "the app is left for less than its grace",
                events: [(0, .enteredBackground), (29, .enteringForeground)], settings: grace),
            Happening(
                name: "the device sleeps, where that does not lock", events: [(0, .systemSleep)],
                settings: AutoLockSettings(idleTimeout: 300, lockOnSleep: false)),
        ]

        /// Makes it happen, and returns the last answer of the session.
        func happen(to vault: TestVault) async -> LockReason? {
            var reason: LockReason?
            for (after, event) in events {
                await vault.clock.advance(by: after)
                reason = await vault.session.handle(event)
            }
            return reason
        }
    }

    enum Way: CaseIterable, Sendable { case password, kit, biometrics }

    /// A locked vault with quick unlock on, and the call that opens it. For the kit the device has no Secret Key.
    static func locked(
        _ way: Way, settings: AutoLockSettings
    ) async throws -> (vault: TestVault, open: @Sendable () async throws -> Void) {
        let vault = TestVault(autoLock: settings)
        let kit = try await vault.createAccount()
        try await vault.session.enableQuickUnlock(password: TestVault.password)
        await vault.session.lock()
        let session = vault.session
        switch way {
        case .password: return (vault, { try await session.unlock(password: TestVault.password) })
        case .kit:
            await vault.keychain.delete(.secretKey(accountID: kit.accountID))
            return (vault, { try await session.unlock(password: TestVault.password, secretKey: kit.setupCode) })
        case .biometrics: return (vault, { try await session.quickUnlock() })
        }
    }

    /// Runs `open` and lets `happening` happen in the middle of it: while the system's prompt is up, while the Keychain
    /// is asked for the Secret Key, or while the kit's key is saved to it, after the derivation.
    static func happen(
        _ happening: Happening, during way: Way, in vault: TestVault,
        _ open: @escaping @Sendable () async throws -> Void
    ) async throws -> (reason: LockReason?, result: Result<Void, any Error>) {
        let answer = Answer()
        let hook: @Sendable (KeychainItem) async -> Void = { item in
            switch (way, item) {
            case (.password, .secretKey), (.kit, .secretKey), (.biometrics, .quickUnlockKey): break
            default: return
            }
            guard await !answer.isSet else { return }
            await answer.set(await happening.happen(to: vault))
        }
        if way == .kit { await vault.keychain.onStore(hook) } else { await vault.keychain.onRead(hook) }
        let result: Result<Void, any Error>
        do { result = .success(try await open()) } catch { result = .failure(error) }
        await vault.keychain.onRead(nil)
        await vault.keychain.onStore(nil)
        try #require(await answer.isSet, "nothing happened during the unlock")
        return (await answer.reason, result)
    }

    actor Answer {
        private(set) var reason: LockReason?
        private(set) var isSet = false
        func set(_ reason: LockReason?) { (self.reason, isSet) = (reason, true) }
    }

    @Test(
        "what would lock an open vault locks one that is being opened, and the unlock says so",
        arguments: Way.allCases, Happening.locking)
    func eventDuringUnlock(way: Way, happening: Happening) async throws {
        let (vault, open) = try await Self.locked(way, settings: happening.settings)
        let (reason, result) = try await Self.happen(happening, during: way, in: vault, open)
        #expect(reason == happening.reason)
        #expect(throws: VaultError.lockedDuringUnlock) { try result.get() }
        #expect(try await vault.session.state() == .locked)
        #expect(await vault.session.keys == nil)
        // Nothing is left of it: coming back and trying again opens the vault, which stays open.
        #expect(await vault.session.handle(.enteringForeground) == nil)
        try await open()
        #expect(await vault.session.handle(.enteringForeground) == nil)
        #expect(try await vault.session.state() == .unlocked)
    }

    /// The derivation is the long part, and it runs off the actor: the event is heard during it, not after it. One test
    /// and one hold at a time, since each holds a thread of the pool the event needs.
    @Test("an event while the password's key is derived locks at once, before the derivation ends")
    func eventDuringDerivation() async throws {
        for way in [Way.password, .kit] {
            for happening in Happening.locking {
                let (vault, open) = try await Self.locked(way, settings: happening.settings)
                let (reached, reaching) = AsyncStream.makeStream(of: Void.self)
                let release = DispatchSemaphore(value: 0)
                let released = Flag()
                await vault.session.setAwayWorkHook { step in
                    guard step == .unlockDerivation else { return }
                    reaching.yield()
                    // Bounded, so that a derivation back on the actor fails here instead of hanging.
                    if release.wait(timeout: .now() + 60) == .success { released.set() }
                }
                let work = Task { try await open() }
                var iterator = reached.makeAsyncIterator()
                _ = await iterator.next()
                #expect(await happening.happen(to: vault) == happening.reason)
                release.signal()
                await #expect(throws: VaultError.lockedDuringUnlock) { try await work.value }
                try #require(released.isSet, "the event was heard only after the derivation had given up waiting")
                #expect(try await vault.session.state() == .locked)
                #expect(await vault.session.keys == nil)
                await vault.session.setAwayWorkHook(nil)
                try await open()
            }
        }
    }

    /// The other half of the rule. The system's own prompt makes the app inactive: were that, the return from it, or the
    /// time it took to end the unlock it belongs to, nobody could unlock with biometrics.
    @Test(
        "the prompt, the time an unlock takes and a short absence do not end it",
        arguments: Way.allCases, Happening.harmless)
    func harmlessDuringUnlock(way: Way, happening: Happening) async throws {
        let (vault, open) = try await Self.locked(way, settings: happening.settings)
        let (reason, result) = try await Self.happen(happening, during: way, in: vault, open)
        #expect(reason == nil)
        try result.get()
        // The app is active once the prompt has gone, and idle since the unlock, not since before the prompt.
        #expect(await vault.session.handle(.enteringForeground) == nil)
        #expect(try await vault.session.state() == .unlocked)
    }

    /// The app left within its grace while the unlock ran is still in the background when the vault opens.
    @Test("an app left during an unlock and brought back after its grace is locked then", arguments: Way.allCases)
    func leftDuringUnlock(way: Way) async throws {
        let (vault, open) = try await Self.locked(way, settings: Happening.grace)
        let leaving = Happening(name: "left", events: [(0, .enteredBackground)], settings: Happening.grace)
        let (reason, result) = try await Self.happen(leaving, during: way, in: vault, open)
        #expect(reason == nil)
        try result.get()
        await vault.clock.advance(by: 31)
        #expect(await vault.session.handle(.enteringForeground) == .backgrounded)
        #expect(await vault.session.keys == nil)
    }

    /// An unlock is not over when the keys are there: it still writes to the Keychain and reads the account's objects.
    @Test("an event after the keys were installed ends the unlock in a lock too", arguments: Way.allCases)
    func eventAfterTheKeys(way: Way) async throws {
        let (vault, open) = try await Self.locked(way, settings: AutoLockSettings(idleTimeout: 300))
        let accountID = try #require(await vault.session.account?.accountID)
        let answer = Answer()
        await vault.keychain.onStore { item in
            guard item == .accountSigningKey(accountID: accountID), await vault.session.keys != nil else { return }
            await answer.set(await vault.session.handle(.systemSleep))
        }
        await #expect(throws: VaultError.lockedDuringUnlock) { try await open() }
        #expect(await answer.reason == .systemSleep)
        #expect(await vault.session.keys == nil)
    }

    /// The extension is told the same: its unlock writes nothing after the keys are there, and still reads which vaults
    /// are shared. It must not hear that the vault is open and find it locked at the next request.
    @Test("an event after the extension's keys were installed ends its unlock in a lock", arguments: [false, true])
    func eventAfterTheExtensionsKeys(byBiometrics: Bool) async throws {
        let store = ReadHookStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        try await vault.session.enableQuickUnlock(password: TestVault.password)
        await vault.session.lock()
        let session = vault.autoFillSession(store: store)
        let answer = Answer()
        await store.onDirectoryRead {
            guard await session.keys != nil else { return }
            await answer.set(await session.handle(.systemSleep))
        }
        await #expect(throws: VaultError.lockedDuringUnlock) {
            if byBiometrics {
                try await session.quickUnlock()
            } else {
                try await session.unlock(password: TestVault.password)
            }
        }
        #expect(await answer.reason == .systemSleep)
        #expect(await session.keys == nil)
    }

    /// The kit's setup code names an account, which is read before anything is derived: a lock during that read counts.
    @Test("the unlock with the kit begins before its first read")
    func eventDuringTheFirstRead() async throws {
        let store = ReadHookStore()
        let first = TestVault(store: store)
        let kit = try await first.createAccount()
        await first.session.lock()
        let vault = TestVault(store: store, keychain: first.keychain, clock: first.clock)
        let answer = Answer()
        await store.onNextAccountRead { await answer.set(await vault.session.handle(.systemSleep)) }
        await #expect(throws: VaultError.lockedDuringUnlock) {
            try await vault.session.unlock(password: TestVault.password, secretKey: kit.setupCode)
        }
        #expect(await answer.reason == .systemSleep)
        #expect(await vault.session.keys == nil)
    }

    /// Creating the account and enrolling a device open the vault too. The account is there afterwards, locked, and its
    /// Emergency Kit is still shown at the first unlock.
    @Test(
        "an event while the account is made, or a device enrolled, leaves it made and locked",
        arguments: [false, true])
    func eventDuringCreation(afterTheKeys: Bool) async throws {
        /// The Secret Key is saved before the keys are installed, the signing key's copy after.
        @Sendable func isTheMoment(_ item: KeychainItem) -> Bool {
            switch item {
            case .secretKey: return !afterTheKeys
            case .accountSigningKey: return afterTheKeys
            default: return false
            }
        }
        let transport = InMemorySyncTransport()
        let first = TestVault(sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        await first.keychain.onStore { item in
            if isTheMoment(item) { _ = await first.session.handle(.enteredBackground) }
        }
        await #expect(throws: VaultError.lockedDuringUnlock) { try await first.createAccount() }
        await first.keychain.onStore(nil)
        #expect(try await first.session.state() == .locked)
        try await first.session.unlock(password: TestVault.password)
        let kit = try await first.session.unconfirmedEmergencyKit()
        try await first.session.sync()

        let second = TestVault(
            sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport), seed: 8)
        await second.keychain.onStore { item in
            if isTheMoment(item) { _ = await second.session.handle(.systemSleep) }
        }
        await #expect(throws: VaultError.lockedDuringUnlock) {
            try await second.session.enrol(password: TestVault.password, secretKey: kit.setupCode)
        }
        #expect(try await second.session.state() == .locked)
        await second.keychain.onStore(nil)
        try await second.session.unlock(password: TestVault.password)
    }

    /// A person who left before the prompt was up has shown nobody a face: no prompt comes up over what they left the app
    /// for, and it costs them no attempt. A lock in the few milliseconds in which the attempt is being counted costs that
    /// one, since a count is never taken back but by the keyset opening (Z7): another attempt may have counted meanwhile.
    @Test(
        "a lock before the prompt is up shows none, and counts nothing unless it was being counted",
        arguments: [false, true])
    func lockBeforeThePrompt(whileCounting: Bool) async throws {
        let (vault, open) = try await Self.locked(.biometrics, settings: AutoLockSettings(idleTimeout: 300))
        let session = vault.session
        await vault.keychain.forgetChanges()
        for _ in 0..<(whileCounting ? 2 : 4) {
            let answer = Answer()
            if whileCounting {
                await vault.keychain.onStore { item in
                    guard case .quickUnlockState = item, await !answer.isSet else { return }
                    await answer.set(await session.handle(.systemSleep))
                }
            } else {
                await vault.biometrics.onNextEnrolment { await answer.set(await session.handle(.systemSleep)) }
            }
            await #expect(throws: VaultError.lockedDuringUnlock) { try await open() }
            #expect(await answer.reason == .systemSleep)
        }
        await vault.keychain.onStore(nil)
        #expect(await vault.keychain.biometricPrompts == 0)
        #expect(
            await vault.keychain.changes.count == (whileCounting ? 2 : 0), "a count was written twice, or for nothing")
        // Three failures end quick unlock: with two locks counted, one refused prompt does.
        await vault.keychain.script(.cancel)
        await #expect(throws: KeychainError.userCancelled) { try await open() }
        #expect(await vault.keychain.biometricPrompts == 1)
        #expect(try await (session.status().quickUnlock == .allowed) == !whileCounting)
    }

    /// Two unlocks at once (the button beside the password's, or two windows): one opens the vault, and the other must
    /// not say that it locked. Only where a lock did come between is that the answer, whatever is open by now.
    @Test(
        "an unlock that another one beat says that the vault is open, and one that a lock ended says so",
        arguments: Way.allCases, [false, true])
    func beatenByAnotherUnlock(way: Way, lockedBetween: Bool) async throws {
        let (vault, open) = try await Self.locked(way, settings: AutoLockSettings(idleTimeout: 300))
        let session = vault.session
        let other = Answer()
        let hook: @Sendable (KeychainItem) async -> Void = { item in
            switch (way, item) {
            case (.password, .secretKey), (.kit, .secretKey), (.biometrics, .quickUnlockKey): break
            default: return
            }
            guard await !other.isSet else { return }
            await other.set(nil)
            if lockedBetween { await session.lock() }
            try? await open()
        }
        if way == .kit { await vault.keychain.onStore(hook) } else { await vault.keychain.onRead(hook) }
        await #expect(throws: lockedBetween ? VaultError.lockedDuringUnlock : .alreadyUnlocked) { try await open() }
        #expect(await other.isSet)
        #expect(try await session.state() == .unlocked)
        #expect(await session.keys?.keyset.isZeroised == false)
    }

    /// Threat: A3 with the device's memory later. The keys an opening made and may not install are in no session, so no
    /// later lock would zeroise them.
    @Test("keys that come too late to be installed are zeroised", arguments: [false, true])
    func keysNotInstalledAreZeroised(locked: Bool) async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let session = vault.session
        let late = try #require(await session.keys)
        let epoch = await session.lockCount
        #expect(!late.keyset.isZeroised)
        await #expect(throws: locked ? VaultError.lockedDuringUnlock : .alreadyUnlocked) {
            try await session.requireStillOpening(since: locked ? epoch &- 1 : epoch, discarding: late)
        }
        #expect(late.keyset.isZeroised && late.accountUnlockKey.isZeroised)
    }

    /// With no unlock under way a locked vault has nothing to lock, and what happened before one began is not its
    /// business: a window closed before it (macOS) must not lock the vault opened in another.
    @Test("an event before an unlock begins does not end it")
    func eventBeforeUnlock() async throws {
        let (vault, open) = try await Self.locked(.password, settings: Happening.grace)
        #expect(await vault.session.handle(.systemSleep) == nil)
        #expect(await vault.session.handle(.enteredBackground) == nil)
        await vault.clock.advance(by: 60)
        // One that failed while the app was away leaves nothing behind either.
        let failing = Happening(name: "left", events: [(0, .enteredBackground)], settings: Happening.grace)
        let failed = try await Self.happen(failing, during: .password, in: vault) {
            try await vault.session.unlock(password: "not the password at all")
        }
        #expect(throws: (any Error).self) { try failed.result.get() }
        await vault.clock.advance(by: 60)
        try await open()
        #expect(await vault.session.handle(.enteringForeground) == nil)
        #expect(try await vault.session.state() == .unlocked)
    }
}

/// Runs a hook at the next read of the account row, or at every read of the account's vault directory.
private actor ReadHookStore: RecordStore {
    private let base = InMemoryRecordStore()
    private var hook: (@Sendable () async -> Void)?
    private var directoryHook: (@Sendable () async -> Void)?

    func onDirectoryRead(_ hook: @escaping @Sendable () async -> Void) { directoryHook = hook }
    func onNextAccountRead(_ hook: @escaping @Sendable () async -> Void) { self.hook = hook }

    func loadAccount() async throws -> AccountRecord? {
        if let hook {
            self.hook = nil
            await hook()
        }
        return await base.loadAccount()
    }
    func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        if kind == .vaultDirectory, let directoryHook { await directoryHook() }
        return await base.records(in: vaultID, kind: kind)
    }
    func commit(_ change: StoreChange) async throws { try await base.commit(change) }
    func eraseAll() async throws { await base.eraseAll() }
}
