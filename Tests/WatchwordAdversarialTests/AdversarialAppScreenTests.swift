import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordPresentation

/// The unlock screen over an open vault (review finding Z281), looked for at every step of the store and the Keychain.
extension AdversarialAccountScreenTests {
    /// A way to what the app shows of the vault.
    enum WayIn: CaseIterable, Sendable { case typed, secretKey, biometrics, window, creation }

    /// Every `count`th step from the `part`th on: the parts of a sweep run beside each other and make up all of it.
    struct Part: Sendable, CustomTestStringConvertible {
        static let count = 2
        let way: WayIn
        var confirmed = false
        var meanwhile = SteppedApp.Meanwhile.lock
        let part: Int
        var testDescription: String {
            "\(way), kit confirmed: \(confirmed), \(meanwhile), part \(part + 1) of \(Self.count)"
        }

        func steps(of total: Int) -> StrideThrough<Int> { stride(from: part + 1, through: total, by: Self.count) }

        /// A new account's kit is not confirmed yet.
        static let failing = WayIn.allCases.flatMap { way in
            (way == .creation ? [false] : [false, true]).flatMap { confirmed in
                (0..<count).map { Part(way: way, confirmed: confirmed, part: $0) }
            }
        }
        static let overtaken = WayIn.allCases.flatMap { way in
            SteppedApp.Meanwhile.allCases.flatMap { meanwhile in
                (0..<count).map { Part(way: way, meanwhile: meanwhile, part: $0) }
            }
        }
    }

    /// Threat: A3, whoever holds the device next. The vault opens and one read or write after that fails, so the app says
    /// that something went wrong and shows the unlock screen. If the vault were still open behind it, the session would
    /// look at nothing typed there: any password would open the list, and after a password unlock whose Emergency Kit
    /// is not confirmed, any password or none would show the Secret Key.
    @Test(
        "a failure at any step of a way in leaves the vault shown, or locked behind a screen that checks what it is given",
        arguments: Part.failing)
    func everyStepFailing(part: Part) async throws {
        let way = part.way
        let device = try await SteppedDevice(way, confirmed: part.confirmed)
        let dry = try await device.app()
        let steps = await dry.counting(.fail) { await dry.go() }
        #expect(steps > 1 && dry.isShown, "\(steps) steps, \(dry.screens.phase)")
        var unshown = 0
        for step in part.steps(of: steps) {
            let app = try await device.app()
            await app.steps.arm(step, .fail)
            await app.go()
            let failed = await app.steps.disarm()
            let place: Comment = "\(way), step \(step) of \(steps): \(failed)"
            if app.isShown { continue }
            unshown += 1
            #expect(app.error != nil, place)
            guard try await app.vault.session.state() != .noAccount else {
                #expect(app.screens.phase == .onboarding, place)
                continue
            }
            #expect(app.screens.phase == .locked, place)
            #expect(await app.vault.session.keys == nil, place)

            await app.unlock("not the password at all")
            #expect(app.screens.phase == .locked && app.error != nil, place)
            #expect(await app.vault.session.keys == nil, place)
            let prompts = await app.vault.keychain.biometricPrompts
            await app.quickUnlock()
            if app.isShown {
                #expect(await app.vault.keychain.biometricPrompts == prompts + 1, place)
                #expect(app.screens.phase == .unlocked, "the kit without the password, \(place)")
            } else {
                await app.unlock(TestVault.password)
            }
            #expect(app.isShown, "\(app.error ?? ""), \(place)")
        }
        #expect(part.part > 0 || unshown > 0, "no failure mattered")
    }

    /// Threat: A3 again, and the person's own haste: locks, other unlocks and other windows between any two steps. When
    /// all has ended the app shows an open vault, or the unlock screen over a locked one, and nothing else.
    @Test(
        "whatever happens at any step of a way in, the unlock screen ends over a locked vault and the rest over an open one",
        arguments: Part.overtaken)
    func everyStepOvertaken(part: Part) async throws {
        let (way, meanwhile) = (part.way, part.meanwhile)
        let device = try await SteppedDevice(way, confirmed: false)
        let dry = try await device.app()
        let steps = await dry.counting(.run {}) { await dry.go() }
        #expect(steps > 1 && dry.isShown, "\(steps) steps, \(dry.screens.phase)")
        for step in part.steps(of: steps) {
            let app = try await device.app()
            await app.steps.arm(step, .run { @MainActor in await app.happen(meanwhile) })
            await app.go()
            let at = await app.steps.disarm()
            await app.settled()
            let isOpen = await app.vault.session.keys != nil
            let place: Comment = "\(way), \(meanwhile) at step \(step) of \(steps): \(at), \(app.screens.phase)"
            #expect(isOpen == app.isShown, place)
            #expect(app.isShown || app.screens.phase == .locked, place)
            #expect(app.isShown || (app.screens.items.isEmpty && app.screens.vaults.isEmpty), place)
        }
    }

    /// Threat: A3 with a vault open behind the unlock screen all the same, by some way in that the rule above has missed.
    /// What is typed, or a biometrics press, shows nothing, closes it, and is checked the next time.
    @Test(
        "an unlock told that the vault is open shows nothing, and locks one that nobody shows",
        arguments: [false, true])
    func foundOpen(byBiometrics: Bool) async throws {
        let app = try await SteppedDevice(.typed, confirmed: false).app()
        try await app.vault.session.unlock(password: TestVault.password)
        #expect(app.screens.phase == .locked)
        if byBiometrics { await app.quickUnlock() } else { await app.unlock("not the password at all") }
        #expect(app.screens.phase == .locked && app.screens.vaults.isEmpty)
        #expect(app.error == ErrorWording.message(for: VaultError.lockedDuringUnlock))
        #expect(app.unlocking.password.isEmpty)
        #expect(await app.vault.session.keys == nil)
        #expect(await app.vault.keychain.biometricPrompts == 0)

        await app.unlock("not the password at all")
        #expect(app.screens.phase == .locked)
        await app.quickUnlock()
        #expect(await app.vault.keychain.biometricPrompts == 1)
        #expect(app.screens.phase == .unlocked, "not the kit: no password was typed")
    }
}

/// One device, on which the app is started again and again just before `way`: locked at the unlock screen, or with a
/// window about to open on an open vault. For `creation` each start is on a new device without an account.
@MainActor
final class SteppedDevice {
    private let way: AdversarialAccountScreenTests.WayIn
    private let steps = Steps()
    private let vault: TestVault
    private var kit: EmergencyKit?

    init(_ way: AdversarialAccountScreenTests.WayIn, confirmed: Bool) async throws {
        self.way = way
        vault = TestVault(store: SteppedStore(steps), autoLock: AutoLockSettings(idleTimeout: 300))
        guard way != .creation else { return }
        kit = try await vault.createAccount()
        if confirmed { try await vault.session.confirmEmergencyKitSaved() }
    }

    func app() async throws -> SteppedApp {
        guard let kit else {
            let steps = Steps()
            let new = TestVault(store: SteppedStore(steps), autoLock: AutoLockSettings(idleTimeout: 300))
            await steps.watch(new.keychain)
            let app = await SteppedApp(new, steps, way, secretKey: "")
            await app.start()
            return app
        }
        await steps.watch(vault.keychain)
        let again = TestVault(
            store: vault.store, keychain: vault.keychain, biometrics: vault.biometrics, clock: vault.clock, seed: 11,
            deviceKeys: vault.deviceKeys, autoLock: AutoLockSettings(idleTimeout: 300))
        let app = await SteppedApp(again, steps, way, secretKey: way == .secretKey ? kit.secretKey : "")
        // A failure before this can have cost the device its enrolment.
        if try await again.session.status().quickUnlock != .allowed {
            try await again.session.unlock(password: TestVault.password, secretKey: kit.secretKey)
            try await again.session.enableQuickUnlock(password: TestVault.password)
            await again.session.lock()
        }
        if way == .window {
            try await again.session.unlock(password: TestVault.password)
            return app
        }
        await app.start()
        if way == .secretKey {
            await vault.keychain.delete(.secretKey(accountID: kit.accountID))
            await app.unlock(TestVault.password)
            #expect(app.unlocking.needsSecretKey)
        }
        return app
    }
}

/// The app's calls as `AppModel` makes them, over a store and a Keychain in which every step can be stopped at.
@MainActor
final class SteppedApp {
    enum Meanwhile: CaseIterable, Sendable {
        case lock, lockAndUnlock, window, lockAndWindow
    }

    let vault: TestVault
    let steps: Steps
    let screens: AppScreenModel
    let unlocking: UnlockModel
    private(set) var error: String?
    private let locks: LockSignal
    private let way: AdversarialAccountScreenTests.WayIn
    private let secretKey: String
    private var heard: [Task<Void, Never>] = []

    fileprivate init(
        _ vault: TestVault, _ steps: Steps, _ way: AdversarialAccountScreenTests.WayIn, secretKey: String
    ) async {
        self.vault = vault
        self.steps = steps
        self.way = way
        self.secretKey = secretKey
        let locks = await LockSignal.watching(vault.session)
        self.locks = locks
        screens = AppScreenModel(session: vault.session, locks: locks)
        unlocking = UnlockModel(context: ScreenContext(session: vault.session, locks: locks), privacy: ScreenPrivacy())
    }

    var isShown: Bool {
        switch screens.phase {
        case .emergencyKit, .unlocked: true
        default: false
        }
    }

    func go() async {
        switch way {
        case .typed, .secretKey: await unlock(TestVault.password)
        case .biometrics: await quickUnlock()
        case .window: await start()
        case .creation:
            await perform {
                try await self.screens.createAccount(
                    password: TestVault.password, confirmation: TestVault.password)
            }
        }
    }

    /// How many steps `body` takes, for an event of this kind.
    func counting(_ event: Steps.Event, _ body: () async -> Void) async -> Int {
        await steps.arm(.max, event)
        await body()
        _ = await steps.disarm()
        return await steps.count
    }

    func start() async {
        do { try await screens.start() } catch { await show(error) }
    }

    func unlock(_ password: String) async {
        await perform {
            try await self.screens.open {
                self.unlocking.password = password
                self.unlocking.secretKey = self.secretKey
                if try await self.unlocking.unlock() { return true }
                self.error = self.unlocking.errorMessage
                return false
            }
        }
    }

    func quickUnlock() async {
        await perform {
            try await self.screens.open {
                try await self.vault.session.quickUnlock()
                return true
            }
        }
    }

    func happen(_ meanwhile: Meanwhile) async {
        switch meanwhile {
        case .lock: await sleep()
        case .lockAndUnlock:
            await sleep()
            await quickUnlock()
        case .window: await start()
        case .lockAndWindow:
            await sleep()
            await start()
        }
    }

    /// Once nothing of the app's is under way.
    func settled() async {
        while let task = heard.popLast() { await task.value }
        locks.stop()
    }

    private func sleep() async {
        if await vault.session.handle(.systemSleep) != nil { didLock() }
    }

    private func didLock() {
        locks.fire()
        heard.append(screens.locked())
    }

    private func perform(_ body: () async throws -> Void) async {
        error = nil
        do { try await body() } catch { await show(error) }
    }

    private func show(_ error: any Error) async {
        if case VaultError.locked = error {
            await ScreenContext(session: vault.session, didLock: { _ in self.didLock() }).foundLocked()
        }
        self.error = ErrorWording.message(for: error)
    }
}

/// Counts every call to the store and the Keychain, and does something at one of them.
actor Steps {
    enum Event: Sendable {
        case fail
        case run(@Sendable () async -> Void)
    }
    struct Failure: Error {}

    private(set) var count = 0
    private var armed: (at: Int, event: Event)?
    private var name = ""

    func arm(_ at: Int, _ event: Event) {
        count = 0
        name = ""
        armed = (at, event)
    }

    /// Stops counting, and names the step at which it happened.
    func disarm() -> String {
        armed = nil
        return name
    }

    /// Whether this step is to fail. A read that has been answered can no longer.
    func step(_ what: String, answered: Bool = false) async -> Bool {
        guard let armed else { return false }
        if answered, case .fail = armed.event { return false }
        count += 1
        guard count == armed.at else { return false }
        name = what
        guard case .run(let action) = armed.event else { return true }
        // What happens meanwhile takes steps too, which are not counted.
        self.armed = nil
        await action()
        return false
    }

    /// The Keychain's hooks cannot fail a call themselves: they have it refuse the item, this once.
    func watch(_ keychain: FakeKeychain) async {
        await keychain.onRead { [unowned self] item in
            await keychain.refuseWhileLocked(await self.step("read \(item.kindName)") ? [item] : [])
        }
        await keychain.onStore { [unowned self] item in
            await keychain.refuseStores(of: await self.step("store \(item.kindName)") ? [item] : [])
        }
    }
}

extension KeychainItem {
    fileprivate var kindName: String { String("\(self)".prefix { $0 != "(" }) }
}

/// A store whose every call is a step, before it is made and, for a read, again once it has its answer.
private actor SteppedStore: RecordStore {
    private let base = InMemoryRecordStore()
    private let steps: Steps

    init(_ steps: Steps) { self.steps = steps }

    private func step(_ what: String) async throws {
        if await steps.step(what) { throw RecordStoreError.malformedRow(what) }
    }

    func loadAccount() async throws -> AccountRecord? {
        try await step("account")
        let account = await base.loadAccount()
        _ = await steps.step("account read", answered: true)
        return account
    }
    func record(_ key: RecordKey) async throws -> StoredRecord? {
        try await step("record \(key.kind)")
        return await base.record(key)
    }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        try await step("records \(kind)")
        let records = await base.records(in: vaultID, kind: kind)
        _ = await steps.step("records \(kind) read", answered: true)
        return records
    }
    func commit(_ change: StoreChange) async throws {
        try await step("commit")
        try await base.commit(change)
    }
    func eraseAll() async throws { await base.eraseAll() }
}
