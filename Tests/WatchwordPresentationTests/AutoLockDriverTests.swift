import Foundation
import SecureMemory
import Testing
import WatchwordKit
import WatchwordTestSupport

@testable import WatchwordPresentation

/// Auto-lock while the app runs (PRD F5.5; docs/02-architecture.md §10), on a clock and a sleep of the test's own.
@Suite("Screen models: auto-lock")
@MainActor
struct AutoLockDriverTests {
    static let idleTimeout: TimeInterval = 5 * 60

    /// An open vault and its driver.
    @MainActor
    final class Setting {
        let vault = TestVault()
        let sleep = SteppedSleep()
        let unlocking: UnlockModel
        private(set) var reasons: [LockReason] = []
        private(set) var driver: AutoLockDriver?

        init() async throws {
            unlocking = UnlockModel(context: ScreenContext(session: vault.session), privacy: ScreenPrivacy())
            try await vault.createAccount()
            #expect(vault.session.autoLockSettings.idleTimeout == AutoLockDriverTests.idleTimeout)
            driver = AutoLockDriver(
                session: vault.session, unlocking: unlocking, didLock: { [weak self] in self?.reasons.append($0) },
                sleep: { [sleep] in try await sleep.sleep($0) })
        }

        var isOpen: Bool { get async { await vault.session.lockStanding.isOpen } }

        func release() { driver = nil }

        /// Whether the checks that `start` began have ended.
        private var ended = false

        func start() {
            driver?.start()
            let checks = driver?.checks
            Task {
                await checks?.value
                ended = true
            }
        }

        /// Lets the next check be made, and returns once it is over: the loop sleeps again. Throws if it does not.
        func check() async throws {
            _ = try await sleep.next(unless: { self.ended })
            await sleep.wake()
            _ = try await sleep.next(unless: { self.ended })
        }
    }

    @Test("asked every 15 seconds, the vault locks at the first check past the idle timeout, and says why once")
    func idle() async throws {
        let s = try await Setting()
        s.start()
        for _ in 0..<10 {
            try await s.check()
            #expect(await s.isOpen)
        }
        await s.vault.clock.advance(by: Self.idleTimeout - 1)
        try await s.check()
        #expect(await s.isOpen && s.reasons.isEmpty)
        await s.vault.clock.advance(by: 1)
        try await s.check()
        #expect(await !s.isOpen)
        #expect(s.reasons == [.idleTimeout])
        try await s.check()
        #expect(s.reasons == [.idleTimeout])
        #expect(Set(await s.sleep.durations) == [.seconds(15)])
    }

    @Test("what the person does starts the idle time over, and once it has run out it locks instead")
    func activity() async throws {
        let s = try await Setting()
        let driver = try #require(s.driver)
        await s.vault.clock.advance(by: Self.idleTimeout - 1)
        await driver.recordActivity().value
        await s.vault.clock.advance(by: Self.idleTimeout - 1)
        await driver.handle(.tick)
        #expect(await s.isOpen && s.reasons.isEmpty)
        await s.vault.clock.advance(by: 1)
        await driver.recordActivity().value
        #expect(await !s.isOpen)
        #expect(s.reasons == [.idleTimeout])
    }

    @Test("each event of the platform's reaches the session as what it is")
    func events() async throws {
        for (event, reason) in [
            (AutoLockEvent.tick, nil), (.enteringForeground, nil), (.systemSleep, LockReason.systemSleep),
            (.enteredBackground, .backgrounded),
        ] {
            let s = try await Setting()
            await s.driver?.handle(event)
            #expect(s.reasons == [reason].compactMap { $0 })
            #expect(await s.isOpen == (reason == nil))
        }
    }

    /// The device sleeps, or the text has waited too long, while the vault is locked: the session has nothing to lock,
    /// and what was typed goes all the same.
    @Test("what is typed over a locked vault goes at a check, and when the device sleeps")
    func typedText() async throws {
        let clock = LockedValue(Date(timeIntervalSince1970: 1_800_000_000))
        let vault = TestVault()
        try await vault.createAccount()
        await vault.session.lock()
        let unlocking = UnlockModel(
            context: ScreenContext(session: vault.session), privacy: ScreenPrivacy(), now: { clock.withLock { $0 } })
        let driver = AutoLockDriver(
            session: vault.session, unlocking: unlocking, didLock: { _ in Issue.record("nothing was locked") })
        unlocking.password = TestVault.password
        await driver.handle(.tick)
        #expect(unlocking.password == TestVault.password)
        clock.withLock { $0 += Self.idleTimeout }
        await driver.handle(.tick)
        #expect(unlocking.password.isEmpty)

        unlocking.password = TestVault.password
        await driver.handle(.systemSleep)
        #expect(unlocking.password.isEmpty)
    }

    /// The first thing the session does with an event is to ask what time it is.
    @Test("what is typed goes before the session has answered, however long that takes")
    func typedTextFirst() async throws {
        let clock = AskingClock()
        let vault = TestVault()
        let session = VaultSession(
            store: vault.store, keychain: vault.keychain, biometrics: vault.biometrics, clock: clock,
            configuration: VaultConfiguration(
                appVersion: TestVault.appVersion, kdf: .fixed(.baseline), autoLock: .default(for: .mobile)))
        let unlocking = UnlockModel(context: ScreenContext(session: session), privacy: ScreenPrivacy())
        let driver = AutoLockDriver(session: session, unlocking: unlocking, didLock: { _ in })
        unlocking.password = TestVault.password
        let typed = LockedValue<[String]>([])
        await clock.whenAsked {
            let text = await unlocking.password
            typed.withLock { $0.append(text) }
        }
        await driver.handle(.systemSleep)
        #expect(typed.withLock { $0 } == [""])
    }

    @Test("started twice, it checks once at a time")
    func startedTwice() async throws {
        let s = try await Setting()
        s.start()
        s.start()
        for _ in 0..<5 { try await s.check() }
        #expect(await s.sleep.durations.count == 6)
    }

    @Test("the checks end with the driver")
    func released() async throws {
        let s = try await Setting()
        s.start()
        let checks = try #require(s.driver?.checks)
        _ = try await s.sleep.next()
        weak var driver: AutoLockDriver?
        driver = s.driver
        s.release()
        try #require(driver == nil)
        await s.sleep.wake()
        await checks.value
        #expect(await s.sleep.durations.count == 1)
    }

    /// A sleep throws where its task was cancelled, and would throw again at once.
    @Test("a sleep that fails ends the checks, and is no check itself")
    func sleepFails() async throws {
        struct Failed: Error {}
        let vault = TestVault()
        try await vault.createAccount()
        await vault.clock.advance(by: Self.idleTimeout)
        let sleeps = LockedValue(0)
        let driver = AutoLockDriver(
            session: vault.session,
            unlocking: UnlockModel(context: ScreenContext(session: vault.session), privacy: ScreenPrivacy()),
            didLock: { _ in Issue.record("a check was made") },
            sleep: { _ in
                sleeps.withLock { $0 += 1 }
                throw Failed()
            })
        driver.start()
        await driver.checks?.value
        #expect(sleeps.withLock { $0 } == 1)
        #expect(await vault.session.lockStanding.isOpen)
    }
}

/// A clock that has something happen each time it is asked.
private actor AskingClock: WallClock {
    private var body: (@Sendable () async -> Void)?

    func whenAsked(_ body: @escaping @Sendable () async -> Void) { self.body = body }

    func now() async -> Date {
        await body?()
        return Date(timeIntervalSince1970: 1_800_000_000)
    }
}
