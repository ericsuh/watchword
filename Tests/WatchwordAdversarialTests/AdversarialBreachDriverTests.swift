import Foundation
import Testing
import WatchwordHygiene
import WatchwordKit
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The driver that runs breach checks in the apps with nobody asking (docs/02-architecture.md §13.8). It is the one
/// caller of the scan that acts by itself, so these check that it adds no way past the engine's rules.
extension AdversarialSessionHygieneTests {
    /// A session with `passwords` saved, and the apps' driver over it.
    @MainActor
    struct Driven {
        let fixture: Fixture
        let vaultID: UUID
        let locks: LockSignal
        let sleep: SteppedSleep
        let driver: BreachCheckDriver

        init(
            passwords: [String], sleep: SteppedSleep = SteppedSleep(), autoLock: AutoLockSettings = .neverIdle
        ) async throws {
            (fixture, vaultID) = try await AdversarialSessionHygieneTests.unlocked(autoLock: autoLock)
            for (index, password) in passwords.enumerated() {
                var item = Fixture.login(
                    vaultID, title: "Item \(index)", host: "forum.example", password: password)
                // No site: hosts told apart by a digit would be refused as look-alikes.
                item.scopes = []
                _ = try await fixture.session.save(item)
            }
            self.sleep = sleep
            locks = await LockSignal.watching(fixture.session)
            let clock = fixture.clock
            let made = BreachCheckDriver(
                session: fixture.session, locks: locks, now: { await clock.now() },
                sleep: { try await sleep.sleep($0) })
            driver = try #require(made)
        }

        /// What the app does once the vault is on screen, or was changed.
        func open() async {
            driver.vaultOpened(lockCount: await fixture.session.lockCount)
        }

        /// How long the driver's timer is for, once it has one; throws if the driver stopped, which has none.
        func nextSleep() async throws -> TimeInterval {
            let driver = driver
            return try await sleep.next(unless: { !driver.state.isActive && !driver.state.isAsking })
        }

        /// Returns once a request is held; throws if the driver's step ended without one.
        func heldRequest() async throws {
            let driver = driver
            try await fixture.http.waitForHeldRequest(unless: { !driver.state.isAsking })
        }

        /// Returns once `condition` holds, or throws if the test is cancelled.
        func wait(until condition: @MainActor () -> Bool) async throws {
            while !condition() {
                try Task.checkCancellation()
                await Task.yield()
            }
        }

        /// Locks the session and returns once the signal of it has fired, which calls the driver as it fires: what the
        /// driver does about a lock is done when this returns.
        func lock() async throws {
            let before = locks.generation
            await fixture.session.lock()
            try await wait { locks.generation != before }
            #expect(!driver.state.isActive)
        }

        /// Lets time run, one timer at a time, for `span` of the session's clock.
        func run(for span: TimeInterval) async throws {
            let end = await fixture.clock.now().addingTimeInterval(span)
            while await fixture.clock.now() < end {
                await fixture.clock.advance(by: try await nextSleep())
                await sleep.wake()
            }
            _ = try await nextSleep()
        }
    }

    /// A2 and A3, with the service choosing when it answers: a lock lands while the driver's request is out. `lock()`
    /// must return without the response, and the late response must start, record and show nothing.
    @Test(
        "a lock during the driver's request returns at once, and the late answer starts, stores and shows nothing")
    @MainActor
    func driverLockDuringRequest() async throws {
        let driven = try await Driven(passwords: ["password", "another passphrase"])
        await driven.fixture.http.hold()
        await driven.open()
        try await driven.heldRequest()
        // The response is still held: had the lock waited for it, this would never return.
        try await driven.lock()
        let atRest = await driven.fixture.local.contents
        await driven.fixture.http.release()
        try await driven.wait { !driven.driver.state.isAsking }
        #expect(driven.driver.checksFinished == 0)
        #expect(await driven.fixture.http.requests.count == 1, "a request went out after the lock")
        #expect(await driven.sleep.durations.isEmpty, "a timer was left running on a locked vault")
        #expect(await driven.fixture.local.contents == atRest, "the late answer was stored")
        driven.locks.stop()
    }

    /// A3 again: a timer that ends just as it is cancelled must not reach a locked vault, or a second scan beside the
    /// one a new unlock began.
    @Test("a timer from before a lock asks nothing, even if its cancellation came too late")
    @MainActor
    func driverStaleTimer() async throws {
        let driven = try await Driven(passwords: ["password"], sleep: SteppedSleep(noticingCancellation: false))
        await driven.open()
        try await driven.run(for: 1)
        try await driven.lock()
        try await driven.fixture.session.unlock(password: TestVault.password)
        await driven.fixture.http.forgetRequests()
        _ = try await driven.fixture.session.save(
            Fixture.login(driven.vaultID, title: "New", host: "new.example", password: "123456"))
        await driven.fixture.http.hold()
        await driven.open()
        try await driven.heldRequest()
        await driven.sleep.wake()
        for _ in 0..<1_000 { await Task.yield() }
        #expect(driven.driver.state.isAsking)
        #expect(await driven.fixture.http.requests.count == 1)
        await driven.fixture.http.release()
        try await driven.wait { !driven.driver.state.isAsking }
        await driven.sleep.wake()
        driven.locks.stop()
    }

    /// The service holds a request across a lock and an unlock. The new unlock must not put a second one beside it,
    /// and must check everything the old one would have, since its answer was dropped.
    @Test("a lock and an unlock while a request is held never put two in flight")
    @MainActor
    func driverNeverOverlaps() async throws {
        let driven = try await Driven(passwords: ["password", "another passphrase"])
        await driven.fixture.http.hold()
        await driven.open()
        try await driven.heldRequest()
        try await driven.lock()
        try await driven.fixture.session.unlock(password: TestVault.password)
        await driven.open()
        await driven.open()
        for _ in 0..<1_000 { await Task.yield() }
        #expect(await driven.fixture.http.requests.count == 1)
        await driven.fixture.http.release()
        try await driven.run(for: 3600)
        #expect(try await driven.fixture.session.hygieneReport().totals.itemsAwaitingBreachCheck == 0)
        driven.locks.stop()
    }

    /// A2: a thief picks up the device before the auto-lock. Checks that counted as use would keep it unlocked for
    /// as long as there was something to check, and so would a report that reads itself again after each.
    @Test("checks and the report they refresh never put off the auto-lock")
    @MainActor
    func driverIsNotActivity() async throws {
        let driven = try await Driven(
            passwords: (0..<40).map { "distinct passphrase number \($0)" }, autoLock: .default(for: .mobile))
        let limit = AutoLockSettings.default(for: .mobile).idleTimeout
        var activity = 0
        let clock = driven.fixture.clock
        let model = HygieneModel(
            context: ScreenContext(
                session: driven.fixture.session, recordActivity: { activity += 1 }, locks: driven.locks),
            breachChecksAvailable: true, now: { await clock.now() }, sleep: { _ in })
        let opened = await clock.now()
        await driven.fixture.session.recordActivity()
        await driven.open()
        while await clock.now().timeIntervalSince(opened) <= limit {
            let next = try await driven.nextSleep()
            await model.refresh()
            await clock.advance(by: next)
            if await clock.now().timeIntervalSince(opened) <= limit { await driven.sleep.wake() }
        }
        #expect(driven.driver.checksFinished > 0)
        #expect(activity == 0)
        #expect(await driven.fixture.session.handle(.tick) != nil, "the vault did not lock itself")
        driven.locks.stop()
    }

    /// A2 and A3: the report names every item with a weak or breached password. One read before a lock and handed to
    /// the screen after it must not be stored: nothing would drop it again.
    @Test("a report read across a lock is not shown, by the person's action or by a refresh")
    @MainActor
    func reportAcrossALock() async throws {
        for refreshes in [true, false] {
            let driven = try await Driven(passwords: ["password"])
            let model = HygieneModel(
                context: ScreenContext(session: driven.fixture.session), breachChecksAvailable: true,
                readReport: { session in
                    let report = try await session.hygieneReport()
                    await session.lock()
                    return report
                })
            if refreshes { await model.refresh() } else { await model.load() }
            #expect(model.sections.isEmpty && model.itemsNeedingAttention == 0)
            #expect(model.itemsAwaitingBreachCheck == 0)
            driven.locks.stop()
        }
    }

    /// The network path and the service: whatever makes the driver ask, all that leaves is the range request, one
    /// prefix each, spaced as the schedule says, and a prefix is not asked for again within the week.
    @Test("a day of the driver sends each password's range request once and nothing else")
    @MainActor
    func driverSendsOnlyRanges() async throws {
        let passwords = ["password", "123456", "a passphrase of its own", "and one more of those"]
        let driven = try await Driven(passwords: passwords)
        await driven.open()
        for _ in 0..<4 {
            try await driven.run(for: 6 * 3600)
            await driven.open()
            try await driven.wait { !driven.driver.state.isAsking }
        }
        let requests = await driven.fixture.http.requests
        #expect(Set(requests.map(\.url.path)).count == passwords.count && requests.count == passwords.count)
        for request in requests {
            #expect(request.url.host == .pwnedPasswords)
            #expect(request.url.path.wholeMatch(of: /\/range\/[0-9A-F]{5}/) != nil)
            #expect(request.headers.names.map { $0.lowercased() } == ["add-padding", "user-agent"])
        }
        driven.locks.stop()
    }

    /// The network path: an unread check worded as a clean one is how a person keeps a breached password. The headline
    /// and Check Now's sentence say "checked" or "nothing" only when the schedule and the report do.
    @Test("a scan that could not reach the service is never worded as a clean result")
    @MainActor
    func unreadIsNotClean() async throws {
        let driven = try await Driven(passwords: ["a passphrase of its own"])
        await driven.fixture.http.respond { _ in .failure }
        let clock = driven.fixture.clock
        let model = HygieneModel(
            context: ScreenContext(session: driven.fixture.session), breachChecksAvailable: true,
            now: { await clock.now() }, sleep: { _ in })
        await model.checkNow()
        #expect(model.scanStatus == "1 check(s) did not complete and will be retried.")
        await model.checkNow()
        #expect(model.scanStatus == "Nothing was checked now; an earlier check did not complete and will be retried.")
        #expect(model.headline != "Nothing needs your attention.")
        #expect(model.itemsAwaitingBreachCheck == 1)
        driven.locks.stop()
    }
}
