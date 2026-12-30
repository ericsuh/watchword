import Foundation
import SecureMemory
import Testing
import WatchwordKit
import WatchwordSync

/// What the driver does as a test sees it: each sync it starts, and the date of each timer it arms. Every decision but
/// "nothing until the next event" makes exactly one of the two, so a test reads them in order and knows where the
/// driver is: a timer after a sync means that sync's outcome is recorded. That holds only while every timer armed
/// before the sync has been read: one replaced before it began to wait still gives its step, and can give it late. So
/// a test reads each step before it brings about the next.
enum DriverStep: Hashable {
    case sync(AutoSyncMode)
    case timer(Date)
}

/// The driver's world: a clock the test moves by hand, a `sleep` that returns when the clock reaches the date asked
/// for, and a sync that ends with the outcome the test gave it. Nothing waits for time to pass.
final class DriverWorld: @unchecked Sendable {
    private let lock = NSLock()
    private var current = Date(timeIntervalSince1970: 1_800_000_000)
    private var sleepers: [(Date, CheckedContinuation<Void, any Error>)] = []
    private var outcomes: [AutoSyncOutcome] = []
    private let steps: AsyncStream<DriverStep>
    private let step: AsyncStream<DriverStep>.Continuation

    init() {
        (steps, step) = AsyncStream.makeStream(of: DriverStep.self)
    }

    var now: Date { lock.withLock { current } }

    func answer(_ outcomes: AutoSyncOutcome...) {
        lock.withLock { self.outcomes += outcomes }
    }

    /// The driver's next step, waited for as long as it takes; `nil` only once the test is cancelled.
    func next() async -> DriverStep? {
        var iterator = steps.makeAsyncIterator()
        return await iterator.next()
    }

    func sleep(until date: Date) async throws {
        try await withCheckedThrowingContinuation { continuation in
            let resumeNow: Bool = lock.withLock {
                if date <= current { return true }
                sleepers.append((date, continuation))
                return false
            }
            step.yield(.timer(date))
            if resumeNow { continuation.resume() }
        }
    }

    func sync(_ mode: AutoSyncMode) -> AutoSyncOutcome {
        let outcome = lock.withLock { outcomes.isEmpty ? .succeeded : outcomes.removeFirst() }
        step.yield(.sync(mode))
        return outcome
    }

    /// Moves the clock, and says how many timers that ended. With none, nothing in the driver can have run.
    @discardableResult
    func advance(by seconds: TimeInterval) -> Int {
        let due: [CheckedContinuation<Void, any Error>] = lock.withLock {
            current = current.addingTimeInterval(seconds)
            let due = sleepers.filter { $0.0 <= current }.map(\.1)
            sleepers.removeAll { $0.0 <= current }
            return due
        }
        for continuation in due { continuation.resume() }
        return due.count
    }
}

/// The driver of `AutoSyncPolicy` (docs/02-architecture.md §7.9): it starts what the policy decides, when it decides,
/// and records the outcome. The rules themselves are the policy's suite ("Automatic sync policy").
///
/// A sync's outcome is recorded at the clock's time then, so no test moves the clock before it has read the timer the
/// driver armed after the sync. The time limit is only for a driver that does not take the next step, which would
/// otherwise hang the run: no test's result depends on how long a step takes.
@Suite("Automatic sync driver", .timeLimit(.minutes(15)))
struct AutoSyncDriverTests {
    let world = DriverWorld()
    let settings = AutoSyncSettings.standard

    func driver() -> AutoSyncDriver {
        let world = world
        return AutoSyncDriver(
            now: { world.now }, sleep: { try await world.sleep(until: $0) }, sync: { world.sync($0) })
    }

    @Test("an unlock syncs at once, in full; a local change waits for the debounce, then syncs")
    func unlockAndChange() async throws {
        let driver = driver()
        let unlocked = world.now
        await driver.record(.unlocked)
        #expect(await world.next() == .sync(.full))
        #expect(await world.next() == .timer(unlocked.addingTimeInterval(settings.periodicInterval)))
        await driver.record(.localChange)
        // The debounce, and the minimum spacing after the unlock's sync, which is the longer.
        #expect(await world.next() == .timer(unlocked.addingTimeInterval(settings.minimumInterval)))
        #expect(world.advance(by: settings.saveDebounce) == 0)
        #expect(world.advance(by: settings.minimumInterval - settings.saveDebounce) == 1)
        #expect(await world.next() == .sync(.full))
        await driver.stop()
    }

    @Test("while locked, the periodic sync is download-only")
    func locked() async throws {
        let driver = driver()
        let locked = world.now
        await driver.record(.locked)
        #expect(await world.next() == .sync(.downloadOnly))
        #expect(await world.next() == .timer(locked.addingTimeInterval(settings.lockedInterval)))
        world.advance(by: settings.lockedInterval)
        #expect(await world.next() == .sync(.downloadOnly))
        await driver.stop()
    }

    @Test("a throttled sync waits as long as the transport asked before retrying")
    func throttled() async throws {
        world.answer(.throttled(retryAfter: 600))
        let driver = driver()
        let unlocked = world.now
        await driver.record(.unlocked)
        #expect(await world.next() == .sync(.full))
        #expect(await world.next() == .timer(unlocked.addingTimeInterval(600)))
        #expect(await driver.state.requestedWait == 600)
        #expect(world.advance(by: 599) == 0)
        #expect(world.advance(by: 1) == 1)
        #expect(await world.next() == .sync(.full))
        await driver.stop()
    }

    @Test("the driver's own sleep is for what the injected clock says is left, never less than nothing or over a day")
    func systemSleep() async throws {
        let world = world
        let pauses = LockedValue<[UInt64]>([])
        let sleep = AutoSyncDriver.systemSleep(
            now: { world.now }, pause: { nanoseconds in pauses.withLock { $0.append(nanoseconds) } })
        let date = world.now.addingTimeInterval(90)
        try await sleep(date)
        world.advance(by: 60)
        try await sleep(date)
        world.advance(by: 60)
        try await sleep(date)
        try await sleep(.distantFuture)
        #expect(pauses.withLock { $0 } == [90, 30, 0, 86_400].map { $0 * 1_000_000_000 })
        await #expect(throws: CancellationError.self) {
            try await AutoSyncDriver.systemSleep(now: { world.now }, pause: { _ in throw CancellationError() })(date)
        }
    }

    @Test("after stop, nothing more is started")
    func stop() async throws {
        let driver = driver()
        let unlocked = world.now
        await driver.record(.unlocked)
        #expect(await world.next() == .sync(.full))
        #expect(await world.next() == .timer(unlocked.addingTimeInterval(settings.periodicInterval)))
        await driver.stop()
        #expect(world.advance(by: 86_400) == 1)
        // A sync's start is recorded where it is decided, before `record` returns, and nothing clears it.
        await driver.record(.remoteChangeHint)
        #expect(await driver.state.lastStartedAt == unlocked)
    }

    @Test("outcomes are read from the report and from errors")
    func outcomes() {
        var report = AccountSyncReport()
        #expect(AutoSyncOutcome(report) == .succeeded)
        report.transportUnavailable = true
        #expect(AutoSyncOutcome(report) == .failed)
        report.transportFailure = .rateLimited(retryAfter: 5)
        #expect(AutoSyncOutcome(report) == .throttled(retryAfter: 5))
        #expect(AutoSyncOutcome(SyncTransportError.rateLimited(retryAfter: nil)) == .throttled(retryAfter: nil))
        #expect(AutoSyncOutcome(SyncTransportError.notAuthenticated) == .failed)
    }
}
