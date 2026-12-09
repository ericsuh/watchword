import Foundation
import Testing
import WatchwordKit
import WatchwordPlatform
import WatchwordSync
import WatchwordTestSupport

/// A clock the test moves by hand, as dates: the driver's timers run without the test waiting for time to pass. Built
/// on `ManualClock`, so a sleep the driver cancels throws and is no longer pending, as `Task.sleep` does, and every
/// sleep the driver asks for passes `armed` once it is registered: the checkpoint for "the driver decided to wait".
final class ManualTime: Sendable {
    static let start = Date(timeIntervalSince1970: 1_800_000_000)
    let clock = ManualClock()

    var now: Date { Self.date(clock.now) }

    /// Passed by every timer the driver arms, once its sleep is registered.
    var armed: Checkpoint { clock.sleeping }

    var pendingSleeps: Int { clock.pendingSleeps }

    /// The date of every timer the driver armed, in order.
    var deadlines: [Date] { clock.deadlines.map(Self.date) }

    func sleep(until date: Date) async throws {
        try await clock.sleep(until: ManualClock.Instant(offset: .seconds(date.timeIntervalSince(Self.start))))
    }

    /// Moves the clock on, and returns how many of the driver's timers that woke.
    @discardableResult
    func advance(by seconds: TimeInterval) -> Int {
        clock.advance(by: .seconds(seconds))
    }

    private static func date(_ instant: ManualClock.Instant) -> Date {
        let (seconds, attoseconds) = instant.offset.components
        return start.addingTimeInterval(Double(seconds) + Double(attoseconds) / 1e18)
    }
}

/// Every sync the driver starts, and the outcome each is to report. Each start passes `calls`, the checkpoint
/// `next()` waits on.
final class SyncLog: @unchecked Sendable {
    private let lock = NSLock()
    private var modes: [AutoSyncMode] = []
    private var outcomes: [AutoSyncOutcome] = []
    private var consumed = 0
    let calls = Checkpoint("the driver started a sync")

    func answer(_ outcomes: AutoSyncOutcome...) {
        lock.withLock { self.outcomes += outcomes }
    }

    var started: [AutoSyncMode] { lock.withLock { modes } }

    func run(_ mode: AutoSyncMode) -> AutoSyncOutcome {
        let outcome = lock.withLock {
            modes.append(mode)
            return outcomes.isEmpty ? .succeeded : outcomes.removeFirst()
        }
        calls.pass()
        return outcome
    }

    /// The mode of the next sync the driver starts, once it has started it; `Checkpoint.Missed` if it starts none (a
    /// bound on waiting for an event, so a broken driver fails the test instead of hanging it).
    func next() async throws -> AutoSyncMode {
        let count = lock.withLock {
            consumed += 1
            return consumed
        }
        try await calls.reached(count)
        return lock.withLock { modes[count - 1] }
    }
}

/// The driver of `AutoSyncPolicy` (docs/02-architecture.md §7.9): it starts what the policy decides, when it decides,
/// and records the outcome. The rules themselves are the policy's suite ("Automatic sync policy").
///
/// The tests wait on the driver's outputs, never by yielding. Its only outputs are its two injected closures, and every
/// decision of a driver neither stopped nor running a sync makes exactly one of them: a sync (`log.next()`) or a timer
/// (`time.armed`), since the policy always has a periodic candidate. So "the driver recorded the outcome and decided
/// again" is the next of those to arrive, and a claim that nothing started is made only once the decision that rules it
/// out has been seen: a timer armed rather than a sync, an advance that woke no timer, or a stopped driver's state.
@Suite("Automatic sync driver")
struct AutoSyncDriverTests {
    let time = ManualTime()
    let log = SyncLog()
    let settings = AutoSyncSettings.standard

    func driver() -> AutoSyncDriver {
        let (time, log) = (time, log)
        return AutoSyncDriver(
            now: { time.now }, sleep: { try await time.sleep(until: $0) }, sync: { log.run($0) })
    }

    @Test("an unlock syncs at once, in full; a local change waits for the debounce, then syncs")
    func unlockAndChange() async throws {
        let driver = driver()
        let start = time.now
        await driver.record(.unlocked)
        #expect(try await log.next() == .full)
        // The sync ended and the driver decided again: its periodic timer is armed.
        try await time.armed.reached(1)
        #expect(time.deadlines == [start + settings.periodicInterval])
        await driver.record(.localChange)
        // The change was decided as a timer, not a sync: at the minimum spacing after the unlock's sync, which is
        // later than the debounce. The periodic timer is gone.
        try await time.armed.reached(2)
        #expect(time.deadlines.last == start + settings.minimumInterval)
        #expect(time.pendingSleeps == 1, "the periodic timer was left armed")
        // The debounce alone wakes no timer, so nothing decides again and nothing starts.
        #expect(time.advance(by: settings.saveDebounce) == 0)
        #expect(log.started.count == 1)
        #expect(time.advance(by: settings.minimumInterval - settings.saveDebounce) == 1)
        #expect(try await log.next() == .full)
        await driver.stop()
    }

    @Test("while locked, the periodic sync is download-only")
    func locked() async throws {
        let driver = driver()
        let start = time.now
        await driver.record(.locked)
        #expect(try await log.next() == .downloadOnly)
        try await time.armed.reached(1)
        #expect(time.deadlines == [start + settings.lockedInterval])
        #expect(time.advance(by: settings.lockedInterval) == 1)
        #expect(try await log.next() == .downloadOnly)
        await driver.stop()
    }

    @Test("a throttled sync waits as long as the transport asked before retrying")
    func throttled() async throws {
        log.answer(.throttled(retryAfter: 600))
        let driver = driver()
        let start = time.now
        await driver.record(.unlocked)
        #expect(try await log.next() == .full)
        try await time.armed.reached(1)
        #expect(await driver.state.requestedWait == 600)
        #expect(time.deadlines == [start + 600])
        #expect(time.advance(by: 599) == 0)
        #expect(log.started.count == 1)
        #expect(time.advance(by: 1) == 1)
        #expect(try await log.next() == .full)
        await driver.stop()
    }

    @Test("after stop, nothing more is started")
    func stop() async throws {
        let driver = driver()
        let start = time.now
        await driver.record(.unlocked)
        #expect(try await log.next() == .full)
        try await time.armed.reached(1)
        await driver.stop()
        #expect(time.pendingSleeps == 0, "stop() left its timer armed")
        #expect(time.advance(by: 86_400) == 0)
        await driver.record(.remoteChangeHint)
        // A sync is started only by a decision, which marks it started, on the actor, before `record` returns; a
        // stopped driver's decision returns first. None was marked, and with no timer left none can come later.
        let state = await driver.state
        #expect(!state.inFlight && state.lastStartedAt == start)
        #expect(log.started.count == 1)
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
