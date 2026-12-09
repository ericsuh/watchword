import Foundation
import Testing
import WatchwordTestSupport

/// The test support every asynchronous package test waits with (CLAUDE.md, "Tests": a package test that waits for
/// asynchronous work waits on a checkpoint).
/// `Checkpoint` must return once its work has passed it, however the two interleave, and must fail, not hang, when the
/// work never does; `ManualClock` must behave as `Task.sleep` does, cancellation included, or a test driven by it
/// waits for a timer that is gone. Every bound here is reached on a `ManualClock`: no test waits for time to pass. The
/// waits run as child tasks (`async let`), so the suite's time limit, which cancels a test, also ends a wait that a
/// broken `Checkpoint` would never resume: a regression of the support itself fails here instead of hanging.
@Suite("Test support: checkpoints and the manual clock", .timeLimit(.minutes(2)))
struct CheckpointTests {
    @Test("a checkpoint passed before the wait, or while it waits, is reached; passes are counted")
    func reached() async throws {
        let early = Checkpoint("passed before the wait")
        early.pass()
        try await early.reached(within: .seconds(1), on: ManualClock())

        let late = Checkpoint("passed during the wait")
        let clock = ManualClock()
        async let waiting: Void = late.reached(2, within: .seconds(60), on: clock)
        // The wait has armed its deadline, so it is under way; whether its waiter registered before the passes below
        // or after them, they are counted and it returns.
        try await clock.sleeping.reached()
        late.pass()
        late.pass()
        try await waiting
        #expect(late.count == 2)
    }

    /// A checkpoint the work never passes is the regression this bound exists for: the test must fail, naming the
    /// checkpoint and how far it got, exactly when the limit is reached and not before.
    @Test("a checkpoint never passed throws at its limit, not before")
    func missed() async throws {
        let checkpoint = Checkpoint("never passed")
        checkpoint.pass()
        let clock = ManualClock()
        async let waiting: Void = checkpoint.reached(2, within: .seconds(60), on: clock)
        try await clock.sleeping.reached()
        // The wait registers before it arms its deadline, so it is pending now.
        #expect(checkpoint.pendingWaits == 1)
        #expect(clock.advance(by: .seconds(59)) == 0, "the deadline fired before its limit")
        #expect(clock.advance(by: .seconds(1)) == 1)
        do {
            try await waiting
            Issue.record("a checkpoint passed once was reached as passed twice")
        } catch let error as Checkpoint.Missed {
            #expect(error.checkpoint == "never passed" && error.wanted == 2 && error.passed == 1)
        }
        // The missed wait is withdrawn, before any later pass could remove it instead; that pass is only counted.
        #expect(checkpoint.pendingWaits == 0, "the missed wait was left registered")
        checkpoint.pass()
        #expect(checkpoint.count == 2)
    }

    @Test("a cancelled sleep on the manual clock throws and is no longer pending; a due one is woken")
    func manualClock() async throws {
        let clock = ManualClock()
        // Ended, so that a sleep that ignored its cancellation fails this test at the bound instead of hanging it.
        let ended = Checkpoint("the cancelled sleep ended")
        let cancelled = Task {
            defer { ended.pass() }
            try await clock.sleep(until: clock.now.advanced(by: .seconds(5)))
        }
        let due = Task { try await clock.sleep(until: clock.now.advanced(by: .seconds(10))) }
        try await clock.sleeping.reached(2)
        #expect(clock.pendingSleeps == 2)
        cancelled.cancel()
        try await ended.reached()
        await #expect(throws: CancellationError.self) { try await cancelled.value }
        #expect(clock.pendingSleeps == 1)
        #expect(clock.advance(by: .seconds(9)) == 0)
        #expect(clock.advance(by: .seconds(1)) == 1)
        try await due.value
        #expect(clock.pendingSleeps == 0)
        #expect(clock.deadlines.map(\.offset).sorted() == [.seconds(5), .seconds(10)])
    }
}
