import Foundation

#if canImport(os)
    import os
#else
    import Synchronization
#endif

/// State that threads share behind a lock, `Sendable` without `@unchecked` (which the unsafe tripwire refuses outside
/// `SecureMemory`, ADR 0001): `OSAllocatedUnfairLock` on Apple platforms, whose deployment targets predate `Mutex`, and
/// `Mutex` elsewhere.
final class Locked<State: Sendable>: Sendable {
    #if canImport(os)
        private let lock: OSAllocatedUnfairLock<State>

        init(_ state: State) {
            lock = OSAllocatedUnfairLock(initialState: state)
        }

        func withLock<R: Sendable>(_ body: @Sendable (inout State) -> R) -> R {
            lock.withLock(body)
        }
    #else
        private let mutex: Mutex<State>

        init(_ state: State) {
            mutex = Mutex(state)
        }

        func withLock<R: Sendable>(_ body: @Sendable (inout State) -> R) -> R {
            mutex.withLock { body(&$0) }
        }
    #endif
}

/// A point that asynchronous work passes, and that a test waits for, so the test acts only once the state it needs
/// exists (CLAUDE.md, "Tests": a package test that waits for asynchronous work waits on a checkpoint). The work calls
/// `pass()` where the state comes into being; the test calls `reached(_:)`. Never a poll: an exhausted `Task.yield()`
/// loop let a test go on before the state existed, under load.
///
/// The wait is bounded: a checkpoint not reached within the limit throws `Missed`, naming it and how far it got, so a
/// regression fails the test instead of hanging it. The bound is never a wait for state, since a passing run never
/// reaches it; and its clock is injected, so the test that proves the bound fails (`CheckpointTests`) moves a
/// `ManualClock` and waits for no time at all. The bound's own timer resumes on Swift's cooperative pool, so on a pool
/// that blocking work has starved it fires only once a thread frees: a test that holds work with a blocking wait
/// bounds that wait itself, on the thread it blocks.
///
/// Passes are counted, and `reached(n)` waits for the `n`-th since the checkpoint was made, so several waits (one per
/// step of a test) share one checkpoint and none can be satisfied by a pass another wait already used up.
public final class Checkpoint: Sendable {
    /// A checkpoint not reached within its limit.
    public struct Missed: Error, CustomStringConvertible, Sendable {
        public let checkpoint: String
        public let wanted: Int
        public let passed: Int
        public let limit: Duration

        public var description: String {
            "checkpoint “\(checkpoint)” passed \(passed) of the \(wanted) times awaited within \(limit)"
        }
    }

    /// The bound a test waits for a checkpoint by default: as long as the tests' blocking holds wait, so a hold that
    /// gives up and a checkpoint that is missed are the same order of failure.
    public static let standardLimit: Duration = .seconds(60)

    private struct Waiter: Sendable {
        let target: Int
        let wait: Wait
    }

    private struct State: Sendable {
        var passes = 0
        var nextWaiter: UInt64 = 0
        var waiters: [UInt64: Waiter] = [:]
    }

    /// One wait's outcome, settled once by whichever comes first: the pass it waits for, its deadline, or its
    /// cancellation. Each of the three holds the `Wait` itself, so none depends on another to be resumed: a deadline on
    /// a clock whose sleep ignores cancellation is left running, not awaited, and a pass that lost a waiter still leaves
    /// the deadline to end the wait.
    private final class Wait: Sendable {
        private enum Phase: Sendable {
            case pending
            case armed(CheckedContinuation<Void, any Error>)
            case settled(Result<Void, any Error>)
            case done
        }

        private let phase = Locked(Phase.pending)

        /// Hands over the waiting task's continuation, resumed at once if the outcome came first.
        func arm(_ continuation: CheckedContinuation<Void, any Error>) {
            let early: Result<Void, any Error>? = phase.withLock { phase in
                guard case .settled(let outcome) = phase else {
                    phase = .armed(continuation)
                    return nil
                }
                phase = .done
                return outcome
            }
            if let early { continuation.resume(with: early) }
        }

        /// Settles the wait, unless it is settled already.
        func settle(_ outcome: Result<Void, any Error>) {
            let waiting: CheckedContinuation<Void, any Error>? = phase.withLock { phase in
                switch phase {
                case .pending:
                    phase = .settled(outcome)
                    return nil
                case .armed(let continuation):
                    phase = .done
                    return continuation
                case .settled, .done:
                    return nil
                }
            }
            waiting?.resume(with: outcome)
        }
    }

    public let name: String
    private let state = Locked(State())

    public init(_ name: String) {
        self.name = name
    }

    /// How many times the checkpoint has been passed.
    public var count: Int { state.withLock { $0.passes } }

    /// Waits registered and not yet withdrawn: a wait leaves when it is reached, misses its limit or is cancelled.
    public var pendingWaits: Int { state.withLock { $0.waiters.count } }

    /// Marks the checkpoint passed once more, and resumes every wait this pass completes.
    public func pass() {
        let due: [Wait] = state.withLock { state in
            state.passes += 1
            let passes = state.passes
            let due = state.waiters.filter { $0.value.target <= passes }
            for id in due.keys { state.waiters[id] = nil }
            return due.map(\.value.wait)
        }
        for wait in due { wait.settle(.success(())) }
    }

    /// Returns once the checkpoint has been passed `times` times in all, or throws `Missed` if that has not happened
    /// within `limit` of the system's continuous clock.
    public func reached(_ times: Int = 1, within limit: Duration = Checkpoint.standardLimit) async throws {
        try await reached(times, within: limit, on: ContinuousClock())
    }

    /// Returns once the checkpoint has been passed `times` times in all, or throws `Missed` once `clock` has moved on
    /// by `limit` first. A cancelled wait throws `CancellationError`. The deadline runs as a task of its own, cancelled
    /// once the wait ends and never awaited, so the wait ends however the clock treats that cancellation.
    public func reached<C: Clock>(_ times: Int = 1, within limit: Duration, on clock: C) async throws
    where C.Duration == Duration {
        let wait = Wait()
        let id: UInt64? = state.withLock { state in
            if state.passes >= times { return nil }
            state.nextWaiter &+= 1
            state.waiters[state.nextWaiter] = Waiter(target: times, wait: wait)
            return state.nextWaiter
        }
        guard let id else { return }
        let deadline = Task {
            do { try await clock.sleep(for: limit) } catch { return }
            guard !Task.isCancelled else { return }
            wait.settle(.failure(Missed(checkpoint: name, wanted: times, passed: count, limit: limit)))
        }
        defer {
            deadline.cancel()
            state.withLock { _ = $0.waiters.removeValue(forKey: id) }
        }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { wait.arm($0) }
        } onCancel: {
            wait.settle(.failure(CancellationError()))
        }
    }
}

/// A clock a test moves by hand (`advance(by:)`), whose sleeps return when it reaches their deadline and throw
/// `CancellationError` when their task is cancelled, as `Task.sleep` does. Every sleep passes `sleeping` once it is
/// registered, and records its deadline, so a test knows that the work it drives has armed its timer before it moves
/// the clock.
public final class ManualClock: Clock, Sendable {
    public struct Instant: InstantProtocol, Hashable, Sendable {
        /// How far the clock had moved from its start.
        public var offset: Duration

        public init(offset: Duration) {
            self.offset = offset
        }

        public func advanced(by duration: Duration) -> Instant {
            Instant(offset: offset + duration)
        }

        public func duration(to other: Instant) -> Duration {
            other.offset - offset
        }

        public static func < (lhs: Instant, rhs: Instant) -> Bool {
            lhs.offset < rhs.offset
        }
    }

    private struct Sleeper: Sendable {
        let deadline: Instant
        let continuation: CheckedContinuation<Void, any Error>
    }

    private struct State: Sendable {
        var current = Instant(offset: .zero)
        var nextSleeper: UInt64 = 0
        var sleepers: [UInt64: Sleeper] = [:]
        var asked: [Instant] = []
    }

    private let state = Locked(State())
    /// Passed by every sleep once it is registered (or has returned at once, its deadline already past, or thrown,
    /// already cancelled).
    public let sleeping = Checkpoint("a sleep on the manual clock")

    public init() {}

    public var now: Instant { state.withLock { $0.current } }

    public var minimumResolution: Duration { .zero }

    /// Sleeps registered and neither woken nor cancelled.
    public var pendingSleeps: Int { state.withLock { $0.sleepers.count } }

    /// The deadline of every sleep asked for, in order.
    public var deadlines: [Instant] { state.withLock { $0.asked } }

    public func sleep(until deadline: Instant, tolerance: Duration? = nil) async throws {
        let id: UInt64 = state.withLock { state in
            state.nextSleeper &+= 1
            return state.nextSleeper
        }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                // As in `Checkpoint`: a cancellation before the lock is seen here, one after it finds the sleeper.
                let outcome: Result<Void, any Error>? = state.withLock { state in
                    state.asked.append(deadline)
                    if Task.isCancelled { return .failure(CancellationError()) }
                    if deadline <= state.current { return .success(()) }
                    state.sleepers[id] = Sleeper(deadline: deadline, continuation: continuation)
                    return nil
                }
                if let outcome { continuation.resume(with: outcome) }
                sleeping.pass()
            }
        } onCancel: {
            let sleeper = state.withLock { $0.sleepers.removeValue(forKey: id) }
            sleeper?.continuation.resume(throwing: CancellationError())
        }
    }

    /// Moves the clock on by `duration` and wakes every sleep whose deadline it reaches. Returns how many it woke.
    @discardableResult
    public func advance(by duration: Duration) -> Int {
        let due: [CheckedContinuation<Void, any Error>] = state.withLock { state in
            state.current = state.current.advanced(by: duration)
            let current = state.current
            let due = state.sleepers.filter { $0.value.deadline <= current }
            for id in due.keys { state.sleepers[id] = nil }
            return due.map(\.value.continuation)
        }
        for continuation in due { continuation.resume() }
        return due.count
    }
}
