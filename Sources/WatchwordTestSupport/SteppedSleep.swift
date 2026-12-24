import Foundation

/// A `sleep` that returns when the test says so: a timer driven without waiting. `next()` returns once something is
/// asleep, with how long it asked for; `wake()` ends that sleep. A sleep whose task is cancelled ends with
/// `CancellationError`, unless the test asked for one that does not notice (`noticingCancellation`), as a sleep that
/// ran out just before the cancellation would not.
public actor SteppedSleep {
    private struct Sleeper {
        let number: Int
        let duration: Duration
        let continuation: CheckedContinuation<Void, any Error>
    }

    private let noticesCancellation: Bool
    private var sleepers: [Sleeper] = []
    private var arrivals: [CheckedContinuation<Void, Never>] = []
    private var numbered = 0
    /// Every sleep asked for, in order.
    public private(set) var durations: [Duration] = []

    public init(noticingCancellation: Bool = true) {
        noticesCancellation = noticingCancellation
    }

    public func sleep(_ duration: Duration) async throws {
        numbered += 1
        let number = numbered
        durations.append(duration)
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                self.add(Sleeper(number: number, duration: duration, continuation: continuation))
            }
        } onCancel: {
            Task { await self.cancel(number) }
        }
    }

    private func add(_ sleeper: Sleeper) {
        if noticesCancellation, Task.isCancelled {
            sleeper.continuation.resume(throwing: CancellationError())
            return
        }
        sleepers.append(sleeper)
        releaseArrivals()
    }

    /// Returns once something is asleep: how long the latest sleep is for, in seconds. Throws if the task is
    /// cancelled first.
    public func next() async throws -> TimeInterval {
        while true {
            try Task.checkCancellation()
            if let duration = sleepers.last?.duration { return duration / .seconds(1) }
            await withTaskCancellationHandler {
                await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                    if Task.isCancelled { continuation.resume() } else { arrivals.append(continuation) }
                }
            } onCancel: {
                Task { await self.releaseArrivals() }
            }
        }
    }

    /// What `next(unless:)` throws: nobody is asleep, and nobody will be.
    public struct NobodyWillSleep: Error {
        public init() {}
    }

    /// `next()`, for a sleeper that can stop: throws once `stopped` says that nothing is running that would sleep, so
    /// that a test whose timer never comes fails by name instead of waiting for ever.
    public nonisolated func next(unless stopped: @MainActor @Sendable () -> Bool) async throws -> TimeInterval {
        while true {
            try Task.checkCancellation()
            // Asked first: what stopped after a sleep began has that sleep to show.
            let hasStopped = await stopped()
            if let duration = await latest { return duration / .seconds(1) }
            if hasStopped { throw NobodyWillSleep() }
            await Task.yield()
        }
    }

    private var latest: Duration? { sleepers.last?.duration }

    private func releaseArrivals() {
        for arrival in arrivals { arrival.resume() }
        arrivals.removeAll()
    }

    /// Ends every sleep, as if its time had run out.
    public func wake() {
        let woken = sleepers
        sleepers.removeAll()
        for sleeper in woken { sleeper.continuation.resume() }
    }

    /// Ends the sleep that began first, as if its time had run out.
    public func wakeOldest() {
        guard !sleepers.isEmpty else { return }
        sleepers.removeFirst().continuation.resume()
    }

    private func cancel(_ number: Int) {
        guard noticesCancellation, let index = sleepers.firstIndex(where: { $0.number == number }) else { return }
        sleepers.remove(at: index).continuation.resume(throwing: CancellationError())
    }
}
