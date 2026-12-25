import Foundation
import Observation
import WatchwordKit

/// Drives the breach scan while the vault is unlocked (PRD F9.2; docs/02-architecture.md §13.8). The session has no
/// timer of its own: something has to call `VaultSession.runHygieneStep()`, and in the apps this does. It asks, waits
/// as long as the answer says, and asks again; `BreachCheckState` holds every rule, and the session's schedule decides
/// what is sent and when.
///
/// The app says when the vault was opened or changed (`vaultOpened(lockCount:)`); every lock of the session stops the
/// driver through the `LockSignal` it is made with. A lock never waits for it, and a request already sent is left to
/// end on its own: the engine drops its answer, and cancelling it would look like a failure of the network and back
/// the scan off. Nothing here counts as the person's activity, so a scan never puts off the auto-lock (PRD F5.5).
///
/// Time comes from `now` and `sleep`, so tests drive it with a clock of their own.
@MainActor
@Observable
public final class BreachCheckDriver: LockSensitive {
    public typealias Step = @Sendable () async throws -> HygieneStep
    public typealias Sleep = @Sendable (Duration) async throws -> Void

    /// Rises with each check that completed or failed: a report on screen reads again when it does.
    public private(set) var checksFinished = 0

    @ObservationIgnored public private(set) var state: BreachCheckState
    @ObservationIgnored private var timer: Task<Void, Never>?
    /// Tells a timer that was replaced from the one running, should its sleep end before it hears it was cancelled.
    @ObservationIgnored private var timerNumber = 0
    @ObservationIgnored private let step: Step
    @ObservationIgnored private let now: @Sendable () async -> Date
    @ObservationIgnored private let sleep: Sleep
    @ObservationIgnored private let locks: LockSignal?
    /// The session's `lockCount` when the vault was last opened or changed.
    @ObservationIgnored private var openedAt: UInt64 = 0

    public init(
        policy: BreachCheckPolicy = .standard, locks: LockSignal? = nil,
        now: @escaping @Sendable () async -> Date = { Date() },
        sleep: @escaping Sleep = { try await Task.sleep(for: $0) }, step: @escaping Step
    ) {
        state = BreachCheckState(policy: policy)
        self.now = now
        self.sleep = sleep
        self.step = step
        self.locks = locks
        locks?.register(self)
    }

    /// The driver of `session`'s scan, or `nil` where the session has none (`VaultSession.isHygieneConfigured`).
    public convenience init?(
        session: VaultSession, locks: LockSignal, now: @escaping @Sendable () async -> Date = { Date() },
        sleep: @escaping Sleep = { try await Task.sleep(for: $0) }
    ) {
        guard session.isHygieneConfigured else { return nil }
        self.init(locks: locks, now: now, sleep: sleep) { try await session.runHygieneStep() }
    }

    /// The vault's items were read into the app: after an unlock, and whenever they may have changed since.
    /// `lockCount` is the session's, read after the items were: the locks up to it are over.
    public func vaultOpened(lockCount: UInt64) {
        openedAt = lockCount
        record(.vaultOpened)
    }

    /// Stops the driver, unless the signal is of a lock from before the vault was last opened. The signal's watch can
    /// run after the next unlock; heeded then, it would end that unlock's checks. Should the vault have locked again
    /// between the items and the count, the question that `vaultOpened` asked finds that out.
    public func dropOnLock() {
        if let lock = locks?.sessionLock, lock <= openedAt { return }
        record(.locked)
    }

    private func record(_ event: BreachCheckEvent) {
        let action = state.record(event)
        if checksFinished != state.checksFinished { checksFinished = state.checksFinished }
        guard action != .none else { return }
        timer?.cancel()
        timer = nil
        timerNumber &+= 1
        switch action {
        case .ask:
            let (step, now) = (step, now)
            Task(priority: .utility) { [weak self] in
                let answer: BreachCheckAnswer
                do { answer = .step(try await step()) } catch { answer = BreachCheckAnswer(error) }
                let date = await now()
                self?.record(.answered(answer, at: date))
            }
        case .wait(let seconds):
            let (sleep, number) = (sleep, timerNumber)
            timer = Task(priority: .utility) { [weak self] in
                do { try await sleep(.seconds(seconds)) } catch { return }
                self?.timerFired(number)
            }
        case .stop, .none:
            break
        }
    }

    private func timerFired(_ number: Int) {
        guard number == timerNumber else { return }
        record(.timerFired)
    }
}
