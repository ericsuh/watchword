import Foundation
import WatchwordKit

/// Asks for the lock that is due while the app runs (PRD F5.5; docs/02-architecture.md §10). Nothing in the session
/// runs by itself, so something has to ask it; in the app this does: every 15 seconds, whatever is on screen, at every
/// event of the platform's, and at every action of the person's. What locks is decided by the session
/// (`AutoLockPolicy`), and what is typed on the unlock screen goes by a rule of its own (`UnlockModel.handle`).
///
/// The question is asked again and again, not once at the moment the vault would be idle: a check that comes late, or
/// not at all because the device slept, is made up for by the next one.
///
/// The app keeps it, and not a view: on the Mac the app outlives its windows, and the vault stays open with them gone.
@MainActor
public final class AutoLockDriver {
    /// How long it waits between two checks. The AutoFill extension's list waits as long (`AutoFillRequestModel`).
    nonisolated static let interval = Duration.seconds(15)

    private let session: VaultSession
    private let unlocking: UnlockModel
    private let didLock: @MainActor @Sendable (LockReason) -> Void
    private let sleep: @Sendable (Duration) async throws -> Void
    /// The checks under way, for a test to wait for.
    private(set) var checks: Task<Void, Never>?

    /// - Parameters:
    ///   - didLock: Told once of each lock this made, with the reason. It must not keep its owner, which keeps this.
    ///   - sleep: The wait between two checks.
    public init(
        session: VaultSession, unlocking: UnlockModel, didLock: @escaping @MainActor @Sendable (LockReason) -> Void,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    ) {
        self.session = session
        self.unlocking = unlocking
        self.didLock = didLock
        self.sleep = sleep
    }

    /// Begins the checks; a second call changes nothing. They end with this, or with a sleep that throws.
    public func start() {
        guard checks == nil else { return }
        let sleep = sleep
        checks = Task { [weak self] in
            while (try? await sleep(Self.interval)) != nil {
                guard let self else { return }
                await self.handle(.tick)
            }
        }
    }

    /// Takes `event` to both rules. The typed text goes first, without waiting for a session that may be busy. An
    /// unlock under way is the session's to lock.
    public func handle(_ event: AutoLockEvent) async {
        unlocking.handle(event)
        if let reason = await session.handle(event) { didLock(reason) }
    }

    /// The person did something: the idle time starts over, unless it had run out, and then the vault is locked.
    @discardableResult
    public func recordActivity() -> Task<Void, Never> {
        Task {
            if let reason = await session.recordActivity() { didLock(reason) }
        }
    }
}
