import Foundation
import Observation
import WatchwordKit

/// Settings' Sync Now and what the last sync did (PRD F7; docs/02-architecture.md §7.6, §15). The app keeps it, so the
/// answer outlasts the sheet, and shows it only while the keys it was read with are resident: a summary names items and
/// vaults by title (review findings Z171, Z176).
///
/// The rule: a summary is stored only if no lock came since before its sync began, by the session's own count and the
/// signal's fires (Z183, Z188), and every lock clears it.
@MainActor
@Observable
public final class SyncNowModel: LockSensitive {
    public typealias Sync = @MainActor @Sendable () async throws -> AccountSyncReport

    /// What the last sync did; `nil` while one runs, after one that failed, and after a lock.
    public private(set) var last: SyncSummary?

    @ObservationIgnored private let session: VaultSession
    @ObservationIgnored private let locks: LockSignal
    @ObservationIgnored private let runSync: Sync

    /// `sync` is the session's own (`VaultSession.syncAll`) unless a test hands in another.
    public init(session: VaultSession, locks: LockSignal, sync: Sync? = nil) {
        self.session = session
        self.locks = locks
        runSync = sync ?? { try await session.syncAll() }
        locks.register(self)
    }

    /// Syncs, stores what that did, and then has the screen read again, whether or not the sync was done: one that
    /// threw may have merged first (Z282). Throws what `doing(_:thenReading:)` does.
    public func sync(thenReading read: @MainActor () async throws -> Void) async throws {
        last = nil
        // Before the sync, not after: a lock during it has cleared `last` already, and its summary must not follow.
        let mark = await locks.mark(session)
        try await doing(
            {
                let report = try await runSync()
                let devices = (try? await session.devices()) ?? []
                let names = Dictionary(
                    devices.map { ($0.id, DeviceRow.reference($0)) }, uniquingKeysWith: { first, _ in first })
                let summary = await SyncSummary.loading(report, deviceNames: names, from: session)
                guard await locks.unchanged(since: mark, in: session) else { return }
                last = summary
            }, thenReading: read)
    }

    /// Does what a notice of the last sync offers (`SyncNotice.actions`), once the person has confirmed it, then syncs
    /// so that its effect shows. Its error is thrown, for the screen to say, and no sync follows that would take it
    /// off the screen.
    public func act(_ action: SyncNoticeAction, thenReading read: @MainActor () async throws -> Void) async throws {
        guard let last else { return }
        try await last.perform(action, using: session)
        try await sync(thenReading: read)
    }

    public func dropOnLock() {
        last = nil
    }
}
