import Foundation
import WatchwordKit
import WatchwordModel

/// What the app's own list shows of an open vault: the items not in the trash, how many could not be read, and the
/// vaults. All of it is decrypted, so all of it must go with the keys.
public struct VaultListing: Sendable {
    public let items: [Item]
    public let unreadableCount: Int
    public let vaults: [VaultRow]

    /// Reads the list, or returns `nil` when a lock came while it was read: what was read before the lock is not to be
    /// stored after it (docs/02-architecture.md §15; review finding Z188). Throws `VaultError.locked` where the vault
    /// is still locked, for the caller to go to the unlock screen. Store the result with no suspension in between, as
    /// for `LockSignal.unchanged(since:in:)`.
    @MainActor
    public static func load(from session: VaultSession, locks: LockSignal) async throws -> VaultListing? {
        try await locks.unlessLocked(session) { try await read(from: session) }
    }

    /// The reads alone, for a caller that asks about a lock itself (`AppScreenModel`).
    @MainActor
    static func read(from session: VaultSession) async throws -> VaultListing {
        let listing = try await session.items()
        return VaultListing(
            items: listing.items.filter { !$0.isTrashed }, unreadableCount: listing.unreadable.count,
            vaults: try await VaultRow.load(from: session))
    }
}

extension LockSignal {
    /// Runs `read` and returns what it read, or `nil` when a lock came meanwhile and the vault was opened again since;
    /// throws `VaultError.locked` when it was not.
    ///
    /// A lock of the session's counts by its own number, whenever the signal hears of it: one from before this began
    /// discards nothing read since.
    public func unlessLocked<Value: Sendable>(
        _ session: VaultSession, _ read: @MainActor () async throws -> Value
    ) async throws -> Value? {
        let mark = await mark(session)
        let value = try await read()
        let standing = await session.lockStanding
        guard standing.isOpen else { throw VaultError.locked }
        let isWithoutALock =
            standing.locks == mark.sessionLocks && latestHeard <= standing.locks && ownFires == mark.ownFires
        return isWithoutALock ? value : nil
    }
}
