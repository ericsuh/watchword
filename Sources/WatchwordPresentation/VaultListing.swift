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

/// Runs `action`, then `read` whether or not it was done, so that what is on screen, and what the next decision is
/// about, is what is held (docs/02-architecture.md §7.6; review finding Z282). A sync that threw may have merged other
/// devices' changes first, and an answer refused with `versionConflict` was about something that is gone: both leave a
/// screen that must be read again. The action's error is the one thrown, unless the vault was found locked. A read that
/// fails after the action was done says nothing against the action (`readingAgain`).
@MainActor
public func doing(_ action: () async throws -> Void, thenReading read: () async throws -> Void) async throws {
    do {
        try await action()
    } catch {
        do {
            try await read()
        } catch VaultError.locked {
            throw VaultError.locked
        } catch {}
        throw error
    }
    try await readingAgain(read)
}

/// Runs `read` after something was done, and throws `ReadAgainFailed` where it fails, never its own error: what a
/// screen says must not be that this could not be finished, when it was (docs/02-architecture.md §7.6).
/// `VaultError.locked` is thrown on as it is, for the caller to go to the unlock screen.
@MainActor
public func readingAgain(_ read: () async throws -> Void) async throws {
    do {
        try await read()
    } catch VaultError.locked {
        throw VaultError.locked
    } catch {
        throw ReadAgainFailed()
    }
}

/// What the person asked for was done, and the vault could not be read again to show it.
public struct ReadAgainFailed: Error, Equatable {
    public init() {}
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
