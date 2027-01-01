import Foundation

/// What this device remembers about the remote stores it syncs with: which it has seen exist
/// (docs/02-architecture.md §7.2). A CloudKit zone that this device created, or saw holding objects, and that is then
/// missing was deleted — by the person, in their iCloud settings ("delete data"), or by a reset — not "never created":
/// so it is `SyncTransportError.storeReset`, and the transport does not recreate it or report it as merely empty. One
/// order aside (§7.2): a create that had already heard "never seen" when the store was made, seen and deleted.
/// Without this memory, the next sync would silently put back what the person had deleted.
///
/// The memory is local and unsynced. The person's explicit choice to start the store again
/// (`VaultSession.reuploadAfterStoreReset`, §7.10) recreates the store and keeps the marker: the store has been seen,
/// and a later deletion is a reset like the first. `forget` is for a device that leaves the account. Someone who can
/// write this device's files (A8) can delete a marker; the store then reads as never created to the transport, which
/// needs that and the person's deletion together. Even then nothing a reset removed is uploaded again unasked: the
/// session stops at a store that holds none of the account's objects once this device has synced, and the engine
/// writes no snapshot while its own objects are missing (§7.10).
///
/// A store's name is 1 to 64 letters, digits and `-`; a marker may refuse any other.
public protocol SyncStoreMarker: Sendable {
    func hasSeen(_ store: String) async throws -> Bool
    func markSeen(_ store: String) async throws
    func forget(_ store: String) async throws
}

extension SyncStoreMarker {
    /// Whether this device has seen `store` exist. A marker that cannot be read counts as seen: when in doubt, a store
    /// is not recreated and never taken for one that holds nothing.
    public func wasSeen(_ store: String) async -> Bool {
        (try? await hasSeen(store)) ?? true
    }

    /// What it means that `store` is not there: `nil`, it was never created, only where the provider does not say it
    /// was deleted or reset (`saidReset`) and this device can tell that it never saw it.
    public func missing(_ store: String, saidReset: Bool) async -> SyncTransportError? {
        if saidReset { return .storeReset }
        return await wasSeen(store) ? .storeReset : nil
    }

    /// What `operation` gives, or `nil` where `store` was never created. **A store is taken for deleted only if it is
    /// missing when asked after this device is known to have seen it**: one that was missing and is now seen may have
    /// been made in between, by another operation of this device (two first creates at once), so the operation is asked
    /// once more. It is never to create the store itself: where this throws `storeReset`, nothing may.
    ///
    /// - Parameter absence: What an error of the operation says of the store: `nil` where it is about something else,
    ///   which is thrown as it is.
    public func unlessNeverCreated<Answer>(
        _ store: String, absence: (any Error) -> StoreAbsence?, _ operation: () async throws -> Answer
    ) async throws -> Answer? {
        do {
            return try await operation()
        } catch {
            guard let said = absence(error) else { throw error }
            guard let reset = await missing(store, saidReset: said == .reset) else { return nil }
            if said == .reset { throw reset }
            do {
                return try await operation()
            } catch let again where absence(again) != nil {
                throw reset
            }
        }
    }
}

/// What a provider says of a store that is not there.
public enum StoreAbsence: Sendable {
    /// Only that it is not there.
    case missing
    /// That it was deleted or reset.
    case reset
}

/// A `SyncStoreMarker` in memory, for tests and previews.
public actor InMemorySyncStoreMarker: SyncStoreMarker {
    private var seen: Set<String> = []

    public init() {}

    public func hasSeen(_ store: String) -> Bool { seen.contains(store) }

    public func markSeen(_ store: String) { seen.insert(store) }

    public func forget(_ store: String) { seen.remove(store) }
}
