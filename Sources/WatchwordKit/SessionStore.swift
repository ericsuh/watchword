import Foundation
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync

/// The session's way to its record store: reads as they are, and no commit that does not say which device makes it.
///
/// A row is sealed as one device ID, and waits while it is stored; a registration can give the installation another ID
/// meanwhile (a store restored onto other hardware). Landing then, the row would stand under an ID nobody writes under
/// any more, where the registration has already looked for what it must take over, and with a number another device can
/// know as something else (docs/02-architecture.md §6.1, rule 3). So each commit names the ID its rows were sealed
/// with, and the store refuses it, whole, if that is no longer the installation's. It is a type, and not a habit,
/// because a commit that forgets looks like any other: here there is none to write.
struct SessionStore: Sendable {
    private let base: any RecordStore

    init(_ base: any RecordStore) {
        self.base = base
    }

    func loadAccount() async throws -> AccountRecord? { try await base.loadAccount() }

    func record(_ key: RecordKey) async throws -> StoredRecord? { try await base.record(key) }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        try await base.records(in: vaultID, kind: kind)
    }

    /// Commits `change` as `deviceID` made it: refused with `accountVersionConflict`, and nothing written, where the
    /// store names another ID.
    func commit(_ change: StoreChange, as deviceID: UUID) async throws {
        try await bound(to: deviceID).commit(change)
    }

    /// The one commit that names no device ID, because the store has none yet: the account's first.
    func create(_ account: AccountRecord, with rows: [StoredRecord]) async throws {
        try await base.commit(StoreChange(account: .create(account), upserts: rows))
    }

    /// The store for a caller that commits by itself as `deviceID`: every commit it makes is `commit(_:as:)`.
    func bound(to deviceID: UUID) -> any RecordStore {
        DeviceBoundStore(base: base, deviceID: deviceID)
    }
}

/// See `SessionStore.bound(to:)`.
private struct DeviceBoundStore: RecordStore {
    let base: any RecordStore
    let deviceID: UUID

    func loadAccount() async throws -> AccountRecord? { try await base.loadAccount() }

    func record(_ key: RecordKey) async throws -> StoredRecord? { try await base.record(key) }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        try await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        var change = change
        change.expectedDeviceID = deviceID
        try await base.commit(change)
    }

    func eraseAll() async throws { try await base.eraseAll() }
}

extension VaultSession {
    /// The store the session's own writes go through. With sync on, a `DeletionRecordingStore`, so every deletion
    /// the person makes becomes an explicit tombstone for the sync layer to publish; the sync engine is given the store
    /// without it, so the deletions it applies are not published again (docs/02-architecture.md §7.1). Every commit
    /// through either names the account's device ID (`SessionStore`).
    func writer(for account: AccountRecord) -> any RecordStore {
        let store = store.bound(to: account.deviceID)
        guard let syncState else { return store }
        return DeletionRecordingStore(base: store, syncState: syncState, deviceID: account.deviceID)
    }

    /// Makes a write of the person's as the device this installation is, and once more from the start if it turned out
    /// to have become another one before the write landed (`SessionStore`): the write reads, stamps and seals again, as
    /// the account the store names then. Not as the session's copy of it, which a registration sets only after its
    /// commit. The person sees the second try's answer: what they changed is in the store, or an error and their draft.
    ///
    /// Where the store still names the same ID the conflict was about something else, and where it changes a second
    /// time nothing more is tried: `accountVersionConflict`, and nothing was written. Only for a write that is one
    /// commit, and not for what a sync does by itself (a record sealed again, a merge): that ends, and the next sync
    /// does it.
    func asThisDevice<T>(
        _ write: (_ account: AccountRecord, _ epoch: UInt64) async throws -> T
    ) async throws -> T {
        let epoch = lockEpoch
        _ = try requireKeys()
        guard let account = try await loadAccount() else { throw VaultError.noAccount }
        do {
            return try await write(account, epoch)
        } catch RecordStoreError.accountVersionConflict {
            guard let stored = try await store.loadAccount(), stored.accountID == account.accountID,
                stored.deviceID != account.deviceID
            else { throw RecordStoreError.accountVersionConflict }
            _ = try requireKeys(since: epoch)
            // Evaluated before the registration that the store now holds.
            registryView = nil
            return try await write(stored, epoch)
        }
    }
}
