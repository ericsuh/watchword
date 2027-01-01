import Foundation
import WatchwordEnvelope
import WatchwordStore

/// The record store under every session a test makes: a commit that writes a row, deletes one or journals a deletion
/// and does not say as which device fails (docs/02-architecture.md §6.1, rule 3), so a write that forgets is found by
/// any test that makes it. Creating the account is the one exception: the store has no ID to name.
public struct IdentityCheckingRecordStore: RecordStore {
    public struct Unnamed: Error {}

    private let base: any RecordStore

    public init(_ base: any RecordStore) {
        self.base = base
    }

    public func loadAccount() async throws -> AccountRecord? { try await base.loadAccount() }

    public func record(_ key: RecordKey) async throws -> StoredRecord? { try await base.record(key) }

    public func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        try await base.records(in: vaultID, kind: kind)
    }

    public func commit(_ change: StoreChange) async throws {
        if case .create = change.account { return try await base.commit(change) }
        let writesRows =
            !change.upserts.isEmpty || !change.deletions.isEmpty || !change.conditionalDeletions.isEmpty
            || !change.journal.isEmpty || !change.journalRemovals.isEmpty
        guard !writesRows || change.expectedDeviceID != nil else { throw Unnamed() }
        try await base.commit(change)
    }

    public func eraseAll() async throws { try await base.eraseAll() }
}
