import Foundation
import WatchwordEnvelope

/// A record store that can be read and never written: what the AutoFill extension's session is given
/// (docs/02-architecture.md §10). The session's role skips every write; this refuses one it missed, whatever store is
/// underneath.
public struct ReadOnlyRecordStore: RecordStore {
    private let base: any RecordStore

    public init(_ base: any RecordStore) {
        self.base = base
    }

    public func loadAccount() async throws -> AccountRecord? { try await base.loadAccount() }

    public func record(_ key: RecordKey) async throws -> StoredRecord? { try await base.record(key) }

    public func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        try await base.records(in: vaultID, kind: kind)
    }

    public func commit(_ change: StoreChange) async throws { throw RecordStoreError.readOnly }

    public func eraseAll() async throws { throw RecordStoreError.readOnly }
}
