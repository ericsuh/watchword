import Foundation
import WatchwordEnvelope

/// A `RecordStore` that keeps everything in memory. Used by tests, SwiftUI previews and UI-test launches; it holds the
/// same ciphertext the SQLite store would, so nothing about it is less safe, only less durable.
public actor InMemoryRecordStore: RecordStore, BandStateRows {
    private var account: AccountRecord?
    private var rows: [RecordKey: StoredRecord] = [:]
    private var journal: [DeletionJournalRow.Key: [UInt8]] = [:]
    private var states: [BandStateSet: [UInt32: [UInt8]]] = [:]

    public init() {}

    public func loadAccount() -> AccountRecord? {
        account
    }

    public func record(_ key: RecordKey) -> StoredRecord? {
        rows[key]
    }

    public func records(in vaultID: UUID, kind: EnvelopeKind) -> [StoredRecord] {
        rows.values.filter { $0.vaultID == vaultID && $0.kind == kind }.sorted {
            $0.recordID.uuidString < $1.recordID.uuidString
        }
    }

    public func bandState(_ set: BandStateSet) -> [UInt32: [UInt8]] {
        states[set] ?? [:]
    }

    public func deletionJournal(in vaultID: UUID) -> [DeletionJournalRow] {
        journal.filter { $0.key.vaultID == vaultID }.map { DeletionJournalRow(key: $0.key, bytes: $0.value) }
            .sorted { Self.order($0.key).lexicographicallyPrecedes(Self.order($1.key)) }
    }

    private static func order(_ key: DeletionJournalRow.Key) -> [UInt8] {
        RowBytes.uuid(key.recordID) + [key.kind] + RowBytes.number(key.version) + RowBytes.uuid(key.deviceID)
    }

    public func commit(_ change: StoreChange) throws {
        try commit(change, saving: BandStateChange())
    }

    public func commit(_ change: StoreChange, saving state: BandStateChange) throws {
        let plan = try change.plan(currentAccount: account, existing: { rows[$0] }, journalled: { journal[$0] })
        if let newAccount = plan.account {
            account = newAccount
        }
        for key in plan.deletions {
            rows[key] = nil
        }
        for record in plan.upserts {
            rows[record.key] = record
        }
        for row in plan.journalRemovals where journal[row.key] == row.bytes {
            journal[row.key] = nil
        }
        for row in plan.journal {
            journal[row.key] = row.bytes
        }
        for set in state.removals {
            states[set] = nil
        }
        for row in state.rows {
            states[row.set, default: [:]][row.part] = row.bytes
        }
    }

    public func eraseAll() {
        account = nil
        rows = [:]
        journal = [:]
        states = [:]
    }

    // MARK: - Test seams

    /// Overwrites a row without any checks: what an attacker with write access to the database file can do.
    public func tamper(_ record: StoredRecord) {
        rows[record.key] = record
    }

    /// Puts a journal row without any checks.
    public func tamper(journal row: DeletionJournalRow) {
        journal[row.key] = row.bytes
    }

    /// Overwrites the account header without any checks.
    public func tamper(account: AccountRecord) {
        self.account = account
    }

    public var allRecords: [StoredRecord] {
        Array(rows.values)
    }
}
