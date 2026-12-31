import Foundation
import WatchwordEnvelope

/// An error of the local storage itself (a database that cannot be read or written, a row that cannot be what was
/// written), as opposed to one about what a record says. The sync engine stops a sync on one (`SyncEngine.isFatal`)
/// rather than refusing the object it was working on, which would stop that object's stream for a failure of the
/// disk. `RecordStoreError` is one, and so are the SQLite connection's failures, which the SQLite stores throw as
/// they come (review finding Z39).
public protocol StorageFailure: Error {}

extension RecordStoreError: StorageFailure {}

public enum RecordStoreError: Error, Equatable, Sendable {
    /// `AccountWrite.create` on a store that already holds an account. Creating an account must never overwrite the
    /// wrapped keyset of an existing one: that would destroy the vault.
    case accountAlreadyExists
    /// `AccountWrite.update` on a store with no account, or whose keyset version is not the one the caller read.
    case accountVersionConflict
    /// A write that would lower or repeat a record's version. Versions only move forward (SEC2); the sync layer's
    /// monotonic check (milestone 3) builds on the same rule.
    case versionRegression(recordID: UUID, stored: UInt64, attempted: UInt64)
    /// A change found a different row (or none) from the one the caller read: someone changed it in between, and
    /// replacing or deleting it now would silently undo that change.
    case versionConflict(recordID: UUID)
    /// A row whose columns cannot be what this code wrote (wrong UUID length, unknown kind). Reported, never repaired.
    case malformedRow(String)
    /// The database was written by a newer schema; this build refuses to touch it rather than misread it.
    case unsupportedSchemaVersion(Int)
    /// The database holds a table, index, trigger or view this code did not create, or a changed definition of one it
    /// did. Planted triggers can silently undo writes and deletions, so the store refuses to open.
    case unexpectedSchema(String)
    /// The write-ahead log could not be emptied (another process is reading it), so erased data may still be on disk.
    case checkpointIncomplete
    /// A write to a store opened for reading (the AutoFill extension's). Nothing was changed.
    case readOnly
}

/// How a commit changes the account header.
public enum AccountWrite: Sendable, Hashable {
    /// First write; fails with `accountAlreadyExists` if there is one.
    case create(AccountRecord)
    /// Replaces the header only if its keyset version is still `expectedKeysetVersion` (a password change racing
    /// another process must not silently lose).
    case update(AccountRecord, expectedKeysetVersion: UInt64)
}

/// How a commit changes the account record's `migration` (review of round 11, Z186). The account row is written whole, so
/// a writer that read it before an `await` and writes it back for another reason (a password change) would otherwise
/// write the migration it read: bring back a move that was cleared meanwhile, which then ran again, or clear one recorded
/// meanwhile. By default the stored value is kept, whatever the record passed says; only the two writes that mean to
/// change it say so.
public enum MigrationWrite: Sendable, Hashable {
    /// The migration the store holds stays; for `AccountWrite.create`, where there is none, the record's own is written.
    case keep
    /// Written: the commit that names a new device ID records the move from the old one (Z181).
    case set(DeviceMigration)
    /// Removed: the move is complete, or was not this session's.
    case clear
}

/// What a writer read, and so what the store must still hold for its change to apply.
///
/// A row is named by itself, its envelope included, never by its version number (docs/02-architecture.md §7.6). Two
/// devices can write the same number, one device can merge different edits under one number, and a shared vault's
/// take-out can put such a row in another's place without a higher number (§8.10). The writer holds the row it read and
/// a store reads the whole row to check it, so naming it by its bytes costs a comparison and no hash.
public enum RecordExpectation: Sendable, Hashable {
    /// No record under the key.
    case absent
    /// Exactly this row.
    case row(StoredRecord)

    /// What was read: the row, or that there was none.
    public static func asRead(_ row: StoredRecord?) -> RecordExpectation {
        row.map { .row($0) } ?? .absent
    }

    /// Whether `found`, what the store holds under the key now, is what was read.
    public func isMet(by found: StoredRecord?) -> Bool {
        switch self {
        case .absent: found == nil
        case .row(let expected): found == expected
        }
    }
}

/// One atomic change to the store.
public struct StoreChange: Sendable, Hashable {
    public var account: AccountWrite?
    /// What becomes of the account record's `migration`: kept unless the change says otherwise (`MigrationWrite`).
    /// Anything but `.keep` needs an account in the store or written by this change.
    public var migration: MigrationWrite
    public var upserts: [StoredRecord]
    public var deletions: [RecordKey]
    /// Deletions that apply only if the store still holds exactly these rows; any other row, or none, fails the whole
    /// change with `versionConflict`.
    public var conditionalDeletions: [StoredRecord]
    /// Preconditions on records, checked before anything is written; any mismatch fails the whole change with
    /// `versionConflict`. A writer that read a record before an `await` names what it read, so a change that landed in
    /// between (the person saving the same item while sync merges it) is not silently overwritten by a version that
    /// happens to be higher (docs/02-architecture.md §7.1).
    public var expectations: [RecordKey: RecordExpectation]
    /// The device ID the stored account record must still name for the change to apply (`accountVersionConflict`
    /// otherwise): a registration that read the record before an `await` names the ID it replaces, so that one finished
    /// meanwhile under another new ID is not replaced in its turn (review of round 13, L-b).
    public var expectedDeviceID: UUID?

    public init(
        account: AccountWrite? = nil, migration: MigrationWrite = .keep, upserts: [StoredRecord] = [],
        deletions: [RecordKey] = [], conditionalDeletions: [StoredRecord] = [],
        expectations: [RecordKey: RecordExpectation] = [:], expectedDeviceID: UUID? = nil
    ) {
        self.account = account
        self.migration = migration
        self.upserts = upserts
        self.deletions = deletions
        self.conditionalDeletions = conditionalDeletions
        self.expectations = expectations
        self.expectedDeviceID = expectedDeviceID
    }
}

/// The local ciphertext store port (docs/02-architecture.md §6, §15). It sees envelopes and storage locations only;
/// nothing it holds is readable without the keys, which never pass through it.
///
/// Implementations: `InMemoryRecordStore` (tests, previews, UI-test launches) and `SQLiteRecordStore` (the App Group
/// database), held to one contract (`RecordStoreContract`). An implementation keeps rows and decides nothing: what a
/// change does is its `StoreChange.plan`.
public protocol RecordStore: Sendable {
    func loadAccount() async throws -> AccountRecord?
    func record(_ key: RecordKey) async throws -> StoredRecord?
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord]
    /// Applies `change`'s plan (`StoreChange.plan`) atomically, over what the store holds in that same step: all of it,
    /// or, where it is refused or a write fails, none of it.
    func commit(_ change: StoreChange) async throws
    /// Removes every account and record (PRD F10.3).
    func eraseAll() async throws
}

extension StoreChange {
    /// What a change does to a store: all an implementation writes, in this order, in one atomic step
    /// (docs/02-architecture.md §6). Only `plan(currentAccount:existing:)` makes one.
    package struct Plan: Sendable, Hashable {
        /// The account row to store, its migration included; `nil` where the row is left as it is.
        package let account: AccountRecord?
        /// Every key to delete, whether or not there is a row.
        package let deletions: [RecordKey]
        /// The rows to put, each in place of any row under its key, a later one in place of an earlier.
        package let upserts: [StoredRecord]

        fileprivate init(account: AccountRecord?, deletions: [RecordKey], upserts: [StoredRecord]) {
            self.account = account
            self.deletions = deletions
            self.upserts = upserts
        }
    }

    /// The plan of this change over what the store holds, or the reason it is refused (`RecordStoreError`).
    ///
    /// Every decision about a change is made here, on the values read, so that no implementation makes one. An
    /// implementation calls it inside the transaction that writes the plan, with what it reads there: nothing the
    /// change was checked against may move before it is written. An error means that nothing is written.
    ///
    /// - Parameter existing: The row the store holds under a key. The row and not its version, because a version number
    ///   names no row (§7.6).
    package func plan(
        currentAccount: AccountRecord?, existing: (RecordKey) throws -> StoredRecord?
    ) throws -> Plan {
        let accountRow = try accountRow(over: currentAccount)
        if let expectedDeviceID, currentAccount?.deviceID != expectedDeviceID {
            throw RecordStoreError.accountVersionConflict
        }
        for row in conditionalDeletions where try existing(row.key) != row {
            throw RecordStoreError.versionConflict(recordID: row.recordID)
        }
        if let refusal = firstUnmetExpectation(existing) { throw refusal }
        for record in upserts {
            if let stored = try existing(record.key)?.version, record.version <= stored {
                throw RecordStoreError.versionRegression(
                    recordID: record.recordID, stored: stored, attempted: record.version)
            }
        }
        return Plan(
            account: accountRow, deletions: deletions + conditionalDeletions.map(\.key), upserts: upserts)
    }

    /// Why the change is refused for its expectations, `nil` where each is met: of those that are not, the reason of the
    /// one whose record sorts first, so that the error does not depend on a dictionary's order. A row that cannot be
    /// read meets none, and its own error is the reason. Only what is not met is put in order: a sync's commit names
    /// thousands of rows and meets all of them.
    private func firstUnmetExpectation(_ existing: (RecordKey) throws -> StoredRecord?) -> (any Error)? {
        var first: (key: RecordKey, reason: any Error)?
        for (key, expectation) in expectations {
            if let first, !Self.precedes(key, first.key) { continue }
            do {
                if expectation.isMet(by: try existing(key)) { continue }
                first = (key, RecordStoreError.versionConflict(recordID: key.recordID))
            } catch {
                first = (key, error)
            }
        }
        return first?.reason
    }

    /// The account row to store over `currentAccount`: the one this change writes, or the current one where only its
    /// migration changes. The migration is what `migration` says and otherwise the stored one, never the copy a writer
    /// read before its awaits (review of round 11, Z186).
    private func accountRow(over currentAccount: AccountRecord?) throws -> AccountRecord? {
        var row: AccountRecord
        switch account {
        case .create(let written):
            guard currentAccount == nil else { throw RecordStoreError.accountAlreadyExists }
            row = written
        case .update(let written, let expected):
            guard let currentAccount, currentAccount.keysetVersion == expected else {
                throw RecordStoreError.accountVersionConflict
            }
            row = written
            row.migration = currentAccount.migration
        case nil:
            guard migration != .keep else { return nil }
            guard let currentAccount else { throw RecordStoreError.accountVersionConflict }
            row = currentAccount
        }
        switch migration {
        case .keep: break
        case .set(let written): row.migration = written
        case .clear: row.migration = nil
        }
        return row
    }

    private static func precedes(_ a: RecordKey, _ b: RecordKey) -> Bool {
        let (first, second) = (a.recordID.uuidString, b.recordID.uuidString)
        return first == second ? a.kind.rawValue < b.kind.rawValue : first < second
    }
}
