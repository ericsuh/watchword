import Foundation
import SecureMemory
import Testing
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordCommonServices

@Suite("SQLite sync state store")
struct SQLiteSyncStateStoreTests {
    @Test("everything survives closing and reopening the database")
    func persistence() async throws {
        let url = StateStoreFixtures.temporaryURL()
        let deletion = PendingDeletion(
            stamp: RecordStamp(version: 4, device: SyncFixtures.deviceA, deleted: true),
            record: StateStoreFixtures.record(1))
        do {
            let store = try SQLiteSyncStateStore(url: url)
            try store.saveState(StateStoreFixtures.state())
            try store.addPendingDeletion(deletion)
            try store.quarantine(SyncFixtures.entry(3), vaultID: SyncFixtures.vault)
        }
        let reopened = try SQLiteSyncStateStore(url: url)
        #expect(try reopened.loadState(vaultID: SyncFixtures.vault) == StateStoreFixtures.state())
        #expect(try reopened.pendingDeletions(vaultID: SyncFixtures.vault) == [deletion.record.key: deletion])
        #expect(try reopened.quarantined(vaultID: SyncFixtures.vault) == [SyncFixtures.entry(3)])
    }

    @Test("a state row that does not decode is no state, so the next sync replays the log")
    func damagedStateIsAbsent() throws {
        let url = StateStoreFixtures.temporaryURL()
        let store = try SQLiteSyncStateStore(url: url)
        try store.saveState(StateStoreFixtures.state())
        let raw = try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
        try raw.query("UPDATE sync_state SET state = ?", [.blob(Array("{not json".utf8))])
        #expect(try store.loadState(vaultID: SyncFixtures.vault) == nil)
    }

    @Test("a state row moved under another vault is no state of that vault")
    func stateOfAnotherVaultIsAbsent() throws {
        let url = StateStoreFixtures.temporaryURL()
        let store = try SQLiteSyncStateStore(url: url)
        try store.saveState(StateStoreFixtures.state())
        let raw = try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
        let other = SyncFixtures.deviceA  // any ID but the vault's
        try raw.query("UPDATE sync_state SET vault_id = ?", [SQLiteRecordStore.value(other)])
        #expect(try raw.query("SELECT count(*) FROM sync_state") == [[.integer(1)]])
        #expect(try store.loadState(vaultID: other) == nil)
    }

    /// Deleted rows' pages stay in the write-ahead log until a checkpoint empties it, and what a sync downloaded is an
    /// envelope (F10.3). Another connection is open, as the extension's is: a last connection that closes removes the log.
    @Test("eraseAll leaves nothing of the envelopes in the database or its write-ahead log")
    func eraseEmptiesTheLog() throws {
        let url = StateStoreFixtures.temporaryURL()
        let store = try SQLiteSyncStateStore(url: url)
        let marker = Array("an envelope this device kept aside".utf8)
        var record = StateStoreFixtures.record(1)
        record.envelope = marker
        try store.addPendingDeletion(
            PendingDeletion(stamp: RecordStamp(version: 4, device: SyncFixtures.deviceA, deleted: true), record: record)
        )
        let other = try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
        func holds(_ suffix: String) throws -> Bool {
            try Data(contentsOf: URL(fileURLWithPath: url.path + suffix)).range(of: Data(marker)) != nil
        }
        #expect(try holds("-wal"))
        try store.eraseAll()
        #expect(try Data(contentsOf: URL(fileURLWithPath: url.path + "-wal")).isEmpty)
        for suffix in ["", "-shm"] { #expect(try !holds(suffix), "sync.sqlite\(suffix)") }
        other.close()
    }

    @Test("a planted trigger makes the database refuse to open (review finding S1)")
    func plantedTrigger() throws {
        let url = StateStoreFixtures.temporaryURL()
        _ = try SQLiteSyncStateStore(url: url)
        let raw = try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
        try raw.execute(
            "CREATE TRIGGER keep BEFORE DELETE ON pending_deletions BEGIN SELECT RAISE(IGNORE); END")
        raw.close()
        #expect(throws: RecordStoreError.unexpectedSchema("keep")) { _ = try SQLiteSyncStateStore(url: url) }
    }

    @Test("a version 1 database gains the stash table and keeps what it held")
    func migratesFromVersion1() throws {
        let url = StateStoreFixtures.temporaryURL()
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let directory = try SQLiteRecordStore.resolvingSymlinks(url.deletingLastPathComponent().path)
        let path = URL(fileURLWithPath: directory, isDirectory: true).appendingPathComponent(url.lastPathComponent)
        let raw = try SQLiteConnection(path: path.path)
        for table in [
            SQLiteSyncStateStore.stateTable, SQLiteSyncStateStore.stagedTable, SQLiteSyncStateStore.pendingTable,
            SQLiteSyncStateStore.legacyQuarantineTable,
        ] {
            try raw.execute(table)
        }
        // What an earlier version had kept aside: a live version and a deletion.
        let kept = [SyncFixtures.entry(3, version: 1 << 40), SyncFixtures.entry(4, version: 7, deleted: true)]
        for entry in kept {
            try raw.query(
                """
                INSERT INTO quarantine (vault_id, record_id, kind, key_id, version, device_id, envelope, erasure)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    SQLiteRecordStore.value(SyncFixtures.vault), SQLiteRecordStore.value(entry.recordID),
                    .integer(Int64(entry.kind.rawValue)), SQLiteRecordStore.value(entry.keyID),
                    .integer(Int64(bitPattern: entry.version)), SQLiteRecordStore.value(entry.device),
                    entry.envelope.map(SQLiteValue.blob) ?? .null, .blob(entry.erasure),
                ])
        }
        try raw.execute("PRAGMA user_version = 1")
        raw.close()

        let store = try SQLiteSyncStateStore(url: url)
        try store.saveState(StateStoreFixtures.state())
        #expect(try store.stash(vaultID: SyncFixtures.vault) == nil)
        let bytes = StashFixtures.stash().encoded()
        try store.saveStash(bytes, vaultID: SyncFixtures.vault)
        let reopened = try SQLiteSyncStateStore(url: url)
        #expect(try reopened.stash(vaultID: SyncFixtures.vault) == bytes)
        #expect(try reopened.loadState(vaultID: SyncFixtures.vault) == StateStoreFixtures.state())
        let version = try SQLiteConnection(path: path.path).query("PRAGMA user_version").first?.first
        #expect(version == .integer(3))
        // The quarantine is carried into the indexed table (Z27): nothing kept is lost, and each entry is found.
        #expect(try reopened.quarantined(vaultID: SyncFixtures.vault) == kept)
        for entry in kept {
            #expect(try reopened.holdsQuarantined(entry, vaultID: SyncFixtures.vault))
            #expect(try !reopened.quarantine(entry, vaultID: SyncFixtures.vault))
        }
        #expect(try reopened.quarantineUsage(vaultID: SyncFixtures.vault).entries == 2)
    }

    @Test("a database from a newer schema is refused, not misread")
    func newerSchema() throws {
        let url = StateStoreFixtures.temporaryURL()
        _ = try SQLiteSyncStateStore(url: url)
        try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path)).execute("PRAGMA user_version = 4")
        #expect(throws: RecordStoreError.unsupportedSchemaVersion(4)) { _ = try SQLiteSyncStateStore(url: url) }
    }
}
