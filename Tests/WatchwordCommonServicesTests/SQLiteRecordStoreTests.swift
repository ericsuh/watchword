import Foundation
import SecureMemory
import Testing
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordCommonServices

extension StoreFixtures {
    /// A fresh path with no symlink in it, for opening a raw `SQLiteConnection` (which uses `SQLITE_OPEN_NOFOLLOW`).
    static func physicalTemporaryPath() throws -> String {
        let url = temporaryDatabaseURL()
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        return try SQLiteRecordStore.resolvingSymlinks(url.path)
    }
}

@Suite("SQLite record store")
struct SQLiteRecordStoreTests {
    @Test("its directory is protected before the database exists, and its files before it is used")
    func protectsItsFiles() throws {
        try AttributeFixtures.checkDatabase(named: "Watchword.sqlite") {
            try SQLiteRecordStore(url: $0, attributes: $1)
        }
    }

    @Test("data survives closing and reopening the database")
    func persistence() async throws {
        let url = StoreFixtures.temporaryDatabaseURL()
        let record = StoreFixtures.record()
        do {
            let store = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
            try await store.commit(StoreChange(account: .create(StoreFixtures.account()), upserts: [record]))
        }
        let reopened = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
        #expect(try await reopened.loadAccount() == StoreFixtures.account())
        #expect(try await reopened.record(record.key) == record)
    }

    @Test("a database from a newer schema is refused, not misread")
    func newerSchemaRefused() throws {
        let url = StoreFixtures.temporaryDatabaseURL()
        _ = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
        try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path)).execute("PRAGMA user_version = 4")
        #expect(throws: RecordStoreError.unsupportedSchemaVersion(4)) {
            _ = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
        }
    }

    /// Review of round 11 (Z187): schema version 2 added `device_migration` (Z181), and version 3 `given_up_devices`,
    /// `deletion_journal` and `band_state` (§6.1). A database of each earlier version (its schema objects exactly, and
    /// its `user_version`) holding an account, a record and, from version 2 on, a migration opens, keeps them, and is
    /// version 3, with nothing in the new tables and room for it.
    @Test("a database of an earlier version is upgraded to version 3 and keeps its rows", arguments: [1, 2])
    func upgradeFromEarlierVersions(_ version: Int) async throws {
        let url = StoreFixtures.temporaryDatabaseURL()
        let record = StoreFixtures.record()
        let migration = DeviceMigration(previousDeviceID: StoreFixtures.vaultB, authenticator: Array(0..<64))
        var account = StoreFixtures.account()
        if version >= 2 { account.migration = migration }
        do {
            let store = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
            try await store.commit(StoreChange(account: .create(account), upserts: [record]))
        }
        do {
            // What the version created, and nothing else: the tables later ones added are dropped.
            let connection = try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
            try connection.execute(
                "DROP TABLE given_up_devices; DROP TABLE deletion_journal; DROP TABLE band_state;")
            if version < 2 { try connection.execute("DROP TABLE device_migration") }
            try connection.execute("PRAGMA user_version = \(version)")
            let migrations: [[SQLiteValue]] = [
                [.text("device_migration"), .text(SQLiteRecordStore.migrationTable)]
            ]
            let expected: [[SQLiteValue]] =
                [
                    [.text("account"), .text(SQLiteRecordStore.accountTable)]
                ] + (version < 2 ? [] : migrations) + [
                    [.text("records"), .text(SQLiteRecordStore.recordsTable)],
                    [.text("records_by_vault"), .text(SQLiteRecordStore.recordsIndex)],
                    [.text("sqlite_autoindex_records_1"), .null],
                ]
            let schema = try connection.query("SELECT name, sql FROM sqlite_schema ORDER BY name")
            #expect(schema == expected)
            connection.close()
        }

        let reopened = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
        #expect(try await reopened.loadAccount() == account)
        #expect(try await reopened.record(record.key) == record)
        do {
            let connection = try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
            #expect(try connection.query("PRAGMA user_version") == [[.integer(3)]])
            connection.close()
        }
        #expect(try await reopened.deletionJournal(in: StoreFixtures.vaultA).isEmpty)
        let set = BandStateSet(vaultID: StoreFixtures.vaultA, set: 1)
        #expect(try await reopened.bandState(set).isEmpty)
        let deletion = DeletionJournalRow(
            key: .init(
                vaultID: StoreFixtures.vaultA, kind: EnvelopeKind.item.rawValue, recordID: record.recordID, version: 2,
                deviceID: StoreFixtures.device), bytes: [1])
        try await reopened.commit(
            StoreChange(
                migration: .set(migration), givenUp: .set([5]), conditionalDeletions: [record], journal: [deletion]),
            saving: BandStateChange(rows: [BandStateRow(set: set, part: 0, bytes: [2])]))
        (account.migration, account.givenUp) = (migration, [5])
        #expect(try await reopened.loadAccount() == account)
        #expect(try await reopened.record(record.key) == nil)
        #expect(try await reopened.deletionJournal(in: StoreFixtures.vaultA) == [deletion])
        #expect(try await reopened.bandState(set) == [0: [2]])
    }

    @Test("bound values are data, never SQL")
    func bindingIsNotInterpolation() throws {
        let connection = try SQLiteConnection(path: StoreFixtures.physicalTemporaryPath())
        try connection.execute("CREATE TABLE t (v TEXT) STRICT")
        let hostile = "x'); DROP TABLE t; --"
        try connection.query("INSERT INTO t (v) VALUES (?)", [.text(hostile)])
        #expect(try connection.query("SELECT v FROM t") == [[.text(hostile)]])
    }

    @Test("the connection is hardened: untrusted schema, cell size checks, secure delete")
    func pragmas() throws {
        let connection = try SQLiteConnection(path: StoreFixtures.physicalTemporaryPath())
        #expect(try connection.query("PRAGMA trusted_schema") == [[.integer(0)]])
        #expect(try connection.query("PRAGMA cell_size_check") == [[.integer(1)]])
        #expect(try connection.query("PRAGMA secure_delete") == [[.integer(1)]])
    }

    @Test("the connection writes ahead, which lets the app and the extension read while one of them writes")
    func writeAheadLog() throws {
        let connection = try SQLiteConnection(path: StoreFixtures.physicalTemporaryPath())
        #expect(try connection.query("PRAGMA journal_mode") == [[.text("wal")]])
    }

    /// No store's schema has a foreign key yet, so this one is the test's own.
    @Test("the connection enforces foreign keys")
    func foreignKeys() throws {
        let connection = try SQLiteConnection(path: StoreFixtures.physicalTemporaryPath())
        try connection.execute(
            """
            CREATE TABLE parent (id INTEGER PRIMARY KEY) STRICT;
            CREATE TABLE child (parent INTEGER NOT NULL REFERENCES parent (id)) STRICT;
            INSERT INTO parent (id) VALUES (1);
            """)
        try connection.query("INSERT INTO child (parent) VALUES (?)", [.integer(1)])
        #expect(throws: SQLiteConnection.Failure.self) {
            try connection.query("INSERT INTO child (parent) VALUES (?)", [.integer(2)])
        }
        #expect(try connection.query("SELECT parent FROM child") == [[.integer(1)]])
    }

    /// Asked for the length alone, so the wrapper's own check of a column it copies plays no part. A row may hold a
    /// full-size envelope and 1 MiB of other columns.
    @Test("SQLite itself refuses a value past the envelope cap and its margin")
    func valueLimit() throws {
        let connection = try SQLiteConnection(path: StoreFixtures.physicalTemporaryPath())
        let limit = Int64(SQLiteConnection.maximumValueLength + (1 << 20))
        #expect(try connection.query("SELECT length(zeroblob(?))", [.integer(limit)]) == [[.integer(limit)]])
        #expect {
            try connection.query("SELECT length(zeroblob(?))", [.integer(limit + 1)])
        } throws: { error in
            guard case SQLiteConnection.Failure.step(code: 18, _) = error else { return false }  // SQLITE_TOOBIG
            return true
        }
    }

    @Test("a closed connection refuses further use")
    func closed() throws {
        let connection = try SQLiteConnection(path: StoreFixtures.physicalTemporaryPath())
        connection.close()
        #expect(throws: SQLiteConnection.Failure.closed) { try connection.execute("SELECT 1") }
    }

    @Test("a transaction that throws is rolled back")
    func rollback() throws {
        let connection = try SQLiteConnection(path: StoreFixtures.physicalTemporaryPath())
        try connection.execute("CREATE TABLE t (v INTEGER) STRICT")
        struct Boom: Error {}
        #expect(throws: Boom.self) {
            try connection.transaction {
                try connection.query("INSERT INTO t (v) VALUES (?)", [.integer(1)])
                throw Boom()
            }
        }
        #expect(try connection.query("SELECT count(*) FROM t") == [[.integer(0)]])
    }
}
