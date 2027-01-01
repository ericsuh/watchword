import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordStore
import WatchwordTestSupport

/// The store as the AutoFill extension opens it (docs/02-architecture.md §10): it reads what the app made, creates and
/// migrates nothing, takes no write lock, and refuses every write.
@Suite("Record store opened for reading")
struct ReadingStoreTests {
    /// A database the app made, with an account and a record. The app's store stays open, as the app may.
    private static func made() async throws -> (url: URL, app: SQLiteRecordStore, record: StoredRecord) {
        let url = StoreFixtures.temporaryDatabaseURL()
        let app = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
        let record = StoreFixtures.record()
        try await app.commit(StoreChange(account: .create(StoreFixtures.account()), upserts: [record]))
        return (url, app, record)
    }

    private static func raw(_ url: URL) throws -> SQLiteConnection {
        try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
    }

    @Test("it reads what the app wrote, and what the app writes next")
    func reads() async throws {
        let (url, app, record) = try await Self.made()
        let reading = try SQLiteRecordStore(readingExisting: url)
        #expect(try await reading.loadAccount() == StoreFixtures.account())
        #expect(try await reading.record(record.key) == record)
        #expect(try await reading.records(in: record.vaultID, kind: record.kind) == [record])
        let second = StoreFixtures.record()
        try await app.commit(StoreChange(upserts: [second]))
        #expect(try await reading.record(second.key) == second)
    }

    /// As when the page asks for a fill and the app is not running. Whether closing the last connection removes the
    /// write-ahead log and its index depends on the SQLite (the one in macOS 27 leaves the log), so both are run: the
    /// files as they were left, and gone, when SQLite makes them again for the reader. The app opens it afterwards.
    @Test("it opens a database the app has closed, and the app opens it again", arguments: [false, true])
    func appClosed(filesGone: Bool) async throws {
        let url = StoreFixtures.temporaryDatabaseURL()
        let record = StoreFixtures.record()
        weak var closed: SQLiteRecordStore?
        do {
            let app = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
            closed = app
            try await app.commit(StoreChange(account: .create(StoreFixtures.account()), upserts: [record]))
        }
        #expect(closed == nil, "the app's store is still open: nothing is tested")
        if filesGone {
            // Closing copied the log into the database, so nothing is lost with it.
            for file in ["-wal", "-shm"].map({ url.path + $0 }) where FileManager.default.fileExists(atPath: file) {
                try FileManager.default.removeItem(atPath: file)
            }
        }
        do {
            let reading = try SQLiteRecordStore(readingExisting: url)
            #expect(try await reading.loadAccount() == StoreFixtures.account())
            #expect(try await reading.record(record.key) == record)
        }
        let app = try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy())
        let second = StoreFixtures.record()
        try await app.commit(StoreChange(upserts: [second]))
        #expect(try await app.records(in: record.vaultID, kind: record.kind).contains(record))
        #expect(try await app.record(second.key) == second)
    }

    @Test("a missing database is an error, and neither it nor its folder is created")
    func missing() throws {
        let inFolder = URL(fileURLWithPath: try StoreFixtures.physicalTemporaryPath())
        #expect(throws: SQLiteConnection.Failure.self) { _ = try SQLiteRecordStore(readingExisting: inFolder) }
        #expect(!FileManager.default.fileExists(atPath: inFolder.path))
        let noFolder = StoreFixtures.temporaryDatabaseURL()
        #expect(throws: SQLiteConnection.Failure.self) { _ = try SQLiteRecordStore(readingExisting: noFolder) }
        #expect(!FileManager.default.fileExists(atPath: noFolder.deletingLastPathComponent().path))
    }

    /// Only the app migrates. An earlier version's database opens in the app and becomes version 3; here it is refused
    /// as it is, and so is an empty file, which the app would fill.
    @Test("another schema version is refused, older or newer, and nothing is migrated", arguments: [0, 1, 2, 4])
    func otherVersions(_ version: Int) async throws {
        let (url, app, _) = try await Self.made()
        let raw = try Self.raw(url)
        try raw.execute("PRAGMA user_version = \(version)")
        #expect(throws: RecordStoreError.unsupportedSchemaVersion(version)) {
            _ = try SQLiteRecordStore(readingExisting: url)
        }
        #expect(try raw.query("PRAGMA user_version") == [[.integer(Int64(version))]])
        withExtendedLifetime(app) {}
    }

    @Test("an empty database is refused and left empty")
    func emptyDatabase() throws {
        let url = URL(fileURLWithPath: try StoreFixtures.physicalTemporaryPath())
        let raw = try Self.raw(url)
        #expect(throws: RecordStoreError.unsupportedSchemaVersion(0)) {
            _ = try SQLiteRecordStore(readingExisting: url)
        }
        #expect(try raw.query("SELECT name FROM sqlite_schema").isEmpty)
    }

    /// `schema_version` moves whenever the schema is written, by any connection.
    @Test("opening changes neither the schema nor its version")
    func schemaUntouched() async throws {
        let (url, _, _) = try await Self.made()
        let raw = try Self.raw(url)
        let before = try raw.query("PRAGMA schema_version")
        _ = try SQLiteRecordStore(readingExisting: url)
        #expect(try raw.query("PRAGMA schema_version") == before)
    }

    /// The app may hold the write lock for as long as it likes: the extension opens and reads what was committed
    /// before, with no wait for the busy timeout and no error.
    @Test("it opens and reads while the app is in the middle of a write")
    func duringAWrite() async throws {
        let (url, _, record) = try await Self.made()
        let writer = try Self.raw(url)
        try writer.execute("BEGIN IMMEDIATE")
        try writer.execute("DELETE FROM records")
        let reading = try SQLiteRecordStore(readingExisting: url)
        #expect(try await reading.record(record.key) == record)
        try writer.execute("COMMIT")
        #expect(try await reading.record(record.key) == nil)
    }

    @Test("a commit and an erase are refused and change nothing")
    func writesRefused() async throws {
        let (url, app, record) = try await Self.made()
        let reading = try SQLiteRecordStore(readingExisting: url)
        await #expect(throws: RecordStoreError.readOnly) {
            try await reading.commit(StoreChange(upserts: [StoreFixtures.record()]))
        }
        await #expect(throws: RecordStoreError.readOnly) { try await reading.eraseAll() }
        #expect(try await app.loadAccount() == StoreFixtures.account())
        #expect(try await app.records(in: record.vaultID, kind: record.kind) == [record])
    }

    /// Under the store: SQLite itself refuses, whatever statement a later bug sends.
    @Test(
        "the connection refuses every statement that changes the database",
        arguments: [
            "DELETE FROM records", "CREATE TABLE more (v INTEGER) STRICT", "DROP TABLE account",
            "PRAGMA user_version = 9", "BEGIN IMMEDIATE",
        ])
    func queryOnly(_ statement: String) async throws {
        let (url, app, record) = try await Self.made()
        let connection = try SQLiteConnection(readingExisting: SQLiteRecordStore.resolvingSymlinks(url.path))
        #expect {
            try connection.execute(statement)
        } throws: { error in
            guard case SQLiteConnection.Failure.step(code: 8, _) = error else { return false }  // SQLITE_READONLY
            return true
        }
        #expect(try await app.record(record.key) == record)
    }

    @Test("the reading connection is hardened as the app's is")
    func pragmas() async throws {
        let (url, app, _) = try await Self.made()
        let connection = try SQLiteConnection(readingExisting: SQLiteRecordStore.resolvingSymlinks(url.path))
        #expect(try connection.query("PRAGMA trusted_schema") == [[.integer(0)]])
        #expect(try connection.query("PRAGMA cell_size_check") == [[.integer(1)]])
        #expect(try connection.query("PRAGMA query_only") == [[.integer(1)]])
        withExtendedLifetime(app) {}
    }

    /// The stores the wrapper is put around.
    enum Wrapped: String, CaseIterable, CustomTestStringConvertible, Sendable {
        case inMemory
        case sqlite

        var testDescription: String { rawValue }

        func make() throws -> any RecordStore {
            switch self {
            case .inMemory: InMemoryRecordStore()
            case .sqlite:
                try SQLiteRecordStore(url: StoreFixtures.temporaryDatabaseURL(), attributes: NoFileAttributePolicy())
            }
        }
    }

    @Test("the read-only wrapper passes reads through and refuses both writes", arguments: Wrapped.allCases)
    func wrapper(_ kind: Wrapped) async throws {
        let base = try kind.make()
        let record = StoreFixtures.record()
        try await base.commit(StoreChange(account: .create(StoreFixtures.account()), upserts: [record]))
        let store = ReadOnlyRecordStore(base)
        #expect(try await store.loadAccount() == StoreFixtures.account())
        #expect(try await store.record(record.key) == record)
        #expect(try await store.records(in: record.vaultID, kind: record.kind) == [record])
        await #expect(throws: RecordStoreError.readOnly) {
            try await store.commit(StoreChange(deletions: [record.key]))
        }
        await #expect(throws: RecordStoreError.readOnly) { try await store.eraseAll() }
        #expect(try await base.record(record.key) == record)
        #expect(try await base.loadAccount() != nil)
    }
}
