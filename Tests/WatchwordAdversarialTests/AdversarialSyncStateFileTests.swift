import Foundation
import SecureMemory
import Testing
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordCommonServices
@testable import WatchwordSync

/// The quarantine as `sync.sqlite` holds it, under someone who can edit the file (A8) and under a writer who crafts
/// entries for it (docs/06-adversarial-review.md §Z, Z27, Z39, Z141, Z147). Each edit goes through a raw connection,
/// as such an attacker would make it.
extension AdversarialSyncTests {
    static func rawConnection(_ url: URL) throws -> SQLiteConnection {
        try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(url.path))
    }

    /// A store of two devices' entries: three of `SyncFixtures.deviceA` (rowids 1 to 3) and one of `deviceB`.
    static func stateFile() throws -> (store: SQLiteSyncStateStore, url: URL, entries: [SyncEntry]) {
        let url = StateStoreFixtures.temporaryURL()
        let store = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let entries = [
            SyncFixtures.entry(1), SyncFixtures.entry(2), SyncFixtures.entry(3),
            SyncFixtures.entry(4, device: SyncFixtures.deviceB),
        ]
        for entry in entries { try store.quarantine(entry, vaultID: SyncFixtures.vault) }
        return (store, url, entries)
    }

    /// The share of a device whose stored sizes cannot be believed: past every cap of the engine, the vault's too, so
    /// that nothing more of any device's versions is kept in that vault (`plantedSizeThroughTheEngine`), and far below
    /// `Int.max`, so that nothing added to it overflows.
    static let fullShare = QuarantineUsage.Share(entries: 3, bytes: SQLiteSyncStateStore.maximumCountedBytes)

    // MARK: - Stored sizes (Z39, Z297)

    /// Threat: A8, with write access to `sync.sqlite`, sets the stored sizes of kept entries, so as to trap or stop
    /// every sync of the vault (a sum past `Int64.max`), or to make room past the quarantine's cap on bytes (a
    /// negative size taken from what the other entries hold). The sum was clamped, and not each row: both worked
    /// wherever the device had another entry (Z297). A size no entry can have makes the device's share full, whatever
    /// its other rows say, and counting never fails for it. The other device's share is counted as it is, but the
    /// vault's total is past its cap too.
    @Test(
        "a stored size no entry can have counts as full, beside any others",
        arguments: [
            [.max], [.min], [-1], [(1 << 40) + 1],
            [.max, .max], [.max, .max, .max], [.min, .min], [.max, .min], [-1, 1 << 30], [.min + 1, .max, 5],
        ] as [[Int64]])
    func plantedSizes(_ sizes: [Int64]) throws {
        let (store, url, entries) = try Self.stateFile()
        let raw = try Self.rawConnection(url)
        for (index, size) in sizes.enumerated() {
            try raw.query(
                "UPDATE quarantine_entries SET size = ? WHERE rowid = ?", [.integer(size), .integer(Int64(index + 1))])
        }
        var usage = try store.quarantineUsage(vaultID: SyncFixtures.vault)
        #expect(
            usage.devices == [
                SyncFixtures.deviceA: Self.fullShare,
                SyncFixtures.deviceB: .init(entries: 1, bytes: entries[3].storedLength),
            ])
        let configuration = SyncTestClient.configuration
        #expect(Self.fullShare.bytes > configuration.maximumQuarantinedBytesPerAuthor)
        #expect(Self.fullShare.bytes > configuration.maximumQuarantinedBytes)
        usage.add(entries[0])
        #expect(usage.bytes == Self.fullShare.bytes + entries[0].storedLength + entries[3].storedLength)
    }

    /// Threat: none; the other side of the clamp. Sizes that entries can have are counted as they are, up to the last
    /// byte the clamp allows, and so is an entry that costs nothing.
    @Test(
        "sizes up to the most that is counted are summed exactly",
        arguments: zip(
            [[0, 0, 0], [0, 1, 2], [(1 << 40) - 2, 1, 0], [(1 << 40) - 1, 1, 0], [1 << 40, 0, 0]] as [[Int64]],
            [0, 3, (1 << 40) - 1, 1 << 40, 1 << 40]))
    func honestSizes(_ sizes: [Int64], _ sum: Int) throws {
        let (store, url, _) = try Self.stateFile()
        let raw = try Self.rawConnection(url)
        for (index, size) in sizes.enumerated() {
            try raw.query(
                "UPDATE quarantine_entries SET size = ? WHERE rowid = ?", [.integer(size), .integer(Int64(index + 1))])
        }
        let usage = try store.quarantineUsage(vaultID: SyncFixtures.vault)
        #expect(usage.devices[SyncFixtures.deviceA] == .init(entries: 3, bytes: sum))
    }

    /// Threat: A8, past the schema: SQLite refuses a size that is not an integer in this table (`STRICT`), but someone
    /// with the file can put a table with no type on `size` in its place, in ordinary SQL, while the app has the file
    /// open; the schema is checked when the store opens. A size that is no integer is no size: it counts as full, never
    /// as nothing, and what was kept is still listed. The next open refuses such a file.
    @Test(
        "a stored size that is not an integer counts as full",
        arguments: [.null, .real(0.5), .text("0"), .text("abc"), .blob([1])] as [SQLiteValue])
    func sizeThatIsNoInteger(_ size: SQLiteValue) throws {
        let (store, url, entries) = try Self.stateFile()
        let raw = try Self.rawConnection(url)
        #expect(throws: SQLiteConnection.Failure.self) {
            try raw.query("UPDATE quarantine_entries SET size = ? WHERE rowid = 1", [.text("abc")])
        }
        let honest = try store.quarantineUsage(vaultID: SyncFixtures.vault)
        let loose = SQLiteSyncStateStore.quarantineTable
            .replacingOccurrences(of: "TABLE quarantine_entries", with: "TABLE loose")
            .replacingOccurrences(of: "size INTEGER NOT NULL", with: "size")
            .replacingOccurrences(of: "STRICT", with: "")
        try raw.transaction {
            try raw.execute(loose)
            try raw.execute("INSERT INTO loose SELECT * FROM quarantine_entries ORDER BY rowid")
            try raw.execute("DROP TABLE quarantine_entries")
            try raw.execute("ALTER TABLE loose RENAME TO quarantine_entries")
            try raw.execute(SQLiteSyncStateStore.quarantineIndex)
        }
        #expect(try store.quarantineUsage(vaultID: SyncFixtures.vault) == honest, "the looser table is read as it is")
        try raw.query("UPDATE quarantine_entries SET size = ? WHERE rowid = 1", [size])
        try #require(try raw.query("SELECT size FROM quarantine_entries WHERE rowid = 1") == [[size]])
        #expect(
            try store.quarantineUsage(vaultID: SyncFixtures.vault).devices == [
                SyncFixtures.deviceA: Self.fullShare,
                SyncFixtures.deviceB: .init(entries: 1, bytes: entries[3].storedLength),
            ])
        #expect(try store.quarantined(vaultID: SyncFixtures.vault) == entries, "what was kept is still listed")
        #expect(throws: RecordStoreError.unexpectedSchema("quarantine_entries")) {
            _ = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        }
    }

    /// The jump of these tests, and a snapshot due from this device by 17 uncovered segments of one other device.
    static func snapshotDueConfiguration() -> SyncConfiguration {
        var configuration = Self.jumpConfiguration()
        configuration.snapshotThreshold = 4
        return configuration
    }

    /// Threat: A8, with write access to `sync.sqlite`, sets the size of one kept entry of one device to -1. The engine
    /// checks the vault's total as well as the writing device's share, so the whole vault's quarantine reads as full:
    /// nothing more is kept aside in it, whichever device wrote it. That is the side to err on (the quarantine's caps
    /// hold), and none of it is silent: each version left out is counted, its device remembered, no snapshot covers it,
    /// and the log is not replayed at every sync, only once the person has discarded the entry with that size.
    @Test("one planted size fills the vault's quarantine for every device, counted, and no replay at every sync")
    func plantedSizeThroughTheEngine() async throws {
        let f = try await Self.fixture()
        let author = await f.writer.keyring
        var versions: [SyncEntry] = []
        for index in 1...17 {
            var far = Self.login("Far ahead \(index)", password: "v")
            far.version = 900
            far = ItemMerge.stamped(far, previous: nil, revision: Revision(version: 900, device: Self.a))
            versions.append(SyncEntry(try await author.sealItem(far)))
        }
        for (index, entry) in versions.enumerated() {
            try await f.plant(
                SyncPayload(
                    kind: .segment, vaultID: Self.vault, author: Self.a, number: UInt64(index + 1), vector: [:],
                    entries: [entry]),
                signedBy: author)
        }
        // Two entries of another device: in a sum of their sizes, the planted -1 would only take from the other's.
        let url = StateStoreFixtures.temporaryURL()
        let state = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let kept = [
            SyncFixtures.entry(1, device: SyncFixtures.deviceB), SyncFixtures.entry(2, device: SyncFixtures.deviceB),
        ]
        for entry in kept { try state.quarantine(entry, vaultID: Self.vault) }
        try Self.rawConnection(url).query("UPDATE quarantine_entries SET size = -1 WHERE rowid = 1")
        let device = SyncFixtures.deviceC
        await f.keys.trust(device: device)
        let keyring = FakeSyncKeyring(deviceID: device, keys: f.keys)
        let engine = SyncEngine(
            vaultID: Self.vault, deviceID: device, store: InMemoryRecordStore(), syncState: state,
            transport: f.transport, keyring: keyring, merger: FakeItemMerger(keyring: keyring),
            configuration: Self.snapshotDueConfiguration())

        let first = try await engine.sync()
        #expect(first.quarantined.count == 17)
        #expect(first.quarantineFull == 17, "a version kept nowhere was not counted")
        #expect(try state.quarantined(vaultID: Self.vault) == kept)
        #expect(try state.loadState(vaultID: Self.vault)?.quarantineDropped == [Self.a])
        for _ in 0..<2 {
            let again = try await engine.sync()
            #expect(again.fetched == 0 && again.quarantineFull == 0, "the whole log was replayed for nothing")
            #expect(again.snapshotWithheldForQuarantine, "no snapshot was due, so none was withheld")
            #expect(again.snapshotsWritten == 0, "a snapshot covered a version kept nowhere")
        }

        try state.discardQuarantined([kept[0]], vaultID: Self.vault)
        let offered = try await engine.sync()
        #expect(offered.fetched > 0 && offered.quarantineFull == 0, "the log was never offered again")
        #expect(try state.quarantined(vaultID: Self.vault) == [kept[1]] + versions)
        #expect(try state.loadState(vaultID: Self.vault)?.quarantineDropped == [])
    }

    // MARK: - The migration to schema version 3 (Z39, Z298)

    /// A `sync.sqlite` of schema version 1 with `count` entries aside, one row each from rowid 1, and what they are.
    /// `WatchwordCommonServicesTests` builds its own (`LegacyQuarantineDatabase`): the tables' SQL is internal to
    /// `WatchwordCommonServices`, which `WatchwordTestSupport` may not name, so two test targets cannot share one.
    static func legacyStateFile(count: Int) throws -> (url: URL, entries: [SyncEntry]) {
        let url = StateStoreFixtures.temporaryURL()
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let raw = try SQLiteConnection(
            path: SQLiteRecordStore.resolvingSymlinks(url.deletingLastPathComponent().path) + "/sync.sqlite")
        for table in [
            SQLiteSyncStateStore.stateTable, SQLiteSyncStateStore.stagedTable, SQLiteSyncStateStore.pendingTable,
            SQLiteSyncStateStore.legacyQuarantineTable, "PRAGMA user_version = 1",
        ] {
            try raw.execute(table)
        }
        let entries = (1...count).map { SyncFixtures.entry(UInt8($0)) }
        for entry in entries {
            try raw.query(
                """
                INSERT INTO quarantine (vault_id, record_id, kind, key_id, version, device_id, envelope, erasure)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    SQLiteRecordStore.value(SyncFixtures.vault), SQLiteRecordStore.value(entry.recordID),
                    .integer(Int64(entry.kind.rawValue)), SQLiteRecordStore.value(entry.keyID),
                    .integer(Int64(bitPattern: entry.version)), SQLiteRecordStore.value(entry.device),
                    .blob(entry.envelope ?? []), .blob(entry.erasure),
                ])
        }
        return (url, entries)
    }

    /// Threat: A8, with write access to a `sync.sqlite` of an earlier version before the app that migrates it first
    /// opens it. A rowid is any 64-bit integer; SQLite gives out positive ones, and someone with the file can write
    /// the rest. The migration began above -1 and drops the table it read, so a row it passed over was gone, with
    /// nothing reported, where a row that cannot be read is reported and never dropped (Z298). Every row is carried, at
    /// the ends of the range too.
    @Test("the migration carries every row, whatever its rowid")
    func rowidsAtTheEnds() throws {
        let (url, entries) = try Self.legacyStateFile(count: 20)
        let raw = try Self.rawConnection(url)
        let planted: [(Int64, Int64)] = [(1, .min), (2, .min + 1), (3, -40), (4, -1), (5, 0), (20, .max)]
        for (rowid, moved) in planted {
            try raw.query("UPDATE quarantine SET rowid = ? WHERE rowid = ?", [.integer(moved), .integer(rowid)])
        }
        raw.close()
        let store = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        #expect(try store.quarantined(vaultID: SyncFixtures.vault) == entries)
    }

    /// Threat: A8, as above, with a row on the second page that does not read as an entry: a record kind this version
    /// does not know. It is carried like the rest, counted, and reported whenever its vault's quarantine is listed;
    /// the rows after it are carried too, and another vault's are listed as before.
    @Test("a row the migration cannot read is carried and reported, and stops no other")
    func unreadableRowIsCarried() throws {
        let (url, entries) = try Self.legacyStateFile(count: 40)
        let raw = try Self.rawConnection(url)
        try raw.query("UPDATE quarantine SET kind = 99 WHERE rowid = 18")
        try raw.query(
            "UPDATE quarantine SET vault_id = ? WHERE rowid > 30", [SQLiteRecordStore.value(SyncFixtures.otherVault)])
        raw.close()
        let store = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        #expect(throws: RecordStoreError.malformedRow("kind")) { try store.quarantined(vaultID: SyncFixtures.vault) }
        let usage = try store.quarantineUsage(vaultID: SyncFixtures.vault)
        #expect(usage.entries == 30 && usage.bytes == entries.prefix(30).reduce(0) { $0 + $1.storedLength })
        for (index, entry) in entries.prefix(30).enumerated() {
            #expect(try store.holdsQuarantined(entry, vaultID: SyncFixtures.vault) == (index != 17))
        }
        #expect(try store.quarantined(vaultID: SyncFixtures.otherVault) == Array(entries[30...]))
    }

    /// Threat: A8, as above, with a trigger planted in the earlier database. The schema is checked after the
    /// migration has run, so the refusal must take all of it back: the earlier rows are still there, in their table,
    /// and are carried once the file is what it should be.
    @Test("a refused database keeps the earlier rows, and carries them when it opens")
    func refusedMigrationTakesNothing() throws {
        let (url, entries) = try Self.legacyStateFile(count: 20)
        let raw = try Self.rawConnection(url)
        try raw.execute("CREATE TRIGGER keep BEFORE DELETE ON pending_deletions BEGIN SELECT RAISE(IGNORE); END")
        #expect(throws: RecordStoreError.unexpectedSchema("keep")) {
            _ = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        }
        #expect(try raw.query("SELECT COUNT(*) FROM quarantine") == [[.integer(20)]])
        #expect(try raw.query("PRAGMA user_version") == [[.integer(1)]])
        try raw.execute("DROP TRIGGER keep")
        raw.close()
        #expect(
            try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy()).quarantined(
                vaultID: SyncFixtures.vault) == entries)
    }

    // MARK: - A crowded digest (Z39, Z141, Z147)

    /// Threat: A8, with write access to `sync.sqlite`, gives sixteen kept rows the lookup digest of a version it wants
    /// left out. The version is not kept, and the caller is told so by both answers, never "held already"; the rows
    /// themselves are still listed for the person, and another vault keeps the version.
    @Test("rows planted under a digest keep an entry out, and the caller is told")
    func plantedDigest() throws {
        let url = StateStoreFixtures.temporaryURL()
        let store = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let wanted = SyncFixtures.entry(40)
        let rows = (1...16).map { SyncFixtures.entry(UInt8($0)) }
        for row in rows { try store.quarantine(row, vaultID: SyncFixtures.vault) }
        let raw = try Self.rawConnection(url)
        let digest = SQLiteValue.integer(Int64(bitPattern: wanted.quarantineDigest))
        try raw.query("UPDATE quarantine_entries SET digest = ?", [digest])
        #expect(try !store.quarantine(wanted, vaultID: SyncFixtures.vault))
        #expect(try !store.holdsQuarantined(wanted, vaultID: SyncFixtures.vault))
        #expect(try store.quarantined(vaultID: SyncFixtures.vault) == rows)
        #expect(try store.quarantine(wanted, vaultID: SyncFixtures.otherVault))
        try raw.execute("DELETE FROM quarantine_entries WHERE rowid = 9")
        #expect(try store.quarantine(wanted, vaultID: SyncFixtures.vault))
    }

    /// Threat: a device of the account, or a member (A4), who crafts seventeen versions that share one digest, which
    /// takes no more than writing 24 bytes of each, and publishes them too far ahead to be merged, so that this device
    /// keeps them aside in the store the app uses. Sixteen are kept; the last is counted and remembered as kept
    /// nowhere, no snapshot covers it, and the log is not replayed for it at every sync, only once the person has
    /// discarded an entry.
    @Test("versions crafted to crowd a digest cost one version, counted, and no replay at every sync")
    func craftedDigestThroughTheEngine() async throws {
        let f = try await Self.fixture()
        let author = await f.writer.keyring
        var far = Self.login("Far ahead", password: "v")
        far.version = 900
        far = ItemMerge.stamped(far, previous: nil, revision: Revision(version: 900, device: Self.a))
        let crafted = CrowdedDigestFixtures.entries(SyncEntry(try await author.sealItem(far)), count: 17)
        try #require(Set(crafted).count == 17 && Set(crafted.map(\.quarantineDigest)).count == 1)
        for (index, entry) in crafted.enumerated() {
            try await f.plant(
                SyncPayload(
                    kind: .segment, vaultID: Self.vault, author: Self.a, number: UInt64(index + 1), vector: [:],
                    entries: [entry]),
                signedBy: author)
        }
        let state = try SQLiteSyncStateStore(
            url: StateStoreFixtures.temporaryURL(), attributes: NoFileAttributePolicy())
        let device = SyncFixtures.deviceC
        await f.keys.trust(device: device)
        let keyring = FakeSyncKeyring(deviceID: device, keys: f.keys)
        let engine = SyncEngine(
            vaultID: Self.vault, deviceID: device, store: InMemoryRecordStore(), syncState: state,
            transport: f.transport, keyring: keyring, merger: FakeItemMerger(keyring: keyring),
            configuration: Self.snapshotDueConfiguration())

        let first = try await engine.sync()
        #expect(first.quarantined.count == 17)
        #expect(first.quarantineFull == 1, "a version kept nowhere was not counted")
        #expect(try state.quarantined(vaultID: Self.vault) == Array(crafted.prefix(16)))
        #expect(try state.loadState(vaultID: Self.vault)?.quarantineDropped == [Self.a])
        #expect(try state.loadState(vaultID: Self.vault)?.quarantineCrowded == 16)
        for _ in 0..<2 {
            let again = try await engine.sync()
            #expect(again.fetched == 0 && again.quarantineFull == 0, "the whole log was replayed for nothing")
            #expect(again.snapshotWithheldForQuarantine, "no snapshot was due, so none was withheld")
            #expect(again.snapshotsWritten == 0, "a snapshot covered a version kept nowhere")
        }

        try state.discardQuarantined([crafted[0]], vaultID: Self.vault)
        #expect(try await engine.sync().fetched > 0, "the log was never offered again")
        #expect(try state.quarantineUsage(vaultID: Self.vault).entries == 16)
    }
}
