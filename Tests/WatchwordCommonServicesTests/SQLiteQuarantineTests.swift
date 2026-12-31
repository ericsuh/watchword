import Foundation
import SecureMemory
import Testing
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordCommonServices

/// A `sync.sqlite` as schema version 1 or 2 left it, with rows in the quarantine those versions had. The
/// adversarial suite builds its own (`legacyStateFile`): the tables' SQL is internal to `WatchwordCommonServices`,
/// which `WatchwordTestSupport` may not name, so two test targets cannot share one.
struct LegacyQuarantineDatabase {
    let url: URL
    let raw: SQLiteConnection

    init(version: Int) throws {
        url = StateStoreFixtures.temporaryURL()
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let directory = try SQLiteRecordStore.resolvingSymlinks(url.deletingLastPathComponent().path)
        raw = try SQLiteConnection(
            path: URL(fileURLWithPath: directory, isDirectory: true).appendingPathComponent(url.lastPathComponent).path)
        for table in [
            SQLiteSyncStateStore.stateTable, SQLiteSyncStateStore.stagedTable, SQLiteSyncStateStore.pendingTable,
            SQLiteSyncStateStore.legacyQuarantineTable,
        ] {
            try raw.execute(table)
        }
        if version == 2 { try raw.execute(SQLiteSyncStateStore.stashTable) }
        try raw.execute(version == 2 ? "PRAGMA user_version = 2" : "PRAGMA user_version = 1")
    }

    func insert(_ entry: SyncEntry, vaultID: UUID = SyncFixtures.vault) throws {
        try raw.query(
            """
            INSERT INTO quarantine (vault_id, record_id, kind, key_id, version, device_id, envelope, erasure)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                SQLiteRecordStore.value(vaultID), SQLiteRecordStore.value(entry.recordID),
                .integer(Int64(entry.kind.rawValue)), SQLiteRecordStore.value(entry.keyID),
                .integer(Int64(bitPattern: entry.version)), SQLiteRecordStore.value(entry.device),
                entry.envelope.map(SQLiteValue.blob) ?? .null, .blob(entry.erasure),
            ])
    }
}

/// What `SQLiteSyncStateStore` alone does with the quarantine (docs/02-architecture.md §7.5; review findings Z27, Z39,
/// Z141): the migration to schema version 3, a page of 16 rows at a time, and the cap on the entries of one digest.
/// What both stores do is in "Sync state store contract"; what a hostile file or writer does is in "sync log".
@Suite("SQLite sync state store: the quarantine")
struct SQLiteQuarantineTests {
    static let vaults = [
        SyncFixtures.vault, SyncFixtures.otherVault, UUID(uuidString: "0C0C0C0C-0000-4000-8000-00000000000C")!,
    ]
    static let devices = [SyncFixtures.deviceA, SyncFixtures.deviceB, SyncFixtures.deviceC]

    /// The `index`th entry kept aside, unlike every other: versions on both sides of `Int64.max`, two kinds, every
    /// fifth a deletion.
    static func entry(_ index: Int) -> SyncEntry {
        let number = [UInt8(index >> 8), UInt8(index & 0xFF)]
        let version = index % 2 == 0 ? UInt64(index + 1) : UInt64.max - UInt64(index)
        let kind = index % 7 == 0 ? EnvelopeKind.vaultMetadata : .item
        let id = UUID(uuid: (number[0], number[1], 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1))
        guard index % 5 != 0 else {
            return .tombstone(
                RecordKey(recordID: id, kind: kind),
                stamp: RecordStamp(version: version, device: devices[index % 3], deleted: true),
                erasure: index % 10 == 0 ? [] : number)
        }
        return SyncEntry(
            recordID: id, kind: kind, keyID: StashFixtures.key, version: version, device: devices[index % 3],
            envelope: number + [UInt8](repeating: 9, count: index % 40))
    }

    /// The vault the `index`th entry is kept in: of several, in runs of different lengths, none a page long.
    static func vault(_ index: Int) -> UUID { vaults[(index / 5) % 3] }

    /// Everything a version 1 or 2 database held aside is held after the migration, once, unchanged and in its order,
    /// whatever the number of rows is to the page's 16 and wherever deleted rows left gaps between the rowids. The
    /// in-memory store, given the same entries, answers alike.
    @Test(
        "the quarantine of an earlier version is carried over whole, however many pages it takes",
        arguments: [0, 1, 15, 16, 17, 31, 32, 33, 500])
    func migratesEveryPage(_ count: Int) async throws {
        for version in [1, 2] {
            for gaps in [false, true] {
                let legacy = try LegacyQuarantineDatabase(version: version)
                let reference = InMemorySyncStateStore()
                // Entries the person discarded, whose rows leave gaps: before the first row, one after every third,
                // more than a page of them after the sixteenth row (the end of the first page), and after the last.
                let discarded = SyncFixtures.entry(250)
                func discard(_ rows: Int) throws {
                    if gaps { for _ in 0..<rows { try legacy.insert(discarded) } }
                }
                try discard(1)
                for index in 0..<count {
                    try legacy.insert(Self.entry(index), vaultID: Self.vault(index))
                    await reference.quarantine(Self.entry(index), vaultID: Self.vault(index))
                    if index % 3 == 2 { try discard(1) }
                    if index == 15 { try discard(40) }
                }
                try discard(1)
                try legacy.raw.query(
                    "DELETE FROM quarantine WHERE record_id = ?", [SQLiteRecordStore.value(discarded.recordID)])
                let rowids = try legacy.raw.query("SELECT MIN(rowid), MAX(rowid), COUNT(*) FROM quarantine")
                legacy.raw.close()

                for opening in ["migrated", "opened again"] {
                    let store = try SQLiteSyncStateStore(url: legacy.url, attributes: NoFileAttributePolicy())
                    let context: Comment = "\(opening), version \(version), rowids \(rowids)"
                    for vaultID in Self.vaults {
                        #expect(
                            try store.quarantined(vaultID: vaultID) == (await reference.quarantined(vaultID: vaultID)),
                            context)
                        #expect(
                            try store.quarantineUsage(vaultID: vaultID)
                                == (await reference.quarantineUsage(vaultID: vaultID)), context)
                    }
                    for index in 0..<count {
                        #expect(try store.holdsQuarantined(Self.entry(index), vaultID: Self.vault(index)), context)
                        #expect(try !store.quarantine(Self.entry(index), vaultID: Self.vault(index)), context)
                    }
                }
                let raw = try SQLiteConnection(path: SQLiteRecordStore.resolvingSymlinks(legacy.url.path))
                #expect(try raw.query("SELECT COUNT(*) FROM quarantine_entries") == [[.integer(Int64(count))]])
            }
        }
    }

    /// The cap on one digest is for what is added: the earlier version had none, and what it kept is carried over
    /// (F7.7), past the cap too. Nothing more is kept under that digest until the person has made room.
    @Test("rows of an earlier version that share a digest are all carried over, past the cap too")
    func migratesACrowdedDigest() throws {
        let crafted = CrowdedDigestFixtures.entries(SyncFixtures.entry(4), count: 21)
        try #require(Set(crafted).count == 21 && Set(crafted.map(\.quarantineDigest)).count == 1)
        let legacy = try LegacyQuarantineDatabase(version: 2)
        for entry in crafted.prefix(20) { try legacy.insert(entry) }
        legacy.raw.close()
        let store = try SQLiteSyncStateStore(url: legacy.url, attributes: NoFileAttributePolicy())
        #expect(try store.quarantined(vaultID: SyncFixtures.vault) == Array(crafted.prefix(20)))
        #expect(try !store.quarantine(crafted[20], vaultID: SyncFixtures.vault))
        try store.discardQuarantined(Array(crafted.prefix(4)), vaultID: SyncFixtures.vault)
        #expect(try !store.quarantine(crafted[20], vaultID: SyncFixtures.vault), "sixteen are left: no room yet")
        try store.discardQuarantined([crafted[4]], vaultID: SyncFixtures.vault)
        #expect(try store.quarantine(crafted[20], vaultID: SyncFixtures.vault))
        #expect(try store.quarantined(vaultID: SyncFixtures.vault) == Array(crafted[5...]))
    }

    /// At the cap and one past it. The caller is told by two answers together: not added, and not held
    /// (`SyncEngine.keepAside` counts exactly that as a version kept nowhere, Z141).
    @Test("a digest keeps sixteen entries, and one more once one of them is discarded")
    func digestCap() throws {
        let store = try SQLiteSyncStateStore(
            url: StateStoreFixtures.temporaryURL(), attributes: NoFileAttributePolicy())
        let crafted = CrowdedDigestFixtures.entries(SyncFixtures.entry(4), count: 18)
        try #require(Set(crafted).count == 18 && Set(crafted.map(\.quarantineDigest)).count == 1)
        #expect(SQLiteSyncStateStore.maximumEntriesPerDigest == 16)
        for (index, entry) in crafted.prefix(16).enumerated() {
            #expect(try store.quarantine(entry, vaultID: SyncFixtures.vault), "entry \(index + 1) of sixteen")
        }
        let full = try store.quarantineUsage(vaultID: SyncFixtures.vault)

        for refused in crafted[16...] {
            #expect(try !store.quarantine(refused, vaultID: SyncFixtures.vault))
            #expect(try !store.holdsQuarantined(refused, vaultID: SyncFixtures.vault))
        }
        #expect(try !store.quarantine(crafted[0], vaultID: SyncFixtures.vault), "held already: not added again")
        #expect(try store.holdsQuarantined(crafted[0], vaultID: SyncFixtures.vault))
        #expect(try store.quarantined(vaultID: SyncFixtures.vault) == Array(crafted.prefix(16)))
        #expect(try store.quarantineUsage(vaultID: SyncFixtures.vault) == full)

        // The digest of this vault alone is crowded: neither another digest here nor the same one elsewhere.
        #expect(try store.quarantine(SyncFixtures.entry(5), vaultID: SyncFixtures.vault))
        for entry in crafted[2...] { #expect(try store.quarantine(entry, vaultID: SyncFixtures.otherVault)) }

        try store.discardQuarantined([crafted[7]], vaultID: SyncFixtures.vault)
        #expect(try store.quarantine(crafted[16], vaultID: SyncFixtures.vault), "there is room for one")
        #expect(try !store.quarantine(crafted[17], vaultID: SyncFixtures.vault), "and for no more")
        #expect(
            try store.quarantined(vaultID: SyncFixtures.vault)
                == Array(crafted[..<7]) + Array(crafted[8..<16]) + [SyncFixtures.entry(5), crafted[16]])
    }
}
