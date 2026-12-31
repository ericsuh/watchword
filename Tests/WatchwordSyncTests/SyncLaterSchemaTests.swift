import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Records of a later schema version than a build reads (docs/02-architecture.md §7.5): one device writes version 2 of
/// every record, another reads version 1 only until it is "updated", which is a new engine over the same store and
/// state. The records are opaque to both, items included, so that nothing but their envelopes tells the versions apart.
struct SchemaHousehold {
    static let kinds: [EnvelopeKind] = [.item, .scanStatus]
    static let writerID = SyncFixtures.deviceA
    static let readerID = SyncFixtures.deviceB

    let keys: FakeAccountKeys
    let transport: InMemorySyncTransport
    /// Reads versions 1 and 2, and writes 2.
    let writer: SyncTestClient
    let store = InMemoryRecordStore()
    let state = InMemorySyncStateStore()

    static func make(tune: (inout SyncConfiguration) -> Void = { _ in }) async -> SchemaHousehold {
        let keys = FakeAccountKeys(seed: 2027)
        await keys.addVaultKey(vaultID: SyncFixtures.vault)
        await keys.trust(device: writerID)
        await keys.trust(device: readerID)
        let transport = InMemorySyncTransport()
        let writer = client(
            writerID, keys: keys, transport: transport, schemas: [.item: 1...2, .scanStatus: 1...2], tune)
        return SchemaHousehold(keys: keys, transport: transport, writer: writer)
    }

    static func client(
        _ id: UUID, keys: FakeAccountKeys, transport: InMemorySyncTransport,
        schemas: [EnvelopeKind: ClosedRange<UInt64>], store: InMemoryRecordStore = InMemoryRecordStore(),
        state: InMemorySyncStateStore = InMemorySyncStateStore(), _ tune: (inout SyncConfiguration) -> Void = { _ in }
    ) -> SyncTestClient {
        var configuration = SyncConfiguration(schemaVersions: schemas)
        tune(&configuration)
        return SyncTestClient(
            deviceID: id, vaultID: SyncFixtures.vault, keys: keys, transport: transport, configuration: configuration,
            store: store, syncState: state, opaqueKinds: schemas.mapValues(\.upperBound))
    }

    /// The reader as a build that reads `schemas`: always the same device, store and state.
    func reader(_ schemas: [EnvelopeKind: ClosedRange<UInt64>] = [.item: 1...1, .scanStatus: 1...1])
        -> SyncTestClient
    {
        Self.client(Self.readerID, keys: keys, transport: transport, schemas: schemas, store: store, state: state)
    }

    static let updated: [EnvelopeKind: ClosedRange<UInt64>] = [.item: 1...2, .scanStatus: 1...2]

    @discardableResult
    func write(_ text: String, kind: EnvelopeKind = .item, schema: UInt64) async throws -> StoredRecord {
        try await writer.saveRecord(Array(text.utf8), recordID: UUID(), kind: kind, schemaVersion: schema)
    }

    static func segment(_ sequence: UInt64) -> SyncObjectLocation {
        .segment(vaultID: SyncFixtures.vault, author: writerID, sequence: sequence)
    }

    func stored(_ kind: EnvelopeKind = .item) async -> Set<UUID> {
        Set(await store.records(in: SyncFixtures.vault, kind: kind).map(\.recordID))
    }
}

@Suite("Records of a later schema version")
struct SyncLaterSchemaTests {
    /// Any kind, known or not to be critical: a build that carries a kind cannot tell what a later version of it means.
    @Test(
        "a later version stops the stream there, skips nothing, is kept, and is merged after an update",
        arguments: SchemaHousehold.kinds)
    func stopsTheStream(_ kind: EnvelopeKind) async throws {
        let home = await SchemaHousehold.make()
        let first = try await home.write("first", schema: 1)
        try await home.writer.sync()
        let beside = try await home.write("beside", schema: 1)
        let later = try await home.write("later", kind: kind, schema: 2)
        try await home.writer.sync()
        let after = try await home.write("after", schema: 1)
        try await home.writer.sync()

        let reader = home.reader()
        let mine = try await reader.saveRecord(
            Array("mine".utf8), recordID: UUID(), kind: .item, schemaVersion: 1)
        let report = try await reader.sync()
        #expect(report.requiresNewerVersion)
        #expect(
            report.rejected == [
                SyncRejection(name: SchemaHousehold.segment(2).name, reason: .laterSchemaVersion(later.recordID))
            ])
        #expect(report.waiting == [SchemaHousehold.writerID: 2])
        #expect(report.quarantined.isEmpty && report.segmentsWritten == 1, "this device publishes as before")
        #expect(await home.stored() == [first.recordID, mine.recordID], "not the record beside it, nor the one after")
        let again = try await reader.sync()
        #expect(again.requiresNewerVersion && again.fetched == 0, "kept staged, not downloaded again")

        let updated = try await home.reader(SchemaHousehold.updated).sync()
        #expect(!updated.requiresNewerVersion && updated.rejected.isEmpty && updated.waiting.isEmpty)
        #expect(updated.fetched == 0, "merged from what was kept")
        #expect(await home.store.record(later.key) == later, "byte for byte")
        #expect(await home.stored().isSuperset(of: [first.recordID, beside.recordID, after.recordID, mine.recordID]))
    }

    /// A build that dropped an earlier version cannot read it, and no update brings it back: a mismatch, as before
    /// there were ranges, downloaded again each time in case the file was incomplete.
    @Test("a version below the range is a mismatch, and asks for no update")
    func belowTheRange() async throws {
        let home = await SchemaHousehold.make()
        let old = try await home.write("old", schema: 1)
        try await home.writer.sync()
        let reader = home.reader([.item: 2...3])
        for _ in 0..<2 {
            let report = try await reader.sync()
            #expect(report.rejected.map(\.reason) == [.recordContextMismatch(old.recordID)])
            #expect(!report.requiresNewerVersion && report.fetched == 1)
        }
    }

    @Test("a snapshot with a later version is refused whole, kept, and covers nothing until the update")
    func inASnapshot() async throws {
        let home = await SchemaHousehold.make { $0.snapshotThreshold = 4 }
        let later = try await home.write("later", schema: 2)
        for round in 0..<6 {
            try await home.write("round \(round)", schema: 1)
            try await home.writer.sync()
        }
        let reader = home.reader()
        let report = try await reader.sync()
        #expect(report.requiresNewerVersion)
        #expect(report.rejected.contains { SyncObjectLocation(name: $0.name)?.kind == .snapshot })
        #expect(report.rejected.allSatisfy { $0.reason == .laterSchemaVersion(later.recordID) })
        #expect(await home.stored().isEmpty && report.waiting == [SchemaHousehold.writerID: 1])
        let again = try await reader.sync()
        #expect(again.requiresNewerVersion && again.fetched == 0)
        #expect(await home.state.staged(vaultID: SyncFixtures.vault).contains { $0.location.kind == .snapshot })
        #expect(try await home.reader(SchemaHousehold.updated).sync().rejected.isEmpty)
        #expect(await home.stored().count == 7)
    }

    /// A second copy found under a position already merged (§7.5, "Conflict copies") is applied late. One this build
    /// cannot read waits like any other object: before, it was taken out of staging and downloaded again at every sync,
    /// and nobody was told to update.
    @Test("a late copy with a later version is kept, asks for an update, and is applied after it")
    func lateCopy() async throws {
        let home = await SchemaHousehold.make()
        let first = try await home.write("first", schema: 1)
        try await home.writer.sync()
        let reader = home.reader()
        #expect(try await reader.sync().rejected.isEmpty)
        let restored = SchemaHousehold.client(
            SchemaHousehold.writerID, keys: home.keys, transport: InMemorySyncTransport(),
            schemas: SchemaHousehold.updated)
        let later = try await restored.saveRecord(
            Array("restored".utf8), recordID: UUID(), kind: .item, schemaVersion: 2)
        await home.transport.plantCopy(
            SchemaHousehold.segment(1).name, contents: try await restored.signedSegment(1, carrying: [later]))

        let report = try await reader.sync()
        #expect(report.requiresNewerVersion && report.waiting.isEmpty, "the stream itself is past it")
        #expect(report.rejected.map(\.reason) == [.laterSchemaVersion(later.recordID)])
        let again = try await reader.sync()
        #expect(again.requiresNewerVersion && again.fetched == 0 && again.copiesExamined == 0)
        #expect(await home.stored() == [first.recordID])
        let updated = try await home.reader(SchemaHousehold.updated).sync()
        #expect(!updated.requiresNewerVersion && updated.rejected.isEmpty && updated.fetched == 0)
        #expect(await home.stored() == [first.recordID, later.recordID])
        #expect(await home.state.staged(vaultID: SyncFixtures.vault).isEmpty)
    }

    /// Nothing but a later version is kept: a late copy no version could read is refused and looked at again, as before.
    @Test("a late copy that is a mismatch is not kept, and asks for no update")
    func lateCopyMismatched() async throws {
        let home = await SchemaHousehold.make()
        try await home.write("first", schema: 1)
        try await home.writer.sync()
        let reader = home.reader()
        #expect(try await reader.sync().rejected.isEmpty)
        let restored = SchemaHousehold.client(
            SchemaHousehold.writerID, keys: home.keys, transport: InMemorySyncTransport(),
            schemas: SchemaHousehold.updated)
        var swapped = try await restored.saveRecord([1], recordID: UUID(), kind: .item, schemaVersion: 1)
        swapped.recordID = UUID()
        await home.transport.plantCopy(
            SchemaHousehold.segment(1).name, contents: try await restored.signedSegment(1, carrying: [swapped]))
        let report = try await reader.sync()
        #expect(report.rejected.map(\.reason) == [.recordContextMismatch(swapped.recordID)])
        #expect(!report.requiresNewerVersion)
        #expect(await home.state.staged(vaultID: SyncFixtures.vault).isEmpty)
    }

    /// What a merged snapshot covers waits for nothing, so nothing is said of it: the headline and the notice agree.
    @Test("a later version that a readable snapshot covers is neither refused nor waited for")
    func coveredByASnapshot() async throws {
        let home = await SchemaHousehold.make { $0.snapshotThreshold = 4 }
        // A stream of the reader's own, which acknowledges nothing, so the writer collects nothing.
        _ = try await home.reader().saveRecord([1], recordID: UUID(), kind: .item, schemaVersion: 1)
        try await home.reader().sync()
        let later = try await home.write("later", schema: 2)
        try await home.writer.sync()
        _ = try await home.writer.saveRecord(
            Array("written again".utf8), recordID: later.recordID, kind: .item, schemaVersion: 1)
        for round in 0..<6 {
            try await home.write("round \(round)", schema: 1)
            try await home.writer.sync()
        }
        let first = SchemaHousehold.segment(1)
        #expect(await home.transport.allObjects[first.name] != nil, "still listed, and fetched")
        let report = try await home.reader().sync()
        #expect(report.fetched > 1 && report.rejected.isEmpty && report.waiting.isEmpty)
        #expect(!report.requiresNewerVersion)
        #expect(await home.store.record(later.key)?.version ?? 0 > later.version)
    }

    /// An older build over a store that a newer one wrote (the app was put back to an earlier version). The row is no
    /// damage: before, the remote version took its place, above it, and said nothing.
    @Test("a stored row of a later version is not merged over or erased, and what is newer waits for the update")
    func downgraded() async throws {
        for deleting in [false, true] {
            let home = await SchemaHousehold.make()
            let later = try await home.write("later", schema: 2)
            try await home.writer.sync()
            #expect(try await home.reader(SchemaHousehold.updated).sync().rejected.isEmpty)
            #expect(await home.store.record(later.key) == later)

            if deleting {
                try await home.writer.delete(later.recordID)
            } else {
                _ = try await home.writer.saveRecord(
                    Array("newer".utf8), recordID: later.recordID, kind: .item, schemaVersion: 1)
            }
            try await home.writer.sync()
            let after = try await home.write("after", schema: 1)
            try await home.writer.sync()
            for round in 0..<2 {
                let report = try await home.reader().sync()
                #expect(report.requiresNewerVersion && report.waiting == [SchemaHousehold.writerID: 2])
                #expect(report.rejected.map(\.reason) == [.laterSchemaVersion(later.recordID)])
                #expect(report.pushedEntries == 0 && report.applied == 0)
                #expect(round == 0 || report.fetched == 0)
                #expect(await home.store.record(later.key) == later)
            }
            // Revoking the writer now would lose it, so it counts among what waits (§7.8).
            let engine = await home.reader().engine
            #expect(try await engine.holdsWorkForNewerVersion(from: SchemaHousehold.writerID))
            // The stream waits at its second segment, readable as it is, and not at the one behind it (§8.10's cut).
            for number in UInt64(1)...4 {
                #expect(
                    try await engine.waitsForNewerVersion(segment: number, of: SchemaHousehold.writerID)
                        == (number == 2))
            }
            #expect(try await !engine.waitsForNewerVersion(segment: 2, of: SchemaHousehold.readerID))
            // Reads both versions; its opaque merger opens the remote version, which is of version 1.
            let updated = SyncTestClient(
                deviceID: SchemaHousehold.readerID, vaultID: SyncFixtures.vault, keys: home.keys,
                transport: home.transport, configuration: SyncConfiguration(schemaVersions: SchemaHousehold.updated),
                store: home.store, syncState: home.state, opaqueKinds: [.item: 1, .scanStatus: 1])
            #expect(try await updated.sync().rejected.isEmpty)
            #expect(await home.store.record(later.key) != later)
            #expect(await home.stored().contains(after.recordID))
        }
    }

    /// `holdsWorkForNewerVersion`: whether a revocation would drop anything unread (§7.8).
    @Test("whether anything waits for an update is told by author, and not of what is only waiting to be merged")
    func namedByAuthor() async throws {
        let home = await SchemaHousehold.make()
        let reader = home.reader()
        for (number, schema) in [UInt64(1), 2, 1].enumerated() {
            try await home.write("schema \(schema)", schema: schema)
            try await home.writer.sync()
            // Downloaded and not merged.
            _ = try await reader.engine.download()
            #expect(
                try await reader.engine.holdsWorkForNewerVersion(from: SchemaHousehold.writerID) == (number > 0))
        }
        try await reader.sync()
        #expect(try await reader.engine.holdsWorkForNewerVersion(from: SchemaHousehold.writerID))
        #expect(try await !reader.engine.holdsWorkForNewerVersion(from: SchemaHousehold.readerID))
        let updated = home.reader(SchemaHousehold.updated)
        #expect(try await !updated.engine.holdsWorkForNewerVersion(from: SchemaHousehold.writerID))
    }

    /// A restore's carry asks what the earlier device ID's own stream published (docs/10-sync-correctness.md §9). A
    /// segment that waits for an update has published its versions all the same; counted as nothing, the carry would
    /// write published work again under the new ID.
    @Test("a waiting segment says which versions it carries, whatever else is in it")
    func stagedEntriesOfALaterVersion() async throws {
        let home = await SchemaHousehold.make()
        let plain = try await home.write("plain", schema: 1)
        let later = try await home.write("later", schema: 2)
        try await home.writer.sync()
        let reader = home.reader()
        _ = try await reader.engine.download()
        let entries = try await reader.engine.stagedEntries(
            of: [plain.key, later.key], authoredBy: [SchemaHousehold.writerID], stoppedAt: [])
        #expect(Set(entries.map(\.version)) == [plain.version, later.version])
    }

    /// A shared vault's judge (§8.10), scripted: whose work a segment is, and where it is in its stream, needs nothing
    /// of it read, so one that does not count waits for nothing. `critical` puts a kind this build does not know in the
    /// segment instead of a later version of one it does.
    @Test(
        "a waiting segment that does not count is passed over or held aside, and one that counts waits",
        arguments: [false, true], [SegmentAdmission.apply, .passOver, .holdAside])
    func judgedUnread(critical: Bool, _ admission: SegmentAdmission) async throws {
        let home = await SchemaHousehold.make()
        let writer = SchemaHousehold.client(
            SchemaHousehold.writerID, keys: home.keys, transport: home.transport,
            schemas: [.item: 1...2, .vaultMetadata: 1...2])
        func write(_ text: String, _ kind: EnvelopeKind = .item, _ schema: UInt64 = 1) async throws -> StoredRecord {
            try await writer.saveRecord(Array(text.utf8), recordID: UUID(), kind: kind, schemaVersion: schema)
        }
        let beside = try await write("beside")
        let unread = try await write("unread", critical ? .vaultMetadata : .item, critical ? 1 : 2)
        try await writer.sync()
        let after = try await write("after")
        try await writer.sync()

        let judge = ScriptedJudge()
        let first = SchemaHousehold.segment(1)
        if admission == .passOver { await judge.passOver(first) }
        if admission == .holdAside { await judge.holdAside(first) }
        let reader = home.reader()
        var configuration = SyncConfiguration(schemaVersions: [.item: 1...1])
        configuration.maintainsLog = false
        let engine = await SyncEngine(
            vaultID: SyncFixtures.vault, deviceID: SchemaHousehold.readerID, store: home.store, syncState: home.state,
            transport: home.transport, keyring: reader.keyring,
            merger: KindRoutingMerger([.item: OpaqueRecordMerger(keyring: reader.keyring, schemaVersion: 1)]),
            configuration: configuration, judge: judge)
        let report = try await engine.sync()
        #expect(await judge.unread == [first: .laterVersion], "recorded, whatever becomes of it")
        let kept = await home.state.quarantined(vaultID: SyncFixtures.vault).map(\.key)
        guard admission != .apply else {
            #expect(report.requiresNewerVersion && report.waiting == [SchemaHousehold.writerID: 1])
            #expect(await home.stored().isEmpty && kept.isEmpty)
            return
        }
        #expect(!report.requiresNewerVersion && report.waiting.isEmpty && report.rejected.isEmpty)
        #expect(await home.stored() == [after.recordID], "the stream goes on past it")
        let expected = admission == .passOver ? [] : critical ? [beside.key] : [beside.key, unread.key]
        #expect(Set(kept) == Set(expected) && kept.count == expected.count)
        #expect(await home.state.staged(vaultID: SyncFixtures.vault).isEmpty)
    }

    /// An entry kept aside because its kind was unknown (ADR 0009), met by a build that has learnt the kind and not the
    /// version it was written at. Before, it went to the quarantine, out of reach of the build that could read it.
    @Test("an entry kept aside stays kept while its version is later than the build reads")
    func keptAside() async throws {
        let home = await SchemaHousehold.make()
        let later = try await home.write("results", kind: .scanStatus, schema: 2)
        try await home.writer.sync()
        #expect(try await home.reader([.item: 1...1]).sync().unknownEntriesKept == 1)

        for _ in 0..<2 {
            let learnt = home.reader()
            let report = try await learnt.sync()
            #expect(report.requiresNewerVersion && report.quarantined.isEmpty && report.unknownEntriesProcessed == 0)
            #expect(await learnt.stash().count == 1)
        }
        let updated = home.reader(SchemaHousehold.updated)
        let report = try await updated.sync()
        #expect(!report.requiresNewerVersion && report.unknownEntriesProcessed == 1 && report.fetched == 0)
        #expect(await home.store.record(later.key) == later)
        #expect(await updated.stash().isEmpty)
    }

    /// The band prototype's twin (ADR 0011): the record alone is refused and kept aside, the rest of its band joins,
    /// the report asks for an update, and a build whose range reaches the version reads the band again although nothing
    /// about the band has changed.
    @Test("in a band, a later version is refused alone, asks for an update, and is joined after it")
    func inABand() async throws {
        let household = await BandHousehold.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x5C2)
        let item = UUID.random(using: &generator)
        try await b.save(BandHousehold.login(item, title: "Bank"))
        try await household.settle()
        let row = try await b.keyring.sealRecord(
            [1], recordID: item, kind: .scanStatus, schemaVersion: 2, vaultID: BandHousehold.vault, version: 1)
        let itemRow = try #require(await b.store.record(RecordKey(recordID: item, kind: .item)))
        let index = try await b.band(of: item)
        await household.base.tamper(
            BandLocation(vaultID: BandHousehold.vault, device: b.deviceID, index: index).name,
            contents: try await b.signedBand(
                index: index, counter: 40,
                records: [itemRow, row].map { BandRecord(key: $0.key, row: $0, erasure: nil) }))

        func reads(_ range: ClosedRange<UInt64>) -> BandSyncEngine {
            BandHousehold.engine(of: a, transport: household.base, carrying: true) {
                $0.schemaVersions[.scanStatus] = range
            }
        }
        let report = try await reads(1...1).pull()
        #expect(report.requiresNewerVersion && report.rejected.isEmpty)
        #expect(report.recordsRefused.map(\.reason) == [.laterSchemaVersion(item)])
        #expect(try await a.state().quarantine.count == 1)
        #expect(try await reads(1...1).pull().fetched == 0, "remembered")
        let updated = try await reads(1...2).pull()
        #expect(!updated.recordsRefused.contains { $0.reason == .laterSchemaVersion(item) })
        #expect(!updated.requiresNewerVersion && updated.fetched > 0)
    }

    /// A record passed over while its kind was unknown, met by a build that has learnt the kind and not the version, with
    /// its carrier's band out of reach: only what this device kept can ask for the update.
    @Test("an entry a band reader passed over asks for an update while its version is later than the build reads")
    func passedOverInABand() async throws {
        let household = await BandHousehold.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x5C3)
        let item = UUID.random(using: &generator)
        try await b.save(BandHousehold.login(item, title: "Bank"))
        try await household.settle()
        let row = try await b.keyring.sealRecord(
            [1], recordID: item, kind: .scanStatus, schemaVersion: 2, vaultID: BandHousehold.vault, version: 1)
        let itemRow = try #require(await b.store.record(RecordKey(recordID: item, kind: .item)))
        let index = try await b.band(of: item)
        await household.base.tamper(
            BandLocation(vaultID: BandHousehold.vault, device: b.deviceID, index: index).name,
            contents: try await b.signedBand(
                index: index, counter: 40,
                records: [itemRow, row].map { BandRecord(key: $0.key, row: $0, erasure: nil) }))
        #expect(try await a.sync().passedOver == 1)

        let learnt = BandHousehold.engine(of: a, transport: InMemoryBandTransport(), carrying: true)
        let report = try await learnt.pull()
        #expect(report.fetched == 0 && report.requiresNewerVersion)
        #expect(report.recordsRefused.map(\.reason) == [.laterSchemaVersion(item)])
        #expect(!(try await a.state().stash.isEmpty), "kept for the build that reads it")
    }
}
