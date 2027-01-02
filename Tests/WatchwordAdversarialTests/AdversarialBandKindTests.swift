import Foundation
import Testing
import WatchwordEnvelope
import WatchwordHygiene
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordSync

private typealias H = BandHousehold

/// What one record kind can do to another (docs/02-architecture.md §7.11): items, a vault's description and synced scan
/// results are in two band sets, each kind has its merger and its own bound on a version's jump, and none of it lets
/// what a member (A4) or the store (A1) writes of one kind reach the rules of another.
@Suite("Adversarial: record kinds in bands", .tags(.adversarial))
struct AdversarialBandKindTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!

    /// A band merger for rows the fakes do not read: the higher version stands. It counts what it was asked about.
    actor CountingMerger: BandRecordMerger {
        private let base: OpaqueRecordMerger
        private let keyring: FakeSyncKeyring
        private(set) var kinds: Set<EnvelopeKind> = []

        init(keyring: FakeSyncKeyring) {
            self.keyring = keyring
            base = OpaqueRecordMerger(keyring: keyring, schemaVersion: 1)
        }

        var admissionEpoch: [UInt8] { [] }

        func admit(_ record: StoredRecord) async throws {
            kinds.insert(record.kind)
            do {
                _ = try await keyring.openRecord(record, schemaVersion: 1)
            } catch let error where keyring.rowDoesNotOpen(error) {
                throw BandAdmissionError.doesNotOpen(record.recordID)
            }
        }

        func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
            kinds.formUnion([local.kind, remote.kind])
            return try await base.merge(local: local, remote: remote)
        }

        func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 {
            kinds.insert(record.kind)
            return record.deviceID == device ? record.version : 0
        }

        func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
            kinds.insert(kind)
            return 0
        }

        func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
            kinds.insert(kind)
            return []
        }

        func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
            kinds.insert(record.kind)
            return try await base.erasureSummary(of: record)
        }

        func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
            -> ErasureDecision
        {
            kinds.insert(record.kind)
            return try await base.resolveErasure(summary, of: record, above: version)
        }

        func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
            kinds.insert(kind)
            return try await base.joinErasureSummaries(first, second, kind: kind)
        }
    }

    /// An engine over `client`'s stores that carries `kinds`, in band set `set`, each kind with the merger given.
    private func engine(
        of client: BandTestClient, set: BandSet, mergers: [EnvelopeKind: any BandRecordMerger]
    ) -> BandSyncEngine {
        var schemas: [EnvelopeKind: ClosedRange<UInt64>] = [:]
        for kind in mergers.keys { schemas[kind] = BandTestClient.schemaVersions[kind] ?? 1...1 }
        let configuration = BandSyncConfiguration(schemaVersions: schemas, set: set)
        return BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
            transport: client.transport, keyring: client.keyring, merger: KindRoutingBandMerger(mergers),
            configuration: configuration)
    }

    /// A4, a member, has the vault's key and writes scan results: what they write there is admitted, merged and erased
    /// by the scan results' merger alone, and the two sets, in one store and beside each other on the transport, never
    /// write or read each other's files.
    @Test("a scan result never reaches the item merger, nor an item the scan results'")
    func kindsKeepToTheirMergers() async throws {
        let house = await H.make(2)
        var items: [CountingMerger] = []
        var scans: [CountingMerger] = []
        var engines: [(items: BandSyncEngine, scans: BandSyncEngine)] = []
        for client in house.devices {
            let (item, scan) = (CountingMerger(keyring: client.keyring), CountingMerger(keyring: client.keyring))
            items.append(item)
            scans.append(scan)
            engines.append(
                (
                    engine(
                        of: client, set: .items,
                        mergers: [.item: FakeItemMerger(keyring: client.keyring), .vaultMetadata: item]),
                    engine(of: client, set: .scanStatus, mergers: [.scanStatus: scan])
                ))
        }
        let (a, b) = (house.devices[0], house.devices[1])
        try await a.save(H.login(Self.id))
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], Self.id, version: 1, by: a)]))
        try await b.store.commit(StoreChange(upserts: [try await H.status([2], Self.id, version: 2, by: b)]))
        for _ in 0..<2 {
            for engine in engines {
                try await engine.items.sync()
                try await engine.scans.sync()
            }
        }
        try await engines[1].scans.erase(H.statusKey(Self.id))
        for _ in 0..<2 {
            for engine in engines {
                try await engine.items.sync()
                try await engine.scans.sync()
            }
        }
        for merger in items { #expect(await merger.kinds.isEmpty) }
        for merger in scans { #expect(await merger.kinds == [.scanStatus]) }
        #expect(await a.store.record(H.statusKey(Self.id)) == nil, "erased in its own set")
        #expect(try await b.items().keys.sorted { $0.precedes($1) } == [Self.id])
        let names = await house.base.allObjects.keys.compactMap { BandLocation(name: $0) }
        #expect(names.filter { $0.set == .items }.count == 64 && names.filter { $0.set == .scanStatus }.count == 8)
    }

    /// A1 serves a device's file of one set under the same device and index of the other. The set is in the signed
    /// context, so the file is refused where it is not; were it read, a device that carries both kinds would take the
    /// one set's file for a whole band of the other, and the files it is missing for lost.
    @Test("a file of one set is refused under the other's name", arguments: [BandSet.items, .scanStatus])
    func setsAreNotInterchangeable(_ genuine: BandSet) async throws {
        let house = await H.make(2)
        let (a, b) = (house.devices[0], house.devices[1])
        // The same count in both, so that the set alone tells them apart.
        func both(_ client: BandTestClient, _ set: BandSet) -> BandSyncEngine {
            let configuration = BandSyncConfiguration(
                schemaVersions: [.item: BandTestClient.schemaVersions[.item]!, .scanStatus: 1...1], set: set,
                bandCount: 32)
            return BandSyncEngine(
                vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
                transport: client.transport, keyring: client.keyring,
                merger: StatusJoinMerger(keyring: client.keyring), configuration: configuration)
        }
        try await both(a, genuine).sync()
        let other: BandSet = genuine == .items ? .scanStatus : .items
        try await both(a, other).sync()
        let from = BandLocation(vaultID: H.vault, device: a.deviceID, index: 3, set: genuine).name
        let to = BandLocation(vaultID: H.vault, device: a.deviceID, index: 3, set: other).name
        await house.base.tamper(to, contents: try #require(await house.base.allObjects[from]))
        let report = try await both(b, other).pull()
        #expect(report.rejected == [BandRejection(name: to, reason: .envelope(.contextMismatch))])
        #expect(!report.requiresNewerVersion)
    }

    /// A4, a member who may name the vault, writes the name at U5's ceiling to a device that holds no name yet, and so
    /// has nothing to measure it by (Z25). That bound is each kind's own: measured over all of them, it would let in an
    /// item at any version after it, one that no edit of anybody's could ever follow (U5).
    @Test("a name at the ceiling lets no item in that was out of reach, and keeps none out that was not")
    func aNameAtTheCeiling() async throws {
        let house = await H.make(2)
        let (a, member) = (house.devices[0], house.devices[1])
        let names = CountingMerger(keyring: a.keyring)
        let reader = engine(
            of: a, set: .items, mergers: [.item: FakeItemMerger(keyring: a.keyring), .vaultMetadata: names])
        try await a.save(H.login(Self.id, title: "first"))
        try await reader.sync()

        let ceiling = BandSyncConfiguration(schemaVersions: [:], bandCount: 32).maximumVersion
        let name = try await member.keyring.sealRecord(
            Array("name".utf8), recordID: H.vault, kind: .vaultMetadata, schemaVersion: 1, vaultID: H.vault,
            version: ceiling)
        let far = try await member.keyring.sealItem(
            H.stampedLogin(Self.id, title: "far", version: ceiling - 1, device: member.deviceID))
        var generator = SeededGenerator(seed: 0x4E1D)
        let honest = H.randomID(using: &generator)
        let near = try await member.keyring.sealItem(
            H.stampedLogin(honest, title: "near", version: 2, device: member.deviceID))
        for (counter, row) in [name, far, near].enumerated() {
            let index = try await member.band(of: row.recordID)
            await house.base.tamper(
                BandLocation(vaultID: H.vault, device: member.deviceID, index: index).name,
                contents: try await member.signedBand(
                    index: index, counter: UInt64(counter + 1),
                    records: [BandRecord(key: row.key, row: row, erasure: nil)]))
            try await reader.pull()
        }
        try await reader.pull()
        #expect(await a.store.record(name.key)?.version == ceiling)
        let items = try await a.items()
        #expect(items.mapValues(\.title) == [Self.id: "first", honest: "near"])
    }

    /// A4, any member who holds the vault's key and a device that counts, signs a deletion of the vault's description
    /// at a version above everything. A vault's name is erased by no sync (`VaultMetadataMerger`): every device keeps
    /// it. Over the real session, keyring and merger. In the same bands the member writes a description and a scan
    /// result far ahead, which A looks at and does not take: looking must not move the version A writes next (S62,
    /// `syncAdmitMetadata`, `syncAdmitScanStatus`).
    @Test("a member's deletion of the vault's description takes the name from nobody, and looking moves no clock")
    func theNameIsNobodysToErase() async throws {
        let (f, itemID) = try await AdversarialVaultSyncTests.bandFixture()
        let adapter = VaultSyncAdapter(session: f.a.session)
        let deviceA = try #require(await f.a.store.loadAccount()?.deviceID)
        let merger = VaultMetadataMerger(sealer: adapter)
        let states = InMemoryBandStateStore()
        await states.nameAsWritten(vaultID: f.vaultID, by: deviceA, on: f.bands)
        let engine = BandSyncEngine(
            vaultID: f.vaultID, deviceID: deviceA, store: f.a.store, stateStore: states,
            transport: f.bands, keyring: f.keyringA,
            merger: KindRoutingBandMerger([
                .item: ItemRecordMerger(sealer: adapter, deviceID: deviceA), .vaultMetadata: merger,
            ]),
            configuration: BandSyncConfiguration(schemaVersions: [
                .item: ItemCodec.schemaVersions, .vaultMetadata: VaultMetadataCodec.schemaVersions,
            ]))
        try await f.a.session.renameVault(id: f.vaultID, to: "Ours")
        try await engine.sync()
        let key = RecordKey(recordID: f.vaultID, kind: .vaultMetadata)
        let name = try #require(try await f.a.store.record(key))

        let index = BandFormat.band(of: f.vaultID, vaultID: f.vaultID, bandCount: 32)
        let location = BandLocation(
            vaultID: f.vaultID, device: try #require(await f.b.store.loadAccount()?.deviceID), index: index)
        var counters = [UInt64](repeating: 0, count: 32)
        counters[index] = 1000
        let payload = BandPayload(
            vaultID: f.vaultID, device: location.device, index: index, bandCount: 32, counter: 1000,
            counters: counters,
            records: [
                BandRecord(
                    key: key, row: nil,
                    erasure: Erasure(
                        stamp: RecordStamp(version: name.version + 7, device: location.device, deleted: true),
                        summary: []))
            ])
        let keyID = try await f.keyringB.currentKeyID(vaultID: f.vaultID)
        let envelope = try await f.keyringB.sealBand(
            payload.encoded(), context: location.envelopeContext(keyID: keyID, bandCount: 32, counter: 1000))
        let signature = try await f.keyringB.signBand(
            BandObject.signedMessage(name: location.name, envelope: envelope), author: location.device)
        await f.bands.tamper(
            location.name,
            contents: BandObject(bandCount: 32, counter: 1000, signature: signature, envelope: envelope).serialized())
        let report = try await engine.sync()
        #expect(report.rejected.isEmpty && report.joined > 0, "read, and not merely refused")
        let held = try #require(try await f.a.store.record(key))
        #expect(try await adapter.openMetadata(held).name == adapter.openMetadata(name).name)

        // Far ahead, sealed by the member with the vault's key, and looked at only.
        let clock = try #require(await f.a.session.highestVersionSeen[f.vaultID])
        let theirs = VaultSyncAdapter(session: f.b.session)
        var description = try await theirs.openMetadata(held)
        description.version = clock + 1000
        try await merger.admit(try await theirs.sealMetadata(description))
        let scan = SyncedScanRecord(itemID: itemID, vaultID: f.vaultID, version: clock + 1000)
        try await ScanStatusMerger(sealer: adapter).admit(try await theirs.sealScanStatus(scan))
        #expect(await f.a.session.highestVersionSeen[f.vaultID] == clock)
    }
}
