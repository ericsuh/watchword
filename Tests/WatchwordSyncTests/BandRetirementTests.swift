import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Retired device IDs (docs/adr/0011-state-based-sync.md, "Retired bands", decision 3's hand-on), P7 and the flat-cost
/// exit criterion. Retired-ID clean-up is deferred (ADR 0011, "Deferred: retired-ID clean-up"): a retired ID's bands
/// stay on the transport and are never fetched again.
@Suite("Band retirement and hand-on")
struct BandRetirementTests {
    typealias H = BandHousehold

    /// P7 without clean-up (ADR 0011, "Deferred: retired-ID clean-up"): a revoked device's work is lost to nobody. A
    /// device that read some of it hands on what it read, in its own bands; a device that never read the revoked
    /// device's bands reaches the same state from those; and the revoked device's bands stay on the transport, never
    /// fetched again, so a band of it served again (A1 replaying an old file) changes nothing.
    @Test("a revoked device's work reaches a device that never read its bands, and its bands change nothing after (P7)")
    func handOnLosesNothing() async throws {
        let household = await H.make(3)
        let (a, b, retired) = (household.devices[0], household.devices[1], household.devices[2])
        var generator = SeededGenerator(seed: 0x7E7)
        let ids = (0..<5).map { _ in UUID.random(using: &generator) }
        for (offset, id) in ids.enumerated() { try await retired.save(Household.login(id, title: "from R \(offset)")) }
        try await a.save(Household.login(UUID.random(using: &generator), title: "from A"))
        try await household.settle()
        // R edits once more; B hears of it, A does not: B accepted more of R than A did.
        try await retired.edit(ids[0]) { $0.title = "last word from R" }
        try await retired.sync()
        try await b.pull()
        let oldBand = BandLocation(
            vaultID: H.vault, device: retired.deviceID, index: try await retired.band(of: ids[0]))
        let replay = await household.base.allObjects[oldBand.name]!
        await household.keys.retire(device: retired.deviceID)
        // B hands on R's last edit; A reads it from B's band, never from R's.
        let handedOn = try await b.sync()
        #expect(handedOn.bandsWritten.contains(oldBand.index))
        try await household.settle([a, b])
        #expect(
            await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == retired.deviceID }.count
                == 32)

        let late = await household.device(UUID.random(using: &generator))
        try await late.sync()
        try await household.settle([a, b, late])
        let reference = try await H.current(a)
        #expect(reference.count == 6)
        #expect(reference[ids[0]]?.title == "last word from R")
        #expect(try await H.current(b) == reference)
        #expect(try await H.current(late) == reference)

        // A1 serves one of R's old bands again: never fetched, nothing changes.
        await household.base.tamper(oldBand.name, contents: replay)
        for device in [a, b, late] {
            let again = try await device.sync()
            #expect(again.fetched == 0 && again.joined == 0)
            #expect(try await H.current(device) == reference)
        }
    }

    /// The hand-on does not depend on the revoked device's bands staying on the transport: B read Q from R alone and
    /// hands it on at the revocation, and a device joining after R's bands are gone (A1 deleted them, or the provider
    /// lost them) still gets Q, from B's band. What any device joined of R is in that device's own bands.
    @Test("a hand-on reaches a later device after the revoked device's bands are gone")
    func handOnOutlivesTheRetiredBands() async throws {
        let household = await H.make(3)
        let (b, r) = (household.devices[1], household.devices[2])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x10_10)
        let q = UUID.random(using: &generator)
        try await r.save(Household.login(q, title: "from R, read by B only"))
        try await r.sync()
        try await b.pull()
        await household.keys.retire(device: r.deviceID)
        let report = try await b.sync()
        #expect(report.bandsSettled == Array(0..<b.bandCount), "every own band, whatever it held (§7.11, rule 3)")
        #expect(
            report.bandsWritten == [try await b.band(of: q)], "and written where the store lacked something (rule 7)")
        for name in await household.base.allObjects.keys where BandLocation(name: name)?.device == r.deviceID {
            await household.base.delete(name)
        }
        let late = await household.device(UUID.random(using: &generator))
        try await late.pull()
        #expect(try await late.item(q).title == "from R, read by B only")
    }

    @Test("a revoked device's content is handed on: its readers write it into their own bands")
    func handOn() async throws {
        let household = await H.make(3)
        let (a, b, lost) = (household.devices[0], household.devices[1], household.devices[2])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x4A9D)
        let id = UUID.random(using: &generator)
        try await lost.save(Household.login(id, title: "from the lost device"))
        try await lost.sync()
        try await a.sync()
        await household.keys.retire(device: lost.deviceID)
        let report = try await a.sync()
        #expect(report.bandsSettled == Array(0..<a.bandCount), "every own band, whatever it held (§7.11, rule 3)")
        #expect(
            report.bandsWritten == [try await a.band(of: id)], "and written where the store lacked something (rule 7)")
        // A device joining now reads nothing of the revoked device's, and still has the item, from A's band.
        let late = await household.device(UUID.random(using: &generator))
        let first = try await late.sync()
        #expect(first.fetched == 64)
        #expect(try await late.item(id).title == "from the lost device")
        _ = b
    }

    /// A merger that also carries `scanStatus` records, which it admits without opening and merges as a register on
    /// the version: a later version's merger table, for a device that carries a kind the household's other devices pass
    /// over (ADR 0009).
    struct NewerMerger: BandRecordMerger {
        let base: FakeItemMerger
        func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
            if remote.kind == .scanStatus { return remote.version > local.version ? .adoptRemote : .keepLocal }
            return try await base.merge(local: local, remote: remote)
        }
        var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

        func admit(_ record: StoredRecord) async throws {
            if record.kind == .scanStatus { return }
            try await base.admit(record)
        }
        func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 {
            if record.kind == .scanStatus { return record.deviceID == device ? record.version : 0 }
            return try await base.known(of: device, in: record)
        }
        func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
            try await base.known(of: device, inErasure: summary, kind: kind)
        }

        func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
            try await base.deleters(inErasure: summary, kind: kind)
        }

        func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
            try await base.erasureSummary(of: record)
        }
        func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
            -> ErasureDecision
        {
            try await base.resolveErasure(summary, of: record, above: version)
        }
        func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
            try await base.joinErasureSummaries(first, second, kind: kind)
        }
    }

    static let newerSchemas: [EnvelopeKind: ClosedRange<UInt64>] = {
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1...1
        return schemas
    }()

    /// A device of a later version, which carries `scanStatus`.
    static func newerDevice(
        _ id: UUID, household: H
    ) async -> (engine: BandSyncEngine, store: InMemoryRecordStore, keyring: FakeSyncKeyring) {
        await household.keys.trust(device: id)
        let store = InMemoryRecordStore()
        let keyring = FakeSyncKeyring(deviceID: id, keys: household.keys)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: id, store: store, stateStore: InMemoryBandStateStore(),
            transport: household.base, keyring: keyring, merger: NewerMerger(base: FakeItemMerger(keyring: keyring)),
            configuration: BandSyncConfiguration(schemaVersions: newerSchemas))
        return (engine, store, keyring)
    }

    /// A retired device of a later version whose bands carried a `scanStatus` record that `a` passes over.
    static func retiredNewerDevice(
        household: H, a: BandTestClient, generator: inout SeededGenerator
    ) async throws -> (retired: UUID, record: StoredRecord) {
        let r = H.randomID(using: &generator)
        let (engine, store, keyring) = await newerDevice(r, household: household)
        let status = try await keyring.sealRecord(
            [9, 9, 9], recordID: H.randomID(using: &generator), kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
            version: 1)
        try await store.commit(StoreChange(upserts: [status]))
        try await engine.sync()
        let seen = try await a.sync()
        #expect(seen.passedOver == 1)
        return (r, status)
    }

    /// Review finding N5 (PoC-N5): the hand-on writes on what the reader passed over of the retired device, byte for
    /// byte, so a device of the newer version joining after the revocation, which never reads the retired bands, gets
    /// it. A later write of that band keeps it, read back from the band itself, now its carrier.
    @Test("a hand-on carries on what the reader passes over")
    func handOnCarriesPassedOverRecords() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xE56)
        let (r, status) = try await Self.retiredNewerDevice(household: household, a: a, generator: &generator)
        await household.keys.retire(device: r)
        let report = try await a.sync()
        let band = try await a.band(of: status.recordID)
        #expect(report.bandsWritten.contains(band))
        let (after, afterStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        let first = try await after.pull()
        #expect(first.recordsRefused.isEmpty && first.rejected.isEmpty)
        #expect(await afterStore.record(status.key) == status)
        try await a.save(H.login(try await H.id(inBand: band, of: a, using: &generator), title: "beside it"))
        try await a.sync()
        let ownCopy = try await a.state().stash.keys.filter { $0.carriedBy == a.deviceID }
        #expect(ownCopy.map(\.recordID) == [status.recordID])
        let (later, laterStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        try await later.pull()
        #expect(await laterStore.record(status.key) == status)
    }

    /// `a` as a later version that carries `scanStatus` at `schemaVersion`: the same store and band state.
    static func upgraded(_ a: BandTestClient, household: H, schemaVersion: UInt64 = 1) -> BandSyncEngine {
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = schemaVersion...schemaVersion
        return BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: household.base,
            keyring: a.keyring, merger: NewerMerger(base: FakeItemMerger(keyring: a.keyring)),
            configuration: BandSyncConfiguration(schemaVersions: schemas))
    }

    /// Review finding NEW-2 (PoC-NEW2): A passes over R's `scanStatus` record and its hand-on writes it on unread; A is
    /// then upgraded to a version that carries the kind, with the same store and state. Its next write of that band
    /// joined the record from its own band into the store and wrote it from there and again from the stash: two
    /// entries for one record and kind, which every reader, A included, refuses whole, so nothing A wrote in that band
    /// reached anyone. Now the stash's entry is joined into the store and leaves the stash, a band is written with one
    /// entry per slot, and A, a device of the later version and one of the earlier all read it.
    @Test("an upgraded device's bands are readable by itself and by devices of either version")
    func upgradedDeviceWritesReadableBands() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9042)
        let (r, status) = try await Self.retiredNewerDevice(household: household, a: a, generator: &generator)
        await household.keys.retire(device: r)
        try await a.sync()
        let index = try await a.band(of: status.recordID)
        let upgraded = Self.upgraded(a, household: household)
        let item = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(item, title: "saved after the upgrade"))
        let written = try await upgraded.sync()
        #expect(written.bandsWritten.contains(index))
        #expect(written.rejected.isEmpty)
        #expect(await a.store.record(status.key) == status)
        #expect(try await a.state().stash.isEmpty)
        let (later, laterStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        let seen = try await later.pull()
        #expect(seen.rejected.isEmpty && seen.recordsRefused.isEmpty)
        #expect(await laterStore.record(RecordKey(recordID: item, kind: .item)) != nil)
        #expect(await laterStore.record(status.key) == status)
        try await a.save(H.login(item, title: "edited again"))
        let again = try await upgraded.sync()
        #expect(again.rejected.isEmpty && again.bandsWritten.contains(index))
        let earlier = await household.device(H.randomID(using: &generator))
        let read = try await earlier.pull()
        #expect(read.rejected.isEmpty && read.passedOver == 1)
        #expect(try await earlier.item(item).title == "edited again")
    }

    /// Review finding NEW-2: a version that learns a kind joins what its stash kept of it, through the checks every
    /// record takes. Here R was revoked before A's first sync of the later version, so R's record is in none of A's
    /// bands yet, and R's bands are fetched no more: only the stash holds it, and the hand-on writes it from the store.
    /// A record whose envelope does not open at the schema version A now carries (an honest schema skew) is refused,
    /// kept aside with its carrier, and stays in the stash (review finding R18-1): the refusal may be the reader's, the
    /// version is genuine, and the retired carrier's slot is the only copy A holds, so it stays there, held from A's
    /// bands (it did not open here) and admitted again at every pull, where round 18 left it in the quarantine alone.
    @Test("a version that learns a kind joins what its stash kept of it", arguments: [1, 2] as [UInt64])
    func learnedKindJoinsTheStash(_ schemaVersion: UInt64) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9046)
        let (r, status) = try await Self.retiredNewerDevice(household: household, a: a, generator: &generator)
        await household.keys.retire(device: r)
        let upgraded = Self.upgraded(a, household: household, schemaVersion: schemaVersion)
        let report = try await upgraded.sync()
        let state = try await a.state()
        if schemaVersion == 1 {
            #expect(state.stash.isEmpty)
        } else {
            #expect(H.stashed(status.recordID, kind: .scanStatus, from: r, in: state) == [status.version])
            #expect(state.stash.count == 1)
        }
        let (late, lateStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        try await late.pull()
        if schemaVersion == 1 {
            #expect(await a.store.record(status.key) == status)
            #expect(report.bandsWritten.contains(try await a.band(of: status.recordID)))
            #expect(await lateStore.record(status.key) == status)
        } else {
            #expect(await a.store.record(status.key) == nil)
            #expect(report.recordsRefused.map(\.reason) == [.recordContextMismatch(status.recordID)])
            #expect(
                state.quarantine == [
                    QuarantinedRecord(record: BandRecord(key: status.key, row: status, erasure: nil), carriedBy: r)
                ])
            #expect(await lateStore.record(status.key) == nil)
        }
    }

    /// A scan status of version 1 in `a`'s store. U5's bound is counted per kind (docs/02-architecture.md §7.11), and a
    /// device that holds nothing of a kind takes what it first reads of it as its baseline (Z25); this one holds some.
    static func holdStatus(_ a: BandTestClient, using generator: inout SeededGenerator) async throws {
        try await a.store.commit(
            StoreChange(upserts: [
                try await a.keyring.sealRecord(
                    [1], recordID: H.randomID(using: &generator), kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
                    version: 1)
            ]))
    }

    /// Review finding NEW-2: what the stash kept is joined under U5 like any band's record. A version further above
    /// what this device holds than `maximumVersionJump` is out of reach, a reason of this device's own: it is not
    /// stored, stays in the stash, and is tried again. Meanwhile the store holds a live device's earlier version of the
    /// same record, and the retired carrier's version is carried beside it in this device's band (ADR 0011, the
    /// invariant; review finding R6-1): nobody else fetches the retired device's bands, so only a device that kept the
    /// version hands it on. Only a record refused for its bytes is never written (review Info F). Once in reach, the
    /// retry joins it and the carry ends.
    @Test("a learned kind's stashed version out of reach is carried beside the store's until a retry joins it")
    func learnedKindOutOfReachStays() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9047)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let recordID = H.randomID(using: &generator)
        let r = H.randomID(using: &generator)
        var versions: [UUID: StoredRecord] = [:]
        // Each version is within U5's reach of what this device held when it was passed over (the stash's highest
        // included, review finding NEW-6), but the second is beyond the reach of what the store holds at the upgrade.
        for (device, version) in [(H.randomID(using: &generator), UInt64(1) << 20), (r, UInt64(1) << 21)] {
            let (engine, store, keyring) = await Self.newerDevice(device, household: household)
            let status = try await keyring.sealRecord(
                [9], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: version)
            try await store.commit(StoreChange(upserts: [status]))
            try await engine.sync()
            versions[device] = status
            #expect(try await a.sync().passedOver == 1)
        }
        await household.keys.retire(device: r)
        try await Self.holdStatus(a, using: &generator)
        let upgraded = Self.upgraded(a, household: household)
        let report = try await upgraded.sync()
        #expect(
            report.recordsRefused.contains(
                BandRejection(name: "stash/" + r.uuidString, reason: .versionOutOfReach(recordID))))
        let held = try #require(versions.first { $0.key != r }?.value)
        #expect(await a.store.record(held.key) == held)
        #expect(try await a.state().stash.keys.map(\.carriedBy) == [r])
        let index = try await a.band(of: recordID)
        let carried = try #require(versions[r])
        let entry = OpaqueBandRecord(BandRecord(key: carried.key, row: carried, erasure: nil))
        #expect(try await upgraded.opaqueContents(of: index, state: upgraded.currentState()) == [entry])
        // The hand-on wrote the band with it, read here as a device that does not carry the kind reads it.
        #expect(report.bandsWritten.contains(index) && report.carriedUnjoined == [carried.key])
        let band = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        #expect(band.passedOverRecords.contains(entry))
        // Once the store holds the first version, the second is within reach: tried again at the next pull, joined,
        // and carried no longer.
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator)))
        let written = try await upgraded.sync()
        #expect(written.bandsWritten.contains(index) && written.carriedUnjoined.isEmpty)
        #expect(await a.store.record(carried.key) == carried)
        #expect(try await a.state().stash.isEmpty)
    }

    /// The stash's join runs before the bands are fetched, so a version it leaves out of reach can be joined later in
    /// the same pull, from its carrier's band, once an earlier join has raised what this device holds. That join ends
    /// the carry as the stash's own would: the entry leaves the stash then, not at the next pull, so it counts against
    /// no carrier's share and is carried beside nothing meanwhile (ADR 0011, the invariant: a successful join ends a
    /// carry).
    @Test("a stashed version a band joins later in the same pull leaves the stash in that pull")
    func bandJoinEndsACarry() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9048)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let recordID = H.randomID(using: &generator)
        let r = H.randomID(using: &generator)
        var versions: [UUID: StoredRecord] = [:]
        var carrier: (engine: BandSyncEngine, store: InMemoryRecordStore, keyring: FakeSyncKeyring)?
        for (device, version) in [(H.randomID(using: &generator), UInt64(1) << 20), (r, UInt64(1) << 21)] {
            let newer = await Self.newerDevice(device, household: household)
            let status = try await newer.keyring.sealRecord(
                [9], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: version)
            try await newer.store.commit(StoreChange(upserts: [status]))
            try await newer.engine.sync()
            versions[device] = status
            #expect(try await a.sync().passedOver == 1)
            if device == r { carrier = newer }
        }
        // R, still trusted, writes its band again for a record of its own, so the upgraded device fetches it.
        let r2 = try #require(carrier)
        let index = try await a.band(of: recordID)
        let beside = try await r2.keyring.sealRecord(
            [7], recordID: try await H.id(inBand: index, of: a, using: &generator), kind: .scanStatus,
            schemaVersion: 1, vaultID: H.vault, version: UInt64(1) << 21)
        try await r2.store.commit(StoreChange(upserts: [beside]))
        try await r2.engine.sync()
        try await Self.holdStatus(a, using: &generator)
        let upgraded = Self.upgraded(a, household: household)
        let report = try await upgraded.pull()
        // The stash's join refused R's version (out of reach of what the store held then), and R's band joined it.
        #expect(
            report.recordsRefused.contains(
                BandRejection(name: "stash/" + r.uuidString, reason: .versionOutOfReach(recordID))))
        let carried = try #require(versions[r])
        #expect(await a.store.record(carried.key) == carried)
        #expect(try await upgraded.currentState().stash.isEmpty)
    }

    /// Review finding N5 and NEW-6, with R6-1: U5's jump bound for a passed-over entry is measured from what this
    /// device holds and from what it keeps of kinds it passes over, never from a version of a kind it carries that
    /// waits in its stash. Such a version is one this device could not join, out of reach among them: it is not
    /// something this device holds, and a carrier that planted it far above every row (decision 3's adversary, while
    /// trusted) would otherwise lift the bound for every entry it then passes over to as high as it liked.
    @Test("a carried kind's version waiting in the stash raises no bound for entries passed over")
    func waitingCarriedVersionRaisesNoBound() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9049)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let recordID = H.randomID(using: &generator)
        for (device, version) in [
            (H.randomID(using: &generator), UInt64(1) << 20), (H.randomID(using: &generator), 1 << 21),
        ] {
            let newer = await Self.newerDevice(device, household: household)
            let status = try await newer.keyring.sealRecord(
                [9], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: version)
            try await newer.store.commit(StoreChange(upserts: [status]))
            try await newer.engine.sync()
            #expect(try await a.sync().passedOver == 1)
        }
        // A live device writes an entry of a kind nobody carries above the reach of what the upgraded device will hold,
        // and within the reach of the carried version that will wait in its stash.
        let l = await household.device(H.randomID(using: &generator))
        let plantedID = try await H.id(inBand: 3, of: a, using: &generator)
        let row = try await l.keyring.sealRecord(
            [7], recordID: plantedID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
            version: (1 << 21) + 5)
        let opaque = OpaqueBandRecord(BandRecord(key: row.key, row: row, erasure: nil))
        let planted = OpaqueBandRecord(recordID: plantedID, rawKind: 77, entry: opaque.entry, version: opaque.version)
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: l.deviceID, index: 3).name,
            contents: try await l.signedBand(index: 3, counter: 1, records: [], passedOver: [planted]))
        try await Self.holdStatus(a, using: &generator)
        let upgraded = Self.upgraded(a, household: household)
        try await upgraded.pull()
        let state = try await upgraded.currentState()
        #expect(state.stash.keys.contains { $0.rawKind == EnvelopeKind.scanStatus.rawValue })
        #expect(!state.stash.keys.contains { $0.rawKind == 77 })
    }

    /// Review finding N5: a passed-over record the stash has no room for is in no band this device writes. It is
    /// reported (`stashFull`) and stays in its carrier's bands, which nothing deletes; once the carrier is revoked, its
    /// bands are fetched no more, so only a device that kept the record, or carries the kind, hands it on.
    @Test("a passed-over record the stash has no room for is reported and stays in its carrier's bands")
    func stashFullIsReported() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumStashedPerDevice = 0
        let narrow = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: configuration)
        try await narrow.pull()
        var generator = SeededGenerator(seed: 0xE57)
        let r = H.randomID(using: &generator)
        let (engine, store, keyring) = await Self.newerDevice(r, household: household)
        let status = try await keyring.sealRecord(
            [7], recordID: H.randomID(using: &generator), kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
            version: 1)
        try await store.commit(StoreChange(upserts: [status]))
        try await engine.sync()
        let seen = try await narrow.pull()
        #expect(seen.stashFull == 1)
        #expect(try await narrow.currentState().stash.isEmpty)
        await household.keys.retire(device: r)
        try await narrow.pull()
        #expect(await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == r }.count == 32)
    }

    /// Review note B: the stash's cap is per carrier, so one carrier's entries leave another's share alone.
    @Test("the stash's cap counts each carrier's entries alone")
    func stashCapIsPerCarrier() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumStashedPerDevice = 1
        let narrow = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: configuration)
        try await narrow.pull()
        var generator = SeededGenerator(seed: 0xE59)
        // Both enrol first, so that each one's own record is in its bands alone (an enrolment writes every band).
        var devices: [(engine: BandSyncEngine, store: InMemoryRecordStore, keyring: FakeSyncKeyring)] = []
        for _ in 0..<2 {
            let device = await Self.newerDevice(H.randomID(using: &generator), household: household)
            try await device.engine.sync()
            devices.append(device)
        }
        for (engine, store, keyring) in devices {
            let status = try await keyring.sealRecord(
                [7], recordID: H.randomID(using: &generator), kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
                version: 1)
            try await store.commit(StoreChange(upserts: [status]))
            try await engine.sync()
        }
        let seen = try await narrow.pull()
        #expect(seen.passedOver == 2)
        #expect(seen.stashFull == 0)
        #expect(try await narrow.currentState().stash.count == 2)
    }

    /// Review finding NEW-3 (PoC-NEW3): R1 wrote records of a kind A passes over, and A's hand-on wrote them on; R2,
    /// of the later version, read them from A's band and wrote version 2 over each; R2 is revoked. A's hand-on used to
    /// write again what its own band carried (version 1), and a device joining afterwards, which never reads R2's
    /// bands, never saw version 2. The hand-on now writes on the later version. Eight records,
    /// each with three entries in the stash (R1's, A's own band's, R2's), so that a rule that took whichever entry
    /// came first, in a dictionary's order, would fail but by chance.
    @Test("a hand-on writes on a retired device's later version of a record the reader passes over")
    func handOnWritesTheLaterPassedOverVersion() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9043)
        let recordIDs = (0..<8).map { _ in H.randomID(using: &generator) }
        let r1 = H.randomID(using: &generator)
        let (e1, s1, k1) = await Self.newerDevice(r1, household: household)
        var first: [StoredRecord] = []
        for recordID in recordIDs {
            first.append(
                try await k1.sealRecord(
                    [1], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: 1))
        }
        try await s1.commit(StoreChange(upserts: first))
        try await e1.sync()
        try await a.sync()
        await household.keys.retire(device: r1)
        try await a.sync()
        let r2 = H.randomID(using: &generator)
        let (e2, s2, k2) = await Self.newerDevice(r2, household: household)
        try await e2.pull()
        var second: [StoredRecord] = []
        for recordID in recordIDs {
            #expect(await s2.record(RecordKey(recordID: recordID, kind: .scanStatus))?.version == 1)
            second.append(
                try await k2.sealRecord(
                    [2], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: 2))
        }
        try await s2.commit(StoreChange(upserts: second))
        try await e2.sync()
        try await a.sync()
        await household.keys.retire(device: r2)
        let handOn = try await a.sync()
        #expect(handOn.bandsWritten.contains(try await a.band(of: recordIDs[0])))
        let (late, lateStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        try await late.pull()
        for record in second {
            #expect(await lateStore.record(record.key) == record)
        }
    }

    /// Exit criterion 6 (docs/adr/0011-state-based-sync.md): with K retired IDs' bands present on the transport, which
    /// nothing deletes, a sync's listing calls, listing entries, downloads and verifications do not grow with K: a
    /// reader lists the trusted devices' bands alone, device by device, and fetches what moved.
    @Test(
        "a sync's listing, downloads and verifications stay flat as retired IDs' bands pile up", arguments: [0, 10, 50])
    func flatCost(_ retiredCount: Int) async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xF1A7 &+ UInt64(retiredCount))
        for _ in 0..<retiredCount {
            let old = await household.device(UUID.random(using: &generator))
            try await old.save(Household.login(UUID.random(using: &generator), title: "from a retired ID"))
            try await old.publish()
        }
        try await household.settle()
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id))
        try await a.sync()
        try await b.sync()
        let others = await household.base.allObjects.keys.compactMap { BandLocation(name: $0)?.device }
        for device in Set(others) where device != a.deviceID && device != b.deviceID {
            await household.keys.retire(device: device)
        }
        // The first syncs after the retirements hand on what A and B joined from them; from then on, cost is flat.
        try await household.settle()

        let counter = HostileBandTransport(base: household.base)
        let reader = BandTestClient(
            deviceID: b.deviceID, vaultID: H.vault, keys: household.keys, transport: counter, store: b.store,
            stateStore: b.stateStore)
        try await a.edit(id) { $0.title = "one edit" }
        try await a.sync()
        let report = try await reader.sync()
        let counts = await counter.counts
        #expect(report.fetched == 1 && report.verified == 1 && report.joined == 1, "\(retiredCount)")
        #expect(counts.fetches == 1, "\(retiredCount)")
        // One listing per live device, and the publish's listing of the reader's own bands.
        #expect(report.listed == 32 * 2 && counts.listedEntries == 32 * 3 && counts.lists == 3, "\(retiredCount)")
        #expect(
            await household.base.allObjects.keys.filter { $0.hasPrefix(BandLocation.prefix(H.vault)) }.count
                == 32 * (2 + retiredCount))
        await counter.resetCounts()
        let quiet = try await reader.sync()
        let quietFetches = await counter.counts.fetches
        #expect(quiet.fetched == 0 && quiet.verified == 0 && quietFetches == 0)

        // A device that never saw the retired IDs pays for the two live devices' bands only.
        let lateCounter = HostileBandTransport(base: household.base)
        let late = await household.device(UUID.random(using: &generator), transport: lateCounter)
        let first = try await late.pull()
        #expect(first.fetched == 64 && first.verified == 64 && first.listed == 64, "\(retiredCount)")
        #expect(try await late.item(id).title == "one edit")
    }
}
