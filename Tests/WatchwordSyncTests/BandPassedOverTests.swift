import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// What a device that does not carry a kind does with the entries it passes over, once their carriers are revoked
/// (docs/adr/0011-state-based-sync.md, "The hand-on", "Records of a kind this device does not carry"; review findings
/// NEW-6 and NEW-7, Info K). A revoked device's bands are never fetched again, so the reader's own band is then the
/// only band that carries what it passed over: it writes every entry of every such carrier side by side, and a device
/// that carries the kind joins them all through its merger (`StatusJoinMerger` here).
@Suite("Band passed-over entries")
struct BandPassedOverTests {
    typealias H = BandHousehold

    static func key(_ recordID: UUID) -> RecordKey {
        RecordKey(recordID: recordID, kind: .scanStatus)
    }

    /// The observations a device of the later version holds for `recordID`, or `nil` where it holds no row.
    static func observations(
        _ recordID: UUID, in device: (engine: BandSyncEngine, store: InMemoryRecordStore, keyring: FakeSyncKeyring)
    ) async throws -> [UInt8]? {
        guard let row = await device.store.record(key(recordID)) else { return nil }
        return try await device.keyring.openRecord(row, schemaVersion: 1)
    }

    /// The band names under `devices` that `engine` has accepted: a revoked device's must stay none.
    static func accepted(of devices: Set<UUID>, by engine: BandSyncEngine) async throws -> [String] {
        try await engine.currentState().accepted.keys.filter {
            BandLocation(name: $0).map { devices.contains($0.device) } ?? false
        }
    }

    /// A scan status row of `recordID` at `version`, sealed by `device`.
    static func status(
        _ observations: [UInt8], _ recordID: UUID, version: UInt64, by device: BandTestClient
    ) async throws -> StoredRecord {
        try await device.keyring.sealRecord(
            observations, recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: version)
    }

    /// Writes `device`'s band holding `rows` (all of one band) at `counter`, as that device would write it: a later
    /// band, a second installation's write at the same counter, or a copy A1 serves again.
    @discardableResult
    static func write(_ rows: [StoredRecord], by device: BandTestClient, counter: UInt64, in household: H) async throws
        -> BandLocation
    {
        let index = try await device.band(of: rows[0].recordID)
        let location = BandLocation(vaultID: H.vault, device: device.deviceID, index: index)
        await household.base.tamper(
            location.name,
            contents: try await device.signedBand(
                index: index, counter: counter,
                records: rows.map { BandRecord(key: key($0.recordID), row: $0, erasure: nil) }))
        return location
    }

    /// The entries `engine`'s stash keeps of `recordID` of `kind` from `carrier`, by version.
    static func stashed(_ recordID: UUID, kind: EnvelopeKind, from carrier: UUID, in state: BandSyncState) -> [UInt64] {
        let slot = StashKey(recordID: recordID, rawKind: kind.rawValue, carriedBy: carrier)
        return (state.stash[slot]?.records.map(\.version) ?? []).sorted()
    }

    /// A device of the earlier version that holds one item, so that U5's jump bound has something to measure from.
    static func reader(seed: UInt64) async throws -> (H, BandTestClient, SeededGenerator) {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: seed)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        return (household, a, generator)
    }

    /// Review finding NEW-6, the honest case (PoC-NEW6 `concurrentSameVersion`): G and R each wrote version 1 of one
    /// record without reading the other's, and A, which does not carry the kind, passed both over. Both are revoked in
    /// turn. Before the fix A's band carried one entry per slot, the latest by version then bytes, so R's hand-on
    /// displaced G's version from the only band left carrying it. Now A writes both, and a device that carries the
    /// kind, which never fetches a revoked device's bands, joins both.
    @Test("concurrent versions of two revoked carriers are both handed on, in either order", arguments: [false, true])
    func concurrentVersionsBothHandedOn(_ reversed: Bool) async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x9070 &+ (reversed ? 1 : 0))
        let recordID = H.randomID(using: &generator)
        let (g, r) = (H.randomID(using: &generator), H.randomID(using: &generator))
        for (device, observation) in [(g, UInt8(1)), (r, UInt8(2))] {
            let writer = await household.statusDevice(device)
            try await writer.store.commit(
                StoreChange(upserts: [
                    try await writer.keyring.sealRecord(
                        [observation], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
                        version: 1)
                ]))
            try await writer.engine.publish()
        }
        #expect(try await a.sync().passedOver == 2)
        for retired in reversed ? [r, g] : [g, r] {
            await household.keys.retire(device: retired)
            let handOn = try await a.sync()
            #expect(handOn.bandsWritten.contains(try await a.band(of: recordID)))
            #expect(handOn.recordsRefused.isEmpty)
            // A revoked device's bands are not listed, so none is reported missing (ADR 0011, "Withholding").
            #expect(handOn.missing.allSatisfy { $0.device != g && $0.device != r })
        }
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await Self.observations(recordID, in: late) == [1, 2])
        #expect(try await Self.accepted(of: [g, r], by: late.engine).isEmpty)
    }

    /// Review finding NEW-6, a deletion against a kept edit, and a deletion that saw everything (the review's
    /// erasure/row displacement). D read G's version 1 and deleted the record; G, not having read the deletion, wrote
    /// version 2 with a new observation, or wrote nothing more. A passed over G's row and D's erasure, both carried in
    /// the same slot; both carriers are revoked in either order. Before the fix one entry displaced the other in A's
    /// band. Now both are written, and the device that carries the kind keeps the concurrent edit, or honours the
    /// deletion that covered everything: neither is silently lost.
    @Test(
        "a passed-over row and erasure of one record are both handed on, and joined by a carrier of the kind",
        arguments: [(false, false), (false, true), (true, false), (true, true)])
    func erasureAgainstRow(_ concurrentEdit: Bool, _ reversed: Bool) async throws {
        var (household, a, generator) = try await Self.reader(
            seed: 0x9072 &+ (concurrentEdit ? 2 : 0) &+ (reversed ? 1 : 0))
        let recordID = H.randomID(using: &generator)
        let (gID, dID) = (H.randomID(using: &generator), H.randomID(using: &generator))
        let g = await household.statusDevice(gID)
        try await g.store.commit(
            StoreChange(upserts: [
                try await g.keyring.sealRecord(
                    [1], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: 1)
            ]))
        try await g.engine.sync()
        let d = await household.statusDevice(dID)
        try await d.engine.sync()
        #expect(try await Self.observations(recordID, in: d) == [1])
        try await d.engine.erase(Self.key(recordID))
        try await d.engine.sync()
        if concurrentEdit {
            try await g.store.commit(
                StoreChange(upserts: [
                    try await g.keyring.sealRecord(
                        [1, 3], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: 2)
                ]))
            try await g.engine.publish()
        }
        #expect(try await a.sync().passedOver == 2)
        for retired in reversed ? [dID, gID] : [gID, dID] {
            await household.keys.retire(device: retired)
            #expect(try await a.sync().recordsRefused.isEmpty)
        }
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        if concurrentEdit {
            #expect(try await Self.observations(recordID, in: late) == [1, 3])
        } else {
            #expect(await late.store.record(Self.key(recordID)) == nil)
            #expect(try await late.engine.currentState().erasures[Self.key(recordID)]?.summary == [1])
        }
        #expect(try await Self.accepted(of: [gID, dID], by: late.engine).isEmpty)
    }

    /// Review finding NEW-7 (PoC-NEW7): N2 read N1's version 1 and wrote version 2 over it. With clean-up gone,
    /// nothing waits on a byte-exact confirmation: A hands both carriers on, both entries side by side, both carriers'
    /// bands stay on the transport untouched, and a device of the later version joins the later version, which holds
    /// the earlier one.
    @Test("a lower and a higher passed-over version of two revoked carriers both stay, and nothing is lost")
    func lowerAndHigherVersionBothStay() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x9076)
        let recordID = H.randomID(using: &generator)
        let (n1ID, n2ID) = (H.randomID(using: &generator), H.randomID(using: &generator))
        let n1 = await household.statusDevice(n1ID)
        try await n1.store.commit(
            StoreChange(upserts: [
                try await n1.keyring.sealRecord(
                    [1], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: 1)
            ]))
        try await n1.engine.sync()
        let n2 = await household.statusDevice(n2ID)
        try await n2.engine.sync()
        try await n2.store.commit(
            StoreChange(upserts: [
                try await n2.keyring.sealRecord(
                    [1, 2], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: 2)
            ]))
        try await n2.engine.sync()
        #expect(try await a.sync().passedOver == 2)
        let bandsOf = { (device: UUID) in
            await household.base.allObjects.filter { BandLocation(name: $0.key)?.device == device }
        }
        let before = (await bandsOf(n1ID), await bandsOf(n2ID))
        #expect(!before.0.isEmpty && !before.1.isEmpty)
        for retired in [n2ID, n1ID] {
            await household.keys.retire(device: retired)
            #expect(try await a.sync().recordsRefused.isEmpty)
        }
        let state = try await a.state()
        #expect(state.counted[n1ID] == nil && state.counted[n2ID] == nil)
        #expect(state.stash.keys.map(\.carriedBy).filter { $0 != a.deviceID }.count == 2)
        // A's band carries both carriers' entries side by side: neither displaces the other.
        let written = await a.engine.opaqueContents(
            of: try await a.band(of: recordID), state: state)
        #expect(written.map(\.version) == [1, 2] || written.map(\.version) == [2, 1])
        let after = (await bandsOf(n1ID), await bandsOf(n2ID))
        #expect(after.0 == before.0 && after.1 == before.1)
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await Self.observations(recordID, in: late) == [1, 2])
        #expect(try await Self.accepted(of: [n1ID, n2ID], by: late.engine).isEmpty)
    }

    /// Review Info K, as review finding R7-2 left it: C, a live device of the later version with a buggy client,
    /// carries two entries of one record in a band: version 1 that does not open and version 2. A, of the earlier
    /// version, keeps both unread; upgraded, it refuses version 1 alone (kept aside), joins version 2, which leaves the
    /// stash. Version 1 is of a later schema here, a refusal that may be the reader's, so it stays in C's slot too,
    /// admitted again at every pull (review finding R20-1: until round 21 it left for C's bands, which nothing reads
    /// again while their token stands). C's later version takes nothing out of the quarantine: only the same bytes
    /// joined do, so version 1 stays there for the person. The same bytes kept aside earlier, as another carrier's
    /// (here planted in A's state: out of reach when A met them, say), do leave it: they are joined now.
    @Test("a stashed version joined at an upgrade leaves the stash, and takes nothing else out of the quarantine")
    func joinedStashEntryLeavesQuarantineAlone() async throws {
        let (household, a, generator) = try await Self.reader(seed: 0x9077)
        var ids = generator
        let recordID = H.randomID(using: &ids)
        let c = await household.device(H.randomID(using: &ids))
        let junk = try await c.keyring.sealRecord(
            [9], recordID: recordID, kind: .scanStatus, schemaVersion: 7, vaultID: H.vault, version: 1)
        let good = try await c.keyring.sealRecord(
            [1], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault, version: 2)
        let index = try await c.band(of: recordID)
        let name = BandLocation(vaultID: H.vault, device: c.deviceID, index: index).name
        await household.base.tamper(
            name,
            contents: try await c.signedBand(
                index: index, counter: 50,
                records: [junk, good].map { BandRecord(key: Self.key(recordID), row: $0, erasure: nil) }))
        #expect(try await a.sync().passedOver == 2)
        var planted = try #require(try await a.stateStore.loadBandState(vaultID: H.vault, set: .items))
        let goodRecord = BandRecord(key: Self.key(recordID), row: good, erasure: nil)
        planted.quarantine.insert(QuarantinedRecord(record: goodRecord, carriedBy: H.randomID(using: &ids)))
        await a.stateStore.tamper(vaultID: H.vault, planted)
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1...1
        let upgraded = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: household.base,
            keyring: a.keyring, merger: StatusJoinMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: schemas))
        let report = try await upgraded.sync()
        #expect(report.recordsRefused.map(\.name) == ["stash/" + c.deviceID.uuidString])
        #expect(await a.store.record(Self.key(recordID)) == good)
        let state = try await upgraded.currentState()
        #expect(state.stash.count == 1 && H.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: state) == [1])
        #expect(
            state.quarantine == [
                QuarantinedRecord(
                    record: BandRecord(key: Self.key(recordID), row: junk, erasure: nil), carriedBy: c.deviceID)
            ])
    }

    /// Review finding NEW-6, how the stash keeps a carrier's bands: a later band replaces what an earlier one held, a
    /// second write at the same counter (a second installation of the carrier, restored over itself) adds to it, and
    /// an earlier band (A1 serving it again) changes nothing. Before the fix a slot held one entry; were the same
    /// counter to replace, or an earlier band to count, the version only the other write held would be lost from the
    /// only band left to carry it once the carrier is revoked.
    @Test("a carrier's second write at one counter adds to the stash, and an earlier band changes nothing")
    func sameCounterAddsEarlierChangesNothing() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x9078)
        let recordID = H.randomID(using: &generator)
        let c = await household.device(H.randomID(using: &generator))
        try await Self.write(
            [try await Self.status([1], recordID, version: 1, by: c)], by: c, counter: 5, in: household)
        #expect(try await a.sync().passedOver == 1)
        try await Self.write(
            [try await Self.status([2], recordID, version: 1, by: c)], by: c, counter: 5, in: household)
        #expect(try await a.sync().passedOver == 1)
        #expect(Self.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()).count == 2)
        let rolledBack = try await Self.write(
            [try await Self.status([3], recordID, version: 1, by: c)], by: c, counter: 3, in: household)
        #expect(try await a.sync().rollbacks == [rolledBack])
        #expect(Self.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()).count == 2)
        await household.keys.retire(device: c.deviceID)
        #expect(try await a.sync().recordsRefused.isEmpty)
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await Self.observations(recordID, in: late) == [1, 2])
    }

    /// Review finding NEW-6: a band read with a copy left unread only adds to the stash. C's band at counter 2 has a
    /// conflict copy sealed under a vault key A does not hold yet (a rotation it has not received); what the copy A
    /// read passes over joins what A kept from counter 1, and replaces nothing, since the unread copy may hold it. A
    /// copy left unfetched past the copy bound is the same case (review finding R5-2), tested with A1 burying it in
    /// the adversarial suite (`copyLeftUnreadOnlyAdds`).
    @Test("a band read with a copy deferred adds what it passed over to the stash, and replaces nothing")
    func deferredCopyOnlyAdds() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x9079)
        let recordID = H.randomID(using: &generator)
        let c = await household.device(H.randomID(using: &generator))
        try await Self.write(
            [try await Self.status([1], recordID, version: 1, by: c)], by: c, counter: 1, in: household)
        #expect(try await a.sync().passedOver == 1)
        let location = try await Self.write(
            [try await Self.status([1, 2], recordID, version: 2, by: c)], by: c, counter: 2, in: household)
        // The copy: signed by C, sealed under a key only another key store holds.
        let foreign = FakeAccountKeys(seed: 0x907A)
        let foreignKey = await foreign.addVaultKey(vaultID: H.vault)
        await foreign.trust(device: c.deviceID)
        var counters = Array(repeating: UInt64(0), count: c.bandCount)
        counters[location.index] = 2
        let payload = BandPayload(
            vaultID: H.vault, device: c.deviceID, index: location.index, bandCount: c.bandCount, counter: 2,
            counters: counters, records: [])
        let envelope = try await FakeSyncKeyring(deviceID: c.deviceID, keys: foreign).sealBand(
            payload.encoded(),
            context: location.envelopeContext(keyID: foreignKey, bandCount: c.bandCount, counter: 2))
        let signature = try await c.keyring.signBand(
            BandObject.signedMessage(name: location.name, envelope: envelope), author: c.deviceID)
        await household.base.plantCopy(
            location.name,
            contents: BandObject(bandCount: c.bandCount, counter: 2, signature: signature, envelope: envelope)
                .serialized())
        let report = try await a.sync()
        #expect(report.deferred.contains(location.name))
        #expect(Self.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [1, 2])
    }

    /// Review finding NEW-6, U5's bound over one pull: a passed-over version within reach raises the bound for the
    /// bands read after it, as a joined record does. X's band (read first) passes over version 2^20 of one record,
    /// within reach of A's version 1; Y's passes over version 2^21 of another, within reach of 2^20 only.
    @Test("a passed-over version within reach raises U5's bound for the bands read after it in the same pull")
    func passedOverVersionRaisesTheBound() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x907B)
        let ids = [H.randomID(using: &generator), H.randomID(using: &generator)].sorted {
            $0.uuidString < $1.uuidString
        }
        let (x, y) = (await household.device(ids[0]), await household.device(ids[1]))
        let (first, second) = (H.randomID(using: &generator), H.randomID(using: &generator))
        try await Self.write(
            [try await Self.status([1], first, version: 1 << 20, by: x)], by: x, counter: 1, in: household)
        try await Self.write(
            [try await Self.status([2], second, version: 1 << 21, by: y)], by: y, counter: 1, in: household)
        let report = try await a.sync()
        #expect(report.passedOver == 2 && report.recordsRefused.isEmpty)
        let state = try await a.state()
        #expect(Self.stashed(first, kind: .scanStatus, from: x.deviceID, in: state) == [1 << 20])
        #expect(Self.stashed(second, kind: .scanStatus, from: y.deviceID, in: state) == [1 << 21])
    }

    /// Review finding NEW-6: U5's jump bound is for other carriers' entries; this device's own band holds what it
    /// handed on. Of A's sync state only which bands it wrote is left (A8; with that gone too, A is another device,
    /// §7.11, rule 7); its own band is then the only carrier of a revoked carrier's version 2^21, which A reached in
    /// two steps, and is far beyond what its store holds. A reads it back, and writes it on when it next writes that
    /// band.
    @Test("a device whose stash was lost keeps what its own band handed on, whatever its version")
    func ownBandEntryBeyondTheJumpIsKept() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x907C)
        let recordID = H.randomID(using: &generator)
        let c = await household.device(H.randomID(using: &generator))
        for (counter, version) in [(UInt64(1), UInt64(1) << 20), (2, 1 << 21)] {
            try await Self.write(
                [try await Self.status([UInt8(counter)], recordID, version: version, by: c)], by: c,
                counter: counter, in: household)
            #expect(try await a.sync().passedOver == 1)
        }
        await household.keys.retire(device: c.deviceID)
        let index = try await a.band(of: recordID)
        #expect(try await a.sync().bandsWritten.contains(index))
        let restored = BandTestClient(
            deviceID: a.deviceID, vaultID: H.vault, keys: household.keys, transport: household.base,
            bandCount: a.bandCount, store: a.store)
        await household.wroteItself(a.deviceID, in: restored.stateStore)
        let report = try await restored.pull()
        #expect(report.recordsRefused.isEmpty)
        #expect(
            Self.stashed(recordID, kind: .scanStatus, from: a.deviceID, in: try await restored.state()) == [1 << 21])
        try await restored.save(H.login(try await H.id(inBand: index, of: restored, using: &generator)))
        #expect(try await restored.sync().bandsWritten.contains(index))
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await Self.observations(recordID, in: late) == [2])
    }

    /// Review finding NEW-6, the hand-on before the next pull: C is revoked and A writes the band C's entry falls in
    /// (a save) without pulling first. The band still carries what A kept of C, so a device that carries the kind finds
    /// it, though it never reads C's bands.
    @Test("a band written after a carrier's revocation, before the next pull, still carries what it passed over")
    func bandWrittenBeforeTheNextPullCarriesTheRevoked() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x907D)
        let recordID = H.randomID(using: &generator)
        let c = await household.device(H.randomID(using: &generator))
        try await Self.write(
            [try await Self.status([4], recordID, version: 1, by: c)], by: c, counter: 1, in: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)
        let index = try await a.band(of: recordID)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator)))
        #expect(try await a.publish().bandsWritten.contains(index))
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await Self.observations(recordID, in: late) == [4])
    }

    /// Review finding NEW-6 at an upgrade: one carrier's slot holds two entries, version 2^20 and version 2^21 (each
    /// within reach when it was passed over). Upgraded, A joins the first; the second is beyond U5's reach of what the
    /// store holds and stays in the stash, beside nothing, to be tried again: joining one entry of a slot takes out
    /// that entry alone.
    @Test("joining one entry of a stashed slot at an upgrade leaves the slot's other entries in the stash")
    func joiningOneEntryLeavesTheOthers() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x907E)
        let recordID = H.randomID(using: &generator)
        let c = await household.device(H.randomID(using: &generator))
        let lower = try await Self.status([1], recordID, version: 1 << 20, by: c)
        let higher = try await Self.status([1, 2], recordID, version: 1 << 21, by: c)
        try await Self.write([lower], by: c, counter: 1, in: household)
        #expect(try await a.sync().passedOver == 1)
        try await Self.write([lower, higher], by: c, counter: 2, in: household)
        #expect(try await a.sync().passedOver == 2)
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1...1
        // Some of the kind is held already, so U5's bound for it is the store's and not a first read's (Z25).
        try await BandRetirementTests.holdStatus(a, using: &generator)
        let upgraded = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: household.base,
            keyring: a.keyring, merger: StatusJoinMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: schemas))
        let report = try await upgraded.sync()
        #expect(
            report.recordsRefused.contains(
                BandRejection(name: "stash/" + c.deviceID.uuidString, reason: .versionOutOfReach(recordID))))
        #expect(await a.store.record(Self.key(recordID)) == lower)
        #expect(
            Self.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await upgraded.currentState()) == [
                1 << 21
            ])
    }

    /// Review finding R5-5, after a loss of all of the sync state but which bands A wrote (A8). G and R each wrote as
    /// many entries as a carrier's share holds, three, and A's own band carries all six once G and R are revoked. Its
    /// stash lost, A reads its own band back; the share used to apply to this device's own band too, so the entries
    /// past it were dropped, and the next write of the band, the only one left carrying them, lost them. This device's
    /// own band is bounded by what it may write (`maximumBandLength` a band), so it has no share.
    @Test("a device whose stash was lost keeps every entry its own band handed on, past any share")
    func ownBandHasNoShare() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x9805)
        let capped = { (stateStore: InMemoryBandStateStore?) in
            H.engine(of: a, transport: household.base, stateStore: stateStore) { $0.maximumStashedPerDevice = 3 }
        }
        let reader = capped(nil)
        let first = H.randomID(using: &generator)
        let index = try await a.band(of: first)
        var ids = [first]
        for _ in 0..<2 { ids.append(try await H.id(inBand: index, of: a, using: &generator)) }
        let (g, r) = (H.randomID(using: &generator), H.randomID(using: &generator))
        for (device, observation) in [(g, UInt8(1)), (r, UInt8(2))] {
            let writer = await household.statusDevice(device)
            for id in ids {
                try await writer.store.commit(
                    StoreChange(upserts: [
                        try await writer.keyring.sealRecord(
                            [observation], recordID: id, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
                            version: 1)
                    ]))
            }
            try await writer.engine.publish()
        }
        let read = try await reader.sync()
        #expect(read.passedOver == 6 && read.stashFull == 0)
        for retired in [g, r] {
            await household.keys.retire(device: retired)
            try await reader.sync()
        }
        let states = InMemoryBandStateStore()
        await household.wroteItself(a.deviceID, in: states)
        let restored = capped(states)
        let pulled = try await restored.pull()
        #expect(pulled.stashFull == 0)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator)))
        #expect(try await restored.sync().bandsWritten.contains(index))
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        for id in ids { #expect(try await Self.observations(id, in: late) == [1, 2]) }
    }

    /// Review finding R5-5, a second-generation hand-on. A, of the earlier version, hands on two revoked carriers'
    /// entries in its own band: four entries, more than one carrier's share. B, of the earlier version too, enrols
    /// after their revocation and reads A's band, the only one carrying them; then A is revoked, and B hands on all of
    /// it. What bounds A is one carrier's share, whoever A had the entries from: B never read G's or R's bands, so
    /// nothing it holds says how many A speaks for. Past the share the entries stay in A's band, the band is not
    /// accepted, and every sync says so while A counts (`stashFull`, `stashFullIsReported`).
    @Test("a device handing on a carrier that handed on others keeps all it carried, within its share")
    func secondGenerationHandOnKeepsEveryShare() async throws {
        var (household, a, generator) = try await Self.reader(seed: 0x9808)
        let first = H.randomID(using: &generator)
        let index = try await a.band(of: first)
        let second = try await H.id(inBand: index, of: a, using: &generator)
        let (g, r) = (H.randomID(using: &generator), H.randomID(using: &generator))
        for (device, observation) in [(g, UInt8(1)), (r, UInt8(2))] {
            let writer = await household.statusDevice(device)
            for id in [first, second] {
                try await writer.store.commit(
                    StoreChange(upserts: [
                        try await writer.keyring.sealRecord(
                            [observation], recordID: id, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
                            version: 1)
                    ]))
            }
            try await writer.engine.publish()
        }
        #expect(try await a.sync().passedOver == 4)
        for retired in [g, r] {
            await household.keys.retire(device: retired)
            try await a.sync()
        }
        let b = await household.device(H.randomID(using: &generator))
        let capped = H.engine(of: b, transport: household.base) { $0.maximumStashedPerDevice = 4 }
        let read = try await capped.sync()
        #expect(read.passedOver == 4 && read.stashFull == 0)
        await household.keys.retire(device: a.deviceID)
        try await capped.sync()
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await Self.observations(first, in: late) == [1, 2])
        #expect(try await Self.observations(second, in: late) == [1, 2])
    }
}
