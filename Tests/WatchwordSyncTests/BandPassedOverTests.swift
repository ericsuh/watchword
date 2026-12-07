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
        #expect(state.handedOn.isSuperset(of: [n1ID, n2ID]))
        #expect(state.stash.keys.map(\.carriedBy).filter { $0 != a.deviceID }.count == 2)
        // A's band carries both carriers' entries side by side: neither displaces the other.
        let written = try await a.engine.opaqueContents(
            of: try await a.band(of: recordID), keyID: try await a.keyring.currentKeyID(vaultID: H.vault), state: state)
        #expect(written.map(\.version) == [1, 2] || written.map(\.version) == [2, 1])
        let after = (await bandsOf(n1ID), await bandsOf(n2ID))
        #expect(after.0 == before.0 && after.1 == before.1)
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await Self.observations(recordID, in: late) == [1, 2])
        #expect(try await Self.accepted(of: [n1ID, n2ID], by: late.engine).isEmpty)
    }

    /// Review Info K: what a joined stash entry supersedes leaves the quarantine. C, a live device of the later version
    /// with a buggy client, carries two entries of one record in a band: version 1 that does not open and version 2.
    /// A, of the earlier version, keeps both unread; upgraded, it refuses version 1 alone (kept aside), joins version 2,
    /// and then releases version 1, which C's own later version supersedes. Before the fix the quarantine kept it.
    @Test("a stashed version joined at an upgrade releases what it supersedes from the quarantine")
    func joinedStashEntryReleasesQuarantine() async throws {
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
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1
        let upgraded = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: household.base,
            keyring: a.keyring, merger: StatusJoinMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: schemas))
        let report = try await upgraded.sync()
        #expect(report.recordsRefused.map(\.name) == ["stash/" + c.deviceID.uuidString])
        #expect(await a.store.record(Self.key(recordID)) == good)
        let state = try await upgraded.currentState()
        #expect(state.quarantine.isEmpty && state.stash.isEmpty)
    }
}
