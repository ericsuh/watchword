import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Which writers' versions `admit` fails for, for a reason of the reader's own, until healed.
private actor AdmitSwitch {
    private(set) var failing: Set<UUID>

    init(failing: Set<UUID>) { self.failing = failing }

    func heal() { failing = [] }

    func fails(_ writer: UUID) -> Bool { failing.contains(writer) }
}

/// A merger of the later version (`StatusJoinMerger`, merges failing for the records `switchboard` names) whose `admit`
/// fails for the versions of the writers `admission` names, with an error of a type the engine does not know: a key this
/// installation does not hold, or a later kind's code failing for want of something local (review finding K4-1).
private struct UnopenedStatusMerger: BandRecordMerger {
    struct ReadersOwn: Error {}

    let base: SwitchableStatusMerger
    let admission: AdmitSwitch

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    func admit(_ record: StoredRecord) async throws {
        if await admission.fails(record.deviceID) { throw ReadersOwn() }
        try await base.admit(record)
    }

    func erasureSummary(of record: StoredRecord) async throws -> [UInt8] { try await base.erasureSummary(of: record) }

    func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}

/// The tenth review of ADR 0011's phase 1: findings R10-1 (a version this device has not opened is never written under
/// its signature, decision 7, whichever path carries it into a band) and R10-2 (a record naming a key the reader holds
/// for another vault is the bytes'; one naming a key it does not hold is the reader's own). Part of "Adversarial: sync
/// state (prototype)".
///
/// M is decision 3's adversary (a device of the account that signs while trusted; in phase 2 any member, A4).
extension AdversarialBandSyncTests {
    /// `a`'s engine of the later version, which carries `scanStatus`, over `a`'s store and state.
    fileprivate static func upgraded(
        _ a: BandTestClient, household: BandHousehold, admission: AdmitSwitch, mergesFailing: Set<UUID> = []
    ) -> BandSyncEngine {
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1
        return BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: household.base,
            keyring: a.keyring,
            merger: UnopenedStatusMerger(
                base: SwitchableStatusMerger(
                    base: StatusJoinMerger(keyring: a.keyring), switchboard: MergeSwitch(failing: mergesFailing)),
                admission: admission),
            configuration: BandSyncConfiguration(schemaVersions: schemas))
    }

    /// `rows` (scan status of one or several records) in a band of `carrier`, put on the transport as M would sign it.
    fileprivate static func plant(_ rows: [StoredRecord], by carrier: BandTestClient, household: BandHousehold)
        async throws
    {
        let index = try await carrier.band(of: rows[0].recordID)
        let records = rows.map { BandRecord(key: $0.key, row: $0, erasure: nil) }.sorted {
            BandPayload.order($0.key, $1.key)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: carrier.deviceID, index: index).name,
            contents: try await carrier.signedBand(index: index, counter: 5, records: records))
    }

    /// Review finding R10-1 (review PoC P18-3). The threat is M: trusted device C writes a `scanStatus` version that
    /// this device, on the earlier version, passes over and keeps in its stash; C is then revoked, and this device
    /// upgrades to carry the kind, but cannot open C's version for a reason of its own (in production a key this
    /// installation does not hold). The hand-on writes this device's band, and before this round wrote C's version into
    /// it, unopened, under this device's signature: if the bytes were junk, every reader that can judge them would
    /// refuse them in this device's band. Now the band is written without it, the entry stays in the stash and is
    /// reported, no band is written for it alone while it stays unopened, and once it opens its band is written again,
    /// holding it.
    @Test("a learnt kind's version this device has not opened is held from its bands, and written once it opens")
    func unopenedStashEntryIsHeldFromTheHandOn() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1820)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let row = try await H.status([1, 2], recordID, version: 1, by: c)
        try await Self.plant([row], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)
        let admission = AdmitSwitch(failing: [c.deviceID])
        let engine = Self.upgraded(a, household: household, admission: admission)
        let index = try await a.band(of: recordID)

        let held = try await engine.sync()
        #expect(held.recordsRefused.map(\.reason) == [.admissionFailed(recordID)])
        #expect(held.bandsWritten.contains(index))
        #expect(!held.carriedUnjoined.contains(row.key))
        #expect(held.unopenedHeld == [row.key])
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(!band.records.contains { $0.key == row.key })
        #expect(H.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [1])

        // Still unopened: refused at every pull, and no band is written for it alone.
        let again = try await engine.sync()
        #expect(again.recordsRefused.map(\.reason) == [.admissionFailed(recordID)])
        #expect(again.bandsWritten.isEmpty)

        await admission.heal()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten == [index] && healed.unopenedHeld.isEmpty)
        let written = try #require(try await household.publishedBand(of: a, index: index))
        #expect(written.records.contains { $0.key == row.key && $0.row == row })
        #expect(H.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()).isEmpty)
    }

    /// Review finding R10-1, a slot of several entries. The threat is M twice: revoked devices C and D each wrote a
    /// version of one `scanStatus` record, both passed over by this device before it upgraded. After the upgrade C's
    /// version opens but its merge with this device's own version fails (carried beside, departure 11), while D's does
    /// not open here. The rule is per entry, not per slot: the band carries C's version beside the store's and holds D's
    /// back.
    @Test("a slot of several entries writes the ones this device opened and holds back the one it has not")
    func slotHoldsOnlyItsUnopenedEntry() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1823)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let d = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let cRow = try await H.status([1], recordID, version: 1, by: c)
        let dRow = try await H.status([2], recordID, version: 1, by: d)
        try await Self.plant([cRow], by: c, household: household)
        try await Self.plant([dRow], by: d, household: household)
        #expect(try await a.sync().passedOver == 2)
        await household.keys.retire(device: c.deviceID)
        await household.keys.retire(device: d.deviceID)
        let own = try await H.status([3], recordID, version: 1, by: a)
        try await a.store.commit(StoreChange(upserts: [own]))
        let engine = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: [d.deviceID]), mergesFailing: [recordID])
        let index = try await a.band(of: recordID)

        let report = try await engine.sync()
        let refused = report.recordsRefused.map(\.reason)
        #expect(refused.count == 2 && refused.contains(.admissionFailed(recordID)))
        #expect(refused.contains(.mergeFailed(recordID)))
        #expect(report.bandsWritten.contains(index))
        #expect(report.carriedUnjoined == [own.key] && report.unopenedHeld == [own.key])
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(band.records.contains { $0.row == own })
        #expect(band.records.contains { $0.row == cRow })
        #expect(!band.records.contains { $0.row == dRow })
    }

    /// A version of `x` by `writer` whose row names `keyID`, with an envelope whose header and context match its entry,
    /// so that every check before `admit` passes and only opening can tell.
    static func row(underKey keyID: UUID, _ x: UUID, writer: UUID) throws -> StoredRecord {
        let context = EnvelopeContext(
            recordID: x, vaultID: H.vault, schemaVersion: BandTestClient.schemaVersions[.item]!, kind: .item,
            keyID: keyID, recordVersion: 1)
        let header = try EnvelopeHeader(
            kind: .item, keyID: keyID, nonce: Array(repeating: 7, count: 12), aad: context.canonicalAAD())
        let envelope = try Envelope(header: header, ciphertext: Array(repeating: 0xAB, count: 48)).serialized()
        return StoredRecord(
            recordID: x, kind: .item, vaultID: H.vault, keyID: keyID, version: 1, deviceID: writer, envelope: envelope)
    }

    /// B's band `index`, holding B's genuine item `genuine` and `crafted` beside it, signed by B (M).
    private static func craftedBand(
        _ b: BandTestClient, index: Int, genuine: UUID, crafted: StoredRecord, household: BandHousehold
    ) async throws -> BandLocation {
        let genuineRow = try #require(await b.store.record(RecordKey(recordID: genuine, kind: .item)))
        let records = [
            BandRecord(key: genuineRow.key, row: genuineRow, erasure: nil),
            BandRecord(key: crafted.key, row: crafted, erasure: nil),
        ].sorted { BandPayload.order($0.key, $1.key) }
        let location = BandLocation(vaultID: H.vault, device: b.deviceID, index: index)
        let counter = try await b.state().counter + 1
        await household.base.tamper(
            location.name, contents: try await b.signedBand(index: index, counter: counter, records: records))
        return location
    }

    /// Review finding R10-2 (a). The threat is M: trusted device B signs a band whose record names the key of another
    /// vault this reader holds. Key IDs are unique across a device's vaults (S38, `keyIDInUse`), so no genuine record of
    /// this vault names it: the record is the bytes' (`recordDoesNotOpen`), kept aside, and the band remembered refused
    /// under its token, fetched once, while B's genuine record beside it is joined. Before, the fakes deferred it and
    /// production took it for the reader's own: the band was fetched at every sync.
    @Test("a record naming the key of another vault is refused for its bytes, and its band is fetched once")
    func recordUnderAnotherVaultsKeyIsTheBytes() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        let otherVault = UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!
        let otherKey = await household.keys.addVaultKey(vaultID: otherVault)
        var generator = SeededGenerator(seed: 0x1824)
        let x = UUID.seeded(using: &generator)
        let index = try await b.band(of: x)
        let genuine = try await H.id(inBand: index, of: b, using: &generator)
        try await b.save(H.login(genuine, title: "B's"))
        try await b.sync()
        let location = try await Self.craftedBand(
            b, index: index, genuine: genuine, crafted: try Self.row(underKey: otherKey, x, writer: b.deviceID),
            household: household)

        let first = try await a.pull()
        #expect(first.fetched == 1)
        #expect(first.recordsRefused.map(\.reason) == [.recordDoesNotOpen(x)])
        let state = try await a.state()
        #expect(state.refused[location.name] != nil)
        #expect(state.quarantine.contains { $0.record.key.recordID == x })
        #expect(try await a.item(genuine).title == "B's")
        #expect(try await a.pull().fetched == 0)
    }

    /// Review finding R10-2 (b, c; review PoC P18-1). The threat is M: trusted device B signs a band whose record names
    /// a key ID no reader holds. The fakes now answer as production does (`VaultError.unknownVault`, the reader's own),
    /// so this runs production's path: the record is kept aside as `admissionFailed`, the genuine record beside it is
    /// joined, and the band is neither accepted nor refused, so it is fetched again at every sync while it stands, since
    /// the key may yet arrive. That refetch is the capability the ADR records (one write, a download per sync), as for
    /// a band sealed under a key no reader holds.
    @Test("a record naming a key no reader holds is the reader's own, and its band is fetched at every sync")
    func recordUnderAnUnheldKeyIsRetried() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1818)
        let x = UUID.seeded(using: &generator)
        let index = try await b.band(of: x)
        let genuine = try await H.id(inBand: index, of: b, using: &generator)
        try await b.save(H.login(genuine, title: "B's"))
        try await b.sync()
        let location = try await Self.craftedBand(
            b, index: index, genuine: genuine,
            crafted: try Self.row(underKey: UUID.seeded(using: &generator), x, writer: b.deviceID),
            household: household)

        for _ in 0..<3 {
            let report = try await a.pull()
            #expect(report.fetched == 1)
            #expect(report.recordsRefused.map(\.reason) == [.admissionFailed(x)])
        }
        let state = try await a.state()
        #expect(state.accepted[location.name] == nil && state.refused[location.name] == nil)
        #expect(state.quarantine.contains { $0.record.key.recordID == x })
        #expect(try await a.item(genuine).title == "B's")
    }
}
