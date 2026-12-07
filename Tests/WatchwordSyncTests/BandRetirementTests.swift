import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Retired device IDs (docs/adr/0011-state-based-sync.md, "Retired bands cost one listing entry each", "Cleaning up a
/// retired ID"), P7 and the flat-cost exit criterion.
@Suite("Band retirement and clean-up")
struct BandRetirementTests {
    typealias H = BandHousehold

    /// P7: a clean-up loses nothing. After a retired ID's bands are cleaned up, a device that never read them reaches
    /// the same state as one that did, and a band of that ID served later changes nothing. The retired device stands
    /// for a restore's old ID or a lost device; A1 then serves one of its old bands again (a replay of a deleted file).
    /// A device that did not accept every band of the ID at its listed token cannot clean it up (review finding N1);
    /// one that did can, and the other acts on its record, handing on what it accepted first.
    @Test("a clean-up loses nothing, even for a device that never read the retired bands (P7)")
    func cleanUpLosesNothing() async throws {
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

        // Not every device may be cleaned up: only one the registry shows revoked.
        await #expect(throws: BandSyncError.notRevoked(b.deviceID)) { try await a.engine.cleanUp(retired: b.deviceID) }
        // A never accepted R's last band, which is fetched no more: A deletes nothing.
        await #expect(throws: BandSyncError.retiredBandsNotJoined(retired.deviceID)) {
            try await a.engine.cleanUp(retired: retired.deviceID)
        }
        #expect(
            await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == retired.deviceID }.count
                == 32)
        let report = try await b.engine.cleanUp(retired: retired.deviceID)
        #expect(report.deleted.count == 32 && report.bandsWritten.count == 32)
        let names = await household.base.allObjects.keys
        #expect(!names.contains { BandLocation(name: $0)?.device == retired.deviceID })
        #expect(
            names.contains(RetirementLocation(vaultID: H.vault, retired: retired.deviceID, cleaner: b.deviceID).name))

        // A acts on the record: it hands on what it accepted of R before forgetting R.
        let aReport = try await a.sync()
        #expect(aReport.retired == [retired.deviceID])
        try await household.settle([a, b])

        // A device that never read R's bands reaches the same state.
        let late = await household.device(UUID.random(using: &generator))
        try await late.sync()
        try await household.settle([a, b, late])
        let reference = try await H.current(a)
        #expect(reference.count == 6)
        #expect(reference[ids[0]]?.title == "last word from R")
        #expect(try await H.current(b) == reference)
        #expect(try await H.current(late) == reference)

        // A1 serves one of R's old bands again: listed, never fetched, nothing changes.
        await household.base.tamper(oldBand.name, contents: replay)
        for device in [a, b, late] {
            let again = try await device.sync()
            #expect(again.fetched == 0 && again.joined == 0)
            #expect(try await H.current(device) == reference)
        }
    }

    /// The review's PoC2 (finding 1): during the clean-up the person saves a record the rewrite of an own band touches
    /// (here, after a store-only rollback, that band's join must commit). The publish stops on `storeChanged` with
    /// every own band still dirty, and the old confirmation, which only compared listed tokens with the ones from the
    /// bands' earlier writes, let the record be written and all of the retired ID's bands be deleted, though the
    /// retired device's item lived only in the cleaner's store. Now nothing is deleted until each own band was written
    /// by this clean-up, after its join, holding everything the store held then.
    @Test("a clean-up whose own-band rewrite stops deletes nothing, and a later one loses nothing (P7)")
    func cleanUpStopsWhenItsOwnBandsAreNotWritten() async throws {
        let household = await H.make(3)
        let (a, r) = (household.devices[0], household.devices[2])
        try await household.settle()
        var generator = SeededGenerator(seed: 0xC1EA)
        let x = try await H.id(notIn: [0], of: a, using: &generator)
        let y = try await H.id(inBand: 0, of: a, using: &generator)
        try await a.save(Household.login(y, title: "A's own, band 0"))
        try await a.sync()
        try await r.save(Household.login(x, title: "only R and A's store"))
        try await r.sync()
        try await a.pull()
        // A's store loses Y (a rolled-back database file), so joining its own band 0 commits.
        try await a.store.commit(StoreChange(deletions: [RecordKey(recordID: y, kind: .item)]))
        await household.keys.retire(device: r.deviceID)
        let armed = ArmedRecordStore(base: a.store)
        let cleaner = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: armed, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        await armed.arm()
        await #expect(throws: BandSyncError.ownBandsNotConfirmed) { try await cleaner.cleanUp(retired: r.deviceID) }
        #expect(await armed.failed == 1)
        let names = await household.base.allObjects.keys
        #expect(names.filter { BandLocation(name: $0)?.device == r.deviceID }.count == 32)
        #expect(!names.contains { RetirementLocation(name: $0) != nil })

        let report = try await cleaner.cleanUp(retired: r.deviceID)
        #expect(report.deleted.count == 32 && report.bandsWritten.count == 32)
        let late = await household.device(UUID.random(using: &generator))
        try await late.pull()
        #expect(try await late.item(x).title == "only R and A's store")
        #expect(try await late.item(y).title == "A's own, band 0")
    }

    /// The second review's PoC-N1. A and R hold X; R edits it; A's merge of R's version fails for a reason of A's own
    /// (`resultNotSealable`, a legitimate state: F1.4, SEC9), so A keeps R's version aside and expects to fetch R's band
    /// again. R is then revoked, and its bands are fetched no more: R's edit is held by A only in its quarantine. A's
    /// clean-up used to delete all 32 of R's bands; now it refuses and deletes nothing, the report names R, and B, which
    /// joined R's edit before the revocation, cleans R up instead, losing nothing for a device that joins later.
    @Test("a clean-up refuses while the cleaner holds a retired device's version only aside (P7)")
    func cleanUpRefusesWhileTheQuarantineHoldsTheRetiredWork() async throws {
        let household = await H.make(3)
        let (a, b, r) = (household.devices[0], household.devices[1], household.devices[2])
        var generator = SeededGenerator(seed: 0xA11)
        let x = H.randomID(using: &generator)
        try await a.save(H.login(x, title: "A's version"))
        try await household.settle()
        try await r.edit(x) { $0.title = "R's edit" }
        try await r.sync()
        try await b.pull()
        let switchboard = MergeSwitch(failing: [x])
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        #expect(try await engine.sync().recordsRefused.map(\.reason) == [.mergeFailed(x)])

        await household.keys.retire(device: r.deviceID)
        await switchboard.heal()
        await #expect(throws: BandSyncError.retiredBandsNotJoined(r.deviceID)) {
            try await engine.cleanUp(retired: r.deviceID)
        }
        let names = await household.base.allObjects.keys
        #expect(names.filter { BandLocation(name: $0)?.device == r.deviceID }.count == 32)
        #expect(!names.contains { RetirementLocation(name: $0) != nil })
        #expect(try await engine.sync().retiredHeldAside == [r.deviceID])
        #expect(try await a.state().quarantine.contains { $0.carriedBy == r.deviceID && $0.record.key.recordID == x })

        #expect(try await b.engine.cleanUp(retired: r.deviceID).deleted.count == 32)
        try await household.settle([a, b])
        let late = await household.device(H.randomID(using: &generator))
        try await late.sync()
        #expect(try await late.item(x).title == "R's edit")
    }

    /// Review finding N1, the quarantine on its own: an entry carried by the retired device (here written into the state
    /// directly, as a stale entry would be) holds the clean-up back though every band of the ID was accepted at its
    /// listed token, since that version is in no band this device writes.
    @Test("a clean-up refuses while the quarantine holds anything the retired device carried")
    func cleanUpRefusesForAnyQuarantinedEntryOfTheRetiredDevice() async throws {
        let household = await H.make(3)
        let (a, r) = (household.devices[0], household.devices[2])
        var generator = SeededGenerator(seed: 0xA12)
        let x = H.randomID(using: &generator)
        try await r.save(H.login(x, title: "R's"))
        try await household.settle()
        await household.keys.retire(device: r.deviceID)
        var state = try await a.state()
        let row = try await a.keyring.sealItem(H.stampedLogin(x, title: "kept aside", version: 9, device: r.deviceID))
        state.quarantine.insert(
            QuarantinedRecord(record: BandRecord(key: row.key, row: row, erasure: nil), carriedBy: r.deviceID))
        await a.stateStore.tamper(vaultID: H.vault, state)
        await #expect(throws: BandSyncError.retiredBandsNotJoined(r.deviceID)) {
            try await a.engine.cleanUp(retired: r.deviceID)
        }
        #expect(
            await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == r.deviceID }.count == 32)
    }

    /// A band transport that rewrites one name when a retirement record is created: the retired installation, still
    /// running, writing a band between a clean-up's check and its deletions (or A1 moving the token).
    actor ChangingOnCreate: BandTransport {
        let base: InMemoryBandTransport
        let name: String
        init(base: InMemoryBandTransport, name: String) {
            self.base = base
            self.name = name
        }
        func list(prefix: String) async throws -> [BandListingEntry] { await base.list(prefix: prefix) }
        func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
            await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
        }
        func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandChangeToken {
            try await base.put(name, contents: contents, expecting: expecting)
        }
        func delete(_ name: String) async throws { await base.delete(name) }
        func create(_ name: String, contents: [UInt8]) async throws {
            try await base.create(name, contents: contents)
            await base.moveToken(self.name)
        }
    }

    /// Review finding N1: the clean-up deletes only the bands it checked, at the tokens it checked. One that changed
    /// after the check (a revoked installation still writing) is not deleted unread: the clean-up stops, deleting
    /// nothing, and its retirement record stands for a later one.
    @Test("a clean-up deletes nothing if a retired band changed after its check")
    func cleanUpDeletesOnlyWhatItChecked() async throws {
        let household = await H.make(3)
        let (a, r) = (household.devices[0], household.devices[2])
        try await household.settle()
        await household.keys.retire(device: r.deviceID)
        let changing = ChangingOnCreate(
            base: household.base, name: BandLocation(vaultID: H.vault, device: r.deviceID, index: 7).name)
        let cleaner = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: changing,
            keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        await #expect(throws: BandSyncError.retiredBandsNotJoined(r.deviceID)) {
            try await cleaner.cleanUp(retired: r.deviceID)
        }
        #expect(
            await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == r.deviceID }.count == 32)
    }

    /// Review note I2: a clean-up whose own pull meets a save (or the vault locking) has not joined everything it must
    /// carry on. It deletes nothing and throws, as it does when its publish stops, so a caller that checks only for an
    /// error cannot read it as done.
    @Test("a clean-up whose pull meets a save throws and deletes nothing")
    func cleanUpThrowsWhenItsPullStops() async throws {
        let household = await H.make(3)
        let (a, b, r) = (household.devices[0], household.devices[1], household.devices[2])
        try await household.settle()
        var generator = SeededGenerator(seed: 0xC1EB)
        try await b.save(Household.login(UUID.random(using: &generator), title: "B's, joined by the clean-up's pull"))
        try await b.sync()
        await household.keys.retire(device: r.deviceID)
        let armed = ArmedRecordStore(base: a.store)
        let cleaner = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: armed, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        await armed.arm()
        await #expect(throws: BandSyncError.ownBandsNotConfirmed) { try await cleaner.cleanUp(retired: r.deviceID) }
        #expect(await armed.failed == 1)
        let names = await household.base.allObjects.keys
        #expect(names.filter { BandLocation(name: $0)?.device == r.deviceID }.count == 32)
        #expect(!names.contains { RetirementLocation(name: $0) != nil })
        #expect(try await cleaner.cleanUp(retired: r.deviceID).deleted.count == 32)
    }

    /// What the clean-up's confirmation counts as holding what was joined (review findings 1 and N2): the row itself or
    /// a later version, or the record erased since, and every erasure; another version at the same version is not it.
    @Test("a clean-up's bands hold what was joined only if each row is there, as late or erased, with every erasure")
    func holdsWhatWasJoined() {
        let id = UUID(uuid: (1, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1))
        let key = RecordKey(recordID: id, kind: .item)
        func row(_ version: UInt64, envelope: [UInt8] = [1]) -> StoredRecord {
            StoredRecord(
                recordID: id, kind: .item, vaultID: H.vault, keyID: H.vault, version: version,
                deviceID: SyncFixtures.deviceA, envelope: envelope)
        }
        let erasure = Erasure(stamp: RecordStamp(version: 3, device: SyncFixtures.deviceA, deleted: true), summary: [])
        let joined = (rows: [key: row(5)], erasures: [RecordKey]())
        #expect(!BandSyncEngine.holds([:], everything: joined))
        #expect(!BandSyncEngine.holds([key: BandRecord(key: key, row: row(4), erasure: nil)], everything: joined))
        #expect(BandSyncEngine.holds([key: BandRecord(key: key, row: row(5), erasure: nil)], everything: joined))
        #expect(
            !BandSyncEngine.holds(
                [key: BandRecord(key: key, row: row(5, envelope: [2]), erasure: nil)], everything: joined))
        #expect(BandSyncEngine.holds([key: BandRecord(key: key, row: row(9), erasure: nil)], everything: joined))
        #expect(BandSyncEngine.holds([key: BandRecord(key: key, row: nil, erasure: erasure)], everything: joined))
        let erased = (rows: [RecordKey: StoredRecord](), erasures: [key])
        #expect(!BandSyncEngine.holds([key: BandRecord(key: key, row: row(5), erasure: nil)], everything: erased))
        #expect(BandSyncEngine.holds([key: BandRecord(key: key, row: nil, erasure: erasure)], everything: erased))
    }

    @Test("a retirement record is held until this device's registry shows the device revoked, then acted on")
    func recordHeldUntilRevoked() async throws {
        let household = await H.make(3)
        let (a, b, other) = (household.devices[0], household.devices[1], household.devices[2])
        try await household.settle()
        // A record naming a device nobody revoked: a buggy client, or a member planting one (A4).
        let location = RetirementLocation(vaultID: H.vault, retired: other.deviceID, cleaner: a.deviceID)
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let payload = RetirementPayload(
            vaultID: H.vault, retired: other.deviceID, cleaner: a.deviceID, bandCount: 32,
            counters: Array(repeating: 0, count: 32))
        let envelope = try await a.keyring.sealBand(payload.encoded(), context: location.envelopeContext(keyID: keyID))
        let signature = try await a.keyring.signBand(
            BandObject.signedMessage(name: location.name, envelope: envelope), author: a.deviceID)
        try await household.base.create(
            location.name,
            contents: BandObject(bandCount: 32, counter: 0, signature: signature, envelope: envelope).serialized())
        var generator = SeededGenerator(seed: 0x4E1D)
        let id = UUID.random(using: &generator)
        try await other.save(Household.login(id, title: "still writing"))
        try await other.sync()
        let held = try await b.sync()
        #expect(held.retirementsHeld == [other.deviceID] && held.retired.isEmpty)
        #expect(try await b.item(id).title == "still writing")
        // Held, it is not fetched again until the registry changes (review finding 14).
        #expect(try await b.sync().fetched == 0)
        await household.keys.retire(device: other.deviceID)
        let acted = try await b.sync()
        #expect(acted.retired == [other.deviceID])
        #expect(try await b.state().cleanedUp == [other.deviceID])
        #expect(try await b.item(id).title == "still writing")
    }

    /// Review finding 10: a reader meets the retirement record in the same pull as the revocation. The record's
    /// counters are the cleaner's word (a buggy cleaner, equal counters over different copies, or a clean-up that did
    /// not write its bands); the reader hands on every band that brought it something, whatever they say, before it
    /// forgets the retired ID.
    @Test("a retirement record met with the revocation never replaces the hand-on")
    func retirementRecordDoesNotReplaceTheHandOn() async throws {
        let household = await H.make(3)
        let (a, b, r) = (household.devices[0], household.devices[1], household.devices[2])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x10_10)
        let q = UUID.random(using: &generator)
        try await r.save(Household.login(q, title: "from R, read by B only"))
        try await r.sync()
        try await b.pull()
        await household.keys.retire(device: r.deviceID)
        // A record from A, claiming it accepted everything any band of R could hold.
        let location = RetirementLocation(vaultID: H.vault, retired: r.deviceID, cleaner: a.deviceID)
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let payload = RetirementPayload(
            vaultID: H.vault, retired: r.deviceID, cleaner: a.deviceID, bandCount: 32,
            counters: Array(repeating: .max, count: 32))
        let envelope = try await a.keyring.sealBand(payload.encoded(), context: location.envelopeContext(keyID: keyID))
        let signature = try await a.keyring.signBand(
            BandObject.signedMessage(name: location.name, envelope: envelope), author: a.deviceID)
        try await household.base.create(
            location.name,
            contents: BandObject(bandCount: 32, counter: 0, signature: signature, envelope: envelope).serialized())
        let report = try await b.sync()
        #expect(report.retired == [r.deviceID])
        #expect(report.bandsWritten == [try await b.band(of: q)])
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
        #expect(report.bandsWritten == [try await a.band(of: id)])
        // A device joining now reads nothing of the revoked device's, and still has the item, from A's band.
        let late = await household.device(UUID.random(using: &generator))
        let first = try await late.sync()
        #expect(first.fetched == 64)
        #expect(try await late.item(id).title == "from the lost device")
        _ = b
    }

    /// A merger that also carries `scanStatus` records, which it admits without opening: a later version's merger
    /// table, for a device that carries a kind the household's other devices pass over (ADR 0009).
    struct NewerMerger: BandRecordMerger {
        let base: FakeItemMerger
        func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
            try await base.merge(local: local, remote: remote)
        }
        func admit(_ record: StoredRecord) async throws {
            if record.kind == .scanStatus { return }
            try await base.admit(record)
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

    static let newerSchemas: [EnvelopeKind: UInt64] = {
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1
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

    /// Review finding N5 (PoC-N5): an older device passes over a record of an ignorable kind it does not carry, and
    /// its clean-up of the newer device that wrote it deleted the only bands holding it. It keeps such a record byte for
    /// byte, with its carrier, and writes it on in its own bands, so a device of the newer version that joins after the
    /// clean-up still gets it.
    @Test("a clean-up keeps what the cleaner passes over: a later device finds it in the cleaner's bands")
    func cleanUpKeepsPassedOverRecords() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xE55)
        let (r, status) = try await Self.retiredNewerDevice(household: household, a: a, generator: &generator)
        await household.keys.retire(device: r)
        let report = try await a.engine.cleanUp(retired: r)
        #expect(report.deleted.count == 32)
        let (after, afterStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        let first = try await after.pull()
        #expect(first.recordsRefused.isEmpty && first.rejected.isEmpty)
        #expect(await afterStore.record(status.key) == status)
        // A later write of that band keeps it, read back from the band itself, now its carrier.
        let band = try await a.band(of: status.recordID)
        try await a.save(H.login(try await H.id(inBand: band, of: a, using: &generator), title: "beside it"))
        try await a.sync()
        let ownCopy = try await a.state().stash[
            StashKey(recordID: status.recordID, rawKind: status.kind.rawValue, carriedBy: a.deviceID)]
        #expect(ownCopy != nil)
        let (later, laterStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        try await later.pull()
        #expect(await laterStore.record(status.key) == status)
    }

    /// Review finding N5 without a clean-up: the hand-on writes on what the reader passed over of the retired device,
    /// so a device of the newer version joining after the revocation, which never reads the retired bands, gets it.
    @Test("a hand-on carries on what the reader passes over")
    func handOnCarriesPassedOverRecords() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xE56)
        let (r, status) = try await Self.retiredNewerDevice(household: household, a: a, generator: &generator)
        await household.keys.retire(device: r)
        let report = try await a.sync()
        #expect(report.bandsWritten == [try await a.band(of: status.recordID)])
        let (after, afterStore, _) = await Self.newerDevice(H.randomID(using: &generator), household: household)
        try await after.pull()
        #expect(await afterStore.record(status.key) == status)
    }

    /// Review finding N5: a passed-over record the stash had no room for is in no band this device writes, so its
    /// clean-up of the carrier refuses and deletes nothing.
    @Test("a clean-up refuses when the stash had no room for the retired device's records")
    func cleanUpRefusesWhenTheStashWasFull() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumStashedPerDevice = 0
        let narrow = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: InMemoryBandStateStore(),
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
        await household.keys.retire(device: r)
        await #expect(throws: BandSyncError.retiredBandsNotJoined(r)) { try await narrow.cleanUp(retired: r) }
        #expect(await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == r }.count == 32)
    }

    /// Review finding N5: two retired devices carried different versions of one record of a kind this device passes
    /// over. Its own band keeps the first it wrote on, even below the other's version, since it cannot tell whether the
    /// other holds it; the clean-up of the device whose version is not in its bands refuses, deleting nothing (only a
    /// device that carries the kind can join the two).
    @Test("a clean-up refuses when its bands hold another version of a record it passes over")
    func cleanUpRefusesWhenItsBandsHoldAnotherPassedOverVersion() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xE58)
        let recordID = H.randomID(using: &generator)
        var retired: [UUID] = []
        // The second device's version is the higher, so a rule that let the latest version displace what the own band
        // carried would write it, and the second clean-up would go through.
        for version: UInt64 in [1, 2] {
            let r = H.randomID(using: &generator)
            let (engine, store, keyring) = await Self.newerDevice(r, household: household)
            let status = try await keyring.sealRecord(
                [UInt8(version)], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
                version: version)
            try await store.commit(StoreChange(upserts: [status]))
            try await engine.publish()
            retired.append(r)
        }
        try await a.sync()
        await household.keys.retire(device: retired[0])
        try await a.engine.cleanUp(retired: retired[0])
        await household.keys.retire(device: retired[1])
        let kept = try await a.state().stash
        let first = kept[StashKey(recordID: recordID, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: retired[0])]
        let second = kept[
            StashKey(recordID: recordID, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: retired[1])]
        #expect(first != nil && second != nil && first != second)
        await #expect(throws: BandSyncError.retiredBandsNotJoined(retired[1])) {
            try await a.engine.cleanUp(retired: retired[1])
        }
        #expect(
            try await a.state().stash[
                StashKey(recordID: recordID, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: a.deviceID)] == first
        )
        #expect(
            await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == retired[1] }.count == 32)
    }

    /// Exit criterion 6 (docs/adr/0011-state-based-sync.md): with K retired IDs' bands present, a sync's downloads and
    /// verifications do not grow with K, only its listing entries, N for each.
    @Test("a sync's downloads and verifications stay flat as retired IDs' bands pile up", arguments: [0, 10, 50])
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
        #expect(report.listed == 32 * (2 + retiredCount), "\(retiredCount)")
        await counter.resetCounts()
        let quiet = try await reader.sync()
        let quietFetches = await counter.counts.fetches
        #expect(quiet.fetched == 0 && quiet.verified == 0 && quietFetches == 0)

        // A device that never saw the retired IDs pays for the two live devices' bands only.
        let lateCounter = HostileBandTransport(base: household.base)
        let late = await household.device(UUID.random(using: &generator), transport: lateCounter)
        let first = try await late.pull()
        #expect(first.fetched == 64 && first.verified == 64, "\(retiredCount)")
        #expect(try await late.item(id).title == "one edit")
    }
}
