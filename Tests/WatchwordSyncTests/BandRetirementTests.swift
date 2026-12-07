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
        let report = try await a.engine.cleanUp(retired: retired.deviceID)
        #expect(report.deleted.count == 32 && report.bandsWritten.count == 32)
        let names = await household.base.allObjects.keys
        #expect(!names.contains { BandLocation(name: $0)?.device == retired.deviceID })
        #expect(
            names.contains(RetirementLocation(vaultID: H.vault, retired: retired.deviceID, cleaner: a.deviceID).name))

        // B acts on the record: what it accepted beyond the record's counters is written into its own bands at once.
        let bReport = try await b.sync()
        #expect(bReport.retired == [retired.deviceID])
        #expect(bReport.bandsWritten.contains(try await b.band(of: ids[0])))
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

    /// What the clean-up's confirmation counts as holding what was joined (review finding 1): a row at its version or a
    /// later one, or the record erased since, and every erasure.
    @Test("a clean-up's bands hold what was joined only if each row is there, as late or erased, with every erasure")
    func holdsWhatWasJoined() {
        let id = UUID(uuid: (1, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1))
        let key = RecordKey(recordID: id, kind: .item)
        func row(_ version: UInt64) -> StoredRecord {
            StoredRecord(
                recordID: id, kind: .item, vaultID: H.vault, keyID: H.vault, version: version,
                deviceID: SyncFixtures.deviceA, envelope: [1])
        }
        let erasure = Erasure(stamp: RecordStamp(version: 3, device: SyncFixtures.deviceA, deleted: true), summary: [])
        let joined = (rows: [key: UInt64(5)], erasures: [RecordKey]())
        #expect(!BandSyncEngine.holds([:], everything: joined))
        #expect(!BandSyncEngine.holds([key: BandRecord(key: key, row: row(4), erasure: nil)], everything: joined))
        #expect(BandSyncEngine.holds([key: BandRecord(key: key, row: row(5), erasure: nil)], everything: joined))
        #expect(BandSyncEngine.holds([key: BandRecord(key: key, row: row(9), erasure: nil)], everything: joined))
        #expect(BandSyncEngine.holds([key: BandRecord(key: key, row: nil, erasure: erasure)], everything: joined))
        let erased = (rows: [RecordKey: UInt64](), erasures: [key])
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
