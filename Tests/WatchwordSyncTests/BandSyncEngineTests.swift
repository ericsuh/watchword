import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

@Suite("Band sync engine")
struct BandSyncEngineTests {
    typealias H = BandHousehold

    @Test("a device's first publish writes all N bands, empty where it holds nothing, and counters only go up")
    func enrolmentWritesEveryBand() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        var generator = SeededGenerator(seed: 0xE1)
        try await a.save(Household.login(UUID.random(using: &generator), title: "Bank"))
        let report = try await a.sync()
        #expect(report.bandsWritten.sorted() == Array(0..<32))
        let names = await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == a.deviceID }
        #expect(names.count == 32)
        let state = try await a.state()
        #expect(state.enrolled && state.counter == 32 && Set(state.ownCounters).count == 32)
        #expect(try await a.sync().bandsWritten.isEmpty)
    }

    @Test("an edit rewrites only the band its record falls in; merging alone writes nothing")
    func lazyWriting() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x1A2)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id))
        try await household.settle()
        try await a.edit(id) { $0.title = "Bank of Somewhere" }
        let written = try await a.sync()
        #expect(written.bandsWritten == [try await a.band(of: id)])
        let merged = try await b.sync()
        #expect(merged.fetched == 1 && merged.joined == 1 && merged.bandsWritten.isEmpty)
        #expect(try await b.item(id).title == "Bank of Somewhere")
        // Nothing moved since: nothing is fetched again.
        let quiet = try await b.sync()
        #expect(quiet.fetched == 0 && quiet.verified == 0 && quiet.bandsWritten.isEmpty)
    }

    @Test("concurrent edits on two devices converge, with the conflict kept (F7.6)")
    func concurrentEdits() async throws {
        let household = await H.make(3)
        let (a, b, c) = (household.devices[0], household.devices[1], household.devices[2])
        var generator = SeededGenerator(seed: 0xC0C)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id))
        try await household.settle()
        try await a.edit(id) { $0.fields[1].value = "from-a" }
        try await b.edit(id) { $0.fields[1].value = "from-b" }
        try await c.edit(id) { $0.notes = "a note" }
        try await household.settle()
        let reference = try await H.current(a)
        #expect(try await H.current(b) == reference)
        #expect(try await H.current(c) == reference)
        let item = try await a.item(id)
        // One value is shown, the other kept beside it as a conflict.
        let shown = MergeFixtures.password(item.fields.first { $0.id == MergeFixtures.fieldID(2) }!.value)
        let kept = Set(MergeFixtures.conflictValues(item, .field(MergeFixtures.fieldID(2))))
        #expect(kept.union([shown]) == [MergeFixtures.password("from-a"), MergeFixtures.password("from-b")])
        #expect(kept.count == 1)
        #expect(item.notes == "a note")
    }

    /// Review finding 9: "merging alone is no reason to write" (ADR 0011, "Writing (lazy)") is what the upload per
    /// edit and decision 1's cost argument rest on. A and B each publish a concurrent edit without reading the other's;
    /// C, which edited nothing, merges the two into a version of its own and uploads nothing.
    @Test("a device that merges two concurrent edits into a version of its own uploads nothing")
    func mergeResultIsNotUploaded() async throws {
        let household = await H.make(3)
        let (a, b, c) = (household.devices[0], household.devices[1], household.devices[2])
        var generator = SeededGenerator(seed: 0x09)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id))
        try await household.settle()
        try await a.edit(id) { $0.fields[1].value = "from-a" }
        try await b.edit(id) { $0.fields[1].value = "from-b" }
        try await a.publish()
        try await b.publish()
        let report = try await c.sync()
        let key = RecordKey(recordID: id, kind: .item)
        let row = await c.store.record(key)
        #expect(row?.deviceID == c.deviceID, "C did not store a merge result of its own")
        #expect(try await c.state().mergeWritten[key] == row.map(RecordSeal.init))
        #expect(report.bandsWritten.isEmpty && report.uploadedBytes == 0)
        #expect(try await c.sync().bandsWritten.isEmpty)
    }

    @Test("a permanent deletion erases what its author had seen and keeps a concurrent edit, in the trash (F7.6)")
    func deletion() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xDE1)
        let kept = UUID.random(using: &generator)
        let gone = UUID.random(using: &generator)
        try await a.save(Household.login(kept, title: "Kept"))
        try await a.save(Household.login(gone, title: "Gone"))
        try await household.settle()
        try await a.delete(kept)
        try await a.delete(gone)
        try await b.edit(kept) { $0.title = "Edited meanwhile" }
        try await household.settle()
        for device in [a, b] {
            let items = try await device.items()
            #expect(items[gone] == nil)
            #expect(items[kept]?.title == "Edited meanwhile")
            #expect(items[kept]?.trashedAt != nil && items[kept]?.keptAfterDeletion == true)
        }
        #expect(try await H.current(a) == H.current(b))
        #expect(
            try await a.state().erasures.keys.map(\.recordID).sorted { $0.precedes($1) }
                == [kept, gone].sorted { $0.precedes($1) })
        #expect(try await a.state().erasures == b.state().erasures)
    }

    /// Review finding 11: the app stops between a permanent deletion's commit and the save of the band state. The
    /// erasure is recorded before the commit (Z28's order, as the log engine's prepared tombstone), so the deletion is
    /// carried to the other devices rather than lost, which would leave this device diverged for good.
    @Test("a deletion recorded before its commit survives a crash after the commit")
    func erasureRecordedBeforeTheCommit() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xE4A5)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id, title: "to delete"))
        try await household.settle()
        let states = CrashingBandStateStore(base: a.stateStore)
        let store = DeletionWatchingStore(base: a.store, states: states)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: store, stateStore: states, transport: household.base,
            keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let key = RecordKey(recordID: id, kind: .item)
        await #expect(throws: CrashingBandStateStore.Crash.self) { try await engine.erase(key) }
        #expect(await a.store.record(key) == nil)
        try await a.sync()
        try await b.sync()
        #expect(try await b.items()[id] == nil)
        let settled = try await a.state()
        #expect(settled.erasures[key] != nil && settled.pendingErasures.isEmpty)
    }

    /// Review finding 11: a save that lands between a deletion's record and its commit means nothing was deleted, so
    /// the recorded erasure is withdrawn and nothing reaches another device.
    @Test("a deletion whose commit meets a save is withdrawn")
    func erasureWithdrawnOnASave() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xE4A7)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id, title: "kept"))
        try await household.settle()
        let armed = ArmedRecordStore(base: a.store)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: armed, stateStore: a.stateStore, transport: household.base,
            keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        await armed.arm()
        let key = RecordKey(recordID: id, kind: .item)
        await #expect(throws: RecordStoreError.self) { try await engine.erase(key) }
        let state = try await a.state()
        #expect(state.erasures[key] == nil && state.pendingErasures.isEmpty)
        try await household.settle()
        #expect(try await a.item(id).title == "kept")
        #expect(try await b.item(id).title == "kept")
    }

    /// Review note I1, as review finding R7-2 left it: a version refused for a reason of the reader's own is kept
    /// aside, and a later version of the record from the same carrier, joined, does not take it out: the carrier's band
    /// may carry the earlier version beside the later one, unjoined, after its store was rolled back. It stays for the
    /// person, within the carrier's share; the same bytes joined take it out (`releaseNeedsTheSameBytes`).
    @Test("a version kept aside stays in the quarantine when its carrier's later version is joined")
    func supersededQuarantineEntryStays() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x11_01)
        let x = UUID.random(using: &generator)
        try await a.save(Household.login(x, title: "A's version"))
        try await household.settle()
        try await b.edit(x) { $0.title = "B's first edit" }
        try await b.sync()
        let switchboard = MergeSwitch(failing: [x])
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        #expect(try await engine.pull().recordsRefused.map(\.reason) == [.mergeFailed(x)])
        #expect(try await a.state().quarantine.count == 1)
        await switchboard.heal()
        try await b.edit(x) { $0.title = "B's second edit" }
        try await b.sync()
        #expect(try await engine.pull().recordsRefused.isEmpty)
        #expect(try await a.item(x).title == "B's second edit")
        #expect(try await a.state().quarantine.count == 1)
    }

    /// Review finding R8-1: past a carrier's share of the quarantine (`maximumQuarantinedPerDevice`) a version refused
    /// from its bands is not kept here, and once that carrier is revoked it is on no band a reader fetches (the
    /// accepted residual, ADR 0011). The count alone (`quarantineFull`) could not say whose; the report names the
    /// carrier, as the log engine's `quarantineDropped` does (Z38), so that phase 2's screen can.
    @Test("a version the quarantine has no room for is reported with the carrier whose share is full")
    func quarantineFullNamesTheCarrier() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x8E01)
        let x = UUID.random(using: &generator)
        try await b.save(Household.login(x, title: "x first"))
        try await household.settle()
        let switchboard = MergeSwitch(failing: [x])
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumQuarantinedPerDevice = 1
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: configuration)
        try await b.edit(x) { $0.title = "x edit 1" }
        try await b.sync()
        let kept = try await engine.pull()
        #expect(kept.recordsRefused.map(\.reason) == [.mergeFailed(x)])
        #expect(kept.quarantineFull == 0 && kept.quarantineFullCarriers.isEmpty)
        try await b.edit(x) { $0.title = "x edit 2" }
        try await b.sync()
        let full = try await engine.pull()
        #expect(full.recordsRefused.map(\.reason) == [.mergeFailed(x)])
        #expect(full.quarantineFull == 1 && full.quarantineFullCarriers == [b.deviceID])
        #expect(try await engine.currentState().quarantine.count == 1)
    }

    /// Review finding R8-1's honest trigger, as phase 1 leaves it (ADR 0011, accepted: phase 2 joins the quarantine's
    /// entries once it is authenticated). B writes items under a schema version A does not read yet, so A refuses each
    /// version for its bytes (`recordContextMismatch`) and keeps it aside, one entry per version. Once A reads that
    /// schema, the refusal epoch moves, B's band is read again and its current version joins and leaves the quarantine;
    /// the versions it superseded stay, since only the same bytes joined take an entry out (R7-2), and they count
    /// against B's share. Pinned so that the ADR's statement is checked, and so that phase 2's change shows here.
    @Test("a schema skew leaves the superseded versions in the quarantine after the reader upgrades")
    func schemaSkewLeavesSupersededVersions() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x8E02)
        let x = UUID.random(using: &generator)
        try await b.save(Household.login(x, title: "x first"))
        try await household.settle()
        var other = BandTestClient.schemaVersions
        other[.item] = 2...2
        let skewed = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: other))
        for step in 1...4 {
            try await b.edit(x) { $0.title = "x edit \(step)" }
            try await b.sync()
            #expect(try await skewed.pull().recordsRefused.map(\.reason) == [.recordContextMismatch(x)])
        }
        #expect(try await skewed.currentState().quarantine.count == 4)
        try await a.pull()
        #expect(try await a.item(x).title == "x edit 4")
        #expect(try await a.state().quarantine.count == 3)
    }

    /// Review note I4: a permanent deletion of a row at U5's ceiling would be stamped above it, and every reader would
    /// refuse that erasure for good. It is refused here instead, recording nothing and deleting nothing.
    @Test("a deletion that would be stamped above the version ceiling is refused, and nothing is recorded")
    func erasureAboveTheCeilingIsRefused() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        var generator = SeededGenerator(seed: 0xE4A9)
        let id = UUID.random(using: &generator)
        let ceiling = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions).maximumVersion
        let row = try await a.keyring.sealItem(
            H.stampedLogin(id, title: "at the ceiling", version: ceiling, device: a.deviceID))
        try await a.store.commit(StoreChange(upserts: [row]))
        let key = RecordKey(recordID: id, kind: .item)
        await #expect(throws: ItemMergeError.versionOverflow) { try await a.delete(id) }
        #expect(await a.store.record(key) == row)
        let state = try await a.state()
        #expect(state.erasures[key] == nil && state.pendingErasures.isEmpty)
    }

    /// Review finding 11: a deletion recorded and not committed (the app stopped in between) is committed when the
    /// state is next loaded, if the row is still the one it read.
    @Test("a deletion recorded and not committed is committed at the next load")
    func recordedErasureIsApplied() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xE4A6)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id, title: "to delete"))
        try await household.settle()
        let key = RecordKey(recordID: id, kind: .item)
        let row = await a.store.record(key)!
        var state = try await a.state()
        state.pendingErasures[key] = PendingErasure(rowVersion: row.version, previous: nil)
        state.dirtyBands.insert(try await a.band(of: id))
        state.erasures[key] = Erasure(
            stamp: RecordStamp(version: row.version + 1, device: a.deviceID, deleted: true),
            summary: try await FakeItemMerger(keyring: a.keyring).erasureSummary(of: row))
        await a.stateStore.tamper(vaultID: H.vault, state)
        try await a.sync()
        #expect(await a.store.record(key) == nil)
        try await b.sync()
        #expect(try await b.items()[id] == nil)
    }

    @Test("a band below the high-water mark is joined and reported, never dropped (ADR 0011, \"Reading\")")
    func rollbackIsReportedAndJoined() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x80_11)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id))
        try await household.settle()
        try await a.edit(id) { $0.title = "Newer" }
        try await a.sync()
        try await b.sync()
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: id))
        await household.base.rollBack(location.name)
        let report = try await b.pull()
        #expect(report.rollbacks == [location] && report.joined == 1)
        #expect(try await b.item(id).title == "Newer")

        // A stale band can hold what nobody else has (a device restored over itself wrote it): it is joined.
        // Counter 1 is below every band's mark but band 0's, which enrolment wrote at 1.
        let other = try await H.id(notIn: [0], of: a, using: &generator)
        let index = try await a.band(of: other)
        let row = try await a.keyring.sealItem(
            Self.stampedLogin(other, title: "Only in the stale band", version: 1, device: a.deviceID))
        let stale = try await a.signedBand(
            index: index, counter: 1, records: [BandRecord(key: row.key, row: row, erasure: nil)])
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        await household.base.tamper(name, contents: stale)
        let staleReport = try await b.pull()
        #expect(staleReport.rollbacks.map(\.index) == [index])
        #expect(try await b.item(other).title == "Only in the stale band")
    }

    @Test("a band held below what a later band of its device says is reported frozen")
    func frozenBand() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xF402)
        let first = UUID.random(using: &generator)
        var second = UUID.random(using: &generator)
        while try await a.band(of: first) == a.band(of: second) { second = UUID.random(using: &generator) }
        try await a.save(Household.login(first))
        try await a.save(Household.login(second))
        try await a.sync()
        try await b.sync()
        try await a.edit(first) { $0.title = "first, newer" }
        try await a.sync()
        try await a.edit(second) { $0.title = "second, newer" }
        try await a.sync()
        // A1 serves the first record's band as it was, keeping its token, while the second's is current.
        let frozen = BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: first))
        await household.base.rollBack(frozen.name, keepingToken: false)
        let report = try await b.pull()
        #expect(report.frozen == [frozen])
        #expect(try await b.item(second).title == "second, newer")
    }

    @Test("a missing band of an enrolled device is reported, and its author writes it again")
    func missingBand() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        let deleted = BandLocation(vaultID: H.vault, device: a.deviceID, index: 9)
        await household.base.delete(deleted.name)
        #expect(try await b.pull().missing == [deleted])
        let rewritten = try await a.sync()
        #expect(rewritten.missing == [deleted] && rewritten.bandsWritten == [9])
        #expect(try await b.pull().missing.isEmpty)
    }

    /// Review finding 12: the record store alone goes back (A8, or a database restored without its band state), and
    /// the next edit of a record is given the version and device its published version had. Matched on the stamp
    /// alone, it read as published and was never written; matched on the sealing too, it is written, and the devices
    /// converge.
    @Test("an own edit that reuses a published stamp after a store rollback is still written")
    func reusedStampAfterARollback() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x12)
        let id = UUID.random(using: &generator)
        let first = try await a.save(Household.login(id, title: "first"))
        try await a.sync()
        try await b.sync()
        try await a.store.commit(StoreChange(deletions: [RecordKey(recordID: id, kind: .item)]))
        let second = try await a.save(Household.login(id, title: "second"))
        #expect(second.version == first.version)
        let report = try await a.sync()
        #expect(report.bandsWritten == [try await a.band(of: id)])
        try await household.settle()
        #expect(try await H.current(a) == H.current(b))
    }

    /// The review's PoC6 (finding 7): the record store alone goes back (a restored database file) and the band state
    /// does not, so no own token moves and the pull fetches nothing. Only the join in `publish`, before each write,
    /// keeps the rewritten band from losing what its predecessor held (P3).
    @Test("a store rolled back under a kept band state joins its own band before writing it (P3)")
    func storeOnlyRollback() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5707)
        let first = UUID.random(using: &generator)
        let index = try await a.band(of: first)
        let later = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(Household.login(first, title: "before the rollback"))
        try await a.sync()
        try await b.sync()
        try await a.store.commit(StoreChange(deletions: [RecordKey(recordID: first, kind: .item)]))
        try await a.save(Household.login(later, title: "after the rollback"))
        try await a.sync()
        let late = await household.device(UUID.random(using: &generator))
        try await late.pull()
        #expect(try await late.item(first).title == "before the rollback")
        #expect(try await late.item(later).title == "after the rollback")
    }

    /// The second review's PoC-N2. A publishes Y; its record store alone is rolled back and the person saves Y again,
    /// with a different password. The join of A's own band before the write refuses the published Y for a reason of A's
    /// own (the merge fails, `mergeFailed`), and A used to write the band from its store anyway, so the published
    /// version reached no device that joined later. Review round 5 (R5-1) then found that holding the store's version
    /// back instead stalled it. Now the band carries the published version on beside the store's row (ADR 0011,
    /// departure 13), reported as `carriedUnjoined`, without a rewrite at every sync, and every device that joins
    /// later gets both at once. The control arm, with a merger that does not fail, carries both at once too.
    @Test(
        "an own band is never written without a version its join refused for a reason of the reader's own (P3)",
        arguments: [false, true])
    func ownBandCarriesOnWhatItsJoinRefused(_ failing: Bool) async throws {
        let household = await H.make(2)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB22)
        let y = H.randomID(using: &generator)
        let key = RecordKey(recordID: y, kind: .item)
        try await a.save(H.login(y, title: "published before the rollback"))
        try await a.sync()
        let index = try await a.band(of: y)
        try await a.store.commit(StoreChange(deletions: [key]))
        try await a.save(H.login(y, title: "after the rollback", password: "different"))
        let switchboard = MergeSwitch(failing: failing ? [y] : [])
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let report = try await engine.sync()
        #expect(report.bandsWritten == [index])
        #expect(report.recordsRefused.map(\.reason) == (failing ? [.mergeFailed(y)] : []))
        #expect(report.carriedUnjoined == (failing ? [key] : []))
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        let held = String(reflecting: try await late.item(y))
        #expect(held.contains("published before the rollback") && held.contains("after the rollback"))
        guard failing else { return }
        #expect(String(reflecting: try await a.item(y)).contains("after the rollback"))
        // Carried beside the store's row, the refused version is no reason to write the band again while the merge
        // keeps failing.
        #expect(try await engine.sync().bandsWritten.isEmpty)
        await switchboard.heal()
        try await engine.sync()
        let later = await household.device(H.randomID(using: &generator))
        try await later.pull()
        let both = String(reflecting: try await later.item(y))
        #expect(both.contains("published before the rollback") && both.contains("after the rollback"))
        #expect(String(reflecting: try await a.item(y)).contains("published before the rollback"))
    }

    /// Review finding NEW-5 (PoC-NEW5), as review round 5 (R5-1) left it: A's store alone loses X; A stores B's
    /// version, which contains A's published one, and the person edits it. A's merge of its own band's version with
    /// that edit fails, so the band carries its published version on, and the edit is written beside it at once,
    /// never held back (ADR 0011, departure 13). When the merge later succeeds it keeps the local row, which by the
    /// same writer covers the carried version, so nothing is carried any longer, and every device reads the edit.
    @Test("an own edit beside a version its band's join refused is written at once")
    func ownEditWrittenBesideARefusedVersion() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9045)
        let x = H.randomID(using: &generator)
        let key = RecordKey(recordID: x, kind: .item)
        try await a.save(H.login(x, title: "v1"))
        try await household.settle()
        try await a.edit(x) { $0.title = "A's C" }
        try await a.sync()
        try await b.sync()
        try await a.store.commit(StoreChange(deletions: [key]))
        try await b.edit(x) { $0.title = "B on top of C" }
        try await b.sync()
        let switchboard = MergeSwitch(failing: [x])
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        try await engine.pull()
        try await a.edit(x) { $0.title = "A's edit on top of B" }
        let written = try await engine.sync()
        #expect(written.bandsWritten == [try await a.band(of: x)] && written.carriedUnjoined == [key])
        let early = await household.device(H.randomID(using: &generator))
        try await early.pull()
        #expect(try await early.item(x).title == "A's edit on top of B")
        #expect(try await engine.sync().bandsWritten.isEmpty)
        await switchboard.heal()
        #expect(try await engine.sync().carriedUnjoined.isEmpty)
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        #expect(try await late.item(x).title == "A's edit on top of B")
    }

    /// Review finding NEW-5, for a row of another device's: the store holds B's version, which contains A's published
    /// one; the merge of the two fails, so A's band, written for an edit beside it, carries A's version on beside B's
    /// row, which it writes too (R5-1, Info C: a row of another device's is no more held back than an own one). Once
    /// the merge succeeds, the join is what ends the carry (ADR 0011, the invariant): A's version leaves the stash.
    @Test("a row of another device beside a version its band's join refused is written at once")
    func rowOfAnotherDeviceWrittenBesideARefusedVersion() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9049)
        let x = H.randomID(using: &generator)
        let key = RecordKey(recordID: x, kind: .item)
        try await a.save(H.login(x, title: "v1"))
        try await household.settle()
        try await a.edit(x) { $0.title = "A's C" }
        try await a.sync()
        try await b.sync()
        try await a.store.commit(StoreChange(deletions: [key]))
        try await b.edit(x) { $0.title = "B on top of C" }
        try await b.sync()
        let switchboard = MergeSwitch(failing: [x])
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        try await engine.pull()
        let index = try await a.band(of: x)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "beside X"))
        let written = try await engine.sync()
        #expect(written.bandsWritten == [index] && written.carriedUnjoined == [key])
        // A reader that cannot list B's bands finds B's version in A's band.
        let blind = HostileBandTransport(base: household.base)
        await blind.makeUnlistable(prefix: BandLocation.prefix(H.vault, device: b.deviceID))
        let early = await household.device(H.randomID(using: &generator), transport: blind)
        #expect(try await early.pull().listingsDeferred == [b.deviceID])
        #expect(try await early.item(x).title == "B on top of C")
        await switchboard.heal()
        #expect(try await engine.sync().carriedUnjoined.isEmpty)
        #expect(try await a.item(x).title == "B on top of C")
        #expect(try await a.state().stash.isEmpty)
    }

    /// Review finding N2, U5's jump bound: A's own band holds a version far above anything A's store holds now (the
    /// store alone was rolled back to an older file). The join keeps it aside as out of reach, and A used to write the
    /// band without it. Now it is carried on as it was, once it opens, beside the edit that dirtied the band.
    @Test("an own band's version out of reach is carried on into the band's next write")
    func ownBandCarriesOnAVersionOutOfReach() async throws {
        let household = await H.make(2)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB23)
        let far = UUID.random(using: &generator)
        let index = try await a.band(of: far)
        let near = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(Household.login(try await H.id(notIn: [index], of: a, using: &generator), title: "elsewhere"))
        try await a.sync()
        let row = try await a.keyring.sealItem(
            Self.stampedLogin(far, title: "far above", version: 3 << 20, device: a.deviceID))
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        let counter = try await a.state().counter + 1
        await household.base.tamper(
            name,
            contents: try await a.signedBand(
                index: index, counter: counter, records: [BandRecord(key: row.key, row: row, erasure: nil)]))
        await household.wroteItself(a.deviceID, in: a.stateStore)
        try await a.save(Household.login(near, title: "the edit that dirties the band"))
        let report = try await a.sync()
        #expect(report.recordsRefused.contains { $0.reason == .versionOutOfReach(far) })
        #expect(report.bandsWritten.contains(index))
        let late = await household.device(UUID.random(using: &generator))
        try await late.pull()
        #expect(try await late.item(far).title == "far above")
        #expect(try await late.item(near).title == "the edit that dirties the band")
    }

    /// Review finding N2, as review round 5 (R5-1) left it: two copies of an own band (a file provider kept both) hold
    /// two versions of one record at the same version, and this device can join neither with what it holds. The band
    /// used to wait for good, since two versions could not share a slot; a slot now holds several entries, so both are
    /// carried on beside the store's row and the band is written over both copies, reported (`carriedUnjoined`). An
    /// equal-version conflict never stalls the band (ADR 0011, departure 13).
    @Test("an own band whose copies hold two versions it cannot join carries both beside the store's row")
    func ownBandWithTwoRefusedVersionsCarriesBoth() async throws {
        let household = await H.make(2, conflicts: .keepBoth)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB24)
        let y = UUID.random(using: &generator)
        let index = try await a.band(of: y)
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        let first = try await a.keyring.sealItem(
            Self.stampedLogin(y, title: "copy one", version: 7, device: a.deviceID))
        let second = try await a.keyring.sealItem(
            Self.stampedLogin(y, title: "copy two", version: 7, device: a.deviceID))
        let counter = try await a.state().counter
        await household.base.tamper(
            name,
            contents: try await a.signedBand(
                index: index, counter: counter + 1, records: [BandRecord(key: first.key, row: first, erasure: nil)]))
        await household.base.plantCopy(
            name,
            contents: try await a.signedBand(
                index: index, counter: counter + 2, records: [BandRecord(key: second.key, row: second, erasure: nil)]))
        await household.wroteItself(a.deviceID, in: a.stateStore)
        try await a.save(Household.login(y, title: "this device's", password: "other"))
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(
                base: FakeItemMerger(keyring: a.keyring), switchboard: MergeSwitch(failing: [y])),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let report = try await engine.publish()
        #expect(report.bandsWritten.contains(index) && report.ownBandsNotJoined.isEmpty)
        #expect(report.carriedUnjoined == [first.key])
        #expect(await household.base.copies(of: name).isEmpty)
        let late = await household.device(UUID.random(using: &generator))
        try await late.pull()
        let joined = String(reflecting: try await late.item(y))
        // The store's row, stamped by a store that knew nothing of either, is superseded by its own writer's later
        // stamps in the item's join; both copies' values stay.
        #expect(joined.contains("copy one") && joined.contains("copy two"))
    }

    /// Review finding R5-1, "holds" across writers: two copies of an own band hold versions of one record by two other
    /// devices, G's at version 2 and R's at version 1, concurrent edits. The first copy's is joined; this device's
    /// merge of the second with it fails, so the second is carried on beside it. A higher version of another writer was
    /// taken to hold it, so it was dropped from the carry and left the band; now only a join that succeeds here ends a
    /// carry (ADR 0011, the invariant), and a reader that joins the band keeps both edits.
    @Test("a version carried on is never taken to be held by another writer's higher version")
    func carriedVersionNotHeldByAnotherWriter() async throws {
        let household = await H.make(2, conflicts: .keepBoth)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB25)
        let y = UUID.random(using: &generator)
        let index = try await a.band(of: y)
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        let (g, r) = (UUID.random(using: &generator), UUID.random(using: &generator))
        let byG = try await FakeSyncKeyring(deviceID: g, keys: household.keys).sealItem(
            Self.stampedLogin(y, title: "edit by G", version: 2, device: g))
        let byR = try await FakeSyncKeyring(deviceID: r, keys: household.keys).sealItem(
            Self.stampedLogin(y, title: "edit by R", version: 1, device: r))
        let counter = try await a.state().counter
        await household.base.tamper(
            name,
            contents: try await a.signedBand(
                index: index, counter: counter + 1, records: [BandRecord(key: byG.key, row: byG, erasure: nil)]))
        await household.base.plantCopy(
            name,
            contents: try await a.signedBand(
                index: index, counter: counter + 2, records: [BandRecord(key: byR.key, row: byR, erasure: nil)]))
        await household.wroteItself(a.deviceID, in: a.stateStore)
        try await a.save(Household.login(try await H.id(inBand: index, of: a, using: &generator), title: "beside"))
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(
                base: FakeItemMerger(keyring: a.keyring), switchboard: MergeSwitch(failing: [y])),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let report = try await engine.sync()
        #expect(report.bandsWritten.contains(index) && report.carriedUnjoined == [byR.key])
        let late = await household.device(UUID.random(using: &generator))
        try await late.pull()
        let joined = String(reflecting: try await late.item(y))
        #expect(joined.contains("edit by G") && joined.contains("edit by R"))
    }

    /// Review finding R5-4, the other side: a listing error that says the store cannot be used now (unavailable, over
    /// quota, rate-limited, not authenticated, reset) still stops the sync where it stands, as the log engine's does,
    /// rather than being taken for one device's folder.
    @Test("a listing error that stops a sync still stops it")
    func listingErrorThatStopsASync() async throws {
        let household = await H.make(2)
        let b = household.devices[1]
        try await household.settle()
        let hostile = HostileBandTransport(base: household.base)
        let a = BandTestClient(
            deviceID: household.devices[0].deviceID, vaultID: H.vault, keys: household.keys, transport: hostile,
            store: household.devices[0].store, stateStore: household.devices[0].stateStore)
        await hostile.makeUnlistable(prefix: BandLocation.prefix(H.vault, device: b.deviceID), error: .unavailable)
        await #expect(throws: SyncTransportError.unavailable) { try await a.sync() }
    }

    /// Review finding 6: the join before a write is skipped when the fetch of the own band fails or is withheld (A1, or
    /// a provider that lists a file before it can serve it). Writing over the old token then would replace a band this
    /// device did not read, after a store-only rollback losing what it held (P3). The band waits, reported, until a
    /// sync can join it whole.
    @Test(
        "an own band whose fetch fails or is withheld is not written until it can be joined whole (P3)",
        arguments: [false, true])
    func ownBandNotJoinedIsNotWritten(_ withheld: Bool) async throws {
        let household = await H.make(2)
        let b = household.devices[1]
        let view = HostileBandTransport(base: household.base)
        let a = await household.device(SyncFixtures.deviceA, transport: view)
        try await household.settle([a, b])
        var generator = SeededGenerator(seed: withheld ? 0x0B_E6 : 0x0B_E7)
        let first = UUID.random(using: &generator)
        let index = try await a.band(of: first)
        let later = try await H.id(inBand: index, of: a, using: &generator)
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: index)
        try await a.save(Household.login(first, title: "before the rollback"))
        try await a.sync()
        try await a.store.commit(StoreChange(deletions: [RecordKey(recordID: first, kind: .item)]))
        try await a.save(Household.login(later, title: "after the rollback"))
        if withheld {
            await view.withhold([location.name])
        } else {
            await view.makeUnreadable(prefix: location.name)
        }
        let blocked = try await a.sync()
        #expect(!blocked.bandsWritten.contains(index))
        if withheld {
            // Withheld, the band reads as nothing there, so the write names no token, and the store refuses it.
            #expect(blocked.lostCompareAndSwap == 4)
        } else {
            #expect(blocked.ownBandsNotJoined == [location])
        }
        await view.heal()
        let healed = try await a.sync()
        #expect(healed.bandsWritten == [index])
        let late = await household.device(UUID.random(using: &generator))
        try await late.pull()
        #expect(try await late.item(first).title == "before the rollback")
        #expect(try await late.item(later).title == "after the rollback")
    }

    /// The review's PoC4 (finding 5): copies beyond `maximumCopiesPerBand` are counted and never read, so the owner's
    /// `put`, which replaces everything under the name, would delete them unread, here a second installation's genuine
    /// version holding an item nobody else has, hidden behind 16 junk copies (a member on a file provider, A4, can
    /// plant copies and cannot delete them). The owner leaves the band, reported, rather than
    /// write over copies it never read.
    @Test("an own band with copies left unread is never written over them")
    func unreadCopiesAreNotReplaced() async throws {
        let household = await H.make(2, conflicts: .keepBoth)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xC0_17)
        let z = UUID.random(using: &generator)
        let index = try await a.band(of: z)
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: index)
        for n in 0..<16 {
            await household.base.plantCopy(location.name, contents: [0x57, 0x57, 0x42, 0x4F, 1, 0, UInt8(n)])
        }
        let row = try await a.keyring.sealItem(
            BandSyncEngineTests.stampedLogin(z, title: "second installation", version: 40, device: a.deviceID))
        let genuine = try await a.signedBand(
            index: index, counter: 500, records: [BandRecord(key: row.key, row: row, erasure: nil)])
        await household.base.plantCopy(location.name, contents: genuine)
        let mine = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(Household.login(mine, title: "first installation"))
        let report = try await a.sync()
        #expect(!report.bandsWritten.contains(index) && report.ownBandsNotJoined.contains(location))
        #expect(await household.base.copies(of: location.name).contains(genuine))
    }

    /// Review finding N3 rests on this: a device never writes a band over `maximumBandLength`, so a copy above it is
    /// not its own. A join that would pass the limit leaves the band dirty and unwritten, reported (open question 2),
    /// and the last band written stays as it was.
    @Test("a band whose join is over the size limit is not written, and is reported")
    func ownBandOverTheLimitIsNotWritten() async throws {
        let household = await H.make(1)
        let probe = household.devices[0]
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumBandLength = 2048
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: probe.deviceID, store: probe.store, stateStore: probe.stateStore,
            transport: household.base, keyring: probe.keyring, merger: FakeItemMerger(keyring: probe.keyring),
            configuration: configuration)
        #expect(try await engine.sync().bandsWritten.count == 32)
        var generator = SeededGenerator(seed: 0xB16)
        let id = UUID.random(using: &generator)
        let location = BandLocation(vaultID: H.vault, device: probe.deviceID, index: try await probe.band(of: id))
        let before = await household.base.allObjects[location.name]
        var item = Household.login(id, title: "large")
        item.notes = String(repeating: "a long note ", count: 400)
        try await probe.save(item)
        let report = try await engine.sync()
        #expect(report.ownBandsTooLarge == [location] && report.bandsWritten.isEmpty)
        #expect(await household.base.allObjects[location.name] == before)
        #expect(try await engine.currentState().dirtyBands == [location.index])
    }

    /// Review finding R8-3: enrolment counted a band too large as done, so a device none of whose bands could be
    /// written enrolled having written none, and at its next publish read its listing, which holds none of its bands,
    /// as a reset (`resetSuspected`), at every sync after. It reaches this at the default limit only with more than 64
    /// MiB of records in every band; here a limit below an empty band's size stands in. Now it stays unenrolled,
    /// reports every band too large at each sync without throwing, and enrols once a band is written.
    @Test("a device none of whose bands can be written stays unenrolled, and enrols once one is written")
    func enrolsOnlyOnceABandIsWritten() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        let engine = { (limit: Int) in
            H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        }
        let small = engine(700)
        for _ in 0..<2 {
            let report = try await small.sync()
            #expect(report.ownBandsTooLarge.count == 32 && report.bandsWritten.isEmpty)
            #expect(try await !small.currentState().enrolled)
        }
        let roomy = engine(BandFormat.maximumBandLength)
        #expect(try await roomy.sync().bandsWritten.sorted() == Array(0..<32))
        #expect(try await roomy.currentState().enrolled)
        #expect(try await roomy.sync().bandsWritten.isEmpty)
    }

    /// Review 8's note: the writer put whatever its keyring signed into the container. A signature longer than
    /// `BandObject.maximumSignatureLength` made a band every reader, the writer included, refuses
    /// (`signatureTooLong`), and one past 65,535 bytes trapped in the container's length field. The production
    /// signature is far shorter (`DualSignature`, at most 193 bytes), so this is defence in depth: the writer refuses
    /// it as a keyring error before anything is uploaded. A signature of exactly the bound is written (review finding
    /// R9-5: the boundary was not pinned).
    @Test(
        "a keyring's signature too long for a band is refused before any upload, and one at the bound is written",
        arguments: [512, 513, 70_000])
    func overlongSignatureIsRefused(_ length: Int) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        var generator = SeededGenerator(seed: 0x8E06)
        try await a.save(Household.login(UUID.random(using: &generator), title: "Bank"))
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: LongSignatureKeyring(base: a.keyring, length: length),
            merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        guard length > BandObject.maximumSignatureLength else {
            #expect(try await engine.sync().bandsWritten.count == 32)
            let objects = await household.base.allObjects.values
            #expect(objects.count == 32)
            #expect(try objects.allSatisfy { try BandObject.parse($0).signature.count == length })
            return
        }
        await #expect(throws: BandFormatError.signatureTooLong(length)) { try await engine.sync() }
        #expect(await household.base.allObjects.isEmpty)
    }

    enum OwnBandReplay: String, CaseIterable, Sendable {
        case rolledBack, oldCopyBeside, junkCopyBeside
    }

    /// Review finding 16: A1 serves an own band as it was (a rollback, under a moved token), or plants an old genuine
    /// copy or junk beside it. Each used to make the owner rewrite the band, about state ÷ N of upload, at every sync
    /// A1 cared to. A copy beside the band that adds nothing this device must carry on costs it no upload. A rollback
    /// costs one upload and no more: the store then lacks what this device wrote last, which nobody new could read, so
    /// it is written again (docs/02-architecture.md §7.11, rule 7), and the next sync writes nothing.
    @Test(
        "a stale or junk copy beside an own band forces no rewrite, and a rolled-back band is put right once",
        arguments: OwnBandReplay.allCases)
    func ownBandReplayForcesNoRewrite(_ replay: OwnBandReplay) async throws {
        let household = await H.make(2, conflicts: .keepBoth)
        let a = household.devices[0]
        var generator = SeededGenerator(seed: 0x16)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id, title: "v1"))
        try await household.settle()
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: id))
        let old = await household.base.allObjects[location.name]!
        try await a.edit(id) { $0.title = "v2" }
        try await a.sync()
        switch replay {
        case .rolledBack: await household.base.rollBack(location.name)
        case .oldCopyBeside: await household.base.plantCopy(location.name, contents: old)
        case .junkCopyBeside:
            await household.base.plantCopy(location.name, contents: [0x57, 0x57, 0x42, 0x4F, 1, 0, 0])
        }
        let report = try await a.sync()
        #expect(report.fetched == (replay == .rolledBack ? 2 : 1), "once more before it is written over")
        #expect(report.bandsWritten == (replay == .rolledBack ? [location.index] : []), "\(replay)")
        #expect((report.uploadedBytes == 0) == (replay != .rolledBack), "\(replay)")
        #expect(try await a.item(id).title == "v2")
        #expect(try await household.newcomer().items[id]?.title == "v2")
        #expect(try await a.sync().bandsWritten.isEmpty)
    }

    /// Review finding 13: anyone who can create a file can add a band name under a device nobody enrolled. Only the
    /// registry's devices are listed, so such a name is never listed, fetched or reported, and bands are expected only
    /// of a device this reader has accepted a band of (and of itself once enrolled): one junk name does not report 31
    /// missing bands of a device that never existed.
    @Test("a junk band name under an unknown device is never listed, and reports no missing bands")
    func junkNameReportsNothingMissing() async throws {
        let household = await H.make(2)
        let b = household.devices[1]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x13)
        let junk = BandLocation(vaultID: H.vault, device: UUID.random(using: &generator), index: 4)
        await household.base.tamper(junk.name, contents: [1, 2, 3])
        let report = try await b.pull()
        #expect(report.missing.isEmpty)
        #expect(report.rejected.isEmpty && report.fetched == 0 && report.listed == 64)
    }

    /// Review finding 13, under a device the registry does list: A1 can create a name under the prefix of an enrolled
    /// device that has written nothing yet. The name is fetched and refused, and that device is still not expected to
    /// hold all N bands: bands are expected only of a device this reader has accepted a band of.
    @Test("a junk band name under an enrolled device that has written nothing reports no missing bands")
    func junkNameUnderAQuietDevice() async throws {
        let household = await H.make(2)
        let b = household.devices[1]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x14)
        let quiet = await household.device(UUID.random(using: &generator))
        let junk = BandLocation(vaultID: H.vault, device: quiet.deviceID, index: 4)
        await household.base.tamper(junk.name, contents: [1, 2, 3])
        let report = try await b.pull()
        #expect(report.fetched == 1 && report.rejected.map(\.name) == [junk.name])
        #expect(report.missing.isEmpty)
    }

    /// Put back to before it wrote anything, a device does not go on under its ID (docs/02-architecture.md §7.11, rule
    /// 7): what it made since would take numbers that stand for other edits. Under a new one it joins what it wrote
    /// then, like every other device's work, and all of it stands beside what it made since.
    @Test("a device whose store and band state were rolled back stops, and under a new ID holds both")
    func rolledBackDeviceStops() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x9E5)
        let ids = (0..<6).map { _ in UUID.random(using: &generator) }
        for id in ids { try await a.save(Household.login(id, title: "v1")) }
        try await household.settle()
        // Restored from a backup taken before anything was written: empty store, no band state.
        let restored = BandTestClient(
            deviceID: a.deviceID, vaultID: H.vault, keys: household.keys, transport: household.base)
        try await restored.save(Household.login(UUID.random(using: &generator), title: "written after the restore"))
        let objects = await household.base.allObjects
        await #expect(throws: BandSyncError.self) { try await restored.sync() }
        #expect(await household.base.allObjects == objects)
        let renewed = try await household.takeOver(restored, as: UUID.random(using: &generator))
        try await renewed.sync()
        for id in ids { #expect(try await renewed.item(id).title == "v1") }
        try await b.sync()
        #expect(try await b.items().count == 7)
    }

    /// The band changed between the read before the write and the write: a folder that went back just then (A1, or a
    /// provider). Where the store refuses the write, the device reads what is there, one of its own older bands, and
    /// writes again; where it keeps both, its own is beside the older one, which adds nothing. Something another life
    /// of this device ID wrote there is another matter (`BandIdentityTests.twoAtOnce`).
    @Test("a lost compare-and-swap joins what is there and writes again; nothing is lost", arguments: [false, true])
    func ownConflict(_ keepBoth: Bool) async throws {
        let household = await H.make(2, conflicts: keepBoth ? .keepBoth : .refuse)
        let b = household.devices[1]
        let hostile = HostileBandTransport(base: household.base)
        let a = await household.device(SyncFixtures.deviceA, transport: hostile)
        var generator = SeededGenerator(seed: 0xC0_C0)
        let first = UUID.random(using: &generator)
        let index = try await a.band(of: first)
        try await a.save(Household.login(first, title: "older"))
        try await household.settle([a, b])
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        let older = try #require(await household.base.allObjects[name])
        try await a.edit(first) { $0.title = "newer" }
        try await a.sync()

        let second = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(Household.login(second, title: "second"))
        await hostile.raceNextPut(name, with: older)
        let report = try await a.sync()
        #expect(report.lostCompareAndSwap == (keepBoth ? 0 : 1) && report.bandsWritten == [index])
        #expect(try await a.sync().bandsWritten.isEmpty)
        try await b.sync()
        for items in [try await b.items(), try await household.newcomer().items] {
            #expect(items[first]?.title == "newer" && items[second]?.title == "second")
        }
        #expect(try await H.current(a) == H.current(b))
    }

    /// Review finding 15: each band's join is committed alone, so a save that lands during a pull costs the one band
    /// whose join it touched, never the whole pull, and a busy device's first sync of a large vault still finishes.
    @Test("a save during a pull costs only the band its join touched; the rest is joined and not fetched again")
    func commitPerBand() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        let ids = try await H.idsInDistinctBands(6, of: a, seed: 0xC0_15)
        for id in ids { try await a.save(Household.login(id, title: "from A")) }
        try await a.sync()
        let armed = ArmedRecordStore(base: b.store)
        let reader = BandSyncEngine(
            vaultID: H.vault, deviceID: b.deviceID, store: armed, stateStore: b.stateStore,
            transport: household.base, keyring: b.keyring, merger: FakeItemMerger(keyring: b.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        await armed.arm()
        let first = try await reader.pull()
        #expect(first.storeChanged && first.fetched == 6 && first.joined == 5)
        #expect(await b.store.records(in: H.vault, kind: .item).count == 5)
        let second = try await reader.pull()
        #expect(second.fetched == 1 && !second.storeChanged)
        #expect(await b.store.records(in: H.vault, kind: .item).count == 6)
    }

    /// Review finding 2 (the review's PoC1): enrolment writes all N bands at once and the device's registry entry
    /// travels separately, so a new device's bands can be on the transport before the reader's registry lists it.
    /// Only the registry's devices are listed, so such bands are not listed, fetched or refused while the registry
    /// lags, and are fetched and joined once it catches up, though their author has nothing new to write.
    @Test("a band of a device the reader's registry does not list yet is fetched and joined once it catches up")
    func registryLag() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E_61)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id, title: "from A"))
        try await a.sync()
        let gated = GatedBandKeyring(base: b.keyring, untrusted: [a.deviceID])
        let reader = BandSyncEngine(
            vaultID: H.vault, deviceID: UUID.random(using: &generator), store: InMemoryRecordStore(),
            stateStore: InMemoryBandStateStore(), transport: household.base, keyring: gated,
            merger: FakeItemMerger(keyring: b.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let first = try await reader.pull()
        #expect(first.rejected.isEmpty && first.fetched == 32 && first.joined == 32)
        #expect(try await reader.store.record(RecordKey(recordID: id, kind: .item)) == nil)
        // Until the registry moves, the next sync fetches nothing.
        #expect(try await reader.pull().fetched == 0)
        await gated.trust(a.deviceID)
        let caughtUp = try await reader.pull()
        #expect(caughtUp.fetched == 32 && caughtUp.joined == 32 && caughtUp.rejected.isEmpty)
        #expect(try await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review findings 2 and N4, when the registry moves within a sync: a band listed under a device the verification
    /// then does not know is refused as `untrustedAuthor` and remembered under the verification epoch, so it costs no
    /// fetch while the registry stands, and is fetched again and joined once the registry trusts its author.
    @Test("a band whose author the registry did not know at verification is fetched again once it does")
    func untrustedAuthorRememberedUntilTheRegistryMoves() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E_62)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id, title: "from A"))
        try await a.sync()
        let gated = GatedBandKeyring(base: b.keyring, untrusted: [a.deviceID], listsUntrusted: true)
        let reader = BandSyncEngine(
            vaultID: H.vault, deviceID: UUID.random(using: &generator), store: InMemoryRecordStore(),
            stateStore: InMemoryBandStateStore(), transport: household.base, keyring: gated,
            merger: FakeItemMerger(keyring: b.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let first = try await reader.pull()
        #expect(first.rejected.count == 32 && first.joined == 32)
        #expect(first.rejected.allSatisfy { $0.reason == .keyring(.untrustedAuthor(a.deviceID)) })
        #expect(try await reader.pull().fetched == 0)
        await gated.trust(a.deviceID)
        let caughtUp = try await reader.pull()
        #expect(caughtUp.fetched == 32 && caughtUp.joined == 32 && caughtUp.rejected.isEmpty)
        #expect(try await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review finding 2: a band refused for its bytes is not fetched again while its token stands, but is once the
    /// reader's registry or keys change, since what it is checked against changed.
    @Test("a band refused for its bytes is fetched again once the reader's registry or keys change")
    func refusalForgottenWhenTheReaderChanges() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0xE9_0C)
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: 3).name
        var object = try BandObject.parse(await household.base.allObjects[name]!)
        object.signature[0] ^= 1
        await household.base.tamper(name, contents: object.serialized())
        #expect(try await b.pull().rejected == [BandRejection(name: name, reason: .keyring(.authenticationFailed))])
        #expect(try await b.pull().fetched == 0)
        await household.keys.trust(device: UUID.random(using: &generator))
        #expect(try await b.pull().fetched == 1)
        #expect(try await b.pull().fetched == 0)
        await household.keys.addVaultKey(vaultID: H.vault)
        #expect(try await b.pull().fetched == 1)
    }

    static func stampedLogin(_ id: UUID, title: String, version: UInt64, device: UUID) -> Item {
        var item = Household.login(id, title: title)
        item.version = version
        return ItemMerge.stamped(item, previous: nil, revision: Revision(version: version, device: device))
    }

    @Test("a locked device joins nothing and writes nothing, and joins once unlocked")
    func locked() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x10C)
        let id = UUID.random(using: &generator)
        try await a.save(Household.login(id))
        try await a.sync()
        await b.keyring.lock()
        let report = try await b.sync()
        #expect(report.locked && report.joined == 0 && report.bandsWritten.isEmpty)
        await b.keyring.unlock()
        let unlocked = try await b.sync()
        #expect(unlocked.joined == 1)
        #expect(try await b.item(id).title == "Bank")
    }

    @Test("hostile listings (dropped, stale, duplicated, reordered) and withheld bands delay, and lose nothing")
    func hostileListings() async throws {
        let household = await H.make(2)
        let a = household.devices[0]
        let hostile = HostileBandTransport(base: household.base, seed: 3, duplicatesAndReorders: true, dropPercent: 40)
        let b = await household.device(SyncFixtures.deviceB, transport: hostile)
        var generator = SeededGenerator(seed: 0x4057)
        var ids: [UUID] = []
        for round in 0..<6 {
            let id = UUID.random(using: &generator)
            ids.append(id)
            try await a.save(Household.login(id, title: "round \(round)"))
            try await a.sync()
            if round == 2 { try await hostile.freezeListing(prefix: "vault/") }
            if round == 3 {
                await hostile.heal()
                await hostile.withhold([
                    BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: id)).name
                ])
            }
            if round == 4 { await hostile.heal() }
            try await b.sync()
        }
        await hostile.heal()
        try await household.settle([a, b])
        let items = try await b.items()
        for id in ids { #expect(items[id] != nil) }
        #expect(try await H.current(a) == H.current(b))
    }

    /// Every reader refuses such a row, so a band that held it would be this device's own junk, and its other records
    /// would wait with it (§7.11, rule 3).
    @Test("a row above the version ceiling stays here, named, and its band goes out without it")
    func rowAboveTheCeiling() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        var generator = SeededGenerator(seed: 0xCE11)
        let first = try await device.save(H.login(H.randomID(using: &generator)))
        let band = try await device.band(of: first.id)
        var above = H.login(try await H.id(inBand: band, of: device, using: &generator))
        above.version = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions).maximumVersion + 1
        try await device.store.commit(StoreChange(upserts: [try await device.keyring.sealItem(above)]))
        let report = try await device.sync()
        #expect(report.rowsAboveCeiling == [RecordKey(recordID: above.id, kind: .item)])
        #expect(report.bandsWritten.count == 32)
        #expect(try await house.publishedBand(of: device, index: band)?.records.map(\.key.recordID) == [first.id])
        #expect(try await device.sync().bandsWritten.isEmpty)
        #expect(try await device.items()[above.id] != nil)
    }
}

/// A band state store whose next save, once armed, fails: the app stopping before the save.
actor CrashingBandStateStore: BandStateStore {
    struct Crash: Error {}
    let base: InMemoryBandStateStore
    private var armed = false

    init(base: InMemoryBandStateStore) {
        self.base = base
    }

    func arm() {
        armed = true
    }

    func loadBandState(vaultID: UUID, set: BandSet) async throws -> BandSyncState? {
        await base.loadBandState(vaultID: vaultID, set: set)
    }

    func saveBandState(_ state: BandSyncState) async throws {
        if armed {
            armed = false
            throw Crash()
        }
        await base.saveBandState(state)
    }
}

/// A record store that arms a `CrashingBandStateStore` once it has committed a deletion.
actor DeletionWatchingStore: RecordStore {
    let base: InMemoryRecordStore
    let states: CrashingBandStateStore

    init(base: InMemoryRecordStore, states: CrashingBandStateStore) {
        self.base = base
        self.states = states
    }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        try await base.commit(change)
        if !change.deletions.isEmpty || !change.conditionalDeletions.isEmpty { await states.arm() }
    }

    func eraseAll() async throws { await base.eraseAll() }
}

/// `FakeSyncKeyring` whose band signatures are padded to `length` bytes: a keyring that signs longer than a band's
/// container holds (review 8's note).
private struct LongSignatureKeyring: BandKeyring {
    let base: any BandKeyring
    let length: Int

    func bound() async -> any BandKeyring { LongSignatureKeyring(base: await base.bound(), length: length) }

    func currentKeyID(vaultID: UUID) async throws -> UUID { try await base.currentKeyID(vaultID: vaultID) }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        let signature = try await base.signBand(message, author: author)
        return signature + Array(repeating: 0, count: max(0, length - signature.count))
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func trustedAuthors(vaultID: UUID) async throws -> BandTrust { try await base.trustedAuthors(vaultID: vaultID) }
    func verificationEpoch(vaultID: UUID) async throws -> [UInt8] { try await base.verificationEpoch(vaultID: vaultID) }
}
