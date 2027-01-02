import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// One device ID, one life (docs/02-architecture.md §7.11, rule 7): an installation writes under its ID only while
/// every band that ID signed is one its own state says it wrote or was about to write. Otherwise it was put back to an
/// earlier moment, and an edit made there would reuse a number that stands for another edit: whoever holds the other
/// one would take it for the one they know, and drop it with no conflict shown.
@Suite("Band sync, an older copy of this device")
struct BandIdentityTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!
    static let key = RecordKey(recordID: id, kind: .item)
    static let newID = UUID(uuidString: "D0000000-0000-4000-8000-0000000000F1")!

    /// Every title an item still shows: the one in use, and those in conflict with it.
    private static func titles(_ item: Item?) -> Set<String> {
        guard let item else { return [] }
        return Set(
            [item.title]
                + (ItemMerge.conflicts(of: item)[.title] ?? []).compactMap {
                    if case .title(let title) = $0.value { title } else { nil }
                })
    }

    private func ownBand(of device: BandTestClient) async throws -> BandLocation {
        BandLocation(vaultID: H.vault, device: device.deviceID, index: try await device.band(of: Self.id))
    }

    /// Two devices that both hold "first", and the first one's backup from then; it has sent "before" since.
    private func putBackAfterAnEdit(
        transport: (any BandTransport)? = nil
    ) async throws -> (house: H, device: BandTestClient, other: BandTestClient, backup: BandDeviceBackup) {
        let house = await H.make(2)
        let device =
            transport == nil ? house.devices[0] : await house.device(H.deviceIDs[0], transport: transport)
        let other = house.devices[1]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle([device, other])
        let backup = try await device.backup()
        try await device.edit(Self.id) { $0.title = "before" }
        try await device.sync()
        return (house, device, other, backup)
    }

    enum Elsewhere: CaseIterable, Sendable {
        /// Nobody else has read the edit that the backup lacks.
        case unseen
        case seen
        case edited
        case deleted
    }

    @Test(
        "put back, then edited before its first sync: it writes nothing, and under a new ID both edits stand",
        arguments: Elsewhere.allCases, [0, 1, 2])
    func putBack(elsewhere: Elsewhere, edits: Int) async throws {
        let (house, device, other, backup) = try await putBackAfterAnEdit()
        if elsewhere != .unseen {
            try await other.sync()
            switch elsewhere {
            case .edited: try await other.edit(Self.id) { $0.fields[1].value = "theirs" }
            case .deleted: try await other.delete(Self.id)
            case .unseen, .seen: break
            }
            try await other.sync()
        }
        try await device.restore(backup)
        for edit in 0..<edits { try await device.edit(Self.id) { $0.title = "after \(edit)" } }
        let rows = await device.store.records(in: H.vault, kind: .item)
        let objects = await house.base.allObjects

        let location = try await ownBand(of: device)
        await #expect(throws: BandSyncError.olderCopy(location)) { try await device.sync() }
        // With nothing to write, a publish alone reads nothing.
        if edits > 0 {
            await #expect(throws: BandSyncError.olderCopy(location)) { try await device.publish() }
        } else {
            #expect(try await device.publish().bandsWritten.isEmpty)
        }
        #expect(await device.store.records(in: H.vault, kind: .item) == rows)
        #expect(await house.base.allObjects == objects)

        let renewed = try await house.takeOver(device, as: Self.newID)
        try await house.settle([renewed, other])
        var expected: Set<String> = edits == 0 ? ["before"] : ["before", "after \(edits - 1)"]
        if elsewhere == .deleted, edits == 0 { expected = [] }
        let newcomer = try await house.newcomer().items
        for items in [try await renewed.items(), try await other.items(), newcomer] {
            #expect(Self.titles(items[Self.id]) == expected)
            if elsewhere == .deleted, edits > 0 { #expect(items[Self.id]?.trashedAt != nil) }
            if elsewhere == .edited { #expect(items[Self.id]?.fields[1].value == "theirs") }
        }
    }

    @Test("put back, then edited and deleted here: the edit the deletion had not seen stays, in the Trash")
    func putBackAndDeleted() async throws {
        let (house, device, other, backup) = try await putBackAfterAnEdit()
        try await other.sync()
        try await device.restore(backup)
        try await device.edit(Self.id) { $0.title = "after" }
        try await device.delete(Self.id)
        await #expect(throws: BandSyncError.olderCopy(try await ownBand(of: device))) { try await device.sync() }
        let renewed = try await house.takeOver(device, as: Self.newID)
        try await house.settle([renewed, other])
        for client in [renewed, other] {
            let item = try await client.items()[Self.id]
            #expect(Self.titles(item) == ["before"] && item?.trashedAt != nil)
        }
    }

    @Test("a state that was lost, over a store that holds its bands")
    func stateLost() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        await device.stateStore.tamper(vaultID: H.vault, BandSyncState(vaultID: H.vault, bandCount: 32))
        let error = await #expect(throws: BandSyncError.self) { try await device.sync() }
        guard case .olderCopy(let location)? = error else {
            Issue.record("\(String(describing: error))")
            return
        }
        #expect(location.device == device.deviceID)
    }

    @Test("a newer band of its own under a key not held here is recognised without opening it")
    func underAKeyNotHeld() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let backup = try await device.backup()
        let firstKey = try await device.keyring.currentKeyID(vaultID: H.vault)
        await house.keys.addVaultKey(vaultID: H.vault)
        try await device.syncResealing()
        try await device.restore(backup)
        let keyring = OneKeyBandKeyring(base: device.keyring, only: firstKey)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: device.deviceID, store: device.store, stateStore: device.stateStore,
            transport: house.base, keyring: keyring,
            merger: ItemRecordMerger(sealer: keyring, deviceID: device.deviceID),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let error = await #expect(throws: BandSyncError.self) { try await engine.sync() }
        guard case .olderCopy? = error else {
            Issue.record("\(String(describing: error))")
            return
        }
    }

    /// Two copies of one installation (a cloned Mac) that write the same band at once. Where the store takes the first
    /// alone, the second finds it there and stops before it has written anything; where it keeps both, each finds the
    /// other's beside its own at its next sync.
    @Test(
        "two installations under one ID write a band at once: one goes on, and both edits stand",
        arguments: [false, true])
    func twoAtOnce(keepBoth: Bool) async throws {
        let house = await H.make(2, conflicts: keepBoth ? .keepBoth : .refuse)
        let (device, other) = (house.devices[0], house.devices[1])
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let location = try await ownBand(of: device)
        let hostile = HostileBandTransport(base: house.base)
        let clone = BandTestClient(
            deviceID: device.deviceID, vaultID: H.vault, keys: house.keys, transport: hostile)
        try await clone.restore(try await device.backup())

        let before = try #require(await house.base.allObjects[location.name])
        try await device.edit(Self.id) { $0.title = "the original's" }
        try await device.sync()
        let meanwhile = try #require(await house.base.allObjects[location.name])
        // As it was when the clone read it; the original's write lands between that and the clone's own.
        await house.base.tamper(location.name, contents: before)
        try await clone.edit(Self.id) { $0.title = "the clone's" }
        await hostile.raceNextPut(location.name, with: meanwhile)
        if keepBoth { #expect(try await clone.sync().bandsWritten == [location.index]) }
        await #expect(throws: BandSyncError.olderCopy(location)) { try await clone.sync() }

        let renewed = try await house.takeOver(clone, as: Self.newID)
        if keepBoth {
            // The original meets the clone's too, and becomes another device as well.
            await #expect(throws: BandSyncError.olderCopy(location)) { try await device.sync() }
        } else {
            try await device.sync()
        }
        try await house.settle([renewed, other])
        for client in [renewed, other] {
            #expect(Self.titles(try await client.items()[Self.id]) == ["the original's", "the clone's"])
        }
    }

    // MARK: What is this installation's own

    @Test("stopped between an upload and what follows it, nine times running: the same ID, and nothing sent twice")
    func stoppedAfterTheUpload() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await device.save(H.login(Self.id))
        try await house.settle([device])
        let band = try await device.band(of: Self.id)
        for time in 1...9 {
            try await device.edit(Self.id) { $0.title = "\(time)" }
            await hostile.failPuts([.landed])
            await #expect(throws: SyncTransportError.unavailable) { try await device.sync() }
            #expect(try await device.state().tried[band]?.count == 1)
        }
        await hostile.resetCounts()
        #expect(try await device.sync().bandsWritten.isEmpty)
        #expect(await hostile.counts.puts == 0)
        let state = try await device.state()
        #expect(state.tried.isEmpty && state.dirtyBands.isEmpty)
        #expect(try await house.newcomer().items[Self.id]?.title == "9")
    }

    @Test("an older band of its own put in the place of the newer one is joined and written over")
    func olderBandPutBack() async throws {
        let (house, device, _, _) = try await putBackAfterAnEdit()
        let location = try await ownBand(of: device)
        await house.base.rollBack(location.name)
        #expect(try await device.sync().bandsWritten == [location.index])
        #expect(try await house.newcomer().items[Self.id]?.title == "before")
        #expect(try await device.sync().bandsWritten.isEmpty)
    }

    @Test("... and beside the newer one it adds nothing, and costs no upload")
    func olderBandBeside() async throws {
        let (house, device, _, _) = try await putBackAfterAnEdit()
        let location = try await ownBand(of: device)
        let older = try #require(await house.base.history(of: location.name).dropLast().last)
        await house.base.plantCopy(location.name, contents: older)
        #expect(try await device.sync().bandsWritten.isEmpty)
    }

    // MARK: What a store that hides the newer band is met with

    /// The store shows this device its own folder as it was at the backup.
    private func hiddenNewerBand() async throws -> (
        house: H, device: BandTestClient, other: BandTestClient, backup: BandDeviceBackup, hostile: HostileBandTransport
    ) {
        let house = await H.make(2)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        let other = house.devices[1]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle([device, other])
        let backup = try await device.backup()
        try await device.edit(Self.id) { $0.title = "before" }
        try await device.sync()
        try await other.sync()
        try await other.edit(Self.id) { $0.fields[1].value = "theirs" }
        try await other.sync()
        try await device.restore(backup)
        // Listed as absent, this device's own band is not read in a pull.
        await hostile.drop([try await ownBand(of: device).name])
        return (house, device, other, backup, hostile)
    }

    @Test(
        "another device's band that claims an edit this device never sent waits, and both edits stand",
        arguments: [1, 2])
    func claimOfAVersion(edits: Int) async throws {
        let (house, device, other, _, _) = try await hiddenNewerBand()
        for edit in 0..<edits { try await device.edit(Self.id) { $0.title = "after \(edit)" } }
        let row = await device.store.record(Self.key)
        for _ in 0..<2 {
            let report = try await device.pull()
            #expect(report.claimsWaiting == [Self.key])
            #expect(report.recordsRefused.isEmpty && report.quarantineFull == 0)
            #expect(await device.store.record(Self.key) == row)
        }
        // Before it writes, it reads the band it would write over.
        await #expect(throws: BandSyncError.olderCopy(try await ownBand(of: device))) { try await device.publish() }
        let renewed = try await house.takeOver(device, as: Self.newID)
        try await house.settle([renewed, other])
        for client in [renewed, other] {
            let item = try await client.items()[Self.id]
            #expect(Self.titles(item) == ["before", "after \(edits - 1)"])
            #expect(item?.fields[1].value == "theirs")
        }
    }

    @Test("... and so does one met by a deletion this device never sent")
    func claimMeetsADeletion() async throws {
        let (house, device, other, _, _) = try await hiddenNewerBand()
        try await device.edit(Self.id) { $0.title = "after" }
        try await device.delete(Self.id)
        #expect(try await device.pull().claimsWaiting == [Self.key])
        #expect(await device.store.record(Self.key) == nil)
        let renewed = try await house.takeOver(device, as: Self.newID)
        try await house.settle([renewed, other])
        let item = try await renewed.items()[Self.id]
        #expect(Self.titles(item) == ["before"] && item?.trashedAt != nil)
    }

    @Test("... and a deletion that claims to have seen such an edit waits as a version does")
    func claimOfADeletion() async throws {
        let (house, device, other, _, _) = try await hiddenNewerBand()
        try await other.delete(Self.id)
        try await other.sync()
        try await device.edit(Self.id) { $0.title = "after" }
        #expect(try await device.pull().claimsWaiting == [Self.key])
        #expect(try await device.item(Self.id).title == "after")
        let renewed = try await house.takeOver(device, as: Self.newID)
        try await house.settle([renewed, other])
        let item = try await renewed.items()[Self.id]
        #expect(Self.titles(item).contains("after") && item?.trashedAt != nil)
    }

    // MARK: What waits is only what could be lost

    /// `item` as its writer could seal it with a clock that names edit `count` of `device`.
    private func claiming(_ count: UInt64, of device: UUID, in item: Item) -> Item {
        var item = item
        item.version = max(item.version, count)
        item.clock.formUnion(VersionVector([device: count]))
        return item
    }

    /// The other device's row of the item, sealed with a claim of edit 40 of the first device, and published.
    private func forge(_ house: H) async throws {
        let forger = house.devices[1]
        let forged = claiming(40, of: house.devices[0].deviceID, in: try await forger.item(Self.id))
        try await forger.store.commit(StoreChange(upserts: [try await forger.keyring.sealItem(forged)]))
        try await forger.edit(Self.id) { $0.fields[1].value = "forged" }
        try await forger.sync()
    }

    @Test("a claim that is false costs no ID, and waits for one upload of this device's and no longer")
    func falseClaim() async throws {
        let house = await H.make(3)
        let (device, third) = (house.devices[0], house.devices[2])
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await device.edit(Self.id) { $0.title = "mine" }
        try await forge(house)
        try await third.sync()
        try await third.edit(Self.id) { $0.notes = "a third device's" }
        try await third.sync()

        #expect(try await device.sync().claimsWaiting == [Self.key])
        #expect(try await device.sync().claimsWaiting.isEmpty)
        #expect(try await device.item(Self.id).notes == "a third device's")
        try await house.settle()
        for client in house.devices {
            let item = try await client.item(Self.id)
            #expect(Self.titles(item) == ["mine"] && item.notes == "a third device's")
        }
    }

    @Test("nothing of this device's own waits to be sent: a claim holds nothing, now or at any later version")
    func falseClaimOverSentWork() async throws {
        let house = await H.make(3)
        let (device, third) = (house.devices[0], house.devices[2])
        try await device.save(H.login(Self.id, title: "first"))
        try await device.edit(Self.id) { $0.title = "mine" }
        try await house.settle()
        try await forge(house)
        for time in 1...3 {
            try await third.sync()
            try await third.edit(Self.id) { $0.notes = "\(time)" }
            try await third.sync()
            #expect(try await device.sync().claimsWaiting.isEmpty)
            #expect(try await device.item(Self.id).notes == "\(time)")
        }
    }

    @Test("edited here, deleted there, kept, and edited here again: the deleting device takes the edit at once")
    func editedAfterADeletionElsewhere() async throws {
        let house = await H.make(2)
        let (editor, deleter) = (house.devices[0], house.devices[1])
        try await editor.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await editor.edit(Self.id) { $0.title = "second" }
        try await deleter.delete(Self.id)
        try await deleter.sync()
        try await house.settle()
        #expect(try await deleter.item(Self.id).title == "second")
        try await editor.edit(Self.id) { $0.title = "third" }
        try await editor.sync()
        #expect(try await deleter.sync().claimsWaiting.isEmpty)
        #expect(try await deleter.item(Self.id).title == "third")
    }

    // MARK: Sent means settled

    @Test("a band that has not settled counts as not sent, and is not written again")
    func unsettled() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle([device])
        let location = try await ownBand(of: device)
        let before = try await device.state()

        try await device.edit(Self.id) { $0.title = "second" }
        let writes = BandWriteUnsettled(base: hostile)
        let writing = device.restarted(gate: BandStepGate(), transport: writes)
        let report = try await writing.sync()
        #expect(report.bandsWritten == [location.index] && report.ownBandsUnsettled == [location])
        var state = try await device.state()
        #expect(state.published[Self.key] == before.published[Self.key])
        #expect(state.ownFiles[location.index] == before.ownFiles[location.index])
        #expect(state.tried[location.index]?.count == 1 && state.dirtyBands == [location.index])

        await hostile.setUnsettled([location.name])
        try await device.edit(Self.id) { $0.title = "third" }
        await hostile.resetCounts()
        for _ in 0..<2 {
            #expect(try await device.sync().ownBandsUnsettled == [location])
        }
        #expect(await hostile.counts.puts == 0)

        await hostile.setUnsettled([])
        let settled = try await device.sync()
        #expect(settled.bandsWritten == [location.index] && settled.ownBandsUnsettled.isEmpty)
        state = try await device.state()
        #expect(state.tried.isEmpty && state.dirtyBands.isEmpty)
        #expect(try await house.newcomer().items[Self.id]?.title == "third")
    }

    @Test("once it has settled with nothing new to say, it counts as sent without another upload")
    func settledLater() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await device.edit(Self.id) { $0.title = "second" }
        let location = try await ownBand(of: device)
        _ = try await device.restarted(
            gate: BandStepGate(), transport: BandWriteUnsettled(base: house.base)
        ).sync()
        #expect(try await device.state().dirtyBands == [location.index])
        #expect(try await device.sync().bandsWritten.isEmpty)
        let state = try await device.state()
        #expect(state.dirtyBands.isEmpty && state.tried.isEmpty)
        #expect(state.published[Self.key] == (await device.store.record(Self.key)).map(RecordSeal.init))
    }

    // MARK: Eight writes in question

    /// A device whose last eight writes of the item's band all failed, each with a later edit in it.
    private func eightInQuestion(_ outcomes: [HostileBandTransport.FailedPut]) async throws -> (
        house: H, device: BandTestClient, hostile: HostileBandTransport, location: BandLocation
    ) {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await device.save(H.login(Self.id))
        try await house.settle([device])
        for (time, outcome) in outcomes.enumerated() {
            try await device.edit(Self.id) { $0.title = "\(time + 1)" }
            await hostile.failPuts([outcome])
            await #expect(throws: SyncTransportError.unavailable) { try await device.sync() }
        }
        return (house, device, hostile, try await ownBand(of: device))
    }

    @Test("after eight writes whose outcome is not known, no ninth is made: the eighth is put again")
    func noNinth() async throws {
        let (_, device, hostile, location) = try await eightInQuestion(Array(repeating: .dropped, count: 8))
        let signatures = try await device.state().tried[location.index]
        #expect(signatures?.count == 8)
        let counter = try await device.state().counter
        for _ in 0..<3 {
            try await device.edit(Self.id) { $0.title = "later" }
            await hostile.failPuts([.dropped])
            await #expect(throws: SyncTransportError.unavailable) { try await device.sync() }
        }
        #expect(try await device.state().tried[location.index] == signatures)
        #expect(try await device.state().counter == counter)
        let puts = try #require(await hostile.failedPuts[location.name])
        #expect(puts.count == 11 && Set(puts).count == 8 && puts[8...].allSatisfy { $0 == puts[7] })
    }

    @Test("... and once the provider takes it, what came after goes out in the same sync")
    func acceptedAgain() async throws {
        let (house, device, _, location) = try await eightInQuestion(Array(repeating: .dropped, count: 8))
        try await device.edit(Self.id) { $0.title = "later" }
        let report = try await device.sync()
        #expect(report.bandsWritten == [location.index] && report.ownBandsUnresolved.isEmpty)
        #expect(try await house.newcomer().items[Self.id]?.title == "later")
        let state = try await device.state()
        #expect(state.tried.isEmpty && state.heldFiles.isEmpty && state.dirtyBands.isEmpty)
    }

    @Test("... and whichever of the eight the provider shows after all, it is known", arguments: 0..<8)
    func shownAfterAll(which: Int) async throws {
        let (house, device, hostile, location) = try await eightInQuestion(Array(repeating: .dropped, count: 8))
        await house.base.tamper(
            location.name, contents: try #require(await hostile.failedPuts[location.name])[which])
        try await device.edit(Self.id) { $0.title = "later" }
        try await device.sync()
        #expect(try await house.newcomer().items[Self.id]?.title == "later")
        #expect(try await device.state().tried.isEmpty)
        // And one of the others later still: older than what is there.
        await house.base.tamper(
            location.name, contents: try #require(await hostile.failedPuts[location.name])[7 - which])
        #expect(try await device.sync().bandsWritten == [location.index])
        #expect(try await house.newcomer().items[Self.id]?.title == "later")
    }

    @Test("... and the report names the band while it is so")
    func unresolvedIsReported() async throws {
        let (_, device, _, location) = try await eightInQuestion(Array(repeating: .dropped, count: 8))
        try await device.edit(Self.id) { $0.title = "later" }
        let refusing = BandWriteRefusing(base: device.transport)
        let report = try await device.restarted(gate: BandStepGate(), transport: refusing).sync()
        #expect(report.ownBandsUnresolved == [location] && report.bandsWritten.isEmpty)
        #expect(try await device.state().dirtyBands == [location.index])
    }
}

/// A transport that stores what it is given and never calls it settled at once, as a folder another program uploads.
private struct BandWriteUnsettled: BandTransport {
    let base: any BandTransport
    func list(prefix: String) async throws -> [BandListingEntry] { try await base.list(prefix: prefix) }
    func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
        try await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
    }
    func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandWrite {
        var write = try await base.put(name, contents: contents, expecting: expecting)
        write.settled = false
        return write
    }
}

/// A transport that answers every write with "changed since it was last read".
private struct BandWriteRefusing: BandTransport {
    let base: any BandTransport
    func list(prefix: String) async throws -> [BandListingEntry] { try await base.list(prefix: prefix) }
    func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
        try await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
    }
    func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandWrite {
        throw BandTransportError.changedSinceLastRead(name)
    }
}
