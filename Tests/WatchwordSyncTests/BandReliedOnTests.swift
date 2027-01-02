import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// Work that this device holds and has not written, because another file holds it, and that file is none anybody reads
/// any more: its writer does not count, or the file is gone (docs/02-architecture.md §7.11, rule 3). This device's own
/// file then has to hold it.
@Suite("Band sync, a file that was relied on")
struct BandReliedOnTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!
    static let key = RecordKey(recordID: id, kind: .item)
    static let thirdID = UUID(uuidString: "D3000000-0000-4000-8000-000000000003")!
    static let newcomerID = UUID(uuidString: "D5000000-0000-4000-8000-000000000005")!

    enum HandedOn: CaseIterable, Sendable {
        case edit, deletion
        /// The deletion of the device that stopped counting, joined with a later one of a device that counts, which had
        /// not seen what the first had.
        case deletionWithinALaterOne
        /// An edit made at once with one of the holder's: what the holder stores names the holder.
        case mergedEdit
    }

    /// A device that stopped counting before this one enrolled: its work is here only out of the file of a device that
    /// handed it on, which is then put back, with its folder, to before it read it.
    private func handedOn(_ work: HandedOn) async throws -> (
        house: H, holder: BandTestClient, carrier: BandTestClient, band: Int
    ) {
        let house = await H.make(3)
        let (carrier, gone, third) = (house.devices[0], house.devices[1], house.devices[2])
        try await gone.save(H.login(Self.id, title: "first"))
        try await house.settle()
        if work == .deletionWithinALaterOne {
            // The third device's deletion is made before it reads this edit, and stamped later.
            try await gone.edit(Self.id) { $0.title = "second" }
            try await gone.publish()
            try await carrier.sync()
        }
        let backup = try await carrier.backup()
        let folder = await house.base.allObjects.filter { $0.key.contains(carrier.deviceID.uuidString) }
        switch work {
        case .edit, .mergedEdit: try await gone.edit(Self.id) { $0.title = "second" }
        case .deletion, .deletionWithinALaterOne: try await gone.delete(Self.id)
        }
        try await gone.publish()
        try await carrier.sync()
        await house.keys.revoke(device: gone.deviceID)
        let band = try await carrier.band(of: Self.id)
        #expect(try await carrier.sync().bandsWritten.contains(band))

        let holder = await house.device(UUID(uuidString: "D4000000-0000-4000-8000-000000000004")!)
        // Enrolled before it reads that work, so that the read is of one band, and nothing but it marks.
        let current = await house.base.allObjects.filter { $0.key.contains(carrier.deviceID.uuidString) }
        for (name, bytes) in folder { await house.base.tamper(name, contents: bytes) }
        try await holder.sync()
        if work == .mergedEdit {
            // The edit is then merged with one of this device's own that is out already.
            try await holder.edit(Self.id) { $0.archived = true }
            try await holder.sync()
        }
        for (name, bytes) in current { await house.base.tamper(name, contents: bytes) }
        if work == .deletionWithinALaterOne {
            for n in 0..<4 { try await third.edit(Self.id) { $0.notes = "\(n)" } }
            try await third.delete(Self.id)
            try await third.publish()
            // Both deletions are one in the carrier's band, stamped with the third device's.
            var generator = SeededGenerator(seed: 0x8E10)
            try await carrier.save(H.login(try await H.id(inBand: band, of: carrier, using: &generator)))
            try await carrier.sync()
            let record = try await house.publishedBand(of: carrier, index: band)?.records.first { $0.key == Self.key }
            #expect(record?.erasure?.stamp.device == third.deviceID)
        }
        try await holder.sync()
        try await carrier.restore(backup)
        for (name, bytes) in folder { await house.base.tamper(name, contents: bytes) }
        return (house, holder, carrier, band)
    }

    @Test("work that another device handed on is in this device's own band too", arguments: HandedOn.allCases)
    func handedOnByAnother(_ work: HandedOn) async throws {
        let (house, holder, carrier, band) = try await handedOn(work)
        let written = try await house.publishedBand(of: holder, index: band)?.records.first { $0.key == Self.key }
        try await house.settle([carrier, holder])
        let newcomer = try await house.newcomer(Self.newcomerID).items[Self.id]
        switch work {
        case .edit, .mergedEdit:
            #expect(newcomer?.title == "second")
            #expect(try await carrier.items()[Self.id]?.title == "second")
        case .deletion:
            #expect(newcomer == nil)
            #expect(try await carrier.items()[Self.id] == nil)
        case .deletionWithinALaterOne:
            let erasure = try #require(written?.erasure)
            let deleters = Set(ItemErasures(summary: erasure.summary).elements.map(\.device))
            #expect(deleters == [house.devices[1].deviceID, house.devices[2].deviceID])
        }
        let report = try await holder.sync()
        #expect(report.bandsSettled.isEmpty && report.fetched == 0)
    }

    /// A device that stopped counting, and the band of the one that handed its last work on, which this device has yet
    /// to read: nothing but that read marks anything here.
    private func unread(_ work: HandedOn) async throws -> (
        house: H, holder: BandTestClient, carrier: BandTestClient, band: Int
    ) {
        let house = await H.make(3)
        let (gone, carrier, holder) = (house.devices[0], house.devices[1], house.devices[2])
        let third = await house.device(Self.thirdID)
        try await gone.save(H.login(Self.id, title: "first"))
        try await house.settle(house.devices + [third])
        let band = try await gone.band(of: Self.id)
        for title in ["second", "third"] { try await gone.edit(Self.id) { $0.title = title } }
        if work == .edit {
            try await gone.edit(Self.id) { $0.title = "fourth" }
        } else {
            try await gone.delete(Self.id)
        }
        try await gone.publish()
        // Something of the carrier's own beside it, which comes after it in the band, two versions nearer.
        var generator = SeededGenerator(seed: 0x8E13)
        var beside = try await H.id(inBand: band, of: carrier, using: &generator)
        while !Self.id.precedes(beside) { beside = try await H.id(inBand: band, of: carrier, using: &generator) }
        #expect(try await carrier.save(H.login(beside)).version == 2)
        try await carrier.pull()
        await house.keys.revoke(device: gone.deviceID)
        try await holder.sync()
        try await third.pull()
        if work == .deletionWithinALaterOne {
            for n in 0..<4 { try await third.edit(Self.id) { $0.notes = "\(n)" } }
            try await third.delete(Self.id)
            try await third.publish()
        }
        try await carrier.sync()
        #expect(try await holder.state().dirtyBands.isEmpty)
        return (house, holder, carrier, band)
    }

    /// The mark is in the save that accepts the file, as the others of rule 3 are.
    @Test("... and when this device dies at any step of reading it", arguments: [HandedOn.edit, .deletion])
    func deathAtEveryStep(_ work: HandedOn) async throws {
        var deaths = 0
        for step in 1...60 {
            let (house, holder, _, band) = try await unread(work)
            let gate = BandStepGate()
            await gate.put(.dies, before: step)
            _ = try? await holder.restarted(gate: gate).pull()
            guard await gate.waiting == 0 else {
                await gate.end()
                break
            }
            deaths += 1
            await gate.start()
            #expect(try await holder.restarted(gate: gate).sync().bandsWritten == [band], "died before step \(step)")
            let written = try await house.publishedBand(of: holder, index: band)?.records.first { $0.key == Self.key }
            #expect(written?.row?.version == (work == .edit ? 4 : nil))
            #expect((written?.erasure != nil) == (work == .deletion))
            await gate.end()
        }
        #expect(deaths > 3)
    }

    @Test(
        "whose deletions an erasure joins cannot be said: it marks, or the band is read again",
        arguments: BandWentBackTests.Unanswered.allCases)
    func deletersUnanswered(_ unanswered: BandWentBackTests.Unanswered) async throws {
        // Carried by a device that counts, and stamped by one: who else deleted the item is the merger's to say.
        let (_, holder, _, band) = try await unread(.deletionWithinALaterOne)
        let engine = Self.engine(of: holder, unanswered: unanswered)
        switch unanswered {
        case .locked: #expect(try await engine.pull().locked)
        case .storage: await #expect(throws: BandStepGate.Died.self) { try await engine.pull() }
        case .notServed: #expect(try await engine.pull().stoppedBy == .notPermitted(H.vault))
        case .other: #expect(try await engine.pull().stoppedBy == nil)
        }
        #expect(try await holder.state().dirtyBands.contains(band) == [.locked, .other].contains(unanswered))
        #expect(try await holder.sync().bandsWritten == [band])
    }

    private static func engine(of client: BandTestClient, unanswered: BandWentBackTests.Unanswered?) -> BandSyncEngine {
        BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
            transport: client.transport, keyring: client.keyring,
            merger: UnknowingMerger(base: FakeItemMerger(keyring: client.keyring), unanswered: unanswered),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
    }

    @Test("an erasure that names nobody is its stamp's device's")
    func erasureNamingNobody() async throws {
        let (_, holder, _, band) = try await unread(.deletion)
        try await Self.engine(of: holder, unanswered: nil).pull()
        #expect(try await holder.state().dirtyBands == [band])
    }

    @Test(
        "a version or deletion out of reach until the rest of its band is joined is handed on too",
        arguments: [HandedOn.edit, .deletion])
    func outOfReachAtFirst(_ work: HandedOn) async throws {
        // Three versions ahead of anything here, in a pull that reaches two.
        let (_, holder, _, band) = try await unread(work)
        let engine = holder.restarted(gate: BandStepGate()) { $0.maximumVersionJump = 2 }
        let report = try await engine.pull()
        #expect(report.recordsRefused.isEmpty)
        #expect(try await holder.items()[Self.id]?.title == (work == .edit ? "fourth" : nil))
        #expect(try await holder.state().dirtyBands == [band])
    }

    @Test("what a device that counts wrote is left to its own band, whoever carries it")
    func writerThatCounts() async throws {
        let house = await H.make(3)
        let (author, carrier, holder) = (house.devices[0], house.devices[1], house.devices[2])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.sync()
        try await carrier.sync()
        var generator = SeededGenerator(seed: 0x8E11)
        let band = try await author.band(of: Self.id)
        try await carrier.save(H.login(try await H.id(inBand: band, of: carrier, using: &generator)))
        try await carrier.sync()
        #expect(try await holder.sync().bandsSettled.isEmpty)
        // Nor again for a deletion this device has read from its author's band.
        try await author.delete(Self.id)
        try await author.sync()
        try await carrier.sync()
        try await carrier.save(H.login(try await H.id(inBand: band, of: carrier, using: &generator)))
        try await carrier.sync()
        #expect(try await holder.sync().bandsSettled.isEmpty)
    }

    @Test("what this device has in its own band already costs nothing when it is handed on again")
    func handedOnAgain() async throws {
        let house = await H.make(3)
        let (gone, carrier, holder) = (house.devices[0], house.devices[1], house.devices[2])
        var generator = SeededGenerator(seed: 0x8E12)
        let band = try await gone.band(of: Self.id)
        let deleted = try await H.id(inBand: band, of: gone, using: &generator)
        try await gone.save(H.login(Self.id, title: "first"))
        try await gone.save(H.login(deleted))
        try await house.settle()
        try await gone.delete(deleted)
        try await house.settle()
        await house.keys.revoke(device: gone.deviceID)
        try await house.settle([carrier, holder])
        for _ in 0..<2 {
            try await carrier.save(H.login(try await H.id(inBand: band, of: carrier, using: &generator)))
            try await carrier.sync()
            let report = try await holder.sync()
            #expect(report.bandsSettled.isEmpty && report.fetched == 1)
        }
    }

    enum Gone: CaseIterable, Sendable {
        case deleted
        /// Nothing under the name that the device signed.
        case overwritten
        /// ... and nothing that anything here can read: a band over the limit.
        case oversized
        /// ... with more copies of it than a reader takes.
        case buried
    }

    private static let oversized = [UInt8](repeating: 0, count: BandFormat.maximumBandLength + 1)

    private func take(_ name: String, _ gone: Gone, in house: H) async {
        switch gone {
        case .deleted: await house.base.delete(name)
        case .overwritten: await house.base.tamper(name, contents: [1, 2, 3])
        case .oversized: await house.base.tamper(name, contents: Self.oversized)
        case .buried:
            await house.base.tamper(name, contents: [1, 2, 3])
            for n in 0..<BandSyncConfiguration(schemaVersions: [:]).maximumCopiesPerBand {
                await house.base.plantCopy(name, contents: [1, 2, 3, UInt8(n)])
            }
        }
    }

    @Test(
        "a band of a device that never comes back is gone: what it held goes out from here, once",
        arguments: Gone.allCases)
    func authorNeverComesBack(_ gone: Gone) async throws {
        let house = await H.make(2)
        let (author, holder) = (house.devices[0], house.devices[1])
        try await author.save(H.login(Self.id, title: "first"))
        try await author.sync()
        try await holder.sync()
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.sync()
        try await holder.sync()
        let band = try await author.band(of: Self.id)
        let location = BandLocation(vaultID: H.vault, device: author.deviceID, index: band)
        await take(location.name, gone, in: house)
        #expect(try await holder.sync().bandsWritten == [band])
        // Once, however long it stays away, and it stays reported while it is missing.
        for _ in 0..<2 {
            let report = try await holder.sync()
            #expect(report.bandsSettled.isEmpty && report.fetched == 0)
            #expect(report.missing == (gone == .deleted ? [location] : []))
        }
        #expect(try await house.newcomer().items[Self.id]?.title == "second")
        // The author puts it back, once nothing there is left unread, and it can go again.
        if gone == .buried { await house.base.delete(location.name) }
        try await author.sync()
        try await author.edit(Self.id) { $0.title = "third" }
        try await author.sync()
        try await holder.sync()
        await take(location.name, gone, in: house)
        #expect(try await holder.sync().bandsWritten == [band])
        #expect(try await house.newcomer().items[Self.id]?.title == "third")
    }

    @Test("while a device's band is gone, what it wrote is not left to it")
    func handedOnWhileGone() async throws {
        let house = await H.make(3)
        let (author, carrier, holder) = (house.devices[0], house.devices[1], house.devices[2])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.sync()
        let band = try await author.band(of: Self.id)
        let name = BandLocation(vaultID: H.vault, device: author.deviceID, index: band).name
        // The carrier reads the edit before the band goes, this device only the carrier's band after it.
        try await carrier.pull()
        await house.base.delete(name)
        try await holder.sync()
        let (backup, folder) = (
            try await carrier.backup(),
            await house.base.allObjects.filter { $0.key.contains(carrier.deviceID.uuidString) }
        )
        #expect(try await carrier.sync().bandsWritten == [band])
        #expect(try await holder.sync().bandsWritten == [band])
        try await carrier.restore(backup)
        for (name, bytes) in folder { await house.base.tamper(name, contents: bytes) }
        #expect(try await house.newcomer(Self.newcomerID).items[Self.id]?.title == "second")
    }

    /// The writer is new, and its band goes for good before this device has looked at it once: nothing of it is gone as
    /// far as this device knows, and nothing of it was ever here.
    @Test("work of a device whose own band this one never read is in this device's band too", arguments: [true, false])
    func writerNeverRead(_ deletes: Bool) async throws {
        let house = await H.make(2)
        let (holder, carrier) = (house.devices[0], house.devices[1])
        try await holder.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let (backup, folder) = (
            try await carrier.backup(),
            await house.base.allObjects.filter { $0.key.contains(carrier.deviceID.uuidString) }
        )
        let writer = await house.device(Self.thirdID)
        try await writer.pull()
        if deletes {
            try await writer.delete(Self.id)
        } else {
            try await writer.edit(Self.id) { $0.title = "second" }
        }
        try await writer.publish()
        try await carrier.pull()
        for name in await house.base.allObjects.keys where name.contains(writer.deviceID.uuidString) {
            await house.base.delete(name)
        }
        // The carrier notices that the band is gone, and offers what was in it.
        let band = try await carrier.band(of: Self.id)
        #expect(try await carrier.sync().bandsWritten.contains(band))
        #expect(try await holder.sync().bandsWritten == [band])
        #expect(try await holder.sync().bandsSettled.isEmpty)
        try await carrier.restore(backup)
        for name in await house.base.allObjects.keys where name.contains(carrier.deviceID.uuidString) {
            await house.base.delete(name)
        }
        for (name, bytes) in folder { await house.base.tamper(name, contents: bytes) }
        #expect(try await house.newcomer(Self.newcomerID).items[Self.id]?.title == (deletes ? nil : "second"))
    }

    /// What was read in a store that was then lost says nothing of the next one (`BandSyncEngine.startAgain`).
    @Test("a band read in the store that was lost, and not in the one there is now, is not relied on")
    func readInTheStoreBefore() async throws {
        let house = await H.make(3)
        let (author, carrier, holder) = (house.devices[0], house.devices[1], house.devices[2])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.publish()
        try await carrier.pull()
        for name in await house.base.allObjects.keys { await house.base.delete(name) }
        try await holder.activeEngine.startAgain()
        try await holder.sync()
        try await carrier.activeEngine.startAgain()
        try await carrier.sync()
        #expect(try await holder.sync().bandsWritten == [try await holder.band(of: Self.id)])
    }

    /// Every way a read of an own band can find nothing of this device's in it. One with more junk than a reader takes
    /// may hold the genuine copy further on, so it is not written over: it stays marked, and is named at every sync.
    @Test(
        "an own band with nothing genuine in it is written again, once, whatever is there instead",
        arguments: [Gone.overwritten, .oversized, .buried])
    func ownBandReplaced(_ gone: Gone) async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await device.sync()
        let band = try await device.band(of: Self.id)
        let location = BandLocation(vaultID: H.vault, device: device.deviceID, index: band)
        await take(location.name, gone, in: house)
        if gone == .buried {
            for _ in 0..<2 {
                let report = try await device.sync()
                #expect(report.bandsSettled.isEmpty && report.ownBandsNotJoined == [location])
                #expect(try await device.state().dirtyBands == [band])
            }
            await house.base.delete(location.name)
            await house.base.tamper(location.name, contents: [1, 2, 3])
        }
        #expect(try await device.sync().bandsWritten == [band])
        #expect(try await device.sync().bandsSettled.isEmpty)
        #expect(try await house.newcomer().items[Self.id]?.title == "first")
    }

    @Test("an own band with nothing genuine in it is written again, once, and junk beside a genuine one asks for none")
    func ownBandOverwritten() async throws {
        let house = await H.make(2)
        let (device, other) = (house.devices[0], house.devices[1])
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let band = try await device.band(of: Self.id)
        let name = BandLocation(vaultID: H.vault, device: device.deviceID, index: band).name
        await house.base.plantCopy(name, contents: [1, 2, 3])
        await house.base.plantCopy(name, contents: Self.oversized)
        #expect(try await device.sync().bandsSettled.isEmpty)
        await house.base.tamper(name, contents: [1, 2, 3])
        #expect(try await device.sync().bandsWritten == [band])
        #expect(try await device.sync().bandsSettled.isEmpty)
        #expect(try await other.sync().rejected.isEmpty)
        #expect(try await house.newcomer().items[Self.id]?.title == "first")
    }

    @Test("a band that could not be read, or only by a later version, is not one that is gone")
    func unreadIsNotGone() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let author = house.devices[0]
        let holder = await house.device(H.deviceIDs[1], transport: hostile)
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle([author, holder])
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.sync()
        let prefix = BandLocation.prefix(H.vault, device: author.deviceID)
        await hostile.makeUnreadable(prefix: prefix)
        #expect(try await holder.sync().bandsSettled.isEmpty)
        await hostile.heal()
        await hostile.makeUnlistable(prefix: prefix)
        #expect(try await holder.sync().bandsSettled.isEmpty)
        await hostile.heal()
    }

    @Test("junk under the name of a band never read here is no band that is gone")
    func neverReadIsNotGone() async throws {
        let house = await H.make(2)
        let (silent, holder) = (house.devices[0], house.devices[1])
        try await holder.save(H.login(Self.id, title: "first"))
        try await holder.sync()
        for index in 0..<4 {
            await house.base.tamper(
                BandLocation(vaultID: H.vault, device: silent.deviceID, index: index).name, contents: [1, 2, 3])
        }
        let report = try await holder.sync()
        #expect(report.rejected.count == 4 && report.bandsSettled.isEmpty)
    }

    /// The carrier still has the version the other replaced, and offers it: the newer one is in its writer's band.
    @Test("an older version of a lost device's costs nothing where a device that counts has written over it")
    func writtenOverByAnother() async throws {
        let house = await H.make(3)
        let (gone, carrier, holder) = (house.devices[0], house.devices[1], house.devices[2])
        let editor = await house.device(Self.thirdID)
        try await gone.save(H.login(Self.id, title: "first"))
        try await house.settle(house.devices + [editor])
        try await gone.edit(Self.id) { $0.title = "second" }
        try await gone.sync()
        try await carrier.pull()
        try await editor.pull()
        await house.keys.revoke(device: gone.deviceID)
        // Every band goes out for the revocation now, before the newer version is here.
        try await holder.sync()
        try await editor.edit(Self.id) { $0.title = "third" }
        try await editor.sync()
        try await holder.sync()
        #expect(try await carrier.publish().bandsWritten.contains(try await gone.band(of: Self.id)))
        let report = try await holder.sync()
        #expect(report.fetched >= 1 && report.bandsSettled.isEmpty)
        #expect(try await holder.item(Self.id).title == "third")
    }
}
