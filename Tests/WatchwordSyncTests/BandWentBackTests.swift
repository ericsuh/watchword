import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// Another device's band that lacks what that device itself wrote: the device and its folder were put back to an
/// earlier moment, and this device may be the only one that still holds the work in between
/// (docs/02-architecture.md §7.11, rule 3). A band's counter does not show it: a device put back together with its
/// folder writes past its old counter before anyone looks.
@Suite("Band sync, a band that went back")
struct BandWentBackTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!

    /// The author's store and band state now.
    private struct Backup {
        var rows: [StoredRecord]
        var state: BandSyncState
        var objects: [String: [UInt8]]
    }

    private func backup(_ device: BandTestClient, in house: H) async throws -> Backup {
        Backup(
            rows: await device.store.records(in: H.vault, kind: .item), state: try await device.state(),
            objects: await house.base.allObjects.filter { $0.key.contains(device.deviceID.uuidString) })
    }

    /// Puts the device and its own folder back.
    private func restore(_ backup: Backup, to device: BandTestClient, in house: H) async throws {
        let held = await device.store.records(in: H.vault, kind: .item).map(\.key)
        try await device.store.commit(StoreChange(deletions: held))
        try await device.store.commit(StoreChange(upserts: backup.rows))
        await device.stateStore.tamper(vaultID: H.vault, backup.state)
        for (name, bytes) in backup.objects { await house.base.tamper(name, contents: bytes) }
    }

    enum Lost: CaseIterable, Sendable {
        case item, edit, deletion
        /// Made at once with an edit of the holder's: the holder's row is the merge of both, which the holder wrote
        /// itself, so the row does not name the author.
        case mergedEdit
        /// Made to an item that the author had deleted and a concurrent edit had kept: the older file says the item is
        /// erased, and that deletion never saw the edit.
        case editOfAKeptItem
    }

    /// An author whose work of a while another device joined, and who was then put back with its folder.
    private func wentBack(_ lost: Lost) async throws -> (house: H, holder: BandTestClient, band: Int) {
        let house = await H.make(2)
        let (holder, author) = (house.devices[0], house.devices[1])
        if lost != .item { try await author.save(H.login(Self.id, title: "first")) }
        try await house.settle()
        if lost == .editOfAKeptItem {
            try await author.delete(Self.id)
            try await holder.edit(Self.id) { $0.title = "kept" }
            try await house.settle()
        }
        let saved = try await backup(author, in: house)
        switch lost {
        case .item: try await author.save(H.login(Self.id, title: "second"))
        case .edit, .editOfAKeptItem: try await author.edit(Self.id) { $0.title = "second" }
        case .deletion: try await author.delete(Self.id)
        case .mergedEdit:
            try await holder.edit(Self.id) { $0.archived = true }
            try await holder.sync()
            try await author.edit(Self.id) { $0.title = "second" }
        }
        try await author.publish()
        #expect(try await holder.sync().bandsWritten.isEmpty)
        try await restore(saved, to: author, in: house)
        // Past the old counter before the holder looks: something else of the author's, in the same band.
        var generator = SeededGenerator(seed: 0xB4C)
        let band = try await author.band(of: Self.id)
        for _ in 0..<3 {
            try await author.save(H.login(try await H.id(inBand: band, of: author, using: &generator)))
            try await author.publish()
        }
        return (house, holder, band)
    }

    @Test("what only this device still holds goes out again, once, and everybody has it", arguments: Lost.allCases)
    func putBackWithItsFolder(_ lost: Lost) async throws {
        let (house, holder, band) = try await wentBack(lost)
        #expect(try await holder.sync().bandsWritten == [band])
        #expect(try await holder.sync().bandsWritten.isEmpty)
        let newcomer = try await house.newcomer().items
        #expect(newcomer[Self.id]?.title == (lost == .deletion ? nil : "second"))
        #expect(newcomer.count == (lost == .deletion ? 3 : 4))
        try await house.settle()
        #expect(try await house.devices[1].items()[Self.id]?.title == (lost == .deletion ? nil : "second"))
    }

    @Test("... and when this device dies at any step of noticing", arguments: Lost.allCases)
    func deathAtEveryStep(_ lost: Lost) async throws {
        var accepted = 0
        for step in 1...40 {
            let (house, holder, band) = try await wentBack(lost)
            let gate = BandStepGate()
            await gate.put(.dies, before: step)
            _ = try? await holder.restarted(gate: gate).pull()
            guard await gate.waiting == 0 else { break }
            let state = try await holder.state()
            let name = BandLocation(vaultID: H.vault, device: house.devices[1].deviceID, index: band).name
            if state.accepted[name] == (await house.base.fetch(name, maximumLength: 1 << 20, maximumCopies: 1))?.token {
                accepted += 1
                #expect(state.dirtyBands.contains(band), "accepted without its mark: nothing reads it again")
            }
            await gate.start()
            _ = try await holder.restarted(gate: gate).sync()
            #expect(
                try await house.newcomer().items[Self.id]?.title == (lost == .deletion ? nil : "second"),
                "died before step \(step)")
        }
        #expect(accepted > 0)
    }

    @Test("... and a deletion that another device's later one has taken in")
    func deletionWithinALaterOne() async throws {
        let house = await H.make(3)
        let (holder, author, third) = (house.devices[0], house.devices[1], house.devices[2])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let saved = try await backup(author, in: house)
        // Two deletions at once, each seeing what the other did not, the third device's stamped later.
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.delete(Self.id)
        try await author.publish()
        for n in 0..<3 { try await third.edit(Self.id) { $0.notes = "\(n)" } }
        try await third.delete(Self.id)
        try await third.publish()
        let band = try await author.band(of: Self.id)
        try await holder.sync()
        try await holder.sync()
        try await restore(saved, to: author, in: house)
        #expect(try await holder.sync().bandsWritten == [band])
        let written = try #require(try await house.publishedBand(of: holder, index: band)?.records.first)
        let deletions = ItemErasures(summary: try #require(written.erasure).summary).elements
        #expect(Set(deletions.map(\.device)) == [author.deviceID, third.deviceID])
        #expect(try await holder.sync().bandsWritten.isEmpty)
    }

    @Test("... but a merge of it that is in this device's own band already asks for nothing")
    func mergeAlreadySent() async throws {
        let house = await H.make(2)
        let (holder, author) = (house.devices[0], house.devices[1])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let saved = try await backup(author, in: house)
        try await holder.edit(Self.id) { $0.archived = true }
        try await holder.sync()
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.publish()
        try await holder.sync()
        // An edit of something else in the band takes the merge along.
        var generator = SeededGenerator(seed: 0xB4D)
        let band = try await holder.band(of: Self.id)
        try await holder.save(H.login(try await H.id(inBand: band, of: holder, using: &generator)))
        #expect(try await holder.sync().bandsWritten == [band])
        try await restore(saved, to: author, in: house)
        try await holder.pull()
        #expect(try await holder.state().dirtyBands.isEmpty)
        #expect(try await house.newcomer().items[Self.id]?.title == "second")
    }

    enum Unanswered: CaseIterable, Sendable {
        case locked, storage, notServed, other
    }

    /// The file is accepted in the save that carries the mark, so a question left open must not read as "lacks
    /// nothing": nobody would ask it again.
    @Test(
        "a question about what the band lacks that gets no answer marks, or leaves the band to be read again",
        arguments: Unanswered.allCases)
    func questionUnanswered(_ unanswered: Unanswered) async throws {
        let (house, holder, band) = try await wentBack(.mergedEdit)
        let merger = UnknowingMerger(base: FakeItemMerger(keyring: holder.keyring), unanswered: unanswered)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: holder.deviceID, store: holder.store, stateStore: holder.stateStore,
            transport: house.base, keyring: holder.keyring, merger: merger,
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let name = BandLocation(vaultID: H.vault, device: house.devices[1].deviceID, index: band).name
        let accepted = try await holder.state().accepted[name]
        switch unanswered {
        case .locked:
            #expect(try await engine.pull().locked)
        case .storage:
            await #expect(throws: BandStepGate.Died.self) { try await engine.pull() }
        case .notServed:
            #expect(try await engine.pull().stoppedBy == .notPermitted(H.vault))
        case .other:
            #expect(try await engine.pull().stoppedBy == nil)
        }
        let marks = unanswered == .locked || unanswered == .other
        #expect(try await holder.state().dirtyBands.contains(band) == marks)
        #expect((try await holder.state().accepted[name] != accepted) == marks)
        #expect(try await holder.sync().bandsWritten == [band])
        #expect(try await house.newcomer().items[Self.id]?.title == "second")
    }

    @Test("a band that is merely late costs one upload of one band, and ends")
    func merelyLate() async throws {
        let house = await H.make(2)
        let (holder, author) = (house.devices[0], house.devices[1])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.sync()
        try await holder.sync()
        let band = try await author.band(of: Self.id)
        let name = BandLocation(vaultID: H.vault, device: author.deviceID, index: band).name
        await house.base.rollBack(name)
        #expect(try await holder.sync().bandsWritten == [band])
        #expect(try await holder.sync().bandsWritten.isEmpty)
        // The newer file is back, and nobody writes anything for it.
        await house.base.tamper(name, contents: try #require(await house.base.history(of: name).last))
        #expect(try await holder.sync().bandsWritten.isEmpty)
    }

    @Test("other bytes under the very version this device holds: what only this device holds goes out")
    func sameVersionOtherBytes() async throws {
        let house = await H.make(2)
        let (holder, author) = (house.devices[0], house.devices[1])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let saved = try await backup(author, in: house)
        try await author.edit(Self.id) {
            $0.fields.append(Field(id: H.fieldID(7), kind: .text, label: "A", value: "a"))
        }
        try await author.sync()
        try await holder.sync()
        try await restore(saved, to: author, in: house)
        // The same number for another edit: the version names both.
        try await author.edit(Self.id) {
            $0.fields.append(Field(id: H.fieldID(8), kind: .text, label: "B", value: "b"))
        }
        try await author.publish()
        let held = try #require(await holder.store.record(RecordKey(recordID: Self.id, kind: .item)))
        let written = try #require(await author.store.record(RecordKey(recordID: Self.id, kind: .item)))
        #expect(held.version == written.version && held.envelope != written.envelope)
        #expect(try await holder.sync().bandsWritten == [try await author.band(of: Self.id)])
        #expect(try await holder.sync().bandsWritten.isEmpty)
    }

    @Test("an item its author erased is not one its band lacks")
    func erasedByItsAuthor() async throws {
        let house = await H.make(2)
        let (holder, author) = (house.devices[0], house.devices[1])
        try await author.save(H.login(Self.id))
        try await house.settle()
        try await author.delete(Self.id)
        try await author.sync()
        #expect(try await holder.sync().bandsWritten.isEmpty)
        #expect(try await holder.items().isEmpty)
    }

    /// What was left unread may hold what the copies read lack. It may also be junk, and then nobody reads the work
    /// again: a store can bury an older band under it once the author is gone. Asking costs one upload where the unread
    /// copy did hold it, as here; not asking costs the work.
    @Test("a copy of it that was not read for the number of copies proves nothing: what those read lack is written")
    func aCopyUnread() async throws {
        let house = await H.make(2)
        let (holder, author) = (house.devices[0], house.devices[1])
        try await author.save(H.login(Self.id, title: "first"))
        try await house.settle()
        try await author.edit(Self.id) { $0.title = "second" }
        try await author.sync()
        try await holder.sync()
        let band = try await author.band(of: Self.id)
        let name = BandLocation(vaultID: H.vault, device: author.deviceID, index: band).name
        let newest = try #require(await house.base.allObjects[name])
        // A provider's conflict: the older file beside the newest, and one more than this device reads under a name.
        await house.base.rollBack(name)
        await house.base.plantCopy(name, contents: newest)
        let one = holder.restarted(gate: BandStepGate()) { $0.maximumCopiesPerBand = 1 }
        #expect(try await one.sync().bandsWritten == [band])
        // Once: the band is not read again while neither it nor the limit changes.
        #expect(try await one.sync().bandsWritten.isEmpty)
        // All read: what one lacks, another holds.
        #expect(try await holder.sync().bandsWritten.isEmpty)
    }
}

/// A merger that cannot say what a version has seen, or whose deletions an erasure joins; with nothing `unanswered`, one
/// that says an erasure names nobody.
struct UnknowingMerger: BandRecordMerger {
    let base: FakeItemMerger
    let unanswered: BandWentBackTests.Unanswered?

    private struct Unreadable: Error {}

    private func refusal() -> any Error {
        switch unanswered {
        case .locked: SyncKeyringError.locked
        case .storage: BandStepGate.Died()
        case .notServed: SyncKeyringError.notPermitted(BandHousehold.vault)
        case .other, nil: Unreadable()
        }
    }

    func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 { throw refusal() }

    func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
        try await base.known(of: device, inErasure: summary, kind: kind)
    }

    func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
        guard unanswered != nil else { return [] }
        throw refusal()
    }

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

    func admit(_ record: StoredRecord) async throws { try await base.admit(record) }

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
