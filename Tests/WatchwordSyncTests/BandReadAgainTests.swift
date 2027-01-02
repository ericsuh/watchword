import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// What a sync leaves for the next one is met by the next one (docs/02-architecture.md §7.11, "What is read again"): a
/// band that must be read again is not held for anything else, an own band that cannot be written holds up no other,
/// and enrolment ends only with every band on the store.
@Suite("Band sync, what the next sync must do again")
struct BandReadAgainTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!
    static let key = RecordKey(recordID: id, kind: .item)

    /// Entries of a kind nobody carries, in band `index`, as `writer` would pass them on.
    private func unknown(_ count: Int, inBand index: Int, by writer: BandTestClient) async throws -> [OpaqueBandRecord]
    {
        var generator = SeededGenerator(seed: 0xA6A1)
        var entries: [OpaqueBandRecord] = []
        for n in 0..<count {
            let id = try await H.id(inBand: index, of: writer, using: &generator)
            let row = try await H.status([UInt8(n)], id, version: 1, by: writer)
            let opaque = OpaqueBandRecord(BandRecord(key: row.key, row: row, erasure: nil))
            entries.append(OpaqueBandRecord(recordID: id, rawKind: 77, entry: opaque.entry, version: opaque.version))
        }
        return entries
    }

    private func bandOfTheItem(_ client: BandTestClient) async throws -> BandLocation {
        BandLocation(vaultID: H.vault, device: client.deviceID, index: try await client.band(of: Self.id))
    }

    /// The other device's band holds its edit of an item, sealed with a claim of an edit of this device's that this
    /// device has not sent, and `unknown` entries of a kind nobody carries.
    private func claimedBeside(unknown count: Int) async throws -> (
        house: H, device: BandTestClient, location: BandLocation
    ) {
        let house = await H.make(2)
        let (device, other) = (house.devices[0], house.devices[1])
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        var claiming = try await other.item(Self.id)
        claiming.version = 40
        claiming.clock.formUnion(VersionVector([device.deviceID: 40]))
        try await other.store.commit(StoreChange(upserts: [try await other.keyring.sealItem(claiming)]))
        try await other.edit(Self.id) { $0.fields[1].value = "theirs" }
        let row = try #require(await other.store.record(Self.key))
        let location = try await bandOfTheItem(other)
        await house.base.tamper(
            location.name,
            contents: try await other.signedBand(
                index: location.index, counter: try await other.state().counter + 1,
                records: [BandRecord(key: Self.key, row: row, erasure: nil)],
                passedOver: try await unknown(count, inBand: location.index, by: other)))
        try await device.edit(Self.id) { $0.title = "mine" }
        return (house, device, location)
    }

    @Test("an entry that waits for this device's edit joins after one upload, though the stash has no room for others")
    func claimBesideAFullShare() async throws {
        let (_, device, location) = try await claimedBeside(unknown: 2)
        let engine = device.restarted(gate: BandStepGate()) { $0.maximumStashedPerDevice = 1 }
        let first = try await engine.sync()
        #expect(first.claimsWaiting == [Self.key] && first.stashFull == 1)
        #expect(try await device.state().stashFullHeld.isEmpty)
        let second = try await engine.sync()
        #expect(second.claimsWaiting.isEmpty && second.stashFull == 1)
        #expect(try await device.item(Self.id).fields[1].value == "theirs")
        #expect(try await device.item(Self.id).title == "mine")
        // Nothing but room is missing now: held for it, and a quiet sync fetches nothing.
        #expect(try await device.state().stashFullHeld.keys.sorted() == [location.name])
        let quiet = try await engine.sync()
        #expect(quiet.fetched == 0 && quiet.stashFullWaiting == [location.name])
    }

    @Test("a band held for room that must be read again for another reason is read again, room or not")
    func deferredWhileHeld() async throws {
        let house = await H.make(2)
        let (device, other) = (house.devices[0], house.devices[1])
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let location = try await bandOfTheItem(other)
        let entries = try await unknown(2, inBand: location.index, by: other)
        try await other.edit(Self.id) { $0.title = "second" }
        let row = try #require(await other.store.record(Self.key))
        await house.base.tamper(
            location.name,
            contents: try await other.signedBand(
                index: location.index, counter: 900, records: [BandRecord(key: Self.key, row: row, erasure: nil)],
                passedOver: entries))
        let keyring = WithheldKeyring(base: device.keyring)
        let engine = device.restarted(gate: BandStepGate(), keyring: keyring) { $0.maximumStashedPerDevice = 1 }
        try await engine.sync()
        #expect(try await device.state().stashFullHeld.keys.sorted() == [location.name])
        // More room, and the key is gone for a moment: the band is fetched, and cannot be opened.
        let roomier = device.restarted(gate: BandStepGate(), keyring: keyring) { $0.maximumStashedPerDevice = 2 }
        await keyring.withhold(true)
        #expect(try await roomier.pull().deferred == [location.name])
        #expect(try await device.state().stashFullHeld.isEmpty)
        await keyring.withhold(false)
        let again = try await roomier.pull()
        #expect(again.fetched == 1 && again.stashFull == 0)
    }

    /// What cannot be read for now may be its device's word, so it is no sign that the band is gone (rule 3).
    @Test("a band that cannot be opened for now is not gone, whoever's it is", arguments: [true, false])
    func deferredIsNotGone(_ own: Bool) async throws {
        let house = await H.make(2)
        let (device, other) = (house.devices[0], house.devices[1])
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let location = try await bandOfTheItem(own ? device : other)
        // The same file, put there again, so that it is fetched.
        let contents = try #require(await house.base.allObjects[location.name])
        await house.base.tamper(location.name, contents: contents)
        let keyring = WithheldKeyring(base: device.keyring)
        await keyring.withhold(true)
        #expect(try await device.restarted(gate: BandStepGate(), keyring: keyring).pull().deferred == [location.name])
        let state = try await device.state()
        #expect(state.dirtyBands.isEmpty && state.gone.isEmpty)
    }

    /// The store may be showing what was there before this device's own, or what comes before it (rule 7).
    @Test("junk in an own band that has not settled asks for nothing until it has")
    func unsettledJunk() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle([device])
        let location = try await bandOfTheItem(device)
        await house.base.tamper(location.name, contents: [1, 2, 3])
        await hostile.setUnsettled([location.name])
        #expect(try await device.sync().ownBandsUnsettled == [location])
        #expect(try await device.state().dirtyBands.isEmpty)
        await hostile.setUnsettled([])
        #expect(try await device.sync().bandsWritten == [location.index])
    }

    @Test("an own band that has not settled is read again, though the stash has no room for what it passes over")
    func unsettledOwnBandBesideAFullShare() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle([device])
        let location = try await bandOfTheItem(device)
        let row = try #require(await device.store.record(Self.key))
        // A band of this installation's own, from a version of the app that handed on more than this one keeps.
        await house.base.tamper(
            location.name,
            contents: try await device.signedBand(
                index: location.index, counter: try await device.state().counter + 1,
                records: [BandRecord(key: Self.key, row: row, erasure: nil)],
                passedOver: try await unknown(2, inBand: location.index, by: device)))
        await house.wroteItself(device.deviceID, in: device.stateStore)
        await hostile.setUnsettled([location.name])
        let engine = device.restarted(gate: BandStepGate()) { $0.maximumStashedPerDevice = 1 }
        #expect(try await engine.pull().ownBandsUnsettled == [location])
        #expect(try await device.state().stashFullHeld.isEmpty)
        await hostile.setUnsettled([])
        #expect(try await engine.pull().fetched == 1)
    }

    @Test("copies of another device's band left unread are reported, and read once there is room for them")
    func copiesLeftUnread() async throws {
        let house = await H.make(2)
        let (device, other) = (house.devices[0], house.devices[1])
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let location = try await bandOfTheItem(other)
        let older = try #require(await house.base.allObjects[location.name])
        try await other.edit(Self.id) { $0.title = "second" }
        try await other.publish()
        let newest = try #require(await house.base.allObjects[location.name])
        await house.base.rollBack(location.name)
        await house.base.plantCopy(location.name, contents: newest)
        #expect(await house.base.allObjects[location.name] == older)
        let one = device.restarted(gate: BandStepGate()) { $0.maximumCopiesPerBand = 1 }
        #expect(
            try await one.pull().rejected == [BandRejection(name: location.name, reason: .copiesLeftUnread)])
        #expect(try await device.item(Self.id).title == "first")
        // The same copies under the same token: nothing is gained by reading them again with the same bound.
        #expect(try await one.pull().fetched == 0)
        #expect(try await device.pull().fetched >= 1)
        #expect(try await device.item(Self.id).title == "second")
    }

    // MARK: One band's failure

    @Test("an own band that the transport refuses holds up no other, and goes out once it can")
    func unwritableBand() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await house.settle([device])
        var generator = SeededGenerator(seed: 0xA6A4)
        let early = try await H.id(inBand: 2, of: device, using: &generator)
        let late = try await H.id(inBand: 20, of: device, using: &generator)
        try await device.save(H.login(early))
        try await device.save(H.login(late))
        let refused = BandLocation(vaultID: H.vault, device: device.deviceID, index: 2)
        await hostile.refusePuts(of: [refused.name])
        // The ninth of them puts an earlier one again: one band has at most eight writes in question.
        for time in 1...10 {
            let report = try await device.sync()
            #expect(report.ownBandsRefused == [refused])
            #expect(report.bandsWritten == (time == 1 ? [20] : []))
            #expect(report.stoppedBy == nil)
        }
        #expect(try await house.newcomer().items.keys.sorted { $0.precedes($1) } == [late])
        await hostile.refusePuts(of: [])
        for _ in 0..<3 { try await device.sync() }
        #expect(try await device.state().dirtyBands.isEmpty)
        #expect(try await house.newcomer().items.count == 2)
    }

    // MARK: Enrolment

    @Test("after starting again in an empty store, enrolment ends with every band there, and asks the person once")
    func startAgainWithFailingReads() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await device.save(H.login(Self.id))
        try await house.settle([device])
        for name in await house.base.allObjects.keys { await house.base.delete(name) }
        await #expect(throws: BandSyncError.resetSuspected) { try await device.sync() }
        try await device.engine.startAgain()
        let prefix = BandLocation(vaultID: H.vault, device: device.deviceID, index: 0).name.split(separator: "/")
            .dropLast().joined(separator: "/")
        await hostile.makeUnreadable(prefix: prefix)
        #expect(try await device.sync().bandsWritten.isEmpty)
        #expect(try await device.state().enrolled == false)
        await hostile.heal()
        // Every band was on the store that was reset. Here one is, and that is not enrolled.
        let others = (1..<32).map { BandLocation(vaultID: H.vault, device: device.deviceID, index: $0).name }
        await hostile.refusePuts(of: Set(others))
        #expect(try await device.sync().bandsWritten == [0])
        #expect(try await device.state().enrolled == false)
        await hostile.refusePuts(of: [])
        #expect(try await device.sync().bandsWritten.count == 31)
        #expect(try await device.state().enrolled)
        #expect(try await house.newcomer().items[Self.id] != nil)
    }

    enum NeverEnds: CaseIterable, Sendable { case refused, unsettled }

    /// A device whose enrolment cannot end, for the one band the store does not take, and its other bands there.
    private func enrolling(_ cause: NeverEnds) async throws -> (H, HostileBandTransport, BandTestClient) {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        try await device.save(H.login(Self.id))
        let never: Set = [BandLocation(vaultID: H.vault, device: device.deviceID, index: 2).name]
        switch cause {
        case .refused: await hostile.refusePuts(of: never)
        case .unsettled: await hostile.setUnsettled(never)
        }
        try await device.sync()
        #expect(try await device.state().enrolledBands == Set(0..<32).subtracting([2]))
        return (house, hostile, device)
    }

    @Test("a band that goes before enrolment ends is reported and written again", arguments: NeverEnds.allCases)
    func bandGoneBeforeEnrolmentEnds(_ cause: NeverEnds) async throws {
        let (house, _, device) = try await enrolling(cause)
        let location = BandLocation(
            vaultID: H.vault, device: device.deviceID, index: try await device.band(of: Self.id))
        await house.base.delete(location.name)
        let report = try await device.sync()
        #expect(report.missing == [location] && report.bandsWritten.contains(location.index))
        #expect(try await !device.state().enrolled)
        #expect(try await house.newcomer().items[Self.id] != nil)
        #expect(try await device.sync().missing.isEmpty)
    }

    @Test(
        "a store that loses every band before enrolment ends was reset: the person is asked, and nothing is written",
        arguments: NeverEnds.allCases)
    func resetBeforeEnrolmentEnds(_ cause: NeverEnds) async throws {
        let (house, hostile, device) = try await enrolling(cause)
        for name in await house.base.allObjects.keys { await house.base.delete(name) }
        await hostile.heal()
        await hostile.refusePuts(of: [])
        await hostile.setUnsettled([])
        for _ in 0..<2 {
            await #expect(throws: BandSyncError.resetSuspected) { try await device.sync() }
            #expect(await house.base.allObjects.isEmpty)
        }
        try await device.engine.startAgain()
        #expect(try await device.sync().bandsWritten == Array(0..<32))
        #expect(try await device.state().enrolled)
        #expect(try await house.newcomer().items[Self.id] != nil)
    }

    @Test("a store that lists none of this device's bands for a while, and then all, costs nothing")
    func resetThatWasNone() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id))
        try await device.sync()
        let objects = await house.base.allObjects
        for name in objects.keys { await house.base.delete(name) }
        await #expect(throws: BandSyncError.resetSuspected) { try await device.sync() }
        for (name, bytes) in objects { await house.base.tamper(name, contents: bytes) }
        #expect(try await device.sync().bandsSettled.isEmpty)
    }

    @Test("before enrolment ends too, nothing is written without the listing that would show a reset")
    func unlistedBeforeEnrolmentEnds() async throws {
        let (_, hostile, device) = try await enrolling(.refused)
        await hostile.refusePuts(of: [])
        await hostile.makeUnlistable(prefix: BandLocation.prefix(H.vault, device: device.deviceID))
        let report = try await device.sync()
        #expect(report.bandsSettled.isEmpty && report.ownBandsUnlisted != nil && report.missing.isEmpty)
        await hostile.heal()
        #expect(try await device.sync().bandsWritten == [2])
        #expect(try await device.state().enrolled)
    }

    @Test("an enrolment that had not ended, restored under a new device ID, writes every band under that ID")
    func unfinishedEnrolmentUnderANewID() async throws {
        let house = await H.make(1)
        let hostile = HostileBandTransport(base: house.base)
        let earlier = await house.device(H.deviceIDs[0], transport: hostile)
        try await earlier.save(H.login(Self.id))
        await hostile.refusePuts(of: [BandLocation(vaultID: H.vault, device: earlier.deviceID, index: 31).name])
        #expect(try await earlier.sync().bandsWritten == Array(0..<31))
        let backup = try await earlier.backup()
        #expect(!backup.state.enrolled && backup.state.dirtyBands == [31])
        let device = await house.device(H.deviceIDs[1])
        try await device.restore(backup)
        #expect(try await device.sync().bandsWritten == Array(0..<32))
        #expect(try await device.state().enrolled)
    }

    // MARK: What is sent

    @Test("an own row read back is sent, whatever was saved here since: what claims it does not wait")
    func readBackIsSent() async throws {
        let house = await H.make(2)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile)
        let other = house.devices[1]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle([device, other])
        // An upload whose answer was lost: the other device has the edit, and this one does not know it is sent.
        try await device.edit(Self.id) { $0.title = "sent" }
        await hostile.failPuts([.landed])
        _ = try? await device.sync()
        try await other.sync()
        try await other.edit(Self.id) { $0.fields[1].value = "theirs" }
        try await other.sync()
        try await device.edit(Self.id) { $0.notes = "not sent" }
        let report = try await device.pull()
        #expect(report.claimsWaiting.isEmpty)
        let item = try await device.item(Self.id)
        #expect(item.fields[1].value == "theirs" && item.notes == "not sent" && item.title == "sent")
        #expect(try await device.publish().bandsWritten == [try await device.band(of: Self.id)])
        #expect(try await house.newcomer().items[Self.id]?.notes == "not sent")
    }

    // MARK: The join of one record, taken back

    /// A record whose join fails leaves nothing of it behind, and everything of the others: whatever it touched, in
    /// any state a record can be in before it.
    @Test("a failed join of one record is taken back whole, and nothing else is")
    func undo() {
        func row(_ version: UInt64) -> StoredRecord {
            StoredRecord(
                recordID: Self.id, kind: .item, vaultID: H.vault, keyID: H.vault, version: version,
                deviceID: H.deviceIDs[0], envelope: [UInt8(version)])
        }
        func erasure(_ version: UInt64) -> Erasure {
            Erasure(
                stamp: RecordStamp(version: version, device: H.deviceIDs[0], deleted: true), summary: [UInt8(version)])
        }
        let other = RecordKey(recordID: H.deviceIDs[2], kind: .item)
        let rows: [StoredRecord??] = [nil, .some(nil), .some(row(1))]
        for original in rows {
            for current in rows {
                for held in [nil, erasure(1)] {
                    for flags in 0..<8 {
                        var working = BandSyncEngine.Working(erasures: held.map { [Self.key: $0] } ?? [:])
                        working.original[other] = .some(row(9))
                        working.rows[other] = .some(nil)
                        working.changed = [other]
                        working.joinsThatChanged = 1
                        if let original { working.original[Self.key] = .some(original) }
                        if let current { working.rows[Self.key] = .some(current) }
                        if flags & 1 != 0 { working.ownWrites.insert(Self.key) }
                        if flags & 2 != 0 { working.mergeWrites.insert(Self.key) }
                        if flags & 4 != 0 { working.changed.insert(Self.key) }
                        let before = working
                        let undo = working.before(Self.key)
                        #expect(working == before)
                        working.original[Self.key] = .some(row(2))
                        working.rows[Self.key] = .some(row(3))
                        working.erasures[Self.key] = erasure(4)
                        working.ownWrites.insert(Self.key)
                        working.mergeWrites.insert(Self.key)
                        working.changed.insert(Self.key)
                        working.joinsThatChanged += 1
                        working.undo(to: undo)
                        #expect(working == before)
                    }
                }
            }
        }
    }
}

/// A keyring that for a while does not hold the key bands are opened with.
private actor WithheldKeyring: BandKeyring {
    let base: FakeSyncKeyring
    private var withholds = false

    init(base: FakeSyncKeyring) { self.base = base }

    func withhold(_ on: Bool) { withholds = on }

    /// This suite locks nothing.
    func bound() async -> any BandKeyring { self }

    func currentKeyID(vaultID: UUID) async throws -> UUID { try await base.currentKeyID(vaultID: vaultID) }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        if withholds { throw SyncKeyringError.unknownKey(context.keyID) }
        return try await base.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func trustedAuthors(vaultID: UUID) async -> BandTrust { await base.trustedAuthors(vaultID: vaultID) }
    func verificationEpoch(vaultID: UUID) async -> [UInt8] { await base.verificationEpoch(vaultID: vaultID) }
}
