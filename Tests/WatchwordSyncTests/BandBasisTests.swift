import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// What marks every own band (docs/02-architecture.md §7.11, rule 3): another key, a device that stopped counting, an
/// account whose device lists newly disagree. And what does not. Each test ends with what a device made now can read,
/// since that is what the rule is about.
@Suite("Band sync, whose bands count")
struct BandBasisTests {
    static let all = Array(0..<32)
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!
    static let other = UUID(uuidString: "11111111-0000-4000-8000-000000000002")!
    static let fourth = UUID(uuidString: "D0000000-0000-4000-8000-0000000000D0")!
    static let member = UUID(uuidString: "ACC00000-0000-4000-8000-0000000000A1")!
    static let secondMember = UUID(uuidString: "ACC00000-0000-4000-8000-0000000000A2")!

    /// A device of `account` that made one item and wrote it out.
    private func author(
        _ deviceID: UUID, of account: UUID = FakeAccountKeys.ownAccount, item: UUID = id, in house: H
    ) async throws -> BandTestClient {
        await house.keys.trust(device: deviceID, account: account)
        let device = await house.device(deviceID)
        try await device.save(H.login(item, title: "made by \(deviceID.uuidString.suffix(2))"))
        try await device.sync()
        return device
    }

    enum Loss: CaseIterable, Sendable {
        /// Its registry lists it as revoked.
        case revoked
        /// It is in no registry that counts any more, and nothing says it was revoked: its account was removed, its
        /// registry forked, another account lists the same ID.
        case unlisted
    }

    @Test(
        "a device stops counting: every band is settled again, once, and its work is readable", arguments: Loss.allCases
    )
    func aDeviceStopsCounting(_ loss: Loss) async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        let lost = try await author(H.deviceIDs[1], in: house)
        #expect(try await device.sync().bandsWritten.isEmpty, "its own band carries it, while it counts")
        switch loss {
        case .revoked: await house.keys.retire(device: lost.deviceID)
        case .unlisted: await house.keys.revoke(device: lost.deviceID)
        }
        let report = try await device.sync()
        #expect(report.bandsSettled == Self.all)
        #expect(report.bandsWritten == [try await device.band(of: Self.id)], "the others lack nothing (rule 7)")
        #expect(try await device.sync().bandsSettled.isEmpty)
        #expect(Set(try await house.newcomer().items.keys) == [Self.id])
    }

    @Test("a device that was away when another stopped counting settles everything again when it is back")
    func awayDuringTheLoss() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        let lost = try await author(H.deviceIDs[1], in: house)
        try await device.pull()
        await house.keys.revoke(device: lost.deviceID)
        // ... and another device comes, so that as many count as before.
        _ = try await author(H.deviceIDs[2], item: Self.other, in: house)
        #expect(try await device.sync().bandsSettled == Self.all)
        #expect(Set(try await house.newcomer(Self.fourth).items.keys) == [Self.id, Self.other])
    }

    @Test("a device that came and went unseen costs nothing")
    func cameAndWentUnseen() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        let lost = try await author(H.deviceIDs[1], in: house)
        await house.keys.revoke(device: lost.deviceID)
        #expect(try await device.sync().bandsWritten.isEmpty)
        #expect(try await device.items().isEmpty)
    }

    @Test("a device that begins to count costs nothing, and a quiet sync writes nothing")
    func quiet() async throws {
        let house = await H.make(2)
        try await house.settle()
        _ = try await author(H.deviceIDs[2], in: house)
        try await house.settle()
        let before = await house.base.allObjects
        for _ in 0..<3 {
            for device in house.devices { #expect(try await device.sync().bandsWritten.isEmpty) }
        }
        #expect(await house.base.allObjects == before)
    }

    @Test("removed, added and removed again: each removal is acted on")
    func removedAddedRemoved() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        let member = try await author(H.deviceIDs[1], of: Self.member, in: house)
        try await device.sync()
        await house.keys.revoke(device: member.deviceID)
        #expect(try await device.sync().bandsSettled == Self.all)
        await house.keys.trust(device: member.deviceID, account: Self.member)
        #expect(try await device.sync().bandsWritten.isEmpty)
        try await member.save(H.login(Self.other, title: "the second time"))
        try await member.sync()
        #expect(try await device.sync().bandsWritten.isEmpty)
        await house.keys.revoke(device: member.deviceID)
        #expect(try await device.sync().bandsSettled == Self.all)
        #expect(Set(try await house.newcomer().items.keys) == [Self.id, Self.other])
    }

    @Test("an account whose list cannot be read: its devices are neither read nor lost, until the list says so")
    func unreadable() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        let member = try await author(H.deviceIDs[1], of: Self.member, in: house)
        try await device.sync()
        await house.keys.setUnread(accounts: [Self.member])
        try await member.edit(Self.id) { $0.title = "written while unreadable" }
        try await member.sync()
        let meanwhile = try await device.sync()
        #expect(meanwhile.bandsWritten.isEmpty, "not read is not lost")
        #expect(meanwhile.fetched == 0, "and who counts now is who is read, never who counted before")
        #expect(try await device.state().counted[member.deviceID] == Self.member)
        #expect(try await device.item(Self.id).title == "made by B0")

        await house.keys.setUnread(accounts: [])
        await house.keys.revoke(device: member.deviceID)
        #expect(try await device.sync().bandsSettled == Self.all, "readable again, and it is not in the list")
        #expect(Set(try await house.newcomer().items.keys) == [Self.id])
    }

    @Test("one account that cannot be read holds back what is owed for nobody else")
    func unreadableBesideALoss() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        _ = try await author(H.deviceIDs[1], of: Self.member, in: house)
        let lost = try await author(H.deviceIDs[2], of: Self.secondMember, item: Self.other, in: house)
        try await device.sync()
        await house.keys.setUnread(accounts: [Self.member])
        await house.keys.revoke(device: lost.deviceID)
        #expect(try await device.sync().bandsSettled == Self.all)
        #expect(Set(try await house.newcomer(Self.fourth).items.keys) == [Self.id, Self.other])
    }

    @Test(
        "an account whose lists disagree: its late edit and its late deletion reach a device that counts nobody of it")
    func disputed() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        let member = try await author(H.deviceIDs[1], of: Self.member, in: house)
        try await member.save(H.login(Self.other, title: "to be deleted"))
        try await member.sync()
        try await device.sync()
        await house.keys.setDisputed(accounts: [Self.member])
        try await member.sync()
        #expect(try await device.sync().bandsSettled == Self.all, "a new dispute")
        #expect(try await device.sync().bandsWritten.isEmpty)
        try await member.edit(Self.id) { $0.title = "late" }
        try await member.delete(Self.other)
        try await member.sync()
        let bands = Set([try await device.band(of: Self.id), try await device.band(of: Self.other)])
        #expect(Set(try await device.sync().bandsWritten) == bands, "what a disputed account's bands bring, by index")
        #expect(try await device.sync().bandsWritten.isEmpty)

        // The newcomer's view of the disputed account holds none of its devices.
        await house.keys.revoke(device: member.deviceID)
        let items = try await house.newcomer().items
        #expect(items.mapValues(\.title) == [Self.id: "late"])
    }

    @Test("the devices that count are saved before anything of theirs is joined: a death at any step loses nothing")
    func deathInTheFirstPullOfADevice() async throws {
        var joinedAndForgotten = 0
        for step in 1...60 {
            let house = await H.make(1)
            let device = house.devices[0]
            try await device.sync()
            // In the band read first: the save after any other band's join would name the author all the same.
            var generator = SeededGenerator(seed: 0xF157)
            let item = try await H.id(inBand: 0, of: device, using: &generator)
            let lost = try await author(H.deviceIDs[1], item: item, in: house)
            let gate = BandStepGate()
            await gate.put(.dies, before: step)
            _ = try? await device.restarted(gate: gate).pull()
            guard await gate.waiting == 0 else { break }
            let held = try await device.items().count
            let band = BandLocation(vaultID: H.vault, device: lost.deviceID, index: 0)
            if held > 0, try await device.state().accepted[band.name] == nil { joinedAndForgotten += 1 }
            await house.keys.retire(device: lost.deviceID)
            await gate.start()
            _ = try await device.restarted(gate: gate).sync()
            #expect(try await house.newcomer().items.count == held, "died before step \(step)")
        }
        #expect(joinedAndForgotten > 0, "no death fell between the join and its save")
    }

    enum Cause: CaseIterable, Sendable { case key, loss, dispute }

    @Test(
        "a publish that dies at any step goes on where it stopped, whatever marked the bands", arguments: Cause.allCases
    )
    func deathInThePublish(_ cause: Cause) async throws {
        var deaths = 0
        for step in 1...60 {
            let house = await H.make(1, bandCount: 4)
            let device = house.devices[0]
            try await device.sync()
            await house.keys.trust(device: H.deviceIDs[1], account: Self.member)
            let author = await house.device(H.deviceIDs[1], bandCount: 4)
            try await author.save(H.login(Self.id))
            try await author.sync()
            try await device.sync()
            switch cause {
            case .key: await house.keys.addVaultKey(vaultID: H.vault)
            case .loss: await house.keys.revoke(device: author.deviceID)
            case .dispute: await house.keys.setDisputed(accounts: [Self.member])
            }
            let gate = BandStepGate()
            await gate.put(.dies, before: step)
            _ = try? await device.restarted(gate: gate).sync()
            guard await gate.waiting == 0 else { break }
            deaths += 1
            await gate.start()
            _ = try await device.restarted(gate: gate).sync()
            await house.keys.revoke(device: author.deviceID)
            let newcomer = try await house.newcomer()
            #expect(Set(newcomer.items.keys) == [Self.id], "died before step \(step)")
            let state = try await device.state()
            #expect(state.dirtyBands.isEmpty)
            let key = try await device.keyring.currentKeyID(vaultID: H.vault)
            for (name, bytes) in await house.base.allObjects where name.contains(device.deviceID.uuidString) {
                let band = try BandObject.parse(bytes)
                #expect(Array(band.envelope[7..<23]) == key.byteArray, "\(cause), died before step \(step)")
            }
        }
        #expect(deaths > 10)
    }

    @Test("starting again reads and writes everything, and keeps what says what this device did")
    func startAgain() async throws {
        let house = await H.make(2)
        let (device, other) = (house.devices[0], house.devices[1])
        try await device.save(H.login(Self.id))
        try await other.save(H.login(Self.other))
        try await house.settle()
        try await device.delete(Self.other)
        try await device.sync()
        let before = try await device.state()
        // The store lost everything, and somebody else's new store gives the old tokens to other bytes.
        for name in await house.base.allObjects.keys { await house.base.delete(name) }
        await #expect(throws: BandSyncError.resetSuspected) { try await device.sync() }
        #expect(await house.base.allObjects.isEmpty)
        try await device.activeEngine.startAgain()
        let after = try await device.state()
        #expect(after.accepted.isEmpty && !after.enrolled && after.dirtyBands == Set(Self.all))
        #expect(after.counter == before.counter && after.ownCounters == before.ownCounters)
        #expect(after.published == before.published && after.erasures == before.erasures)
        #expect(after.counted == before.counted && after.sealedUnder == before.sealedUnder)
        #expect(try await device.sync().bandsSettled == Self.all)
        #expect(Set(try await house.newcomer().items.keys) == [Self.id])
    }

    // MARK: A new device ID

    enum Retired: CaseIterable, Sendable {
        case beforeTheFirstSync, afterTheFirstSync, never
    }

    /// A device that had finished enrolling, restored onto other hardware: the state says that every band is written,
    /// and they are under the old ID. What they hold is nobody's to read once that ID is revoked.
    @Test("a finished enrolment taken over under a new ID writes every band under that ID", arguments: Retired.allCases)
    func takenOverUnderANewID(_ retired: Retired) async throws {
        let house = await H.make(1)
        let earlier = house.devices[0]
        try await earlier.save(H.login(Self.id))
        try await earlier.sync()
        let backup = try await earlier.backup()
        #expect(backup.state.enrolled && backup.state.dirtyBands.isEmpty)
        let device = await house.device(H.deviceIDs[1])
        try await device.restore(backup)
        if retired == .beforeTheFirstSync { await house.keys.revoke(device: earlier.deviceID) }
        let report = try await device.sync()
        #expect(report.bandsWritten == Self.all && report.missing.isEmpty)
        #expect(try await device.state().enrolled)
        if retired == .afterTheFirstSync { await house.keys.revoke(device: earlier.deviceID) }
        try await device.sync()
        #expect(try await device.sync().bandsWritten.isEmpty)
        let newcomer = await house.device(Self.fourth)
        if retired == .never { await house.keys.revoke(device: earlier.deviceID) }
        try await newcomer.pull()
        #expect(Set(try await newcomer.items().keys) == [Self.id])
    }

    @Test("... and whatever takes it over first, the marks are in the save that names the new ID")
    func takenOverByADeletion() async throws {
        let house = await H.make(1)
        try await house.devices[0].save(H.login(Self.id))
        try await house.devices[0].sync()
        let device = await house.device(H.deviceIDs[1])
        try await device.restore(try await house.devices[0].backup())
        // Of nothing held here, so that it writes nothing of its own.
        try await device.activeEngine.erase(RecordKey(recordID: Self.other, kind: .item))
        let state = try await device.state()
        #expect(state.device == device.deviceID && !state.enrolled && state.dirtyBands == Set(Self.all))
    }

    /// Named without the marks, the state would be this ID's with nothing to write, and no later load would look again.
    /// None of its bands is there yet, which is no reset to ask about (§7.10).
    @Test("... and when the device stops before any step of that first sync")
    func stopsWhileTakenOver() async throws {
        let count = 4
        let house = await H.make(1, bandCount: count)
        let earlier = house.devices[0]
        try await earlier.save(H.login(Self.id))
        try await earlier.sync()
        let (backup, objects) = (try await earlier.backup(), await house.base.allObjects)
        await house.keys.revoke(device: earlier.deviceID)
        var (stops, unwritten) = (0, 0)
        for step in 1...400 {
            for name in await house.base.allObjects.keys where objects[name] == nil { await house.base.delete(name) }
            let device = await house.device(H.deviceIDs[1], bandCount: count)
            try await device.restore(backup)
            let gate = BandStepGate()
            await gate.put(.dies, before: step)
            _ = try? await device.restarted(gate: gate).sync()
            guard await gate.waiting == 0 else { break }
            stops += 1
            let between = try await device.state()
            let own = await house.base.allObjects.keys.filter { $0.contains(device.deviceID.uuidString) }
            if between.device == device.deviceID {
                #expect(!between.enrolled && between.dirtyBands.count + own.count >= count, "step \(step)")
                if own.isEmpty { unwritten += 1 }
            }
            await gate.start()
            try await device.restarted(gate: gate).sync()
            let state = try await device.state()
            #expect(state.enrolled && state.dirtyBands.isEmpty, "stopped before step \(step)")
            for index in 0..<count {
                let band = try await house.publishedBand(of: device, index: index)
                let holds = try await device.band(of: Self.id) == index
                #expect(band?.records.count == (holds ? 1 : 0), "stopped before step \(step)")
            }
            #expect(try await device.sync().bandsWritten.isEmpty)
        }
        #expect(stops > 10 && unwritten > 1)
    }
}
