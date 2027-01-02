import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// What others can do to a device through the two checks that keep one life to a device ID (docs/02-architecture.md
/// §7.11, rule 7): a band under its name that its state does not know stops it, and a version that claims an edit it
/// never sent waits. Neither may be a way to take a device's ID from it, or to keep honest work from it. Part of
/// "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    enum NotItsOwn: CaseIterable, Sendable {
        /// Bytes that are no band.
        case junk
        /// Its own band with one bit of the signature changed.
        case damagedSignature
        /// Another device's band, as it is, under this device's name.
        case anothersBand
        /// A band made for this name, with a high counter, signed by another device that counts.
        case signedByAnother
    }

    /// Threat: A1, or a member on a shared folder (A4), who can create a file under any name and holds no key of this
    /// device's. Only a band whose signature is this device's says anything about it: the others are refused before the
    /// question is asked, so the device keeps its ID, and what it holds and what it does next can be read by everyone.
    @Test(
        "a file under a device's name that the device did not sign costs it neither its ID nor an edit",
        arguments: NotItsOwn.allCases, [false, true])
    func foreignFileUnderAnOwnName(_ file: NotItsOwn, beside: Bool) async throws {
        let household = await H.make(2, conflicts: .keepBoth)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x1D01)
        let id = H.randomID(using: &generator)
        try await a.save(H.login(id, title: "first"))
        try await household.settle()
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: id))
        let own = try #require(await household.base.allObjects[location.name])
        let contents: [UInt8]
        switch file {
        case .junk:
            contents = Array("no band".utf8)
        case .damagedSignature:
            var object = try BandObject.parse(own)
            object.signature[0] ^= 1
            contents = object.serialized()
        case .anothersBand:
            let theirs = BandLocation(vaultID: H.vault, device: b.deviceID, index: location.index)
            contents = try #require(await household.base.allObjects[theirs.name])
        case .signedByAnother:
            var object = try BandObject.parse(
                try await a.signedBand(index: location.index, counter: 1 << 40, records: []))
            object.signature = try await b.keyring.signBand(
                BandObject.signedMessage(name: location.name, envelope: object.envelope), author: b.deviceID)
            contents = object.serialized()
        }
        if beside {
            await household.base.plantCopy(location.name, contents: contents)
        } else {
            await household.base.tamper(location.name, contents: contents)
        }
        try await a.edit(id) { $0.title = "second" }
        for _ in 0..<3 { try await a.sync() }
        try await b.sync()
        #expect(try await b.item(id).title == "second")
        #expect(try await household.newcomer().items[id]?.title == "second")
        #expect(try await a.state().dirtyBands.isEmpty)
    }

    /// Threat: a member (A4) who may write, or a device of the account running a modified client, gives an item a clock
    /// that says it has seen edit 2^18 of this device, which never made one. Every honest version made on top of that
    /// one repeats the claim, for good. A check that asked what the clock says would hold the item here for ever; the
    /// check asks what is here and was not sent, so the claim can hold an honest version back for one upload of this
    /// device's and no longer, and where there is nothing unsent for none.
    @Test(
        "a clock that claims edits a device never made keeps no later honest version from it",
        arguments: [false, true])
    func forgedClockHoldsNothing(unsentEdit: Bool) async throws {
        let household = await H.make(3)
        let (a, member, c) = (household.devices[0], household.devices[1], household.devices[2])
        var generator = SeededGenerator(seed: 0x1D02)
        let id = H.randomID(using: &generator)
        try await a.save(H.login(id, title: "first"))
        try await household.settle()
        var forged = try await member.item(id)
        forged.version = 1 << 18
        forged.clock.formUnion(VersionVector([a.deviceID: 1 << 18]))
        try await member.store.commit(StoreChange(upserts: [try await member.keyring.sealItem(forged)]))
        try await member.edit(id) { $0.fields[1].value = "the member's" }
        try await member.sync()
        for time in 1...4 {
            try await c.sync()
            try await c.edit(id) { $0.notes = "\(time)" }
            try await c.sync()
            if unsentEdit, time == 2 {
                try await a.edit(id) { $0.title = "second" }
                // The version that is held is joined once this device's own edit is out, in the pull that follows.
                try await a.sync()
            }
            let report = try await a.sync()
            #expect(report.claimsWaiting.isEmpty)
            #expect(try await a.item(id).notes == "\(time)")
        }
        try await household.settle()
        for client in household.devices {
            let item = try await client.item(id)
            #expect(item.title == (unsentEdit ? "second" : "first") && item.notes == "4")
        }
    }

    /// Threat: A1, a store that answers every write of one band with a failure, keeps what it was given, and later
    /// shows whichever of them it likes, to make the device meet a band of its own that it has forgotten and give up
    /// its ID (and with it, each time, 32 uploads and an ID that stays in every registry). Forty edits are refused. No
    /// more than eight different writes were made, and each of them is known when it is shown.
    @Test("a store that refuses forty writes and then shows any of them costs a device no ID")
    func refusedWritesShownLater() async throws {
        let household = await H.make(1)
        let hostile = HostileBandTransport(base: household.base)
        let a = await household.device(H.deviceIDs[0], transport: hostile)
        var generator = SeededGenerator(seed: 0x1D03)
        let id = H.randomID(using: &generator)
        try await a.save(H.login(id))
        try await household.settle([a])
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: id))
        for time in 1...40 {
            try await a.edit(id) { $0.title = "\(time)" }
            await hostile.failPuts([.dropped])
            await #expect(throws: SyncTransportError.unavailable) { try await a.sync() }
        }
        let refused = Set(try #require(await hostile.failedPuts[location.name]))
        #expect(refused.count == 8)
        let refusedAll = try await a.backup()
        for shown in refused.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
            try await a.restore(refusedAll)
            await household.base.tamper(location.name, contents: shown)
            try await a.sync()
            #expect(try await household.newcomer().items[id]?.title == "40")
        }
    }
}
