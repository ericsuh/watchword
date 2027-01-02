import Foundation
import Testing
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// A key change writes a device's bands again one by one, and nothing may be unreadable meanwhile, nor if the device
/// dies half-way and is never seen again (docs/02-architecture.md §7.11, rules 2 and 3). While a record's band depended
/// on the vault key, a record moved to another band at a key change, and a device that died after 16 of its 32 uploads
/// left 89 of 320 items in no file at all (ADR 0011, "Costs and risks").
@Suite("Band sync, a key change half-way")
struct BandRewriteTests {
    static let items = 96

    @Test("every item is readable after every upload of a key change, and under the new key alone after the last")
    func deathAfterEveryUpload() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        var generator = SeededGenerator(seed: 0x5EA1)
        for _ in 0..<Self.items { try await device.save(H.login(H.randomID(using: &generator))) }
        try await house.settle()
        let newKey = await house.keys.addVaultKey(vaultID: H.vault)
        try await device.resealItems()

        // The device dies after each upload, and each start finishes one more: what the transport holds between two
        // starts is what a device that never started again would have left.
        let (gate, uploads) = (BandStepGate(), BandStepGate())
        var written = 0
        for start in 0...32 {
            let readers = try await house.newcomer(H.deviceIDs[1])
            #expect(readers.items.count == Self.items, "after \(written) uploads")
            await uploads.start()
            if start < 32 { await uploads.put(.dies, before: uploads.steps + 2) }
            do {
                written += try await device.restarted(gate: gate, uploads: uploads).publish().bandsWritten.count
            } catch is BandStepGate.Died {
                written += 1
            }
        }
        #expect(written == 32, "each start goes on where the last one died")
        let (underTheNewKey, report) = try await house.newcomer(only: newKey)
        #expect(underTheNewKey.count == Self.items)
        #expect(report.deferred.isEmpty)
        #expect(try await device.sync().bandsWritten.isEmpty)
    }

    @Test("a device with nothing of its own to send writes every band under the new key, once")
    func rewritesWhatOthersSealedAgain() async throws {
        let house = await H.make(2)
        let (sealer, device) = (house.devices[0], house.devices[1])
        var generator = SeededGenerator(seed: 0x5EA2)
        for _ in 0..<8 { try await sealer.save(H.login(H.randomID(using: &generator))) }
        try await house.settle()
        let newKey = await house.keys.addVaultKey(vaultID: H.vault)
        try await sealer.syncResealing()

        // Everything `device` takes in is under the new key already, and none of it is its own work; only its own
        // bands are still under the old one.
        #expect(try await device.sync().bandsWritten == Array(0..<32))
        #expect(try await device.state().sealedUnder == newKey)
        try await house.settle()
        #expect(try await device.sync().bandsWritten.isEmpty)
        for entry in await house.base.list(prefix: BandLocation.prefix(H.vault, device: sealer.deviceID)) {
            await house.base.delete(entry.name)
        }
        #expect(try await house.newcomer(only: newKey).items.count == 8)
    }

    @Test("a record's band does not move with the vault key")
    func bandsStayWhereTheyAre() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        let item = try await device.save(H.login(H.fieldID(9)))
        try await device.sync()
        let band = try await device.band(of: item.id)
        let name = BandLocation(vaultID: H.vault, device: device.deviceID, index: band).name
        let before = try #require(await house.base.allObjects[name])
        await house.keys.addVaultKey(vaultID: H.vault)
        try await device.syncResealing()
        let after = try #require(await house.base.allObjects[name])
        #expect(before != after)
        #expect(try await device.band(of: item.id) == band)
        // The name depends on no key either, so each write replaces exactly the file that held the record.
        #expect(await house.base.allObjects.count == 32)
    }
}
