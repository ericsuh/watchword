import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// A band that arrives under the old key after this device wrote all its own under the new one (a device that had not
/// heard of the change, or that was never seen again after it): whoever holds the new key alone reads what it brought
/// from nobody else, so the band of its index is written again (docs/02-architecture.md §7.11, rule 3).
@Suite("Band sync, a band under an old key")
struct BandOldKeyTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!

    /// What the late band holds: an item nobody has seen, another version of one that both hold, or its deletion.
    enum Late: CaseIterable, Sendable {
        case new, edit, deletion

        /// The titles everybody is to hold in the end.
        var titles: [UUID: String] { self == .deletion ? [:] : [BandOldKeyTests.id: "late"] }
    }

    /// Two devices, a key change that only the first has acted on, and what the second wrote meanwhile, under the old
    /// key.
    private func lateBand(_ what: Late) async throws -> (house: H, device: BandTestClient, newKey: UUID, band: Int) {
        let house = await H.make(2)
        let (device, late) = (house.devices[0], house.devices[1])
        if what != .new { try await device.save(H.login(Self.id, title: "first")) }
        try await house.settle()
        switch what {
        case .new: try await late.save(H.login(Self.id, title: "late"))
        case .edit: try await late.edit(Self.id) { $0.title = "late" }
        case .deletion: try await late.delete(Self.id)
        }
        // Sealed under the old key, and uploaded after the device wrote everything under the new one.
        try await late.publish()
        let band = try await device.band(of: Self.id)
        let name = BandLocation(vaultID: H.vault, device: late.deviceID, index: band).name
        let bytes = try #require(await house.base.allObjects[name])
        await house.base.rollBack(name)
        let newKey = await house.keys.addVaultKey(vaultID: H.vault)
        #expect(try await device.syncResealing().bandsWritten == Array(0..<32))
        #expect(try await device.syncResealing().bandsWritten.isEmpty)
        await house.base.tamper(name, contents: bytes)
        return (house, device, newKey, band)
    }

    @Test("what arrives under the old key goes out under the new one", arguments: Late.allCases)
    func arrivesAfterTheRewrite(_ what: Late) async throws {
        let (house, device, newKey, band) = try await lateBand(what)
        #expect(try await device.syncResealing().bandsWritten == [band])
        #expect(try await device.syncResealing().bandsWritten.isEmpty, "once")
        let items = try await house.newcomer(only: newKey).items
        #expect(items.mapValues(\.title) == what.titles)
    }

    @Test("... and when the device dies at any step of taking it in", arguments: Late.allCases)
    func deathAtEveryStep(_ what: Late) async throws {
        var deathsAfterTheJoin = 0
        for step in 1...40 {
            let (house, device, newKey, band) = try await lateBand(what)
            let gate = BandStepGate()
            await gate.put(.dies, before: step)
            _ = try? await device.restarted(gate: gate).sync()
            guard await gate.waiting == 0 else { break }
            let taken = try await device.items()[Self.id]?.title == what.titles[Self.id]
            if taken { deathsAfterTheJoin += 1 }
            await gate.start()
            let name = BandLocation(vaultID: H.vault, device: house.devices[1].deviceID, index: band).name
            let accepted = try await device.state().accepted[name]
            _ = try await device.restarted(gate: gate).pull()
            if try await device.state().accepted[name] != accepted {
                // Read again, it changes nothing in the store, and is as much under the old key as it was.
                #expect(try await device.state().dirtyBands.contains(band), "died before step \(step)")
            }
            try await device.resealItems()
            _ = try await device.restarted(gate: gate).publish()
            let items = try await house.newcomer(only: newKey).items
            #expect(items.mapValues(\.title) == what.titles, "died before step \(step)")
        }
        #expect(deathsAfterTheJoin > 0)
    }

    @Test("an empty band under the old key marks nothing")
    func emptyBand() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.sync()
        let late = await house.device(H.deviceIDs[1])
        try await late.sync()
        await house.keys.addVaultKey(vaultID: H.vault)
        #expect(try await device.sync().bandsWritten == Array(0..<32))
        #expect(try await device.sync().bandsWritten.isEmpty)
        #expect(try await device.state().dirtyBands.isEmpty)
    }
}
