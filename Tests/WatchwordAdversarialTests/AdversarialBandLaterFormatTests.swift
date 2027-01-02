import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// A band of a format or a band count this build does not read (docs/02-architecture.md §7.11, rule 6): its device's
/// own signed word is held and reported, and never written over; the same byte unsigned is damage.
///
/// The danger is an app put back to an older version, or a second installation of one device that is newer: reading the
/// newer build's file as damage, this one would write its own in its place, with everything only the newer one could
/// read gone. A1, the sync store, holds no key and can write any bytes: it must be able neither to stop a device by
/// relabelling its files as later ones, nor to have it write over one that is.
@Suite("Adversarial: bands of a later format", .tags(.adversarial))
struct AdversarialBandLaterFormatTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!

    enum Later: CaseIterable, Sendable { case format, bandCount }

    /// A band at `index` as a later build of `client` writes it: another format, or another number of bands.
    private func laterBand(of client: BandTestClient, index: Int, _ later: Later, in house: H) async throws -> [UInt8] {
        switch later {
        case .format:
            return try await client.signedBand(index: index, counter: 9, records: [], format: 2)
        case .bandCount:
            let twin = BandTestClient(
                deviceID: client.deviceID, vaultID: H.vault, keys: house.keys, transport: house.base, bandCount: 64)
            return try await twin.signedBand(index: index, counter: 9, records: [])
        }
    }

    /// No adversary: this device's own later build wrote the band, then the app was put back. An edit here and every
    /// sync after it leave the file as it is, byte for byte, say that a newer version is needed, and keep the edit
    /// marked, so that it goes out once the newer version is back.
    @Test(
        "this device's own band of a later format is never written over, and the edit waits", arguments: Later.allCases)
    func ownLaterBandStays(_ later: Later) async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await device.sync()
        let index = try await device.band(of: Self.id)
        let location = BandLocation(vaultID: H.vault, device: device.deviceID, index: index)
        let written = try await laterBand(of: device, index: index, later, in: house)
        await house.base.tamper(location.name, contents: written)

        try await device.edit(Self.id) { $0.title = "edited by the older build" }
        for _ in 0..<3 {
            let report = try await device.sync()
            #expect(report.ownBandsLater == [location])
            #expect(report.requiresNewerVersion)
            #expect(!report.bandsWritten.contains(index))
            #expect(await house.base.allObjects[location.name] == written)
            #expect(try await device.state().dirtyBands == [index])
        }

        // The newer build is back, and writes the band in the format both read.
        await house.base.tamper(
            location.name, contents: try await device.signedBand(index: index, counter: 10, records: []))
        #expect(try await device.sync().bandsWritten == [index])
        #expect(try await house.newcomer().items[Self.id]?.title == "edited by the older build")
    }

    /// A1 relabels this device's own band as one of a later format, or of another count, which costs it one byte.
    /// Nobody signed that, so the file is damage: it stops nothing, asks for no newer version, and is written again
    /// with everything this device holds.
    @Test("a later format or count nobody signed is damage, and is written over", arguments: Later.allCases)
    func unsignedLaterByteIsDamage(_ later: Later) async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await device.sync()
        let index = try await device.band(of: Self.id)
        let name = BandLocation(vaultID: H.vault, device: device.deviceID, index: index).name
        var object = try BandObject.parse(try #require(await house.base.allObjects[name]))
        switch later {
        case .format: object.format = 2
        case .bandCount: object.bandCount = 64
        }
        await house.base.tamper(name, contents: object.serialized())
        try await device.edit(Self.id) { $0.title = "second" }
        let report = try await device.sync()
        #expect(report.ownBandsLater.isEmpty && !report.requiresNewerVersion)
        #expect(report.bandsWritten == [index])
        #expect(try await house.newcomer().items[Self.id]?.title == "second")
    }

    /// Another device of the household runs a newer build. Its band is refused alone, with a word that an update is
    /// needed, and holds up neither what the others wrote nor what this device writes.
    @Test("another device's band of a later format is held alone", arguments: Later.allCases)
    func anothersLaterBand(_ later: Later) async throws {
        let house = await H.make(3)
        let (device, newer, other) = (house.devices[0], house.devices[1], house.devices[2])
        try await house.settle()
        try await other.save(H.login(Self.id, title: "from another"))
        try await other.sync()
        let index = try await device.band(of: Self.id)
        let name = BandLocation(vaultID: H.vault, device: newer.deviceID, index: index).name
        await house.base.tamper(name, contents: try await laterBand(of: newer, index: index, later, in: house))
        let report = try await device.sync()
        #expect(report.requiresNewerVersion && report.ownBandsLater.isEmpty)
        #expect(report.rejected.map(\.name) == [name])
        // It is there, and holds its device's work: this device writes nothing in its place.
        #expect(report.bandsSettled.isEmpty)
        #expect(try await device.item(Self.id).title == "from another")
        try await device.edit(Self.id) { $0.title = "edited here" }
        #expect(try await device.sync().bandsWritten == [index])
    }
}
