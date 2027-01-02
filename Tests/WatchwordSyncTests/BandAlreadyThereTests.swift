import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// A band is not uploaded where the store holds, under this device's own name, all that would be written
/// (docs/02-architecture.md §7.11, rule 7): what rule 3 marks too much then costs one read and no write. Compared are
/// the bytes just read with what was just built, so a mark that asks for anything at all still writes.
@Suite("Band sync, a band that is there already")
struct BandAlreadyThereTests {
    static let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!

    /// Marks `bands` of `device`'s own, as an event that may concern them does.
    private func mark(_ bands: some Sequence<Int>, of device: BandTestClient) async throws {
        var state = try await device.state()
        state.dirtyBands.formUnion(bands)
        await device.stateStore.tamper(vaultID: H.vault, state)
    }

    @Test("every band marked and nothing new in any: no upload, and no mark is left")
    func nothingNew() async throws {
        let house = await H.make(2)
        for (n, device) in house.devices.enumerated() {
            for m in 0..<10 {
                var generator = SeededGenerator(seed: UInt64(100 * n + m))
                try await device.save(H.login(H.randomID(using: &generator)))
            }
        }
        try await house.settle()
        // What the other device wrote is in none of this one's bands: the first time they are marked they take it in.
        let device = house.devices[0]
        try await mark(0..<32, of: device)
        #expect(try await device.publish().bandsSettled == Array(0..<32))

        let objects = await house.base.allObjects
        let counter = try await device.state().counter
        try await mark(0..<32, of: device)
        let report = try await device.publish()
        #expect(report.bandsWritten.isEmpty && report.uploadedBytes == 0)
        #expect(report.bandsAlreadyThere == Array(0..<32))
        #expect(await house.base.allObjects == objects)
        let state = try await device.state()
        #expect(state.dirtyBands.isEmpty && state.counter == counter)
    }

    enum News: CaseIterable, Sendable { case row, erasure, passedOver, key, secondCopy }

    @Test("one thing that is not in it, and it is uploaded", arguments: News.allCases)
    func somethingNew(_ news: News) async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        let band = try await device.band(of: Self.id)
        try await mark([band], of: device)
        #expect(try await device.publish().bandsAlreadyThere == [band])

        try await mark([band], of: device)
        switch news {
        case .row:
            // The same version and the same writer, other bytes: a version number names no row.
            let item = try await device.item(Self.id)
            let again = try await device.keyring.sealItem(item)
            try await device.store.commit(StoreChange(deletions: [again.key]))
            try await device.store.commit(StoreChange(upserts: [again]))
            let stored = try #require(await device.store.record(RecordKey(recordID: Self.id, kind: .item)))
            #expect(stored.version == item.version)
        case .erasure:
            var state = try await device.state()
            var generator = SeededGenerator(seed: 0xE5)
            let other = try await H.id(inBand: band, of: device, using: &generator)
            state.erasures[RecordKey(recordID: other, kind: .item)] = Erasure(
                stamp: RecordStamp(version: 3, device: H.deviceIDs[1]), summary: try ItemErasures([]).summary())
            await device.stateStore.tamper(vaultID: H.vault, state)
        case .passedOver:
            let other = await house.device(H.deviceIDs[1])
            try await house.writeStatusBand(
                [try await H.status([1], Self.id, version: 1, by: other)], by: other, counter: 1)
            #expect(try await device.pull().passedOver == 1)
            await house.keys.revoke(device: other.deviceID)
        case .key:
            await house.keys.addVaultKey(vaultID: H.vault)
        case .secondCopy:
            let location = BandLocation(vaultID: H.vault, device: device.deviceID, index: band)
            let bytes = try #require(await house.base.allObjects[location.name])
            await house.base.plantCopy(location.name, contents: bytes)
        }
        let report = try await device.publish()
        #expect(report.bandsWritten.contains(band) && !report.bandsAlreadyThere.contains(band))
    }

    @Test("a band that is there already counts as sent: a claim of what is in it is taken")
    func countsAsSent() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await device.save(H.login(Self.id, title: "first"))
        try await house.settle()
        var state = try await device.state()
        let published = state.published
        state.published = [:]
        state.dirtyBands = [try await device.band(of: Self.id)]
        await device.stateStore.tamper(vaultID: H.vault, state)
        #expect(try await device.publish().bandsWritten.isEmpty)
        #expect(try await device.state().published == published)
    }

    /// A version whose merge fails here is carried in the band beside the store's row. What the report says of the band
    /// is true of it whether or not it was uploaded in this sync.
    @Test("a band that is there already and carries a version this device cannot join still says so")
    func carriedVersionIsNamed() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        try await house.settle()
        let key = RecordKey(recordID: Self.id, kind: .item)
        try await device.save(H.login(Self.id, title: "sent"))
        try await device.sync()
        // The row alone is gone, and another is made in its place: nothing says that it holds the one in the band.
        try await device.store.commit(StoreChange(deletions: [key]))
        try await device.save(H.login(Self.id, title: "made since"))
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: device.deviceID, store: device.store, stateStore: device.stateStore,
            transport: house.base, keyring: device.keyring,
            merger: SwitchableBandMerger(
                base: FakeItemMerger(keyring: device.keyring), switchboard: MergeSwitch(failing: [Self.id])),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let band = try await device.band(of: Self.id)
        let first = try await engine.sync()
        #expect(first.bandsWritten == [band] && first.carriedUnjoined == [key])

        var state = try await engine.currentState()
        state.dirtyBands = [band]
        await device.stateStore.tamper(vaultID: H.vault, state)
        let again = BandSyncEngine(
            vaultID: H.vault, deviceID: device.deviceID, store: device.store, stateStore: device.stateStore,
            transport: house.base, keyring: device.keyring,
            merger: SwitchableBandMerger(
                base: FakeItemMerger(keyring: device.keyring), switchboard: MergeSwitch(failing: [Self.id])),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let report = try await again.publish()
        #expect(report.bandsAlreadyThere == [band] && report.bandsWritten.isEmpty)
        #expect(report.carriedUnjoined == [key])
    }
}
