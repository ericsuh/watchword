import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// What the store sees of a band's size moves in steps of 16 KiB (ADR 0011, "Costs and risks"), and nothing can be
/// carried in the bytes that make up the step.
@Suite("Band sync, padding")
struct BandPaddingTests {
    private func payload(_ records: [BandRecord] = []) -> BandPayload {
        BandPayload(
            vaultID: H.vault, device: H.deviceIDs[0], index: 0, bandCount: 32, counter: 1,
            counters: [1] + Array(repeating: 0, count: 31), records: records)
    }

    @Test(
        "a length goes up to the next whole unit, and a whole one stays", arguments: [0, 1, 16383, 16384, 16385, 32768])
    func lengths(length: Int) {
        let padded = BandPayload.padded([UInt8](repeating: 1, count: length), room: 1 << 20)
        #expect(padded.count % BandPayload.paddingUnit == 0)
        #expect(padded.count >= length && padded.count - length < BandPayload.paddingUnit)
        #expect(padded[..<length].allSatisfy { $0 == 1 } && padded[length...].allSatisfy { $0 == 0 })
    }

    @Test("a band is never padded past the limit, nor shortened", arguments: [20_000, 32_767, 32_768, 10])
    func room(room: Int) {
        let bytes = [UInt8](repeating: 1, count: 20_000)
        #expect(BandPayload.padded(bytes, room: room).count == max(20_000, min(room, 32_768)))
    }

    @Test("a padded band parses as it was; a byte that is not zero, or one unit more, is refused")
    func parses() throws {
        let band = payload()
        let encoded = band.encoded()
        let padded = BandPayload.padded(encoded, room: 1 << 20)
        #expect(try BandPayload.parse(padded, allowedKinds: [.item]) == band)
        #expect(try BandPayload.parse(encoded, allowedKinds: [.item]) == band)
        for index in [encoded.count, padded.count - 1] {
            var bytes = padded
            bytes[index] = 1
            #expect(throws: BandFormatError.trailingBytes) { try BandPayload.parse(bytes, allowedKinds: [.item]) }
        }
        #expect(throws: BandFormatError.trailingBytes) {
            try BandPayload.parse(padded + [0], allowedKinds: [.item])
        }
        #expect(throws: BandFormatError.trailingBytes) {
            try BandPayload.parse(padded + [UInt8](repeating: 0, count: BandPayload.paddingUnit), allowedKinds: [.item])
        }
    }

    @Test("an edit that fits the step changes no size on the store, and every band there is a whole number of steps")
    func onTheStore() async throws {
        let house = await H.make(1)
        let device = house.devices[0]
        let id = UUID(uuidString: "11111111-0000-4000-8000-000000000001")!
        try await device.save(H.login(id, title: "a"))
        try await house.settle()
        func sizes() async throws -> [String: Int] {
            var sizes: [String: Int] = [:]
            for (name, bytes) in await house.base.allObjects {
                // The sealed payload alone: the context before it names the counter, whose length moves with its value.
                let envelope = try BandObject.parse(bytes).envelope
                sizes[name] = envelope.count - (try EnvelopeHeader.parse(envelope, expecting: .syncBand).payloadOffset)
            }
            return sizes
        }
        let before = try await sizes()
        #expect(before.count == 32 && Set(before.values).count == 1)
        try await device.edit(id) { $0.notes = String(repeating: "note ", count: 400) }
        #expect(try await device.sync().bandsWritten.count == 1)
        #expect(try await sizes() == before)
        try await device.edit(id) { $0.notes = String(repeating: "note ", count: 4_000) }
        try await device.sync()
        let after = try await sizes()
        let band = BandLocation(vaultID: H.vault, device: device.deviceID, index: try await device.band(of: id)).name
        let grown = try #require(after[band]) - (try #require(before[band]))
        #expect(grown > 0 && grown % BandPayload.paddingUnit == 0)
    }
}
