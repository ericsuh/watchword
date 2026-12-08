import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// The seventh review of ADR 0011's phase 1 (findings R7-1 and R7-4, and the fit's mutation gaps): what an own band's
/// size and fit decide, at the shipped constants and against a sealer that refuses past the envelope cap. Part of
/// "Adversarial: sync state (prototype)".
///
/// "Decision 3's adversary" is a device of the account that signs while trusted and is revoked later
/// (docs/02-architecture.md §2: in phase 1 a device of the account; in phase 2 any member, A4, or former member, A5).
extension AdversarialBandSyncTests {
    /// The envelope cap the scaled tests stand in for production's `Envelope.maximumLength` with.
    static let scaledCap = 256 << 10

    /// `client`'s engine over a sealer capped at `scaledCap`, with the limit that stands to it as the default does to
    /// the production cap (`CappedBandKeyring`).
    static func cappedEngine(_ client: BandTestClient, _ household: BandHousehold) -> BandSyncEngine {
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumBandLength = CappedBandKeyring.maximumBandLength(forCap: scaledCap)
        return BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
            transport: household.base, keyring: CappedBandKeyring(base: client.keyring, cap: scaledCap),
            merger: FakeItemMerger(keyring: client.keyring), configuration: configuration)
    }

    /// `m`'s band `index`, written on the transport full of genuine items of 16 KiB to just under `limit`: what a
    /// trusted device may write, with no revocation, upgrade or failed merge.
    static func fillWithItems(
        _ index: Int, of m: BandTestClient, limit: Int, _ household: BandHousehold,
        using generator: inout SeededGenerator
    ) async throws {
        var bytes: [UInt8] = []
        var records: [BandRecord] = []
        while true {
            let id = try await H.id(inBand: index, of: m, using: &generator)
            let item = H.stampedLogin(
                id, title: String(repeating: "M", count: 16 << 10), version: 1, device: m.deviceID)
            let row = try await m.keyring.sealItem(item)
            let candidate = records + [BandRecord(key: row.key, row: row, erasure: nil)]
            let next = try await m.signedBand(index: index, counter: 1, records: candidate)
            if next.count > limit - 64 { break }
            (records, bytes) = (candidate, next)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: m.deviceID, index: index).name, contents: bytes)
    }

    /// Review finding R7-1, at the shipped constants. The threat is decision 3's adversary (a trusted device; in phase
    /// 2 any member, A4) writing items that fill one band past what an envelope holds, or an honest household that
    /// does: no revocation, upgrade or failed merge is needed. The publish sealed first and measured afterwards, so at
    /// the default `maximumBandLength` the sealer's `EnvelopeError.tooLarge` left `sync()` before the fit or the
    /// `ownBandsTooLarge` report was reached, and every dirty band after it (here an ordinary edit in band 9) stayed
    /// unwritten at every sync. Now the size is decided on the plaintext under a bound certain to seal: band 5 is
    /// reported too large and band 9 is written.
    @Test("a band past the envelope cap at the default constants is reported, and the other bands are written")
    func defaultConstantsBandTooLarge() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB701)
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        var rows: [StoredRecord] = []
        for _ in 0..<33 {
            let id = try await H.id(inBand: 5, of: a, using: &generator)
            rows.append(
                StoredRecord(
                    recordID: id, kind: .item, vaultID: H.vault, keyID: keyID, version: 1, deviceID: a.deviceID,
                    envelope: Array(repeating: 0x5A, count: 2 << 20)))
        }
        try await a.store.commit(StoreChange(upserts: rows))
        let edit = try await H.id(inBand: 9, of: a, using: &generator)
        try await a.save(H.login(edit, title: "edit in band 9"))
        let report = try await a.sync()
        #expect(report.ownBandsTooLarge.map(\.index) == [5])
        #expect(report.bandsWritten.contains(9))
        #expect(try await a.state().dirtyBands == [5])
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        #expect(try await late.item(edit).title == "edit in band 9")
    }

    /// Review finding R7-1, scaled, as decision 3's adversary reaches it: a trusted device M writes its band 5 full of
    /// genuine items to just under the limit, and two readers join them. Each then saves an ordinary item in band 5
    /// and one in band 9. Under a sealer that refuses past the cap, as production's does, every sync of both readers
    /// used to throw, and neither band-9 edit reached anyone. Now band 5 is reported too large at each sync, and band
    /// 9 is written.
    @Test("one trusted device's full band of items never stalls a reader's other bands under a capped sealer")
    func fullBandOfItemsNeverStallsReaders() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB702)
        let (ea, eb) = (Self.cappedEngine(a, household), Self.cappedEngine(b, household))
        try await ea.sync()
        try await eb.sync()
        let m = await household.device(H.randomID(using: &generator))
        try await Self.fillWithItems(
            5, of: m, limit: CappedBandKeyring.maximumBandLength(forCap: Self.scaledCap), household,
            using: &generator)
        try await ea.sync()
        try await eb.sync()
        var edits: [UUID] = []
        for (client, engine) in [(a, ea), (b, eb)] {
            try await client.save(
                H.login(
                    try await H.id(inBand: 5, of: client, using: &generator),
                    title: "in 5 " + String(repeating: "a", count: 24 << 10)))
            let nine = try await H.id(inBand: 9, of: client, using: &generator)
            try await client.save(H.login(nine, title: "in 9"))
            edits.append(nine)
            for _ in 0..<2 {
                let report = try await engine.sync()
                #expect(report.ownBandsTooLarge.map(\.index) == [5])
            }
        }
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        for id in edits { #expect(try await late.item(id).title == "in 9") }
    }

    /// Review finding R7-1, enrolment. The same threat: after M filled its band 5, a device enrolling writes all N
    /// bands, band 5 holding M's items and an earlier device's. Under a capped sealer its first sync and every later
    /// one used to throw, so it never enrolled and nothing it wrote reached anyone; with a sealer that seals anything
    /// it reported band 5 but, never enrolled, wrote its 31 other bands again at every sync. Now it enrols on the bands
    /// it can write, band 5 stays dirty and reported, and a quiet sync writes nothing again.
    @Test("a device enrolling beside a band too large to write enrols, and writes its other bands once")
    func lateDeviceEnrolsBesideATooLargeBand() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB703)
        let ea = Self.cappedEngine(a, household)
        try await a.save(
            H.login(
                try await H.id(inBand: 5, of: a, using: &generator),
                title: "A in 5 " + String(repeating: "a", count: 24 << 10)))
        #expect(try await ea.sync().bandsWritten.contains(5))
        let m = await household.device(H.randomID(using: &generator))
        try await Self.fillWithItems(
            5, of: m, limit: CappedBandKeyring.maximumBandLength(forCap: Self.scaledCap), household,
            using: &generator)
        let fresh = await household.device(H.randomID(using: &generator))
        let engine = Self.cappedEngine(fresh, household)
        let first = try await engine.sync()
        #expect(first.ownBandsTooLarge.map(\.index) == [5])
        #expect(Set(first.bandsWritten) == Set(0..<32).subtracting([5]))
        #expect(try await engine.currentState().enrolled)
        for _ in 0..<2 {
            let quiet = try await engine.sync()
            #expect(quiet.bandsWritten.isEmpty && quiet.ownBandsTooLarge.map(\.index) == [5])
        }
    }
}
