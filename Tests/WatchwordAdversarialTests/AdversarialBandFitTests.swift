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

    /// Review finding R7-1, the sealer's own refusal: the bound on what sealing adds is exact for this format, but a
    /// sealer may refuse below the limit the engine was given (a limit configured above the cap, or a later envelope
    /// whose header is longer). The threat is the same as above, a band filled past what the sealer seals; the sealer's
    /// `EnvelopeError.tooLarge` counts as a band too large, never a throw, and the publish writes the other bands.
    @Test("a sealer's refusal for size is a band too large, and the other bands are written")
    func sealerRefusalIsTooLarge() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB708)
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumBandLength = CappedBandKeyring.maximumBandLength(forCap: Self.scaledCap) + (64 << 10)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: CappedBandKeyring(base: a.keyring, cap: Self.scaledCap),
            merger: FakeItemMerger(keyring: a.keyring), configuration: configuration)
        try await engine.sync()
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let id = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.store.commit(
            StoreChange(upserts: [
                StoredRecord(
                    recordID: id, kind: .item, vaultID: H.vault, keyID: keyID, version: 1, deviceID: a.deviceID,
                    envelope: Array(repeating: 0x5A, count: Self.scaledCap + (16 << 10)))
            ]))
        let edit = try await H.id(inBand: 9, of: a, using: &generator)
        try await a.save(H.login(edit, title: "edit in band 9"))
        let report = try await engine.sync()
        #expect(report.ownBandsTooLarge.map(\.index) == [5])
        #expect(report.bandsWritten == [9])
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

    /// Review finding R8-2. The threat is decision 3's adversary M (a trusted device; in phase 2 any member, A4) whose
    /// items, merged here, take this device's store's records in one band past the limit, or an honest household
    /// whose joined records do; then any edit of this device's there. The band stays dirty and too large, and every
    /// later sync, quiet or not, fetched its own copy whole (up to 64 MiB at the default limit), joined it and encoded
    /// it `log2(slots) + 1` times before finding it too large again: M filling k bands cost each device editing in them
    /// k such downloads at every sync. Now a band whose store records alone pass the room is decided too large from the
    /// store, once its own copy has been joined over the store's records as they are (review finding R9-1): reported
    /// at every sync, its own copy fetched once after the store changed and never at a quiet sync, uploaded never, and
    /// written once the store's records shrink.
    @Test("a band too large for its store's records is reported at every sync and not fetched at a quiet one")
    func tooLargeBandIsNotFetchedAtEverySync() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x8E03)
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = 64 << 10 }
        try await engine.sync()
        let first = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(first, title: "in band 5"))
        #expect(try await engine.sync().bandsWritten == [5])
        // Rows merged from another device push band 5 past the limit; an edit there makes it dirty.
        var rows: [StoredRecord] = []
        for _ in 0..<5 {
            let id = try await H.id(inBand: 5, of: a, using: &generator)
            rows.append(
                StoredRecord(
                    recordID: id, kind: .item, vaultID: H.vault, keyID: keyID, version: 1, deviceID: H.deviceIDs[1],
                    envelope: Array(repeating: 0x5A, count: 16 << 10)))
        }
        try await a.store.commit(StoreChange(upserts: rows))
        try await a.edit(first) { $0.title = "edited" }
        for round in 0..<3 {
            let report = try await engine.sync()
            #expect(report.ownBandsTooLarge.map(\.index) == [5])
            // The first publish after the store changed joins the band's own copy over it; a quiet one fetches nothing.
            #expect(report.fetched == (round == 0 ? 1 : 0), "round \(round)")
            #expect(report.uploadedBytes == 0 && report.bandsWritten.isEmpty)
        }
        #expect(try await engine.currentState().dirtyBands == [5])
        // Once the store's records fit again, the band is written, the edit with it.
        try await a.store.commit(StoreChange(deletions: rows.map(\.key)))
        let written = try await engine.sync()
        #expect(written.bandsWritten == [5] && written.ownBandsTooLarge.isEmpty)
        let band = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(band.records.contains { $0.key.recordID == first && $0.row != nil })
    }

    /// Review 8's note on R7-1's boundary: a mutant that made the publish's size check and the fit's search strict
    /// (`<` for `<=`) survived every band suite. The threat is decision 3's adversary M (a trusted device; in phase 2
    /// any member, A4), or a household, whose items bring a band's plaintext to exactly the room `maximumBandLength`
    /// leaves after sealing's overhead: a strict check would leave a band that fits unwritten (this device's edits
    /// there reaching nobody) or defer a hand-on that fits, and a check one byte loose would write a band past the cap.
    /// Under a sealer capped as production's is, a plaintext of exactly the room is written whole, with its slot where
    /// it has one; one byte more is too large without a slot, and defers the slot with one. With two slots, the store's
    /// records and the first slot fill the room exactly: the fit takes that slot and defers the second, which reaches
    /// the fit's own boundary (`fitted`'s whole-count check over the slots less one) as well as the publish's.
    @Test(
        "a band whose plaintext is exactly the room is written whole, and one byte more is not",
        arguments: [0, 1, 2])
    func bandAtExactlyTheRoom(slotCount: Int) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB801 + UInt64(slotCount))
        let engine = Self.cappedEngine(a, household)
        let index = 5
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let room =
            CappedBandKeyring.maximumBandLength(forCap: Self.scaledCap)
            - BandSyncEngine.sealingOverhead(
                at: BandLocation(vaultID: H.vault, device: a.deviceID, index: index), keyID: keyID,
                bandCount: a.bandCount)
        var slotLengths: [Int] = []
        if slotCount > 0 {
            // Entries of a kind this device does not carry that its own band keeps: slots the fit takes or defers.
            var state = try await a.state()
            for _ in 0..<slotCount {
                let slotID = try await H.id(inBand: index, of: a, using: &generator)
                let status = try await H.status([3, 4, 5], slotID, version: 1, by: a)
                let entry = OpaqueBandRecord(BandRecord(key: status.key, row: status, erasure: nil))
                state.stash[StashKey(recordID: slotID, rawKind: entry.rawKind, carriedBy: a.deviceID)] =
                    StashedEntries(counter: 1, records: [entry])
                slotLengths.append(entry.storedLength)
            }
            await a.stateStore.tamper(vaultID: H.vault, state)
        }
        // The store's records and the first slot (the slots are alike, so whichever comes first) fill the room.
        let takenLength = slotLengths.first ?? 0
        #expect(Set(slotLengths).count <= 1)
        let id = try await H.id(inBand: index, of: a, using: &generator)
        let probe = StoredRecord(
            recordID: id, kind: .item, vaultID: H.vault, keyID: keyID, version: 1, deviceID: a.deviceID, envelope: [0])
        let exactEnvelope =
            room - BandPayload.headerLength(bandCount: a.bandCount) - takenLength - BandPayload.entryPrefixLength
            - (BandPayload.encodedLength(of: probe) - 1)
        func row(version: UInt64, envelope: Int) -> StoredRecord {
            StoredRecord(
                recordID: id, kind: .item, vaultID: H.vault, keyID: keyID, version: version, deviceID: a.deviceID,
                envelope: Array(repeating: 0x5A, count: envelope))
        }
        try await a.store.commit(StoreChange(upserts: [row(version: 1, envelope: exactEnvelope)]))
        let exact = try await engine.sync()
        #expect(exact.bandsWritten == [index] && exact.ownBandsTooLarge.isEmpty)
        #expect(exact.handOnDeferred == max(slotCount - 1, 0))
        let band = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        #expect(band.passedOverRecords.count == min(slotCount, 1))
        try await a.store.commit(StoreChange(upserts: [row(version: 2, envelope: exactEnvelope + 1)]))
        let over = try await engine.sync()
        if slotCount > 0 {
            #expect(over.bandsWritten == [index] && over.ownBandsTooLarge.isEmpty && over.handOnDeferred == slotCount)
        } else {
            #expect(over.bandsWritten.isEmpty && over.ownBandsTooLarge.map(\.index) == [index])
        }
    }

    /// A's band `index` with its hand-on of M's full band part deferred, waiting (`handOnWaiting`), under a band limit
    /// of 17 KiB: decision 3's adversary M, while trusted, fills the band to just under the limit for every older
    /// reader to hand on once it is revoked, and A has an item of its own there.
    static func waitingBand(
        _ index: Int, seed: UInt64
    ) async throws -> (BandHousehold, BandTestClient, BandSyncEngine, SeededGenerator) {
        var (household, a, generator) = try await H.passingReader(seed: seed)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let m = await household.device(H.randomID(using: &generator))
        _ = try await Self.fill(index, of: m, limit: limit, household, using: &generator)
        try await reader.sync()
        await household.keys.retire(device: m.deviceID)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "A's own"))
        #expect(try await reader.sync().handOnDeferred > 0)
        #expect(try await reader.currentState().handOnWaiting[index] != nil)
        #expect(try await reader.sync().bandsWritten.isEmpty)
        return (household, a, reader, generator)
    }

    /// Review finding R7-4. The threat is decision 3's adversary M, while trusted, filling one band to just under the
    /// limit for every older reader to hand on once it is revoked; A's hand-on of it waits, part deferred. A waiting
    /// band was written again whenever its store's records changed, a merge of another device's edit included, so each
    /// such merge cost A a whole band's upload with no edit of its own: departure 12's lazy writing undone for exactly
    /// the fullest bands. A store that grew cannot make more of what waits fit, so now the band is written again only
    /// when more of it would fit than the band holds.
    @Test("a waiting band is not written again for a merge that leaves no more room")
    func waitingBandNotRewrittenForMerges() async throws {
        let index = 5
        var (household, _, reader, generator) = try await Self.waitingBand(index, seed: 0xB704)
        let b = await household.device(H.randomID(using: &generator))
        for n in 0..<3 {
            let id = try await H.id(inBand: index, of: b, using: &generator)
            try await b.save(H.login(id, title: "B \(n)"))
            try await b.sync()
            let report = try await reader.sync()
            #expect(report.applied > 0 && report.bandsWritten.isEmpty)
        }
    }

    /// Review finding R7-4, the other side: a merge that leaves more room writes the waiting band again, with no edit
    /// of A's. B writes a large item into the band, which A merges (no write: the store grew); A's next edit there
    /// writes the band beside it, deferring more. B then deletes the item, and A's merge of the deletion shrinks the
    /// store's records below what that write measured, so more of what waits fits. Threat as above.
    @Test("a waiting band is written again once a merge leaves room for more of it")
    func waitingBandWrittenOnceAMergeLeavesRoom() async throws {
        let index = 5
        var (household, a, reader, generator) = try await Self.waitingBand(index, seed: 0xB705)
        let b = await household.device(H.randomID(using: &generator))
        let large = try await H.id(inBand: index, of: b, using: &generator)
        try await b.save(H.login(large, title: String(repeating: "B", count: 4 << 10)))
        try await b.sync()
        let grown = try await reader.sync()
        #expect(grown.applied > 0 && grown.bandsWritten.isEmpty)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "A beside"))
        #expect(try await reader.sync().bandsWritten == [index])
        let beside = try #require(try await reader.currentState().handOnWaiting[index]?.handedOn)
        try await b.delete(large)
        try await b.sync()
        let shrunk = try await reader.sync()
        #expect(shrunk.applied > 0 && shrunk.bandsWritten == [index])
        let after = try await reader.currentState().handOnWaiting[index]?.handedOn ?? .max
        #expect(after > beside)
    }

    /// Review finding R7-4, at the boundary: a merge that changes the store's records but leaves the fit exactly as the
    /// write made it writes nothing. Decision 3's adversary M, while trusted, writes six entries into band 5 for every
    /// older reader to hand on once it is revoked, each larger than an item; A's limit leaves room for its own item and
    /// four of them, 40 bytes short of a fifth. B's edit in the band grows the store's records by less than that room:
    /// the same four fit, and the band is not written again.
    @Test("a waiting band is not written again for a merge that leaves its fit as it was")
    func waitingBandNotRewrittenForAnEqualFit() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xB710)
        let index = 5
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "A's own"))
        try await a.sync()
        let m = await household.device(H.randomID(using: &generator))
        let ids = try await Self.fill(
            index, of: m, limit: 64 << 10, count: 6, envelopeLength: 4 << 10, household, using: &generator)
        try await a.sync()
        let keyID = try await m.keyring.currentKeyID(vaultID: H.vault)
        let entries = ids.map { id in
            OpaqueBandRecord(
                BandRecord(
                    key: H.statusKey(id),
                    row: StoredRecord(
                        recordID: id, kind: .scanStatus, vaultID: H.vault, keyID: keyID, version: 1,
                        deviceID: m.deviceID, envelope: Array(repeating: 0x5A, count: 4 << 10)),
                    erasure: nil))
        }.sorted { $0.recordID.precedes($1.recordID) }
        var rows: [BandRecord] = []
        for row in try await a.store.records(in: H.vault, kind: .item) where try await a.band(of: row.recordID) == index
        {
            rows.append(BandRecord(key: row.key, row: row, erasure: nil))
        }
        let fourth = BandPayload(
            vaultID: H.vault, device: a.deviceID, index: index, bandCount: a.bandCount, counter: 0,
            counters: Array(repeating: 0, count: a.bandCount), records: rows,
            passedOverRecords: Array(entries.prefix(4))
        ).encoded().count
        let overhead = BandSyncEngine.sealingOverhead(
            at: BandLocation(vaultID: H.vault, device: a.deviceID, index: index), keyID: keyID,
            bandCount: a.bandCount)
        let limit = fourth + overhead + entries[4].storedLength - 40
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        await household.keys.retire(device: m.deviceID)
        let handOn = try await reader.sync()
        #expect(handOn.bandsWritten.contains(index) && handOn.handOnDeferred == 2)
        #expect(try await reader.currentState().handOnWaiting[index]?.handedOn == 4)
        let b = await household.device(H.randomID(using: &generator))
        try await b.save(H.login(try await H.id(inBand: index, of: b, using: &generator), title: "B"))
        try await b.sync()
        let merged = try await reader.sync()
        #expect(merged.applied > 0 && merged.bandsWritten.isEmpty)
    }

    /// The waiting state's end (mutation `N_waiting_never_cleared`): a band whose write takes everything it keeps
    /// stops waiting, and is not written again at the next sync. A's band waits under a 16 KiB limit; the same state
    /// under a limit with room for all of it is written once, whole, and then left alone. Threat as above.
    @Test("a waiting band written whole stops waiting")
    func waitingBandWrittenWholeStopsWaiting() async throws {
        let index = 5
        let (household, a, _, _) = try await Self.waitingBand(index, seed: 0xB706)
        let roomy = H.engine(of: a, transport: household.base) { $0.maximumBandLength = 64 << 10 }
        let whole = try await roomy.sync()
        #expect(whole.bandsWritten == [index] && whole.handOnDeferred == 0)
        #expect(try await roomy.currentState().handOnWaiting.isEmpty)
        #expect(try await roomy.sync().bandsWritten.isEmpty)
    }

    /// The fit's order beyond its first place (mutation `N_retired_carried_after_own_handon`): a version of a kind this
    /// device carries, kept for a retired carrier, goes before an entry of a kind it does not carry that its own band
    /// handed on before (`handOnSlots`). The threat is decision 3's adversary M, while trusted, writing a `scanStatus`
    /// version A could not join beside A's own earlier hand-on of an ignorable kind nobody carries (raw value 77), then
    /// being revoked, so that A's next write has room for one of the two. The version a reader of its kind can join is
    /// the one written (ADR 0011, the invariant); the entry of the kind nobody carries waits in A's stash. A's state is
    /// set up directly, and A publishes without pulling, so that no join or read changes what the fit is given.
    @Test("a retired carrier's version of a carried kind is fitted before this device's own hand-on of another kind")
    func retiredCarriedFittedBeforeOwnUncarried() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xB707)
        let index = 5
        let m = await household.device(H.randomID(using: &generator))
        let carriedID = try await H.id(inBand: index, of: m, using: &generator)
        let ownID = try await H.id(inBand: index, of: m, using: &generator)
        let carriedRow = try await H.status(Array(repeating: 1, count: 1000), carriedID, version: 1, by: m)
        let carried = OpaqueBandRecord(BandRecord(key: carriedRow.key, row: carriedRow, erasure: nil))
        let ownRow = try await H.status(Array(repeating: 2, count: 1000), ownID, version: 1, by: m)
        let ownEntry = OpaqueBandRecord(BandRecord(key: ownRow.key, row: ownRow, erasure: nil))
        let uncarried = OpaqueBandRecord(
            recordID: ownID, rawKind: 77, entry: ownEntry.entry, version: ownEntry.version)
        await household.keys.retire(device: m.deviceID)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "A's edit"))
        var state = try await a.state()
        // M's version opened on A (its merge is what failed), so it is marked opened: only an opened version is
        // written (review finding R10-1).
        state.stash[StashKey(recordID: carriedID, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: m.deviceID)] =
            StashedEntries(counter: 1, records: [carried], opened: [carried])
        state.stash[StashKey(recordID: ownID, rawKind: 77, carriedBy: a.deviceID)] =
            StashedEntries(counter: 1, records: [uncarried])
        await a.stateStore.tamper(vaultID: H.vault, state)
        // Room for the store's records and one of the two slots, not both.
        var rows: [BandRecord] = []
        for row in try await a.store.records(in: H.vault, kind: .item) where try await a.band(of: row.recordID) == index
        {
            rows.append(BandRecord(key: row.key, row: row, erasure: nil))
        }
        let storePlaintext = BandPayload(
            vaultID: H.vault, device: a.deviceID, index: index, bandCount: a.bandCount, counter: 0,
            counters: Array(repeating: 0, count: a.bandCount), records: rows
        ).encoded().count
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let overhead = BandSyncEngine.sealingOverhead(
            at: BandLocation(vaultID: H.vault, device: a.deviceID, index: index), keyID: keyID,
            bandCount: a.bandCount)
        let limit = storePlaintext + overhead + carried.storedLength * 3 / 2
        let reader = H.engine(of: a, transport: household.base, carrying: true) { $0.maximumBandLength = limit }
        let report = try await reader.publish()
        #expect(report.bandsWritten == [index] && report.handOnDeferred == 1)
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(band.records.contains { $0.key == carriedRow.key && $0.row == carriedRow })
        #expect(band.passedOverRecords.isEmpty)
    }

    /// Review finding R7-1, enrolment, the other way to stay unenrolled: A1 (the sync store) fails every fetch of one
    /// name under a new device's prefix, so that band is never joined and never written (`ownBandsNotJoined`) and the
    /// device does not enrol. Before enrolment a publish marked every band dirty, so each sync wrote the 31 bands it
    /// had written already; now it marks only the bands not written yet, and the device enrols once the store serves
    /// the last one.
    @Test("a device that cannot enrol yet does not write its written bands again")
    func unenrolledDeviceWritesOnlyUnwrittenBands() async throws {
        var (household, _, generator) = try await H.passingReader(seed: 0xB709)
        let fresh = await household.device(H.randomID(using: &generator))
        let hostile = HostileBandTransport(base: household.base)
        let unread = BandLocation(vaultID: H.vault, device: fresh.deviceID, index: 3)
        await hostile.makeUnreadable(prefix: unread.name)
        let engine = H.engine(of: fresh, transport: hostile)
        let first = try await engine.sync()
        #expect(first.bandsWritten.count == fresh.bandCount - 1 && first.ownBandsNotJoined == [unread])
        #expect(try await !engine.currentState().enrolled)
        let second = try await engine.sync()
        #expect(second.bandsWritten.isEmpty && second.ownBandsNotJoined == [unread])
        await hostile.heal()
        #expect(try await engine.sync().bandsWritten == [3])
        #expect(try await engine.currentState().enrolled)
    }
}
