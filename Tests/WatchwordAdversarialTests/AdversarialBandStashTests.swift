import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// The fifth review of ADR 0011's phase 1 (findings R5-1 to R5-6, Info A, B and E): what a device that passes a kind
/// over keeps, writes on and joins, against the adversaries that can bend it. Part of "Adversarial: sync state
/// (prototype)".
///
/// "Decision 3's adversary" is a device of the account (stolen, or with a buggy client) that signs while trusted and
/// is revoked later (docs/02-architecture.md §2: in phase 1 a device of the account; in phase 2 any member, A4, or
/// former member, A5). A1 is the sync store, which holds no key and can list, withhold, bury and create objects.
extension AdversarialBandSyncTests {
    /// Review finding R5-1. The threat is decision 3's adversary, while trusted, sealing a version of a passed-over
    /// record whose join with the genuine one fails, at a version above it or equal to it; the same happens honestly
    /// when two devices' concurrent versions join over the payload limit (F1.4, SEC9). G and R, devices of the later
    /// version, write concurrent versions of one `scanStatus` record; A, of the earlier version, passes both over and,
    /// once both are revoked, hands them on side by side. A then upgrades, and its merge of the two fails. Reading its
    /// own band, A used to judge the two entries as one carrier's successive versions (the higher "holds" the lower):
    /// one was written in place of the store's version and the other left every band anyone reads, or, at equal
    /// versions, the band waited for good and A's own edits there reached nobody. Now a version A cannot join is
    /// written beside the store's, "holds" is believed only of one writer's versions, and every version it carries
    /// unjoined is reported.
    @Test(
        "an upgrade writes two revoked carriers' versions whose join fails side by side, and never stalls",
        arguments: [false, true])
    func upgradeCarriesUnjoinableVersionsBeside(_ equalVersions: Bool) async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9801 &+ (equalVersions ? 1 : 0))
        let recordID = H.randomID(using: &generator)
        let (g, r) = (H.randomID(using: &generator), H.randomID(using: &generator))
        for (device, observation, version) in [(g, UInt8(1), UInt64(equalVersions ? 1 : 2)), (r, UInt8(2), 1)] {
            try await H.publishStatus(
                [observation], recordID, version: version, by: await household.statusDevice(device))
        }
        #expect(try await a.sync().passedOver == 2)
        for retired in [g, r] {
            await household.keys.retire(device: retired)
            try await a.sync()
        }
        let upgraded = H.engine(
            of: a, transport: household.base, carrying: true, switchboard: MergeSwitch(failing: [recordID]))
        try await upgraded.sync()
        let index = try await a.band(of: recordID)
        let itemID = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(itemID, title: "edited after the upgrade"))
        var (written, carried) = (0, Set<RecordKey>())
        for _ in 0..<3 {
            let report = try await upgraded.sync()
            #expect(!report.ownBandsNotJoined.contains { $0.index == index })
            if report.bandsWritten.contains(index) { written += 1 }
            carried.formUnion(report.carriedUnjoined)
        }
        #expect(written >= 1)
        #expect(carried == [H.statusKey(recordID)])
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await H.observations(recordID, in: late) == [1, 2])
        #expect(await late.store.record(RecordKey(recordID: itemID, kind: .item)) != nil)
    }

    /// Review finding R5-2. A1 (or a member on a file provider, A4, who can add copies) buries a carrier's band copy
    /// behind more copies than a fetch reads, while a second installation of the carrier wrote a later counter without
    /// having read it. The reader read the later copy and left the earlier one unread; a read like that used to replace
    /// what the stash kept of the carrier, so once the carrier was revoked its earlier entry was on no band anyone
    /// reads. A read that left a copy unread now only adds.
    @Test("a carrier's band read with a copy left unread only adds to the stash")
    func copyLeftUnreadOnlyAdds() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9803)
        let recordID = H.randomID(using: &generator)
        let c = await household.device(H.randomID(using: &generator))
        let location = try await household.writeStatusBand(
            [try await H.status([1], recordID, version: 1, by: c)], by: c, counter: 10)
        #expect(try await a.sync().passedOver == 1)
        let ten = try #require(await household.base.allObjects[location.name])
        let eleven = try await c.signedBand(
            index: location.index, counter: 11,
            records: [
                BandRecord(
                    key: H.statusKey(recordID), row: try await H.status([2], recordID, version: 1, by: c), erasure: nil)
            ])
        await household.base.delete(location.name)
        await household.base.tamper(location.name, contents: eleven)
        for n in 0..<15 { await household.base.plantCopy(location.name, contents: [0xBA, 0xD0, UInt8(n)]) }
        await household.base.plantCopy(location.name, contents: ten)
        try await a.sync()
        #expect(H.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()).count == 2)
        await household.keys.retire(device: c.deviceID)
        try await a.sync()
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await H.observations(recordID, in: late) == [1, 2])
    }

    /// Review finding R5-4. A1, or a provider that cannot list one device's folder (a damaged directory, a coordination
    /// timeout; in phase 2 a member with write access to the folder, A4), makes B's prefix fail to list, or fills it
    /// past what a listing reads (`listingTooLarge`). That used to
    /// end A's whole sync, its own edits included. Now B alone is left for later and reported, A joins C's bands and
    /// publishes its own edit, and once B's folder lists again A joins B's.
    @Test("one device's folder that cannot be listed defers that device alone", arguments: [false, true])
    func unlistableDeviceDeferredAlone(_ tooLarge: Bool) async throws {
        let household = await H.make(3)
        let (b, c) = (household.devices[1], household.devices[2])
        try await household.settle()
        let hostile = HostileBandTransport(base: household.base)
        let a = BandTestClient(
            deviceID: household.devices[0].deviceID, vaultID: H.vault, keys: household.keys, transport: hostile,
            store: household.devices[0].store, stateStore: household.devices[0].stateStore)
        var generator = SeededGenerator(seed: 0x9804)
        let (fromB, fromC, fromA) = (
            H.randomID(using: &generator), H.randomID(using: &generator), H.randomID(using: &generator)
        )
        try await b.save(H.login(fromB, title: "from B"))
        try await b.sync()
        try await c.save(H.login(fromC, title: "from C"))
        try await c.sync()
        try await a.save(H.login(fromA, title: "from A"))
        let prefix = BandLocation.prefix(H.vault, device: b.deviceID)
        await hostile.makeUnlistable(prefix: prefix, error: tooLarge ? .listingTooLarge(prefix) : nil)
        let report = try await a.sync()
        #expect(report.listingsDeferred == [b.deviceID])
        #expect(report.missing.allSatisfy { $0.device != b.deviceID })
        #expect(try await a.item(fromC).title == "from C")
        #expect(await a.store.record(RecordKey(recordID: fromB, kind: .item)) == nil)
        try await c.sync()
        #expect(try await c.item(fromA).title == "from A")
        await hostile.heal()
        #expect(try await a.sync().listingsDeferred.isEmpty)
        #expect(try await a.item(fromB).title == "from B")
    }

    /// Review finding R5-6. Decision 3's adversary M fills one band with passed-over entries to just under
    /// `maximumBandLength` while trusted; A, of the earlier version, keeps them, and M is revoked. A's hand-on writes
    /// M's entries beside A's own records, which used to pass the limit, so the band was never written again and A's
    /// own edits there reached nobody, for good. Now the store's own records come first and the hand-on fills what
    /// room is left: A's edit is published, and what did not fit stays in the stash.
    @Test("a revoked signer's passed-over entries never keep an own band's edits from being published")
    func handOnNeverBlocksOwnEdits() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9806)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let m = await household.device(H.randomID(using: &generator))
        let keyID = try await m.keyring.currentKeyID(vaultID: H.vault)
        let index = 5
        var records: [BandRecord] = []
        var bytes: [UInt8] = []
        while true {
            let id = try await H.id(inBand: index, of: m, using: &generator)
            let row = StoredRecord(
                recordID: id, kind: .scanStatus, vaultID: H.vault, keyID: keyID, version: 1, deviceID: m.deviceID,
                envelope: Array(repeating: 0x5A, count: 1024))
            let candidate = records + [BandRecord(key: H.statusKey(id), row: row, erasure: nil)]
            let next = try await m.signedBand(index: index, counter: 1, records: candidate)
            if next.count > limit - 64 { break }
            (records, bytes) = (candidate, next)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: m.deviceID, index: index).name, contents: bytes)
        #expect(try await reader.sync().passedOver == records.count)
        await household.keys.retire(device: m.deviceID)
        let itemID = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(itemID, title: "edited beside the hand-on"))
        let report = try await reader.sync()
        #expect(report.bandsWritten.contains(index) && report.ownBandsTooLarge.isEmpty)
        #expect(report.handOnDeferred > 0)
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        #expect(try await late.item(itemID).title == "edited beside the hand-on")
        let kept = try await reader.currentState().stash.keys.filter { $0.carriedBy == m.deviceID }
        #expect(kept.count == records.count)
    }

    /// Review findings R5-1 and R7-2, the quarantine's release. B's version of X is kept aside here (A's merge of it
    /// failed). B's later version reaches A through C's band while A1 keeps B's folder from listing, and then through
    /// B's own band. A later version says nothing of what the kept one held, whoever carries it: its writer's store may
    /// have been rolled back (A8), so that its later version need not contain the earlier one. The entry stays for the
    /// person (ADR 0011, the invariant's exit 3).
    @Test("a version kept aside stays in the quarantine when a later version is joined, whoever carries it")
    func quarantineKeptPastLaterVersions() async throws {
        let household = await H.make(3)
        let (b, c) = (household.devices[1], household.devices[2])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x980C)
        let x = H.randomID(using: &generator)
        try await b.save(H.login(x, title: "B's first"))
        try await household.settle()
        try await b.edit(x) { $0.title = "B's second" }
        try await b.sync()
        let hostile = HostileBandTransport(base: household.base)
        let switchboard = MergeSwitch(failing: [x])
        let a = household.devices[0]
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: hostile,
            keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        try await engine.pull()
        let kept = try await engine.currentState().quarantine
        #expect(kept.count == 1 && kept.allSatisfy { $0.carriedBy == b.deviceID })
        await switchboard.heal()
        try await b.edit(x) { $0.title = "B's third" }
        try await b.sync()
        // C joins it, and writes the band it falls in for an edit of its own: merging alone writes nothing.
        try await c.pull()
        try await c.save(H.login(try await H.id(inBand: try await c.band(of: x), of: c, using: &generator)))
        try await c.sync()
        await hostile.makeUnlistable(prefix: BandLocation.prefix(H.vault, device: b.deviceID))
        try await engine.pull()
        #expect(try await a.item(x).title == "B's third")
        #expect(try await engine.currentState().quarantine == kept)
        await hostile.heal()
        try await engine.pull()
        #expect(try await engine.currentState().quarantine == kept)
    }

    /// Review findings R5-1, R7-2 and Info G, the release rule itself. Decision 3's adversary, while trusted, carries
    /// in its band a version of X that names another device as its writer (the entry's writer is the carrier's claim:
    /// it holds the vault key and seals what it likes), and the reader's merge of it fails, so it is kept aside. No
    /// later version takes it out: not one naming the same writer brought by the same carrier, not one the named
    /// writer's own band brings, and not the carrier's own later version, which its band may carry beside the earlier
    /// one after its store was rolled back (A8 on the carrier). Only the same bytes, joined, do, whoever brings them
    /// (ADR 0011, the invariant's exit 1). The end-to-end paths cannot reach these cases apart from each other, so the
    /// rule is checked where it is made.
    @Test(
        "a kept version leaves the quarantine only for the same bytes joined",
        arguments: [
            ("same carrier, a writer it names", false),
            ("the named writer's band, another carrier's entry", false),
            ("the carrier's own later version", false),
            ("the same bytes from another carrier", true),
            ("the same bytes from the carrier", true),
        ])
    func releaseNeedsTheSameBytes(_ path: String, released: Bool) throws {
        var generator = SeededGenerator(seed: 0x9C61)
        let (carrier, writer) = (H.randomID(using: &generator), H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        func version(_ number: UInt64, by device: UUID) -> BandRecord {
            let key = RecordKey(recordID: x, kind: .item)
            let row = StoredRecord(
                recordID: x, kind: .item, vaultID: H.vault, keyID: H.vault, version: number, deviceID: device,
                envelope: [UInt8(number), 0x6B])
            return BandRecord(key: key, row: row, erasure: nil)
        }
        let (kept, joined): (QuarantinedRecord, BandRecord) =
            switch path {
            case "same carrier, a writer it names", "the named writer's band, another carrier's entry":
                (QuarantinedRecord(record: version(1, by: writer), carriedBy: carrier), version(2, by: writer))
            case "the carrier's own later version":
                (QuarantinedRecord(record: version(1, by: carrier), carriedBy: carrier), version(2, by: carrier))
            default:
                (QuarantinedRecord(record: version(1, by: carrier), carriedBy: carrier), version(1, by: carrier))
            }
        var state = BandSyncState(vaultID: H.vault, bandCount: 16)
        state.quarantine = [kept]
        BandSyncEngine.release(joined: joined, in: &state)
        #expect(state.quarantine.isEmpty == released, "\(path)")
    }

    /// Review finding R5-3. Decision 3's adversary (in phase 2 any member, A4) fills a band with passed-over entries,
    /// each a new record, for every reader to keep. Keeping each used to filter the whole stash for its carrier's
    /// share, so a band of K entries over a stash of S cost K × S, a reader's sync slowed by every entry any carrier
    /// had left. Now a carrier's share is kept beside the stash and looked up: the pull's stash work is counted, not
    /// timed (`BandStashMeter`), and stays within a few operations per entry read and per entry held.
    @Test("keeping a band's passed-over entries costs a lookup each, whatever the stash holds")
    func keepCostsALookupPerEntry() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9808)
        let c = await household.device(H.randomID(using: &generator))
        let (held, read) = (600, 200)
        guard var state = await a.stateStore.loadBandState(vaultID: H.vault, set: .items) else {
            Issue.record("no band state")
            return
        }
        for n in 0..<held {
            let id = H.randomID(using: &generator)
            let entry = OpaqueBandRecord(
                recordID: id, rawKind: EnvelopeKind.scanStatus.rawValue, entry: [0, UInt8(n % 251)], version: 1)
            state.stash[StashKey(recordID: id, rawKind: entry.rawKind, carriedBy: c.deviceID)] = StashedEntries(
                counter: 1, records: [entry])
        }
        await a.stateStore.saveBandState(state)
        let index = 7
        var rows: [StoredRecord] = []
        for n in 0..<read {
            let id = try await H.id(inBand: index, of: c, using: &generator)
            rows.append(try await H.status([UInt8(n % 251)], id, version: 1, by: c))
        }
        try await household.writeStatusBand(rows, by: c, counter: 2)
        let (report, operations) = try await BandStashMeter.counting { try await a.pull() }
        #expect(report.passedOver == read && report.stashFull == 0)
        // The meter counts in a debug build only: a release build would count nothing and pass vacuously.
        #if DEBUG
            #expect(operations > 0)
        #endif
        #expect(operations <= 6 * (held + read))
    }

    /// Review Info E. Decision 3's adversary, while trusted, writes passed-over entries of up to `maximumRecordLength`
    /// each, a few at a time in later bands that keep what earlier ones held: the stash held 4,096 entries a carrier
    /// whatever their size, gigabytes once phase 2 persists it. A carrier's share is now bounded in bytes too
    /// (`maximumStashedBytesPerDevice`). What passes it is not kept, never silently: the report counts it
    /// (`stashFull`), and it stays in its carrier's bands, where a device that carries the kind reads it, and which
    /// this device fetches again at its next sync (`stashFullReadAgain`). Not "never lost": a carrier revoked before
    /// any device kept or joined it takes it with it (ADR 0011, the invariant).
    @Test(
        "a carrier's share of the stash is bounded in bytes, and what it cannot keep is reported and left in its bands")
    func stashBoundedInBytes() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9809)
        let limit = 4 << 10
        let reader = H.engine(of: a, transport: household.base) { $0.maximumStashedBytesPerDevice = limit }
        let c = await household.device(H.randomID(using: &generator))
        let index = 9
        var ids: [UUID] = []
        var rows: [StoredRecord] = []
        var refused = 0
        for counter in UInt64(1)...3 {
            for _ in 0..<3 {
                let id = try await H.id(inBand: index, of: c, using: &generator)
                ids.append(id)
                rows.append(try await H.status(Array(repeating: UInt8(ids.count), count: 900), id, version: 1, by: c))
            }
            // Each band holds everything C holds in it, as C's own would.
            try await household.writeStatusBand(rows, by: c, counter: counter)
            refused = try await reader.sync().stashFull
        }
        let state = try await reader.currentState()
        let kept = ids.filter { !H.stashed($0, kind: .scanStatus, from: c.deviceID, in: state).isEmpty }
        #expect(state.stash.share(of: c.deviceID).bytes <= limit)
        #expect(refused > 0 && kept.count + refused == ids.count)
        let carrier = await household.statusDevice(H.randomID(using: &generator))
        try await carrier.engine.pull()
        for id in ids { #expect(try await H.observations(id, in: carrier) != nil) }
    }

    /// Review finding R6-4. The threat is decision 3's adversary, or an honest device of a later version with more
    /// observations than this device's share of the stash, whose entries this device cannot all keep. The band's token
    /// used to be accepted all the same, so what was not kept was never read again: not when room freed up (a
    /// revocation adds a share), and not after its carrier was revoked, when no reader fetches its bands any more and a
    /// later device found one record of two. A band whose read left entries out is now fetched again at the next sync,
    /// until the stash keeps them, and only then accepted; since review finding R7-3, once its carrier's room grew
    /// (here as another carrier stopped counting, whose entries a carrier may now hand on beside its own).
    @Test("a band whose entries the stash had no room for is read again until they are kept")
    func stashFullReadAgain() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xA604)
        let reader = H.engine(of: a, transport: household.base) { $0.maximumStashedPerDevice = 1 }
        let cID = H.randomID(using: &generator)
        let c = await household.statusDevice(cID)
        let ids = [H.randomID(using: &generator), H.randomID(using: &generator)]
        for (n, id) in ids.enumerated() { try await H.publishStatus([UInt8(n + 1)], id, version: 1, by: c) }
        #expect(try await reader.sync().stashFull == 1)
        // Not fetched again while nothing could change what it keeps (review finding R7-3): reported, never accepted.
        let again = try await reader.sync()
        #expect(again.fetched == 0 && again.stashFullWaiting.count == 1)
        // Room frees: another carrier stops counting, so a carrier may hand on a share of its entries beside its own.
        let dID = H.randomID(using: &generator)
        let d = await household.statusDevice(dID)
        try await H.publishStatus([9], H.randomID(using: &generator), version: 1, by: d)
        #expect(try await reader.sync().passedOver > 0)
        await household.keys.retire(device: dID)
        let freed = try await reader.sync()
        #expect(freed.stashFull == 0)
        let state = try await reader.currentState()
        #expect(ids.allSatisfy { !H.stashed($0, kind: .scanStatus, from: cID, in: state).isEmpty })
        // Kept now, so the band is accepted and not fetched again.
        #expect(try await reader.sync().fetched == 0)
        await household.keys.retire(device: cID)
        try await reader.sync()
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        for id in ids { #expect(try await H.observations(id, in: late) != nil) }
    }

    /// Review finding R5-6, the order of what is handed on. A hands on revoked M1's entries in band 5; then decision
    /// 3's adversary M2, while trusted, fills its own band 5 to just under the limit and is revoked. A's band has room
    /// for part of M2's entries only. What A's own band carried before comes first, so a later hand-on cannot push it
    /// out of the band every later reader reads; what does not fit of M2's waits in the stash, reported.
    @Test("what an own band handed on before is never pushed out of it by a later hand-on")
    func earlierHandOnStaysFirst() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x980B)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let index = 5
        func entries(of carrier: BandTestClient, count: Int?) async throws -> ([UUID], [UInt8]) {
            let keyID = try await carrier.keyring.currentKeyID(vaultID: H.vault)
            var (ids, records, bytes) = ([UUID](), [BandRecord](), [UInt8]())
            while count.map({ ids.count < $0 }) ?? true {
                let id = try await H.id(inBand: index, of: carrier, using: &generator)
                let row = StoredRecord(
                    recordID: id, kind: .scanStatus, vaultID: H.vault, keyID: keyID, version: 1,
                    deviceID: carrier.deviceID, envelope: Array(repeating: 0x5A, count: 1024))
                let candidate = records + [BandRecord(key: H.statusKey(id), row: row, erasure: nil)]
                let next = try await carrier.signedBand(index: index, counter: 1, records: candidate)
                if count == nil, next.count > limit - 64 { break }
                (ids, records, bytes) = (ids + [id], candidate, next)
            }
            await household.base.tamper(
                BandLocation(vaultID: H.vault, device: carrier.deviceID, index: index).name, contents: bytes)
            return (ids, bytes)
        }
        let m1 = await household.device(H.randomID(using: &generator))
        let (first, _) = try await entries(of: m1, count: 4)
        try await reader.sync()
        await household.keys.retire(device: m1.deviceID)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "first"))
        #expect(try await reader.sync().handOnDeferred == 0)
        let m2 = await household.device(H.randomID(using: &generator))
        _ = try await entries(of: m2, count: nil)
        try await reader.sync()
        await household.keys.retire(device: m2.deviceID)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "second"))
        let report = try await reader.sync()
        #expect(report.bandsWritten.contains(index) && report.handOnDeferred > 0)
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        let state = try await late.state()
        for id in first { #expect(!H.stashed(id, kind: .scanStatus, from: a.deviceID, in: state).isEmpty) }
    }

    /// Review Info A. The threat is a signer of the vault (decision 3's adversary) that chains passed-over entries in
    /// one band, each `maximumVersionJump` above the one before it, ordered so that each is checked after the one that
    /// would bring it within reach. U5's bound for passed-over entries used to rise with every entry checked, so k
    /// entries reached k jumps above what the reader held. Now it rises only once a band's join is committed, from the
    /// entries the stash kept: one jump per band.
    @Test("passed-over entries of one band cannot ratchet U5's bound within that band")
    func passedOverBoundDoesNotRatchetWithinABand() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9807)
        let c = await household.device(H.randomID(using: &generator))
        let index = 6
        var ids: [UUID] = []
        for _ in 0..<3 { ids.append(try await H.id(inBand: index, of: c, using: &generator)) }
        ids.sort { $0.precedes($1) }
        let jump = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions).maximumVersionJump
        var rows: [StoredRecord] = []
        for (step, id) in ids.enumerated() {
            rows.append(try await H.status([UInt8(step)], id, version: 1 + UInt64(step + 1) * jump, by: c))
        }
        let location = try await household.writeStatusBand(rows, by: c, counter: 1)
        let report = try await a.sync()
        #expect(H.stashed(ids[0], kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [1 + jump])
        #expect(
            report.recordsRefused
                == ids.dropFirst().map { BandRejection(name: location.name, reason: .versionOutOfReach($0)) })
    }

    /// Review Info A, for an entry that is not kept. Decision 3's adversary C, while trusted, writes two passed-over
    /// entries in one band, the second one jump above what the reader holds; the reader's share for C has room for one,
    /// so the second is not kept (`stashFull`). D's band, read after C's, holds an entry one jump above that. The bound
    /// used to rise from the entry that was not kept, so D's entry came within reach on the strength of nothing the
    /// reader holds. It rises only from what the stash kept: D's entry is out of reach.
    @Test("an entry the stash had no room for does not raise U5's bound for passed-over entries")
    func unkeptEntryRaisesNoBound() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x980A)
        let reader = H.engine(of: a, transport: household.base) { $0.maximumStashedPerDevice = 1 }
        let carriers = [H.randomID(using: &generator), H.randomID(using: &generator)].sorted { $0.precedes($1) }
        let (c, d) = (await household.device(carriers[0]), await household.device(carriers[1]))
        let jump = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions).maximumVersionJump
        let index = 3
        var ids = [try await H.id(inBand: index, of: c, using: &generator)]
        ids.append(try await H.id(inBand: index, of: c, using: &generator))
        ids.sort { $0.precedes($1) }
        try await household.writeStatusBand(
            [
                try await H.status([1], ids[0], version: 1, by: c),
                try await H.status([2], ids[1], version: 1 + jump, by: c),
            ],
            by: c, counter: 1)
        let far = try await H.id(inBand: index, of: d, using: &generator)
        let location = try await household.writeStatusBand(
            [try await H.status([3], far, version: 1 + 2 * jump, by: d)], by: d, counter: 1)
        let report = try await reader.sync()
        #expect(report.stashFull == 1)
        #expect(report.recordsRefused.contains(BandRejection(name: location.name, reason: .versionOutOfReach(far))))
        #expect(H.stashed(far, kind: .scanStatus, from: d.deviceID, in: try await reader.currentState()).isEmpty)
    }

    /// Review Info B: the per-device listing's own filter. A1 controls the listing, and serves a trusted device's
    /// prefix with the names of a device ID no registry lists (here a device removed from it) added to it. The reader
    /// keeps from each device's listing only that device's names, so none of them is fetched or verified (departure 5).
    @Test("a name under another device ID added to a trusted device's listing is never fetched")
    func injectedNameNeverFetched() async throws {
        actor InjectingListing: BandTransport {
            let base: InMemoryBandTransport
            let into: String
            let extra: String
            private(set) var fetched: Set<String> = []
            init(base: InMemoryBandTransport, into: String, extra: String) {
                self.base = base
                self.into = into
                self.extra = extra
            }
            func list(prefix: String) async throws -> [BandListingEntry] {
                var listing = await base.list(prefix: prefix)
                if prefix == into { listing += await base.list(prefix: extra) }
                return listing
            }
            func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
                fetched.insert(name)
                return await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
            }
            func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandWrite {
                try await base.put(name, contents: contents, expecting: expecting)
            }
        }
        let household = await H.make(2)
        try await household.settle()
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x98F1)
        let u = await household.device(H.randomID(using: &generator))
        try await u.sync()
        // Removed from the registry: a device ID it does not list, though its bands are on the transport.
        await household.keys.revoke(device: u.deviceID)
        let transport = InjectingListing(
            base: household.base, into: BandLocation.prefix(H.vault, device: b.deviceID),
            extra: BandLocation.prefix(H.vault, device: u.deviceID))
        let viewOfA = BandTestClient(
            deviceID: a.deviceID, vaultID: H.vault, keys: household.keys, transport: transport, store: a.store,
            stateStore: a.stateStore)
        let report = try await viewOfA.sync()
        #expect(report.listed > 64)
        #expect(report.rejected.isEmpty)
        #expect(await transport.fetched.allSatisfy { BandLocation(name: $0)?.device != u.deviceID })
    }

    /// The versions an own band `client` has published holds of `key`, by version.
    static func published(_ key: RecordKey, in band: Int, of client: BandTestClient, _ household: BandHousehold)
        async throws -> [UInt64]
    {
        let payload = try await household.publishedBand(of: client, index: band)
        return (payload?.records ?? []).filter { $0.key == key }.compactMap { $0.row?.version }.sorted()
    }

    /// Review finding R6-3. The threat is A8: this device's record store is restored from a backup taken before its own
    /// second edit of X was published, while its band state stays (or a second installation runs under one device ID).
    /// The person edits the restored row twice (its title), and the join of the band's published second edit with that
    /// work fails (in production a join over the payload limit, Y37). The band carries the published edit beside the
    /// store's row. A carried version used to leave the band, and the quarantine, as soon as a later version "by the
    /// same writer" was joined, and this device's own later edit is not built on what its rolled-back store never held:
    /// the edit was gone at the band's next write. Now only a join that succeeds here ends a carry (ADR 0011, the
    /// invariant): the version stays in the band at every write and in the quarantine, and once the
    /// join succeeds it is in the row.
    @Test("this device's own later edit never ends a carry after its store was rolled back; a successful join does")
    func ownLaterEditNeverEndsACarry() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9A03)
        let x = H.randomID(using: &generator)
        let key = RecordKey(recordID: x, kind: .item)
        try await a.save(H.login(x, title: "first"))
        try await a.sync()
        let rolledBackTo = try #require(await a.store.record(key))
        // The second edit sets the password; the work on the restored row sets the title only, so the item's join of
        // the two keeps the second edit's password whatever stamps the rollback made both reuse.
        try await a.edit(x) { $0.fields[1].value = "pw-second, lost by the rollback" }
        try await a.sync()
        await a.store.tamper(rolledBackTo)
        let switchboard = MergeSwitch(failing: [x])
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        try await a.edit(x) { $0.title = "third, on the restored row" }
        try await a.edit(x) { $0.title = "fourth, on the restored row" }
        let index = try await a.band(of: x)
        let first = try await engine.sync()
        #expect(first.carriedUnjoined == [key])
        #expect(try await Self.published(key, in: index, of: a, household) == [2, 3])
        // Later writes of the band, for other items saved in it: the carried edit stays in it each time.
        for n in 0..<2 {
            try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "beside \(n)"))
            let report = try await engine.sync()
            #expect(report.bandsWritten.contains(index) && report.carriedUnjoined == [key])
            #expect(try await Self.published(key, in: index, of: a, household) == [2, 3])
        }
        #expect(try await engine.currentState().quarantine.contains { $0.record.key == key })
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        #expect(try await late.item(x).fields[1].value == "pw-second, lost by the rollback")
        // The join succeeds: the store's row holds the carried edit, and the band's next
        // write carries nothing beside it.
        await switchboard.heal()
        try await engine.sync()
        #expect(try await a.item(x).fields[1].value == "pw-second, lost by the rollback")
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "after the join"))
        let joined = try await engine.sync()
        #expect(joined.bandsWritten.contains(index) && joined.carriedUnjoined.isEmpty)
        #expect(try await Self.published(key, in: index, of: a, household).count == 1)
        #expect(try await !engine.currentState().quarantine.contains { $0.record.key == key })
    }

    /// Fills `carrier`'s band `index` with `scanStatus` rows of `envelopeLength`-byte envelopes (1 KiB by default),
    /// each a new record, to just under `limit` (or `count` of them): what decision 3's adversary can write while
    /// trusted. Returns the records' IDs.
    static func fill(
        _ index: Int, of carrier: BandTestClient, limit: Int, count: Int? = nil, envelopeLength: Int = 1024,
        _ household: BandHousehold, using generator: inout SeededGenerator
    ) async throws -> [UUID] {
        let keyID = try await carrier.keyring.currentKeyID(vaultID: H.vault)
        var (ids, records, bytes) = ([UUID](), [BandRecord](), [UInt8]())
        while count.map({ ids.count < $0 }) ?? true {
            let id = try await H.id(inBand: index, of: carrier, using: &generator)
            let row = StoredRecord(
                recordID: id, kind: .scanStatus, vaultID: H.vault, keyID: keyID, version: 1,
                deviceID: carrier.deviceID, envelope: Array(repeating: 0x5A, count: envelopeLength))
            let candidate = records + [BandRecord(key: H.statusKey(id), row: row, erasure: nil)]
            let next = try await carrier.signedBand(index: index, counter: 1, records: candidate)
            if count == nil, next.count > limit - 64 { break }
            (ids, records, bytes) = (ids + [id], candidate, next)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: carrier.deviceID, index: index).name, contents: bytes)
        return ids
    }

    /// Review finding R6-1. The threat is decision 3's adversary M, while trusted, writing one band of pairs of
    /// `scanStatus` versions of one record each, at one version, whose join fails (in production a join over the
    /// payload limit). A, of the earlier version, passes them over and, once M is revoked, hands them on. A then
    /// upgrades: the first of each pair is joined into its store and the second, which it cannot join, is carried
    /// beside. Versions carried beside used to be written outside the fit, so the store's records and the carried
    /// versions together passed `maximumBandLength` at every sync (`ownBandsTooLarge`) and A's own edit in that band
    /// reached nobody, for good. Now the carried versions go inside the fit, after the store's records: the band is
    /// written, what does not fit stays in A's stash and is reported, and every carried version is reported
    /// (`carriedUnjoined`).
    @Test("versions carried beside are fitted after the store's records and never keep an own band unwritten")
    func carriedVersionsAreFitted() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9A01)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let m = await household.device(H.randomID(using: &generator))
        let index = 5
        var (records, bytes, ids) = ([BandRecord](), [UInt8](), [UUID]())
        while true {
            let id = try await H.id(inBand: index, of: m, using: &generator)
            let pair = [
                try await H.status(Array(repeating: 1, count: 500), id, version: 1, by: m),
                try await H.status(Array(repeating: 2, count: 500), id, version: 1, by: m),
            ].map { BandRecord(key: H.statusKey(id), row: $0, erasure: nil) }
            let next = try await m.signedBand(index: index, counter: 1, records: records + pair)
            if next.count > limit - 64 { break }
            (records, bytes, ids) = (records + pair, next, ids + [id])
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: m.deviceID, index: index).name, contents: bytes)
        #expect(try await reader.sync().passedOver == records.count)
        await household.keys.retire(device: m.deviceID)
        try await reader.sync()
        let upgraded = H.engine(
            of: a, transport: household.base, carrying: true, switchboard: MergeSwitch(failing: Set(ids))
        ) { $0.maximumBandLength = limit }
        try await upgraded.sync()
        let itemID = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(itemID, title: "edited after the upgrade"))
        var (written, deferred, carried) = (false, 0, Set<RecordKey>())
        for _ in 0..<3 {
            let report = try await upgraded.sync()
            #expect(!report.ownBandsTooLarge.contains { $0.index == index })
            if report.bandsWritten.contains(index) {
                written = true
                deferred = report.handOnDeferred
                carried = Set(report.carriedUnjoined)
            }
        }
        #expect(written && deferred > 0)
        #expect(carried == Set(ids.map(H.statusKey)))
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        #expect(try await late.item(itemID).title == "edited after the upgrade")
        // Nothing of M's left A: each record's two versions are in A's store, its band or its stash.
        let state = try await upgraded.currentState()
        let band = try await household.publishedBand(of: a, index: index)
        var held = Set((band?.records ?? []).compactMap(\.row))
        for row in await a.store.records(in: H.vault, kind: .scanStatus) { held.insert(row) }
        for (key, kept) in state.stash where key.rawKind == EnvelopeKind.scanStatus.rawValue {
            for entry in kept.records {
                if let row = try BandPayload.record(entry, kind: .scanStatus, vaultID: H.vault).row { held.insert(row) }
            }
        }
        for record in records { #expect(held.contains(record.row!)) }
    }

    /// ADR 0011, decision 3 (the hand-on). The threat is decision 3's adversary, while trusted, filling its own bands
    /// with passed-over entries. A device hands on only what its own bands carried and what a device retired here
    /// brought: a live device's entries are in that device's bands, which every reader fetches, so writing them on here
    /// too would let one trusted device fill every other device's bands with its entries, under their signatures. They
    /// are written on once it is retired.
    @Test("a live device's passed-over entries are written on in this device's bands only once it is retired")
    func liveCarrierNotHandedOn() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9A06)
        let m = await household.device(H.randomID(using: &generator))
        let index = 5
        _ = try await Self.fill(index, of: m, limit: H.oneStepLimit, count: 3, household, using: &generator)
        #expect(try await a.sync().passedOver == 3)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "beside"))
        let report = try await a.sync()
        #expect(report.bandsWritten.contains(index) && report.handOnDeferred == 0)
        let live = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        #expect(live.passedOverRecords.isEmpty)
        await household.keys.retire(device: m.deviceID)
        #expect(try await a.sync().bandsWritten.contains(index))
        let retired = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        #expect(retired.passedOverRecords.count == 3)
    }

    /// ADR 0011, the invariant, departure 13: an own band whose store records alone pass `maximumBandLength` is not
    /// written (`ownBandsTooLarge`). The threat is decision 3's adversary, while trusted, leaving versions this device
    /// carries beside its rows and entries it hands on, in a band this device's own edits have filled. What that band
    /// keeps beyond the store's records reaches nobody while it stays unwritten, so it is reported as a band that left
    /// it out is: every carried version (`carriedUnjoined`) and every entry (`handOnDeferred`).
    @Test("an own band too large for its store's records reports every version and entry it keeps beyond them")
    func tooLargeReportsWhatItKeeps() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9A07)
        let limit = 8 << 10
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let m = await household.device(H.randomID(using: &generator))
        let index = 5
        let id = try await H.id(inBand: index, of: m, using: &generator)
        let pair = [
            try await H.status([1], id, version: 1, by: m), try await H.status([2], id, version: 1, by: m),
        ].map { BandRecord(key: H.statusKey(id), row: $0, erasure: nil) }
        let plantedID = try await H.id(inBand: index, of: m, using: &generator)
        let row = try await H.status([0x4D], plantedID, version: 1, by: m)
        let opaque = OpaqueBandRecord(BandRecord(key: row.key, row: row, erasure: nil))
        let planted = OpaqueBandRecord(recordID: plantedID, rawKind: 77, entry: opaque.entry, version: opaque.version)
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: m.deviceID, index: index).name,
            contents: try await m.signedBand(index: index, counter: 1, records: pair, passedOver: [planted]))
        #expect(try await reader.sync().passedOver == 3)
        await household.keys.retire(device: m.deviceID)
        try await reader.sync()
        let upgraded = H.engine(
            of: a, transport: household.base, carrying: true, switchboard: MergeSwitch(failing: [id])
        ) { $0.maximumBandLength = limit }
        try await upgraded.sync()
        for n in 0..<12 {
            let title = String(repeating: "long title \(n) ", count: 60)
            try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: title))
        }
        let report = try await upgraded.sync()
        #expect(report.ownBandsTooLarge.contains { $0.index == index })
        #expect(report.carriedUnjoined == [H.statusKey(id)])
        #expect(report.handOnDeferred == 2)
    }

    /// Review finding R6-1, the fit's boundary. The threat is decision 3's adversary filling a band to just under the
    /// limit for every older reader to hand on. The fit fills exactly the room the store's records leave: a band
    /// written with part of a hand-on left out has no room left for the smallest entry it left out, so nothing waits
    /// that the band could have carried. The room is the limit less the bound on what sealing adds (review finding
    /// R7-1, `sealingOverhead`), which the plaintext is measured against.
    @Test("the fit of a hand-on fills exactly the room the store's records leave")
    func fitFillsTheRoomLeft() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9A04)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let m = await household.device(H.randomID(using: &generator))
        let index = 5
        _ = try await Self.fill(index, of: m, limit: limit, household, using: &generator)
        try await reader.sync()
        await household.keys.retire(device: m.deviceID)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "beside"))
        let report = try await reader.sync()
        #expect(report.bandsWritten.contains(index) && report.handOnDeferred > 0)
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: index)
        let band = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        let room =
            limit
            - BandSyncEngine.sealingOverhead(
                at: location, keyID: try await a.keyring.currentKeyID(vaultID: H.vault), bandCount: band.bandCount)
        let length = band.encoded().count
        let written = Set(band.passedOverRecords)
        let left = try await reader.currentState().stash.filter { $0.key.carriedBy == m.deviceID }
            .flatMap(\.value.records).filter { !written.contains($0) }
        let smallest = try #require(left.map(\.storedLength).min())
        #expect(length <= room && length + smallest > room)
        #expect(try #require(await household.base.allObjects[location.name]).count <= limit)
    }

    /// Review finding R6-1, the fit's order. The threat is decision 3's adversary M, while trusted, writing one band to
    /// just under the limit with pairs of `scanStatus` versions whose join fails beside entries of an ignorable kind
    /// nobody carries (raw value 77). A, of the earlier version, passes all of them over and hands them on once M is
    /// revoked, then upgrades: the first of each pair is joined, the second carried beside the store's row. An edit of
    /// A's in that band leaves too little room for everything. The versions carried beside are fitted first (ADR 0011,
    /// the invariant: a version of a kind A carries that A could not join is the one a reader of that kind can join),
    /// and what is left out is M's entries of the kind nobody carries, which stay in A's stash.
    @Test("versions carried beside are fitted before entries of a kind this device does not carry")
    func carriedBesideFittedFirst() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9A05)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let m = await household.device(H.randomID(using: &generator))
        let index = 5
        var (pairs, ids) = ([BandRecord](), [UUID]())
        for _ in 0..<3 {
            let id = try await H.id(inBand: index, of: m, using: &generator)
            pairs += [
                try await H.status(Array(repeating: 1, count: 500), id, version: 1, by: m),
                try await H.status(Array(repeating: 2, count: 500), id, version: 1, by: m),
            ].map { BandRecord(key: H.statusKey(id), row: $0, erasure: nil) }
            ids.append(id)
        }
        var (planted, bytes) = ([OpaqueBandRecord](), [UInt8]())
        while true {
            let id = try await H.id(inBand: index, of: m, using: &generator)
            let row = try await H.status(Array(repeating: 0x4D, count: 1000), id, version: 1, by: m)
            let opaque = OpaqueBandRecord(BandRecord(key: row.key, row: row, erasure: nil))
            let next = OpaqueBandRecord(recordID: id, rawKind: 77, entry: opaque.entry, version: opaque.version)
            let candidate = try await m.signedBand(
                index: index, counter: 1, records: pairs, passedOver: planted + [next])
            if candidate.count > limit - 64 { break }
            (planted, bytes) = (planted + [next], candidate)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: m.deviceID, index: index).name, contents: bytes)
        #expect(try await reader.sync().passedOver == pairs.count + planted.count)
        await household.keys.retire(device: m.deviceID)
        try await reader.sync()
        let upgraded = H.engine(
            of: a, transport: household.base, carrying: true, switchboard: MergeSwitch(failing: Set(ids))
        ) { $0.maximumBandLength = limit }
        try await upgraded.sync()
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "edited"))
        let report = try await upgraded.sync()
        #expect(report.bandsWritten.contains(index) && report.handOnDeferred > 0)
        let band = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        let written = Set(band.passedOverRecords)
        // Every version carried beside is in the band, beside the version the store holds of its record.
        let store = await a.store.records(in: H.vault, kind: .scanStatus)
        let carried = pairs.compactMap(\.row).filter { !store.contains($0) }
        #expect(carried.count == ids.count)
        for row in carried {
            #expect(written.contains(OpaqueBandRecord(BandRecord(key: row.key, row: row, erasure: nil))))
        }
        // What was left out is M's entries of the kind nobody carries, every one still in A's stash.
        let left = Set(planted).subtracting(written)
        #expect(!left.isEmpty)
        #expect(left.isSubset(of: try await a.heldPassedOver(rawKind: 77)))
    }

    /// Review finding R6-2. The threat is decision 3's adversary M filling A's band with entries that sort before X's,
    /// while G and R, devices of the later version, write concurrent observations of X; all three are revoked. A's
    /// hand-on has no room for X's slot, which waits in A's stash. A then upgrades, and its join of G's and R's
    /// versions fails. A deferred hand-on of a kind A now carries used to be written by nothing: one version went into
    /// A's store and band, the other stayed in A's stash, on no band anyone reads. Now it is carried beside the store's
    /// row, inside the fit, and the band is written again once the fit could differ (`handOnWaiting`), with no edit of
    /// A's needed. What the band holds then survives a loss of A's sync state (A8): its next read keeps it again.
    @Test("a deferred hand-on is written once there is room, also after an upgrade whose join of it fails")
    func deferredHandOnWrittenAfterUpgrade() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9A02)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let index = 5
        let m = await household.device(H.randomID(using: &generator))
        // X sorts after every record of M's band, so its slot is the first left out.
        var pool: [UUID] = []
        for _ in 0..<40 { pool.append(try await H.id(inBand: index, of: m, using: &generator)) }
        pool.sort { $0.precedes($1) }
        let x = pool.removeLast()
        let keyID = try await m.keyring.currentKeyID(vaultID: H.vault)
        var (records, bytes) = ([BandRecord](), [UInt8]())
        for id in pool {
            let row = StoredRecord(
                recordID: id, kind: .scanStatus, vaultID: H.vault, keyID: keyID, version: 1, deviceID: m.deviceID,
                envelope: Array(repeating: 0x5A, count: 1024))
            let candidate = records + [BandRecord(key: H.statusKey(id), row: row, erasure: nil)]
            let next = try await m.signedBand(index: index, counter: 1, records: candidate)
            if next.count > limit - 64 { break }
            (records, bytes) = (candidate, next)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: m.deviceID, index: index).name, contents: bytes)
        let (g, r) = (H.randomID(using: &generator), H.randomID(using: &generator))
        for (device, observation) in [(g, UInt8(1)), (r, UInt8(2))] {
            try await H.publishStatus([observation], x, version: 1, by: await household.statusDevice(device))
        }
        try await reader.sync()
        for n in 0..<3 {
            try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "own \(n)"))
        }
        try await reader.sync()
        for gone in [m.deviceID, g, r] { await household.keys.retire(device: gone) }
        let handOn = try await reader.sync()
        #expect(handOn.handOnDeferred > 0)
        #expect(H.stashed(x, kind: .scanStatus, from: a.deviceID, in: try await reader.currentState()).isEmpty)
        let upgraded = H.engine(
            of: a, transport: household.base, carrying: true, switchboard: MergeSwitch(failing: [x])
        ) { $0.maximumBandLength = limit }
        for _ in 0..<2 { try await upgraded.sync() }
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await H.observations(x, in: late) == [1, 2])
        // A8: A's band state is lost but for which bands it wrote. The band is read again, and what it carried beside
        // is kept and written again.
        let lost = InMemoryBandStateStore()
        await household.wroteItself(a.deviceID, in: lost)
        let restored = H.engine(
            of: a, transport: household.base, carrying: true, stateStore: lost, switchboard: MergeSwitch(failing: [x])
        ) { $0.maximumBandLength = limit }
        try await restored.sync()
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "after the loss"))
        try await restored.sync()
        let later = await household.statusDevice(H.randomID(using: &generator))
        try await later.engine.pull()
        #expect(try await H.observations(x, in: later) == [1, 2])
    }

    /// Review finding R6-2, the fit's slots. The threat is decision 3's adversary M, while trusted, filling one band
    /// with `scanStatus` entries whose bytes are junk beside entries of an ignorable kind nobody carries (raw value
    /// 77). A, of the earlier version, passes all of them over, and once M is revoked its hand-on has no room for every
    /// entry beside an edit of its own. A then upgrades: the junk is refused for its bytes, leaves the stash for the
    /// quarantine and is never written under A's signature, so the band has room for what it deferred, though neither
    /// the store's records nor the limit changed. The band is written again at once (`handOnWaiting` compares what it
    /// keeps beyond the store's records too), and every entry of the kind nobody carries reaches A's band.
    @Test("a deferred hand-on is written once entries refused at an upgrade leave room, with no edit")
    func deferredHandOnWrittenOnceJunkLeaves() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x9A08)
        let limit = H.oneStepLimit
        let reader = H.engine(of: a, transport: household.base) { $0.maximumBandLength = limit }
        let m = await household.device(H.randomID(using: &generator))
        let index = 5
        let keyID = try await m.keyring.currentKeyID(vaultID: H.vault)
        // The junk sorts before every planted entry, so the hand-on defers planted entries, not junk.
        var pool: [UUID] = []
        for _ in 0..<40 { pool.append(try await H.id(inBand: index, of: m, using: &generator)) }
        pool.sort { $0.precedes($1) }
        var (junk, planted, bytes) = ([BandRecord](), [OpaqueBandRecord](), [UInt8]())
        for id in pool.prefix(6) {
            let row = StoredRecord(
                recordID: id, kind: .scanStatus, vaultID: H.vault, keyID: keyID, version: 1, deviceID: m.deviceID,
                envelope: Array(repeating: 0x5A, count: 1024))
            junk.append(BandRecord(key: H.statusKey(id), row: row, erasure: nil))
        }
        for id in pool.dropFirst(6) {
            let row = try await H.status(Array(repeating: 0x4D, count: 1000), id, version: 1, by: m)
            let opaque = OpaqueBandRecord(BandRecord(key: row.key, row: row, erasure: nil))
            let next = OpaqueBandRecord(recordID: id, rawKind: 77, entry: opaque.entry, version: opaque.version)
            let candidate = try await m.signedBand(
                index: index, counter: 1, records: junk, passedOver: planted + [next])
            if candidate.count > limit - 64 { break }
            (planted, bytes) = (planted + [next], candidate)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: m.deviceID, index: index).name, contents: bytes)
        #expect(try await reader.sync().passedOver == junk.count + planted.count)
        await household.keys.retire(device: m.deviceID)
        try await a.save(H.login(try await H.id(inBand: index, of: a, using: &generator), title: "beside"))
        let handOn = try await reader.sync()
        #expect(handOn.bandsWritten.contains(index) && handOn.handOnDeferred > 0)
        let before = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        #expect(!Set(planted).isSubset(of: Set(before.passedOverRecords)))
        let upgraded = H.engine(of: a, transport: household.base, carrying: true) { $0.maximumBandLength = limit }
        let report = try await upgraded.sync()
        #expect(report.bandsWritten.contains(index) && report.handOnDeferred == 0)
        let after = try #require(try await household.publishedBand(of: a, index: index, kinds: [.item]))
        #expect(Set(after.passedOverRecords) == Set(planted))
    }

    /// Review finding R7-2. The threat is A8 on a carrier X (its store rolled back, or a second installation of it):
    /// X's second edit v2 was published, X's store went back to v1, and X's work on that row (v3) does not contain v2.
    /// X's join of the two fails, so X's band carries both side by side, as the invariant requires: that band is X's
    /// signed statement that v3 does not hold v2. A's merge of v2 fails too (the same payload limit), so A keeps it
    /// aside. The quarantine used to release it in the same read because v3 is "a later version by its writer, the
    /// carrier", so A held v2 nowhere after any sync, and once X was revoked "pw-second" was on no device that reads.
    /// Now only the same bytes take a version out of the quarantine: v2 stays there for the person (exit 3).
    @Test("a carrier's later version never takes an earlier one out of the quarantine, though it is the carrier's own")
    func carriersLaterVersionReleasesNothing() async throws {
        let household = await H.make(2)
        let (a, x) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB721)
        let r = H.randomID(using: &generator)
        let key = RecordKey(recordID: r, kind: .item)
        try await x.save(H.login(r, title: "first"))
        try await x.sync()
        let reader = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: VersionFailingMerger(base: FakeItemMerger(keyring: a.keyring), failing: 2),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        try await reader.sync()
        let v1 = try #require(await x.store.record(key))
        try await x.edit(r) { $0.fields[1].value = "pw-second" }
        let v2 = try #require(await x.store.record(key))
        await x.store.tamper(v1)
        try await x.edit(r) { $0.title = "third, on X's restored row" }
        try await x.edit(r) { $0.title = "fourth, on X's restored row" }
        let v3 = try #require(await x.store.record(key))
        #expect(v2.version == 2 && v3.version == 3)
        let index = try await x.band(of: r)
        let counter = try await x.state().counter + 10
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: x.deviceID, index: index).name,
            contents: try await x.signedBand(
                index: index, counter: counter,
                records: [BandRecord(key: key, row: v2, erasure: nil), BandRecord(key: key, row: v3, erasure: nil)]))
        let kept = QuarantinedRecord(record: BandRecord(key: key, row: v2, erasure: nil), carriedBy: x.deviceID)
        for _ in 0..<2 {
            let report = try await reader.sync()
            #expect(report.recordsRefused.contains { $0.reason == .mergeFailed(r) })
            #expect(try await reader.currentState().quarantine.contains(kept))
        }
        await household.keys.retire(device: x.deviceID)
        try await reader.sync()
        #expect(try await reader.currentState().quarantine.contains(kept))
    }

    /// Review finding R7-3. The threat is decision 3's adversary, or an honest device of a later version, with more
    /// passed-over entries than this device's share of the stash. A band the stash had no room for is not accepted
    /// (review finding R6-4), and was fetched again at every sync for as long as the share stayed full: most of every
    /// such carrier's bands downloaded and verified at each sync, for good. Now it is fetched again only once its
    /// carrier's room has grown since the refusal, or its token or the reader's epoch moves; meanwhile it is reported.
    @Test("a carrier past its share is not fetched again at a quiet sync while its room stays the same")
    func fullShareNotFetchedWhileRoomUnchanged() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xB731)
        let reader = H.engine(of: a, transport: household.base) { $0.maximumStashedPerDevice = 8 }
        let g = await household.statusDevice(H.randomID(using: &generator))
        for n in 0..<64 {
            try await g.store.commit(
                StoreChange(upserts: [
                    try await g.keyring.sealRecord(
                        [UInt8(n)], recordID: H.randomID(using: &generator), kind: .scanStatus, schemaVersion: 1,
                        vaultID: H.vault, version: 1)
                ]))
        }
        try await g.engine.publish()
        let first = try await reader.sync()
        #expect(first.stashFull > 0)
        let held = try await reader.currentState().stashFullHeld.keys.sorted()
        #expect(!held.isEmpty)
        for _ in 0..<3 {
            let quiet = try await reader.sync()
            #expect(quiet.fetched == 0 && quiet.stashFull == 0)
            #expect(quiet.stashFullWaiting.sorted() == held)
        }
    }

    /// Review finding R7-3, room in entries: a share full in entries has room again when a later band of the carrier
    /// holds fewer entries, though more bytes. Decision 3's adversary, or an honest device of a later version, fills
    /// this device's share with two versions of one record side by side in one band; a third entry, in another band,
    /// is held. That record's band is then rewritten with one larger version: the share has room for one more entry
    /// and less in bytes, and the held band is fetched again and kept.
    @Test("a held band is fetched again once its carrier's share has room for more entries, though fewer bytes")
    func heldBandFetchedOnceEntriesFree() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xB733)
        let reader = H.engine(of: a, transport: household.base) { $0.maximumStashedPerDevice = 2 }
        let c = await household.device(H.randomID(using: &generator))
        let (low, high) = (2, 6)
        let side = try await H.id(inBand: low, of: c, using: &generator)
        let held = try await H.id(inBand: high, of: c, using: &generator)
        try await household.writeStatusBand(
            [try await H.status([1], side, version: 1, by: c), try await H.status([4], side, version: 1, by: c)], by: c,
            counter: 1)
        let heldBand = try await household.writeStatusBand(
            [try await H.status([2], held, version: 1, by: c)], by: c, counter: 2)
        #expect(try await reader.sync().stashFull == 1)
        #expect(try await reader.sync().stashFullWaiting == [heldBand.name])
        try await household.writeStatusBand(
            [try await H.status(Array(repeating: 3, count: 200), side, version: 2, by: c)], by: c, counter: 3)
        try await reader.sync()
        let again = try await reader.sync()
        #expect(again.stashFull == 0 && again.stashFullWaiting.isEmpty)
        #expect(H.stashed(held, kind: .scanStatus, from: c.deviceID, in: try await reader.currentState()) == [1])
    }

    /// Review finding R7-3, the refusal epoch: a held band is fetched again once the reader's epoch moves, though its
    /// carrier's room does not. Decision 3's adversary, or an honest device of a later version, fills this device's
    /// share with an entry of a kind nobody carries (raw value 77), and a `scanStatus` observation in another band is
    /// held. This device then upgrades and carries `scanStatus`: the entry of kind 77 still fills the share, but the
    /// held band's observation needs no room now. It is fetched again and joined.
    @Test("a held band is fetched again once the reader's refusal epoch moves")
    func heldBandFetchedAtANewEpoch() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xB734)
        let configure: (inout BandSyncConfiguration) -> Void = { $0.maximumStashedPerDevice = 1 }
        let reader = H.engine(of: a, transport: household.base, configure: configure)
        let c = await household.device(H.randomID(using: &generator))
        let (low, high) = (2, 6)
        let plantedID = try await H.id(inBand: low, of: c, using: &generator)
        let row = try await H.status([0x4D], plantedID, version: 1, by: c)
        let opaque = OpaqueBandRecord(BandRecord(key: row.key, row: row, erasure: nil))
        let planted = OpaqueBandRecord(recordID: plantedID, rawKind: 77, entry: opaque.entry, version: opaque.version)
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: c.deviceID, index: low).name,
            contents: try await c.signedBand(index: low, counter: 1, records: [], passedOver: [planted]))
        let observed = try await H.id(inBand: high, of: c, using: &generator)
        let heldBand = try await household.writeStatusBand(
            [try await H.status([2], observed, version: 1, by: c)], by: c, counter: 2)
        #expect(try await reader.sync().stashFull == 1)
        #expect(try await reader.sync().stashFullWaiting == [heldBand.name])
        let upgraded = H.engine(of: a, transport: household.base, carrying: true, configure: configure)
        let report = try await upgraded.sync()
        #expect(report.fetched > 0 && report.stashFullWaiting.isEmpty)
        #expect(await a.store.record(H.statusKey(observed)) != nil)
    }

    /// Review finding R7-3, the hold's scope: a band left unaccepted for a reason of the reader's own as well as for a
    /// full share is not held, so it is fetched again at the next sync (departure 8). Decision 3's adversary, or an
    /// honest device of a later version, fills this device's share with one `scanStatus` entry, and writes, in
    /// another band, an observation beside a later version of an item this device holds, whose merge fails here (in
    /// production a join over the payload limit). Once the merge can succeed, the next sync fetches the band and joins
    /// the item.
    @Test("a band unaccepted for a failed merge as well as a full share is fetched again at the next sync")
    func failedMergeBandNotHeldForRoom() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xB735)
        let (low, high) = (2, 6)
        let itemID = try await H.id(inBand: high, of: a, using: &generator)
        try await a.save(H.login(itemID, title: "A's"))
        try await a.sync()
        let switchboard = MergeSwitch(failing: [itemID])
        let reader = H.engine(of: a, transport: household.base, switchboard: switchboard) {
            $0.maximumStashedPerDevice = 1
        }
        let c = await household.device(H.randomID(using: &generator))
        try await household.writeStatusBand(
            [try await H.status([1], try await H.id(inBand: low, of: c, using: &generator), version: 1, by: c)], by: c,
            counter: 1)
        let row = try await c.keyring.sealItem(H.stampedLogin(itemID, title: "C's", version: 2, device: c.deviceID))
        let status = try await H.status([2], try await H.id(inBand: high, of: c, using: &generator), version: 1, by: c)
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: c.deviceID, index: high).name,
            contents: try await c.signedBand(
                index: high, counter: 2,
                records: [
                    BandRecord(key: row.key, row: row, erasure: nil),
                    BandRecord(key: H.statusKey(status.recordID), row: status, erasure: nil),
                ]))
        let first = try await reader.sync()
        #expect(first.stashFull == 1 && !first.recordsRefused.isEmpty)
        #expect(try await reader.currentState().stashFullHeld.isEmpty)
        await switchboard.heal()
        let second = try await reader.sync()
        #expect(second.fetched > 0 && second.stashFullWaiting.isEmpty)
        #expect(second.applied > 0 && second.recordsRefused.isEmpty)
    }

    /// Review finding R7-3, the other side: a band held for a full share is fetched again once its carrier's room grows
    /// with nothing else moving (no token of its own, no epoch). Decision 3's adversary, or an honest device of a later
    /// version, has two bands' worth of entries beyond this device's share in bytes; it then writes a later version of
    /// its first band whose entry is smaller, so the share has more room. The held band is fetched again at the next
    /// sync, and kept.
    @Test("a band held for a full share is fetched again once its carrier's room grows")
    func heldBandFetchedOnceRoomGrows() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xB732)
        let reader = H.engine(of: a, transport: household.base) { $0.maximumStashedBytesPerDevice = 2 << 10 }
        let c = await household.device(H.randomID(using: &generator))
        let first = H.randomID(using: &generator)
        var second = H.randomID(using: &generator)
        while try await c.band(of: second) == c.band(of: first) { second = H.randomID(using: &generator) }
        let firstBand = try await household.writeStatusBand(
            [try await H.status(Array(repeating: 1, count: 1200), first, version: 1, by: c)], by: c, counter: 1)
        let secondBand = try await household.writeStatusBand(
            [try await H.status(Array(repeating: 2, count: 1200), second, version: 1, by: c)], by: c, counter: 2)
        #expect(try await reader.sync().stashFull == 1)
        // Which of the two the share kept depends on the order the transport lists them in.
        let held = try await reader.currentState().stashFullHeld.keys.sorted()
        try #require(held.count == 1)
        let (keptRecord, heldRecord) = held == [firstBand.name] ? (second, first) : (first, second)
        #expect(held == [firstBand.name] || held == [secondBand.name])
        #expect(try await reader.sync().stashFullWaiting == held)
        try await household.writeStatusBand(
            [try await H.status([3], keptRecord, version: 2, by: c)], by: c, counter: 3)
        try await reader.sync()
        let again = try await reader.sync()
        #expect(again.stashFull == 0 && again.stashFullWaiting.isEmpty)
        let state = try await reader.currentState()
        #expect(H.stashed(heldRecord, kind: .scanStatus, from: c.deviceID, in: state) == [1])
        #expect(state.stashFullHeld.isEmpty)
    }
}

/// `FakeItemMerger` whose merges fail whenever either side is at version `failing` (a join over the payload limit,
/// Y37): the reader's own refusal for one version of a record and not for the next.
private struct VersionFailingMerger: BandRecordMerger {
    let base: FakeItemMerger
    let failing: UInt64

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        if local.version == failing || remote.version == failing {
            throw ItemMergeError.resultNotSealable(local.recordID)
        }
        return try await base.merge(local: local, remote: remote)
    }

    var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

    func admit(_ record: StoredRecord) async throws { try await base.admit(record) }

    func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 {
        try await base.known(of: device, in: record)
    }

    func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
        try await base.known(of: device, inErasure: summary, kind: kind)
    }

    func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
        try await base.deleters(inErasure: summary, kind: kind)
    }

    func erasureSummary(of record: StoredRecord) async throws -> [UInt8] { try await base.erasureSummary(of: record) }

    func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}
