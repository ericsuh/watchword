import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// `FakeSyncKeyring` that locks itself the moment the engine asks for the band of `trigger`: a vault that locks at one
/// chosen step of a sync. Placing a record in its band is the keyring call every step of a publish makes first, and an
/// engine made for the test has cached no band, so the step that asks for `trigger` is the one that meets the lock.
private actor TriggerLockKeyring: BandKeyring {
    let base: FakeSyncKeyring
    var trigger: UUID?

    init(base: FakeSyncKeyring) { self.base = base }

    func arm(_ id: UUID?) { trigger = id }

    func currentKeyID(vaultID: UUID) async throws -> UUID { try await base.currentKeyID(vaultID: vaultID) }

    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        if recordID == trigger { await base.lock() }
        return try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func retiredAuthors(vaultID: UUID) async -> Set<UUID> { await base.retiredAuthors(vaultID: vaultID) }
    func trustedAuthors(vaultID: UUID) async -> Set<UUID> { await base.trustedAuthors(vaultID: vaultID) }
    func verificationEpoch(vaultID: UUID) async -> [UInt8] { await base.verificationEpoch(vaultID: vaultID) }
}

/// The step of a publish that a lock lands in (review findings R9-2, K4-6).
enum PublishLockStep: String, CaseIterable, Sendable {
    /// A band waiting to be written again is measured (`handOnWaiting`).
    case waitingBand
    /// A band decided too large from the store alone is reported with what it keeps (`JoinedOwnCopy`).
    case tooLargeFromTheStore
    /// A dirty band that fits is assembled after its own copy was joined.
    case bandBeingWritten
}

extension BandSyncEngineTests {
    static let lockLimit = 64 << 10

    private static func lockingEngine(
        of client: BandTestClient, household: BandHousehold, limit: Int? = nil
    ) -> (BandSyncEngine, TriggerLockKeyring) {
        let keyring = TriggerLockKeyring(base: client.keyring)
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        if let limit { configuration.maximumBandLength = limit }
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
            transport: household.base, keyring: keyring, merger: FakeItemMerger(keyring: client.keyring),
            configuration: configuration)
        return (engine, keyring)
    }

    /// A lock at any step of a publish is reported, never thrown out of `sync()`, and nothing is half-saved: no band is
    /// written, no counter reserved, and the next sync once unlocked carries on (review findings R9-2, K4-6). Each step
    /// asks the keyring to place an entry this device keeps for its own band 5 (a kind it does not carry, so the pull
    /// leaves it alone), and the lock lands there.
    @Test(
        "a lock at any step of a publish is reported, and nothing is written or half-saved",
        arguments: PublishLockStep.allCases)
    func lockInPublishIsReported(step: PublishLockStep) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E02)
        let limit = step == .tooLargeFromTheStore ? Self.lockLimit : nil
        let (engine, keyring) = Self.lockingEngine(of: a, household: household, limit: limit)
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        switch step {
        case .waitingBand:
            break
        case .tooLargeFromTheStore:
            // Band 5 too large for its store's records alone, decided once after a join, so that the next publish
            // decides it from the store.
            let first = try await H.id(inBand: 5, of: a, using: &generator)
            try await a.save(H.login(first, title: "in band 5"))
            #expect(try await engine.sync().bandsWritten == [5])
            var rows: [StoredRecord] = []
            for _ in 0..<5 {
                rows.append(
                    StoredRecord(
                        recordID: try await H.id(inBand: 5, of: a, using: &generator), kind: .item, vaultID: H.vault,
                        keyID: keyID, version: 1, deviceID: H.deviceIDs[1],
                        envelope: Array(repeating: 0x5A, count: 16 << 10)))
            }
            try await a.store.commit(StoreChange(upserts: rows))
            try await a.edit(first) { $0.title = "edited" }
            let decided = try await engine.sync()
            #expect(decided.ownBandsTooLarge.map(\.index) == [5] && decided.fetched == 1)
        case .bandBeingWritten:
            try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "in band 5"))
        }
        // An entry kept for this device's own band 5, of a kind it does not carry.
        let slotID = try await H.id(inBand: 5, of: a, using: &generator)
        let status = try await H.status([1, 2], slotID, version: 1, by: a)
        let entry = OpaqueBandRecord(BandRecord(key: status.key, row: status, erasure: nil))
        var state = try await a.state()
        state.stash[StashKey(recordID: slotID, rawKind: entry.rawKind, carriedBy: a.deviceID)] =
            StashedEntries(counter: 1, records: [entry])
        if step == .waitingBand {
            state.handOnWaiting[5] = BandWaiting(
                inputs: BandFitInputs(limit: 1, storeLength: 0, slots: []), handedOn: 0)
        }
        await a.stateStore.tamper(vaultID: H.vault, state)
        let objects = await household.base.allObjects
        await keyring.arm(slotID)

        let report = try await engine.sync()
        #expect(report.locked)
        #expect(report.bandsWritten.isEmpty)
        // Only the band being written has its own copy fetched first: the lock lands at the step named.
        #expect(report.fetched == (step == .bandBeingWritten ? 1 : 0))
        #expect(await household.base.allObjects == objects)
        #expect(try await a.state().counter == state.counter)

        await a.keyring.unlock()
        await keyring.arm(nil)
        let unlocked = try await engine.sync()
        #expect(!unlocked.locked)
        switch step {
        case .waitingBand, .bandBeingWritten: #expect(unlocked.bandsWritten == [5])
        case .tooLargeFromTheStore: #expect(unlocked.ownBandsTooLarge.map(\.index) == [5])
        }
    }

    /// A lock after a pull's join was committed, while its own writes are placed in their bands, is reported, not
    /// thrown: the join is in the store (review finding R9-2). Only what must be written is marked (review finding
    /// R10-3): the key whose placement deferred is kept (`unplacedOwnWrites`) and placed by the next publish's scan, so
    /// once unlocked the next sync fetches and writes that one band, where it used to fetch and write all 32. Here the
    /// join is of another device's version that this device keeps for it, joined into an own write not yet published.
    @Test("a lock while a pull places a joined own write in its band is reported, and only that band is written later")
    func lockWhilePlacingAJoinedOwnWriteIsReported() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E03)
        let id = UUID.random(using: &generator)
        try await b.save(H.login(id, title: "B's"))
        try await a.save(H.login(id, title: "A's"))
        let bRow = try #require(try await b.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        let aRow = try #require(try await a.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        var state = try await a.state()
        state.stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)] =
            StashedEntries(counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        await a.stateStore.tamper(vaultID: H.vault, state)
        // The entry is where the join looks for it (an item's, not a scan status's), so the check below can fail.
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: try await a.state()) == [bRow.version])
        let (engine, keyring) = Self.lockingEngine(of: a, household: household)
        await keyring.arm(id)

        let report = try await engine.sync()
        #expect(report.locked && report.bandsWritten.isEmpty)
        let saved = try await a.state()
        #expect(saved.dirtyBands.count < saved.bandCount)
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: saved).isEmpty)
        let joined = try #require(try await a.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        #expect(joined != aRow && joined != bRow)

        await a.keyring.unlock()
        await keyring.arm(nil)
        let unlocked = try await engine.sync()
        let band = try await a.band(of: id)
        #expect(!unlocked.locked && unlocked.bandsWritten == [band])
        #expect(unlocked.fetched == 1)
    }

    /// Review finding R10-3, where the scan alone would find nothing: the own write a join read was replaced by another
    /// device's later version that contains it (`adoptRemote`), so the stored row is not this device's and no scan
    /// marks its band; but an own write read by a join has its band written whatever the merge makes of it. A lock
    /// while placing it keeps the key, the next publish's scan places it, and exactly that band is written. Here A8 on
    /// the band state makes A's published row read as not yet published.
    @Test("an own write a merge replaced with another device's row while locked has its band, and only it, written")
    func unplacedAdoptedWriteIsPlacedByTheScan() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E05)
        let id = UUID.random(using: &generator)
        try await a.save(H.login(id, title: "A's"))
        try await a.sync()
        try await b.sync()
        try await b.edit(id) { $0.title = "B's, over A's" }
        let bRow = try #require(await b.store.record(RecordKey(recordID: id, kind: .item)))
        var state = try await a.state()
        state.published[bRow.key] = nil
        state.stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)] =
            StashedEntries(counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        await a.stateStore.tamper(vaultID: H.vault, state)
        let (engine, keyring) = Self.lockingEngine(of: a, household: household)
        await keyring.arm(id)

        let report = try await engine.sync()
        #expect(report.locked && report.bandsWritten.isEmpty)
        #expect(await a.store.record(bRow.key) == bRow)
        let saved = try await a.state()
        #expect(saved.dirtyBands.isEmpty)

        await a.keyring.unlock()
        await keyring.arm(nil)
        let unlocked = try await engine.sync()
        let band = try await a.band(of: id)
        #expect(!unlocked.locked && unlocked.bandsWritten == [band])
    }
}
