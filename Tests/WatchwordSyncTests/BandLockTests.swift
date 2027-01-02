import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// The keyring call of a publish that a lock lands in (review findings R9-2, K4-6).
enum PublishLockStep: String, CaseIterable, Sendable {
    /// The own band in the store is checked before it is written over.
    case verify
    /// It is opened.
    case open
    /// The new band is sealed.
    case seal
    /// The new band is signed.
    case sign
}

/// `FakeSyncKeyring` that locks itself the moment the engine makes the call armed: a vault that locks at one chosen
/// step of a publish.
private actor TriggerLockKeyring: BandKeyring {
    let base: FakeSyncKeyring
    private var pass: any BandKeyring
    private var trigger: PublishLockStep?

    init(base: FakeSyncKeyring) {
        self.base = base
        pass = base
    }

    func arm(_ step: PublishLockStep?) { trigger = step }

    private func reached(_ step: PublishLockStep) async {
        if step == trigger { await base.lock() }
    }

    /// One engine, and so one pass, at a time.
    func bound() async -> any BandKeyring {
        pass = await base.bound()
        return self
    }

    func currentKeyID(vaultID: UUID) async throws -> UUID { try await pass.currentKeyID(vaultID: vaultID) }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        await reached(.seal)
        return try await pass.sealBand(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        await reached(.open)
        return try await pass.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        await reached(.sign)
        return try await pass.signBand(message, author: author)
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        await reached(.verify)
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func trustedAuthors(vaultID: UUID) async -> BandTrust { await base.trustedAuthors(vaultID: vaultID) }
    func verificationEpoch(vaultID: UUID) async -> [UInt8] { await base.verificationEpoch(vaultID: vaultID) }
}

/// The vault locks and is unlocked again before one chosen call that a pass waits for, whichever port it is of, and
/// what the pass seals, signs and uploads is counted from there.
private actor LockAndUnlock {
    let keys: FakeSyncKeyring
    private let chosen: Int
    private var calls = 0
    private(set) var happened = false
    private(set) var keyedAfter = 0
    private(set) var putsAfter = 0

    init(_ keys: FakeSyncKeyring, before chosen: Int) {
        self.keys = keys
        self.chosen = chosen
    }

    func call() async {
        calls += 1
        guard calls == chosen else { return }
        await keys.lock()
        await keys.unlock()
        happened = true
    }

    func keyed() { if happened { keyedAfter += 1 } }
    func put() { if happened { putsAfter += 1 } }
}

private struct WatchedKeyring: BandKeyring {
    let base: any BandKeyring
    let watch: LockAndUnlock

    func bound() async -> any BandKeyring { WatchedKeyring(base: await base.bound(), watch: watch) }

    func currentKeyID(vaultID: UUID) async throws -> UUID {
        await watch.call()
        return try await base.currentKeyID(vaultID: vaultID)
    }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        await watch.call()
        let sealed = try await base.sealBand(payload, context: context)
        await watch.keyed()
        return sealed
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        await watch.call()
        return try await base.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        await watch.call()
        let signature = try await base.signBand(message, author: author)
        await watch.keyed()
        return signature
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        await watch.call()
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func trustedAuthors(vaultID: UUID) async throws -> BandTrust {
        await watch.call()
        return try await base.trustedAuthors(vaultID: vaultID)
    }

    func verificationEpoch(vaultID: UUID) async throws -> [UInt8] {
        await watch.call()
        return try await base.verificationEpoch(vaultID: vaultID)
    }
}

private struct WatchedStore: RecordStore {
    let base: InMemoryRecordStore
    let watch: LockAndUnlock

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }

    func record(_ key: RecordKey) async throws -> StoredRecord? {
        await watch.call()
        return await base.record(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await watch.call()
        return await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        await watch.call()
        try await base.commit(change)
    }

    func eraseAll() async throws { await base.eraseAll() }
}

private struct WatchedStateStore: BandStateStore {
    let base: InMemoryBandStateStore
    let watch: LockAndUnlock

    func loadBandState(vaultID: UUID, set: BandSet) async throws -> BandSyncState? {
        await watch.call()
        return await base.loadBandState(vaultID: vaultID, set: set)
    }

    func saveBandState(_ state: BandSyncState) async throws {
        await watch.call()
        await base.saveBandState(state)
    }
}

private struct WatchedTransport: BandTransport {
    let base: InMemoryBandTransport
    let watch: LockAndUnlock

    func list(prefix: String) async throws -> [BandListingEntry] {
        await watch.call()
        return await base.list(prefix: prefix)
    }

    func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
        await watch.call()
        return await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
    }

    func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandWrite {
        await watch.call()
        await watch.put()
        return try await base.put(name, contents: contents, expecting: expecting)
    }
}

extension BandSyncEngineTests {
    /// Rule 7 (docs/02-architecture.md §7.11): a pass signs only under the unlock it began with. A lock that is over
    /// before the pass asks for a key again leaves the vault with keys, so nothing but the unlock itself tells them
    /// apart. Here one sync takes in a band and writes two of its own, and the lock falls before each call in turn.
    @Test("a vault locked and unlocked while a sync waits, at any call: nothing more is sealed or signed in it")
    func lockAndUnlockAtEveryCall() async throws {
        var reported = 0
        for chosen in 1...400 {
            let household = await H.make(2)
            let (a, b) = (household.devices[0], household.devices[1])
            var generator = SeededGenerator(seed: 0x9E07)
            var ids: [UUID] = []
            for band in [5, 9, 12] { ids.append(try await H.id(inBand: band, of: a, using: &generator)) }
            try await household.settle()
            try await b.save(H.login(ids[0], title: "theirs"))
            try await b.sync()
            for id in ids[1...] { try await a.save(H.login(id, title: "mine")) }

            let watch = LockAndUnlock(a.keyring, before: chosen)
            let engine = BandSyncEngine(
                vaultID: H.vault, deviceID: a.deviceID, store: WatchedStore(base: a.store, watch: watch),
                stateStore: WatchedStateStore(base: a.stateStore, watch: watch),
                transport: WatchedTransport(base: household.base, watch: watch),
                keyring: WatchedKeyring(base: a.keyring, watch: watch), merger: FakeItemMerger(keyring: a.keyring),
                configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
            let report = try await engine.sync()
            guard await watch.happened else {
                #expect(!report.locked && report.bandsWritten == [9, 12])
                #expect(chosen > 30 && reported > 25, "\(chosen), \(reported)")
                return
            }
            // A band signed before the lock may still go up: its bytes are what the pass was entitled to.
            let (keyed, puts) = (await watch.keyedAfter, await watch.putsAfter)
            #expect(keyed == 0 && puts <= 1, "before call \(chosen)")
            #expect(report.locked || report.bandsWritten == [9, 12], "before call \(chosen)")
            if report.locked { reported += 1 }
            #expect(report.stoppedBy == nil)

            #expect(try await !engine.sync().locked)
            #expect(try await household.newcomer().items.count == 3, "before call \(chosen)")
            #expect(try await a.items().count == 3)
        }
        Issue.record("the sync never ended without the lock")
    }

    /// A lock at any keyring call of a publish is reported, never thrown out of `sync()`, and nothing is half-saved: no
    /// band is written, the edit's band stays marked, and the next sync once unlocked writes it, and only it (review
    /// findings R9-2, K4-6).
    @Test(
        "a lock at any step of a publish is reported, and nothing is written or half-saved",
        arguments: PublishLockStep.allCases)
    func lockInPublishIsReported(step: PublishLockStep) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E02)
        let keyring = TriggerLockKeyring(base: a.keyring)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let id = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(id, title: "in band 5"))
        let objects = await household.base.allObjects
        await keyring.arm(step)

        let report = try await engine.sync()
        #expect(report.locked && report.bandsWritten.isEmpty)
        #expect(await household.base.allObjects == objects)

        await a.keyring.unlock()
        await keyring.arm(nil)
        let unlocked = try await engine.sync()
        #expect(!unlocked.locked && unlocked.bandsWritten == [5])
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(written.records.contains { $0.key.recordID == id })
    }

    /// Review finding R10-3, where the scan alone would find nothing: the own write a join read was replaced by another
    /// device's later version that contains it (`adoptRemote`), so the stored row is not this device's and no scan
    /// marks its band; but an own write read by a join has its band written whatever the merge makes of it (§7.11, rule
    /// 3). Exactly that band is written. Here A8 on the band state makes A's published row read as a merge's result not
    /// yet published; an edit of A's own in that place is sent before anything that claims it is taken (rule 7).
    @Test("an own write a merge replaced with another device's row has its band, and only it, written")
    func adoptedOwnWriteIsWritten() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E05)
        let id = UUID.random(using: &generator)
        try await a.save(H.login(id, title: "A's"))
        try await a.sync()
        let aRow = try #require(await a.store.record(RecordKey(recordID: id, kind: .item)))
        try await b.sync()
        try await b.edit(id) { $0.title = "B's, over A's" }
        let bRow = try #require(await b.store.record(RecordKey(recordID: id, kind: .item)))
        var state = try await a.state()
        state.published[bRow.key] = nil
        state.mergeWritten[bRow.key] = RecordSeal(aRow)
        state.stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)] =
            StashedEntries(counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        await a.stateStore.tamper(vaultID: H.vault, state)

        let report = try await a.sync()
        #expect(await a.store.record(bRow.key) == bRow)
        #expect(report.bandsWritten == [try await a.band(of: id)])
    }
}
