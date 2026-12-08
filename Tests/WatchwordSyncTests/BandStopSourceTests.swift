import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// `FakeSyncKeyring` with two scripted failures: the band of each of `triggers` answers `digestError` (an engine made
/// for the test has cached no band, so the first step that places a trigger meets it; `failedDigests` counts the calls
/// that failed), under `triggerKey` only where one is set, and `currentKeyID` answers `currentKeyError` from its
/// `failFrom`th call on, counting from 1.
private actor ScriptedBandKeyring: BandKeyring {
    let base: FakeSyncKeyring
    private var triggers: Set<UUID> = []
    private var triggerKey: UUID?
    private var digestError: (any Error)?
    private var failFrom: Int?
    private var currentKeyError: (any Error)?
    private(set) var currentKeyCalls = 0
    private(set) var failedDigests = 0

    init(base: FakeSyncKeyring) { self.base = base }

    func arm(digestOf id: UUID?, underKey keyID: UUID? = nil, with error: (any Error)? = nil) {
        arm(digestsOf: id.map { [$0] } ?? [], underKey: keyID, with: error)
    }

    func arm(digestsOf ids: Set<UUID>, underKey keyID: UUID? = nil, with error: (any Error)?) {
        triggers = ids
        triggerKey = keyID
        digestError = error
        failedDigests = 0
    }

    /// `currentKeyID` fails from the `n`th call after this one on.
    func failCurrentKey(after n: Int, with error: (any Error)?) {
        failFrom = error == nil ? nil : currentKeyCalls + n
        currentKeyError = error
    }

    func currentKeyID(vaultID: UUID) async throws -> UUID {
        currentKeyCalls += 1
        if let failFrom, currentKeyCalls >= failFrom, let currentKeyError { throw currentKeyError }
        return try await base.currentKeyID(vaultID: vaultID)
    }

    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        if triggers.contains(recordID), triggerKey == nil || triggerKey == keyID, let digestError {
            failedDigests += 1
            throw digestError
        }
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

/// A failure of a type the engine does not know, from a state store: a phase 2 signed store refusing a save (its
/// entitlement lost after a lock, a migration under way, a codec failure). Not the keyring's (review K4-2).
struct ForeignStateFailure: Error, Equatable {}

/// A band state store whose saves fail, once armed, with `ForeignStateFailure`.
actor FailingBandStateStore: BandStateStore {
    let base = InMemoryBandStateStore()
    private var failing = false

    func arm(_ on: Bool) { failing = on }

    func loadBandState(vaultID: UUID) async throws -> BandSyncState? {
        await base.loadBandState(vaultID: vaultID)
    }

    func saveBandState(_ state: BandSyncState) async throws {
        if failing { throw ForeignStateFailure() }
        await base.saveBandState(state)
    }
}

/// Where a stop or a failure comes from decides what it is (review K4: the merge of PR #24's R8/R9 rounds, K4-2, K4-3,
/// K4-4; docs/02-architecture.md §7.11, "What the engine does with the answer"). Only what a keyring or merger call
/// threw is the keyring's stop (`stoppedBy`); a lock is reported beside it; anything else is thrown, a pull's and a
/// publish's alike.
@Suite("Band sync engine: where a stop comes from")
struct BandStopSourceTests {
    typealias H = BandHousehold

    private static func scriptedEngine(
        of client: BandTestClient, household: BandHousehold, limit: Int? = nil
    ) -> (BandSyncEngine, ScriptedBandKeyring) {
        let keyring = ScriptedBandKeyring(base: client.keyring)
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        if let limit { configuration.maximumBandLength = limit }
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
            transport: household.base, keyring: keyring, merger: FakeItemMerger(keyring: client.keyring),
            configuration: configuration)
        return (engine, keyring)
    }

    static let stops: [any Error & Sendable] = [
        SyncKeyringError.notPermitted(BandHousehold.vault), ForeignKeyringFailure(),
    ]

    /// The stops of a publish: there the keyring's "cannot say yet whether it serves the vault" stops too, since a
    /// publish that cannot place cannot write, where a pull defers the band (review K5-4).
    static let publishStops: [any Error & Sendable] = stops + [SyncKeyringError.trustedKeyUnavailable]

    static func expected(_ error: any Error) -> SyncKeyringError {
        (error as? SyncKeyringError) ?? .other
    }

    /// The merge (M-R2): `settle`, which the base round made catch a lock after a join was committed (R9-2), meets the
    /// keyring's answer about the vault the same way. The threat is a vault that stops being served (a marker loaded by
    /// a concurrent call) after a stash join was committed: before the merge's rule the answer was thrown out of
    /// `sync()` with the join in the store and the band state unsaved. Now it is reported (`stoppedBy`), the own write's
    /// key is kept for the next publish's scan (`unplacedOwnWrites`, review finding R10-3, which replaced the old
    /// every-band fallback in the merge of PR #24's tenth round), the state is saved with the join, nothing is
    /// published, and the next sync writes that band and no other.
    @Test(
        "a stop while a pull places a joined own write in its band is reported, and only that band is written later",
        arguments: 0..<2)
    func stopWhilePlacingAJoinedOwnWrite(_ which: Int) async throws {
        let stop = Self.stops[which]
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5E01)
        let id = UUID.seeded(using: &generator)
        try await b.save(H.login(id, title: "B's"))
        try await a.save(H.login(id, title: "A's"))
        let bRow = try #require(try await b.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        let aRow = try #require(try await a.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        var state = try await a.state()
        state.stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)] =
            StashedEntries(counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        await a.stateStore.tamper(vaultID: H.vault, state)
        // The entry is where the join looks for it, so the emptiness check below can fail (570f97d's rule).
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: try await a.state()) == [bRow.version])
        let objects = await household.base.allObjects
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household)
        await keyring.arm(digestOf: id, with: stop)

        let report = try await engine.sync()
        #expect(report.stoppedBy == Self.expected(stop) && !report.locked)
        #expect(report.bandsWritten.isEmpty && report.fetched == 0)
        #expect(await household.base.allObjects == objects)
        let saved = try await a.state()
        #expect(saved.unplacedOwnWrites == [RecordKey(recordID: id, kind: .item)])
        #expect(saved.dirtyBands.count < saved.bandCount)
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: saved).isEmpty)
        let joined = try #require(try await a.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        #expect(joined != aRow && joined != bRow)

        await keyring.arm(digestOf: nil)
        let again = try await engine.sync()
        let band = try await a.band(of: id)
        #expect(again.stoppedBy == nil && again.bandsWritten == [band])
        #expect(try await a.state().unplacedOwnWrites.isEmpty)
    }

    /// K4-2's approach, every keyring call of a publish: the keyring's stop met placing an entry in its band, at each
    /// step of a publish (the base round's `PublishLockStep`, with a stop instead of a lock), is `stoppedBy`, never
    /// thrown, and nothing is written or half-saved (no band, no counter reserved). Each step asks the keyring to place
    /// an entry this device keeps for its own band 5, and the stop lands there. These pin `keyed` at `handOnSlots` and
    /// `contents`; the seal's is pinned by `BandKeyringStopTests.unknownErrorWhilePublishing`. The third stop,
    /// `trustedKeyUnavailable` (review K5-4), is the one `keyed` adds to `endsPass` (`stopsBeforeListing`): in
    /// production a `configureSharing` or a pin made during a publish resets the loaded sharing state, and a reload that
    /// fails answers it at the next placement; it must be reported, never thrown out of `sync()`.
    @Test(
        "a stop at any step of a publish is reported, and nothing is written or half-saved",
        arguments: PublishLockStep.allCases, 0..<3)
    func stopInPublishIsReported(step: PublishLockStep, which: Int) async throws {
        let stop = Self.publishStops[which]
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5E02)
        let limit = step == .tooLargeFromTheStore ? BandSyncEngineTests.lockLimit : nil
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household, limit: limit)
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        switch step {
        case .waitingBand:
            break
        case .tooLargeFromTheStore:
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
        await keyring.arm(digestOf: slotID, with: stop)

        let report = try await engine.sync()
        #expect(report.stoppedBy == Self.expected(stop) && !report.locked, "\(step)")
        #expect(report.bandsWritten.isEmpty, "\(step)")
        #expect(report.fetched == (step == .bandBeingWritten ? 1 : 0), "\(step)")
        #expect(await household.base.allObjects == objects, "\(step)")
        #expect(try await a.state().counter == state.counter, "\(step)")

        await keyring.arm(digestOf: nil)
        let again = try await engine.sync()
        #expect(again.stoppedBy == nil, "\(step)")
        switch step {
        case .waitingBand, .bandBeingWritten: #expect(again.bandsWritten == [5], "\(step)")
        case .tooLargeFromTheStore: #expect(again.ownBandsTooLarge.map(\.index) == [5], "\(step)")
        }
    }

    /// K4-2 (PoC `stateStoreFailureInPublish`): a failure of the state store, of a type the engine does not know, is no
    /// answer of the keyring's. The threat is a phase 2 signed state store that refuses a save (entitlement lost, a
    /// codec error) being reported as `stoppedBy == .other`, which says the keyring failed, while `sync()` returns
    /// normally and the caller believes the store sound. Before the fix a pull threw it and a publish reported it.
    @Test("a state store's failure is thrown by a publish as by a pull, never reported as the keyring's stop")
    func stateStoreFailureInPublishIsThrown() async throws {
        let household = await H.make(1)
        var generator = SeededGenerator(seed: 0x5E03)
        try await household.devices[0].save(H.login(UUID.seeded(using: &generator), title: "Bank"))
        try await household.devices[0].sync()
        let deviceID = H.deviceIDs[1]
        await household.keys.trust(device: deviceID)
        let keyring = FakeSyncKeyring(deviceID: deviceID, keys: household.keys)
        let stateStore = FailingBandStateStore()
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: deviceID, store: InMemoryRecordStore(), stateStore: stateStore,
            transport: household.base, keyring: keyring, merger: FakeItemMerger(keyring: keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        let objects = await household.base.allObjects
        await stateStore.arm(true)
        await #expect(throws: ForeignStateFailure()) { try await engine.pull() }
        await #expect(throws: ForeignStateFailure()) { try await engine.publish() }
        await #expect(throws: ForeignStateFailure()) { try await engine.sync() }
        #expect(await household.base.allObjects == objects)

        await stateStore.arm(false)
        let report = try await engine.sync()
        #expect(report.stoppedBy == nil && report.applied == 1 && !report.bandsWritten.isEmpty)
    }

    /// K4-3 (PoC `transportErrorFromKeyring`): a transport's error that reaches the engine through a keyring call (a
    /// production keyring touches no transport, but nothing in the port forbids it) is the keyring's failure, not the
    /// band's and not a reason of the reader's own about one record. The threat: it used to fall to the record loop's
    /// catch-all, refusing a genuine record and keeping it aside in the quarantine. Now it ends the pass, a pull's and a
    /// publish's: `stoppedBy == .other`, nothing refused or kept aside, and the next sync joins and writes.
    @Test("a transport error from a keyring call ends the pass and keeps nothing aside, in a pull and a publish")
    func transportErrorFromKeyringEndsThePass() async throws {
        #expect(BandSyncEngine.endsPass(SyncTransportError.objectUnreadable("x")))
        #expect(BandSyncEngine.endsPass(BandTransportError.changedSinceLastRead("x")))
        let household = await H.make(1)
        var generator = SeededGenerator(seed: 0x5E04)
        let id = UUID.seeded(using: &generator)
        try await household.devices[0].save(H.login(id, title: "Bank"))
        try await household.devices[0].sync()
        let reader = await SwitchingReader.make(household)
        await reader.keyring.arm(.digest, with: SyncTransportError.objectUnreadable("x"))
        let report = try await reader.engine.pull()
        #expect(report.stoppedBy == .other && report.recordsRefused.isEmpty && report.applied == 0)
        let state = try await reader.engine.currentState()
        #expect(state.quarantine.isEmpty && state.refused.isEmpty)

        await reader.keyring.arm(nil)
        #expect(try await reader.engine.pull().applied == 1)
        try await reader.save(H.randomID(using: &generator), title: "the reader's own", version: 1)
        await reader.keyring.arm(.seal, with: SyncTransportError.objectUnreadable("x"))
        let objects = await household.base.allObjects
        let published = try await reader.engine.publish()
        #expect(published.stoppedBy == .other && published.bandsWritten.isEmpty)
        #expect(await household.base.allObjects == objects)
        await reader.keyring.arm(nil)
        let healed = try await reader.engine.publish()
        #expect(healed.stoppedBy == nil && !healed.bandsWritten.isEmpty)
    }

    /// K4-4: `currentKeyID` asked again by `fetchAndJoin` (a publish's join of an own band's copy is its second call)
    /// used to be `try?`, so the keyring's stop there carried on unnoticed and a storage failure was swallowed. The
    /// threat is a vault that stops being served between the publish's first question and the join of its own band's
    /// copy: the publish wrote the band anyway. Now the stop ends the publish with nothing fetched or written, and a
    /// storage failure is thrown.
    @Test("the keyring's stop or a storage failure at a publish's second currentKeyID", arguments: 0..<3)
    func secondCurrentKeyInPublish(_ which: Int) async throws {
        let household = await H.make(2)
        let b = household.devices[1]
        var generator = SeededGenerator(seed: 0x5E05)
        try await b.save(H.login(UUID.seeded(using: &generator), title: "B's own"))
        let (engine, keyring) = Self.scriptedEngine(of: b, household: household)
        let error: any Error = which < 2 ? Self.stops[which] : LocalStoreFailure()
        let objects = await household.base.allObjects
        await keyring.failCurrentKey(after: 2, with: error)
        if which < 2 {
            let report = try await engine.publish()
            #expect(report.stoppedBy == Self.expected(error))
            #expect(report.bandsWritten.isEmpty && report.fetched == 0)
        } else {
            await #expect(throws: LocalStoreFailure()) { try await engine.publish() }
        }
        #expect(await household.base.allObjects == objects)
        await keyring.failCurrentKey(after: 0, with: nil)
        #expect(try await engine.publish().bandsWritten.count == b.bandCount)
    }

    /// K4-4, the stash join: its `currentKeyID` (a pull's second call when the stash holds a version of a carried
    /// kind) is asked before anything is joined, so the keyring's stop there ends the pass with nothing committed and
    /// the entry still in the stash, and a storage failure is thrown. Before the fix the stash's version was joined into
    /// the store and the pass went on.
    @Test("the keyring's stop or a storage failure at the stash join's currentKeyID", arguments: 0..<3)
    func stashJoinCurrentKey(_ which: Int) async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5E06)
        let id = UUID.seeded(using: &generator)
        try await b.save(H.login(id, title: "B's"))
        let bRow = try #require(try await b.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        var state = try await a.state()
        state.stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)] =
            StashedEntries(counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        await a.stateStore.tamper(vaultID: H.vault, state)
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household)
        let error: any Error = which < 2 ? Self.stops[which] : LocalStoreFailure()
        await keyring.failCurrentKey(after: 2, with: error)
        if which < 2 {
            let report = try await engine.pull()
            #expect(report.stoppedBy == Self.expected(error) && report.applied == 0 && report.fetched == 0)
        } else {
            await #expect(throws: LocalStoreFailure()) { try await engine.pull() }
        }
        #expect(try await a.store.record(RecordKey(recordID: id, kind: .item)) == nil)
        #expect(!H.stashed(id, kind: .item, from: b.deviceID, in: try await a.state()).isEmpty)

        await keyring.failCurrentKey(after: 0, with: nil)
        let again = try await engine.pull()
        #expect(again.stoppedBy == nil)
        #expect(try await a.store.record(RecordKey(recordID: id, kind: .item)) == bRow)
    }

    /// The merge (M-R3, the fetch loop): the keyring's stop met in one band ends the pass there, as a lock does; the
    /// bands after it are neither fetched nor joined. The threat is a vault that stops being served part-way through a
    /// pull (the merger's `admit` answers `notPermitted` for one record) and the pull then fetching and joining the
    /// writer's later bands anyway, under an answer that said the vault is not served. The stop here is one-shot (only
    /// the record in band 0, the first fetched, answers it), which is what tells the loop's own check from the later
    /// calls' answers.
    @Test("a stop met in one band leaves the later bands unfetched and unjoined until the next pull")
    func stopInOneBandEndsTheFetchLoop() async throws {
        let household = await H.make(1)
        let writer = household.devices[0]
        var generator = SeededGenerator(seed: 0x5E08)
        let first = try await H.id(inBand: 0, of: writer, using: &generator)
        let later = try await H.id(inBand: 5, of: writer, using: &generator)
        try await writer.save(H.login(first, title: "in band 0"))
        try await writer.save(H.login(later, title: "in band 5"))
        try await writer.sync()
        let reader = await SwitchingReader.make(household)
        await reader.stop.arm([first], with: SyncKeyringError.notPermitted(H.vault))

        let report = try await reader.engine.pull()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.fetched == 1 && report.applied == 0 && report.recordsRefused.isEmpty)
        #expect(await reader.store.record(RecordKey(recordID: later, kind: .item)) == nil)
        #expect(try await reader.engine.currentState().accepted.isEmpty)

        await reader.stop.arm([], with: nil)
        let again = try await reader.engine.pull()
        #expect(again.stoppedBy == nil && again.applied == 2)
        #expect(await reader.store.record(RecordKey(recordID: first, kind: .item)) != nil)
        #expect(await reader.store.record(RecordKey(recordID: later, kind: .item)) != nil)
    }

    /// The merge (M-R4, the base's K4-1 port rule at this branch's call sites; PoC `foreignErrorAtAdmit`): a failure of
    /// the merger's own at `admit` (`SyncKeyringError.other`, or an error of a type the engine does not know) is neither
    /// the bytes' nor the keyring's stop. The threat: a genuine record kept aside and its band remembered refused for
    /// its bytes, so it stayed unjoined until its carrier wrote the band again. Now it is `admissionFailed`: kept aside
    /// for now, the band not remembered, fetched again and joined at the next pull. Only `notPermitted` through the
    /// merger stops the pass (`BandKeyringStopTests`).
    @Test("a merger's own failure at admit is the reader's own: fetched again and joined next time", arguments: 0..<2)
    func mergerFailureAtAdmitIsTheReadersOwn(_ which: Int) async throws {
        let household = await H.make(1)
        var generator = SeededGenerator(seed: 0x5E07)
        let id = UUID.seeded(using: &generator)
        try await household.devices[0].save(H.login(id, title: "Bank"))
        try await household.devices[0].sync()
        let reader = await SwitchingReader.make(household)
        let error: any Error = which == 0 ? ForeignKeyringFailure() : SyncKeyringError.other
        await reader.stop.arm([id], with: error)
        let report = try await reader.engine.pull()
        #expect(report.stoppedBy == nil)
        #expect(report.recordsRefused.map(\.reason) == [.admissionFailed(id)])
        let state = try await reader.engine.currentState()
        #expect(state.quarantine.contains { $0.record.key.recordID == id })
        #expect(state.refused.isEmpty)

        await reader.stop.arm([], with: nil)
        let again = try await reader.engine.pull()
        #expect(again.fetched >= 1 && again.applied == 1)
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
        #expect(try await reader.engine.currentState().quarantine.isEmpty)
    }

    /// The merge of PR #24's tenth round (M6-R3: R10-3 against M-R3's "the first met ends the pass"). R10-3 keeps the
    /// key of an own write whose placement deferred, where every band used to be marked; this branch's `settle` ends the
    /// placing at the first lock or stop. Composed, the first lock or stop keeps every own write not yet placed and asks
    /// the keyring nothing more. The threat: a vault that stops being served (or a keyring failure the port does not
    /// name) while a committed join's two own writes are placed; with the per-key rule and a bare `break` the second
    /// key was forgotten, and its band, which no scan finds (each row was replaced by another device's, `adoptRemote`),
    /// was never written. With the stop still in place the next publish's placement of the kept keys (S1: through
    /// `keyed`) is reported, not thrown out of the sync, and the keys stay saved; lifted, exactly the two bands are
    /// written. A8 on the band state makes A's published rows read as not yet published, as in the base's
    /// `unplacedAdoptedWriteIsPlacedByTheScan`.
    @Test(
        "a stop while placing a join's own writes keeps every key, asks no more, and their bands alone are written later",
        arguments: 0..<2)
    func stopWhilePlacingOwnWritesKeepsEveryKey(_ which: Int) async throws {
        let stop = Self.stops[which]
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5E09)
        let first = UUID.seeded(using: &generator)
        var second = UUID.seeded(using: &generator)
        while try await a.band(of: second) == a.band(of: first) { second = UUID.seeded(using: &generator) }
        let ids = [first, second]
        for id in ids { try await a.save(H.login(id, title: "A's")) }
        try await a.sync()
        try await b.sync()
        var state = try await a.state()
        for id in ids {
            try await b.edit(id) { $0.title = "B's, over A's" }
            let bRow = try #require(await b.store.record(RecordKey(recordID: id, kind: .item)))
            state.published[bRow.key] = nil
            state.stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)] =
                StashedEntries(
                    counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        }
        await a.stateStore.tamper(vaultID: H.vault, state)
        let keys = Set(ids.map { RecordKey(recordID: $0, kind: .item) })
        let objects = await household.base.allObjects
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household)
        await keyring.arm(digestsOf: Set(ids), with: stop)

        let report = try await engine.sync()
        #expect(report.stoppedBy == Self.expected(stop) && !report.locked)
        #expect(report.bandsWritten.isEmpty)
        #expect(await keyring.failedDigests == 1)
        #expect(try await a.state().unplacedOwnWrites == keys)
        #expect(await household.base.allObjects == objects)

        let placing = try await engine.sync()
        #expect(placing.stoppedBy == Self.expected(stop) && placing.bandsWritten.isEmpty)
        #expect(try await a.state().unplacedOwnWrites == keys)
        #expect(await household.base.allObjects == objects)

        await keyring.arm(digestsOf: [], with: nil)
        let again = try await engine.sync()
        let bands = Set([try await a.band(of: first), try await a.band(of: second)])
        #expect(again.stoppedBy == nil && again.bandsWritten.count == 2 && Set(again.bandsWritten) == bands)
        #expect(try await a.state().unplacedOwnWrites.isEmpty)
    }

    /// The merge of PR #24's tenth round (M6-R2: R10-1's new keyring call against K1-2's stop). A stash entry of a
    /// device retired here that this device has not opened (its mark lost, A8, or never made) is admitted at the next
    /// pull and, once it opens, its band is placed and marked dirty, so the band that held it back is written with it.
    /// The threat: a vault that stops being served (or a keyring failure the port does not name) at that placement. It
    /// ends the pass inside the stash join's own catches: nothing of the join is committed, the entry stays unmarked in
    /// the stash, and nothing is written, so no band is written without it on the keyring's word; lifted, the entry
    /// opens, joins, and its band is written holding it.
    @Test(
        "a stop while placing a retired carrier's entry as it opens commits nothing, and its band is written later",
        arguments: 0..<2)
    func stopWhileOpeningARetiredCarriersEntry(_ which: Int) async throws {
        let stop = Self.stops[which]
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5E0A)
        let id = UUID.seeded(using: &generator)
        try await b.save(H.login(id, title: "B's, carried by B alone"))
        let bRow = try #require(await b.store.record(RecordKey(recordID: id, kind: .item)))
        await household.keys.retire(device: b.deviceID)
        let slot = StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)
        var state = try await a.state()
        state.stash[slot] = StashedEntries(
            counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        await a.stateStore.tamper(vaultID: H.vault, state)
        let objects = await household.base.allObjects
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household)
        await keyring.arm(digestOf: id, with: stop)

        let report = try await engine.sync()
        #expect(report.stoppedBy == Self.expected(stop) && !report.locked)
        #expect(report.recordsRefused.isEmpty && report.bandsWritten.isEmpty)
        #expect(await household.base.allObjects == objects)
        #expect(await a.store.record(bRow.key) == nil)
        let saved = try await a.state()
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: saved) == [bRow.version])
        #expect(saved.stash[slot]?.opened.isEmpty == true)

        await keyring.arm(digestOf: nil)
        let again = try await engine.sync()
        let band = try await a.band(of: id)
        #expect(again.stoppedBy == nil && again.bandsWritten == [band] && again.unopenedHeld.isEmpty)
        #expect(await a.store.record(bRow.key) == bRow)
        let written = try #require(try await household.publishedBand(of: a, index: band))
        #expect(written.records.contains { $0.key == bRow.key && $0.row == bRow })
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: try await a.state()).isEmpty)
    }

    /// Review K5-3 (PoC `settleStopInFetchLoop`; M-R3): a stop met in `settle`, placing the own writes of a band's
    /// join already committed, ends the fetch loop before the next band. `settle` sets `stoppedBy` itself (the band's
    /// own `stop` does not see it), so the loop's top check is what ends the loop, and the round-5 plan's G4 (that check
    /// reduced to `locked`) is not equivalent: the threat is a vault that stops being served part-way through a pull
    /// (here at the placement of A's own write under the rotated key) and the pull then fetching and joining the
    /// writer's later band anyway. With the production keyring the placement is a digest-cache hit while the band's key
    /// is current, so it is reached after a rotation (re-banding in phase 2) and here with a fake.
    @Test("a stop while settling one band's join ends the fetch loop: the later band is neither fetched nor joined")
    func settleStopInFetchLoop() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5E0C)
        let r = try await H.id(inBand: 0, of: b, using: &generator)
        let s = try await H.id(inBand: 5, of: b, using: &generator)
        try await b.save(H.login(r, title: "B's R"))
        try await b.save(H.login(s, title: "B's S"))
        try await b.sync()
        let rotated = await household.keys.addVaultKey(vaultID: H.vault)
        try await a.save(H.login(r, title: "A's R, unpublished"))
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household)
        await keyring.arm(digestOf: r, underKey: rotated, with: SyncKeyringError.notPermitted(H.vault))

        let report = try await engine.pull()
        #expect(report.stoppedBy == .notPermitted(H.vault) && !report.locked)
        #expect(report.fetched == 1, "band 5 is not fetched after the stop")
        #expect(await keyring.failedDigests == 1)
        #expect(await a.store.record(RecordKey(recordID: s, kind: .item)) == nil)
        #expect(try await a.state().unplacedOwnWrites == [RecordKey(recordID: r, kind: .item)])

        await keyring.arm(digestOf: nil)
        let again = try await engine.pull()
        #expect(again.stoppedBy == nil)
        #expect(await a.store.record(RecordKey(recordID: s, kind: .item)) != nil)
    }

    /// Review K5-2 (`askCurrentKey`): a lock that lands between two own bands of a publish (here at the second band's
    /// `currentKeyID`, the publish's third) is reported there, and the second band is neither fetched nor written. The
    /// threat is the lock taken for "no key to place by": before the fix the publish fetched and joined the band's
    /// copy, and here wrote it, after the vault had locked.
    @Test("a lock met asking for the key before an own band's join is reported, and that band is not fetched")
    func lockBeforeAnOwnBandsJoin() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        let ids = try await H.idsInDistinctBands(2, of: a, seed: 0x5E0D)
        for id in ids { try await a.save(H.login(id, title: "A's own")) }
        let bands = [try await a.band(of: ids[0]), try await a.band(of: ids[1])].sorted()
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household)
        await keyring.failCurrentKey(after: 3, with: SyncKeyringError.locked)

        let report = try await engine.publish()
        #expect(report.locked && report.stoppedBy == nil)
        #expect(report.fetched == 1 && report.bandsWritten == [bands[0]])
        #expect(await keyring.currentKeyCalls == 3)

        await keyring.failCurrentKey(after: 0, with: nil)
        #expect(try await engine.publish().bandsWritten == [bands[1]])
    }

    /// Review K5-2 (`askCurrentKey` in the stash join, and the pull after it): a lock met at the stash join's
    /// `currentKeyID` ends the pull there: reported, nothing of the stash joined, and nothing more asked of the keyring
    /// (the pull's next call would be the fetch's own `currentKeyID`). Before the fix the lock read as "no key", and the
    /// stash's version was admitted and joined after the vault had locked.
    @Test("a lock at the stash join's currentKeyID is reported, joins nothing, and asks the keyring nothing more")
    func lockAtTheStashJoinsKey() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5E0E)
        // Something for the pull to fetch, so that a pull that went on would ask for the key again.
        try await b.save(H.login(UUID.seeded(using: &generator), title: "B's, published"))
        try await b.sync()
        let id = UUID.seeded(using: &generator)
        try await b.save(H.login(id, title: "B's"))
        let bRow = try #require(try await b.store.records(in: H.vault, kind: .item).first { $0.recordID == id })
        var state = try await a.state()
        state.stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: b.deviceID)] =
            StashedEntries(counter: 1, records: [OpaqueBandRecord(BandRecord(key: bRow.key, row: bRow, erasure: nil))])
        await a.stateStore.tamper(vaultID: H.vault, state)
        let (engine, keyring) = Self.scriptedEngine(of: a, household: household)
        await keyring.failCurrentKey(after: 2, with: SyncKeyringError.locked)

        let report = try await engine.pull()
        #expect(report.locked && report.stoppedBy == nil)
        #expect(report.applied == 0 && report.fetched == 0)
        #expect(await keyring.currentKeyCalls == 2, "nothing asked after the lock")
        #expect(try await a.store.record(RecordKey(recordID: id, kind: .item)) == nil)
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: try await a.state()) == [bRow.version])

        await keyring.failCurrentKey(after: 0, with: nil)
        let again = try await engine.pull()
        #expect(!again.locked && again.fetched > 0)
        #expect(try await a.store.record(RecordKey(recordID: id, kind: .item)) == bRow)
    }

    /// Review K5-6: a stop keeps the keyring's answer wherever it is caught. A `keyed` call inside another (no path
    /// nests one today; a pull path through `handOn` or `contents` would meet a `PublishStop` the same way) used to
    /// rewrap `notPermitted` as `.other`, since `stopReason` did not know the type and fell back to `.other`.
    @Test("a stop keeps the keyring's answer through a keyed call inside another")
    func nestedKeyedKeepsTheReason() async throws {
        let reason = SyncKeyringError.trustedKeyUnavailable
        #expect(BandSyncEngine.stopReason(BandSyncEngine.PublishStop(reason: reason)) == reason)
        #expect(BandSyncEngine.endsPass(BandSyncEngine.PublishStop(reason: reason)))
        let household = await H.make(1)
        let (engine, _) = Self.scriptedEngine(of: household.devices[0], household: household)
        do {
            let nested: Int = try await engine.keyed {
                try await engine.keyed { () async throws -> Int in throw SyncKeyringError.notPermitted(H.vault) }
            }
            Issue.record("no stop: \(nested)")
        } catch let stop as BandSyncEngine.PublishStop {
            #expect(stop.reason == .notPermitted(H.vault))
        }
    }
}
