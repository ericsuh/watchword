import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// A failure of a type the engine does not know, from a state store: a phase 2 signed store refusing a save (its
/// entitlement lost after a lock, a migration under way, a codec failure). Not the keyring's (review K4-2).
struct ForeignStateFailure: Error, Equatable {}

/// A band state store whose saves fail, once armed, with `ForeignStateFailure`.
actor FailingBandStateStore: BandStateStore {
    let base = InMemoryBandStateStore()
    private var failing = false

    func arm(_ on: Bool) { failing = on }

    func loadBandState(vaultID: UUID, set: BandSet) async throws -> BandSyncState? {
        await base.loadBandState(vaultID: vaultID, set: set)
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
        of client: BandTestClient, household: BandHousehold, stop: MergerStop = MergerStop()
    ) -> BandSyncEngine {
        BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
            transport: household.base, keyring: client.keyring,
            merger: StoppingMerger(base: FakeItemMerger(keyring: client.keyring), stop: stop),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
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

    /// K4-3 (PoC `transportErrorFromKeyring`): a transport's error that reaches the engine through a keyring call
    /// (production's touch no transport, but nothing in the ports forbids it) is the keyring's failure, not the
    /// band's and not a reason of the reader's own about one record. The threat: it used to fall to the record loop's
    /// catch-all, refusing a genuine record and keeping it aside in the quarantine. Now it ends the pass, a pull's and
    /// a publish's: `stoppedBy == .other`, nothing refused or kept aside, and the next sync joins and writes.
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
        await reader.keyring.arm(.open, with: SyncTransportError.objectUnreadable("x"))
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

    /// The merge (M-R4, PR #24's K4-1 port rule at PR #25's call sites; PoC `foreignErrorAtAdmit`): a failure of the
    /// merger's own at `admit` (`SyncKeyringError.other`, or an error of a type the engine does not know) is neither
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

    /// R10-1's admission against K1-2's stop (docs/02-architecture.md §7.11). A stash entry of a device that stopped
    /// counting, which this device has not opened (its mark lost, A8, or never made), is admitted at the next pull and,
    /// once it opens, its band is marked, so the band that held it back is written with it. The threat: a vault that
    /// stops being served at that admission. It ends the pass inside the stash join's own catches: nothing of the join
    /// is committed, the entry stays unmarked in the stash, and nothing is written; lifted, the entry opens, joins, and
    /// its band is written holding it.
    @Test("a stop while opening a lost carrier's entry commits nothing, and its band is written later")
    func stopWhileOpeningALostCarriersEntry() async throws {
        let stop = SyncKeyringError.notPermitted(H.vault)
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
        let opening = MergerStop()
        let engine = Self.scriptedEngine(of: a, household: household, stop: opening)
        await opening.arm([id], with: stop)

        let report = try await engine.sync()
        #expect(report.stoppedBy == stop && !report.locked)
        #expect(report.recordsRefused.isEmpty && report.bandsWritten.isEmpty)
        #expect(await household.base.allObjects == objects)
        #expect(await a.store.record(bRow.key) == nil)
        let saved = try await a.state()
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: saved) == [bRow.version])
        #expect(saved.stash[slot]?.opened.isEmpty == true)

        await opening.arm([], with: nil)
        let again = try await engine.sync()
        let band = try await a.band(of: id)
        // B stopped counting, so every own band is marked once (§7.11, rule 3); the entry's is written holding it.
        #expect(again.stoppedBy == nil && again.bandsWritten.contains(band) && again.unopenedHeld.isEmpty)
        #expect(await a.store.record(bRow.key) == bRow)
        let written = try #require(try await household.publishedBand(of: a, index: band))
        #expect(written.records.contains { $0.key == bRow.key && $0.row == bRow })
        #expect(H.stashed(id, kind: .item, from: b.deviceID, in: try await a.state()).isEmpty)
    }

    /// Review K5-2: a lock that lands between two own bands of a publish (here at the first signature checked of the
    /// second band's own copy) is reported there, and the second band is not written. The threat is the lock taken for
    /// an answer about the copy: the publish would write the band over it after the vault had locked.
    @Test("a lock met joining a second own band is reported, and that band is not written")
    func lockBeforeAnOwnBandsJoin() async throws {
        let household = await H.make(1)
        let reader = await SwitchingReader.make(household)
        try await reader.engine.sync()
        let a = await household.device(reader.deviceID)
        let ids = try await H.idsInDistinctBands(2, of: a, seed: 0x5E0D)
        for id in ids { try await reader.save(id, title: "the reader's own", version: 1) }
        let bands = [try await a.band(of: ids[0]), try await a.band(of: ids[1])].sorted()
        let second = BandLocation(vaultID: H.vault, device: reader.deviceID, index: bands[1])
        await reader.keyring.armVerify(of: second.name, with: SyncKeyringError.locked)

        let report = try await reader.engine.publish()
        #expect(report.locked && report.stoppedBy == nil)
        #expect(report.bandsWritten == [bands[0]])

        await reader.keyring.armVerify(of: nil)
        #expect(try await reader.engine.publish().bandsWritten == [bands[1]])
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
        let engine = Self.scriptedEngine(of: household.devices[0], household: household)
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
