import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// `FakeItemMerger` whose `admit` of the records a `MergeSwitch` names fails for a reason of the reader's own: an error
/// of a type the engine does not know, as a later kind's merger, or a sealer failing for want of something local, would
/// throw. Merges are untouched.
private struct ForeignAdmitMerger: BandRecordMerger {
    struct ReadersOwnFailure: Error {}

    let base: FakeItemMerger
    let switchboard: MergeSwitch

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    func admit(_ record: StoredRecord) async throws {
        if await switchboard.fails(record.recordID) { throw ReadersOwnFailure() }
        try await base.admit(record)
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

/// A record store that throws `error` at every read of one record (`record(_:)`) while armed, and is `base` otherwise:
/// a database failing under one row (`DiskFailure`), or a store answering with an error of no type the engine knows.
/// `armReads` and `armCommits` do the same at every read of a kind's rows (`records(in:kind:)`) and every commit
/// (review K6-2: the record store calls other than a join's read); `armReadsAfterCommit` arms the reads once the next
/// commit has landed (review K7-3: `contents`, the first read a publish makes after its own band's join commits).
private actor TrippingRecordStore: RecordStore {
    let base: InMemoryRecordStore
    private var armed: (key: RecordKey, error: any Error)?
    private var reads: (any Error)?
    private var commits: (any Error)?
    private var readsAfterCommit: (any Error)?

    init(base: InMemoryRecordStore) { self.base = base }

    func arm(_ key: RecordKey, _ error: any Error & Sendable) { armed = (key, error) }

    func armReads(_ error: (any Error & Sendable)?) { reads = error }

    func armCommits(_ error: (any Error & Sendable)?) { commits = error }

    func armReadsAfterCommit(_ error: any Error & Sendable) { readsAfterCommit = error }

    func disarm() {
        armed = nil
        reads = nil
        commits = nil
        readsAfterCommit = nil
    }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }

    func record(_ key: RecordKey) async throws -> StoredRecord? {
        if let armed, armed.key == key { throw armed.error }
        return await base.record(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        if let reads { throw reads }
        return await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        if let commits { throw commits }
        try await base.commit(change)
        if let readsAfterCommit {
            reads = readsAfterCommit
            self.readsAfterCommit = nil
        }
    }

    func eraseAll() async throws { await base.eraseAll() }
}

/// `FakeItemMerger` whose `admit` of the records `admitting` names throws `admitError`, and whose merges of the records
/// `merging` names throw `mergeError`, until healed: a reader whose vault locks as a version is admitted, or whose merge
/// of a version that opened asks for a key it does not hold.
private struct ScriptedMerger: BandRecordMerger {
    let base: FakeItemMerger
    let admitting: MergeSwitch
    let admitError: any Error & Sendable
    let merging: MergeSwitch
    let mergeError: any Error & Sendable

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        if await merging.fails(local.recordID) { throw mergeError }
        return try await base.merge(local: local, remote: remote)
    }

    func admit(_ record: StoredRecord) async throws {
        if await admitting.fails(record.recordID) { throw admitError }
        try await base.admit(record)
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

/// An error of a type no part of the engine knows, from the record store: outside the port's contract, which throws
/// `StorageFailure`s.
private struct UnknownStoreFailure: Error {}

/// `FakeSyncKeyring` whose next `verifyBand` or `openBand`, once armed, throws `error` instead of answering: a production
/// keyring reading the store under a failing database (`DiskFailure`, a `StorageFailure`), or failing for a reason its
/// port does not name (an error of a type the engine does not know). Armed between a pull and a publish, it trips the
/// publish's join of the first own band it writes.
private actor CallTripKeyring: BandKeyring {
    enum Call: Sendable {
        case verify
        case open
    }

    /// An error of a type no part of the engine knows, from the keyring.
    struct Unnamed: Error {}

    let base: FakeSyncKeyring
    private var armed: (call: Call, error: any Error & Sendable)?

    init(base: FakeSyncKeyring) { self.base = base }

    func arm(_ call: Call, _ error: any Error & Sendable) { armed = (call, error) }

    private func trip(_ call: Call) throws {
        guard let armed, armed.call == call else { return }
        self.armed = nil
        throw armed.error
    }

    func currentKeyID(vaultID: UUID) async throws -> UUID { try await base.currentKeyID(vaultID: vaultID) }

    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try trip(.open)
        return try await base.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try trip(.verify)
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func retiredAuthors(vaultID: UUID) async -> Set<UUID> { await base.retiredAuthors(vaultID: vaultID) }
    func trustedAuthors(vaultID: UUID) async -> Set<UUID> { await base.trustedAuthors(vaultID: vaultID) }
    func verificationEpoch(vaultID: UUID) async -> [UInt8] { await base.verificationEpoch(vaultID: vaultID) }
}

/// The ninth review of ADR 0011's phase 1, finding K4-1: only the merger's verdict on a version's bytes
/// (`BandAdmissionError.doesNotOpen`) refuses a band for its bytes. Part of "Adversarial: sync state (prototype)".
///
/// The adversary is the reader's own circumstances rather than a party: a merger or sealer that fails for want of
/// something local (a key, a later kind's code) while a genuine band is read. Taken as the bytes', that failure made
/// the band remembered refused under its token and the verification epoch, so a genuine edit stayed unjoined until its
/// carrier happened to write the band again: a delay any device could be held in by its own momentary failure.
extension AdversarialBandSyncTests {
    private static func admittingEngine(
        of client: BandTestClient, household: BandHousehold, switchboard: MergeSwitch,
        store: (any RecordStore)? = nil, keyring: (any BandKeyring)? = nil, merger: (any BandRecordMerger)? = nil,
        configure: (inout BandSyncConfiguration) -> Void = { _ in }
    ) -> BandSyncEngine {
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configure(&configuration)
        return BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: store ?? client.store, stateStore: client.stateStore,
            transport: household.base, keyring: keyring ?? client.keyring,
            merger: merger
                ?? ForeignAdmitMerger(base: FakeItemMerger(keyring: client.keyring), switchboard: switchboard),
            configuration: configuration)
    }

    /// Review finding K4-1, another device's band. Trusted device B writes a genuine edit; this reader's merger fails
    /// to admit it for a reason of its own. The version is kept aside and the band is not remembered refused for its
    /// bytes: once the merger works again, the next pull fetches the band and joins the edit.
    @Test("a version the merger fails to admit for a reason of its own leaves another device's band to be read again")
    func foreignAdmissionFailureIsNotTheBytes() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x4B41)
        let switchboard = MergeSwitch(failing: [])
        let engine = Self.admittingEngine(of: a, household: household, switchboard: switchboard)
        try await engine.sync()
        let x = UUID.seeded(using: &generator)
        try await b.save(H.login(x, title: "B's"))
        try await b.sync()
        let name = BandLocation(vaultID: H.vault, device: b.deviceID, index: try await b.band(of: x)).name
        await switchboard.fail([x])

        let report = try await engine.pull()
        #expect(report.recordsRefused.map(\.reason) == [.admissionFailed(x)])
        let state = try await a.state()
        #expect(state.refused[name] == nil)
        #expect(state.quarantine.contains { $0.record.key.recordID == x && $0.carriedBy == b.deviceID })
        await #expect(throws: (any Error).self) { try await a.item(x) }

        await switchboard.heal()
        let healed = try await engine.pull()
        #expect(healed.fetched == 1)
        #expect(try await a.item(x).title == "B's")
        #expect(try await a.state().quarantine.allSatisfy { $0.record.key.recordID != x })
    }

    /// Review finding K4-1, an own band, as review finding R12-1 restated it. A second installation of this device (a
    /// restore onto a second phone while the first still runs) writes Y into band 5; this installation's merger fails
    /// to admit Y for a reason of its own while it has an edit of its own, Z, in band 5 to publish. A version that has
    /// not opened is never carried on under this device's signature (decision 7), and its failure costs that version
    /// alone (departure 7): Y is kept in the stash under this device, unopened and named, and band 5 is written with Z
    /// and without Y. Until R12-1 band 5 was left unwritten for as long as Y did not open, so a version this device can
    /// never open (one M planted) kept every later edit in the band on this device. Once the merger works, Y opens, its
    /// band is written again (review finding R11-1) and holds it.
    @Test("an own band holding a version the merger fails to admit for a reason of its own is written without it")
    func foreignAdmissionFailureCostsTheVersionAlone() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x4B42)
        let switchboard = MergeSwitch(failing: [])
        let engine = Self.admittingEngine(of: a, household: household, switchboard: switchboard)
        try await engine.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.save(H.login(y, title: "the second installation's"))
        #expect(try await second.sync().bandsWritten.contains(5))
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5)
        await switchboard.fail([y])
        let z = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(z, title: "this installation's"))

        let report = try await engine.sync()
        #expect(report.bandsWritten.contains(5))
        #expect(!report.ownBandsNotJoined.contains(location) && !report.deferred.contains(location.name))
        // The version held out of the band is named (review finding R10-4), at the join and at the write.
        #expect(report.recordsRefused.contains(BandRejection(name: location.name, reason: .admissionFailed(y))))
        #expect(report.unopenedHeld.contains(RecordKey(recordID: y, kind: .item)))
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(written.records.contains { $0.key.recordID == z })
        #expect(!written.records.contains { $0.key.recordID == y })
        let state = try await a.state()
        let slot = try #require(
            state.stash[StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)
        #expect(state.quarantine.allSatisfy { $0.record.key.recordID != y })

        await switchboard.heal()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(5))
        #expect(try await a.item(y).title == "the second installation's")
        #expect(try await a.item(z).title == "this installation's")
        let again = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(again.records.contains { $0.key.recordID == y } && again.records.contains { $0.key.recordID == z })
    }

    /// Review finding R10-4, the parking loop. The adversary is again the reader's own circumstances, here after A8
    /// rolled this device's store back: its own band holds a version far above anything the store holds, so the pull
    /// keeps it aside as out of reach, and the parking loop, which carries such a version on once it opens, finds that
    /// the merger fails to admit it for a reason of its own. The refusal names the version, once in each pass that reads
    /// the band, as every refusal does; the band is written without it, and it waits in the stash under this device
    /// (review finding R12-1: until then the band was left unwritten, with every edit in it); once the merger works the
    /// band is written again, carrying it.
    @Test("an own band's version out of reach that the merger fails to admit is named once a pass, and only it waits")
    func ownOutOfReachAdmissionFailureIsNamed() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x4B43)
        let switchboard = MergeSwitch(failing: [])
        let engine = Self.admittingEngine(of: a, household: household, switchboard: switchboard)
        let far = UUID.seeded(using: &generator)
        let index = try await a.band(of: far)
        let near = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(try await H.id(notIn: [index], of: a, using: &generator), title: "elsewhere"))
        try await engine.sync()
        let row = try await a.keyring.sealItem(
            H.stampedLogin(far, title: "far above", version: 3 << 20, device: a.deviceID))
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: index)
        let counter = try await a.state().counter + 1
        await household.base.tamper(
            location.name,
            contents: try await a.signedBand(
                index: index, counter: counter, records: [BandRecord(key: row.key, row: row, erasure: nil)]))
        let copy = await household.base.allObjects[location.name]
        await switchboard.fail([far])
        try await a.save(H.login(near, title: "the edit that dirties the band"))

        let refusal = BandRejection(name: location.name, reason: .admissionFailed(far))
        let pulled = try await engine.pull()
        #expect(pulled.recordsRefused.contains { $0.reason == .versionOutOfReach(far) })
        #expect(pulled.recordsRefused.filter { $0 == refusal }.count == 1)
        let report = try await engine.sync()
        #expect(report.recordsRefused.contains(refusal))
        // The version costs itself alone (review finding R12-1): the band is written with the edit and without it, and
        // it waits in the stash under this device, unopened, until it opens.
        #expect(report.bandsWritten.contains(index) && report.unopenedHeld.contains(row.key))
        #expect(await household.base.allObjects[location.name] != copy)
        let without = try #require(try await household.publishedBand(of: a, index: index))
        #expect(!without.records.contains { $0.key.recordID == far })
        let slot = try #require(
            try await a.state().stash[
                StashKey(recordID: far, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)

        await switchboard.heal()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(index))
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        #expect(try await late.item(far).title == "far above")
        #expect(try await late.item(near).title == "the edit that dirties the band")
    }
}

/// The twelfth review of ADR 0011's phase 1: findings R12-2 (a failure of local storage stops the band sync, as the log
/// engine's) and R12-3 (an error outside a port's contract is not a record's: R11-2's gate, and the label it is given).
extension AdversarialBandSyncTests {
    /// Y, a second installation's item in this device's band 5, and Z, this installation's own edit there, with the
    /// engine reading `store` (over `a`'s): what the own-band tests below start from.
    private static func secondInstallation(
        _ household: BandHousehold, store: TrippingRecordStore? = nil, keyring: (any BandKeyring)? = nil, seed: UInt64,
        configure: (inout BandSyncConfiguration) -> Void = { _ in }
    ) async throws -> (engine: BandSyncEngine, y: UUID, z: UUID, location: BandLocation) {
        let a = household.devices[0]
        var generator = SeededGenerator(seed: seed)
        let engine = Self.admittingEngine(
            of: a, household: household, switchboard: MergeSwitch(failing: []), store: store, keyring: keyring,
            configure: configure)
        try await engine.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.save(H.login(y, title: "the second installation's"))
        #expect(try await second.sync().bandsWritten.contains(5))
        let z = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(z, title: "this installation's"))
        return (engine, y, z, BandLocation(vaultID: H.vault, device: a.deviceID, index: 5))
    }

    /// Review finding R12-2, another device's band. Threat: none; a database that fails (a full disk, a damaged file)
    /// under the row a join reads. `SQLiteRecordStore` throws its connection's failure (a `StorageFailure`, not a
    /// `RecordStoreError`), which the band engine took for a refusal of the record: kept aside in the quarantine against
    /// its carrier's share, and reported as a malformed entry. A failure of the storage itself stops the sync, nothing is
    /// refused or kept aside for it, and the next sync joins the record.
    @Test("a storage failure reading another device's record stops the band sync, and nothing is refused for it")
    func storageFailureInAnotherDevicesBandStopsTheSync() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        let store = TrippingRecordStore(base: a.store)
        let engine = Self.admittingEngine(
            of: a, household: household, switchboard: MergeSwitch(failing: []), store: store)
        try await engine.sync()
        var generator = SeededGenerator(seed: 0x5212)
        let x = UUID.seeded(using: &generator)
        try await b.save(H.login(x, title: "B's"))
        try await b.sync()
        let name = BandLocation(vaultID: H.vault, device: b.deviceID, index: try await b.band(of: x)).name
        await store.arm(RecordKey(recordID: x, kind: .item), DiskFailure())
        let accepted = try await engine.currentState().accepted[name]

        await #expect(throws: DiskFailure.self) { try await engine.pull() }
        let state = try await engine.currentState()
        #expect(state.quarantine.isEmpty)
        #expect(state.accepted[name] == accepted && state.refused[name] == nil)

        await store.disarm()
        let healed = try await engine.pull()
        #expect(healed.fetched == 1 && healed.recordsRefused.isEmpty)
        #expect(try await a.item(x).title == "B's")
    }

    /// Review finding R12-2, an own band. Threat: none; a database that fails under the row the join of this device's own
    /// band reads. Taken for a refusal of the reader's own before admission, it held the band back (R11-2) and kept the
    /// version aside. It stops the sync: the copy on the transport is as it was, nothing is stashed or kept aside, and the
    /// next sync joins the version and writes the band with both.
    @Test("a storage failure reading an own band's record stops the band sync, and nothing is stashed for it")
    func storageFailureInAnOwnBandStopsTheSync() async throws {
        let household = await H.make(1)
        try await household.settle()
        let store = TrippingRecordStore(base: household.devices[0].store)
        let (engine, y, z, location) = try await Self.secondInstallation(household, store: store, seed: 0x5213)
        let copy = await household.base.allObjects[location.name]
        await store.arm(RecordKey(recordID: y, kind: .item), DiskFailure())

        await #expect(throws: DiskFailure.self) { try await engine.sync() }
        #expect(await household.base.allObjects[location.name] == copy)
        let state = try await engine.currentState()
        #expect(state.quarantine.isEmpty)
        #expect(state.stash.keys.allSatisfy { $0.recordID != y })

        await store.disarm()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(5))
        let a = household.devices[0]
        #expect(try await a.item(y).title == "the second installation's")
        #expect(try await a.item(z).title == "this installation's")
    }

    /// Review findings R12-3 and R11-2 (the gate kept as defence), as the band keyring's branch has them. Threat: none;
    /// a store that answers a read of one row with an error of no type the engine knows, outside its port's contract,
    /// while the band holding that row is joined. On the base nothing showed the version open, so it is stashed under
    /// this device unmarked and the band written without it (review finding R12-1). On this branch an error of a type
    /// the engine does not know, met inside a join's catch sites, is taken for the keyring's failure and ends the pass,
    /// reported (review K4-3; docs/02-architecture.md §7.11: a store that throws outside its contract reads as a stop),
    /// which is reached before the record loop's catch-all: nothing is refused, stashed, kept aside or written for the
    /// version, never with it under this device's signature, and the copy on the transport is as it was. Once the store
    /// reads again, the version joins and its band is written holding it and this device's edit.
    @Test("a version a store error kept from opening is not marked, stashed or written, and joins once the store reads")
    func unclassifiedStoreFailureMarksNothing() async throws {
        let household = await H.make(1)
        try await household.settle()
        let store = TrippingRecordStore(base: household.devices[0].store)
        let (engine, y, z, location) = try await Self.secondInstallation(household, store: store, seed: 0x5214)
        await store.arm(RecordKey(recordID: y, kind: .item), UnknownStoreFailure())
        let copy = await household.base.allObjects[location.name]

        let report = try await engine.sync()
        #expect(report.stoppedBy == .other && report.recordsRefused.isEmpty)
        #expect(report.bandsWritten.isEmpty)
        #expect(await household.base.allObjects[location.name] == copy)
        let state = try await engine.currentState()
        #expect(state.stash.keys.allSatisfy { $0.recordID != y })
        #expect(state.quarantine.allSatisfy { $0.record.key.recordID != y })

        await store.disarm()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(5))
        #expect(try await household.devices[0].item(y).title == "the second installation's")
        let again = try #require(try await household.publishedBand(of: household.devices[0], index: 5))
        #expect(again.records.contains { $0.key.recordID == y } && again.records.contains { $0.key.recordID == z })
        #expect(try await engine.currentState().quarantine.allSatisfy { $0.record.key.recordID != y })
    }
}

/// The thirteenth review of ADR 0011's phase 1: findings R13-1 (a failure of local storage while a copy is verified stops
/// the sync) and R13-3 (an error the keyring's port does not name, from `verifyBand` or `openBand`, is the keyring's
/// failure). Part of "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// The objects of this device's own bands on the transport, by name.
    private static func ownCopies(of a: BandTestClient, in household: BandHousehold) async -> [String: [UInt8]] {
        let prefix = BandLocation.prefix(H.vault, device: a.deviceID)
        return await household.base.allObjects.filter { $0.key.hasPrefix(prefix) }
    }

    /// Review finding R13-1. Threat: none; a database that fails (a full disk, a damaged file) under the read the
    /// production keyring makes while verifying a band (`loadAccount`, the vault directory), during a publish's join of
    /// this device's own band. R12-2 made such a failure stop the sync everywhere but the verification loop, which took
    /// it for a refused copy: the copy counted as read, and the publish wrote the band over it unread, losing from the
    /// transport whatever it held beyond the store and the stash (a second installation's versions, a hand-on, after
    /// A8). The failure now stops the sync: nothing is refused or remembered, the copies on the transport are as they
    /// were, and the next sync writes the band with both installations' items.
    @Test("a storage failure while verifying an own band's copy stops the sync, and no copy is written over")
    func storageFailureVerifyingAnOwnCopyStopsTheSync() async throws {
        let household = await H.make(1)
        try await household.settle()
        let a = household.devices[0]
        let keyring = CallTripKeyring(base: a.keyring)
        let (engine, y, z, location) = try await Self.secondInstallation(household, keyring: keyring, seed: 0x5311)
        try await engine.pull()
        let copies = await Self.ownCopies(of: a, in: household)
        await keyring.arm(.verify, DiskFailure())

        await #expect(throws: DiskFailure.self) { try await engine.publish() }
        #expect(await Self.ownCopies(of: a, in: household) == copies)
        let state = try await engine.currentState()
        #expect(state.refused.isEmpty && state.quarantine.isEmpty)

        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(location.index))
        let band = try #require(try await household.publishedBand(of: a, index: location.index))
        #expect(band.records.contains { $0.key.recordID == y } && band.records.contains { $0.key.recordID == z })
    }

    /// Review finding R13-3. Threat: none; a keyring outside its contract, whose `verifyBand` or `openBand` fails with an
    /// error its port does not name while a publish joins this device's own band. R12-3 made such an error stop the sync
    /// at the band digest only: from these two calls it refused the copy, which then counted as read, and the publish
    /// wrote the band over it unread (P3). The keyring's failure now stops the sync, as at the digest: the copies on the
    /// transport are as they were, nothing is refused or remembered, and the next sync writes the band with both
    /// installations' items. On the base the stop is thrown (`BandSyncError.keyringFailure`); on the band keyring's
    /// branch it ends the pass with a report (`endsPass`, `stoppedBy == .other`; the merge of round 13), so the publish
    /// returns and nothing is thrown.
    @Test(
        "an error the keyring's port does not name, verifying or opening an own copy, stops the sync",
        arguments: [true, false])
    func unclassifiedKeyringFailureLeavesTheOwnCopy(verifying: Bool) async throws {
        let household = await H.make(1)
        try await household.settle()
        let a = household.devices[0]
        let keyring = CallTripKeyring(base: a.keyring)
        let (engine, y, z, location) = try await Self.secondInstallation(
            household, keyring: keyring, seed: verifying ? 0x5331 : 0x5332)
        try await engine.pull()
        let copies = await Self.ownCopies(of: a, in: household)
        await keyring.arm(verifying ? .verify : .open, CallTripKeyring.Unnamed())

        let stopped = try await engine.publish()
        #expect(stopped.stoppedBy == .other && stopped.bandsWritten.isEmpty && stopped.rejected.isEmpty)
        #expect(await Self.ownCopies(of: a, in: household) == copies)
        let state = try await engine.currentState()
        #expect(state.refused.isEmpty && state.quarantine.isEmpty)

        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(location.index) && healed.rejected.isEmpty)
        let band = try #require(try await household.publishedBand(of: a, index: location.index))
        #expect(band.records.contains { $0.key.recordID == y } && band.records.contains { $0.key.recordID == z })
    }
}

/// The thirteenth review of ADR 0011's phase 1, finding R13-6: branches review 13 found untested (the mutants
/// `deferralAlwaysUnopened`, `digestUnknownKeyFails` and `parkingLockStashes`), and the parking loop's lock, which now
/// ends the pass as a lock does anywhere else. Part of "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// Review finding R13-6 (`deferralAlwaysUnopened`). The adversary is the reader's own circumstances: a second
    /// installation of this device edits Y, which this installation holds too; this installation opens the second's
    /// version (`admit` succeeds) and its merge then asks for a key it does not hold (`unknownKey`, a deferral after
    /// admission). The version opened here, so it is a merge that could not finish, not a version this device has not
    /// opened: it is kept in the stash under this device marked opened, named, and carried beside the store's row at the
    /// first write of its band, never held out of it until a later pull opens it again.
    @Test("an own band's version that opened and whose merge waits for a key is carried beside at the first write")
    func ownMergeWaitingForAKeyIsCarriedBeside() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5362)
        let missingKey = UUID.seeded(using: &generator)
        let merging = MergeSwitch(failing: [])
        let merger = ScriptedMerger(
            base: FakeItemMerger(keyring: a.keyring), admitting: MergeSwitch(failing: []),
            admitError: SyncKeyringError.locked, merging: merging, mergeError: SyncKeyringError.unknownKey(missingKey))
        let engine = Self.admittingEngine(
            of: a, household: household, switchboard: MergeSwitch(failing: []), merger: merger)
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(y, title: "this installation's"))
        try await engine.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        try await second.save(H.login(y, title: "the second installation's"))
        try await second.sync()
        let secondsRow = try #require(await second.store.record(RecordKey(recordID: y, kind: .item)))
        await merging.fail([y])
        let z = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(z, title: "this installation's edit"))
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5)

        let report = try await engine.sync()
        #expect(
            report.recordsRefused.contains(
                BandRejection(name: location.name, reason: .keyring(.unknownKey(missingKey)))))
        #expect(report.bandsWritten.contains(5) && !report.unopenedHeld.contains(secondsRow.key))
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(written.records.contains { $0.row == secondsRow })
        #expect(written.records.contains { $0.key.recordID == z })
        let slot = try #require(
            try await engine.currentState().stash[
                StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)])
        #expect(slot.records.count == 1 && slot.opened == slot.records)
    }

    /// Review finding R13-6 (`digestUnknownKeyFails`). The adversary is the reader's own circumstances: asked for a
    /// record's band under a key it does not hold, the keyring answers `unknownKey`, which its port names. That is a
    /// deferral, never the keyring's failure: the band is left for a later sync, nothing is refused, kept aside or
    /// remembered, and the sync goes on; the next pull joins the record.
    @Test("a band digest under a key the keyring does not hold defers the band, and the sync goes on")
    func digestOfAnUnheldKeyDefersTheBand() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5363)
        let keyring = DigestTripKeyring(base: a.keyring)
        let engine = Self.admittingEngine(
            of: a, household: household, switchboard: MergeSwitch(failing: []), keyring: keyring)
        try await engine.sync()
        let x = UUID.seeded(using: &generator)
        try await b.save(H.login(x, title: "B's"))
        try await b.sync()
        let name = BandLocation(vaultID: H.vault, device: b.deviceID, index: try await b.band(of: x)).name
        let accepted = try await engine.currentState().accepted[name]
        await keyring.arm(x, .unknownKey)

        let report = try await engine.pull()
        #expect(report.deferred.contains(name) && report.rejected.isEmpty && report.recordsRefused.isEmpty)
        let state = try await engine.currentState()
        #expect(state.accepted[name] == accepted && state.refused[name] == nil && state.quarantine.isEmpty)
        await #expect(throws: (any Error).self) { try await a.item(x) }

        let next = try await engine.pull()
        #expect(next.fetched == 1)
        #expect(try await a.item(x).title == "B's")
    }

    /// Review finding R13-6 (`parkingLockStashes`), and PR #25's K5-2 for this branch's parking loop. The adversary is
    /// the reader's own circumstances, after A8 rolled this device's store back: its own band holds a version far above
    /// anything the store holds, kept aside as out of reach, and the vault locks just as the parking loop admits it. The
    /// lock ends the pass, reported, as anywhere else: the band is not written over the copy that holds the version,
    /// and nothing is stashed for it (a lock says nothing about the version). Until round 13 the loop went on and the
    /// lock was not reported, so `sync()` went on to publish. Once unlocked, the version opens and the band is written
    /// carrying it.
    @Test("a lock while parking an own band's version out of reach ends the pass, and the band is not written")
    func lockWhileParkingEndsThePass() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5361)
        let admitting = MergeSwitch(failing: [])
        let merger = ScriptedMerger(
            base: FakeItemMerger(keyring: a.keyring), admitting: admitting, admitError: SyncKeyringError.locked,
            merging: MergeSwitch(failing: []), mergeError: SyncKeyringError.locked)
        let engine = Self.admittingEngine(of: a, household: household, switchboard: admitting, merger: merger)
        let far = UUID.seeded(using: &generator)
        let index = try await a.band(of: far)
        let near = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(try await H.id(notIn: [index], of: a, using: &generator), title: "elsewhere"))
        try await engine.sync()
        let row = try await a.keyring.sealItem(
            H.stampedLogin(far, title: "far above", version: 3 << 20, device: a.deviceID))
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: index)
        let counter = try await a.state().counter + 1
        await household.base.tamper(
            location.name,
            contents: try await a.signedBand(
                index: index, counter: counter, records: [BandRecord(key: row.key, row: row, erasure: nil)]))
        let copy = await household.base.allObjects[location.name]
        await admitting.fail([far])
        try await a.save(H.login(near, title: "the edit that dirties the band"))

        let locked = try await engine.sync()
        #expect(locked.locked && locked.bandsWritten.isEmpty)
        // The band the lock left unwritten is named (review K6-4, `parkingLockUnnamed`).
        #expect(locked.deferred.contains(location.name))
        #expect(await household.base.allObjects[location.name] == copy)
        #expect(
            try await engine.currentState().stash[
                StashKey(recordID: far, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)] == nil)

        await admitting.heal()
        let unlocked = try await engine.sync()
        #expect(unlocked.bandsWritten.contains(index))
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(band.records.contains { $0.row == row } && band.records.contains { $0.key.recordID == near })
    }
}

/// The thirteenth review of ADR 0011's phase 1, finding R13-2: the versions an own band held that this device has not
/// opened have a share of the stash of their own. Part of "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// Review finding R13-2 (the reviewer's scenario). The threat is a second installation under this device's ID (a
    /// clone of the device key, or a restore still running beside the original) that keeps writing versions this
    /// installation cannot open (in production a key it lacks, or a later kind's code). Since R12-1 each such version
    /// cost itself alone: kept in the stash under this device and the band written without it. But nothing bounded
    /// that: every edit of the second installation added an entry, kept for good, and each was admitted again at every
    /// pull. The versions now have a share of their own (`maximumStashedPerDevice`, here 2); one past it is not kept,
    /// and its band falls back to K4-1's hold: not written over the copy that holds it, reported (`ownStashFull`,
    /// `deferred`, `ownBandsNotJoined`). So the stash stays within the share, nothing is lost (what is not stashed is in
    /// the copy, which the hold keeps), the band holds back only past the share, and with the band held neither
    /// installation writes it again in a quiet round. Healed, this installation joins every version and writes the band
    /// with its own edits.
    @Test(
        "a second installation's unopenable versions fill only their share, and past it the band is held",
        arguments: [false, true])
    func secondInstallationFillsOnlyItsShare(deferring: Bool) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: deferring ? 0x5322 : 0x5321)
        let admitting = MergeSwitch(failing: [])
        let error: any Error & Sendable =
            deferring
            ? SyncKeyringError.unknownKey(UUID.seeded(using: &generator)) : ForeignAdmitMerger.ReadersOwnFailure()
        let merger = ScriptedMerger(
            base: FakeItemMerger(keyring: a.keyring), admitting: admitting, admitError: error,
            merging: MergeSwitch(failing: []), mergeError: error)
        let engine = Self.admittingEngine(of: a, household: household, switchboard: admitting, merger: merger) {
            $0.maximumStashedPerDevice = 2
        }
        try await engine.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        await admitting.fail([y])
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5)
        let key = RecordKey(recordID: y, kind: .item)
        let slot = StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)
        var edits: [UUID] = []
        for round in 1...5 {
            try await second.save(H.login(y, title: "the second installation's, \(round)"))
            try await second.sync()
            let secondsRow = try #require(await second.store.record(key))
            let edit = try await H.id(inBand: 5, of: a, using: &generator)
            try await a.save(H.login(edit, title: "this installation's, \(round)"))
            edits.append(edit)

            let report = try await engine.sync()
            let kept = try await engine.currentState().stash[slot]
            #expect(kept?.records.count == min(round, 2) && kept?.opened.isEmpty == true, "round \(round)")
            let band = try #require(try await household.publishedBand(of: a, index: 5))
            if round <= 2 {
                #expect(report.bandsWritten.contains(5) && report.ownStashFull.isEmpty, "round \(round)")
                #expect(band.records.contains { $0.key.recordID == edit } && !band.records.contains { $0.key == key })
            } else {
                #expect(!report.bandsWritten.contains(5) && report.ownStashFull == [key], "round \(round)")
                #expect(report.ownBandsNotJoined.contains(location) && report.deferred.contains(location.name))
                // The version the share had no room for stays in the copy on the transport: the second installation's.
                #expect(band.records.contains { $0.row == secondsRow }, "round \(round)")
            }
        }
        let quiet = (try await engine.sync(), try await second.sync())
        #expect(!quiet.0.bandsWritten.contains(5) && !quiet.1.bandsWritten.contains(5))
        #expect(try await engine.currentState().stash[slot]?.records.count == 2)

        await admitting.heal()
        // A held band is never remembered (review finding R14-1): a pull alone, with no publish to read the band, fetches
        // it again and joins the copy's latest version, not only the earlier ones the stash kept.
        try await engine.pull()
        #expect(try await a.item(y).title == "the second installation's, 5")
        for _ in 0..<2 {
            try await engine.sync()
            try await second.sync()
        }
        #expect(try await engine.currentState().stash[slot] == nil)
        #expect(try await a.item(y).title == "the second installation's, 5")
        let band = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(band.records.contains { $0.key.recordID == y })
        for edit in edits {
            #expect(band.records.contains { $0.key.recordID == edit })
            #expect(try await second.item(edit).title.hasPrefix("this installation's"))
        }
    }

    /// Review finding R13-2, the parking loop. The adversary is the reader's own circumstances after A8 rolled this
    /// device's store back, as in `ownOutOfReachAdmissionFailureIsNamed`, with the share of unopened versions full (here
    /// none): the version out of reach that the merger fails to admit is not stashed, and its band is held, K4-1's
    /// fallback: not written over the copy that holds the version, and named (`ownStashFull`).
    @Test("an own band's version out of reach past the share of unopened versions holds its band, named")
    func ownOutOfReachPastTheShareHoldsTheBand() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5323)
        let admitting = MergeSwitch(failing: [])
        let merger = ScriptedMerger(
            base: FakeItemMerger(keyring: a.keyring), admitting: admitting,
            admitError: ForeignAdmitMerger.ReadersOwnFailure(), merging: MergeSwitch(failing: []),
            mergeError: ForeignAdmitMerger.ReadersOwnFailure())
        let engine = Self.admittingEngine(of: a, household: household, switchboard: admitting, merger: merger) {
            $0.maximumStashedPerDevice = 0
        }
        let far = UUID.seeded(using: &generator)
        let index = try await a.band(of: far)
        let near = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(try await H.id(notIn: [index], of: a, using: &generator), title: "elsewhere"))
        try await engine.sync()
        let row = try await a.keyring.sealItem(
            H.stampedLogin(far, title: "far above", version: 3 << 20, device: a.deviceID))
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: index)
        let counter = try await a.state().counter + 1
        await household.base.tamper(
            location.name,
            contents: try await a.signedBand(
                index: index, counter: counter, records: [BandRecord(key: row.key, row: row, erasure: nil)]))
        let copy = await household.base.allObjects[location.name]
        await admitting.fail([far])
        try await a.save(H.login(near, title: "the edit that dirties the band"))

        let report = try await engine.sync()
        #expect(!report.bandsWritten.contains(index) && report.ownStashFull == [row.key])
        #expect(report.ownBandsNotJoined.contains(location) && report.deferred.contains(location.name))
        #expect(await household.base.allObjects[location.name] == copy)
        #expect(
            try await engine.currentState().stash[
                StashKey(recordID: far, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)] == nil)
    }

    /// Review finding R13-2, the record loop's version not opened before admission. Threat: none; a store that answers a
    /// read of one row with an error of no type the engine knows, as in `unclassifiedStoreFailureMarksNothing`, with the
    /// share of unopened versions full (here none). On the base the version reaches the record loop's catch-all
    /// unopened: it is not stashed, and its band is held, named (`ownStashFull`). On the band keyring's branch such an
    /// error ends the pass before the catch-all (`endsPass`, the merge of round 12's M8-R6), so the share is never asked:
    /// the pass stops, reported (`stoppedBy == .other`), nothing is named past the share or stashed, and the band is not
    /// written; either way the copy on the transport is as it was. Once the store reads, the version opens (no share is
    /// needed) and the band is written holding it. So on this branch the test pins neither the share nor a hold, only
    /// the stop before them, and is named for that (review K6-5; it was `…PastTheShareHoldsTheBand`, the base's name).
    @Test("a version a store error kept from opening stops the sync before the share is asked, and is not stashed")
    func unclassifiedStoreFailureStopsBeforeTheShare() async throws {
        let household = await H.make(1)
        try await household.settle()
        let store = TrippingRecordStore(base: household.devices[0].store)
        let (engine, y, _, location) = try await Self.secondInstallation(household, store: store, seed: 0x5324) {
            $0.maximumStashedPerDevice = 0
        }
        let copy = await household.base.allObjects[location.name]
        await store.arm(RecordKey(recordID: y, kind: .item), UnknownStoreFailure())

        let report = try await engine.sync()
        #expect(!report.bandsWritten.contains(location.index))
        #expect(report.stoppedBy == .other && report.ownStashFull.isEmpty)
        #expect(await household.base.allObjects[location.name] == copy)
        #expect(try await engine.currentState().stash.keys.allSatisfy { $0.recordID != y })

        await store.disarm()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(location.index) && healed.ownStashFull.isEmpty)
        let band = try #require(try await household.publishedBand(of: household.devices[0], index: location.index))
        #expect(band.records.contains { $0.key.recordID == y })
    }
}

/// The fourteenth review of ADR 0011's phase 1: finding R14-1 (a band held past the share of unopened versions is not a
/// copy left unread) and R14-4 (what pins the share). Part of "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// The arm of the record loop that finds an own band's version not opened past the share of unopened versions
    /// (review finding R15-1): each sets the band held, and each must replace.
    enum HoldingArm: String, CaseIterable, Sendable {
        /// The merger's admission fails for a reason of the reader's own: `admissionFailed`.
        case admissionFailure
        /// The merger's admission asks for a key this installation does not hold: the deferral arm, version not opened.
        case keyNotHeld
        /// An error of a type the engine knows that is neither a stop, a deferral nor the bytes' (`mergeFailed`),
        /// before admission: the arm for a reader's own error, the catch-all's not-opened branch. On the base the
        /// record store throws an error of no known type at the record's read (the base's case is `storeFailure`). On
        /// the band keyring's branch any record store error but a `StorageFailure` is a stop, reported before the
        /// catch-all, so it never holds the band (`unclassifiedStoreFailureStopsBeforeTheShare`,
        /// `knownStoreErrorAtAJoinsReadStopsTheSync`, review K7-1): here the keyring's digest at `checkBand` throws it,
        /// outside the keyring's contract, which is the one way left to the arm.
        case knownErrorBeforeAdmission
    }

    /// Review findings R14-1 and R15-1. The threat is a second installation under this device's ID (a clone of the
    /// device key, A8 or a copy of it, or a restore still running beside the original) of the later version, which
    /// carries scan status that this installation passes over. It fills the share of unopened versions with Y, so band 5
    /// is held, and then edits K, a scan status record in band 5, at each sync. A band held for the share was read whole,
    /// so its passed-over entries replace what the own slot held, as for any band read whole: the slot keeps the latest
    /// copy's entry of K. Until round 14 the hold borrowed the flag of a copy left unread, which only adds, so the own
    /// slot gained an entry of K at every write of the second installation's, without bound while the hold lasted.
    ///
    /// Three arms of the record loop hold a band, and review 15 found only one of them pinned, so the test runs once per
    /// arm (`HoldingArm`). `keyNotHeld` is R13-2's threat in its production form: versions written under a key this
    /// installation lacks. `knownErrorBeforeAdmission` has a share of none, so the hold comes at the first version:
    /// with a share of one, the stashed version is marked at the next pull, whose join then fails, and leaves the
    /// share (review finding R14-2's class), so the band is never held. On the band keyring's branch every round and
    /// observation also checks that the pass neither stopped nor locked: a stop met after the hold in the same band
    /// keeps `ownStashFull` in its report, so that alone does not tell a hold from a stop (the merge of round 15, which
    /// keeps the assertions of both branches' versions of this test).
    @Test(
        "a band held past the share of unopened versions replaces its passed-over entries, as any band read whole",
        arguments: HoldingArm.allCases)
    func heldBandReplacesItsPassedOverEntries(arm: HoldingArm) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5401)
        let admitting = MergeSwitch(failing: [])
        let error: any Error & Sendable =
            arm == .keyNotHeld
            ? SyncKeyringError.unknownKey(UUID.seeded(using: &generator)) : ForeignAdmitMerger.ReadersOwnFailure()
        let merger = ScriptedMerger(
            base: FakeItemMerger(keyring: a.keyring), admitting: admitting, admitError: error,
            merging: MergeSwitch(failing: []), mergeError: error)
        let keyring = DigestTripKeyring(base: a.keyring)
        let engine = Self.admittingEngine(
            of: a, household: household, switchboard: admitting,
            keyring: arm == .knownErrorBeforeAdmission ? keyring : nil, merger: merger
        ) {
            $0.maximumStashedPerDevice = arm == .knownErrorBeforeAdmission ? 0 : 1
        }
        try await engine.sync()
        let second = await household.device(a.deviceID)
        await second.upgrade()
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        let k = try await H.id(inBand: 5, of: a, using: &generator)
        let key = RecordKey(recordID: y, kind: .item)
        if arm == .knownErrorBeforeAdmission {
            // Not the base's store failure: here any record store error but a `StorageFailure` ends the pass, reported,
            // before the catch-all (`stored`, review K7-1), so it would stop the sync instead of holding the band.
            // `mergeFailed` is a known type that is neither a stop, a deferral, `admissionFailed` nor intrinsic, thrown
            // by the digest at every `checkBand` of Y (never cached, since it never answers): the not-opened arm.
            await keyring.arm(y, .mergeFailed, times: 1_000)
        } else {
            await admitting.fail([y])
        }
        // Y's first version fills the share of one, and its second passes it; with a share of none, the first passes it.
        // Either way band 5 is held by the second round.
        for round in 1...2 {
            try await second.save(H.login(y, title: "the second installation's, \(round)"))
            try await second.sync()
            let report = try await engine.sync()
            #expect(report.stoppedBy == nil && !report.locked, "round \(round)")
            #expect(
                report.ownStashFull == (round == 1 && arm != .knownErrorBeforeAdmission ? [] : [key]), "round \(round)")
        }
        let statusSlot = StashKey(recordID: k, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: a.deviceID)
        for observation in UInt8(1)...3 {
            try await second.observe(observation, of: k)
            #expect(try await second.sync().bandsWritten.contains(5))
            let report = try await engine.sync()
            #expect(report.stoppedBy == nil && !report.locked, "observation \(observation)")
            #expect(!report.bandsWritten.contains(5) && report.ownStashFull == [key], "observation \(observation)")
            // The slot holds the entry of the copy on the transport, the second installation's latest, alone.
            let copy = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
            let kept = try await engine.currentState().stash[statusSlot]
            #expect(kept?.records.count == 1, "observation \(observation)")
            #expect(kept?.records == Set(copy.passedOverRecords.filter { $0.recordID == k }))
        }
    }

    /// Review finding R14-4, the share's byte bound. The threat is R13-2's: a second installation under this device's ID
    /// writing versions this installation cannot open. The share is counted in bytes as well as entries, so a few large
    /// versions cannot pass it while the entry count stays low: here the entries are left at their default and the bytes
    /// are one and a half times the stored length of the second installation's first version of Y, or, `exact`, that
    /// length exactly (review K6-4, `bytesBoundaryStrict`: a version that fills the share to the byte fits). That
    /// version is kept; the second, larger (it carries the first in its history), does not fit, and its band is held,
    /// named.
    @Test(
        "the share of unopened versions is counted in bytes too: a version past its bytes holds the band",
        arguments: [false, true])
    func unopenedShareCountsBytes(exact: Bool) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5402)
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        let key = RecordKey(recordID: y, kind: .item)
        try await second.save(H.login(y, title: "the second installation's, 1"))
        try await second.sync()
        let first = try #require(await second.store.record(key))
        let length = OpaqueBandRecord(BandRecord(key: key, row: first, erasure: nil)).storedLength
        let admitting = MergeSwitch(failing: [y])
        let merger = ScriptedMerger(
            base: FakeItemMerger(keyring: a.keyring), admitting: admitting,
            admitError: ForeignAdmitMerger.ReadersOwnFailure(), merging: MergeSwitch(failing: []),
            mergeError: ForeignAdmitMerger.ReadersOwnFailure())
        let engine = Self.admittingEngine(of: a, household: household, switchboard: admitting, merger: merger) {
            $0.maximumStashedBytesPerDevice = exact ? length : length + length / 2
        }
        let slot = StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)

        let kept = try await engine.sync()
        #expect(kept.bandsWritten.contains(5) && kept.ownStashFull.isEmpty)
        #expect(try await engine.currentState().stash[slot]?.records.count == 1)

        try await second.save(H.login(y, title: "the second installation's, 2"))
        try await second.sync()
        let held = try await engine.sync()
        #expect(!held.bandsWritten.contains(5) && held.ownStashFull == [key])
        #expect(try await engine.currentState().stash[slot]?.records.count == 1)
    }

    /// Review finding R14-4, what the share counts: the versions of this device's own bands that it has not opened, of a
    /// kind it carries, and nothing else under this device. The threat is R13-2's second installation, here of the later
    /// version. First it leaves two other entries in this device's own slot: its version of M, an item both hold, which
    /// opens here and whose merge waits for a key (kept marked, carried beside), and its scan status of K, which this
    /// installation passes over (handed on). Neither is an unopened version, so with a share of one, Y, which this
    /// installation cannot open, is still kept and its band written without it.
    @Test("the share of unopened versions counts neither opened versions nor kinds this device passes over")
    func unopenedShareCountsOnlyUnopenedVersionsOfCarriedKinds() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5403)
        let admitting = MergeSwitch(failing: [])
        let merging = MergeSwitch(failing: [])
        let merger = ScriptedMerger(
            base: FakeItemMerger(keyring: a.keyring), admitting: admitting,
            admitError: ForeignAdmitMerger.ReadersOwnFailure(), merging: merging,
            mergeError: SyncKeyringError.unknownKey(UUID.seeded(using: &generator)))
        let engine = Self.admittingEngine(of: a, household: household, switchboard: admitting, merger: merger) {
            $0.maximumStashedPerDevice = 1
        }
        let m = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(m, title: "this installation's"))
        try await engine.sync()
        let second = await household.device(a.deviceID)
        await second.upgrade()
        try await second.pull()
        try await second.save(H.login(m, title: "the second installation's"))
        let k = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.observe(1, of: k)
        try await second.sync()
        await merging.fail([m])
        try await engine.sync()
        let before = try await engine.currentState()
        let marked = try #require(
            before.stash[StashKey(recordID: m, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)])
        #expect(!marked.records.isEmpty && marked.opened == marked.records)
        #expect(
            before.stash[StashKey(recordID: k, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: a.deviceID)]?
                .records.isEmpty == false)

        let y = try await H.id(inBand: 6, of: a, using: &generator)
        await admitting.fail([y])
        try await second.save(H.login(y, title: "the second installation's"))
        try await second.sync()
        let report = try await engine.sync()
        #expect(report.bandsWritten.contains(6) && report.ownStashFull.isEmpty)
        let slot = try #require(
            try await engine.currentState().stash[
                StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)
    }
}

/// Review K6 of PR #25, on the band keyring's branch: K6-2 (a record store error of no type the engine knows is a stop
/// at every record store call, not only at a join's read) and K6-4 (`catchAllStashIntoState`: the record loop's
/// catch-all keeps an own band's version it could not open in the state the band saves). Part of "Adversarial: sync
/// state (prototype)".
extension AdversarialBandSyncTests {
    /// The record store call that throws an error of no type the engine knows (review K6-2).
    enum StoreCall: String, CaseIterable, Sendable {
        /// The read of a kind's rows for U5's high water, before a pull's band is joined.
        case highWater
        /// A band's commit, after its join.
        case commit
        /// The read of a kind's rows in a publish's scan.
        case publishScan
        /// The read of a row whose deletion is pending, as the state is loaded and settled.
        case pendingRead
        /// The commit of a pending deletion, as the state is loaded and settled.
        case pendingCommit
        /// The stash join's commit, joining a version of an own band that had not opened (review K7-3's gaps).
        case stashCommit
        /// The commit of a publish's join of its own band's copy, a publish alone (review K7-3's gaps).
        case publishJoinCommit
        /// The read of a kind's rows by `contents`, the first read a publish makes after its own band's join commits
        /// (review K7-3's gaps).
        case contents
    }

    /// Review K6-2. Threat: none; a record store (phase 2's production adapters) that answers outside its port's
    /// contract, which throws `StorageFailure`s, with an error of no type the engine knows. Such an error at a join's read
    /// ends the pass, reported (`stoppedBy == .other`), nothing refused, stashed or remembered (the merge of round 12);
    /// at every other record store call it was thrown out of `sync()`, `pull()` and `publish()`, so one store failure had
    /// two outcomes by call site, and the docs claimed a third. It is a stop at every call a pull or publish makes: the
    /// high water's read, a band's commit (all or nothing, so nothing of the band is applied or remembered), the
    /// publish's scan, and the settling of a pending deletion at load. `erase`, which has no stop, throws the store's
    /// error as it was. Once the store answers, the sync completes. Review K7-3 found three calls with no case of their
    /// own: the stash join's commit (the version stays stashed), the publish's join of its own band (whose report the
    /// stop used to discard) and `contents` alone (after that join committed): each is a stop, and nothing is written.
    @Test(
        "a record store error of no known type stops the sync with a report at every record store call",
        arguments: StoreCall.allCases)
    func unclassifiedStoreFailureAtAnyCallStopsTheSync(call: StoreCall) async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        let store = TrippingRecordStore(base: a.store)
        let switchboard = MergeSwitch(failing: [])
        let engine = Self.admittingEngine(of: a, household: household, switchboard: switchboard, store: store)
        try await engine.sync()
        var generator = SeededGenerator(seed: 0x6B20)
        let x = UUID.seeded(using: &generator)
        try await b.save(H.login(x, title: "B's"))
        try await b.sync()
        let name = BandLocation(vaultID: H.vault, device: b.deviceID, index: try await b.band(of: x)).name
        let accepted = try await engine.currentState().accepted[name]
        let xKey = RecordKey(recordID: x, kind: .item)

        switch call {
        case .highWater, .commit:
            if call == .highWater {
                await store.armReads(UnknownStoreFailure())
            } else {
                await store.armCommits(UnknownStoreFailure())
            }
            let report = try await engine.sync()
            #expect(report.stoppedBy == .other && !report.locked && report.applied == 0)
            #expect(report.recordsRefused.isEmpty && report.bandsWritten.isEmpty)
            if call == .highWater { #expect(report.fetched == 0) }
            #expect(await a.store.record(xKey) == nil)
            let state = try await engine.currentState()
            #expect(state.accepted[name] == accepted && state.refused[name] == nil && state.quarantine.isEmpty)
        case .publishScan:
            try await engine.pull()
            try await a.save(H.login(UUID.seeded(using: &generator), title: "A's"))
            let objects = await household.base.allObjects
            await store.armReads(UnknownStoreFailure())
            let report = try await engine.publish()
            #expect(report.stoppedBy == .other && !report.locked && report.bandsWritten.isEmpty)
            #expect(await household.base.allObjects == objects)
        case .pendingRead, .pendingCommit:
            try await engine.pull()
            let y = UUID.seeded(using: &generator)
            try await a.save(H.login(y, title: "A's, to delete"))
            try await engine.sync()
            let yKey = RecordKey(recordID: y, kind: .item)
            // A deletion whose commit fails is recorded pending, and `erase` throws what the store threw.
            await store.armCommits(UnknownStoreFailure())
            await #expect(throws: UnknownStoreFailure.self) { try await engine.erase(yKey) }
            #expect(try await engine.currentState().pendingErasures[yKey] != nil)
            if call == .pendingRead {
                await store.disarm()
                await store.arm(yKey, UnknownStoreFailure())
            }
            let report = try await engine.sync()
            #expect(report.stoppedBy == .other && report.listed == 0 && report.bandsWritten.isEmpty)
            #expect(try await engine.currentState().pendingErasures[yKey] != nil)
            #expect(await a.store.record(yKey) != nil)
            // `erase` settles the pending deletion first, and throws the store's error, not the stop.
            await #expect(throws: UnknownStoreFailure.self) { try await engine.erase(xKey) }
            await store.disarm()
            let settled = try await engine.sync()
            #expect(settled.stoppedBy == nil)
            #expect(await a.store.record(yKey) == nil)
            #expect(try await engine.currentState().pendingErasures.isEmpty)
        case .stashCommit:
            try await engine.pull()
            let second = await household.device(a.deviceID)
            try await second.pull()
            let y = try await H.id(inBand: 5, of: a, using: &generator)
            let yKey = RecordKey(recordID: y, kind: .item)
            let slot = StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)
            try await second.save(H.login(y, title: "the second installation's"))
            try await second.sync()
            await switchboard.fail([y])
            #expect(try await engine.sync().unopenedHeld.contains(yKey))
            #expect(try await engine.currentState().stash[slot]?.records.count == 1)
            await switchboard.heal()
            let objects = await household.base.allObjects
            await store.armCommits(UnknownStoreFailure())
            let report = try await engine.sync()
            #expect(report.stoppedBy == .other && !report.locked && report.applied == 0)
            #expect(report.recordsRefused.isEmpty && report.bandsWritten.isEmpty)
            #expect(await household.base.allObjects == objects)
            let state = try await engine.currentState()
            #expect(state.stash[slot]?.records.count == 1 && state.quarantine.isEmpty)
            #expect(await a.store.record(yKey) == nil)
            await store.disarm()
            #expect(try await engine.sync().bandsWritten.contains(5))
            #expect(try await a.item(y).title == "the second installation's")
        case .publishJoinCommit, .contents:
            try await engine.pull()
            let second = await household.device(a.deviceID)
            try await second.pull()
            let y = try await H.id(inBand: 5, of: a, using: &generator)
            let yKey = RecordKey(recordID: y, kind: .item)
            try await second.save(H.login(y, title: "the second installation's"))
            #expect(try await second.sync().bandsWritten.contains(5))
            try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "this installation's"))
            let objects = await household.base.allObjects
            if call == .publishJoinCommit {
                await store.armCommits(UnknownStoreFailure())
            } else {
                await store.armReadsAfterCommit(UnknownStoreFailure())
            }
            let report = try await engine.publish()
            #expect(report.stoppedBy == .other && !report.locked && report.bandsWritten.isEmpty)
            #expect(report.fetched == 1)
            #expect(await household.base.allObjects == objects)
            // `contents` fails after the join committed: Y is in the store, and band 5 is not written without it.
            #expect((await a.store.record(yKey) != nil) == (call == .contents))
            await store.disarm()
            #expect(try await engine.sync().bandsWritten.contains(5))
            let band = try #require(try await household.publishedBand(of: a, index: 5))
            #expect(band.records.contains { $0.key == yKey })
        }

        await store.disarm()
        let healed = try await engine.sync()
        #expect(healed.stoppedBy == nil && !healed.locked)
        #expect(try await a.item(x).title == "B's")
    }

    /// Review K6-4 (`catchAllStashIntoState`), on this branch's record loop. The threat is R13-2's second installation
    /// under this device's ID, whose version Y of an item in band 5 this installation cannot judge: here the keyring's
    /// digest of Y, at `checkBand`, answers with an error of a type the engine knows that is neither a stop, a deferral
    /// nor the bytes' (`mergeFailed`, outside the keyring's contract), so the pull's record loop meets Y in its
    /// catch-all not opened, with room in the share. Y is kept in the stash under this device, unopened and marked, in
    /// the state the band's join saves (`next`), and named; kept in `state` instead, the band's save overwrote it, and
    /// Y was in neither the stash nor the band this device wrote. Once the digest answers, the next sync's stash join
    /// admits Y and band 5 is written holding it. Until review K7-1 the record store threw the error, at Y's read, at
    /// every read of the sync, so the test ran a whole `sync()` and saw band 5 written without Y
    /// (`knownStoreErrorBeforeAdmissionStashesTheVersion`); a store's error of any type but a `StorageFailure` is a
    /// stop now (`knownStoreErrorAtAJoinsReadStopsTheSync`), so the keyring is the one way left to the branch. A digest
    /// that answers once is remembered for the sync (`band(of:)`'s cache), and the publish places Y's stash entry under
    /// the current key before it joins its own band's copy again, which a digest failing throughout would stop (review
    /// K7-2): so the test reads the state the pull saved, where the catch-all's choice of state shows. The share has
    /// room, so the arm costs Y alone (R12-1) and the pull does not hold band 5: it is not named in `deferred`, and its
    /// token moves to the copy read whole (review K8-1: the store's version of this test pinned that by the band
    /// written without Y, which a digest trip cannot reach; a mutant holding the band always survived every band test).
    @Test("an own band's version a keyring error of a known type kept from opening is stashed by the pull's join")
    func knownKeyringErrorBeforeAdmissionStashesTheVersion() async throws {
        let household = await H.make(1)
        try await household.settle()
        let keyring = DigestTripKeyring(base: household.devices[0].keyring)
        let (engine, y, z, location) = try await Self.secondInstallation(household, keyring: keyring, seed: 0x6B21)
        let a = household.devices[0]
        let key = RecordKey(recordID: y, kind: .item)
        let tokenBefore = try await engine.currentState().ownTokens[location.index]
        await keyring.arm(y, .mergeFailed)

        let report = try await engine.pull()
        #expect(report.stoppedBy == nil && !report.locked && report.ownStashFull.isEmpty)
        #expect(!report.deferred.contains(location.name))
        #expect(try await engine.currentState().ownTokens[location.index] != tokenBefore)
        #expect(report.recordsRefused.contains(BandRejection(name: location.name, reason: .mergeFailed(y))))
        let slot = try #require(
            try await engine.currentState().stash[
                StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)])
        #expect(slot.records.count == 1 && slot.opened.isEmpty && slot.unjoined == slot.records)
        #expect(await a.store.record(key) == nil)

        let healed = try await engine.sync()
        #expect(healed.stoppedBy == nil && healed.bandsWritten.contains(location.index))
        let band = try #require(try await household.publishedBand(of: a, index: location.index))
        #expect(band.records.contains { $0.key == key } && band.records.contains { $0.key.recordID == z })
    }
}

/// Review K7 of PR #25: K7-1 (a record store error of a type the engine knows, outside the port's contract, kept that
/// type's meaning, so an own band's version was refused, quarantined, kept aside from the stash or lost) and K7-3 (a
/// store stop in a publish's join of its own band discarded the join's report, a lock included). Part of "Adversarial:
/// sync state (prototype)".
extension AdversarialBandSyncTests {
    /// An error of a type the engine knows, thrown by the record store, outside its port's contract (review K7-1).
    enum KnownStoreError: String, CaseIterable, Sendable {
        /// `EnvelopeError.truncated`: intrinsic from a band, so the version was refused for its bytes.
        case envelope
        /// `SyncKeyringError.notPermitted`: the keyring's answer that bands do not serve the vault.
        case notPermitted
        /// `SyncKeyringError.locked`: the keyring's lock, a deferral.
        case locked
        /// `BandRejectionReason.mergeFailed`: the reader's own refusal.
        case mergeFailed
        /// `SyncTransportError.unavailable`: a transport's error that stops the sync.
        case transport

        func error(_ recordID: UUID) -> any Error & Sendable {
            switch self {
            case .envelope: EnvelopeError.truncated
            case .notPermitted: SyncKeyringError.notPermitted(H.vault)
            case .locked: SyncKeyringError.locked
            case .mergeFailed: BandRejectionReason.mergeFailed(recordID)
            case .transport: SyncTransportError.unavailable
            }
        }
    }

    /// Review K7-1, the record loop. Threat: none beyond a faulty store; phase 2's production store adapters, or a
    /// decorator over one, that answer a read with an error some other component threw (an envelope or keyring error
    /// met reading a row, a transport's). The second installation's version Y in this device's band 5, with the
    /// quarantine's share at none. An error's type said what it means from whichever component threw it, so an
    /// `EnvelopeError` refused Y for its bytes: kept aside, or, the share full, dropped and counted, and band 5 written
    /// over the copy that held Y, which was then in no store, stash, band or quarantine (the PoC). A `locked` or
    /// `mergeFailed` stashed it and wrote the band without it, a `notPermitted` reported that bands do not serve the
    /// vault, and a transport's error was thrown out of `sync()`. The rule: a failure of local storage stops a sync and
    /// never rejects the object. Each is a stop, `.other`, with no lock: nothing refused, kept aside or stashed, band 5
    /// as it was on the transport; once the store reads, Y joins and band 5 is written with Y and Z.
    @Test(
        "a record store error of a known type at a join's read stops the sync, and the version is never rejected",
        arguments: KnownStoreError.allCases)
    func knownStoreErrorAtAJoinsReadStopsTheSync(error: KnownStoreError) async throws {
        let household = await H.make(1)
        try await household.settle()
        let a = household.devices[0]
        let store = TrippingRecordStore(base: a.store)
        let (engine, y, z, location) = try await Self.secondInstallation(household, store: store, seed: 0x6B21) {
            $0.maximumQuarantinedPerDevice = 0
        }
        let key = RecordKey(recordID: y, kind: .item)
        let copy = await household.base.allObjects[location.name]
        await store.arm(key, error.error(y))

        let report = try await engine.sync()
        #expect(report.stoppedBy == .other && !report.locked)
        #expect(report.recordsRefused.isEmpty && report.quarantineFull == 0 && report.bandsWritten.isEmpty)
        #expect(await household.base.allObjects[location.name] == copy)
        let state = try await engine.currentState()
        #expect(state.quarantine.isEmpty && state.stash.keys.allSatisfy { $0.recordID != y })
        #expect(state.refused[location.name] == nil)

        await store.disarm()
        let healed = try await engine.sync()
        #expect(healed.stoppedBy == nil && healed.bandsWritten.contains(location.index))
        #expect(await a.store.record(key) != nil)
        let band = try #require(try await household.publishedBand(of: a, index: location.index))
        #expect(band.records.contains { $0.key == key } && band.records.contains { $0.key.recordID == z })
    }

    /// Review K7-1, the stash join. The threat is R13-2's second installation: its version Y of an item in this
    /// device's band 5 did not open here (its admission failed), so Y is kept in the stash under this device, the only
    /// copy this device holds (review finding R12-1), and band 5 was written without it. At the next pull the stash
    /// join admits Y and reads its row, and the store answers with an `EnvelopeError`, outside its contract: taken for
    /// the bytes', Y was kept aside in the quarantine (or, its share full, dropped) and taken out of the stash with its
    /// mark. It is a stop: Y stays stashed and marked, nothing is kept aside, and once the store reads, Y joins and
    /// band 5 is written with it.
    @Test("a record store error of a known type in the stash join stops the sync, and the stashed version stays")
    func knownStoreErrorInTheStashJoinKeepsTheEntry() async throws {
        let household = await H.make(1)
        try await household.settle()
        let a = household.devices[0]
        let store = TrippingRecordStore(base: a.store)
        let switchboard = MergeSwitch(failing: [])
        var generator = SeededGenerator(seed: 0x6B22)
        let engine = Self.admittingEngine(of: a, household: household, switchboard: switchboard, store: store) {
            $0.maximumQuarantinedPerDevice = 0
        }
        try await engine.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        let key = RecordKey(recordID: y, kind: .item)
        let slot = StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)
        try await second.save(H.login(y, title: "the second installation's"))
        try await second.sync()
        await switchboard.fail([y])
        #expect(try await engine.sync().unopenedHeld.contains(key))
        let stashed = try #require(try await engine.currentState().stash[slot])
        #expect(stashed.records.count == 1 && stashed.unjoined == stashed.records)
        await switchboard.heal()
        await store.arm(key, EnvelopeError.truncated)

        let report = try await engine.sync()
        #expect(report.stoppedBy == .other && !report.locked)
        #expect(report.recordsRefused.isEmpty && report.quarantineFull == 0 && report.bandsWritten.isEmpty)
        let state = try await engine.currentState()
        #expect(state.stash[slot] == stashed && state.quarantine.isEmpty)

        await store.disarm()
        let healed = try await engine.sync()
        #expect(healed.stoppedBy == nil && healed.bandsWritten.contains(5))
        #expect(try await a.item(y).title == "the second installation's")
        #expect(try await engine.currentState().stash[slot] == nil)
        let band = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(band.records.contains { $0.key == key })
    }

    /// Review K7-3. Threat: none beyond a faulty store, as in K6-2. A publish joins its own band's copy before writing
    /// it, into a report of its own: the second installation's two items in band 5, whose later one's digest finds the
    /// vault locked after the earlier one joined, and then the band's commit throws an error of no known type. The
    /// `StoreStop` left the join before its report was absorbed, so the publish reported the stop alone and lost the
    /// lock, against K5-2 ("`locked` is reported beside a stop and never hidden by one"): a UI that asks to unlock on
    /// `locked` was told of a store failure instead. Whatever leaves the join, its report is absorbed first: the stop
    /// and the lock are both reported, band 5 is named in `deferred`, and nothing is written.
    @Test("a lock met in a publish's join of its own band is reported beside a store stop at its commit")
    func publishJoinStoreStopKeepsTheLock() async throws {
        let household = await H.make(1)
        try await household.settle()
        let a = household.devices[0]
        let store = TrippingRecordStore(base: a.store)
        let keyring = DigestTripKeyring(base: a.keyring)
        var generator = SeededGenerator(seed: 0x6B31)
        let engine = Self.admittingEngine(
            of: a, household: household, switchboard: MergeSwitch(failing: []), store: store, keyring: keyring)
        try await engine.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let one = try await H.id(inBand: 5, of: a, using: &generator)
        let two = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.save(H.login(one, title: "the second installation's first"))
        try await second.save(H.login(two, title: "the second installation's second"))
        #expect(try await second.sync().bandsWritten.contains(5))
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "this installation's"))
        await keyring.arm(one.precedes(two) ? two : one, .lock)
        await store.armCommits(UnknownStoreFailure())
        let objects = await household.base.allObjects
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5)

        let report = try await engine.publish()
        #expect(report.stoppedBy == .other)
        #expect(report.locked, "the lock met before the stop is reported beside it (K5-2)")
        #expect(report.deferred.contains(location.name) && report.bandsWritten.isEmpty)
        #expect(await household.base.allObjects == objects)
        #expect(await a.store.record(RecordKey(recordID: one.precedes(two) ? one : two, kind: .item)) == nil)
    }
}
