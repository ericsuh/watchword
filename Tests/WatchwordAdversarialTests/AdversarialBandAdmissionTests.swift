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
private actor TrippingRecordStore: RecordStore {
    let base: InMemoryRecordStore
    private var armed: (key: RecordKey, error: any Error)?

    init(base: InMemoryRecordStore) { self.base = base }

    func arm(_ key: RecordKey, _ error: any Error & Sendable) { armed = (key, error) }

    func disarm() { armed = nil }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }

    func record(_ key: RecordKey) async throws -> StoredRecord? {
        if let armed, armed.key == key { throw armed.error }
        return await base.record(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws { try await base.commit(change) }

    func eraseAll() async throws { await base.eraseAll() }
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
        _ household: BandHousehold, store: TrippingRecordStore? = nil, keyring: (any BandKeyring)? = nil, seed: UInt64
    ) async throws -> (engine: BandSyncEngine, y: UUID, z: UUID, location: BandLocation) {
        let a = household.devices[0]
        var generator = SeededGenerator(seed: seed)
        let engine = Self.admittingEngine(
            of: a, household: household, switchboard: MergeSwitch(failing: []), store: store, keyring: keyring)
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

    /// Review findings R12-3 and R11-2 (the gate kept as defence). Threat: none; a store that answers a read of one row
    /// with an error of no type the engine knows, outside its port's contract, while the band holding that row is joined
    /// for a write. Nothing showed the version open, so it is not marked: it is kept in the stash under this device,
    /// unopened, and the band is written without it (review finding R12-1), never with it under this device's
    /// signature; the refusal is named as the reader's own (`.keyring(.other)`), not as a malformed entry. Once the store
    /// reads again, the version is admitted at the next pull and its band written again, holding it.
    @Test("a version a store error kept from opening is not marked, is named as the reader's own, and waits alone")
    func unclassifiedStoreFailureMarksNothing() async throws {
        let household = await H.make(1)
        try await household.settle()
        let store = TrippingRecordStore(base: household.devices[0].store)
        let (engine, y, z, location) = try await Self.secondInstallation(household, store: store, seed: 0x5214)
        await store.arm(RecordKey(recordID: y, kind: .item), UnknownStoreFailure())

        let report = try await engine.sync()
        #expect(report.recordsRefused.contains(BandRejection(name: location.name, reason: .keyring(.other))))
        #expect(report.bandsWritten.contains(5) && report.ownBandsNotJoined.isEmpty)
        let written = try #require(try await household.publishedBand(of: household.devices[0], index: 5))
        #expect(written.records.contains { $0.key.recordID == z })
        #expect(!written.records.contains { $0.key.recordID == y })
        let slot = try #require(
            try await engine.currentState().stash[
                StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: household.devices[0].deviceID)])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)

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
    /// installations' items.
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

        await #expect(throws: BandSyncError.keyringFailure) { try await engine.publish() }
        #expect(await Self.ownCopies(of: a, in: household) == copies)
        let state = try await engine.currentState()
        #expect(state.refused.isEmpty && state.quarantine.isEmpty)

        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(location.index) && healed.rejected.isEmpty)
        let band = try #require(try await household.publishedBand(of: a, index: location.index))
        #expect(band.records.contains { $0.key.recordID == y } && band.records.contains { $0.key.recordID == z })
    }
}
