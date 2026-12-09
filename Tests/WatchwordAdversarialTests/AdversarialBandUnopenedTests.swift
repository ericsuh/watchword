import Foundation
import Testing
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Which writers' versions `admit` fails for, for a reason of the reader's own, until healed: with an error of a type
/// the engine does not know, or, `deferring`, as a keyring that does not hold the version's key
/// (`SyncKeyringError.unknownKey`, a deferral). And which writers' versions it finds do not open
/// (`BandAdmissionError.doesNotOpen`), from `refuse` on: what a keyring or codec change makes of a version that opened
/// before (review finding R18-1), until `open`. And, per record, an answer of the keyring's that `admit` relays
/// (`answer`): the vault locked, or bands not serving it, as the production merger's admission asks the keyring (review
/// K9-2).
private actor AdmitSwitch {
    private(set) var failing: Set<UUID>
    private(set) var refusing: Set<UUID> = []
    private var answers: [UUID: SyncKeyringError] = [:]
    private var answered: [UUID: Int] = [:]
    nonisolated let deferring: Bool

    init(failing: Set<UUID>, deferring: Bool = false) {
        self.failing = failing
        self.deferring = deferring
    }

    func heal() { failing = [] }

    func heal(_ writer: UUID) { failing.remove(writer) }

    func fails(_ writer: UUID) -> Bool { failing.contains(writer) }

    func refuse(_ writer: UUID) { refusing.insert(writer) }

    /// A codec or keyring upgrade: `writer`'s versions open again (review finding R19-6).
    func open(_ writer: UUID) { refusing.remove(writer) }

    func refuses(_ writer: UUID) -> Bool { refusing.contains(writer) }

    /// Makes `admit` answer `error` for every version of `recordID` from now on, or answer as before when `nil`.
    func answer(_ recordID: UUID, with error: SyncKeyringError?) { answers[recordID] = error }

    func answer(for recordID: UUID) -> SyncKeyringError? {
        guard let answer = answers[recordID] else { return nil }
        answered[recordID, default: 0] += 1
        return answer
    }

    /// How many times `admit` has given `recordID`'s scripted answer (review K10-2).
    func timesAnswered(_ recordID: UUID) -> Int { answered[recordID] ?? 0 }

    /// The writers it refuses, as the admission epoch's bytes (review finding R20-1): `refuse` and `open` are a codec's
    /// changes, and move it. `failing` is the reader's own and moves nothing.
    func epoch() -> [UInt8] {
        refusing.sorted { $0.uuidString < $1.uuidString }.flatMap { $0.uuidString.utf8 }
    }
}

/// What a sync saved, and how many saves came before a registry read lapsed (review finding R20-4): a stop or a wait
/// at a registry read saves nothing after it.
private actor LapseLog {
    private(set) var saves = 0
    private(set) var savesAtLapse: Int?

    func saved() { saves += 1 }

    func lapsed() { if savesAtLapse == nil { savesAtLapse = saves } }
}

/// A state store that counts its saves in `log`.
private struct CountingStateStore: BandStateStore {
    let base: InMemoryBandStateStore
    let log: LapseLog

    func loadBandState(vaultID: UUID) async throws -> BandSyncState? { await base.loadBandState(vaultID: vaultID) }

    func saveBandState(_ state: BandSyncState) async throws {
        await log.saved()
        await base.saveBandState(state)
    }
}

/// A keyring whose registry reads lapse (review findings K10-1 and R20-4): each read (`retiredAuthors`,
/// `trustedAuthors`, `verificationEpoch`) on its own, from its `after`-th call on, answering empty, as PR #25's
/// production keyring did when its registry read failed (`try?`), or throwing `failure`, as the port asks. `lapse(_:)`
/// lapses `retiredAuthors` and `trustedAuthors` together from now on.
private actor RegistryLapseKeyring: BandKeyring {
    struct StoreLapse: StorageFailure {}
    struct RegistryUnavailable: Error {}

    enum Read: Sendable { case retired, trusted, epoch }

    private struct Lapse {
        var after: Int
        var failure: (any Error)?
    }

    let base: any BandKeyring
    let log: LapseLog?
    private var lapses: [Read: Lapse] = [:]
    private var reads: [Read: Int] = [:]

    init(base: any BandKeyring, log: LapseLog? = nil) {
        self.base = base
        self.log = log
    }

    func lapse(_ failure: (any Error)? = nil) {
        lapse(.retired, after: reads[.retired, default: 0], failure)
        lapse(.trusted, after: reads[.trusted, default: 0], failure)
    }

    func lapse(_ read: Read, after allowed: Int, _ failure: (any Error)? = nil) {
        lapses[read] = Lapse(after: allowed, failure: failure)
    }

    /// How many times `which` has been asked so far.
    func readCount(_ which: Read) -> Int { reads[which, default: 0] }

    private func read<T: Sendable>(_ which: Read, empty: T, _ answer: () async throws -> T) async throws -> T {
        let count = reads[which, default: 0]
        reads[which] = count + 1
        guard let lapse = lapses[which], count >= lapse.after else { return try await answer() }
        await log?.lapsed()
        if let failure = lapse.failure { throw failure }
        return empty
    }

    func currentKeyID(vaultID: UUID) async throws -> UUID { try await base.currentKeyID(vaultID: vaultID) }

    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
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

    func retiredAuthors(vaultID: UUID) async throws -> Set<UUID> {
        try await read(.retired, empty: []) { try await base.retiredAuthors(vaultID: vaultID) }
    }

    func trustedAuthors(vaultID: UUID) async throws -> Set<UUID> {
        try await read(.trusted, empty: []) { try await base.trustedAuthors(vaultID: vaultID) }
    }

    func verificationEpoch(vaultID: UUID) async throws -> [UInt8] {
        try await read(.epoch, empty: []) { try await base.verificationEpoch(vaultID: vaultID) }
    }
}

/// A merger of the later version (`StatusJoinMerger`, merges failing for the records `switchboard` names) whose `admit`
/// fails for the versions of the writers `admission` names, with an error of a type the engine does not know: a key
/// this installation does not hold, or a later kind's code failing for want of something local (review finding K4-1).
private struct UnopenedStatusMerger: BandRecordMerger {
    struct ReadersOwn: Error {}

    let base: SwitchableStatusMerger
    let admission: AdmitSwitch

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    var admissionEpoch: [UInt8] {
        get async { await base.admissionEpoch + admission.epoch() }
    }

    func admit(_ record: StoredRecord) async throws {
        if let answer = await admission.answer(for: record.recordID) { throw answer }
        if await admission.refuses(record.deviceID) { throw BandAdmissionError.doesNotOpen(record.recordID) }
        if await admission.fails(record.deviceID) {
            if admission.deferring { throw SyncKeyringError.unknownKey(record.keyID) }
            throw ReadersOwn()
        }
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

/// The tenth review of ADR 0011's phase 1: findings R10-1 (a version this device has not opened is never written under
/// its signature, decision 7, whichever path carries it into a band) and R10-2 (a record naming a key the reader holds
/// for another vault is the bytes'; one naming a key it does not hold is the reader's own). Part of "Adversarial: sync
/// state (prototype)".
///
/// M is decision 3's adversary (a device of the account that signs while trusted; in phase 2 any member, A4).
extension AdversarialBandSyncTests {
    /// `a`'s engine of the later version, which carries `scanStatus`, over `a`'s store and state (or `stateStore`, a
    /// state lost and started again), with `keyring` and `store` in place of `a`'s where given, the band limit `limit`,
    /// the share of unopened versions (`maximumStashedPerDevice`) `share`, U5's jump bound `jump`, each carrier's share
    /// of the quarantine `quarantine`, and U5's ceiling `ceiling`. Where `restoredAs` is given, the engine runs under
    /// that device's ID and keyring instead (decision 2's restore onto other hardware, over `a`'s store).
    fileprivate static func upgraded(
        _ a: BandTestClient, household: BandHousehold, admission: AdmitSwitch, mergesFailing: Set<UUID> = [],
        keyring: (any BandKeyring)? = nil, store: (any RecordStore)? = nil, stateStore: (any BandStateStore)? = nil,
        limit: Int? = nil, share: Int? = nil, jump: UInt64? = nil, quarantine: Int? = nil, ceiling: UInt64? = nil,
        restoredAs: BandTestClient? = nil
    ) -> BandSyncEngine {
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1
        var configuration = BandSyncConfiguration(schemaVersions: schemas, bandCount: a.bandCount)
        if let limit { configuration.maximumBandLength = limit }
        if let share { configuration.maximumStashedPerDevice = share }
        if let jump { configuration.maximumVersionJump = jump }
        if let quarantine { configuration.maximumQuarantinedPerDevice = quarantine }
        if let ceiling { configuration.maximumVersion = ceiling }
        let device = restoredAs ?? a
        return BandSyncEngine(
            vaultID: H.vault, deviceID: device.deviceID, store: store ?? a.store,
            stateStore: stateStore ?? a.stateStore, transport: household.base, keyring: keyring ?? device.keyring,
            merger: UnopenedStatusMerger(
                base: SwitchableStatusMerger(
                    base: StatusJoinMerger(keyring: device.keyring), switchboard: MergeSwitch(failing: mergesFailing)),
                admission: admission),
            configuration: configuration)
    }

    /// `rows` (scan status of one or several records) in a band of `carrier`, put on the transport as M would sign it.
    fileprivate static func plant(_ rows: [StoredRecord], by carrier: BandTestClient, household: BandHousehold)
        async throws
    {
        let index = try await carrier.band(of: rows[0].recordID)
        let records = rows.map { BandRecord(key: $0.key, row: $0, erasure: nil) }.sorted {
            BandPayload.order($0.key, $1.key)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: carrier.deviceID, index: index).name,
            contents: try await carrier.signedBand(index: index, counter: 5, records: records))
    }

    /// Review finding R10-1 (review PoC P18-3). The threat is M: trusted device C writes a `scanStatus` version that
    /// this device, on the earlier version, passes over and keeps in its stash; C is then revoked, and this device
    /// upgrades to carry the kind, but cannot open C's version for a reason of its own (in production a key this
    /// installation does not hold). The hand-on writes this device's band, and before this round wrote C's version into
    /// it, unopened, under this device's signature: if the bytes were junk, every reader that can judge them would
    /// refuse them in this device's band. Now the band is written without it, the entry stays in the stash and is
    /// reported, no band is written for it alone while it stays unopened, and once it opens its band is written again,
    /// holding it.
    @Test("a learnt kind's version this device has not opened is held from its bands, and written once it opens")
    func unopenedStashEntryIsHeldFromTheHandOn() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1820)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let row = try await H.status([1, 2], recordID, version: 1, by: c)
        try await Self.plant([row], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)
        let admission = AdmitSwitch(failing: [c.deviceID])
        let engine = Self.upgraded(a, household: household, admission: admission)
        let index = try await a.band(of: recordID)

        let held = try await engine.sync()
        #expect(held.recordsRefused.map(\.reason) == [.admissionFailed(recordID)])
        #expect(held.bandsWritten.contains(index))
        #expect(!held.carriedUnjoined.contains(row.key))
        #expect(held.unopenedHeld == [row.key])
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(!band.records.contains { $0.key == row.key })
        #expect(H.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [1])

        // Still unopened: refused at every pull, and no band is written for it alone.
        let again = try await engine.sync()
        #expect(again.recordsRefused.map(\.reason) == [.admissionFailed(recordID)])
        #expect(again.bandsWritten.isEmpty)

        await admission.heal()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten == [index] && healed.unopenedHeld.isEmpty)
        let written = try #require(try await household.publishedBand(of: a, index: index))
        #expect(written.records.contains { $0.key == row.key && $0.row == row })
        #expect(H.stashed(recordID, kind: .scanStatus, from: c.deviceID, in: try await a.state()).isEmpty)
    }

    /// Review finding R10-1, a slot of several entries. The threat is M twice: revoked devices C and D each wrote a
    /// version of one `scanStatus` record, both passed over by this device before it upgraded. After the upgrade C's
    /// version opens but its merge with this device's own version fails (carried beside, departure 11), while D's does
    /// not open here. The rule is per entry, not per slot: the band carries C's version beside
    /// the store's and holds D's back.
    @Test("a slot of several entries writes the ones this device opened and holds back the one it has not")
    func slotHoldsOnlyItsUnopenedEntry() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1823)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let d = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let cRow = try await H.status([1], recordID, version: 1, by: c)
        let dRow = try await H.status([2], recordID, version: 1, by: d)
        try await Self.plant([cRow], by: c, household: household)
        try await Self.plant([dRow], by: d, household: household)
        #expect(try await a.sync().passedOver == 2)
        await household.keys.retire(device: c.deviceID)
        await household.keys.retire(device: d.deviceID)
        let own = try await H.status([3], recordID, version: 1, by: a)
        try await a.store.commit(StoreChange(upserts: [own]))
        let engine = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: [d.deviceID]), mergesFailing: [recordID])
        let index = try await a.band(of: recordID)

        let report = try await engine.sync()
        let refused = report.recordsRefused.map(\.reason)
        #expect(refused.count == 2 && refused.contains(.admissionFailed(recordID)))
        #expect(refused.contains(.mergeFailed(recordID)))
        #expect(report.bandsWritten.contains(index))
        #expect(report.carriedUnjoined == [own.key] && report.unopenedHeld == [own.key])
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(band.records.contains { $0.row == own })
        #expect(band.records.contains { $0.row == cRow })
        #expect(!band.records.contains { $0.row == dRow })
    }

    /// A version of `x` by `writer` whose row names `keyID`, with an envelope whose header and context match its entry,
    /// so that every check before `admit` passes and only opening can tell.
    static func row(underKey keyID: UUID, _ x: UUID, writer: UUID) throws -> StoredRecord {
        let context = EnvelopeContext(
            recordID: x, vaultID: H.vault, schemaVersion: BandTestClient.schemaVersions[.item]!, kind: .item,
            keyID: keyID, recordVersion: 1)
        let header = try EnvelopeHeader(
            kind: .item, keyID: keyID, nonce: Array(repeating: 7, count: 12), aad: context.canonicalAAD())
        let envelope = try Envelope(header: header, ciphertext: Array(repeating: 0xAB, count: 48)).serialized()
        return StoredRecord(
            recordID: x, kind: .item, vaultID: H.vault, keyID: keyID, version: 1, deviceID: writer, envelope: envelope)
    }

    /// B's band `index`, holding B's genuine item `genuine` and `crafted` beside it, signed by B (M).
    private static func craftedBand(
        _ b: BandTestClient, index: Int, genuine: UUID, crafted: StoredRecord, household: BandHousehold
    ) async throws -> BandLocation {
        let genuineRow = try #require(await b.store.record(RecordKey(recordID: genuine, kind: .item)))
        let records = [
            BandRecord(key: genuineRow.key, row: genuineRow, erasure: nil),
            BandRecord(key: crafted.key, row: crafted, erasure: nil),
        ].sorted { BandPayload.order($0.key, $1.key) }
        let location = BandLocation(vaultID: H.vault, device: b.deviceID, index: index)
        let counter = try await b.state().counter + 1
        await household.base.tamper(
            location.name, contents: try await b.signedBand(index: index, counter: counter, records: records))
        return location
    }

    /// Review finding R10-2 (a). The threat is M: trusted device B signs a band whose record names the key of another
    /// vault this reader holds. S38 (`keyIDInUse`) never lets this vault's key in under that ID here, so no retry can
    /// open it: the record is the bytes' (`recordDoesNotOpen`; it may be genuine under a squatted key ID, review
    /// finding R11-3, which is why it is kept aside rather than dropped), kept aside, and the band remembered refused
    /// under its token, fetched once, while B's genuine record beside it is joined. Before, the fakes deferred it and
    /// production took it for the reader's own: the band was fetched at every sync.
    @Test("a record naming the key of another vault is refused for its bytes, and its band is fetched once")
    func recordUnderAnotherVaultsKeyIsTheBytes() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        let otherVault = UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!
        let otherKey = await household.keys.addVaultKey(vaultID: otherVault)
        var generator = SeededGenerator(seed: 0x1824)
        let x = UUID.seeded(using: &generator)
        let index = try await b.band(of: x)
        let genuine = try await H.id(inBand: index, of: b, using: &generator)
        try await b.save(H.login(genuine, title: "B's"))
        try await b.sync()
        let location = try await Self.craftedBand(
            b, index: index, genuine: genuine, crafted: try Self.row(underKey: otherKey, x, writer: b.deviceID),
            household: household)

        let first = try await a.pull()
        #expect(first.fetched == 1)
        #expect(first.recordsRefused.map(\.reason) == [.recordDoesNotOpen(x)])
        let state = try await a.state()
        #expect(state.refused[location.name] != nil)
        #expect(state.quarantine.contains { $0.record.key.recordID == x })
        #expect(try await a.item(genuine).title == "B's")
        #expect(try await a.pull().fetched == 0)
    }

    /// Review finding R10-2 (b, c; review PoC P18-1). The threat is M: trusted device B signs a band whose record names
    /// a key ID no reader holds. The fakes now answer as production does (`VaultError.unknownVault`, the reader's own),
    /// so this runs production's path: the record is kept aside as `admissionFailed`, the genuine record beside it is
    /// joined, and the band is neither accepted nor refused, so it is fetched again at every sync while it stands,
    /// since the key may yet arrive. That refetch is the capability the ADR records (one write, a download per sync),
    /// as for a band sealed under a key no reader holds.
    @Test("a record naming a key no reader holds is the reader's own, and its band is fetched at every sync")
    func recordUnderAnUnheldKeyIsRetried() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1818)
        let x = UUID.seeded(using: &generator)
        let index = try await b.band(of: x)
        let genuine = try await H.id(inBand: index, of: b, using: &generator)
        try await b.save(H.login(genuine, title: "B's"))
        try await b.sync()
        let location = try await Self.craftedBand(
            b, index: index, genuine: genuine,
            crafted: try Self.row(underKey: UUID.seeded(using: &generator), x, writer: b.deviceID),
            household: household)

        for _ in 0..<3 {
            let report = try await a.pull()
            #expect(report.fetched == 1)
            #expect(report.recordsRefused.map(\.reason) == [.admissionFailed(x)])
        }
        let state = try await a.state()
        #expect(state.accepted[location.name] == nil && state.refused[location.name] == nil)
        #expect(state.quarantine.contains { $0.record.key.recordID == x })
        #expect(try await a.item(genuine).title == "B's")
    }
}

/// The eleventh review of ADR 0011's phase 1: findings R11-1 (a write that holds an entry back marks its band to be
/// written again once the entry opens, whoever carried it), R11-2 (an opened mark records that admission ran, and an
/// own band's version not judged here holds the band back) and R11-5 (the decisions of R10-1 no test reached).
extension AdversarialBandSyncTests {
    /// The stash slot of `recordID`'s scan status carried by `carrier`.
    fileprivate static func statusSlot(_ recordID: UUID, carriedBy carrier: UUID) -> StashKey {
        StashKey(recordID: recordID, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: carrier)
    }

    /// Review finding R11-1, the review's scenario. The threats are A8 and M: A, of the earlier version, hands on
    /// revoked device R's `scanStatus` version X in its band; A8 loses A's sync state (its store kept), so A reads X
    /// back from its own band as an entry it carries itself; A's own item then leaves X's slot no room (it waits); A
    /// upgrades and cannot open X yet (in production a key not yet received), so the waiting band is written without X,
    /// and written again after A shrinks its item. When X opens, its band must be written again: before this round only
    /// a revoked carrier's entry marked its band on opening, so X was in A's store and on no band any reader fetches
    /// (R's bands are never read again) until A happened to edit something in that band.
    @Test("an entry this device carries itself, held at a write while unopened, has its band written once it opens")
    func ownEntryHeldThenOpenedIsWrittenAgain() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0x1901)
        let limit = 16 << 10
        let r = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let observations = (0..<3000).map { UInt8(truncatingIfNeeded: $0) }
        let row = try await H.status(observations, recordID, version: 1, by: r)
        try await Self.plant([row], by: r, household: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: r.deviceID)
        let index = try await a.band(of: recordID)
        #expect(try await a.sync().bandsWritten.contains(index))

        // A8: the sync state is lost, the store kept. A reads X back from its own band, carried by itself.
        let lost = InMemoryBandStateStore()
        let restored = H.engine(of: a, transport: household.base, stateStore: lost) { $0.maximumBandLength = limit }
        try await restored.pull()
        #expect(H.stashed(recordID, kind: .scanStatus, from: a.deviceID, in: try await restored.currentState()) == [1])
        // A's own item leaves X's slot no room: it waits.
        let big = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(big, title: String(repeating: "A", count: 11_500)))
        #expect(try await restored.sync().handOnDeferred == 1)
        #expect(try await restored.currentState().handOnWaiting[index] != nil)

        // Upgraded, A cannot open X yet: the waiting band is written without it, and the wait is over.
        let admission = AdmitSwitch(failing: [r.deviceID])
        let engine = Self.upgraded(a, household: household, admission: admission, stateStore: lost, limit: limit)
        let held = try await engine.sync()
        #expect(held.recordsRefused.map(\.reason) == [.admissionFailed(recordID)])
        #expect(held.bandsWritten == [index] && held.unopenedHeld == [row.key])
        #expect(try await engine.currentState().handOnWaiting[index] == nil)
        try await a.edit(big) { $0.title = "A's own" }
        let shrunk = try await engine.sync()
        #expect(shrunk.bandsWritten == [index] && shrunk.unopenedHeld == [row.key])
        let without = try #require(try await household.publishedBand(of: a, index: index))
        #expect(!without.records.contains { $0.key == row.key })

        await admission.heal()
        let healed = try await engine.sync()
        #expect(healed.recordsRefused.isEmpty)
        #expect(healed.bandsWritten == [index])
        let written = try #require(try await household.publishedBand(of: a, index: index))
        #expect(written.records.contains { $0.row == row })
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(try await H.observations(recordID, in: late) == observations)
    }

    /// Review findings R11-2 and R12-3. The threat is M: revoked device M's `scanStatus` version X, handed on unread by
    /// A before its upgrade, that A cannot open. Upgraded, A edits in X's band, and the keyring asked for X's band
    /// answers with an error the engine does not know (a phase 2 keyring's own failure, outside the port's contract).
    /// Before round 11 the record loop parked X marked opened, inferring admission from the error's kind, and wrote it
    /// into A's band, unopened, under A's signature; in round 11 the band was held back instead. The keyring's failure
    /// ends the pass: nothing is marked or written, and the copy on the transport is as it was. On the base it is
    /// classified where the keyring is asked and thrown (`BandSyncError.keyringFailure`); on the band keyring's branch
    /// it is classified at the catch that meets it and reported (review K4-3, `stoppedBy == .other`, the merge of round
    /// 12: the reported stop wins, and `keyringFailure` is not there). At the next sync the keyring answers, X still
    /// does not open, and it costs X alone (review finding R12-1): A's band is written with A's edit and without X,
    /// which waits in the stash, named; once X opens, the band is written again, holding it.
    @Test("a version whose placement fails for an unknown reason ends the sync, is not marked, and then waits alone")
    func unclassifiedPlacementFailureMarksNothing() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1902)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let m = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let row = try await H.status([5, 6], recordID, version: 1, by: m)
        try await Self.plant([row], by: m, household: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: m.deviceID)
        let index = try await a.band(of: recordID)
        #expect(try await a.sync().bandsWritten.contains(index))
        let edit = try await H.id(inBand: index, of: a, using: &generator)
        try await a.save(H.login(edit, title: "A's edit"))
        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(recordID, .unclassified)
        let admission = AdmitSwitch(failing: [m.deviceID])
        let engine = Self.upgraded(a, household: household, admission: admission, keyring: keyring)
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        let copy = await household.base.allObjects[name]

        let first = try await engine.sync()
        #expect(first.stoppedBy == .other && !first.bandsWritten.contains(index))
        #expect(await household.base.allObjects[name] == copy)
        #expect(try await engine.currentState().stash[Self.statusSlot(recordID, carriedBy: a.deviceID)] == nil)

        let second = try await engine.sync()
        #expect(second.recordsRefused.map(\.reason).contains(.admissionFailed(recordID)))
        #expect(second.bandsWritten.contains(index) && Set(second.unopenedHeld) == [row.key])
        let without = try #require(try await household.publishedBand(of: a, index: index))
        #expect(without.records.contains { $0.key.recordID == edit })
        #expect(!without.records.contains { $0.key == row.key })
        let state = try await engine.currentState()
        #expect(state.stash.allSatisfy { $0.key.recordID != recordID || $0.value.opened.isEmpty })

        await admission.heal()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(index))
        let written = try #require(try await household.publishedBand(of: a, index: index))
        #expect(written.records.contains { $0.row == row })
        #expect(written.records.contains { $0.key.recordID == edit })
    }

    /// Review finding R12-3, the passed-over loop. The threat is M, a trusted device that writes a `scanStatus` version
    /// this device, on the earlier version, passes over; asked for that version's band, the keyring answers with an
    /// error the engine does not know. Until round 12 the passed-over loop refused the entry as a malformed entry (the
    /// bytes' fault, never the reader's), so the reader dropped M's version from its stash for its own failure.
    /// Classified once where the keyring is asked, the keyring's failure stops the sync: nothing is accepted or
    /// refused, and the next sync passes the version over and keeps it.
    @Test("a passed-over version whose band the keyring cannot name for an unknown reason stops the sync")
    func unclassifiedDigestOfAPassedOverEntryStopsTheSync() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1905)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let m = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let row = try await H.status([7], recordID, version: 1, by: m)
        try await Self.plant([row], by: m, household: household)
        let name = BandLocation(vaultID: H.vault, device: m.deviceID, index: try await m.band(of: recordID)).name
        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(recordID, .unclassified)
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions, bandCount: a.bandCount))

        // On the base the keyring's failure is thrown (`keyringFailure`); on the band keyring's branch it is the
        // keyring's stop, reported (review K4-3; the merge of round 12): either way the pass ends, and nothing is kept
        // for it.
        let stopped = try await engine.sync()
        #expect(stopped.stoppedBy == .other && stopped.recordsRefused.isEmpty)
        let state = try await engine.currentState()
        #expect(state.accepted[name] == nil && state.refused[name] == nil)
        #expect(H.stashed(recordID, kind: .scanStatus, from: m.deviceID, in: state).isEmpty)

        let next = try await engine.sync()
        #expect(next.passedOver == 1 && next.recordsRefused.isEmpty)
        #expect(H.stashed(recordID, kind: .scanStatus, from: m.deviceID, in: try await engine.currentState()) == [1])
    }

    /// Review finding R11-5 (`markBeforePlacing`). The threat is M, as in `unopenedStashEntryIsHeldFromTheHandOn`: a
    /// revoked device's version held from A's band until it opens. It opens after a relaunch (a new engine, which has
    /// placed nothing yet), and the vault locks just as its band is asked for. The entry must stay not marked opened,
    /// so that the next pull admits it again and marks its band then: marked opened before its band was marked dirty,
    /// it would be saved so with no band to write, joined at the next pull, and never
    /// written into a band a reader fetches.
    @Test("a lock while placing an entry that opened leaves it unmarked, and its band is written once unlocked")
    func lockWhilePlacingAnOpenedEntryLeavesItUnmarked() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1903)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let row = try await H.status([1, 2], recordID, version: 1, by: c)
        try await Self.plant([row], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)
        let index = try await a.band(of: recordID)
        let admission = AdmitSwitch(failing: [c.deviceID])
        #expect(try await Self.upgraded(a, household: household, admission: admission).sync().unopenedHeld == [row.key])
        await admission.heal()

        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(recordID, .lock)
        let relaunched = Self.upgraded(a, household: household, admission: admission, keyring: keyring)
        let locked = try await relaunched.sync()
        #expect(locked.locked && locked.bandsWritten.isEmpty)
        let entry = try #require(
            try await relaunched.currentState().stash[Self.statusSlot(recordID, carriedBy: c.deviceID)])
        #expect(entry.records.count == 1 && entry.opened.isEmpty)

        await a.keyring.unlock()
        let unlocked = try await relaunched.sync()
        #expect(unlocked.bandsWritten == [index])
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(band.records.contains { $0.row == row })
    }

    /// Review finding R11-5 (the too-large report). The threat is M: a revoked device's version A cannot open, in a
    /// band whose store records alone pass the room (another device's large item A merged). The band is not written,
    /// and what it holds back unopened is named all the same, both when the band is decided after its copy is joined
    /// and when it is decided from the store, with no fetch: phase 2's screen says what is waiting, and why.
    @Test("an own band too large to write names the entries it holds back unopened, joined or decided from the store")
    func tooLargeBandNamesItsUnopenedEntries() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1904)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let row = try await H.status([3], recordID, version: 1, by: c)
        try await Self.plant([row], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)
        let index = try await a.band(of: recordID)
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let large = StoredRecord(
            recordID: try await H.id(inBand: index, of: a, using: &generator), kind: .item, vaultID: H.vault,
            keyID: keyID, version: 1, deviceID: H.deviceIDs[1], envelope: Array(repeating: 0x5A, count: 17 << 10))
        try await a.store.commit(StoreChange(upserts: [large]))
        let engine = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: [c.deviceID]), limit: 16 << 10)

        let joined = try await engine.sync()
        #expect(joined.ownBandsTooLarge.map(\.index) == [index] && joined.fetched == 1)
        #expect(joined.unopenedHeld == [row.key])
        let fromTheStore = try await engine.sync()
        #expect(fromTheStore.ownBandsTooLarge.map(\.index) == [index] && fromTheStore.fetched == 0)
        #expect(fromTheStore.unopenedHeld == [row.key])
    }
}

/// The twelfth review of ADR 0011's phase 1, finding R12-1: a version that never opens here costs that version alone,
/// never this device's own edits. Part of "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// Review finding R12-1 (the reviewer's probe, ported). The threat is M, a member of the account who is later
    /// revoked, with write access to the vault's folder while trusted: before its revocation M writes one `scanStatus`
    /// version into a band of its own for each of this device's 32 bands, versions this device, on the earlier version,
    /// passes over and, once M is revoked, hands on into its own bands unread. Upgraded, this device cannot open them
    /// (in production a key it does not hold, or a later kind's code failing for want of something local; `deferring`,
    /// the keyring names the key unknown). Until round 12 an own band holding an unopened version was left unwritten
    /// for as long as the version did not open, so M froze every band of this device: no edit made after the upgrade
    /// left it. Now each version costs itself alone: within two syncs every edit is on the transport, in a band written
    /// without the unopened version, which stays in the stash (never dropped) and is named at every write; once it
    /// opens, its band is written again holding it.
    @Test(
        "versions that never open here, handed on into every own band, freeze none of them", arguments: [false, true])
    func unopenableHandOnFreezesNoBand(deferring: Bool) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: deferring ? 0x1207 : 0x1206)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let m = await household.device(H.randomID(using: &generator))
        var planted: [StoredRecord] = []
        for index in 0..<a.bandCount {
            let recordID = try await H.id(inBand: index, of: a, using: &generator)
            let row = try await H.status([UInt8(truncatingIfNeeded: index)], recordID, version: 1, by: m)
            try await Self.plant([row], by: m, household: household)
            planted.append(row)
        }
        #expect(try await a.sync().passedOver == a.bandCount)
        await household.keys.retire(device: m.deviceID)
        #expect(try await a.sync().bandsWritten.count == a.bandCount)
        let admission = AdmitSwitch(failing: [m.deviceID], deferring: deferring)
        let engine = Self.upgraded(a, household: household, admission: admission)
        let first = try await engine.sync()
        var named = Set(first.unopenedHeld)
        var refused = first.recordsRefused

        var edits: [Int: UUID] = [:]
        for index in 0..<a.bandCount {
            let id = try await H.id(inBand: index, of: a, using: &generator)
            try await a.save(H.login(id, title: "edit \(index)"))
            edits[index] = id
        }
        for _ in 0..<2 {
            let report = try await engine.sync()
            named.formUnion(report.unopenedHeld)
            refused += report.recordsRefused
        }

        for (index, id) in edits {
            let band = try #require(try await household.publishedBand(of: a, index: index))
            #expect(band.records.contains { $0.key.recordID == id }, "band \(index) does not hold its edit")
            #expect(!band.records.contains { $0.key == planted[index].key })
        }
        #expect(named == Set(planted.map(\.key)))
        let state = try await engine.currentState()
        for (index, row) in planted.enumerated() {
            let kept = Set(H.stashed(row.recordID, kind: .scanStatus, from: m.deviceID, in: state))
                .union(H.stashed(row.recordID, kind: .scanStatus, from: a.deviceID, in: state))
            #expect(kept == [1], "M's version of \(row.recordID) is not kept")
            // Named at the join of the own band's copy that held it, and kept under this
            // device, unopened (review R13-6).
            let own = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
            let reason: BandRejectionReason =
                deferring ? .keyring(.unknownKey(row.keyID)) : .admissionFailed(row.recordID)
            #expect(refused.contains(BandRejection(name: own, reason: reason)), "band \(index) does not name it")
            let slot = state.stash[Self.statusSlot(row.recordID, carriedBy: a.deviceID)]
            #expect(slot?.records.count == 1 && slot?.opened.isEmpty == true)
        }

        await admission.heal()
        for _ in 0..<2 { try await engine.sync() }
        for (index, row) in planted.enumerated() {
            let band = try #require(try await household.publishedBand(of: a, index: index))
            #expect(band.records.contains { $0.row == row })
            #expect(band.records.contains { $0.key.recordID == edits[index] })
        }
    }
}

/// Review K6 of PR #25, on this branch's code: finding K6-1 (a version this device kept for its own band, of a kind it
/// carries, that it could not join, was replaced away by the first whole read of the band after a downgrade), K6-3 (an
/// error the engine takes for the bytes', from the stash join's placement) and K6-4 (`roomCountsAllCarriers`). Part of
/// "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// The ways a version handed on unread before an upgrade comes to be held from the band. In every one the upgraded
    /// build marks it when it loads the state (`settleMarks`, review finding R16-1),
    /// before it reads or writes anything.
    enum LearntPath: String, CaseIterable, Sendable {
        /// The copy holds the version: the upgraded build only publishes, and its join of the copy before the write
        /// meets the version, kept already, and holds it (`keepUnopened`'s "already kept" return).
        case inTheCopy
        /// The earlier build's write left the version's slot out for room, so the copy lacks it, and the upgraded build
        /// syncs: the version is in the own slot alone.
        case waitingForRoom
        /// As `waitingForRoom`, but the upgraded build only publishes (review finding R16-1, the reviewer's PoC): no
        /// pull runs before the write, and no copy holds the version, so only the load's marking keeps it.
        case waitingForRoomPublishAlone

        /// Whether the earlier build's write left the version's slot out for room.
        var leftOutForRoom: Bool { self != .inTheCopy }
        /// Whether the upgraded build publishes without pulling first.
        var publishesAlone: Bool { self != .waitingForRoom }
    }

    /// Every slot's marks name entries the slot holds (review findings R16-2 and R16-3), no other carrier's slot has
    /// any but a former device ID's of this state (review findings R17-4 and R18-2), and an own slot of a kind
    /// `carried` names is marked whole where `whole` (review finding R16-1).
    fileprivate static func expectMarksHeld(
        _ state: BandSyncState, ownedBy device: UUID, carried: Set<EnvelopeKind> = [], whole: Bool = false,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        for (key, kept) in state.stash {
            #expect(
                kept.unjoined.isSubset(of: kept.records), "a mark without its entry", sourceLocation: sourceLocation)
            if key.carriedBy != device, !state.formerDevices.contains(key.carriedBy) {
                #expect(kept.unjoined.isEmpty, "a mark on another carrier's slot", sourceLocation: sourceLocation)
            }
            let carriedHere = EnvelopeKind(rawValue: key.rawKind).map(carried.contains) ?? false
            if whole, key.carriedBy == device, carriedHere {
                #expect(kept.unjoined == kept.records, "an own entry unmarked", sourceLocation: sourceLocation)
            }
        }
    }

    /// The earlier build of `a`, which passes `scanStatus` over, with the band limit `limit`.
    fileprivate static func earlier(_ a: BandTestClient, household: BandHousehold, limit: Int? = nil) -> BandSyncEngine
    {
        H.engine(of: a, transport: household.base) { configuration in
            if let limit { configuration.maximumBandLength = limit }
        }
    }

    /// The scan status observations `a`'s store holds for `recordID`.
    fileprivate static func observations(_ recordID: UUID, of a: BandTestClient) async throws -> [UInt8]? {
        guard let row = await a.store.record(H.statusKey(recordID)) else { return nil }
        return try await a.keyring.openRecord(row, schemaVersion: 1)
    }

    /// Review finding K6-1 (the reviewer's PoC). The threat is R13-2's: a second installation under this device's ID (a
    /// restore running beside the original, a clone) writes a version of this device's own band that this installation
    /// cannot open (in production a key it lacks). R12-1 keeps that version in the stash, not marked opened, and writes
    /// the band without it, so the stash is the only copy this device holds. Then the device is downgraded to a build
    /// that does not carry the kind (a restore of an older build, TestFlight, macOS): its first whole read of the band
    /// passed the band's entry of the record over, and `keep(replacing:)` replaced the own slot with it, so the version
    /// was in neither the stash nor the transport, and nothing reported it. A version kept as one this device could not
    /// join (`StashedEntries.unjoined`) is never replaced: it stays in the stash, the earlier build hands it on unread,
    /// a second installation's later copy that lacks it takes it out no more than the first read did, and once an
    /// upgrade opens it, it joins.
    @Test("a version of an own band kept unopened survives a downgrade, and joins once it opens")
    func unopenedOwnVersionSurvivesADowngrade() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6B01)
        try await a.sync()
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let admission = AdmitSwitch(failing: [a.deviceID])
        let carrying = Self.upgraded(a, household: household, admission: admission)
        // This device's own scan status of r, version 1, published in band 5.
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], r, version: 1, by: a)]))
        #expect(try await carrying.sync().bandsWritten.contains(5))

        // A second installation of this device writes band 5 at a higher counter, with version 2 of r, which does not
        // open here: kept in the stash, not marked opened, and the band written without it.
        let counter = try await a.state().counter
        try await household.writeStatusBand(
            [try await H.status([1, 2], r, version: 2, by: a)], by: a, counter: counter + 1)
        let held = try await carrying.sync()
        #expect(held.bandsWritten.contains(5) && held.unopenedHeld == [H.statusKey(r)])
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [2])
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(written.records.filter { $0.key.recordID == r }.map { $0.row?.version } == [1])
        Self.expectMarksHeld(try await a.state(), ownedBy: a.deviceID, carried: [.scanStatus], whole: true)

        // Downgraded: the earlier build edits an item in band 5, and reads the band whole before writing it.
        let earlier = Self.earlier(a, household: household)
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the downgrade"))
        let after = try await earlier.sync()
        #expect(after.bandsWritten.contains(5))
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [1, 2])
        let handedOn = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        #expect(handedOn.passedOverRecords.filter { $0.recordID == r }.map(\.version).sorted() == [1, 2])

        // The second installation writes band 5 again, above, with r's version 1 alone: a later copy that lacks v2
        // takes nothing out either, so the mark that keeps v2 survives the first read after the downgrade.
        let v1 = try #require(await a.store.record(H.statusKey(r)))
        try await household.writeStatusBand([v1], by: a, counter: try await a.state().counter + 1)
        #expect(try await earlier.sync().fetched >= 1)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [1, 2])
        Self.expectMarksHeld(try await a.state(), ownedBy: a.deviceID)

        // Upgraded again, with the version opening: it joins, and leaves the stash.
        await admission.heal()
        let healed = Self.upgraded(a, household: household, admission: admission)
        try await healed.sync()
        #expect(try await Self.observations(r, of: a) == [1, 2])
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()).isEmpty)
    }

    /// Review finding K6-1, a version learnt at an upgrade. The threat is R13-2's second installation, here writing r's
    /// scan status, v1, before this device carries the kind: the earlier build passes it over and hands it on.
    /// Upgraded, this device cannot open v1, writes its own r, v2, and writes band 5 without v1; downgraded, it reads
    /// the band whole, which carries r (v2, passed over now). The slot v1 lives in has the band's counter, not the 0 a
    /// version stashed by the upgraded build gets, so a fix keyed on that counter would still lose it. Every way it
    /// comes to be held from the band (`LearntPath`) keeps it as a version this device could not join, the upgraded
    /// build publishing before any pull included (review finding R16-1), and the downgrade keeps it.
    @Test(
        "a version handed on before an upgrade and held after it survives a downgrade",
        arguments: LearntPath.allCases)
    func versionLearntBeforeTheUpgradeSurvivesADowngrade(path: LearntPath) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6B02)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let limit = 16 << 10
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let observations = (0..<3000).map { UInt8(truncatingIfNeeded: $0) }
        let counter = try await a.state().counter
        try await household.writeStatusBand(
            [try await H.status(observations, r, version: 1, by: a)], by: a, counter: counter + 1)
        if path.leftOutForRoom {
            let big = try await H.id(inBand: 5, of: a, using: &generator)
            try await a.save(H.login(big, title: String(repeating: "A", count: 11_500)))
        }
        let passing = try await Self.earlier(a, household: household, limit: limit).sync()
        #expect(passing.passedOver >= 1 && passing.bandsWritten.contains(5))
        #expect(passing.handOnDeferred == (path.leftOutForRoom ? 1 : 0))
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [1])

        // Upgraded: v1 does not open here; this device writes its own r, v2, and band 5 without v1.
        let upgraded = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: [a.deviceID]), limit: limit)
        try await a.store.commit(StoreChange(upserts: [try await H.status([9], r, version: 2, by: a)]))
        let held = path.publishesAlone ? try await upgraded.publish() : try await upgraded.sync()
        #expect(held.bandsWritten.contains(5) && held.unopenedHeld == [H.statusKey(r)])
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(written.records.filter { $0.key.recordID == r }.map { $0.row?.version } == [2])
        let slot = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.map(\.version) == [1] && slot.unjoined == slot.records)
        Self.expectMarksHeld(try await a.state(), ownedBy: a.deviceID, carried: [.scanStatus], whole: true)

        // Downgraded: the earlier build reads band 5 whole before writing it, and it carries r (v2, passed over now).
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the downgrade"))
        let after = try await Self.earlier(a, household: household, limit: limit).sync()
        #expect(after.fetched >= 1)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [1, 2])
        Self.expectMarksHeld(try await a.state(), ownedBy: a.deviceID)
    }

    /// Review finding K6-1, a parked version. The threat is R13-2's second installation, whose version v2 of r opens
    /// here but whose merge with this device's own v1 fails (in production a merge past the payload limit): parked,
    /// carried beside, and written only as far as the band has room. Here a large item leaves it none, so band 5 is
    /// written without it, in the same sync that parked it, before any pull of the carrying build has met it in the
    /// stash. Downgraded, this device reads band 5 whole, and it carries r (v1, passed over now): the parked version
    /// must stay, kept as one this device could not join from the moment it was parked.
    @Test("a parked version left out of the band for room survives a downgrade")
    func parkedVersionLeftOutForRoomSurvivesADowngrade() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6B05)
        try await a.sync()
        let limit = 16 << 10
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let carrying = H.engine(
            of: a, transport: household.base, carrying: true, switchboard: MergeSwitch(failing: [r])
        ) { $0.maximumBandLength = limit }
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], r, version: 1, by: a)]))
        let big = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(big, title: String(repeating: "A", count: 11_500)))
        #expect(try await carrying.sync().bandsWritten.contains(5))

        // A second installation writes band 5 above, with a large v2 of r: it opens, its merge fails, it is parked, and
        // the band is written without it, for want of room.
        let observations = (0..<3000).map { UInt8(truncatingIfNeeded: $0) }
        let counter = try await a.state().counter
        try await household.writeStatusBand(
            [try await H.status(observations, r, version: 2, by: a)], by: a, counter: counter + 1)
        let parked = try await carrying.sync()
        #expect(parked.bandsWritten.contains(5) && parked.handOnDeferred == 1)
        let slot = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.count == 1 && slot.opened == slot.records)

        // Downgraded: the earlier build reads band 5 whole before writing it.
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the downgrade"))
        let after = try await Self.earlier(a, household: household, limit: limit).sync()
        #expect(after.fetched >= 1)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [1, 2])
        Self.expectMarksHeld(try await a.state(), ownedBy: a.deviceID)
    }

    /// Review K6-3, on this branch. The threat is M, as in `lockWhilePlacingAnOpenedEntryLeavesItUnmarked`: a revoked
    /// device's version held from A's band until it opens. It opens after a relaunch, and the keyring asked for its
    /// band answers with an error the engine takes elsewhere for the bytes' own (`authenticationFailed`, from a keyring
    /// failing outside its port's contract). Taken for the entry's, it would move the version to the quarantine (or
    /// drop it, counted, past its carrier's share) for the keyring's failure. On the base `band(of:)` classifies the
    /// digest's answer once: anything but a deferral or a storage failure is the keyring's failure, which stops the
    /// sync with nothing saved. On the band keyring's branch `band(of:)` passes the answer through (K5-1 needs
    /// `authenticationFailed` at `checkBand`), so the stash join places through `placedBand`, which classifies it the
    /// same way (`aboutTheCurrentKey`), and the stop is reported (`stoppedBy == .other`), not thrown (the merge of PR
    /// #24's round 16; until then the entry was kept aside and unstashed here). The entry stays stashed, not marked
    /// opened, nothing is kept aside, and the next sync writes the band with it.
    @Test("an error the engine takes for the bytes', placing an entry that opened, stops the sync and keeps the entry")
    func intrinsicPlacementErrorKeepsTheEntryStashed() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6B03)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        let row = try await H.status([1, 2], recordID, version: 1, by: c)
        try await Self.plant([row], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)
        let index = try await a.band(of: recordID)
        let admission = AdmitSwitch(failing: [c.deviceID])
        #expect(try await Self.upgraded(a, household: household, admission: admission).sync().unopenedHeld == [row.key])
        await admission.heal()

        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(recordID, .authenticationFailed)
        let relaunched = Self.upgraded(a, household: household, admission: admission, keyring: keyring)
        let stopped = try await relaunched.sync()
        #expect(stopped.stoppedBy == .other && !stopped.locked && stopped.bandsWritten.isEmpty)
        #expect(stopped.recordsRefused.isEmpty)
        let state = try await relaunched.currentState()
        let entry = try #require(state.stash[Self.statusSlot(recordID, carriedBy: c.deviceID)])
        #expect(entry.records.count == 1 && entry.opened.isEmpty)
        #expect(state.quarantine.allSatisfy { $0.record.key.recordID != recordID })

        let next = try await relaunched.sync()
        #expect(next.bandsWritten == [index])
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(band.records.contains { $0.row == row })
    }

    /// Review K6-3, `settle`, on the band keyring's branch. The threat is M's: trusted device C's `scanStatus` version
    /// of r, passed over before the upgrade, which this device's own unpublished status of r meets when the stash join
    /// joins it. The join commits, and `settle` places r's own write under the current key, where the keyring answers
    /// with an error the engine takes elsewhere for the bytes' (`authenticationFailed`, from a keyring failing outside
    /// its port's contract). That placement's answer passed through `band(of:)` and out of `settle` as a throw, after
    /// the commit and before the state was saved, so the sync failed with the join in the store and the own write's
    /// band unmarked. Now it is the keyring's failure, a stop like any other met there: the key of the own write is
    /// kept for the next publish (`unplacedOwnWrites`), the join's state is saved, the stop is reported, and the next
    /// sync writes r's band holding the joined status.
    @Test("an error the engine takes for the bytes', placing a committed join's own write, stops and keeps the key")
    func intrinsicSettlePlacementStopsAndKeepsTheKey() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6B05)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        try await Self.plant([try await H.status([1, 2], recordID, version: 1, by: c)], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        // This device's own status of r, not yet published, written after the upgrade.
        try await a.store.commit(StoreChange(upserts: [try await H.status([3], recordID, version: 1, by: a)]))
        let index = try await a.band(of: recordID)
        let key = H.statusKey(recordID)

        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(recordID, .authenticationFailed)
        let engine = Self.upgraded(a, household: household, admission: AdmitSwitch(failing: []), keyring: keyring)
        let stopped = try await engine.sync()
        #expect(stopped.stoppedBy == .other && !stopped.locked && stopped.bandsWritten.isEmpty)
        #expect(stopped.recordsRefused.isEmpty)
        let state = try await engine.currentState()
        #expect(state.unplacedOwnWrites.contains(key))
        #expect(state.stash[Self.statusSlot(recordID, carriedBy: c.deviceID)] == nil, "joined, so carried no longer")
        #expect(state.quarantine.isEmpty)
        let joined = try #require(await a.store.record(key))
        #expect(Set(try await a.keyring.openRecord(joined, schemaVersion: 1)) == [1, 2, 3])

        let next = try await engine.sync()
        #expect(next.stoppedBy == nil && next.bandsWritten.contains(index))
        #expect(try await engine.currentState().unplacedOwnWrites.isEmpty)
        let band = try #require(try await household.publishedBand(of: a, index: index))
        #expect(band.records.contains { $0.row == joined })
    }

    /// Review K7-2, on the band keyring's branch: the same answer met placing the same own write in a publish. The
    /// threat is K6-3's (M's passed-over version of r, joined with this device's own unpublished status), with the
    /// keyring answering `authenticationFailed` to r's digest twice. The first sync's `settle` reports the stop and
    /// keeps r's key (K6-3). The second sync's pull places nothing, and its publish places r (`unplacedOwnWrites`)
    /// under the current key, where no bytes are in hand, so K5-1 never applies: through `keyed` alone, that answer was
    /// thrown out of `sync()`, where `settle` had reported it. Now every placement under the current key classifies its
    /// answer once (`publishedBand` through `placedBand`): a stop, `.other`, nothing written, the key kept; the third
    /// sync, the keyring answering, writes r's band.
    @Test("an answer the port does not give, placing an unplaced own write in a publish, is a reported stop")
    func publishPlacementAnswerIsAStop() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6B05)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let recordID = H.randomID(using: &generator)
        try await Self.plant([try await H.status([1, 2], recordID, version: 1, by: c)], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        try await a.store.commit(StoreChange(upserts: [try await H.status([3], recordID, version: 1, by: a)]))
        let index = try await a.band(of: recordID)
        let key = H.statusKey(recordID)

        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(recordID, .authenticationFailed, times: 2)
        let engine = Self.upgraded(a, household: household, admission: AdmitSwitch(failing: []), keyring: keyring)
        let settled = try await engine.sync()
        #expect(settled.stoppedBy == .other && settled.bandsWritten.isEmpty)
        #expect(try await engine.currentState().unplacedOwnWrites.contains(key))
        let objects = await household.base.allObjects

        let stopped = try await engine.sync()
        #expect(stopped.stoppedBy == .other && !stopped.locked && stopped.bandsWritten.isEmpty)
        #expect(stopped.recordsRefused.isEmpty)
        #expect(await household.base.allObjects == objects)
        #expect(try await engine.currentState().unplacedOwnWrites.contains(key))

        let next = try await engine.sync()
        #expect(next.stoppedBy == nil && next.bandsWritten.contains(index))
        #expect(try await engine.currentState().unplacedOwnWrites.isEmpty)
    }

    /// Review K6-4 (`roomCountsAllCarriers`). The threat is R13-2's second installation, beside M: another device C's
    /// `scanStatus` version, passed over before the upgrade, that this device cannot open once it carries the kind,
    /// so it stays in the stash under C, not marked opened. The share of unopened versions counts this device's own
    /// only (C's entries are within C's share of the stash, `keep`): with a share of one, the second installation's
    /// version Y that this installation cannot open is kept, and band 5 is written without it, not held.
    @Test("the share of unopened versions counts no other carrier's unopened entries")
    func unopenedShareCountsOnlyThisDevicesEntries() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6B04)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        try await Self.plant([try await H.status([3], x, version: 1, by: c)], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        let engine = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: [c.deviceID, a.deviceID]), share: 1)
        try await engine.sync()
        let others = try #require(try await engine.currentState().stash[Self.statusSlot(x, carriedBy: c.deviceID)])
        // Not marked either: only an own slot keeps versions this device could not join (review finding K6-1).
        #expect(others.records.count == 1 && others.opened.isEmpty && others.unjoined.isEmpty)

        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.save(H.login(y, title: "the second installation's"))
        #expect(try await second.sync().bandsWritten.contains(5))
        let report = try await engine.sync()
        #expect(report.ownStashFull.isEmpty && report.bandsWritten.contains(5))
        let slot = try #require(
            try await engine.currentState().stash[
                StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID)])
        #expect(slot.records.count == 1 && slot.opened.isEmpty && slot.unjoined == slot.records)
    }
}

/// Review R16 of round 16's fix (69191c4): findings R16-1 (a version learnt before the upgrade, left out of the band
/// for room, lost when the upgraded build published before it pulled: `LearntPath.waitingForRoomPublishAlone`, above),
/// R16-2 (a planted mark added its entry to the slot) and R16-3 (a mark left on an entry that left the slot). Part of
/// "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// Review finding R16-2. The threat is A8 on the band state, which phase 1 keeps unsigned: a mark planted in this
    /// device's own slot, naming an entry the slot does not hold (here a version of r with observations nobody wrote).
    /// `keep` adds every mark's entry to the slot it writes, so before this round the next read of the band brought the
    /// planted entry into the slot, and the write after it handed that entry on under this device's signature. A mark
    /// names only an entry its slot holds now, settled at the load: it can keep an entry, never add one.
    @Test("a mark naming an entry its slot lacks adds nothing to the slot or the band")
    func plantedMarkAddsNoEntry() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6C01)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let counter = try await a.state().counter
        try await household.writeStatusBand(
            [try await H.status([1], r, version: 1, by: a)], by: a, counter: counter + 1)
        let earlier = Self.earlier(a, household: household)
        #expect(try await earlier.sync().passedOver >= 1)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [1])

        let planted = try await H.status([6, 6, 6], r, version: 2, by: a)
        var state = try await a.state()
        state.stash[Self.statusSlot(r, carriedBy: a.deviceID)]?.unjoined = [
            OpaqueBandRecord(BandRecord(key: planted.key, row: planted, erasure: nil))
        ]
        await a.stateStore.tamper(vaultID: H.vault, state)

        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the plant"))
        let after = try await earlier.sync()
        #expect(after.bandsWritten.contains(5))
        let slot = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.map(\.version) == [1] && slot.unjoined.isEmpty)
        let band = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        #expect(band.passedOverRecords.filter { $0.recordID == r }.map(\.version) == [1])
    }

    /// Review finding R16-3. The threat is R13-2's second installation beside another writer C: two versions of r in
    /// this device's own band that this installation cannot open, v2 (the second installation's) and v3 (C's, which the
    /// second installation joined), each kept unopened and marked. The admission heals for this device's writer alone,
    /// so a pull joins v2 and keeps v3. The mark must leave with the entry that leaves. A build of this round or later
    /// drops a mark naming an entry its slot lacks when it loads the state, before any `keep`
    /// (`plantedMarkAddsNoEntry`), so a mark left behind would do nothing there; what this pins is the saved row's
    /// subset, defence in depth for a downgrade to a build of round 16, whose load does not drop it, and whose next
    /// read of the band would bring that entry back into the slot and hand it on, a version joined already or one
    /// refused for its bytes alike (departure 7). A pull alone, so that nothing is written and the slot as saved is
    /// what is checked.
    @Test("an entry that joins out of an own slot takes its mark with it, and the entry left keeps its own")
    func joinedEntryTakesItsMarkWithIt() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6C02)
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let admission = AdmitSwitch(failing: [a.deviceID, c.deviceID])
        let carrying = Self.upgraded(a, household: household, admission: admission)
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], r, version: 1, by: a)]))
        #expect(try await carrying.sync().bandsWritten.contains(5))

        for (writer, version) in [(a, UInt64(2)), (c, UInt64(3))] {
            let observations = (1...UInt8(version)).map { $0 }
            try await household.writeStatusBand(
                [try await H.status(observations, r, version: version, by: writer)], by: a,
                counter: try await a.state().counter + 1)
            #expect(try await carrying.sync().unopenedHeld == [H.statusKey(r)])
        }
        let both = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(both.records.map(\.version).sorted() == [2, 3] && both.unjoined == both.records)

        await admission.heal(a.deviceID)
        try await carrying.pull()
        let left = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(left.records.map(\.version) == [3])
        #expect(left.unjoined == left.records)
        #expect(try await Self.observations(r, of: a) == [1, 2])
        Self.expectMarksHeld(try await a.state(), ownedBy: a.deviceID, carried: [.scanStatus], whole: true)
    }
}

/// Review R17 of round 17's fix (eb5d294): findings R17-3 (an entry this build refuses for its bytes stayed in the own
/// slot, marked, and a downgrade signed it and handed it on; one that did not parse stayed for good) and R17-4 (a mark
/// on another carrier's slot pinned a planted entry against that carrier's later bands). Part of "Adversarial: sync
/// state (prototype)".
extension AdversarialBandSyncTests {
    /// Where the carrying build refuses an own band's version: in the record loop, on the retry of a version first
    /// beyond U5's jump bound (`retryOutOfReach`, which the publish's join of its copy runs too), or in the parking
    /// loop, for a version still beyond reach after the retry (review finding R18-3).
    enum RefusalPath: String, CaseIterable, Sendable {
        case inReach
        case afterRetry
        case beyondReach

        /// How far above the vault's high water the refused version is, with a jump bound of 4 and a genuine version
        /// beside it at 3 above.
        var above: UInt64 {
            switch self {
            case .inReach: 2
            case .afterRetry: 6
            case .beyondReach: 20
            }
        }
    }

    /// A scan status version of `x` by `writer`, its envelope's header and context matching its entry but naming
    /// `keyID`: every check before `admit` passes, and only opening can tell.
    static func statusRow(underKey keyID: UUID, _ x: UUID, version: UInt64, writer: UUID) throws -> StoredRecord {
        let context = EnvelopeContext(
            recordID: x, vaultID: H.vault, schemaVersion: 1, kind: .scanStatus, keyID: keyID, recordVersion: version)
        let header = try EnvelopeHeader(
            kind: .scanStatus, keyID: keyID, nonce: Array(repeating: 7, count: 12), aad: context.canonicalAAD())
        let envelope = try Envelope(header: header, ciphertext: Array(repeating: 0xAB, count: 48)).serialized()
        return StoredRecord(
            recordID: x, kind: .scanStatus, vaultID: H.vault, keyID: keyID, version: version, deviceID: writer,
            envelope: envelope)
    }

    /// `rows` in `a`'s band `index` at `counter`, signed by `a`: a second installation's write, or a copy A1 serves.
    fileprivate static func writeOwnBand(
        _ rows: [StoredRecord], index: Int, of a: BandTestClient, counter: UInt64, household: BandHousehold
    ) async throws {
        let records = rows.map { BandRecord(key: $0.key, row: $0, erasure: nil) }.sorted {
            BandPayload.order($0.key, $1.key)
        }
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name,
            contents: try await a.signedBand(index: index, counter: counter, records: records))
    }

    /// Review findings R17-3 and R18-1. The threat is R13-2's second installation under this device's ID (or M's
    /// version this device handed on and read back): r's scan status v in this device's own band 5, whose envelope
    /// names a key this device holds for another vault, so it never opens here (`recordDoesNotOpen`), beside q's
    /// genuine version. That is junk's shape, and also R11-3's shape for a genuine version under a squatted key ID (and
    /// a codec too old, R10-6, refuses a genuine version the same way): a refusal that may be the reader's, not the
    /// bytes' alone. The earlier build passes both over and hands them on. Upgraded, it only publishes (an edit in band
    /// 5), and its load marks both (`settleMarks`). Its join of the copy joins q and refuses v, in the record loop, on
    /// the retry (where v was beyond U5's jump until q's join raised the high water), or in the parking loop (beyond
    /// reach even after it, review finding R18-3, which swallowed the refusal unnamed): v is named and kept aside, and
    /// stays in the own slot, marked, held from the band (decision 7: it did not open here). Round 18 took it out of
    /// the slot whenever it refused it this way (review finding R18-1), so a version some later build or another device
    /// could open lived only in the quarantine, which phase 1 never joins from, or nowhere once the quarantine was
    /// full. A pull's stash join keeps it too, and a downgrade hands it on unread, as it hands on every entry of a kind
    /// it passes over (departure 9).
    @Test(
        "an own version refused for a reason that may be the reader's stays in the own slot, wherever refused",
        arguments: RefusalPath.allCases)
    func versionRefusedForTheReadersReasonStaysInTheOwnSlot(path: RefusalPath) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        let otherKey = await household.keys.addVaultKey(
            vaultID: UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!)
        var generator = SeededGenerator(seed: 0x6D01)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let q = try await H.id(inBand: 5, of: a, using: &generator)
        let v = try Self.statusRow(underKey: otherKey, r, version: high + path.above, writer: a.deviceID)
        let genuine = try await H.status([4], q, version: high + 3, by: a)
        try await Self.writeOwnBand(
            [v, genuine], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        let earlier = Self.earlier(a, household: household)
        #expect(try await earlier.sync().passedOver >= 2)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [v.version])

        let upgraded = Self.upgraded(a, household: household, admission: AdmitSwitch(failing: []), jump: 4)
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "upgraded"))
        let published = try await upgraded.publish()
        #expect(published.bandsWritten.contains(5) && published.unopenedHeld == [H.statusKey(r)])
        #expect(published.recordsRefused.contains { $0.reason == .recordDoesNotOpen(r) })
        var state = try await a.state()
        let slot = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.map(\.version) == [v.version] && slot.unjoined == slot.records && slot.opened.isEmpty)
        #expect(state.quarantine.contains { $0.record.row == v && $0.carriedBy == a.deviceID })
        #expect(try await Self.observations(q, of: a) == [4])
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(!written.records.contains { $0.key.recordID == r })

        // A pull's stash join refuses it again, and keeps it.
        let pulled = try await upgraded.pull()
        #expect(
            pulled.recordsRefused.contains(
                BandRejection(name: "stash/" + a.deviceID.uuidString, reason: .recordDoesNotOpen(r))))
        state = try await a.state()
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state) == [v.version])

        // Downgraded: the earlier build reads band 5 whole and writes it, handing v on unread.
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the downgrade"))
        #expect(try await earlier.sync().bandsWritten.contains(5))
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [v.version])
        let handedOn = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        #expect(handedOn.passedOverRecords.contains { $0.recordID == r && $0.version == v.version })
    }

    /// Review findings R18-1 and R18-3, the version the record loop meets first. The threat is R13-2's second
    /// installation, here writing v of r (as above: a refusal that may be the reader's) and q's genuine version
    /// straight into band 5 of a build that carries the kind, so v was never in the stash; and this device's share of
    /// the quarantine is full (stale entries never leave it but by the person, ADR 0011). The refusal kept it aside,
    /// which kept nothing, and the band was written without it: v was in no band, no stash and no quarantine of this
    /// device's, and the parking loop (beyond reach) did not even name it. Wherever it is refused (the record loop, the
    /// retry, the parking loop), it is kept for the band in the stash, unopened, as a version whose admission failed is
    /// (review finding R12-1), and held from the band.
    @Test(
        "an own band's version refused past a full quarantine stays on the device",
        arguments: RefusalPath.allCases)
    func ownVersionRefusedPastAFullQuarantineStaysOnTheDevice(path: RefusalPath) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        let otherKey = await household.keys.addVaultKey(
            vaultID: UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!)
        var generator = SeededGenerator(seed: 0x6E01)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let carrying = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: []), jump: 4, quarantine: 0)
        #expect(try await carrying.sync().bandsWritten.isEmpty)

        let q = try await H.id(inBand: 5, of: a, using: &generator)
        let v = try Self.statusRow(underKey: otherKey, r, version: high + path.above, writer: a.deviceID)
        let genuine = try await H.status([4], q, version: high + 3, by: a)
        try await Self.writeOwnBand(
            [v, genuine], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        // The pass that refuses it keeps it: a later read of the band's copy, which a second installation may have
        // written over by then, is no part of the rule (the retry's refusal; a sync's publish reads the band again).
        let pulled = try await carrying.pull()
        #expect(pulled.recordsRefused.contains { $0.reason == .recordDoesNotOpen(r) })
        #expect(pulled.quarantineFull >= 1)
        let kept = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(kept.records.map(\.version) == [v.version] && kept.unjoined == kept.records)
        let report = try await carrying.sync()
        #expect(report.recordsRefused.contains { $0.reason == .recordDoesNotOpen(r) })
        #expect(report.quarantineFull >= 1 && report.bandsWritten.contains(5))
        #expect(report.unopenedHeld == [H.statusKey(r)])
        let state = try await a.state()
        #expect(!state.quarantine.contains { $0.record.row == v })
        let slot = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.map(\.version) == [v.version] && slot.unjoined == slot.records && slot.opened.isEmpty)
        #expect(try await Self.observations(q, of: a) == [4])
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(!written.records.contains { $0.key.recordID == r })
    }

    /// Review finding R18-1, a refusal of the bytes alone. The threat is A8 or a second installation: an entry no
    /// writer of any build makes, here a version above U5's ceiling (`versionAboveCeiling`; the upgraded build's
    /// ceiling is set below a version the earlier build passed over, which stands for any check of the bytes alone that
    /// a later build adds). The earlier build hands it on, so it is in the own slot; upgraded, the build refuses it in
    /// its band's copy and keeps it aside. With room in the quarantine it leaves the own slot (R17-3: a downgrade must
    /// not sign it and hand it on). With this device's share of the quarantine full, it stays in the own slot, marked
    /// and named: round 18 took it out all the same, and it was then nowhere on the device.
    @Test(
        "an own entry refused for its bytes alone leaves the own slot only once the quarantine holds it",
        arguments: [true, false])
    func entryAboveTheCeilingLeavesTheSlotOnlyOnceKeptAside(keptAside: Bool) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6E02)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let j = try await H.status([5], r, version: high + 2, by: a)
        try await Self.writeOwnBand(
            [j], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        let earlier = Self.earlier(a, household: household)
        #expect(try await earlier.sync().passedOver >= 1)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [j.version])

        let upgraded = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: []), quarantine: keptAside ? nil : 0,
            ceiling: high + 1)
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "upgraded"))
        let published = try await upgraded.publish()
        #expect(published.recordsRefused.contains { $0.reason == .versionAboveCeiling(r) })
        #expect(published.bandsWritten.contains(5))
        let state = try await a.state()
        #expect(state.quarantine.contains { $0.record.row == j } == keptAside)
        #expect(published.quarantineFull == (keptAside ? 0 : 1))
        if keptAside {
            #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state).isEmpty)
            #expect(published.unopenedHeld.isEmpty)
        } else {
            let slot = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
            #expect(slot.records.map(\.version) == [j.version] && slot.unjoined == slot.records)
            #expect(published.unopenedHeld == [H.statusKey(r)])
        }

        // Downgraded: what the slot keeps is handed on unread, and nothing else.
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the downgrade"))
        #expect(try await earlier.sync().bandsWritten.contains(5))
        let handedOn = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        #expect(handedOn.passedOverRecords.contains { $0.recordID == r } == !keptAside)
    }

    /// Review finding R18-4. The threat is M: trusted device C writes x's scan status j in its band 5, and the earlier
    /// build keeps it; C is revoked, and the earlier build hands j on in its own band 5. Upgraded, the build refuses j
    /// in band 5's copy for its bytes alone (above U5's ceiling, as above) and keeps it aside. Round 18 took the
    /// refused bytes out of the own slot only, so C's slot kept j, held from the carrying build's band (not opened),
    /// and a downgrade before any pull signed it and handed it on from there (departure 7). The bytes leave every slot
    /// whose entries this device writes into the band: its own, and every retired carrier's.
    @Test("an entry refused for its bytes alone leaves a retired carrier's slot too")
    func retiredCarriersEntryAboveTheCeilingIsNotHandedOn() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6E03)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let c = await household.device(H.randomID(using: &generator))
        let x = try await H.id(inBand: 5, of: a, using: &generator)
        let j = try await H.status([6], x, version: high + 2, by: c)
        try await Self.plant([j], by: c, household: household)
        let earlier = Self.earlier(a, household: household)
        #expect(try await earlier.sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)
        #expect(try await earlier.sync().bandsWritten.contains(5))
        let carried = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        #expect(carried.passedOverRecords.contains { $0.recordID == x })

        let upgraded = Self.upgraded(a, household: household, admission: AdmitSwitch(failing: []), ceiling: high + 1)
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "upgraded"))
        let published = try await upgraded.publish()
        #expect(published.recordsRefused.contains { $0.reason == .versionAboveCeiling(x) })
        let state = try await a.state()
        #expect(state.quarantine.contains { $0.record.row == j })
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: state).isEmpty)
        #expect(H.stashed(x, kind: .scanStatus, from: a.deviceID, in: state).isEmpty)
        #expect(published.unopenedHeld.isEmpty)

        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the downgrade"))
        #expect(try await earlier.sync().bandsWritten.contains(5))
        let handedOn = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        #expect(!handedOn.passedOverRecords.contains { $0.recordID == x })
    }

    /// Review finding R18-1, an entry marked opened. The threat is R13-2's second installation: C's version v2 of r,
    /// which the second installation joined and wrote into this device's band 5, opens here but its merge fails (in
    /// production a merge past the payload limit): parked, marked opened, and carried beside in band 5. Then the same
    /// bytes stop opening here (a keyring change, or a downgrade to an older codec at the same schema version), and a
    /// publish alone joins band 5's copy again, which admits v2 again. Round 18 took the entry out of the own slot for
    /// that refusal, mark and all: an entry this device had opened, the band's only copy beside the store's row, left
    /// at the next write. An entry marked opened never leaves for a refusal: it stays, marked opened, and carried
    /// beside. The same holds where a later build refuses its bytes alone (`aboveTheCeiling`: a build whose U5 ceiling
    /// is below v2's version, standing for any check of the bytes alone that a later build adds): this device opened
    /// it, so the refusal is the later build's, and the eviction of refused bytes (R17-3) passes an opened entry by.
    @Test(
        "an entry marked opened that a later admission refuses stays in the own slot, carried beside",
        arguments: [false, true])
    func openedEntryRefusedLaterStaysCarriedBeside(aboveTheCeiling: Bool) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6E04)
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let admission = AdmitSwitch(failing: [])
        let carrying = Self.upgraded(a, household: household, admission: admission, mergesFailing: [r])
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], r, version: 1, by: a)]))
        #expect(try await carrying.sync().bandsWritten.contains(5))
        let v2 = try await H.status([1, 2], r, version: 2, by: c)
        try await household.writeStatusBand([v2], by: a, counter: try await a.state().counter + 1)
        #expect(try await carrying.sync().bandsWritten.contains(5))
        let parked = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(parked.records.map(\.version) == [2] && parked.opened == parked.records)

        let refusing: BandSyncEngine
        if aboveTheCeiling {
            refusing = Self.upgraded(a, household: household, admission: admission, mergesFailing: [r], ceiling: 1)
        } else {
            await admission.refuse(c.deviceID)
            refusing = carrying
        }
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "refused now"))
        let published = try await refusing.publish()
        #expect(
            published.recordsRefused.contains {
                $0.reason == (aboveTheCeiling ? .versionAboveCeiling(r) : .recordDoesNotOpen(r))
            })
        let state = try await a.state()
        if aboveTheCeiling { #expect(state.quarantine.contains { $0.record.row == v2 }) }
        let slot = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.map(\.version) == [2] && slot.opened == slot.records && slot.unjoined == slot.records)
        #expect(published.unopenedHeld.isEmpty && published.bandsWritten.contains(5))
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(written.records.contains { $0.key.recordID == r && $0.row?.version == 2 })
    }

    /// Review finding R18-2. The threat is none: decision 2's restore onto other hardware, which registers a new device
    /// ID and starts from the backup's state, while the old hardware is gone. On the old installation, a carrying build
    /// kept r's v2 (a version it could not open, K6-1's case) in its own slot, marked, and wrote band 5 without it; a
    /// backup was taken; the old installation then wrote band 5 again, still without v2, and was lost. The backup is
    /// restored as n onto a build that passes the kind over (a second Mac on an older macOS). Its old ID's slots are
    /// another carrier's now, and round 18's load dropped every mark on another carrier's slot (review finding R17-4),
    /// so the pull's whole read of the old ID's later band 5 replaced the slot, and v2, whose only copy was the
    /// backup's stash, was gone. A mark is only ever set on an own slot, so one on the slot of a device ID this state
    /// was loaded under before is this installation's own, and survives the change of ID.
    @Test("a restore under a new device ID keeps the marks of its earlier ID's slots")
    func marksOfAnEarlierDeviceIDSurviveARestore() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6E05)
        try await a.sync()
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let carrying = Self.upgraded(a, household: household, admission: AdmitSwitch(failing: [a.deviceID]))
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], r, version: 1, by: a)]))
        #expect(try await carrying.sync().bandsWritten.contains(5))
        try await household.writeStatusBand(
            [try await H.status([1, 2], r, version: 2, by: a)], by: a, counter: try await a.state().counter + 1)
        #expect(try await carrying.sync().unopenedHeld == [H.statusKey(r)])
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [2])

        // The backup, then a later write of band 5 by the old installation, still without v2.
        let backup = try #require(await a.stateStore.loadBandState(vaultID: H.vault))
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "after the backup"))
        #expect(try await carrying.sync().bandsWritten.contains(5))

        // Restored as n, on a build that passes the kind over, over the backup's store and state.
        let n = await household.device(H.randomID(using: &generator))
        let restoredState = InMemoryBandStateStore()
        await restoredState.tamper(vaultID: H.vault, backup)
        let restored = BandSyncEngine(
            vaultID: H.vault, deviceID: n.deviceID, store: a.store, stateStore: restoredState,
            transport: household.base, keyring: n.keyring, merger: FakeItemMerger(keyring: n.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions, bandCount: a.bandCount))
        #expect(try await restored.pull().fetched >= 1)
        let state = try #require(await restoredState.loadBandState(vaultID: H.vault))
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state) == [1, 2])
        #expect(state.device == n.deviceID && state.formerDevices == [a.deviceID])
        let slot = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.unjoined.map(\.version) == [2])
        Self.expectMarksHeld(state, ownedBy: n.deviceID)

        // A later load keeps the former ID's marks as they were and adds none: v1, which the pull's read of the old
        // ID's band put beside v2, stays unmarked (a mark keeps an entry and never adds one).
        _ = try await restored.pull()
        let later = try #require(await restoredState.loadBandState(vaultID: H.vault))
        let laterSlot = try #require(later.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(Set(laterSlot.records.map(\.version)) == [1, 2] && laterSlot.unjoined.map(\.version) == [2])
    }

    /// Review finding R17-3, the bound of its rule. The threat is R13-2's second installation: r's v2 in this device's
    /// band 5, which this installation cannot open (a key it lacks), kept in the own slot, marked; then the second
    /// installation writes the same bytes into band 6, where r does not belong. The copy of band 6 is refused for where
    /// it put r (`wrongBand`), which says nothing of the bytes: the slot keeps v2, marked, and only a refusal of the
    /// entry itself (the stash join's checks) would take it out. Taken out here, it would wait in the quarantine, which
    /// phase 1 never joins from, and no band of this device's would carry it once it opened.
    @Test("a misfiled copy of an own version takes nothing out of the own slot")
    func misfiledCopyTakesNothingOutOfTheSlot() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6D02)
        try await a.sync()
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let carrying = Self.upgraded(a, household: household, admission: AdmitSwitch(failing: [a.deviceID]))
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], r, version: 1, by: a)]))
        #expect(try await carrying.sync().bandsWritten.contains(5))
        let v2 = try await H.status([1, 2], r, version: 2, by: a)
        try await household.writeStatusBand([v2], by: a, counter: try await a.state().counter + 1)
        #expect(try await carrying.sync().unopenedHeld == [H.statusKey(r)])
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [2])

        try await Self.writeOwnBand(
            [v2], index: 6, of: a, counter: try await a.state().counter + 1, household: household)
        let misfiled = try await carrying.sync()
        #expect(misfiled.recordsRefused.contains { $0.reason == .wrongBand(r) })
        let slot = try #require(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.map(\.version) == [2] && slot.unjoined == slot.records)
    }

    /// Review finding R17-3, an entry that does not parse. The threat is A8 on the band state, unsigned in phase 1: an
    /// entry planted in this device's own slot of a kind the build carries, whose bytes are no entry at all (flags no
    /// version knows). Every entry the stash takes from a band was read by the same reader, so nothing genuine fails
    /// here. Skipped, it stayed for good: marked at every load, counted in the share of unopened versions, held from
    /// every write of its band, and kept and handed on by a downgraded build. Refused for its bytes, it is named and
    /// leaves at the first pull.
    @Test("an entry of the stash that does not parse is refused for its bytes and leaves")
    func unparsableStashEntryIsRefused() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6D03)
        try await a.sync()
        let r = H.randomID(using: &generator)
        let planted = OpaqueBandRecord(
            recordID: r, rawKind: EnvelopeKind.scanStatus.rawValue, entry: [0xFF], version: 1)
        var state = try await a.state()
        state.stash[Self.statusSlot(r, carriedBy: a.deviceID)] = StashedEntries(counter: 0, records: [planted])
        await a.stateStore.tamper(vaultID: H.vault, state)

        let report = try await Self.upgraded(a, household: household, admission: AdmitSwitch(failing: [])).pull()
        #expect(
            report.recordsRefused.contains(
                BandRejection(name: "stash/" + a.deviceID.uuidString, reason: .format(.unknownFlags(0xFF)))))
        #expect(try await a.state().stash[Self.statusSlot(r, carriedBy: a.deviceID)] == nil)
    }

    /// Review finding R17-4. The threat is A8 on the band state: a mark planted on another device C's slot (here C's v1
    /// of x, a kind this build passes over). No write here marks another carrier's slot, and `keep` keeps every marked
    /// entry, so the mark made v1 survive every later band of C, which replaces the slot; plants of this kind could
    /// fill C's share and hold C's bands for room for good. The load drops it: C's later
    /// band, with v2 alone, replaces v1.
    @Test("a mark on another carrier's slot pins nothing against that carrier's later bands")
    func markOnAnotherCarriersSlotPinsNothing() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6D04)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        try await Self.plant([try await H.status([3], x, version: 1, by: c)], by: c, household: household)
        #expect(try await a.sync().passedOver == 1)
        var state = try await a.state()
        let slot = Self.statusSlot(x, carriedBy: c.deviceID)
        let held = try #require(state.stash[slot]).records
        state.stash[slot]?.unjoined = held
        await a.stateStore.tamper(vaultID: H.vault, state)

        try await household.writeStatusBand([try await H.status([3, 4], x, version: 2, by: c)], by: c, counter: 6)
        try await a.sync()
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [2])
        Self.expectMarksHeld(try await a.state(), ownedBy: a.deviceID)
    }

    /// What a reader meets for an own band's version where its refusal would be made, in place of the refusal (the
    /// merge of PR #24's round 18, review K9-2): the keyring's failure outside its port's contract at r's digest (an
    /// error of no known type, `endsPass`), a record store's error of a known type outside its contract (a `StoreStop`,
    /// review K7-1), a failure of local storage (a `StorageFailure`, thrown), the vault locked at r's digest, or the
    /// keyring's answer relayed by the merger's admission of r: bands do not serve the vault (`notPermitted`, a stop)
    /// or the vault locked.
    enum StopFault: String, CaseIterable, Sendable {
        case keyringStop
        case storeStop
        case storageFailure
        case lock
        case mergerStop
        case mergerLock
    }

    /// The merge of PR #24's round 18, its rule beside this branch's stops, and review K9-2. The threat is
    /// `versionRefusedForTheReadersReasonStaysInTheOwnSlot`'s (R13-2's second installation, or M's version handed on
    /// and read back): r's version v in this device's own band 5, which never opens here, beside q's genuine version,
    /// both kept in the own slot and marked at the upgrade's load. The reader then fails where v would be refused: the
    /// keyring's digest of r (`checkBand`, in the record loop on both paths: on `afterRetry` before U5's reach guard),
    /// or the record store's read of r's row, or the merger's admission of r, in the join (the record loop's on
    /// `inReach`; on `afterRetry` the retry's, since r is out of reach in the record loop and first joined in
    /// `retryOutOfReach`: the merger's stop and lock are a keyring stop and a lock inside the retry). None of these
    /// says anything about v's bytes, so none may take v out of the slot or refuse it: the publish stops, locks or
    /// throws with v still in the own slot, marked, nothing refused and band 5 unwritten. What keeps a stop from
    /// evicting is that no stop is of an intrinsic type (`stored`, `admitted` and the keyring's own mappings), not the
    /// order of the catch arms, which are disjoint (K9-2). v is in the quarantine only where the record loop kept it
    /// aside as out of reach before the retry met the fault, as it keeps every version out of reach. Healed, the next
    /// publish refuses v for a reason that may be the reader's (`recordDoesNotOpen`) and keeps it aside, and v stays in
    /// the slot, held from band 5 (review finding R18-1; round 18's eviction there is what round 19 removed). Review
    /// K10-2 found that the retry's lock arm could be removed with the outcome unchanged (the retry took the lock for a
    /// key not held, and the parking loop admitted r again and met the lock there): the test counts the merger's
    /// admissions of r, and expects nothing named at all.
    @Test(
        "a stop or lock met where an own entry would be refused takes nothing out of the own slot",
        arguments: [RefusalPath.inReach, .afterRetry], StopFault.allCases)
    func refusedEntryStaysThroughAStop(path: RefusalPath, fault: StopFault) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        let otherKey = await household.keys.addVaultKey(
            vaultID: UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!)
        var generator = SeededGenerator(seed: 0x6D05)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let q = try await H.id(inBand: 5, of: a, using: &generator)
        let junk = try Self.statusRow(underKey: otherKey, r, version: high + path.above, writer: a.deviceID)
        let genuine = try await H.status([4], q, version: high + 3, by: a)
        try await Self.writeOwnBand(
            [junk, genuine], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        let earlier = Self.earlier(a, household: household)
        #expect(try await earlier.sync().passedOver >= 2)
        let slotKey = Self.statusSlot(r, carriedBy: a.deviceID)
        let band = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5).name

        let keyring = DigestTripKeyring(base: a.keyring)
        let store = TrippingRecordStore(base: a.store)
        let admission = AdmitSwitch(failing: [])
        let upgraded = Self.upgraded(
            a, household: household, admission: admission, keyring: keyring, store: store, jump: 4)
        switch fault {
        case .keyringStop: await keyring.arm(r, .unclassified, times: 1_000)
        case .storeStop: await store.arm(RecordKey(recordID: r, kind: .scanStatus), EnvelopeError.truncated)
        case .storageFailure: await store.arm(RecordKey(recordID: r, kind: .scanStatus), DiskFailure())
        case .lock: await keyring.arm(r, .lock)
        case .mergerStop: await admission.answer(r, with: .notPermitted(H.vault))
        case .mergerLock: await admission.answer(r, with: .locked)
        }
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "upgraded"))
        let copy = await household.base.allObjects[band]
        if fault == .storageFailure {
            await #expect(throws: DiskFailure.self) { try await upgraded.publish() }
        } else {
            let stopped = try await upgraded.publish()
            switch fault {
            case .lock, .mergerLock: #expect(stopped.locked && stopped.stoppedBy == nil)
            case .mergerStop: #expect(stopped.stoppedBy == .notPermitted(H.vault) && !stopped.locked)
            default: #expect(stopped.stoppedBy == .other && !stopped.locked)
            }
            #expect(stopped.bandsWritten.isEmpty)
            #expect(stopped.recordsRefused.isEmpty)
            if fault == .mergerStop || fault == .mergerLock {
                // Asked once, where the fault is met, and never again in the pass (review K10-2): after a lock or a
                // stop no further merger call is made (K5-2), so the parking loop never admits r a second time.
                #expect(await admission.timesAnswered(r) == 1)
            }
        }
        let state = try await a.state()
        let slot = try #require(state.stash[slotKey])
        #expect(slot.records.map(\.version) == [junk.version] && slot.unjoined == slot.records)
        let keptAsOutOfReach = path == .afterRetry && fault != .keyringStop && fault != .lock
        #expect(state.quarantine.contains { $0.record.row == junk } == keptAsOutOfReach)
        #expect(await household.base.allObjects[band] == copy)

        await keyring.arm(r, .unclassified, times: 0)
        await store.disarm()
        await admission.answer(r, with: nil)
        if fault == .lock { await a.keyring.unlock() }
        let healed = try await upgraded.publish()
        #expect(healed.stoppedBy == nil && !healed.locked && healed.bandsWritten.contains(5))
        #expect(healed.recordsRefused.contains { $0.reason == .recordDoesNotOpen(r) })
        #expect(healed.unopenedHeld == [H.statusKey(r)])
        let after = try await a.state()
        let kept = try #require(after.stash[slotKey])
        #expect(kept.records.map(\.version) == [junk.version] && kept.unjoined == kept.records && kept.opened.isEmpty)
        #expect(after.quarantine.contains { $0.record.row == junk && $0.carriedBy == a.deviceID })
        #expect(try await Self.observations(q, of: a) == [4])
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(!written.records.contains { $0.key.recordID == r })
    }

    /// Review K9-1 (item 7a of PR #24's round 19's merge checklist) and its residual (PR #24's round 20, item 4 of its
    /// merge checklist). The threat is a keyring answering outside its port's contract at `checkBand` (phase 2's, for
    /// shared vaults), or K5-1's `authenticationFailed` there: r's genuine version v, which opens here, handed on by
    /// the earlier build and so in the own slot, marked, and in band 5's copy. The upgraded build publishes alone, and
    /// the keyring answers r's digest once, at `checkBand`, with `authenticationFailed`, `versionAboveCeiling` (the one
    /// refusal of the bytes alone, which only the entry's own check makes) or `mergeFailed` (a known type that is no
    /// refusal of the bytes). The band has opened under that key, so an answer about it that is not a number is the
    /// keyring's failure (`checkedBand`): the publish stops (`stoppedBy == .other`), band 5 is not written, nothing
    /// names r, the quarantine keeps no place for v, and v stays in the own slot, marked, as it was. Through round 18's
    /// merge v left the slot, and with the quarantine full it was gone from the device (K9-1); through round 19's, v
    /// was named for the keyring's answer and took a place in the quarantine (the residual). Healed, the next publish
    /// joins its band's copy, v among it, and writes band 5 holding it.
    @Test(
        "an answer from the keyring at the band check that is not a number is a stop that takes nothing from the slot",
        arguments: [DigestTripKeyring.Trip.aboveCeiling, .authenticationFailed, .mergeFailed])
    func bandCheckAnswerTakesNothingOutOfTheOwnSlot(trip: DigestTripKeyring.Trip) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6F01)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let v = try await H.status([5], r, version: high + 2, by: a)
        try await Self.writeOwnBand(
            [v], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        #expect(try await Self.earlier(a, household: household).sync().passedOver >= 1)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [v.version])
        let before = try await a.state()

        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(r, trip)
        let upgraded = Self.upgraded(a, household: household, admission: AdmitSwitch(failing: []), keyring: keyring)
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "upgraded"))
        let published = try await upgraded.publish()
        #expect(published.stoppedBy == .other && !published.locked && !published.bandsWritten.contains(5))
        #expect(published.recordsRefused.isEmpty && published.rejected.isEmpty && published.quarantineFull == 0)
        let state = try await a.state()
        let slot = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        // As the earlier build left it, marked at the upgraded build's load (`settleMarks`).
        #expect(slot.records == before.stash[Self.statusSlot(r, carriedBy: a.deviceID)]?.records)
        #expect(slot.records.map(\.version) == [v.version] && slot.unjoined == slot.records)
        #expect(!state.quarantine.contains { $0.record.key.recordID == r })

        // Healed: the next publish joins band 5's copy, v among it, and writes the band holding it.
        let healed = try await upgraded.publish()
        #expect(healed.stoppedBy == nil && !healed.locked && healed.bandsWritten.contains(5))
        #expect(try await Self.observations(r, of: a) == [5])
        #expect(!(try await a.state()).quarantine.contains { $0.record.key.recordID == r })
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(written.records.contains { $0.key.recordID == r })
    }

    /// The K9 residual on a passed-over entry (PR #24's round 20, item 4 of its merge checklist). The threat is as in
    /// `bandCheckAnswerTakesNothingOutOfTheOwnSlot`: the keyring answers the digest of x, a scan status entry that C, a
    /// trusted device, carries and the earlier build passes over, with K5-1's `authenticationFailed` at
    /// `checkPassedOver`, though C's band has opened under that key. That is the keyring's failure, a stop: nothing is
    /// named for x and nothing of it is stashed, and C's band is fetched again; once the digest answers, x is stashed.
    /// Named for it (as before this merge), x was refused as the bytes' and its band remembered as refused until the
    /// epoch moved.
    @Test("an answer from the keyring at a passed-over entry's band check that is not a number is a stop")
    func bandCheckAnswerOnAPassedOverEntryIsAStop() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6F11)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        try await Self.plant([try await H.status([3], x, version: 1, by: c)], by: c, household: household)
        let name = BandLocation(vaultID: H.vault, device: c.deviceID, index: try await c.band(of: x)).name
        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(x, .authenticationFailed)
        let earlier = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: keyring, merger: FakeItemMerger(keyring: a.keyring),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions, bandCount: a.bandCount))

        let stopped = try await earlier.pull()
        #expect(stopped.stoppedBy == .other && !stopped.locked)
        #expect(stopped.recordsRefused.isEmpty && stopped.rejected.isEmpty)
        let state = try await a.state()
        #expect(state.accepted[name] == nil && state.refused[name] == nil)
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: state).isEmpty)

        let healed = try await earlier.pull()
        #expect(healed.stoppedBy == nil && healed.passedOver == 1 && healed.recordsRefused.isEmpty)
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [1])
    }

    /// What a reader meets at a record after an earlier record of the same copy was refused for its bytes alone and
    /// taken out of the own slot (review K9-4): the keyring's stop, a record store's stop, a failure of local storage,
    /// or a lock.
    enum LaterFault: String, CaseIterable, Sendable {
        case keyringStop
        case storeStop
        case storageFailure
        case lock
    }

    /// Review findings K9-2 and K9-4: an eviction met by a later stop or lock. The threat is A8 or a second
    /// installation: j, r's version above the upgraded build's U5 ceiling (a refusal of the bytes alone, which no
    /// writer of any build makes), handed on by the earlier build and so in the own slot, marked; band 5's copy holds
    /// it and, after it, q's genuine version. The upgraded build publishes alone: its record loop refuses j, keeps it
    /// aside and takes it out of the slot, then meets a fault at q: the keyring's stop at q's digest (an error of no
    /// known type), the record store's stop at q's read (an error of a known type outside its contract), a failure of
    /// local storage there, or a lock at q's digest. A stop discards the copy's state, the keep-aside and the eviction
    /// together, so j stays in the slot, marked, until a run that ends refuses it again; a lock commits the copy's join
    /// and saves it (K5-2), the eviction beside its keep-aside, so j is out of the slot and in the quarantine. Round
    /// 18's merge said that every stop met later discards the eviction, and counted a lock among the stops (K9-4).
    /// Healed, the next publish evicts j, keeps it aside, and writes band 5 without it.
    @Test(
        "an eviction is saved only with the run that makes it: a later stop discards it, a later lock commits it",
        arguments: LaterFault.allCases)
    func evictionIsSavedOnlyWithTheRunThatMakesIt(fault: LaterFault) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6F02)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        var r = try await H.id(inBand: 5, of: a, using: &generator)
        var q = try await H.id(inBand: 5, of: a, using: &generator)
        if q.precedes(r) { swap(&r, &q) }
        let j = try await H.status([5], r, version: high + 2, by: a)
        let genuine = try await H.status([4], q, version: 1, by: a)
        try await Self.writeOwnBand(
            [j, genuine], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        #expect(try await Self.earlier(a, household: household).sync().passedOver >= 2)
        let slotKey = Self.statusSlot(r, carriedBy: a.deviceID)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [j.version])
        let band = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5).name

        let keyring = DigestTripKeyring(base: a.keyring)
        let store = TrippingRecordStore(base: a.store)
        let upgraded = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: []), keyring: keyring, store: store,
            ceiling: high + 1)
        switch fault {
        case .keyringStop: await keyring.arm(q, .unclassified, times: 1_000)
        case .storeStop: await store.arm(RecordKey(recordID: q, kind: .scanStatus), EnvelopeError.truncated)
        case .storageFailure: await store.arm(RecordKey(recordID: q, kind: .scanStatus), DiskFailure())
        case .lock: await keyring.arm(q, .lock)
        }
        try await a.save(H.login(try await H.id(inBand: 5, of: a, using: &generator), title: "upgraded"))
        let copy = await household.base.allObjects[band]
        if fault == .storageFailure {
            await #expect(throws: DiskFailure.self) { try await upgraded.publish() }
        } else {
            let met = try await upgraded.publish()
            #expect(met.locked == (fault == .lock) && met.stoppedBy == (fault == .lock ? nil : .other))
            #expect(met.bandsWritten.isEmpty)
        }
        #expect(await household.base.allObjects[band] == copy)
        let state = try await a.state()
        if fault == .lock {
            #expect(state.stash[slotKey] == nil)
            #expect(state.quarantine.contains { $0.record.row == j && $0.carriedBy == a.deviceID })
        } else {
            let slot = try #require(state.stash[slotKey])
            #expect(slot.records.map(\.version) == [j.version] && slot.unjoined == slot.records)
            #expect(!state.quarantine.contains { $0.record.row == j })
        }

        await keyring.arm(q, .unclassified, times: 0)
        await store.disarm()
        if fault == .lock { await a.keyring.unlock() }
        let healed = try await upgraded.publish()
        #expect(healed.stoppedBy == nil && !healed.locked && healed.bandsWritten.contains(5))
        let after = try await a.state()
        #expect(after.stash[slotKey] == nil)
        #expect(after.quarantine.contains { $0.record.row == j && $0.carriedBy == a.deviceID })
        #expect(try await Self.observations(q, of: a) == [4])
        let written = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(!written.records.contains { $0.key.recordID == r })
    }

    /// Review K9-3. `settle`'s placement stop saves the committed join with its unplaced keys, the one stop that saves
    /// (K8-3), so an eviction made earlier in the same join is saved with it, and must be saved beside its keep-aside.
    /// The threat is A8 or a second installation, as above: j, r's version above the upgraded build's U5 ceiling, in
    /// the own slot, marked; beside it in the stash, another device C's version of x, passed over before the upgrade,
    /// and this device's own unpublished status of x in the store. The upgraded build's pull joins the stash: it
    /// refuses j for its bytes alone, keeps it aside and takes it out of the slot, joins x, and `settle` places x's own
    /// write, where the keyring fails outside its contract (an error of no known type: a stop). The join is committed
    /// and saved with x's key kept for the next publish, and j out of the slot and in the quarantine: nothing of j is
    /// lost by the stop, and nothing of it is left to be signed and handed on. Round 18's merge cited
    /// `refusedEntryStaysThroughAStop` for this, which meets no placement stop. The stash join is the path where
    /// `settle` asks the keyring first: a band's record loop has asked for x's band at `checkBand` already, under the
    /// same key.
    @Test("a placement stop in settle saves a refusal's eviction only beside its keep-aside")
    func settleStopSavesAnEvictionBesideItsKeepAside() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6F03)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let j = try await H.status([5], r, version: high + 2, by: a)
        try await Self.writeOwnBand(
            [j], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        try await Self.plant([try await H.status([1, 2], x, version: 1, by: c)], by: c, household: household)
        #expect(try await Self.earlier(a, household: household).sync().passedOver >= 2)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [j.version])
        try await a.store.commit(StoreChange(upserts: [try await H.status([3], x, version: 1, by: a)]))

        let keyring = DigestTripKeyring(base: a.keyring)
        await keyring.arm(x, .unclassified)
        let upgraded = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: []), keyring: keyring, ceiling: high + 1)
        let pulled = try await upgraded.pull()
        #expect(pulled.stoppedBy == .other && !pulled.locked)
        #expect(
            pulled.recordsRefused.contains(
                BandRejection(name: "stash/" + a.deviceID.uuidString, reason: .versionAboveCeiling(r))))
        let state = try await a.state()
        #expect(state.unplacedOwnWrites.contains(H.statusKey(x)))
        #expect(state.stash[Self.statusSlot(x, carriedBy: c.deviceID)] == nil, "joined, so carried no longer")
        #expect(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)] == nil)
        #expect(state.quarantine.contains { $0.record.row == j && $0.carriedBy == a.deviceID })

        let synced = try await upgraded.sync()
        #expect(synced.stoppedBy == nil && !synced.locked)
        #expect(try await upgraded.currentState().unplacedOwnWrites.isEmpty)
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()).isEmpty)
    }

    /// How the restored build of R19-1's test refuses the earlier device ID's entry, and whether its quarantine has
    /// room.
    enum FormerRefusal: String, CaseIterable, Sendable {
        /// Admission says it does not open (`recordDoesNotOpen`: a codec too old, a key squatted), the share full.
        case doesNotOpen
        /// The same, with room in the quarantine.
        case doesNotOpenKeptAside
        /// Above the restored build's U5 ceiling (`versionAboveCeiling`, the bytes' alone), the share full.
        case aboveTheCeiling
        /// The same, with room in the quarantine: the one case where the entry leaves its slot.
        case aboveTheCeilingKeptAside

        var keptAside: Bool { self == .doesNotOpenKeptAside || self == .aboveTheCeilingKeptAside }
        var bytesAlone: Bool { self == .aboveTheCeiling || self == .aboveTheCeilingKeptAside }
    }

    /// Review finding R19-1 (the reviewer's PoC), and R19-8's items 1 and 4. The threat is none: decision 2's restore
    /// onto other hardware while the old hardware is gone. The old installation runs a build that carries scan status,
    /// cannot open r's v2 (a codec too old, a key it lacks) and its share of the quarantine is full, so v2 is kept in
    /// the own slot, marked, and band 5 is written without it: the slot is v2's only copy. The backup is restored as n
    /// on a build that carries the kind too. The old ID's slot is a former device's now (`formerDevices`), and round
    /// 19's stash join took it for a live carrier's (R8-1: its bands keep it), so it took v2 out whatever the refusal
    /// and whatever the quarantine kept: gone from the device where the quarantine was full, and in the quarantine
    /// alone, never admitted again, where it had room. A former ID's slot is this installation's own: an entry leaves
    /// it only for a refusal of its bytes alone (U5's ceiling), once the quarantine holds them, as from a slot this
    /// device writes into its bands (R18-1).
    @Test(
        "a former device ID's entry leaves its slot at a carrying restore only for its bytes, once kept aside",
        arguments: FormerRefusal.allCases)
    func formerIDsEntryStaysThroughACarryingRestore(refusal: FormerRefusal) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6F01)
        try await a.sync()
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let admission = AdmitSwitch(failing: [])
        await admission.refuse(a.deviceID)
        let carrying = Self.upgraded(a, household: household, admission: admission, quarantine: 0)
        try await a.store.commit(StoreChange(upserts: [try await H.status([1], r, version: 1, by: a)]))
        _ = try await carrying.sync()
        let v2 = try await H.status([1, 2], r, version: 2, by: a)
        try await household.writeStatusBand([v2], by: a, counter: try await a.state().counter + 1)
        let first = try await carrying.sync()
        #expect(first.recordsRefused.contains { $0.reason == .recordDoesNotOpen(r) })
        #expect(first.bandsWritten.contains(5) && first.unopenedHeld == [H.statusKey(r)])
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: try await a.state()) == [2])
        let backup = try #require(await a.stateStore.loadBandState(vaultID: H.vault))

        let n = await household.device(H.randomID(using: &generator))
        let restoredState = InMemoryBandStateStore()
        await restoredState.tamper(vaultID: H.vault, backup)
        let restored = Self.upgraded(
            a, household: household, admission: admission, stateStore: restoredState,
            quarantine: refusal.keptAside ? nil : 0, ceiling: refusal.bytesAlone ? 1 : nil, restoredAs: n)
        let pulled = try await restored.pull()
        let reason: BandRejectionReason = refusal.bytesAlone ? .versionAboveCeiling(r) : .recordDoesNotOpen(r)
        #expect(pulled.recordsRefused.contains(BandRejection(name: "stash/" + a.deviceID.uuidString, reason: reason)))
        var state = try #require(await restoredState.loadBandState(vaultID: H.vault))
        #expect(state.device == n.deviceID && state.formerDevices == [a.deviceID])
        let inQuarantine = state.quarantine.contains { $0.record.row == v2 && $0.carriedBy == a.deviceID }
        #expect(inQuarantine == refusal.keptAside)
        #expect((pulled.quarantineFull >= 1) == !refusal.keptAside)
        if refusal == .aboveTheCeilingKeptAside {
            #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state).isEmpty)
            return
        }
        let slot = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(slot.records.map(\.version) == [2] && slot.unjoined == slot.records && slot.opened.isEmpty)
        Self.expectMarksHeld(state, ownedBy: n.deviceID)

        // A later pull admits it again, and keeps it.
        _ = try await restored.pull()
        state = try #require(await restoredState.loadBandState(vaultID: H.vault))
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state) == [2])
    }

    /// Review finding R19-6, and R19-8's item 3. The threat is R13-2's second installation under this device's ID: it
    /// joined C's genuine scan status v of r, which this build cannot open yet (a codec too old, R10-6), and wrote it
    /// into band 5 beside q's version, so v was never in the stash, and this device's share of the quarantine has room.
    /// Round 19 kept v aside and, the quarantine holding it, nowhere else: band 5 was written without it, and phase 1
    /// never joins from the quarantine, so once a codec upgrade could open v it never came back, and no band of this
    /// device's carried it. Wherever it is refused (the record loop, the retry, the parking loop), it is kept for the
    /// band in the stash, unopened, whatever the quarantine holds: admitted again at every pull, it joins once it
    /// opens, and band 5 is written with it.
    @Test(
        "an own band's version refused with room in the quarantine is kept in the stash, and joins once it opens",
        arguments: RefusalPath.allCases)
    func ownVersionRefusedWithRoomInTheQuarantineRejoins(path: RefusalPath) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6F02)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let c = await household.device(H.randomID(using: &generator))
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let admission = AdmitSwitch(failing: [])
        await admission.refuse(c.deviceID)
        let carrying = Self.upgraded(a, household: household, admission: admission, jump: 4)
        #expect(try await carrying.sync().bandsWritten.isEmpty)

        let q = try await H.id(inBand: 5, of: a, using: &generator)
        let v = try await H.status([2], r, version: high + path.above, by: c)
        let genuine = try await H.status([4], q, version: high + 3, by: a)
        try await Self.writeOwnBand(
            [v, genuine], index: 5, of: a, counter: try await a.state().counter + 1, household: household)
        let pulled = try await carrying.pull()
        #expect(pulled.recordsRefused.contains { $0.reason == .recordDoesNotOpen(r) })
        #expect(pulled.quarantineFull == 0)
        var state = try await a.state()
        #expect(state.quarantine.contains { $0.record.row == v && $0.carriedBy == a.deviceID })
        let kept = try #require(state.stash[Self.statusSlot(r, carriedBy: a.deviceID)])
        #expect(kept.records.map(\.version) == [v.version] && kept.unjoined == kept.records && kept.opened.isEmpty)
        let report = try await carrying.sync()
        #expect(report.bandsWritten.contains(5) && report.unopenedHeld == [H.statusKey(r)])
        #expect(try await Self.observations(q, of: a) == [4])

        // The codec upgrade: v opens, and the next pull joins it from the stash.
        await admission.open(c.deviceID)
        let later = Self.upgraded(a, household: household, admission: admission)
        _ = try await later.pull()
        #expect(try await Self.observations(r, of: a) == [2])
        state = try await a.state()
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state).isEmpty)
        #expect(!state.quarantine.contains { $0.record.row == v })
        let written = try await later.sync()
        #expect(written.bandsWritten.contains(5) && written.unopenedHeld.isEmpty)
        let band = try #require(try await household.publishedBand(of: a, index: 5))
        #expect(band.records.contains { $0.key.recordID == r && $0.row?.version == v.version })
    }

    /// Review finding R19-8, item 2. The threat is none: a state saved before it recorded its owner (`device`, round
    /// 19) is taken as the loading device's own, so a restore of such a backup under a new ID records no former ID, and
    /// the old ID's marks are dropped at the load as another carrier's (R17-4). Accepted in phase 1, where no released
    /// state lacks `device`; phase 2's first format has it, and takes former IDs from the migration chain (R19-3).
    @Test("a state that names no owner is taken as the loading device's, with no former ID")
    func stateNamingNoDeviceIsTakenAsThisDevices() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x6F03)
        try await a.sync()
        var backup = try await a.state()
        #expect(backup.device == a.deviceID)
        backup.device = nil
        let n = await household.device(H.randomID(using: &generator))
        let restoredState = InMemoryBandStateStore()
        await restoredState.tamper(vaultID: H.vault, backup)
        let restored = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: []), stateStore: restoredState, restoredAs: n)
        _ = try await restored.pull()
        let state = try #require(await restoredState.loadBandState(vaultID: H.vault))
        #expect(state.device == n.deviceID && state.formerDevices.isEmpty)
    }

    /// How the registry read of K10-1's test fails, if it does.
    enum RegistryLapse: String, CaseIterable, Sendable {
        /// It does not: the control.
        case none
        /// It answers empty, as PR #25's production keyring did on a failed read (`try?`).
        case empty
        /// It throws a failure of local storage, as the port asks of a store read that failed.
        case storageFailure
        /// It throws anything else (an anchor or signing key unreadable, a row the anchor names missing).
        case keyringError
    }

    /// Review finding K10-1 (PR #25's review K10, reproduced there). The threat is M, and A8 or a failure of local
    /// storage: trusted device C writes x's scan status v under a key ID this reader holds for another vault, so it
    /// never opens here (`recordDoesNotOpen`, a refusal that may be the reader's: R11-3's squatted key); the earlier
    /// build keeps it in C's slot, and C is revoked before anything hands it on. This device's quarantine share for C
    /// is full. The upgraded build pulls while the registry cannot be read (A8 deletes a row the anchor names, or the
    /// store read fails): the keyring answered `retiredAuthors` with nothing, so C looked live, and the stash join's
    /// live arm took v out of C's slot (R8-1: "its bands keep it"). v was then in no slot, no quarantine and no band,
    /// and C's bands are never fetched again. A registry that cannot be read is a stop where the sync stands, before
    /// its step changes anything: a `StorageFailure` passes through, anything else is the keyring's failure, on this
    /// branch the reported stop `stoppedBy == .other` (the base throws `keyringFailure`), with nothing refused, kept
    /// aside or remembered. And since round 21 no entry leaves a slot on a registry answer at all (review finding
    /// R20-1), so the `empty` lapse keeps v too.
    @Test(
        "a retired carrier's entry stays in its slot when the registry cannot be read",
        arguments: RegistryLapse.allCases)
    func retiredCarriersSlotSurvivesARegistryLapse(lapse: RegistryLapse) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        let otherKey = await household.keys.addVaultKey(
            vaultID: UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!)
        var generator = SeededGenerator(seed: 0x6F04)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let c = await household.device(H.randomID(using: &generator))
        let x = try await H.id(inBand: 5, of: a, using: &generator)
        let v = try Self.statusRow(underKey: otherKey, x, version: high + 2, writer: c.deviceID)
        try await Self.plant([v], by: c, household: household)
        #expect(try await Self.earlier(a, household: household).sync().passedOver == 1)
        await household.keys.retire(device: c.deviceID)

        let keyring = RegistryLapseKeyring(base: a.keyring)
        switch lapse {
        case .none: break
        case .empty: await keyring.lapse()
        case .storageFailure: await keyring.lapse(RegistryLapseKeyring.StoreLapse())
        case .keyringError: await keyring.lapse(RegistryLapseKeyring.RegistryUnavailable())
        }
        let upgraded = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: []), keyring: keyring, quarantine: 0)
        switch lapse {
        case .none, .empty:
            let pulled = try await upgraded.pull()
            #expect(
                pulled.recordsRefused.contains { $0.reason == .recordDoesNotOpen(x) } && pulled.quarantineFull >= 1)
        case .storageFailure:
            await #expect(throws: RegistryLapseKeyring.StoreLapse.self) { try await upgraded.pull() }
        case .keyringError:
            let pulled = try await upgraded.pull()
            #expect(pulled.stoppedBy == .other && !pulled.locked)
            #expect(pulled.recordsRefused.isEmpty && pulled.rejected.isEmpty && pulled.quarantineFull == 0)
        }
        let state = try await a.state()
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: state) == [v.version])
    }
}

/// The twentieth review of ADR 0011's phase 1: findings R20-1 (an entry left a live carrier's slot for bands this
/// device never reads again), R20-2 (a registry read that must wait was a failure), R20-3 (a former device ID's band
/// left a version this build cannot open in the quarantine alone) and R20-4 (registry reads that fail one at a time,
/// and part-way through a sync). Part of "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// What becomes of C's version in R20-1's first test before it opens here.
    enum LiveCarrierCase: String, CaseIterable, Sendable {
        /// C's share of the quarantine is full: the slot is the only copy on this device.
        case quarantineFull
        /// The quarantine has room, and keeps a copy too.
        case keptAside
        /// C is revoked before the version opens here, the quarantine full.
        case revokedBeforeItOpens
    }

    /// Review finding R20-1 (the reviewer's first PoC, `r20LiveCarriersEntryIsReadAgainByNothing`). The threat is none,
    /// then M's revocation: trusted device C writes x's scan status v; the earlier build passes the kind over, keeps v
    /// in C's slot, and accepts C's band under its token. The upgraded build cannot open v yet (a codec too old,
    /// R10-6). Round 20's stash join let v go from C's slot because C was live, "its bands keep it" (R8-1), but nothing
    /// reads an accepted band again until its token moves: not at the codec upgrade that would open v, and never once C
    /// is revoked. So v was in no slot, and past C's share of the quarantine nowhere on the device. An entry leaves a
    /// slot only where what it relies on to come back is true: refused for a reason that may be the reader's, it stays
    /// in whichever carrier's slot holds it, is admitted again at every pull, and joins once it opens.
    @Test(
        "a live carrier's entry this build cannot open stays in its slot, and joins once it opens",
        arguments: LiveCarrierCase.allCases)
    func liveCarriersUnopenedEntryStaysUntilItJoins(path: LiveCarrierCase) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x7201)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        let v = try await H.status([2], x, version: high + 2, by: c)
        try await Self.plant([v], by: c, household: household)
        #expect(try await Self.earlier(a, household: household).sync().passedOver == 1)
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [v.version])

        let admission = AdmitSwitch(failing: [])
        await admission.refuse(c.deviceID)
        let upgraded = Self.upgraded(
            a, household: household, admission: admission, quarantine: path == .keptAside ? nil : 0)
        let first = try await upgraded.pull()
        #expect(first.recordsRefused.contains { $0.reason == .recordDoesNotOpen(x) })
        var state = try await a.state()
        let slot = try #require(state.stash[Self.statusSlot(x, carriedBy: c.deviceID)])
        #expect(slot.records.map(\.version) == [v.version] && slot.opened.isEmpty)
        #expect(state.quarantine.contains { $0.record.row == v } == (path == .keptAside))
        if path == .revokedBeforeItOpens {
            await household.keys.retire(device: c.deviceID)
            _ = try await upgraded.sync()
        }
        _ = try await upgraded.pull()
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: try await a.state()) == [v.version])

        // The codec upgrade: v opens here now, and the next pull joins it from the slot.
        await admission.open(c.deviceID)
        _ = try await upgraded.pull()
        #expect(try await Self.observations(x, of: a) == [2], "v came back")
        state = try await a.state()
        #expect(H.stashed(x, kind: .scanStatus, from: c.deviceID, in: state).isEmpty)
        #expect(!state.quarantine.contains { $0.record.row == v })
    }

    /// Review finding R20-1 (the reviewer's second PoC, `r20RecordLoopBandNotReadAgain`). The threat is none: a
    /// carrying build reads trusted device C's band itself and cannot open C's version v yet (a codec too old, R10-6),
    /// C's share of the quarantine full, so v is in no slot and no quarantine, and the band is remembered refused for
    /// its bytes under the refusal epoch. The epoch held the keyring, the format, the kinds and the band limit, not the
    /// merger's admission, so the codec upgrade that opens v did not move it and C's band was never read again
    /// ("fetched again at each sync", departure 8, was false). The epoch now holds the merger's admission
    /// (`BandRecordMerger.admissionEpoch`): a band refused for its bytes is read again once anything that could change
    /// the answer moves.
    @Test("a band refused for a version this build cannot open is read again once the merger's admission changes")
    func bandRefusedForAnUnopenedVersionIsReadAgainAtTheUpgrade() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x7202)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        let admission = AdmitSwitch(failing: [])
        await admission.refuse(c.deviceID)
        let upgraded = Self.upgraded(a, household: household, admission: admission, quarantine: 0)
        _ = try await upgraded.sync()
        let v = try await H.status([2], x, version: high + 2, by: c)
        try await Self.plant([v], by: c, household: household)
        let first = try await upgraded.pull()
        #expect(first.fetched == 1 && first.quarantineFull >= 1)
        #expect(first.recordsRefused.contains { $0.reason == .recordDoesNotOpen(x) })
        // Nothing it was checked against moved: not read again.
        #expect(try await upgraded.pull().fetched == 0)

        await admission.open(c.deviceID)
        let second = try await upgraded.pull()
        #expect(second.fetched == 1)
        #expect(try await Self.observations(x, of: a) == [2], "v came back")
    }

    /// What becomes of the old installation's version in R20-3's test before it opens here.
    enum FormerBandCase: String, CaseIterable, Sendable {
        /// The quarantine's share for the old ID is full: the slot is the only copy on this device.
        case quarantineFull
        /// The quarantine has room, and keeps a copy too.
        case keptAside
        /// The share of unopened versions is full, of the old ID's slot's own unopened entry: the band is held.
        case shareFull
    }

    /// Review finding R20-3 (the reviewer's sketch). The threat is none: decision 2's restore onto other hardware while
    /// the old installation still runs under its old ID. The backup of the old installation's state is restored as n,
    /// on a build that carries scan status; the old installation then writes r's v3 into its band 5. n cannot open v3
    /// yet (a codec too old, R10-6). Round 20 kept a former ID's slots as this installation's own (R19-1) but read its
    /// bands as any live carrier's: v3 went to the quarantine alone where it had room, nowhere where it did not, and
    /// once the person retires the old ID its bands are never read again. A former ID's band is this installation's own
    /// for a version refused for a reason that may be the reader's: kept in that ID's slot, unopened and marked,
    /// admitted again at every pull, and joined once it opens; within one share of unopened versions for the
    /// installation, its own and former slots together, past which the band is held, not remembered, so it is read
    /// again (R13-2's bound).
    @Test(
        "a former device ID's band version this build cannot open is kept in that ID's slot, and joins once it opens",
        arguments: FormerBandCase.allCases)
    func formerIDsBandVersionRefusedHereStaysOnTheDevice(path: FormerBandCase) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x7203)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let admission = AdmitSwitch(failing: [])
        _ = try await Self.upgraded(a, household: household, admission: admission).sync()
        var backup = try #require(await a.stateStore.loadBandState(vaultID: H.vault))
        let earlier = H.randomID(using: &generator)
        if path == .shareFull {
            // An unopened version the old ID's slot keeps already: the installation's share of one is spent.
            let row = try await H.status([9], earlier, version: high + 1, by: a)
            BandSyncEngine.stashUnopened(
                BandRecord(key: H.statusKey(earlier), row: row, erasure: nil), carriedBy: a.deviceID, in: &backup)
        }
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let v3 = try await H.status([3], r, version: high + 2, by: a)
        try await household.writeStatusBand([v3], by: a, counter: backup.counter + 1)

        let n = await household.device(H.randomID(using: &generator))
        let restoredState = InMemoryBandStateStore()
        await restoredState.tamper(vaultID: H.vault, backup)
        await admission.refuse(a.deviceID)
        let restored = Self.upgraded(
            a, household: household, admission: admission, stateStore: restoredState,
            share: path == .shareFull ? 1 : nil, quarantine: path == .keptAside ? nil : 0, restoredAs: n)
        let pulled = try await restored.pull()
        #expect(pulled.recordsRefused.contains { $0.reason == .recordDoesNotOpen(r) })
        var state = try #require(await restoredState.loadBandState(vaultID: H.vault))
        #expect(state.formerDevices == [a.deviceID])
        #expect(state.quarantine.contains { $0.record.row == v3 } == (path == .keptAside))
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5).name
        if path == .shareFull {
            #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state).isEmpty)
            #expect(pulled.ownStashFull.contains(H.statusKey(r)) && pulled.deferred.contains(name))
            // Held, not remembered: read again at the next pull, with nothing moved.
            #expect(try await restored.pull().fetched == 1)
        } else {
            let slot = try #require(
                state.stash[Self.statusSlot(r, carriedBy: a.deviceID)], "v3 is in the old ID's slot")
            #expect(slot.records.map(\.version) == [v3.version] && slot.unjoined == slot.records && slot.opened.isEmpty)

            // The person retires the old ID: its bands are never read again, and v3 stays. (Pulls only: a restore
            // publishes nothing in phase 1 before phase 2's move, `resetSuspected`.)
            await household.keys.retire(device: a.deviceID)
            _ = try await restored.pull()
            state = try #require(await restoredState.loadBandState(vaultID: H.vault))
            #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state) == [v3.version])
        }

        // The codec upgrade: v3 opens, and joins.
        await admission.open(a.deviceID)
        _ = try await restored.pull()
        #expect(try await Self.observations(r, of: a) == [3], "v3 came back")
    }

    /// What a reader meets for a former device ID's band version where its refusal would be made, in place of the
    /// refusal: the keyring's answer relayed by the merger's admission (bands do not serve the vault, a stop), or a
    /// failure of local storage at the record's row (a `StorageFailure`, thrown).
    enum FormerStop: String, CaseIterable, Sendable {
        case mergerStop
        case storageFailure
    }

    /// Item 1 of PR #24's round 21's merge checklist, for the former-ID arm (review finding R20-3). The threat is none:
    /// R20-3's restore onto other hardware, where the reader fails at the old installation's v3 in place of refusing it
    /// for a reason that may be the reader's. A stop says nothing about v3, so it may not keep v3 in the old ID's slot
    /// or spend the installation's share of unopened versions on it: the stop arms come before the former-ID arm, so
    /// the pull stops (or throws) with nothing kept in that slot or aside and nothing refused, the band is not
    /// remembered, and once healed it is read again and v3 joins.
    @Test("a stop met in a former device ID's band keeps nothing in that ID's slot", arguments: FormerStop.allCases)
    func formerIDsBandStopKeepsNothing(fault: FormerStop) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x7204)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let admission = AdmitSwitch(failing: [])
        _ = try await Self.upgraded(a, household: household, admission: admission).sync()
        let backup = try #require(await a.stateStore.loadBandState(vaultID: H.vault))
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let v3 = try await H.status([3], r, version: high + 2, by: a)
        try await household.writeStatusBand([v3], by: a, counter: backup.counter + 1)

        let n = await household.device(H.randomID(using: &generator))
        let restoredState = InMemoryBandStateStore()
        await restoredState.tamper(vaultID: H.vault, backup)
        let store = TrippingRecordStore(base: a.store)
        let restored = Self.upgraded(
            a, household: household, admission: admission, store: store, stateStore: restoredState, restoredAs: n)
        switch fault {
        case .mergerStop: await admission.answer(r, with: .notPermitted(H.vault))
        case .storageFailure: await store.arm(RecordKey(recordID: r, kind: .scanStatus), DiskFailure())
        }
        if fault == .storageFailure {
            await #expect(throws: DiskFailure.self) { try await restored.pull() }
        } else {
            let stopped = try await restored.pull()
            #expect(stopped.stoppedBy == .notPermitted(H.vault) && !stopped.locked)
            #expect(stopped.recordsRefused.isEmpty)
        }
        let state = try #require(await restoredState.loadBandState(vaultID: H.vault))
        #expect(H.stashed(r, kind: .scanStatus, from: a.deviceID, in: state).isEmpty, "nothing in the old ID's slot")
        #expect(!state.quarantine.contains { $0.record.row == v3 })

        await admission.answer(r, with: nil)
        await store.disarm()
        let healed = try await restored.pull()
        #expect(healed.stoppedBy == nil && !healed.locked)
        #expect(try await Self.observations(r, of: a) == [3], "v3 joined")
    }

    /// The scene of R20-2's and R20-4's tests: trusted device C's scan status of x under a key this reader holds for
    /// another vault, passed over by the earlier build and kept in C's slot (so every pull's stash join runs); trusted
    /// device D's scan status of y in a band not read yet (so the pull fetches); and an own item not yet published (so
    /// the publish writes a band, through `handOn`). The upgraded engine reads the registry through a lapsing keyring
    /// and saves through a counting store. Reads of `retiredAuthors` in a sync, in order: the pull's start, the stash
    /// join, the fetch, then the publish's: its own band's join (`fetchAndJoin`, on this branch) and `handOn`.
    fileprivate static func registryScene(seed: UInt64) async throws -> (
        engine: BandSyncEngine, keyring: RegistryLapseKeyring, log: LapseLog, a: BandTestClient
    ) {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        let otherKey = await household.keys.addVaultKey(
            vaultID: UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000C")!)
        var generator = SeededGenerator(seed: seed)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let high = try #require(await a.store.records(in: H.vault, kind: .item).map(\.version).max())
        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        try await Self.plant(
            [try Self.statusRow(underKey: otherKey, x, version: high + 2, writer: c.deviceID)], by: c,
            household: household)
        #expect(try await Self.earlier(a, household: household).sync().passedOver == 1)
        let d = await household.device(H.randomID(using: &generator))
        let y = H.randomID(using: &generator)
        try await Self.plant([try await H.status([1], y, version: high + 1, by: d)], by: d, household: household)
        try await a.save(H.login(H.randomID(using: &generator)))
        let log = LapseLog()
        let keyring = RegistryLapseKeyring(base: a.keyring, log: log)
        let engine = Self.upgraded(
            a, household: household, admission: AdmitSwitch(failing: []), keyring: keyring,
            stateStore: CountingStateStore(base: a.stateStore, log: log))
        return (engine, keyring, log, a)
    }

    /// Where R20-2's registry read waits.
    enum RegistryWait: String, CaseIterable, Sendable {
        /// The vault locked, at the pull's first read.
        case locked
        /// The vault locked, at the stash join's read.
        case lockedInTheStashJoin
        /// The vault locked, at the fetch's read.
        case lockedInTheFetch
        /// The vault locked, at the publish's join of its own band before rewriting it (`fetchAndJoin`).
        case lockedInThePublish
        /// The vault locked, at the publish's `handOn`, once that join has read the band.
        case lockedInTheHandOn
        /// The trusted key not held yet (never unlocked since enrolment), at the pull's first read.
        case trustedKeyUnavailable
        /// A key not held yet, at the pull's first read.
        case unknownKey

        var error: SyncKeyringError {
            switch self {
            case .locked, .lockedInTheStashJoin, .lockedInTheFetch, .lockedInThePublish, .lockedInTheHandOn:
                return .locked
            case .trustedKeyUnavailable: return .trustedKeyUnavailable
            case .unknownKey: return .unknownKey(UUID(uuidString: "0C0C0C0C-0000-4000-8000-00000000000C")!)
            }
        }

        var after: Int {
            switch self {
            case .locked, .trustedKeyUnavailable, .unknownKey: return 0
            case .lockedInTheStashJoin: return 1
            case .lockedInTheFetch: return 2
            case .lockedInThePublish: return 3
            case .lockedInTheHandOn: return 4
            }
        }
    }

    /// Review finding R20-2. The threat is none: a registry read that must wait (PR #25's adapter cannot read its
    /// anchor before the first unlock after boot; the vault locks part-way). Round 20 classified every registry failure
    /// but a fatal one as the keyring's (`keyringFailure`), so a wait was worded as a failure, unlike `band(of:)`'s. A
    /// registry read that must wait is a wait: the vault locked is reported as locked (`report.locked`, nothing
    /// published after it), a key not held thrown as itself; and every read comes before its step changes anything, so
    /// nothing is saved after it. On the band keyring's branch a registry read's answer is classified as a publish's
    /// keyring call's (`keyed`, the merge of PR #24's round 21): the trusted key not held yet is a stop reported as
    /// itself (`stoppedBy == .trustedKeyUnavailable`, where the base throws it), never the keyring's failure
    /// (`.other`).
    @Test("a registry read that must wait is a wait, and saves nothing after it", arguments: RegistryWait.allCases)
    func registryWaitIsReportedAsAWait(wait: RegistryWait) async throws {
        let scene = try await Self.registryScene(seed: 0x7204)
        await scene.keyring.lapse(.retired, after: wait.after, wait.error)
        switch wait.error {
        case .locked:
            let report = try await scene.engine.sync()
            #expect(report.locked && report.stoppedBy == nil && report.bandsWritten.isEmpty)
        case .trustedKeyUnavailable:
            let report = try await scene.engine.sync()
            #expect(report.stoppedBy == .trustedKeyUnavailable && !report.locked && report.bandsWritten.isEmpty)
        default:
            await #expect(throws: wait.error) { try await scene.engine.sync() }
        }
        let lapsedAt = try #require(await scene.log.savesAtLapse, "the read lapsed")
        #expect(await scene.log.saves == lapsedAt)
    }

    /// Where R20-4's registry read fails.
    enum RegistryLapsePoint: String, CaseIterable, Sendable {
        case retiredAtTheStart
        case trustedAtTheStart
        case epochAtTheStart
        case retiredInTheStashJoin
        case retiredInTheFetch
        /// The publish's join of its own band before rewriting it (`fetchAndJoin`).
        case retiredInThePublish
        /// The publish's `handOn`, once that join has read the band: the last read before the counter's save and the
        /// write, where an empty answer would leave a retired carrier's entries out of the band.
        case retiredInTheHandOn

        var atTheStart: Bool { after == 0 }

        fileprivate var read: RegistryLapseKeyring.Read {
            switch self {
            case .trustedAtTheStart: return .trusted
            case .epochAtTheStart: return .epoch
            default: return .retired
            }
        }

        var after: Int {
            switch self {
            case .retiredAtTheStart, .trustedAtTheStart, .epochAtTheStart: return 0
            case .retiredInTheStashJoin: return 1
            case .retiredInTheFetch: return 2
            case .retiredInThePublish: return 3
            case .retiredInTheHandOn: return 4
            }
        }
    }

    /// Review finding R20-4. The threat is A8 or a failure of the registry's store: each registry read fails on its own
    /// (K10-1's test lapsed `retiredAuthors` and `trustedAuthors` together, and never the epoch), at a sync's start or
    /// part-way through it. Each is the keyring's failure, a stop where the sync stands (on the band keyring's branch
    /// reported, `stoppedBy == .other`, where the base throws `keyringFailure`), and nothing is saved after it (the
    /// stash join's save before the fetch's read stands). At the start nothing is saved at all: the registry is read
    /// first, all of it, before anything changes, the refusal epoch's reset included.
    @Test(
        "a registry read that fails stops the sync where it stands, at its start or part-way, and saves nothing after",
        arguments: RegistryLapsePoint.allCases)
    func registryLapseStopsWhereItStands(point: RegistryLapsePoint) async throws {
        let scene = try await Self.registryScene(seed: 0x7205)
        await scene.keyring.lapse(point.read, after: point.after, RegistryLapseKeyring.RegistryUnavailable())
        let report = try await scene.engine.sync()
        #expect(report.stoppedBy == .other && !report.locked && report.bandsWritten.isEmpty)
        let lapsedAt = try #require(await scene.log.savesAtLapse, "the read lapsed")
        #expect(await scene.log.saves == lapsedAt)
        if point.atTheStart {
            #expect(lapsedAt == 0)
        } else if point != .retiredInTheStashJoin {
            #expect(lapsedAt >= 1)
        }
    }

    /// R20-4's rule for every registry read a publish makes (k18's plan, 9.2). The threat is
    /// `registryLapseStopsWhereItStands`'s. On this branch a publish reads `retiredAuthors` first in its own band's
    /// join (`fetchAndJoin`), then in `handOn` (`keyed`, a `PublishStop`), which `retiredInTheHandOn` lapses by its
    /// place in the order (`after`). This test does not rest on that order: a dry run of the scene counts the publish's
    /// reads, and a lapse at each of them in turn stops the sync where it stands, reported, with nothing written and
    /// nothing saved after it, so a read added to the publish is lapsed too.
    @Test("every registry read a publish makes stops the sync where it stands when it fails, and saves nothing after")
    func registryLapseInThePublishStopsWhereItStands() async throws {
        let dry = try await Self.registryScene(seed: 0x7205)
        _ = try await dry.engine.pull()
        let pullReads = await dry.keyring.readCount(.retired)
        let published = try await dry.engine.publish()
        #expect(published.stoppedBy == nil && !published.bandsWritten.isEmpty)
        let syncReads = await dry.keyring.readCount(.retired)
        #expect(syncReads - pullReads >= 2, "the publish reads the registry in its join and in handOn")
        for after in pullReads..<syncReads {
            let scene = try await Self.registryScene(seed: 0x7205)
            await scene.keyring.lapse(.retired, after: after, RegistryLapseKeyring.RegistryUnavailable())
            let report = try await scene.engine.sync()
            #expect(report.stoppedBy == .other && !report.locked && report.bandsWritten.isEmpty, "read \(after)")
            let lapsedAt = try #require(await scene.log.savesAtLapse, "read \(after) lapsed")
            #expect(await scene.log.saves == lapsedAt, "read \(after)")
        }
    }
}

/// The item codec of a build: this build's `ItemCodec.admission`, or an earlier build's with other limits, switched as
/// an upgrade switches it.
private actor CodecSwitch {
    private(set) var admission: ItemCodec.Admission

    init(_ admission: ItemCodec.Admission) {
        self.admission = admission
    }

    func upgrade(to admission: ItemCodec.Admission) {
        self.admission = admission
    }
}

/// The fake keyring's item sealer under `codec`'s admission: an envelope longer than its `maximumEnvelopeLength` does
/// not open, the row's failure, as `RecordCipher.open`'s cap gives it in `VaultSession.openItem`; and its epoch is the
/// admission's, as `VaultSyncAdapter`'s is `ItemCodec.admission`'s.
private struct CodecSealer: ItemSealer {
    let base: FakeSyncKeyring
    let codec: CodecSwitch

    var admissionEpoch: [UInt8] { get async { await codec.admission.epoch } }

    func openItem(_ row: StoredRecord) async throws -> Item {
        let limit = await codec.admission.maximumEnvelopeLength
        guard row.envelope.count <= limit else { throw EnvelopeError.tooLarge(row.envelope.count) }
        return try await base.openItem(row)
    }

    func admitItem(_ row: StoredRecord) async throws -> Item { try await openItem(row) }

    func sealItem(_ item: Item) async throws -> StoredRecord { try await base.sealItem(item) }

    func rowDoesNotOpen(_ error: any Error) -> Bool { base.rowDoesNotOpen(error) }
}

/// The merge gate's review of PR #24, finding M1. Part of "Adversarial: sync state (prototype)".
extension AdversarialBandSyncTests {
    /// Merge-gate finding M1, the reviewer's scenario with the production item merger. The threat is none: an honest
    /// upgrade. Trusted device C writes an item version this device's build cannot open (its codec's payload limit is
    /// lower than a later build's), C's share of the quarantine is full, so the version is in no slot and no
    /// quarantine, and C's band is remembered refused for its bytes under the refusal epoch. A later build raises the
    /// limit without a schema change (the codec has always grown without one: `decodeIfPresent`, never a record-format
    /// bump). `ItemRecordMerger`'s admission epoch was the constant `[0x01]`, so the upgrade moved nothing, C's band
    /// was never read again, and C's revocation would lose the version from this device. The epoch is now derived from
    /// the codec's admission (`ItemCodec.Admission`, through `ItemSealer.admissionEpoch`): the upgrade moves it, and
    /// the band is read again.
    @Test("an item band refused under an earlier codec's limit is read again by the build that raises it")
    func itemBandRefusedUnderAnOlderCodecIsReadAgainAtTheUpgrade() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x7220)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let current = ItemCodec.admission
        var earlier = current
        earlier.maximumPayloadLength = 1024
        earlier.maximumEnvelopeLength = 1024 + (current.maximumEnvelopeLength - current.maximumPayloadLength)
        let codec = CodecSwitch(earlier)
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions, bandCount: a.bandCount)
        configuration.maximumQuarantinedPerDevice = 0
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: ItemRecordMerger(sealer: CodecSealer(base: a.keyring, codec: codec), deviceID: a.deviceID),
            configuration: configuration)
        _ = try await engine.sync()

        let c = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        var long = H.login(x, title: "Long notes")
        long.notes = String(repeating: "a line of notes\n", count: 512)
        try await c.save(long)
        try await c.sync()
        let first = try await engine.pull()
        #expect(first.recordsRefused.contains { $0.reason == .recordDoesNotOpen(x) })
        #expect(first.quarantineFull >= 1)
        #expect(await a.store.record(RecordKey(recordID: x, kind: .item)) == nil)
        // Nothing it was checked against moved: not read again.
        #expect(try await engine.pull().fetched == 0)

        await codec.upgrade(to: current)
        let second = try await engine.pull()
        #expect(second.fetched == 1, "the band refused under the earlier codec was not read again")
        #expect(try await a.item(x).notes == long.notes, "x came back")
    }
}
