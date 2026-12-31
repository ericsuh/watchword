import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// A band keyring whose answer about the vault changes part-way: `currentKeyID`, which the engine asks before it lists
/// anything, answers `atStart` if set, and the one operation `armed` names answers `error`, as if the vault had become
/// shared (or the keyring had failed) between the engine's first question and that call (review K1-2).
actor SwitchingBandKeyring: BandKeyring {
    enum Operation: String, Sendable, CaseIterable {
        case verify, open, digest, seal
    }

    let base: FakeSyncKeyring
    private(set) var atStart: (any Error)?
    /// How many `currentKeyID` calls answer before `atStart` does.
    private var startPassing = 0
    private(set) var armed: Operation?
    private(set) var error: (any Error)?
    /// A stop for `verifyBand` over one band's copies only, after `passing` of them have verified.
    private var verifyStop: (prefix: [UInt8], passing: Int, error: any Error)?
    /// Every envelope `openBand` was asked to open, in order.
    private(set) var opened: [[UInt8]] = []

    init(base: FakeSyncKeyring) {
        self.base = base
    }

    func answerAtStart(_ error: (any Error)?, afterPassing passing: Int = 0) {
        atStart = error
        startPassing = passing
    }

    func arm(_ operation: Operation?, with error: (any Error)? = nil) {
        armed = operation
        self.error = error
    }

    /// Stops `verifyBand` for the copies of the band named `name` once `passing` of them have verified; `nil` disarms.
    func armVerify(of name: String?, afterPassing passing: Int = 0, with error: (any Error)? = nil) {
        if let name, let error {
            verifyStop = (Array(name.utf8) + [0], passing, error)
        } else {
            verifyStop = nil
        }
    }

    private func check(_ operation: Operation) throws {
        if armed == operation, let error { throw error }
    }

    func currentKeyID(vaultID: UUID) async throws -> UUID {
        if let atStart {
            guard startPassing > 0 else { throw atStart }
            startPassing -= 1
        }
        return try await base.currentKeyID(vaultID: vaultID)
    }

    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        try check(.digest)
        return try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try check(.seal)
        return try await base.sealBand(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try check(.open)
        opened.append(envelope)
        return try await base.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try check(.verify)
        if let stop = verifyStop, message.starts(with: stop.prefix) {
            guard stop.passing > 0 else { throw stop.error }
            verifyStop?.passing -= 1
        }
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func retiredAuthors(vaultID: UUID) async -> Set<UUID> {
        await base.retiredAuthors(vaultID: vaultID)
    }

    func trustedAuthors(vaultID: UUID) async -> Set<UUID> {
        await base.trustedAuthors(vaultID: vaultID)
    }

    func verificationEpoch(vaultID: UUID) async -> [UInt8] {
        await base.verificationEpoch(vaultID: vaultID)
    }
}

/// A failure of a type the band engine does not know, as a production keyring could let one through (a store read).
struct ForeignKeyringFailure: Error {}

/// A local storage failure, as `SQLiteRecordStore` lets `SQLiteConnection.Failure` through from a read or a commit: no
/// answer of the keyring's, and fatal to the sync, as in the log engine (review K3-3).
struct LocalStoreFailure: StorageFailure, Equatable {}

/// Which records' `admit` fails, and with what error: one error for a set of records, or one per record.
actor MergerStop {
    private var ids: Set<UUID> = []
    private var error: (any Error)?
    private var each: [UUID: any Error] = [:]

    func arm(_ ids: Set<UUID>, with error: (any Error)?) {
        self.ids = ids
        self.error = error
        each = [:]
    }

    /// Each record its own error, so that records met in one pass fail differently (the merge of PR #24's round 12).
    func arm(each errors: [UUID: any Error]) {
        ids = []
        error = nil
        each = errors
    }

    func check(_ recordID: UUID) throws {
        if let error = each[recordID] { throw error }
        if ids.contains(recordID), let error { throw error }
    }
}

/// A merger whose `admit` of the records `stop` names throws `stop`'s error: a production merger opens a version
/// through the session, which can answer that bands no longer serve the vault (review K1-2).
struct StoppingMerger: BandRecordMerger {
    let base: any BandRecordMerger
    let stop: MergerStop

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    /// The base's (review finding R20-1): stopping changes nothing a version's opening depends on.
    var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

    func admit(_ record: StoredRecord) async throws {
        try await stop.check(record.recordID)
        try await base.admit(record)
    }

    func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await base.erasureSummary(of: record)
    }

    func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}

/// A reader of `BandHousehold`'s vault over a `SwitchingBandKeyring`, whose merger's `admit` `stop` can fail.
struct SwitchingReader {
    let keyring: SwitchingBandKeyring
    let stop: MergerStop
    let store: InMemoryRecordStore
    let engine: BandSyncEngine

    var deviceID: UUID { BandHousehold.deviceIDs[1] }

    static func make(
        _ household: BandHousehold, configure: (inout BandSyncConfiguration) -> Void = { _ in }
    ) async -> SwitchingReader {
        let deviceID = BandHousehold.deviceIDs[1]
        await household.keys.trust(device: deviceID)
        let base = FakeSyncKeyring(deviceID: deviceID, keys: household.keys)
        let keyring = SwitchingBandKeyring(base: base)
        let stop = MergerStop()
        let store = InMemoryRecordStore()
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configure(&configuration)
        let engine = BandSyncEngine(
            vaultID: BandHousehold.vault, deviceID: deviceID, store: store, stateStore: InMemoryBandStateStore(),
            transport: household.base, keyring: keyring,
            merger: StoppingMerger(base: FakeItemMerger(keyring: base), stop: stop), configuration: configuration)
        return SwitchingReader(keyring: keyring, stop: stop, store: store, engine: engine)
    }

    /// Saves an item as this reader's own unpublished write, at `version`.
    func save(_ id: UUID, title: String, version: UInt64) async throws {
        let row = try await keyring.base.sealItem(
            BandHousehold.stampedLogin(id, title: title, version: version, device: deviceID))
        try await store.commit(StoreChange(upserts: [row]))
    }
}

@Suite("Band sync engine: the keyring's answer about the vault")
struct BandKeyringStopTests {
    typealias H = BandHousehold

    /// A household of one writer that has published one item.
    static func written(seed: UInt64) async throws -> (H, UUID) {
        let household = await H.make(1)
        var generator = SeededGenerator(seed: seed)
        let id = UUID.seeded(using: &generator)
        try await household.devices[0].save(Household.login(id, title: "Bank"))
        try await household.devices[0].sync()
        return (household, id)
    }

    /// Review K1-2: the engine asks once, before it lists anything. A vault the keyring does not serve, or cannot yet
    /// say it serves, is left whole: nothing listed, fetched, refused or remembered, and no publish.
    @Test(
        "an answer about the vault before listing stops the pass, and nothing is listed, fetched or remembered",
        arguments: [SyncKeyringError.notPermitted(H.vault), .trustedKeyUnavailable])
    func stopBeforeListing(_ answer: SyncKeyringError) async throws {
        let (household, id) = try await Self.written(seed: 0xA1)
        let reader = await SwitchingReader.make(household)
        await reader.keyring.answerAtStart(answer)
        for _ in 0..<2 {
            let report = try await reader.engine.sync()
            #expect(report.stoppedBy == answer)
            #expect(report.listed == 0 && report.fetched == 0 && report.verified == 0)
            #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty && report.bandsWritten.isEmpty)
        }
        let state = try await reader.engine.currentState()
        #expect(state.accepted.isEmpty && state.refused.isEmpty && state.quarantine.isEmpty && !state.enrolled)
        let readerID = BandHousehold.deviceIDs[1]
        #expect(await household.base.allObjects.keys.allSatisfy { BandLocation(name: $0)?.device != readerID })
        await reader.keyring.answerAtStart(nil)
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == nil && report.applied == 1)
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review K1-2: a vault that becomes one the keyring does not serve between the engine's first question and a
    /// later call (a marker loaded by a concurrent call on the session) ends the pass where it stands. Nothing of the
    /// band in hand is refused, kept aside in the quarantine or remembered, so the next pass reads it again.
    @Test(
        "a vault not served from part-way through a pass defers the band: no refusal, quarantine or memory",
        arguments: [SwitchingBandKeyring.Operation.verify, .open, .digest])
    func stopPartWay(_ operation: SwitchingBandKeyring.Operation) async throws {
        let (household, id) = try await Self.written(seed: 0xA2)
        let reader = await SwitchingReader.make(household)
        await reader.keyring.arm(operation, with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault), "\(operation)")
        #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty, "\(operation)")
        #expect(report.applied == 0 && report.bandsWritten.isEmpty, "\(operation)")
        // Bands before the one in hand were joined and remembered (the empty ones, for the digest: only a band holding
        // a record asks for one); the one in hand was not, and nothing is refused or kept aside.
        let writer = household.devices[0]
        let held = BandLocation(vaultID: H.vault, device: writer.deviceID, index: try await writer.band(of: id)).name
        let state = try await reader.engine.currentState()
        #expect(state.quarantine.isEmpty && state.refused.isEmpty, "\(operation)")
        #expect(state.accepted[held] == nil, "\(operation)")
        if operation != .digest { #expect(state.accepted.isEmpty && report.joined == 0, "\(operation)") }
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) == nil)

        await reader.keyring.arm(nil)
        let again = try await reader.engine.sync()
        #expect(again.stoppedBy == nil && again.applied == 1, "\(operation)")
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review K1-2, conflict copies: a band can hold several copies, each verified before any is opened. The answer
    /// reaching the engine at a later copy, after an earlier one verified, ends the pass before anything of the band is
    /// opened: the copy that verified is not opened, joined or counted, and nothing is refused or kept aside.
    @Test("a vault not served at a band's second copy opens nothing of that band")
    func stopAtALaterCopy() async throws {
        let (household, id) = try await Self.written(seed: 0xA9)
        let writer = household.devices[0]
        let index = try await writer.band(of: id)
        let location = BandLocation(vaultID: H.vault, device: writer.deviceID, index: index)
        let current = try #require(await household.base.allObjects[location.name])
        let counter = try await writer.state().counter + 1
        await household.base.plantCopy(
            location.name, contents: try await writer.signedBand(index: index, counter: counter, records: []))
        let reader = await SwitchingReader.make(household)
        await reader.keyring.armVerify(
            of: location.name, afterPassing: 1, with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty && report.applied == 0)
        #expect(!(await reader.keyring.opened.contains(try BandObject.parse(current).envelope)))
        let state = try await reader.engine.currentState()
        #expect(state.quarantine.isEmpty && state.refused.isEmpty && state.accepted[location.name] == nil)

        await reader.keyring.armVerify(of: nil)
        #expect(try await reader.engine.sync().applied == 1)
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review K1-2, withholding: a pass the answer ends reports what it read before the answer and nothing more. A
    /// band the listing lacks is reported by the next pass that finishes, not by one that stopped.
    @Test("a pass the keyring's answer ends reports no missing or frozen band")
    func stopReportsNoWithholding() async throws {
        let (household, id) = try await Self.written(seed: 0xAA)
        let writer = household.devices[0]
        let reader = await SwitchingReader.make(household)
        try await reader.engine.sync()
        var generator = SeededGenerator(seed: 0xAB)
        let held = try await writer.band(of: id)
        let later = try await H.id(notIn: [held], of: writer, using: &generator)
        try await writer.save(Household.login(later, title: "written later"))
        try await writer.sync()
        let changed = try await writer.band(of: later)
        let gone = try #require((0..<writer.bandCount).first { $0 != held && $0 != changed })
        let deleted = BandLocation(vaultID: H.vault, device: writer.deviceID, index: gone)
        await household.base.delete(deleted.name)

        await reader.keyring.arm(.open, with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.missing.isEmpty && report.frozen.isEmpty)

        await reader.keyring.arm(nil)
        let again = try await reader.engine.sync()
        #expect(again.stoppedBy == nil && again.missing == [deleted])
        #expect(await reader.store.record(RecordKey(recordID: later, kind: .item)) != nil)
    }

    /// Review K1-2, an own band's versions out of reach: what such a band holds that stays out of reach is kept for the
    /// band in the stash once the retry is over. The keyring's answer ending the retry ends that too: nothing is parked
    /// in the stash, and the merger is asked nothing more after the answer.
    @Test("a vault not served while retrying an own band's version parks nothing in the stash")
    func stopInOwnRetry() async throws {
        let household = await H.make(1)
        let w = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xAE)
        try await w.save(Household.login(H.randomID(using: &generator), title: "known"))
        try await w.sync()
        let reader = await SwitchingReader.make(household) { $0.maximumVersionJump = 8 }
        try await reader.engine.sync()
        let high = try #require(await reader.store.records(in: H.vault, kind: .item).map(\.version).max())

        // One own band of the reader's, as a restore over itself could find it: `near` within the jump bound, `stop`
        // brought within it by `near`, and `beyond` out of reach whatever is joined.
        let twin = await household.device(reader.deviceID)
        let index = try await twin.band(of: H.randomID(using: &generator))
        let near = try await H.id(inBand: index, of: twin, using: &generator)
        let stop = try await H.id(inBand: index, of: twin, using: &generator)
        let beyond = try await H.id(inBand: index, of: twin, using: &generator)
        var rows: [BandRecord] = []
        for (id, version) in [(near, high + 6), (stop, high + 12), (beyond, high + 30)] {
            let row = try await twin.keyring.sealItem(
                H.stampedLogin(id, title: "at \(version)", version: version, device: reader.deviceID))
            rows.append(BandRecord(key: row.key, row: row, erasure: nil))
        }
        let counter = try await reader.engine.currentState().counter + 1
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: reader.deviceID, index: index).name,
            contents: try await twin.signedBand(index: index, counter: counter, records: rows))

        await reader.stop.arm([stop], with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.recordsRefused.isEmpty && report.rejected.isEmpty && report.bandsWritten.isEmpty)
        #expect(try await reader.engine.currentState().stash.isEmpty)
        #expect(await reader.store.record(RecordKey(recordID: near, kind: .item)) != nil)
        #expect(await reader.store.record(RecordKey(recordID: stop, kind: .item)) == nil)

        await reader.stop.arm([], with: nil)
        try await reader.engine.sync()
        #expect(await reader.store.record(RecordKey(recordID: stop, kind: .item)) != nil)
    }

    /// Review K3-2: after the retry, each own entry still out of reach is opened (`admit`) before it is parked for the
    /// band. The keyring's answer there, through the merger, ends the pass like every other merger call: before this
    /// fix the parking loop took it for "does not open", left the version unparked, and the publish wrote the own band
    /// again without it (the version was left in the local quarantine only), against "a stop must never lose a
    /// version". Now nothing is parked or written, the planted band stays as it was, and the next sync parks the
    /// version and carries it on in the band.
    @Test("a vault not served while parking an own band's version out of reach writes no band without it")
    func stopWhileParking() async throws {
        let household = await H.make(1)
        let w = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xAE)
        try await w.save(Household.login(H.randomID(using: &generator), title: "known"))
        try await w.sync()
        let reader = await SwitchingReader.make(household) { $0.maximumVersionJump = 8 }
        try await reader.engine.sync()
        let high = try #require(await reader.store.records(in: H.vault, kind: .item).map(\.version).max())

        // One own band of the reader's: `near` within the jump bound, `beyond` and `other` out of reach whatever is
        // joined. Only `beyond`'s admit meets the answer; whichever is parked first, nothing is.
        let twin = await household.device(reader.deviceID)
        let index = try await twin.band(of: H.randomID(using: &generator))
        let near = try await H.id(inBand: index, of: twin, using: &generator)
        let beyond = try await H.id(inBand: index, of: twin, using: &generator)
        let other = try await H.id(inBand: index, of: twin, using: &generator)
        var rows: [BandRecord] = []
        for (id, version) in [(near, high + 6), (beyond, high + 30), (other, high + 31)] {
            let row = try await twin.keyring.sealItem(
                H.stampedLogin(id, title: "at \(version)", version: version, device: reader.deviceID))
            rows.append(BandRecord(key: row.key, row: row, erasure: nil))
        }
        let counter = try await reader.engine.currentState().counter + 1
        let location = BandLocation(vaultID: H.vault, device: reader.deviceID, index: index)
        let planted = try await twin.signedBand(index: index, counter: counter, records: rows)
        await household.base.tamper(location.name, contents: planted)
        /// Whether the band on the transport carries `beyond` and `other`, and its counter.
        func onTransport() async throws -> (carries: Bool, counter: UInt64) {
            let bytes = try #require(await household.base.allObjects[location.name])
            let object = try BandObject.parse(bytes)
            let header = try EnvelopeHeader.parse(object.envelope, expecting: .syncBand).header
            let context = location.envelopeContext(
                keyID: header.keyID, bandCount: object.bandCount, counter: object.counter)
            let payload = try BandPayload.parse(
                try await reader.keyring.base.openBand(object.envelope, context: context), allowedKinds: [.item])
            let carried = Set(payload.records.map(\.key.recordID) + payload.passedOverRecords.map(\.recordID))
            return (carried.isSuperset(of: [beyond, other]), object.counter)
        }

        await reader.stop.arm([beyond], with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.bandsWritten.isEmpty)
        let refused = report.recordsRefused.map(\.reason)
        #expect(refused.count == 2, "reported, as before the answer")
        #expect(refused.contains(.versionOutOfReach(beyond)) && refused.contains(.versionOutOfReach(other)))
        #expect(try await reader.engine.currentState().stash.isEmpty, "nothing parked")
        #expect(await household.base.allObjects[location.name] == planted, "the band is as it was")

        await reader.stop.arm([], with: nil)
        let again = try await reader.engine.sync()
        #expect(again.stoppedBy == nil && again.bandsWritten.contains(index))
        let stashed = Set(try await reader.engine.currentState().stash.keys.map(\.recordID))
        #expect(stashed.isSuperset(of: [beyond, other]))
        let written = try await onTransport()
        #expect(written.carries && written.counter > counter, "the band is written again, carrying the version")
        #expect(await reader.store.record(RecordKey(recordID: near, kind: .item)) != nil)
    }

    /// One own band of `reader`'s, planted at `index` as a restore over itself could leave it (`stopWhileParking`'s
    /// set-up): `near` within the jump bound (8 in these readers), `beyond` and `other` out of reach whatever is
    /// joined, at a counter above the reader's.
    struct PlantedOwnBand {
        let location: BandLocation
        let bytes: [UInt8]
        let counter: UInt64
        let near: UUID
        let beyond: UUID
        let other: UUID
    }

    static func plantOutOfReach(
        _ household: H, reader: SwitchingReader, index: Int, using generator: inout SeededGenerator
    ) async throws -> PlantedOwnBand {
        let high = try #require(await reader.store.records(in: H.vault, kind: .item).map(\.version).max())
        let twin = await household.device(reader.deviceID)
        let near = try await H.id(inBand: index, of: twin, using: &generator)
        let beyond = try await H.id(inBand: index, of: twin, using: &generator)
        let other = try await H.id(inBand: index, of: twin, using: &generator)
        var rows: [BandRecord] = []
        for (id, version) in [(near, high + 6), (beyond, high + 30), (other, high + 31)] {
            let row = try await twin.keyring.sealItem(
                H.stampedLogin(id, title: "at \(version)", version: version, device: reader.deviceID))
            rows.append(BandRecord(key: row.key, row: row, erasure: nil))
        }
        let counter = try await reader.engine.currentState().counter + 1
        let location = BandLocation(vaultID: H.vault, device: reader.deviceID, index: index)
        let bytes = try await twin.signedBand(index: index, counter: counter, records: rows)
        await household.base.tamper(location.name, contents: bytes)
        return PlantedOwnBand(
            location: location, bytes: bytes, counter: counter, near: near, beyond: beyond, other: other)
    }

    /// A household of one writer that has published one item, and a reader (jump bound 8) that has read it.
    static func readerOfOne(
        seed: UInt64, configure: (inout BandSyncConfiguration) -> Void = { _ in }
    ) async throws -> (H, SwitchingReader, SeededGenerator) {
        let household = await H.make(1)
        try await household.settle()
        var generator = SeededGenerator(seed: seed)
        try await household.devices[0].save(Household.login(H.randomID(using: &generator), title: "known"))
        try await household.devices[0].sync()
        let reader = await SwitchingReader.make(household) {
            $0.maximumVersionJump = 8
            configure(&$0)
        }
        try await reader.engine.sync()
        return (household, reader, generator)
    }

    /// Review K5-2 (PoC `parkingLockNotReported`; M-R3, §7.11 "Beside a lock"): a lock met parking an own band's
    /// version out of reach is reported and ends the pass: no further entry is admitted or parked. The threat is the
    /// vault locking (here the merger's `admit` of `beyond` answering `locked`) part-way through the parking: before
    /// the fix a bare pull reported nothing (`locked == false`) and parked `other` after the lock, and a `sync()` went
    /// on to publish and reported the band as not joined instead of `locked`. Nothing was lost then either: what is not
    /// parked is in the quarantine, and the band is fetched again.
    @Test("a lock while parking an own band's version out of reach is reported, and nothing more is parked or written")
    func lockWhileParking() async throws {
        let (household, reader, seeded) = try await Self.readerOfOne(seed: 0xAF)
        var generator = seeded
        let index = try await household.device(reader.deviceID).band(of: H.randomID(using: &generator))
        let planted = try await Self.plantOutOfReach(household, reader: reader, index: index, using: &generator)
        await reader.stop.arm([planted.beyond], with: SyncKeyringError.locked)

        let pulled = try await reader.engine.pull()
        #expect(pulled.locked && pulled.stoppedBy == nil)
        // The band the lock left unwritten is named (review K6-4, `parkingLockUnnamed`).
        #expect(pulled.deferred.contains(planted.location.name))
        #expect(try await reader.engine.currentState().stash.isEmpty, "nothing parked after the lock")
        let synced = try await reader.engine.sync()
        #expect(synced.locked && synced.stoppedBy == nil)
        #expect(synced.deferred.contains(planted.location.name))
        #expect(synced.ownBandsNotJoined.isEmpty && synced.bandsWritten.isEmpty)
        #expect(try await reader.engine.currentState().stash.isEmpty)
        #expect(await household.base.allObjects[planted.location.name] == planted.bytes, "the band is as it was")

        await reader.stop.arm([], with: nil)
        let again = try await reader.engine.sync()
        #expect(!again.locked && again.bandsWritten.contains(index))
        let stashed = Set(try await reader.engine.currentState().stash.keys.map(\.recordID))
        #expect(stashed.isSuperset(of: [planted.beyond, planted.other]))
    }

    /// Review K5-2, a publish of two dirty own bands: the lock met in the first band's parking loop ends the publish.
    /// Before the fix the first band was reported not joined, the second was fetched (`fetched == 2`) and written after
    /// the vault had locked, and `other` was admitted and parked after the lock.
    @Test("a lock while parking in the first of two own bands ends the publish: the second is not fetched or written")
    func lockWhileParkingEndsThePublish() async throws {
        let (household, reader, seeded) = try await Self.readerOfOne(seed: 0xB0)
        var generator = seeded
        let twin = await household.device(reader.deviceID)
        let ids = try await H.idsInDistinctBands(2, of: twin, seed: 0xB1)
        let bands = [try await twin.band(of: ids[0]), try await twin.band(of: ids[1])].sorted()
        let planted = try await Self.plantOutOfReach(household, reader: reader, index: bands[0], using: &generator)
        for id in ids { try await reader.save(id, title: "the reader's own", version: 1) }
        await reader.stop.arm([planted.beyond], with: SyncKeyringError.locked)
        let objects = await household.base.allObjects

        let report = try await reader.engine.publish()
        #expect(report.locked && report.stoppedBy == nil)
        #expect(report.deferred.contains(planted.location.name), "review K6-4, `parkingLockUnnamed`")
        #expect(report.fetched == 1, "the second band is not fetched")
        #expect(report.bandsWritten.isEmpty && report.ownBandsNotJoined.isEmpty)
        #expect(await household.base.allObjects == objects)
        #expect(try await reader.engine.currentState().stash.isEmpty, "nothing admitted after the lock")

        await reader.stop.arm([], with: nil)
        let again = try await reader.engine.publish()
        #expect(!again.locked && again.bandsWritten.sorted() == bands)
        let stashed = Set(try await reader.engine.currentState().stash.keys.map(\.recordID))
        #expect(stashed.isSuperset(of: [planted.beyond, planted.other]))
    }

    /// Review K5-2, the verify loop and the parking loop's entry: a lock met at a later band's `verifyBand` (the port
    /// allows it, though production verifies locked) is reported and ends the pull there, and the own band read before
    /// it has none of its versions out of reach admitted or parked after the lock. Before the fix the verify loop only
    /// deferred the band, the pull fetched every later band, and the parking loop asked the merger for each own entry.
    @Test("a lock at a later band's verify ends the pull, and parks nothing of an own band read before it")
    func lockAtALaterVerify() async throws {
        let (household, reader, seeded) = try await Self.readerOfOne(seed: 0xB2)
        var generator = seeded
        // A third device, whose bands come after the reader's in name order; its first sync writes all of them.
        let late = await household.device(H.deviceIDs[2])
        try await late.save(Household.login(H.randomID(using: &generator), title: "C's"))
        try await late.sync()
        let index = try await household.device(reader.deviceID).band(of: H.randomID(using: &generator))
        let planted = try await Self.plantOutOfReach(household, reader: reader, index: index, using: &generator)
        let lateFirst = BandLocation(vaultID: H.vault, device: H.deviceIDs[2], index: 0)
        #expect(planted.location.name < lateFirst.name)
        await reader.keyring.armVerify(of: lateFirst.name, with: SyncKeyringError.locked)

        let report = try await reader.engine.pull()
        #expect(report.locked && report.stoppedBy == nil)
        #expect(report.fetched == 2, "the own band and the late device's first, and no more")
        #expect(await reader.store.record(RecordKey(recordID: planted.near, kind: .item)) != nil)
        #expect(try await reader.engine.currentState().stash.isEmpty, "nothing admitted after the lock")

        await reader.keyring.armVerify(of: nil)
        let again = try await reader.engine.pull()
        #expect(!again.locked)
        let stashed = Set(try await reader.engine.currentState().stash.keys.map(\.recordID))
        #expect(stashed.isSuperset(of: [planted.beyond, planted.other]))
    }

    /// Review K1-2, the stash: what a pass joins first is what earlier passes kept aside for a later version (here
    /// `scanStatus` entries an earlier version passed over, joined after an upgrade). The keyring's answer reaching the
    /// engine there, through the merger, ends the pass before anything is fetched: nothing of the join is committed,
    /// the entries stay in the stash, nothing is refused or kept aside, and the next sync joins them.
    @Test("a vault not served while joining what the stash kept commits nothing, and the entries stay in the stash")
    func stopInStashJoin() async throws {
        var (household, a, generator) = try await H.passingReader(seed: 0xA4)
        let m = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        let index = try await m.band(of: x)
        let y = try await H.id(inBand: index, of: m, using: &generator)
        try await household.writeStatusBand(
            [try await H.status([1], x, version: 1, by: m), try await H.status([2], y, version: 1, by: m)], by: m,
            counter: 1)
        #expect(try await a.engine.sync().passedOver == 2)
        // Something new to fetch, so that a pass that went on after the stash would show it.
        let z = try await H.id(notIn: [index], of: m, using: &generator)
        try await m.save(Household.login(z, title: "written later"))
        try await m.sync()

        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1...1
        let stop = MergerStop()
        let upgraded = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore, transport: household.base,
            keyring: a.keyring, merger: StoppingMerger(base: StatusJoinMerger(keyring: a.keyring), stop: stop),
            configuration: BandSyncConfiguration(schemaVersions: schemas, bandCount: a.bandCount))
        // The stash is joined in record order: the first entry joins, and the second meets the answer.
        let later = x.uuidString < y.uuidString ? y : x
        await stop.arm([later], with: SyncKeyringError.notPermitted(H.vault))
        let report = try await upgraded.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.fetched == 0 && report.applied == 0 && report.bandsWritten.isEmpty)
        #expect(report.recordsRefused.isEmpty && report.rejected.isEmpty)
        let state = try await upgraded.currentState()
        #expect(H.stashed(x, kind: .scanStatus, from: m.deviceID, in: state) == [1])
        #expect(H.stashed(y, kind: .scanStatus, from: m.deviceID, in: state) == [1])
        #expect(state.quarantine.isEmpty)
        #expect(await a.store.record(H.statusKey(x)) == nil)
        #expect(await a.store.record(H.statusKey(y)) == nil)

        await stop.arm([], with: nil)
        let again = try await upgraded.sync()
        #expect(again.stoppedBy == nil && again.fetched > 0)
        #expect(await a.store.record(H.statusKey(x)) != nil)
        #expect(await a.store.record(H.statusKey(y)) != nil)
        #expect(await a.store.record(RecordKey(recordID: z, kind: .item)) != nil)
    }

    /// Review K1-2, a version out of reach (U5): kept aside at first, then tried again once the pass has raised the
    /// high water. The keyring's answer reaching the engine at that retry ends the pass: the retry commits nothing and
    /// refuses nothing, and the next sync joins the version.
    @Test("a vault not served while retrying a version out of reach: the retry commits and refuses nothing")
    func stopInRetry() async throws {
        let household = await H.make(1)
        let w = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xA5)
        let known = H.randomID(using: &generator)
        try await w.save(Household.login(known, title: "known"))
        try await w.sync()
        let reader = await SwitchingReader.make(household) { $0.maximumVersionJump = 8 }
        try await reader.engine.sync()
        let high = try #require(await reader.store.records(in: H.vault, kind: .item).map(\.version).max())

        // One band of W's: `far` beyond the jump bound, `near` within it; joining `near` brings `far` within reach.
        let index = try await w.band(of: try await H.id(notIn: [try await w.band(of: known)], of: w, using: &generator))
        let far = try await H.id(inBand: index, of: w, using: &generator)
        let near = try await H.id(inBand: index, of: w, using: &generator)
        var rows: [BandRecord] = []
        for (id, version) in [(far, high + 12), (near, high + 6)] {
            let row = try await w.keyring.sealItem(
                H.stampedLogin(id, title: "at \(version)", version: version, device: w.deviceID))
            rows.append(BandRecord(key: row.key, row: row, erasure: nil))
        }
        let counter = try await w.state().counter + 1
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: w.deviceID, index: index).name,
            contents: try await w.signedBand(index: index, counter: counter, records: rows))

        await reader.stop.arm([far], with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.recordsRefused.isEmpty && report.rejected.isEmpty && report.bandsWritten.isEmpty)
        #expect(await reader.store.record(RecordKey(recordID: near, kind: .item)) != nil)
        #expect(await reader.store.record(RecordKey(recordID: far, kind: .item)) == nil)

        await reader.stop.arm([], with: nil)
        try await reader.engine.sync()
        #expect(await reader.store.record(RecordKey(recordID: far, kind: .item)) != nil)
    }

    /// Review K3-4: a version out of reach in an earlier band waits for the retry, which runs once the rest of the
    /// pull is joined. A later band meeting the keyring's answer ends the pass before that retry: nothing more is
    /// joined after the answer, so the earlier band's out-of-reach version stays unjoined. Two guards keep this (the
    /// return before the retry and the retry's own `stoppedBy` guard), each redundant with the other; without both, the
    /// retry joined and committed the version after the stop.
    @Test("a later band's stop leaves an earlier band's out-of-reach version unjoined until the next sync")
    func noRetryAfterStop() async throws {
        let household = await H.make(1)
        let w = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xB5)
        let known = H.randomID(using: &generator)
        try await w.save(Household.login(known, title: "known"))
        try await w.sync()
        let reader = await SwitchingReader.make(household) { $0.maximumVersionJump = 8 }
        try await reader.engine.sync()
        let high = try #require(await reader.store.records(in: H.vault, kind: .item).map(\.version).max())

        // Bands are read in name order: an earlier band holding `far` and `near`, and a later band W writes again.
        let knownBand = try await w.band(of: known)
        let name = { (i: Int) in BandLocation(vaultID: H.vault, device: w.deviceID, index: i).name }
        let candidates = (0..<w.bandCount).filter { $0 != knownBand }.sorted { name($0) < name($1) }
        let (first, last) = (candidates[0], candidates[candidates.count - 1])
        let later = try await H.id(inBand: last, of: w, using: &generator)
        try await w.save(Household.login(later, title: "later"))
        try await w.sync()
        // `far` is beyond the jump bound until `near` is joined.
        let far = try await H.id(inBand: first, of: w, using: &generator)
        let near = try await H.id(inBand: first, of: w, using: &generator)
        var rows: [BandRecord] = []
        for (id, version) in [(far, high + 12), (near, high + 6)] {
            let row = try await w.keyring.sealItem(
                H.stampedLogin(id, title: "at \(version)", version: version, device: w.deviceID))
            rows.append(BandRecord(key: row.key, row: row, erasure: nil))
        }
        let counter = try await w.state().counter + 1
        await household.base.tamper(
            name(first), contents: try await w.signedBand(index: first, counter: counter, records: rows))

        await reader.keyring.armVerify(of: name(last), with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(await reader.store.record(RecordKey(recordID: near, kind: .item)) != nil)
        #expect(await reader.store.record(RecordKey(recordID: far, kind: .item)) == nil, "no retry after the answer")
        #expect(await reader.store.record(RecordKey(recordID: later, kind: .item)) == nil)

        await reader.keyring.armVerify(of: nil)
        let again = try await reader.engine.sync()
        #expect(again.stoppedBy == nil)
        #expect(await reader.store.record(RecordKey(recordID: far, kind: .item)) != nil)
        #expect(await reader.store.record(RecordKey(recordID: later, kind: .item)) != nil)
    }

    /// Review K1-2, passed-over entries: a reader of the earlier version checks each entry it passes over (its band,
    /// through the keyring's digest). The keyring's answer there ends the pass: nothing is kept for the carrier,
    /// nothing is refused, and the band is not remembered, so the next sync reads it again.
    @Test("a vault not served while checking a passed-over entry keeps, refuses and remembers nothing")
    func stopInPassedOver() async throws {
        let household = await H.make(1)
        try await household.settle()
        var generator = SeededGenerator(seed: 0xA6)
        let m = await household.device(H.randomID(using: &generator))
        let x = H.randomID(using: &generator)
        let location = try await household.writeStatusBand(
            [try await H.status([1], x, version: 1, by: m)], by: m, counter: 1)
        let reader = await SwitchingReader.make(household)
        await reader.keyring.arm(.digest, with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.recordsRefused.isEmpty && report.rejected.isEmpty)
        let state = try await reader.engine.currentState()
        #expect(state.stash.isEmpty && state.quarantine.isEmpty && state.accepted[location.name] == nil)

        await reader.keyring.arm(nil)
        try await reader.engine.sync()
        let after = try await reader.engine.currentState()
        #expect(H.stashed(x, kind: .scanStatus, from: m.deviceID, in: after) == [1])
        #expect(after.accepted[location.name] != nil)
    }

    /// Review K1-2, publishing: the keyring's answer before the publish lists anything, while it joins the device's
    /// own band again, or when it seals the new band, writes nothing; the report says so and the sync does not throw.
    @Test(
        "a vault not served while publishing writes nothing, and the report says so",
        arguments: [nil, SwitchingBandKeyring.Operation.verify, .seal])
    func stopWhilePublishing(_ operation: SwitchingBandKeyring.Operation?) async throws {
        let (household, _) = try await Self.written(seed: 0xA7)
        let reader = await SwitchingReader.make(household)
        try await reader.engine.sync()
        var generator = SeededGenerator(seed: 0xA8)
        try await reader.save(H.randomID(using: &generator), title: "the reader's own", version: 1)
        if let operation {
            await reader.keyring.arm(operation, with: SyncKeyringError.notPermitted(H.vault))
        } else {
            await reader.keyring.answerAtStart(SyncKeyringError.notPermitted(H.vault))
        }
        let before = try await reader.engine.currentState()
        let report = try await reader.engine.publish()
        #expect(report.stoppedBy == .notPermitted(H.vault), "\(String(describing: operation))")
        #expect(report.bandsWritten.isEmpty, "\(String(describing: operation))")
        // Review K3-6: a stop at the seal leaves the counter it reserved used, as `locked` there does; no band names
        // it, so no reader's high water or floor moves. Every other stop reserves none.
        let after = try await reader.engine.currentState()
        #expect(after.counter == before.counter + (operation == .seal ? 1 : 0), "\(String(describing: operation))")
        #expect(after.ownCounters == before.ownCounters && after.ownTokens == before.ownTokens)

        await reader.keyring.arm(nil)
        await reader.keyring.answerAtStart(nil)
        #expect(try await reader.engine.publish().bandsWritten.count == 1)
    }

    /// Review K1-2, publishing several bands: the answer reaching the engine while it joins one dirty own band's copies
    /// again ends the publish there. A later dirty band is not written either, even where the keyring would answer for
    /// it: nothing is written after the answer.
    @Test("a vault not served while joining one own band again writes no later band")
    func stopWhilePublishingSeveral() async throws {
        let (household, _) = try await Self.written(seed: 0xAC)
        let reader = await SwitchingReader.make(household)
        try await reader.engine.sync()
        let twin = await household.device(reader.deviceID)
        let ids = try await H.idsInDistinctBands(2, of: twin, seed: 0xAD)
        for (offset, id) in ids.enumerated() {
            try await reader.save(id, title: "the reader's own \(offset)", version: 1)
        }
        let first = min(try await twin.band(of: ids[0]), try await twin.band(of: ids[1]))
        let location = BandLocation(vaultID: H.vault, device: reader.deviceID, index: first)
        await reader.keyring.armVerify(of: location.name, with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.publish()
        #expect(report.stoppedBy == .notPermitted(H.vault))
        #expect(report.bandsWritten.isEmpty)

        await reader.keyring.armVerify(of: nil)
        #expect(try await reader.engine.publish().bandsWritten.count == 2)
    }

    /// Review K1-2: an error of a type the port does not name is the keyring's failure, never the bytes'. It is
    /// reported as `.keyring(.other)`, not as a malformed band, ends the pass, and keeps nothing aside.
    @Test("an unknown keyring error is keyring(.other), not intrinsic, and keeps no record aside")
    func unknownKeyringError() async throws {
        #expect(BandSyncEngine.reason(ForeignKeyringFailure()) == .keyring(.other))
        #expect(!BandSyncEngine.isIntrinsic(ForeignKeyringFailure()))
        #expect(BandSyncEngine.endsPass(ForeignKeyringFailure()))
        #expect(!BandSyncEngine.endsPass(SyncKeyringError.locked))
        #expect(!BandSyncEngine.endsPass(RecordStoreError.versionConflict(recordID: H.vault)))

        let (household, id) = try await Self.written(seed: 0xA3)
        let reader = await SwitchingReader.make(household)
        await reader.keyring.arm(.digest, with: ForeignKeyringFailure())
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .other)
        #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty && report.applied == 0)
        #expect(try await reader.engine.currentState().quarantine.isEmpty)
        await reader.keyring.arm(nil)
        #expect(try await reader.engine.sync().applied == 1)
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review K3-3: a local storage failure reaching the engine through a keyring or merger call (a production keyring
    /// reads the record store) is the store's, not the keyring's answer about the vault. It ends the sync as a thrown
    /// error, as the log engine's `StorageFailure` does, wherever it arrives: never a `keyring(.other)` stop, a band
    /// refused, nor a record kept aside as one that does not open. Before the fix it was each of those, by call site.
    @Test(
        "a local storage failure in a keyring or merger call is thrown, never a stop, a refusal or a record kept aside",
        arguments: [SwitchingBandKeyring.Operation.verify, .open, .digest, nil])
    func storageFailureIsFatal(_ operation: SwitchingBandKeyring.Operation?) async throws {
        #expect(BandSyncEngine.isFatal(LocalStoreFailure()))
        #expect(!BandSyncEngine.endsPass(LocalStoreFailure()))
        #expect(!BandSyncEngine.stopsBeforeListing(LocalStoreFailure()))
        let (household, id) = try await Self.written(seed: 0xB1)
        let reader = await SwitchingReader.make(household)
        if let operation {
            await reader.keyring.arm(operation, with: LocalStoreFailure())
        } else {
            await reader.stop.arm([id], with: LocalStoreFailure())
        }
        await #expect(throws: LocalStoreFailure(), "\(String(describing: operation))") {
            try await reader.engine.sync()
        }
        let state = try await reader.engine.currentState()
        #expect(state.quarantine.isEmpty && state.refused.isEmpty, "\(String(describing: operation))")

        await reader.keyring.arm(nil)
        await reader.stop.arm([], with: nil)
        let again = try await reader.engine.sync()
        #expect(again.stoppedBy == nil && again.applied == 1, "\(String(describing: operation))")
    }

    /// Review K3-3, publishing: an error of a type the port does not name ends a publish as it ends a pull, reported as
    /// `stoppedBy == .other` with nothing written, rather than thrown (§7.11). A local storage failure is not the
    /// keyring's, and is thrown. Only what a keyring call threw is a stop (review K4-2): `endsPass` is asked only where
    /// a keyring call is what can have thrown, so it holds a transport's error met there for the keyring's failure too
    /// (review K4-3, `BandStopSourceTests`), while the transport's own errors keep their handling where it is called.
    @Test("an unknown keyring error while publishing ends the publish with a report; a storage failure is thrown")
    func unknownErrorWhilePublishing() async throws {
        let (household, _) = try await Self.written(seed: 0xB2)
        let reader = await SwitchingReader.make(household)
        try await reader.engine.sync()
        var generator = SeededGenerator(seed: 0xB3)
        try await reader.save(H.randomID(using: &generator), title: "the reader's own", version: 1)

        await reader.keyring.arm(.seal, with: ForeignKeyringFailure())
        let report = try await reader.engine.publish()
        #expect(report.stoppedBy == .other && report.bandsWritten.isEmpty)
        await reader.keyring.arm(.seal, with: LocalStoreFailure())
        await #expect(throws: LocalStoreFailure()) { try await reader.engine.publish() }

        await reader.keyring.arm(nil)
        #expect(try await reader.engine.publish().bandsWritten.count == 1)
    }
    /// Where the engine asks for the vault's current key (review K6-6).
    enum KeyQuestion: String, CaseIterable, Sendable {
        /// A pull's first question, before anything is listed.
        case first
        /// A pull's question again, at the start of a join (`askCurrentKey`).
        case partWay
        /// A publish's first question.
        case publish
    }

    /// Review K6-6. Threat: none; a keyring outside its port's contract that answers the question for the vault's
    /// current key with an answer the port does not give to it (`authenticationFailed`: no bytes are in hand to fail),
    /// first or only once a pull has begun. The three places the question is asked had three rules for one answer: the
    /// pull's first question and the publish's threw it out of the sync, and the pull's later question read it as "no
    /// key yet" and fetched and joined on, placing nothing. It is now the keyring's failure wherever it is asked
    /// (`aboutTheCurrentKey`), a stop reported as `.other`, with nothing listed (first), fetched (part-way) or written
    /// (publish), and the next sync completes.
    @Test(
        "an answer the port does not give about the current key stops the pass, wherever the key is asked",
        arguments: KeyQuestion.allCases)
    func unexpectedCurrentKeyAnswerStops(_ question: KeyQuestion) async throws {
        let (household, id) = try await Self.written(seed: 0xB4)
        let reader = await SwitchingReader.make(household)
        let label = question.rawValue
        switch question {
        case .first:
            await reader.keyring.answerAtStart(SyncKeyringError.authenticationFailed)
            let report = try await reader.engine.sync()
            #expect(report.stoppedBy == .other && !report.locked, "\(label)")
            #expect(report.listed == 0 && report.fetched == 0, "\(label)")
        case .partWay:
            await reader.keyring.answerAtStart(SyncKeyringError.authenticationFailed, afterPassing: 1)
            let report = try await reader.engine.sync()
            #expect(report.stoppedBy == .other && !report.locked, "\(label)")
            #expect(report.listed > 0 && report.fetched == 0 && report.applied == 0, "\(label)")
        case .publish:
            try await reader.engine.sync()
            var generator = SeededGenerator(seed: 0xB5)
            try await reader.save(H.randomID(using: &generator), title: "the reader's own", version: 1)
            let objects = await household.base.allObjects
            await reader.keyring.answerAtStart(SyncKeyringError.authenticationFailed)
            let report = try await reader.engine.publish()
            #expect(report.stoppedBy == .other && !report.locked && report.bandsWritten.isEmpty, "\(label)")
            #expect(await household.base.allObjects == objects, "\(label)")
        }
        let state = try await reader.engine.currentState()
        #expect(state.quarantine.isEmpty && state.refused.isEmpty, "\(label)")

        await reader.keyring.answerAtStart(nil)
        let again = try await reader.engine.sync()
        #expect(again.stoppedBy == nil && !again.locked, "\(label)")
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil, "\(label)")
        if question == .publish { #expect(!again.bandsWritten.isEmpty, "\(label)") }
    }
}

/// A band merger with a fixed admission epoch, over the item merger: what a routed kind's codec version would answer.
private struct EpochMerger: BandRecordMerger {
    let base: FakeItemMerger
    let epoch: [UInt8]

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    var admissionEpoch: [UInt8] { epoch }

    func admit(_ record: StoredRecord) async throws {
        try await base.admit(record)
    }

    func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await base.erasureSummary(of: record)
    }

    func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}

/// A merger the log can use and bands cannot: no `admit`, so an empty admission epoch.
private struct LogOnlyMerger: RecordMerger {
    let base: FakeItemMerger
    var admissionEpoch: [UInt8] { [] }

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await base.erasureSummary(of: record)
    }

    func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}

@Suite("Kind-routing merger: the admission epoch")
struct KindRoutingAdmissionEpochTests {
    /// The merge of PR #24's round 21 (review finding R20-1): every merger answers what its admissions depend on, the
    /// routing one included, so that once phase 2 routes bands through it a routed codec's upgrade still reads again
    /// the bands refused for not opening. Its epoch moves with any routed merger's, says which kind each part is
    /// for, and is prefix-free: moving bytes from one kind's epoch to the next kind's changes it.
    @Test("a kind-routing merger's epoch moves with each routed merger's and keeps their boundaries")
    func epochFollowsTheRoutedMergers() async {
        let keys = FakeAccountKeys()
        let item = FakeItemMerger(keyring: FakeSyncKeyring(deviceID: UUID(), keys: keys))
        func routing(_ itemEpoch: [UInt8], _ scanEpoch: [UInt8]) -> KindRoutingMerger {
            KindRoutingMerger([
                .item: EpochMerger(base: item, epoch: itemEpoch),
                .scanStatus: EpochMerger(base: item, epoch: scanEpoch),
            ])
        }
        let (first, second) = (EnvelopeKind.item.rawValue, EnvelopeKind.scanStatus.rawValue)
        func epochOf(_ item: [UInt8]) -> [UInt8] { [first, 0, 0, 0, UInt8(item.count)] + item }
        #expect(first < second)
        #expect(
            await routing([0x01], [0x02, 0x03]).admissionEpoch
                == [first, 0, 0, 0, 1, 0x01, second, 0, 0, 0, 2, 0x02, 0x03])
        let epochs = [
            await routing([0x01], [0x02]).admissionEpoch,
            await routing([0x01], [0x03]).admissionEpoch,
            await routing([0x02], [0x02]).admissionEpoch,
            await routing([0x01, 0x02], []).admissionEpoch,
            await routing([0x01], [0x02, 0x00]).admissionEpoch,
        ]
        #expect(Set(epochs).count == epochs.count)
        #expect(await routing([0x01], [0x02]).admissionEpoch == epochs[0], "the same mergers, the same epoch")
        // The item merger routed as it is gives its sealer's epoch, the item codec's admission (review of PR #24,
        // finding M1), after its four-byte length; a merger with no admission (a log-only one) adds its kind and a
        // zero length.
        let itemEpoch = await item.admissionEpoch
        let length = UInt32(itemEpoch.count)
        let prefix = (0..<4).map { UInt8(truncatingIfNeeded: length >> (24 - 8 * $0)) }
        #expect(itemEpoch.count > 8, "the codec's admission, not a one-byte constant")
        #expect(await KindRoutingMerger([.item: item]).admissionEpoch == [first] + prefix + itemEpoch)
        #expect(await KindRoutingMerger([.item: LogOnlyMerger(base: item)]).admissionEpoch == [first, 0, 0, 0, 0])
        // The port's answer, not a cast's: a merger that is no `BandRecordMerger` and has something to say is heard.
        let nested = await KindRoutingMerger([.item: routing([0x01], [])]).admissionEpoch
        #expect(nested == [first, 0, 0, 0, 11] + epochOf([0x01]) + [second, 0, 0, 0, 0])
    }
}

@Suite("Band sync engine: the refusal epoch's layout")
struct BandRefusalEpochLayoutTests {
    /// Merge gate r1 on PR #25, finding 3. The port lets a keyring's verification epoch have any length (the fakes'
    /// do), and the engine used to write it first with nothing to say where it ended, so a move in it could be
    /// cancelled by a move in the engine's inputs or the merger's admission: two different (keyring epoch, inputs)
    /// pairs gave the same refusal epoch, and a band remembered refused under one stayed unread under the other. With
    /// the keyring's epoch preceded by its length, each split of the same bytes gives its own epoch.
    @Test("two splits of the same bytes between the keyring's epoch and the rest give different refusal epochs")
    func keyringEpochIsLengthPrefixed() {
        // keyring ‖ 0xFE ‖ inputs is `1 FE FE 5` both ways.
        let first = BandSyncEngine.refusalEpoch(keyring: [1], inputs: [0xFE, 5], admission: [7])
        let second = BandSyncEngine.refusalEpoch(keyring: [1, 0xFE], inputs: [5], admission: [7])
        // Both sides typed: with only the right side cast, Swift 6.1 (Xcode 16.4, no longer supported) failed this
        // check while printing equal values for both sides.
        let firstBytes: [UInt8] = [1] + [0xFE] + [0xFE, 5]
        let secondBytes: [UInt8] = [1, 0xFE] + [0xFE] + [5]
        #expect(firstBytes == secondBytes)
        #expect(first != second)
        // keyring ‖ 0xFE ‖ inputs ‖ 0xFC ‖ admission is `1 FE 3 4 FC FE 3 4 FC` both ways.
        let inputs: [UInt8] = [3, 4]
        let third = BandSyncEngine.refusalEpoch(keyring: [1], inputs: inputs, admission: [0xFE] + inputs + [0xFC])
        let fourth = BandSyncEngine.refusalEpoch(keyring: [1, 0xFE] + inputs + [0xFC], inputs: inputs, admission: [])
        #expect(third != fourth)
        // The layout: the keyring's length as eight little-endian bytes, its epoch, 0xFE, the inputs, 0xFC, the
        // admission; the same parts, the same epoch.
        #expect(
            BandSyncEngine.refusalEpoch(keyring: [9, 9], inputs: [1], admission: [2])
                == [2, 0, 0, 0, 0, 0, 0, 0, 9, 9, 0xFE, 1, 0xFC, 2])
        #expect(first == BandSyncEngine.refusalEpoch(keyring: [1], inputs: [0xFE, 5], admission: [7]))
    }
}
