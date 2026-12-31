import Foundation
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync

/// The band keyring over the fakes' keyed checksum (docs/adr/0011-state-based-sync.md, "Prototype plan"): not
/// cryptography, so that the band engine runs under `swift test` on Linux. The band digest is `FakeMAC` under a key
/// derived from the vault key, the vault and the key ID, standing in for the ADR's HMAC-SHA256 under an HKDF-derived
/// band key; phase 2's production keyring is pinned against Python `hmac` vectors, not against this.
extension FakeSyncKeyring: BandKeyring {
    static let bandDigestLabel = Array("WW-sync-band-v1".utf8)
    static let bandSignatureLabel = Array("WW-sync-band-signature".utf8)

    public func currentKeyID(vaultID: UUID) async throws -> UUID {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard let (keyID, _) = await keys.current(vaultID: vaultID) else { throw SyncKeyringError.unknownKey(vaultID) }
        return keyID
    }

    public func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard let key = await keys.key(vaultID: vaultID, keyID: keyID) else { throw SyncKeyringError.unknownKey(keyID) }
        let bandKey = FakeMAC.tag(
            key: key, message: Self.bandDigestLabel + vaultID.byteArray + keyID.byteArray, length: 32)
        return FakeMAC.tag(key: bandKey, message: recordID.byteArray, length: 8).reduce(0) { $0 << 8 | UInt64($1) }
    }

    public func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard let key = await keys.key(vaultID: context.vaultID, keyID: context.keyID) else {
            throw SyncKeyringError.unknownKey(context.keyID)
        }
        return try FakeCipher.seal(payload, context: context, key: key, nonce: await keys.nonce())
    }

    public func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await open(envelope, context: context)
    }

    public func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard author == deviceID, let secret = await keys.secret(device: deviceID) else {
            throw SyncKeyringError.untrustedAuthor(author)
        }
        return FakeMAC.tag(key: secret, message: Self.bandSignatureLabel + message, length: 64)
    }

    public func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        guard let secret = await keys.secret(device: author) else { throw SyncKeyringError.untrustedAuthor(author) }
        guard FakeMAC.tag(key: secret, message: Self.bandSignatureLabel + message, length: 64) == signature else {
            throw SyncKeyringError.authenticationFailed
        }
    }

    /// The devices whose signatures verify now: the registry's devices, registered and not revoked.
    public func trustedAuthors(vaultID: UUID) async -> Set<UUID> {
        await keys.trustedDevices()
    }

    /// The trusted devices, the retired ones and the vault's key IDs, each sorted: what a band is checked against.
    public func verificationEpoch(vaultID: UUID) async -> [UInt8] {
        func bytes(_ ids: Set<UUID>) -> [UInt8] {
            ids.sorted { $0.precedes($1) }.flatMap(\.byteArray) + [0xFF]
        }
        return bytes(await keys.trustedDevices()) + bytes(await keys.retiredDevices())
            + bytes(await keys.keyIDs(vaultID: vaultID))
    }
}

/// A band keyring whose registry has not yet heard of some devices: their bands are not listed, and their signatures
/// are `untrustedAuthor`, until `trust` is called (registry lag, review finding 2: enrolment writes all N bands at
/// once, and the device's registry entry travels separately). Its verification epoch moves when `trust` is called, as
/// `BandKeyring.verificationEpoch` requires of every keyring whose trusted registry entries change (review finding N4).
public actor GatedBandKeyring: BandKeyring {
    public let base: FakeSyncKeyring
    public private(set) var untrusted: Set<UUID>
    /// Whether the untrusted devices are listed all the same: a registry that moved between a sync's listing and its
    /// verification, so that a listed band's author is one the verification does not know.
    public let listsUntrusted: Bool

    public init(base: FakeSyncKeyring, untrusted: Set<UUID>, listsUntrusted: Bool = false) {
        self.base = base
        self.untrusted = untrusted
        self.listsUntrusted = listsUntrusted
    }

    public func trust(_ device: UUID) {
        untrusted.remove(device)
    }

    public func currentKeyID(vaultID: UUID) async throws -> UUID {
        try await base.currentKeyID(vaultID: vaultID)
    }

    public func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    public func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    public func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.openBand(envelope, context: context)
    }

    public func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    public func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        if untrusted.contains(author) { throw SyncKeyringError.untrustedAuthor(author) }
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    public func retiredAuthors(vaultID: UUID) async -> Set<UUID> {
        await base.retiredAuthors(vaultID: vaultID)
    }

    /// The base's trusted devices less those this registry has not heard of yet (unless `listsUntrusted`).
    public func trustedAuthors(vaultID: UUID) async -> Set<UUID> {
        let trusted = await base.trustedAuthors(vaultID: vaultID)
        return listsUntrusted ? trusted : trusted.subtracting(untrusted)
    }

    public func verificationEpoch(vaultID: UUID) async -> [UInt8] {
        await base.verificationEpoch(vaultID: vaultID) + untrusted.sorted { $0.precedes($1) }.flatMap(\.byteArray)
            + [0xFF]
    }
}

/// `FakeSyncKeyring` whose band envelopes are capped at `cap` bytes, as production's are at `Envelope.maximumLength`
/// (`Envelope.init` throws `EnvelopeError.tooLarge`, through `RecordCipher.seal` and `FakeCipher.seal` alike): the
/// default constants scaled down (review finding R7-1). Pair it with `maximumBandLength(forCap:)`, the default limit's
/// relation to the cap at that scale, so that a test exercises the production pairing of a limit and a sealer that
/// refuses past the cap, which a fake that seals anything never meets.
public struct CappedBandKeyring: BandKeyring {
    public let base: FakeSyncKeyring
    public let cap: Int

    public init(base: FakeSyncKeyring, cap: Int) {
        self.base = base
        self.cap = cap
    }

    /// The band limit that stands to `cap` as the default `maximumBandLength` stands to `Envelope.maximumLength`.
    public static func maximumBandLength(forCap cap: Int) -> Int {
        cap + BandObject.maximumSignatureLength + BandObject.containerLength
    }

    public func currentKeyID(vaultID: UUID) async throws -> UUID { try await base.currentKeyID(vaultID: vaultID) }

    public func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    public func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        let sealed = try await base.sealBand(payload, context: context)
        guard sealed.count <= cap else { throw EnvelopeError.tooLarge(sealed.count) }
        return sealed
    }

    public func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.openBand(envelope, context: context)
    }

    public func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    public func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    public func retiredAuthors(vaultID: UUID) async -> Set<UUID> { await base.retiredAuthors(vaultID: vaultID) }
    public func trustedAuthors(vaultID: UUID) async -> Set<UUID> { await base.trustedAuthors(vaultID: vaultID) }
    public func verificationEpoch(vaultID: UUID) async -> [UInt8] { await base.verificationEpoch(vaultID: vaultID) }
}

/// `FakeSyncKeyring` whose band digest of one chosen record fails, a set number of times, at whichever step of a sync
/// asks for it first (review findings R11-2, R11-5): with `.lock`, the vault locks there (the base locks, and stays
/// locked until the test unlocks it); with `.unclassified`, the call throws an error of a type the engine does not
/// know, as a phase 2 keyring's own failure might; with `.unknownKey`, the call answers that the keyring does not hold
/// the key (`SyncKeyringError.unknownKey`, which the port names: a deferral); with `.authenticationFailed`, the call
/// throws an error the engine takes for the bytes' own elsewhere (review K6-3); with `.mergeFailed`, an error of a type
/// the engine knows that is neither a stop, a deferral nor the bytes' (review K7-1); with `.aboveCeiling`, the one
/// error the engine takes for the bytes' alone (review K9-1). An engine made for the test has cached no band, so the
/// first step that places the record is the one that meets the failure.
public actor DigestTripKeyring: BandKeyring {
    public enum Trip: Sendable {
        case lock
        case unclassified
        case unknownKey
        /// `SyncKeyringError.authenticationFailed`: an error of a type the engine takes, from a record or a band, for
        /// the bytes' own (`isIntrinsic`). K5-1's answer for a key held for another vault, which the band checks take
        /// for the keyring's failure, a stop, since the band has opened under that key (`checkedBand`, review K9's
        /// residual).
        case authenticationFailed
        /// `BandRejectionReason.mergeFailed` for the record: an error of a type the engine knows that is neither a
        /// stop, a deferral nor the bytes' (`isIntrinsic`), from a keyring outside its port's contract. At `checkBand`
        /// it reached the record loop's catch-all not opened until the merge of PR #24's round 20; it is a stop now
        /// (`checkedBand`), so no port reaches that branch.
        case mergeFailed
        /// `BandRejectionReason.versionAboveCeiling` for the record: the one error of the bytes' alone
        /// (`BandSyncEngine.refusesTheEntry`), which only the entry's own check makes, here from a keyring outside its
        /// port's contract at `checkBand`, where it is a stop (`checkedBand`) and takes nothing out of a slot (review
        /// K9-1).
        case aboveCeiling
    }

    /// The error `.unclassified` throws: neither a deferral, nor a failure of the bytes, nor storage.
    public struct Unclassified: Error, Equatable {}

    public let base: FakeSyncKeyring
    private var armed: (recordID: UUID, trip: Trip, remaining: Int)?

    public init(base: FakeSyncKeyring) { self.base = base }

    /// Makes the next `times` digests of `recordID` fail with `trip`.
    public func arm(_ recordID: UUID, _ trip: Trip, times: Int = 1) { armed = (recordID, trip, times) }

    public func currentKeyID(vaultID: UUID) async throws -> UUID { try await base.currentKeyID(vaultID: vaultID) }

    public func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        if let armed, armed.recordID == recordID, armed.remaining > 0 {
            self.armed?.remaining -= 1
            switch armed.trip {
            case .lock: await base.lock()
            case .unclassified: throw Unclassified()
            case .unknownKey: throw SyncKeyringError.unknownKey(keyID)
            case .authenticationFailed: throw SyncKeyringError.authenticationFailed
            case .mergeFailed: throw BandRejectionReason.mergeFailed(recordID)
            case .aboveCeiling: throw BandRejectionReason.versionAboveCeiling(recordID)
            }
        }
        return try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    public func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    public func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.openBand(envelope, context: context)
    }

    public func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    public func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    public func retiredAuthors(vaultID: UUID) async -> Set<UUID> { await base.retiredAuthors(vaultID: vaultID) }
    public func trustedAuthors(vaultID: UUID) async -> Set<UUID> { await base.trustedAuthors(vaultID: vaultID) }
    public func verificationEpoch(vaultID: UUID) async -> [UInt8] { await base.verificationEpoch(vaultID: vaultID) }
}

/// Which records' merges fail until healed: a merge the reader cannot complete (`ItemMergeError.resultNotSealable`, the
/// join of two versions over the payload limit, F1.4 and SEC9), which the band engine counts as the reader's own
/// refusal (`mergeFailed`).
public actor MergeSwitch {
    public private(set) var failing: Set<UUID>

    public init(failing: Set<UUID>) {
        self.failing = failing
    }

    public func heal() {
        failing = []
    }

    /// Makes merges of exactly `recordIDs` fail from now on.
    public func fail(_ recordIDs: Set<UUID>) {
        failing = recordIDs
    }

    public func fails(_ recordID: UUID) -> Bool {
        failing.contains(recordID)
    }
}

/// `FakeItemMerger` whose merges of the records a `MergeSwitch` names fail (review findings N1 and N2).
public struct SwitchableBandMerger: BandRecordMerger {
    public let base: FakeItemMerger
    public let switchboard: MergeSwitch

    public init(base: FakeItemMerger, switchboard: MergeSwitch) {
        self.base = base
        self.switchboard = switchboard
    }

    public func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        if await switchboard.fails(local.recordID) { throw ItemMergeError.resultNotSealable(local.recordID) }
        return try await base.merge(local: local, remote: remote)
    }

    public var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

    public func admit(_ record: StoredRecord) async throws {
        try await base.admit(record)
    }

    public func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await base.erasureSummary(of: record)
    }

    public func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    public func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}

/// A join for `scanStatus` records a later version carries (review finding NEW-6's tests): each record's plaintext is
/// a set of byte values, its observations; two versions join to their union, and a deletion's summary is the set its
/// author had seen. So a version holding an observation no deletion saw is kept, and one the deletion covers goes,
/// whichever arrives first: what the tests check a device reading several passed-over entries side by side ends with.
/// Items go to `FakeItemMerger`.
public struct StatusJoinMerger: BandRecordMerger {
    public let base: FakeItemMerger
    public let keyring: FakeSyncKeyring

    public init(keyring: FakeSyncKeyring) {
        self.keyring = keyring
        base = FakeItemMerger(keyring: keyring)
    }

    func observations(_ record: StoredRecord) async throws -> Set<UInt8> {
        Set(try await keyring.openRecord(record, schemaVersion: 1))
    }

    public func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        guard remote.kind == .scanStatus else { return try await base.merge(local: local, remote: remote) }
        let (mine, theirs) = (try await observations(local), try await observations(remote))
        if theirs.isSubset(of: mine) { return .keepLocal }
        if mine.isSubset(of: theirs), remote.version > local.version { return .adoptRemote }
        return .replace(
            try await keyring.sealRecord(
                mine.union(theirs).sorted(), recordID: local.recordID, kind: .scanStatus, schemaVersion: 1,
                vaultID: local.vaultID, version: max(local.version, remote.version) + 1))
    }

    /// The item merger's: the fake's scan-status opener (`openRecord` at schema 1) has no limit or rule that differs
    /// between the versions a test plays, so it adds nothing; a test that upgrades admission wraps this merger
    /// (`UnopenedStatusMerger`). Phase 2's `KindRoutingMerger` combines each kind's
    /// (`BandRecordMerger.admissionEpoch`).
    public var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

    public func admit(_ record: StoredRecord) async throws {
        guard record.kind == .scanStatus else { return try await base.admit(record) }
        do {
            _ = try await observations(record)
        } catch let error where keyring.rowDoesNotOpen(error) {
            // The row's failures, as production's `openScanStatus` gives them: the envelope, the AEAD, and a key ID
            // held for another vault (review finding R10-2).
            throw BandAdmissionError.doesNotOpen(record.recordID)
        }
    }

    public func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        guard record.kind == .scanStatus else { return try await base.erasureSummary(of: record) }
        return try await observations(record).sorted()
    }

    public func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        guard record.kind == .scanStatus else {
            return try await base.resolveErasure(summary, of: record, above: version)
        }
        let held = try await observations(record)
        if held.isSubset(of: Set(summary)) { return .erase }
        if record.version > version { return .keep }
        return .replace(
            try await keyring.sealRecord(
                held.sorted(), recordID: record.recordID, kind: .scanStatus, schemaVersion: 1,
                vaultID: record.vaultID, version: version + 1))
    }

    public func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        guard kind == .scanStatus else { return try await base.joinErasureSummaries(first, second, kind: kind) }
        return Set(first).union(second).sorted()
    }
}

extension BandHousehold {
    /// A device of a later version, which carries `scanStatus` and joins it with `StatusJoinMerger`, trusted here.
    public func statusDevice(_ id: UUID) async -> (
        engine: BandSyncEngine, store: InMemoryRecordStore,
        keyring: FakeSyncKeyring
    ) {
        await keys.trust(device: id)
        let store = InMemoryRecordStore()
        let keyring = FakeSyncKeyring(deviceID: id, keys: keys)
        var schemas = BandTestClient.schemaVersions
        schemas[.scanStatus] = 1...1
        let engine = BandSyncEngine(
            vaultID: Self.vault, deviceID: id, store: store, stateStore: InMemoryBandStateStore(), transport: base,
            keyring: keyring, merger: StatusJoinMerger(keyring: keyring),
            configuration: BandSyncConfiguration(schemaVersions: schemas))
        return (engine, store, keyring)
    }
}

/// A record store whose next commits fail, once armed, as if the person had saved meanwhile
/// (`RecordStoreError.versionConflict`): what a busy device's sync meets (review findings 1 and 15).
public actor ArmedRecordStore: RecordStore {
    static let noRecord = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    public let base: InMemoryRecordStore
    private var failures = 0
    /// Commits that have failed so far.
    public private(set) var failed = 0

    public init(base: InMemoryRecordStore) {
        self.base = base
    }

    /// Makes the next `count` commits that change something fail.
    public func arm(failing count: Int = 1) {
        failures = count
    }

    public func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    public func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    public func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await base.records(in: vaultID, kind: kind)
    }

    public func commit(_ change: StoreChange) async throws {
        if failures > 0, !change.upserts.isEmpty || !change.deletions.isEmpty || !change.conditionalDeletions.isEmpty {
            failures -= 1
            failed += 1
            throw RecordStoreError.versionConflict(
                recordID: change.upserts.first?.recordID ?? change.deletions.first?.recordID ?? Self.noRecord)
        }
        try await base.commit(change)
    }

    public func eraseAll() async throws { await base.eraseAll() }
}
