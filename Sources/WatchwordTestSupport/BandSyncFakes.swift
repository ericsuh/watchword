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
/// are `untrustedAuthor`, until `trust` is called (registry lag, review finding 2: enrolment writes all N bands at once, and the device's registry
/// entry travels separately). Its verification epoch moves when `trust` is called, as `BandKeyring.verificationEpoch`
/// requires of every keyring whose trusted registry entries change (review finding N4).
public actor GatedBandKeyring: BandKeyring {
    public let base: FakeSyncKeyring
    public private(set) var untrusted: Set<UUID>

    public init(base: FakeSyncKeyring, untrusted: Set<UUID>) {
        self.base = base
        self.untrusted = untrusted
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

    /// The base's trusted devices less those this registry has not heard of yet.
    public func trustedAuthors(vaultID: UUID) async -> Set<UUID> {
        await base.trustedAuthors(vaultID: vaultID).subtracting(untrusted)
    }

    public func verificationEpoch(vaultID: UUID) async -> [UInt8] {
        await base.verificationEpoch(vaultID: vaultID) + untrusted.sorted { $0.precedes($1) }.flatMap(\.byteArray)
            + [0xFF]
    }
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
