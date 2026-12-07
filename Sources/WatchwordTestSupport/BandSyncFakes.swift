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

    public func loadAccount() async throws -> AccountRecord? { try await base.loadAccount() }
    public func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    public func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await base.records(in: vaultID, kind: kind)
    }

    public func commit(_ change: StoreChange) async throws {
        if failures > 0, !change.upserts.isEmpty || !change.deletions.isEmpty {
            failures -= 1
            failed += 1
            throw RecordStoreError.versionConflict(
                recordID: change.upserts.first?.recordID ?? change.deletions.first?.recordID ?? Self.noRecord)
        }
        try await base.commit(change)
    }

    public func eraseAll() async throws { try await base.eraseAll() }
}
