import Foundation
import WatchwordEnvelope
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
