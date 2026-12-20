import Crypto
import Foundation
import SecureMemory

/// The keyed digest that assigns a record to one of a device's band files in state-based sync
/// (docs/adr/0011-state-based-sync.md, decision 1, "Bands"; docs/02-architecture.md §4, §7.11):
///
/// ```
/// band key    = HKDF-SHA256(ikm: vault key, salt: vaultID ‖ keyID, info: "WW-sync-band-v1"), 32 bytes
/// band digest = the first 8 bytes of HMAC-SHA256(band key, recordID's 16 bytes), big-endian, as a UInt64
/// band        = band digest mod N                       (`BandFormat.band(ofDigest:bandCount:)`, N a power of two)
/// ```
///
/// The vault and key IDs go in the salt and the label in the info, as for every other derivation from a vault key
/// (`HygieneKeys`); the label is the band's own, so the band key is neither the vault key nor any other derivation from
/// it. Every device holding the vault key derives the same assignment; the sync store, and a former member after a
/// rotation, cannot tell which band a record is in. Pinned against Python `hmac`/`hashlib` vectors
/// (`BandKeysTests`), never against a round trip of this code.
///
/// `package`, not `public`: the session is the only caller, and the band key is an escape of key material from a vault
/// key. It is derived per call and zeroised before the call returns, so a lock has nothing of it to zeroise.
package enum BandKeys {
    /// The derivation's label, and so its version: `package` so that the band keyring's verification epoch holds it
    /// (`BandKeyringRefusalInputs`), since a record's band, and so a `wrongBand` refusal, follows from it.
    package static let bandKeyInfo = Array("WW-sync-band-v1".utf8)

    /// The band key of `vaultKey`. The caller zeroises the buffer.
    package static func bandKey(vaultKey: VaultKey) -> SecureBytes {
        SecureBytes(
            copying: HKDF<SHA256>.deriveKey(
                inputKeyMaterial: vaultKey.key.material.symmetricKey,
                salt: vaultKey.vaultID.byteArray + vaultKey.key.keyID.byteArray,
                info: bandKeyInfo,
                outputByteCount: 32
            ))
    }

    /// The band digest of `recordID` under an already derived band key.
    package static func digest(of recordID: UUID, bandKey: SecureBytes) -> UInt64 {
        let code = HMAC<SHA256>.authenticationCode(for: recordID.byteArray, using: bandKey.symmetricKey)
        return code.prefix(8).reduce(0) { $0 << 8 | UInt64($1) }
    }

    /// Runs `body` with the band key of `vaultKey` and zeroises it when `body` returns or throws: the one scope a
    /// band key lives in on the session's path. `package`, so a test can hold on to the buffer it was handed and see it
    /// zeroised afterwards (review K1-3); `body` must not keep it, since reading a zeroised buffer traps.
    package static func withBandKey<R>(vaultKey: VaultKey, _ body: (SecureBytes) throws -> R) rethrows -> R {
        let key = bandKey(vaultKey: vaultKey)
        defer { key.zeroise() }
        return try body(key)
    }

    /// The band digest of `recordID` under `vaultKey`: the band key is derived, used once and zeroised here.
    package static func digest(of recordID: UUID, vaultKey: VaultKey) -> UInt64 {
        withBandKey(vaultKey: vaultKey) { digest(of: recordID, bandKey: $0) }
    }
}
