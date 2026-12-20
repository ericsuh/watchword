import Foundation
import SecureMemory
import Testing
import WatchwordTestSupport

@testable import WatchwordCrypto

/// The band key and band digest of state-based sync (docs/adr/0011-state-based-sync.md, decision 1; `BandKeys`),
/// against known answers computed independently with Python's standard library (`python3 -I`, `hmac` and `hashlib`),
/// never by running this code. The script, whose HKDF is RFC 5869 in a few lines of `hmac` and checked first against
/// the RFC's test case 1:
///
/// ```python
/// import hashlib, hmac, uuid
/// def hkdf(ikm, salt, info, length=32):
///     prk = hmac.new(salt, ikm, hashlib.sha256).digest()
///     okm, t, i = b"", b"", 1
///     while len(okm) < length:
///         t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
///         okm += t
///         i += 1
///     return okm[:length]
/// rfc5869_a1 = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
/// assert hkdf(bytes.fromhex("0b"*22), bytes.fromhex("000102030405060708090a0b0c"),
///             bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42).hex() == rfc5869_a1
/// vault_key = bytes(range(32))
/// vault_id = uuid.UUID("11111111-2222-4333-8444-555555555555").bytes
/// key_id = uuid.UUID("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE").bytes
/// band_key = hkdf(vault_key, vault_id + key_id, b"WW-sync-band-v1")
/// for r in [...]:                                      # the record IDs below
///     d = hmac.new(band_key, uuid.UUID(r).bytes, hashlib.sha256).digest()
///     print(r, d[:8].hex(), int.from_bytes(d[:8], "big"), int.from_bytes(d[:8], "big") % 32)
/// key2 = uuid.UUID("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEF").bytes   # the same key bytes under another key ID
/// ```
@Suite("Band keys")
struct BandKeysTests {
    static let vaultID = UUID(uuidString: "11111111-2222-4333-8444-555555555555")!
    static let keyID = UUID(uuidString: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE")!
    static let otherKeyID = UUID(uuidString: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEF")!

    static func vaultKey(keyID: UUID = keyID) throws -> VaultKey {
        VaultKey(
            vaultID: vaultID, key: try EncryptionKey(keyID: keyID, material: SecureBytes(copying: Array(0..<32))))
    }

    @Test("the band key is HKDF-SHA256 of the vault key, salted with the vault and key IDs, as Python derives it")
    func bandKey() throws {
        let key = BandKeys.bandKey(vaultKey: try Self.vaultKey())
        defer { key.zeroise() }
        #expect(
            key.unprotectedCopy()
                == [UInt8](hex: "a1f820a51011b6b53721a8238cdd72ba6c9b8160ed8e783ea3a1a3d6d0ef166a"))
        let other = BandKeys.bandKey(vaultKey: try Self.vaultKey(keyID: Self.otherKeyID))
        defer { other.zeroise() }
        #expect(
            other.unprotectedCopy()
                == [UInt8](hex: "bf0537a4a81e159d9a25de110b91ad000686aee2bbd93f6cea3fa632597e5a47"),
            "the same key bytes under another key ID give another band key")
    }

    /// Edge cases: the all-zero and all-ones record IDs, and a digest with its top bit set (above `Int64.max`), which
    /// a signed or little-endian reading would get wrong.
    @Test(
        "the band digest is the first 8 bytes of HMAC-SHA256 over the record ID, big-endian, as Python computes it",
        arguments: [
            ("00000000-0000-0000-0000-000000000000", 269_548_399_530_335_325 as UInt64, 29),
            ("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", 8_279_235_927_028_822_710, 22),
            ("0F1E2D3C-4B5A-4978-8695-A4B3C2D1E0F0", 16_196_509_020_675_186_107, 27),
            ("C0FFEE00-1234-4567-89AB-CDEF01234567", 346_707_129_138_680_411, 27),
        ])
    func digest(recordID: String, expected: UInt64, band: Int) throws {
        let id = try #require(UUID(uuidString: recordID))
        let digest = BandKeys.digest(of: id, vaultKey: try Self.vaultKey())
        #expect(digest == expected)
        #expect(Int(digest % 32) == band, "the band at N = 32 (`BandFormat.band(ofDigest:bandCount:)`)")
    }

    @Test("a digest under another key ID of the same key bytes is Python's for that key")
    func digestUnderAnotherKeyID() throws {
        let id = try #require(UUID(uuidString: "0F1E2D3C-4B5A-4978-8695-A4B3C2D1E0F0"))
        #expect(
            BandKeys.digest(of: id, vaultKey: try Self.vaultKey(keyID: Self.otherKeyID)) == 8_557_527_857_659_467_885)
    }

    /// Review K1-3: the zeroisation of the band key is observable only by holding on to the buffer, which
    /// `withBandKey` hands its body; `digest(of:vaultKey:)` is that function and nothing else.
    @Test("the band key a digest is computed under is zeroised when the call returns")
    func bandKeyZeroised() throws {
        let vaultKey = try Self.vaultKey()
        let id = try #require(UUID(uuidString: "0F1E2D3C-4B5A-4978-8695-A4B3C2D1E0F0"))
        var handed: SecureBytes?
        let digest = BandKeys.withBandKey(vaultKey: vaultKey) { key in
            handed = key
            return BandKeys.digest(of: id, bandKey: key)
        }
        #expect(digest == 16_196_509_020_675_186_107)
        #expect(try #require(handed).isZeroised)
        #expect(BandKeys.digest(of: id, vaultKey: vaultKey) == digest)
    }

    @Test("the vault key is left as it was: the band key is derived per call and zeroised by the caller")
    func vaultKeyUntouched() throws {
        let vaultKey = try Self.vaultKey()
        _ = BandKeys.digest(of: Self.vaultID, vaultKey: vaultKey)
        #expect(!vaultKey.key.isZeroised)
        #expect(vaultKey.key.material.unprotectedCopy() == Array(0..<32))
    }
}
