import Crypto
import Foundation
import SecureMemory
import Testing
import WatchwordTestSupport

@testable import WatchwordCrypto

/// swift-crypto's half of the primitives' specification (ADR 0012, D8.2; `SecureMemoryTests` has the other, PBKDF2's
/// vectors included): CryptoKit on Apple platforms and BoringSSL on Linux are held to the same, so a platform change in
/// either is caught independently of the round-trip tests. Every expected value is from the cited RFC or, where none
/// fits, from an independent implementation (Python `cryptography` / `hashlib`). What is randomised is held to
/// properties and never compared. HMAC-SHA-1 and HMAC-SHA-512, which only one-time codes use, are held to RFC 6238's
/// table in `WatchwordAutoFillTests` ("One-time codes (TOTP)").
@Suite("Primitive known answers")
struct PrimitiveKnownAnswerTests {
    /// Nothing, less than a block, exactly what leaves no room for the length in its block, and, for each hash, more
    /// than one block.
    static let hashed: [[UInt8]] = [
        [], Array("abc".utf8), Array("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8),
        Array(
            ("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                + "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu").utf8),
    ]

    static let sha2Digests: [(sha256: String, sha512: String)] = [
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                + "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        ),
        (
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ),
        (
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
                + "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"
        ),
        (
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                + "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        ),
    ]

    /// RFC 6234 §8.5 (FIPS 180-4's examples), and Python's `hashlib` for the empty message and those the examples of a
    /// hash leave out.
    @Test(
        "SHA-256 and SHA-512 match the published examples, whole or in parts", arguments: zip(hashed, sha2Digests))
    func sha2(_ message: [UInt8], _ expected: (sha256: String, sha512: String)) {
        #expect(Array(SHA256.hash(data: message)) == [UInt8](hex: expected.sha256))
        #expect(Array(SHA512.hash(data: message)) == [UInt8](hex: expected.sha512))
        var parts = SHA256()
        for byte in message { parts.update(data: [byte]) }
        #expect(Array(parts.finalize()) == [UInt8](hex: expected.sha256))
    }

    /// RFC 3174 §7.3's first two, with `hashlib` for the others. The breach checks' range prefix is made of it (§13.1).
    @Test(
        "SHA-1 matches the published examples",
        arguments: zip(
            hashed,
            [
                "da39a3ee5e6b4b0d3255bfef95601890afd80709", "a9993e364706816aba3e25717850c26c9cd0d89d",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1", "a49b2446a02c645bf419f995b67091253a04a259",
            ]))
    func sha1(_ message: [UInt8], _ expected: String) {
        #expect(Array(Insecure.SHA1.hash(data: message)) == [UInt8](hex: expected))
    }

    static let hmacCases: [([UInt8], [UInt8], String)] = [
        (
            [UInt8](repeating: 0x0B, count: 20), Array("Hi There".utf8),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        ),
        (
            Array("Jefe".utf8), Array("what do ya want for nothing?".utf8),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        ),
        (
            [UInt8](repeating: 0xAA, count: 20), [UInt8](repeating: 0xDD, count: 50),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        ),
        (
            Array(1...25), [UInt8](repeating: 0xCD, count: 50),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        ),
        (
            [UInt8](repeating: 0xAA, count: 131),
            Array("Test Using Larger Than Block-Size Key - Hash Key First".utf8),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        ),
        (
            [UInt8](repeating: 0xAA, count: 131),
            Array(
                ("This is a test using a larger than block-size key and a larger than block-size data. "
                    + "The key needs to be hashed before being used by the HMAC algorithm.").utf8),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        ),
    ]

    /// Keys shorter than a block, and past it, where the key is hashed first.
    @Test(
        "HMAC-SHA256 matches RFC 4231 test cases 1 to 4, 6 and 7, and a tag with a bit changed is refused",
        arguments: hmacCases)
    func hmac(_ key: [UInt8], _ message: [UInt8], _ expected: String) {
        let key = SymmetricKey(data: key)
        #expect(Array(HMAC<SHA256>.authenticationCode(for: message, using: key)) == [UInt8](hex: expected))
        var tag = [UInt8](hex: expected)
        #expect(HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: message, using: key))
        tag[31] ^= 1
        #expect(!HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: message, using: key))
    }

    /// More than one block of output, with a salt past the hash's block; and no salt or information at all.
    @Test("HKDF-SHA256 matches RFC 5869 test cases 2 and 3")
    func hkdfLongAndEmpty() {
        let long = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Array(0x00...0x4F) as [UInt8]), salt: Array(0x60...0xAF) as [UInt8],
            info: Array(0xB0...0xFF) as [UInt8], outputByteCount: 82)
        #expect(
            SecureBytes(copying: long).unprotectedCopy()
                == [UInt8](
                    hex: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                        + "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                        + "cc30c58179ec3e87c14c01d5c1f3434f1d87"))
        let empty = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: [UInt8](repeating: 0x0B, count: 22)), salt: [UInt8](),
            info: [UInt8](), outputByteCount: 42)
        #expect(
            SecureBytes(copying: empty).unprotectedCopy()
                == [UInt8](hex: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"))
    }

    @Test("HKDF-SHA256 matches RFC 5869 test case 1")
    func hkdf() {
        let okm = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: [UInt8](repeating: 0x0B, count: 22)),
            salt: Array(0x00...0x0C) as [UInt8],
            info: Array(0xF0...0xF9) as [UInt8],
            outputByteCount: 42
        )
        #expect(
            okm
                == SymmetricKey(
                    data: [UInt8](
                        hex: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
                ))
    }

    @Test(
        "AES-256-GCM matches GCM test case 14 and an independent vector",
        arguments: [
            (
                [UInt8](repeating: 0, count: 32), [UInt8](repeating: 0, count: 12), [UInt8](),
                [UInt8](repeating: 0, count: 16),
                "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
            ),
            (
                Array(0..<32), Array(100..<112), Array("WW-aad".utf8), Array("watchword known answer".utf8),
                "3f7aaa05119e39ec5a423486b51204dd23ac757dee1e3cea1025bb41e285f88a04ad33913b29"
            ),
        ])
    func aesGCM(_ key: [UInt8], _ nonce: [UInt8], _ aad: [UInt8], _ plaintext: [UInt8], _ expected: String) throws {
        let sealed = try AES.GCM.seal(
            plaintext, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
        #expect(Array(sealed.ciphertext) + Array(sealed.tag) == [UInt8](hex: expected))
        let vector = [UInt8](hex: expected)
        #expect(try Self.open(vector, key: key, nonce: nonce, aad: aad) == plaintext)
        for index in vector.indices {
            var altered = vector
            altered[index] ^= 0x80
            #expect(throws: CryptoKitError.self) { try Self.open(altered, key: key, nonce: nonce, aad: aad) }
        }
        #expect(throws: CryptoKitError.self) { try Self.open(vector, key: key, nonce: nonce, aad: aad + [0]) }
    }

    private static func open(_ sealed: [UInt8], key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        let box = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: nonce), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
        return Array(try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad))
    }

    @Test("X25519 matches RFC 7748 §6.1")
    func x25519() throws {
        let alice = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: [UInt8](hex: "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        let bob = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: [UInt8](hex: "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
        #expect(
            Array(alice.publicKey.rawRepresentation)
                == [UInt8](hex: "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
        #expect(
            Array(bob.publicKey.rawRepresentation)
                == [UInt8](hex: "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
        let shared = try alice.sharedSecretFromKeyAgreement(with: bob.publicKey)
        #expect(shared == [UInt8](hex: "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))
    }

    /// The point's top bit is set, which the RFC has every implementation mask, and the scalar is not clamped.
    @Test("X25519 matches RFC 7748 §5.2's second vector, whose point has its top bit set")
    func x25519UnreducedPoint() throws {
        let point = [UInt8](hex: "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
        #expect(point[31] & 0x80 != 0)
        let shared = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: [UInt8](hex: "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
        ).sharedSecretFromKeyAgreement(with: .init(rawRepresentation: point))
        #expect(shared == [UInt8](hex: "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"))
    }

    /// Each result is the next scalar and the scalar the next point, so this also covers scalars that are not clamped.
    /// No point here has its top bit set: each is a result, which is reduced.
    @Test("X25519 matches RFC 7748 §5.2 after 1 and 1,000 iterations")
    func x25519Iterated() throws {
        var scalar: [UInt8] = [9] + [UInt8](repeating: 0, count: 31)
        var point = scalar
        for round in 1...1000 {
            let shared = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: scalar)
                .sharedSecretFromKeyAgreement(with: .init(rawRepresentation: point))
            (point, scalar) = (scalar, shared.withUnsafeBytes { Array($0) })
            if round == 1 {
                #expect(
                    scalar == [UInt8](hex: "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"))
            }
        }
        #expect(scalar == [UInt8](hex: "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"))
    }

    /// CryptoKit's Ed25519 signatures are randomised, so the RFC signatures are checked by verification, and the
    /// public-key derivation by equality.
    @Test(
        "Ed25519 matches RFC 8032 §7.1 tests 1 to 3",
        arguments: [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            ),
        ])
    func ed25519(_ secret: String, _ publicKey: String, _ message: String, _ signature: String) throws {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: [UInt8](hex: secret))
        #expect(Array(key.publicKey.rawRepresentation) == [UInt8](hex: publicKey))
        #expect(key.publicKey.isValidSignature([UInt8](hex: signature), for: [UInt8](hex: message)))
        let ours = try key.signature(for: [UInt8](hex: message))
        #expect(key.publicKey.isValidSignature(ours, for: [UInt8](hex: message)))
        for signed in [[UInt8](hex: signature), Array(ours)] {
            #expect(!key.publicKey.isValidSignature(signed, for: [UInt8](hex: message) + [0]), "another message")
            for index in [0, 31, 32, 63] {
                var altered = signed
                altered[index] ^= 1
                #expect(!key.publicKey.isValidSignature(altered, for: [UInt8](hex: message)), "byte \(index)")
            }
        }
    }

    @Test("a signature verifies under the key that made it and no other, for both kinds of key")
    func signaturesNameTheirKey() throws {
        for n: UInt8 in 1...8 {
            let message = [UInt8](repeating: n, count: Int(n) * 13)
            let seeds = [[UInt8](repeating: n, count: 32), [UInt8](repeating: n + 1, count: 32)]
            let ed25519 = try seeds.map { try Curve25519.Signing.PrivateKey(rawRepresentation: $0) }
            let signed = try ed25519[0].signature(for: message)
            #expect(ed25519[0].publicKey.isValidSignature(signed, for: message))
            #expect(!ed25519[1].publicKey.isValidSignature(signed, for: message))
            let p256 = try seeds.map { try P256.Signing.PrivateKey(rawRepresentation: $0) }
            let ecdsa = try p256[0].signature(for: message)
            #expect(p256[0].publicKey.isValidSignature(ecdsa, for: message))
            #expect(!p256[1].publicKey.isValidSignature(ecdsa, for: message))
        }
    }

    /// ECDSA is randomised on both, so the RFC's signatures, whose nonces are derived, are verified. Device keys and
    /// passkeys are P-256.
    @Test(
        "P-256 ECDSA with SHA-256 matches RFC 6979 §A.2.5",
        arguments: [
            (
                "sample",
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
                    + "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
            ),
            (
                "test",
                "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
                    + "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
            ),
        ])
    func p256(_ message: String, _ signature: String) throws {
        let key = try P256.Signing.PrivateKey(
            rawRepresentation: [UInt8](hex: "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"))
        #expect(
            Array(key.publicKey.x963Representation)
                == [UInt8](
                    hex: "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
                        + "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"))
        let signed = Array(message.utf8)
        let vector = try P256.Signing.ECDSASignature(rawRepresentation: [UInt8](hex: signature))
        for made in [vector, try key.signature(for: signed)] {
            #expect(key.publicKey.isValidSignature(made, for: signed))
            #expect(!key.publicKey.isValidSignature(made, for: signed + [0]))
            var altered = Array(made.rawRepresentation)
            altered[63] ^= 1
            let changed = try P256.Signing.ECDSASignature(rawRepresentation: altered)
            #expect(!key.publicKey.isValidSignature(changed, for: signed))
        }
    }

    static let hpkeRecipient = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

    /// The first vector is from Python `cryptography`'s HPKE (which takes no associated data); the second from an
    /// independent RFC 9180 implementation that was itself checked against the first.
    @Test(
        "HPKE base mode X25519/HKDF-SHA256/AES-256-GCM opens independent vectors",
        arguments: [
            (
                "a0bd069e0660c54e7910d99a9e8d328301dc2fb628a8335c9ce65405381e7e12",
                "391673794a747e54e62d6e6a32fdab563921ac18bb202c0e8419a5a6e9d678", "", Array("vault key bytes".utf8)
            ),
            (
                "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b",
                "33c30b988f433492dcc5e44b4ad118e053156d6bc5cf52e35b49d88a647cbfcfcb0cc0be4ebae02f8e8a3ca0fb00cc3b",
                "WW-aad", Array(0..<32)
            ),
        ])
    func hpke(_ encapsulated: String, _ ciphertext: String, _ aad: String, _ expected: [UInt8]) throws {
        let recipientKey = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: [UInt8](hex: PrimitiveKnownAnswerTests.hpkeRecipient))
        #expect(
            Array(recipientKey.publicKey.rawRepresentation)
                == [UInt8](hex: "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"))
        var recipient = try HPKE.Recipient(
            privateKey: recipientKey,
            ciphersuite: VaultKeyGrant.ciphersuite,
            info: Data("WW-hpke-kat".utf8),
            encapsulatedKey: Data([UInt8](hex: encapsulated))
        )
        let opened = try recipient.open([UInt8](hex: ciphertext), authenticating: Array(aad.utf8))
        #expect(Array(opened) == expected)
    }

    /// Sealing is randomised (an ephemeral key a message), so what is asked is who can open it.
    @Test("HPKE seals for its recipient, information and associated data alone, and differently each time")
    func hpkeSeals() throws {
        let recipient = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: [UInt8](hex: PrimitiveKnownAnswerTests.hpkeRecipient))
        let other = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: [UInt8](repeating: 7, count: 32))
        let (message, info, aad) = (Array("vault key bytes".utf8), Data("info".utf8), [UInt8](1...4))
        func seal() throws -> (encapsulated: Data, ciphertext: Data) {
            var sender = try HPKE.Sender(
                recipientKey: recipient.publicKey, ciphersuite: VaultKeyGrant.ciphersuite, info: info)
            return (sender.encapsulatedKey, try sender.seal(message, authenticating: aad))
        }
        func open(
            _ sealed: (encapsulated: Data, ciphertext: Data), as key: Curve25519.KeyAgreement.PrivateKey,
            info: Data, aad: [UInt8]
        ) throws -> [UInt8] {
            var opener = try HPKE.Recipient(
                privateKey: key, ciphersuite: VaultKeyGrant.ciphersuite, info: info,
                encapsulatedKey: sealed.encapsulated)
            return Array(try opener.open(sealed.ciphertext, authenticating: aad))
        }
        let (first, second) = (try seal(), try seal())
        #expect(first.encapsulated != second.encapsulated && first.ciphertext != second.ciphertext)
        for sealed in [first, second] {
            #expect(try open(sealed, as: recipient, info: info, aad: aad) == message)
            #expect(throws: (any Error).self) { try open(sealed, as: other, info: info, aad: aad) }
            #expect(throws: (any Error).self) { try open(sealed, as: recipient, info: Data(), aad: aad) }
            #expect(throws: (any Error).self) { try open(sealed, as: recipient, info: info, aad: []) }
        }
    }
}
