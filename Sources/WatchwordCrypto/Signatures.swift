import Crypto
import Foundation

/// What a signature is for. Every Ed25519 signature covers `"WW-sig-v1" ‖ 0x00 ‖ domain ‖ message`, so a signature
/// made for one purpose never verifies for another — a membership record cannot be replayed as a log segment or a
/// key grant (docs/02-architecture.md §4, §8). Raw values are part of the format; never renumber them.
public enum SignatureDomain: UInt8, Sendable, CaseIterable {
    case publicKeyBundle = 1
    case vaultKeyGrant = 2
    /// Every signature of the sharing protocol (docs/02-architecture.md §8.2): membership records, leave requests,
    /// and the two pieces of local state a device signs for itself (contact pins, ledger checkpoints). Each of those
    /// messages begins with its own four-byte magic, so one never verifies as another.
    case membership = 3
    case logSegment = 4
    /// A deletion this device's session made and has not yet published, kept in the local sync state store
    /// (`PendingDeletion.authenticator`), so a row planted in that file cannot become a tombstone.
    case pendingDeletion = 5
    /// An entry of the device registry (docs/02-architecture.md §7.8): a device added, a device revoked, the account's
    /// credentials changed.
    case deviceRegistry = 6
    /// The account header as published on the transport (§7.7): KDF parameters, salt and the wrapped keyset.
    case accountHeader = 7
    /// A fact in the account's vault directory (§7.7): a vault-key wrap vouched for, or a vault deleted.
    case vaultDirectory = 8
    /// The stash of a vault's sync state (ADR 0009): entries of kinds this version cannot read, kept in the local
    /// state store until a version that can processes them, so a row planted in that file is never processed. A
    /// domain of its own rather than a magic inside `pendingDeletion`'s: those messages begin with a vault ID and
    /// have no magic, so nothing could keep a stash message from being read as one.
    case syncStash = 9
    /// A vault's sync state as this device saved it (`SyncState.authenticator`, review finding Z20): what it has
    /// merged, published and erased, which its next snapshot and segments sign for every other device. A row planted
    /// in the local state store is then no state, and the log is replayed.
    case syncState = 10
    /// That this installation is moving the sync state of an earlier device ID of its own to its current one
    /// (`DeviceMigration.authenticator`, review of round 10, Z181): recorded with the account record that names the new
    /// ID, and done again at each unlock until complete. A record planted in the local database could otherwise make
    /// this device take another device's pending deletions, copied into its state file, for its own.
    case deviceMigration = 11
    /// A band file of state-based sync (docs/adr/0011-state-based-sync.md, decision 1; docs/02-architecture.md §7.11),
    /// over `name ‖ 0x00 ‖ envelope` as a log segment's. A domain of its own rather than `logSegment`'s: the two messages
    /// have the same shape and differ only in the name, and a domain keeps a segment's signature from ever verifying as
    /// a band's, or the reverse, whatever a later format does to names.
    case syncBand = 12
    /// The device IDs an installation had before its present one (`GivenUpDevices`, docs/02-architecture.md §6.1),
    /// kept in the local database: what it may write again under its present ID. A record planted there could otherwise
    /// make this device rename what another device of the account wrote.
    case givenUpDevices = 13
    /// A deletion this device's session made, in the journal the local database keeps until a written file holds it
    /// (`JournalledDeletion`, §6.1). A domain of its own rather than `pendingDeletion`'s, for the reason `syncStash`'s
    /// is: those messages begin with a vault ID and have no magic, and whoever creates a vault chooses its ID.
    case deletionJournal = 14
}

public enum Signatures {
    static let prefix = Array("WW-sig-v1".utf8)

    /// Encodings of the eight small-order points of edwards25519, including the non-canonical ones (y ≥ p), compared
    /// with the sign bit cleared (libsodium's `has_small_order` list; each checked to satisfy 8·P = O). For such a key,
    /// a signature with R the identity and S = 0 verifies for every message, so a published key of this kind would make
    /// that member's membership records, log segments and grants forgeable by anyone (review finding R4).
    static let smallOrderEncodings: [[UInt8]] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ].map { hex in
        stride(from: 0, to: hex.count, by: 2).map { offset in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        }
    }

    /// Rejects keys of the wrong length and small-order keys.
    static func validateSigningKey(_ raw: [UInt8]) throws {
        guard raw.count == 32 else { throw CryptoError.invalidPublicKey }
        var masked = raw
        masked[31] &= 0x7F
        guard !smallOrderEncodings.contains(masked) else { throw CryptoError.weakSigningKey }
    }

    static func signedBytes(domain: SignatureDomain, message: [UInt8]) -> [UInt8] {
        prefix + [0x00, domain.rawValue] + message
    }

    /// Verifies `signature` over `message` for `domain` against a raw 32-byte Ed25519 public key, which the caller
    /// must already trust (a fingerprint-verified `PublicKeyBundle`).
    public static func verify(
        _ signature: [UInt8],
        for message: [UInt8],
        domain: SignatureDomain,
        signingKey: [UInt8]
    ) throws {
        try validateSigningKey(signingKey)
        guard let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: signingKey) else {
            throw CryptoError.invalidPublicKey
        }
        guard publicKey.isValidSignature(signature, for: signedBytes(domain: domain, message: message)) else {
            throw CryptoError.signatureInvalid
        }
    }
}
