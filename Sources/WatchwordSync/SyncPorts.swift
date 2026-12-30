import Foundation
import WatchwordEnvelope
import WatchwordStore

public enum SyncKeyringError: Error, Equatable, Sendable {
    /// The vault is locked: no vault key is resident, so nothing can be sealed or opened (§7.4). Signatures can still
    /// be checked.
    case locked
    /// The envelope names a key this keyring does not hold for the vault.
    case unknownKey(UUID)
    /// The object's author is not a device or member allowed to write to this vault.
    case untrustedAuthor(UUID)
    /// Signature or decryption failed. One error for every cause, as in `CryptoError.authenticationFailed`.
    case authenticationFailed
    /// Nothing to verify against yet, or not yet known whether the author, the key or the vault can be trusted here:
    /// an answer about what this device knows now, never a verdict on the object, which stays on the transport and is
    /// checked again at a later sync. The log's keyring answers it where the vault is locked and this device holds no
    /// copy of the key signatures are checked against (it was never unlocked since enrolment, or the Keychain could not
    /// be read or written; the next unlock refreshes the copy), where the registry cannot be evaluated, and where
    /// `verifyOwn` cannot tell (docs/02-architecture.md §7.6). The band keyring answers it while unlocked too, wherever
    /// an answer would rest on local state its verification epoch does not hold: a vault the account's directory does
    /// not list, no account row, whether the vault is shared not yet known (§7.11; `BandKeyring`'s rule). The log
    /// engine reports it as why nothing could be told; the band engine stops its pass on it, or defers the band, and
    /// never remembers it.
    case trustedKeyUnavailable
    /// This keyring does not serve the vault at all: a fact about the vault, not about one object (review K1-2). The
    /// band keyring answers it for a shared vault (docs/02-architecture.md §7.11), whose writes are judged against its
    /// membership chain and need ADR 0011's decision 3 and P4 before bands can carry it. An engine stops its pass for
    /// the vault: nothing is fetched, refused, kept aside or remembered for it.
    case notPermitted(UUID)
    /// A failure the port does not name, as an engine reports it (`BandRejectionReason.keyring(.other)`): an error of a
    /// type the engine does not know, a keyring's or a store's outside their contracts (review finding R13-5). Never
    /// the bytes' fault, so never remembered as a refusal and never a reason to keep a record aside for its bytes
    /// (review K1-2). No keyring is expected to throw it. The band engine ends its pass on it, reported (`endsPass`;
    /// the merge of PR #24's round 13).
    case other
}

/// The sync layer's only access to keys (docs/02-architecture.md §7.1, §15). Keeping sealing, opening, signing and
/// verifying behind this port is what keeps `WatchwordSync` free of CryptoKit, and so testable on Linux
/// (docs/03-implementation-plan.md, rule 3).
///
/// Production: `VaultSession`'s sync adapter (`WatchwordKit`), with `RecordCipher` under the vault key for sealing and
/// opening and the account's Ed25519 key for signatures — plus, once the device registry (review finding D9) lands,
/// the device's Secure Enclave key. Tests: `WatchwordTestSupport.FakeSyncKeyring`.
public protocol SyncKeyring: Sendable {
    /// Seals `payload` under the vault's current key, as an envelope bound to `location`
    /// (`location.envelopeContext(keyID:)`). Throws `locked` when no key is resident.
    func seal(_ payload: [UInt8], at location: SyncObjectLocation) async throws -> [UInt8]
    /// Opens an envelope whose expected context the engine derived from where it found it. The engine has already run
    /// `Envelope.parse` against that context; an implementation still opens through `RecordCipher.open`, which checks
    /// again. Throws `locked`, `unknownKey` or `authenticationFailed`.
    func open(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8]
    /// Signs a sealed envelope as this device, for the object at `location`.
    func sign(_ envelope: [UInt8], at location: SyncObjectLocation) async throws -> [UInt8]
    /// Checks that `signature` over `envelope` was made by `location.author` and that the author may write to
    /// `location.vaultID`. Needs public keys only, so it works while locked. Throws `untrustedAuthor` or
    /// `authenticationFailed`, and `trustedKeyUnavailable` while there is nothing to check against (§7.6).
    func verify(_ signature: [UInt8], over envelope: [UInt8], at location: SyncObjectLocation) async throws
    /// Checks that `signature` over `envelope` is *this device's own*: the account key's and this device's key's, as
    /// this account's registry holds them, for an object at `location`, a location in this device's own stream. Not
    /// the same question as `verify` in a shared vault, where another account's device can be listed under this
    /// device's ID (S33) and its object verifies there; the engine numbers its own stream only from objects that pass
    /// this (review finding Z30). Throws `authenticationFailed` or `untrustedAuthor` for an object that is shown not
    /// to be this device's, and `trustedKeyUnavailable` when that cannot be told. Needs public keys only.
    func verifyOwn(_ signature: [UInt8], over envelope: [UInt8], at location: SyncObjectLocation) async throws
    /// The devices revoked from writing to `vaultID` (docs/02-architecture.md §7.8). `verify` refuses their objects;
    /// the engine also stops reading their streams, stops waiting for their acknowledgements before collecting
    /// garbage (review finding Y6), never waits for them to write a snapshot, and hands on what it had already
    /// merged from them in a snapshot of its own. Needs public keys only. Empty when the keyring cannot tell (the
    /// registry is unavailable): `verify` then refuses everything, so nothing depends on the answer.
    func retiredAuthors(vaultID: UUID) async -> Set<UUID>
}

extension SyncKeyring {
    public func retiredAuthors(vaultID: UUID) async -> Set<UUID> { [] }

    /// A keyring whose vaults have no writer but this account's devices, each signing with a key of its own: there,
    /// an object at a location in this device's stream verifies only if this device signed it.
    public func verifyOwn(_ signature: [UInt8], over envelope: [UInt8], at location: SyncObjectLocation) async throws {
        try await verify(signature, over: envelope, at: location)
    }
}

/// A `RecordMerger` that hands each record to the merger for its kind (items to `ItemRecordMerger`, vault metadata
/// to the vault's own). A kind with no merger is refused, so the engine rejects the object carrying it.
public struct KindRoutingMerger: RecordMerger {
    public struct NoMerger: Error, Equatable, Sendable {
        public let kind: EnvelopeKind
    }

    public let mergers: [EnvelopeKind: any RecordMerger]

    public init(_ mergers: [EnvelopeKind: any RecordMerger]) {
        self.mergers = mergers
    }

    private func merger(for record: StoredRecord) throws -> any RecordMerger {
        guard let merger = mergers[record.kind] else { throw NoMerger(kind: record.kind) }
        return merger
    }

    public func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        guard local.kind == remote.kind else { throw NoMerger(kind: remote.kind) }
        return try await merger(for: remote).merge(local: local, remote: remote)
    }

    public func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await merger(for: record).erasureSummary(of: record)
    }

    public func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await merger(for: record).resolveErasure(summary, of: record, above: version)
    }

    public func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        guard let merger = mergers[kind] else { throw NoMerger(kind: kind) }
        return try await merger.joinErasureSummaries(first, second, kind: kind)
    }

    /// What its routed mergers' admissions depend on (`BandRecordMerger.admissionEpoch`; review finding R20-1, the
    /// merge of PR #24's round 21): for each kind it routes, in raw-value order, the kind's raw value, the length of
    /// its merger's admission epoch as four bytes (big-endian), then those bytes. A merger only the log can use
    /// answers none, so its length is zero. Prefix-free, so no two routings give the same bytes, and it moves whenever
    /// a routed merger's epoch does (`ItemRecordMerger`'s is its sealer's, in production the item codec's admission,
    /// `ItemCodec.admission.epoch`: review of PR #24, finding M1). It is ready for the band engine: `KindRoutingMerger`
    /// is not a `BandRecordMerger` yet, since that needs an `admit` that routes, which phase 2 adds with scan status
    /// and vault metadata in the bands, each routed merger's epoch then derived from its codec as the item merger's is
    /// (ADR 0011, "Phase 2 needs").
    public var admissionEpoch: [UInt8] {
        get async {
            var epoch: [UInt8] = []
            for (kind, merger) in mergers.sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
                let bytes = await merger.admissionEpoch
                let length = UInt32(clamping: bytes.count)
                epoch += [kind.rawValue] + (0..<4).map { UInt8(truncatingIfNeeded: length >> (24 - 8 * $0)) } + bytes
            }
            return epoch
        }
    }
}

/// What to do when a remote version of a record meets the local one.
public enum MergeDecision: Sendable, Hashable {
    /// The local version already contains everything the remote one says.
    case keepLocal
    /// The remote version contains everything the local one says; store it as it is. Only valid when the remote
    /// version is higher (versions only move forward).
    case adoptRemote
    /// Neither contains the other: store this new version, written by this device at a version above both.
    case replace(StoredRecord)
}

/// Field-level merging needs the plaintext, so it needs keys: the merger is the half of merging that lives with them
/// (docs/02-architecture.md §7.5, PRD F7.4, F7.6). The engine calls `merge` only when both versions exist and differ,
/// and `resolveErasure` whenever a version of an erased record is in question; it handles absence and versions itself.
///
/// Implementation: `ItemRecordMerger`, which opens both items, calls `ItemMerge.merge`, and seals the result through
/// an `ItemSealer` — `VaultSession`'s sync adapter in production, `FakeSyncKeyring` in tests.
///
/// A merger that cannot open the remote version (it does not decrypt, or decodes to another item) throws; the engine
/// then rejects the object carrying it, keeps the local version, and the stream waits — nothing is applied in part and
/// the object stays on the transport. One that cannot open the local version must not throw for that reason alone: it
/// adopts the remote version (re-sealing it above the local version if need be), so a damaged row is repaired rather
/// than pinned. When no key is resident it throws `SyncKeyringError.locked`, which defers the merge.
public protocol RecordMerger: Sendable {
    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision

    /// What this device has seen of a record it is about to publish the erasure of: carried in the tombstone, so the
    /// erasure removes only that (PRD F7.6). Opaque to the engine; at most `SyncPayload.maximumErasureLength` bytes.
    func erasureSummary(of record: StoredRecord) async throws -> [UInt8]

    /// A version of an erased record — the local one when an erasure arrives, or one arriving after the erasure is
    /// known. If its author had seen everything in it, it is erased; otherwise it holds an edit the erasure's author
    /// never saw, and is kept, in the trash, with that edit as its latest version (PRD F7.6). `version` is the
    /// erasure's stamp — for joined erasures, the latest — which the engine knows and a summary does not say (a
    /// record's versions climb with every merge, its edits do not): a replacement must be written above it and above
    /// `record.version`. It depends only on the erasures, never on the version in question, so a merger may judge the
    /// summary against it and still decide the same on every device (review finding Y28).
    func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision

    /// The summary of two erasures of one record taken together: everything either author had seen (for items, both
    /// deletions, each its own write: `ItemErasures`). A record can be erased more than once — on two devices, each
    /// having seen something the other had not — and which erasure a device learns of first must not decide what it
    /// keeps, so the engine remembers their join. Commutative, associative and idempotent, with one canonical
    /// encoding; a summary that does not decode counts as having seen nothing.
    func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8]

    /// What the merger's admissions depend on beyond a record's bytes, for a merger bands can use
    /// (`BandRecordMerger`, which says what it must hold); empty for one only the log can, which admits nothing. A
    /// requirement of this port, so that a merger that routes to others asks each and discovers nothing by a cast
    /// (ADR 0012, D8.6). No default: each merger says which it is.
    var admissionEpoch: [UInt8] { get async }
}

/// What to do with a version of a record that has been erased.
public enum ErasureDecision: Sendable, Hashable {
    /// Its author had seen all of it: erase it, or do not store it.
    case erase
    /// It holds something the erasure's author never saw, and is already in the trash: keep it as it is.
    case keep
    /// It holds something the erasure's author never saw: keep this trashed version of it instead, written by this
    /// device at a version above the given one.
    case replace(StoredRecord)
}
