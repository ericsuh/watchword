import Foundation
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore

/// Whose bands count for a vault now (docs/02-architecture.md §7.11, rules 3 and 6): what the registry, or the
/// registries of a shared vault's members, say at this moment. The engine reads `devices` and nothing else, and keeps
/// the last answer (`BandSyncState.counted`, `disputed`) to tell a device that stopped counting.
public struct BandTrust: Hashable, Sendable {
    /// The devices whose bands are read, each with its account: registered, and not revoked.
    public var devices: [UUID: UUID]
    /// The accounts whose device list could not be read at all this time. Their devices are not in `devices` and are
    /// not read, but their absence is no answer: a device of such an account is not taken to have stopped counting.
    public var unread: Set<UUID>
    /// The accounts whose device lists disagree with each other, so that two readers may count different devices.
    public var disputed: Set<UUID>

    public init(devices: [UUID: UUID] = [:], unread: Set<UUID> = [], disputed: Set<UUID> = []) {
        self.devices = devices
        self.unread = unread
        self.disputed = disputed
    }
}

/// The band engine's only access to keys (docs/adr/0011-state-based-sync.md, "Prototype plan": keys only through
/// ports), so that `WatchwordSync` stays free of CryptoKit and testable on Linux. Prototype phase 1:
/// `WatchwordTestSupport.FakeSyncKeyring` implements it over its keyed checksum.
///
/// Phase 2: `VaultSession`'s `VaultBandKeyring` implements it with `RecordCipher` under the vault key for sealing and
/// opening, and `DualSignature` (the account key's and the device's, as segments now) under a signature domain of its
/// own for bands.
///
/// What an answer may rest on (docs/02-architecture.md §7.11; merge gate r5 on PR #25). The engine remembers some
/// refusals for the band's bytes until the band's token or its refusal epoch moves (`BandSyncEngine.isIntrinsic`:
/// `authenticationFailed` and `untrustedAuthor` from `verifyBand` and `openBand`). Such an answer may rest only on the
/// bytes in hand and on what `verificationEpoch` holds (the registry, the keys and the keyring's own refusal inputs; a
/// key ID held for another vault, which never changes, S38). An answer that depends on any other local state (an
/// account directory, an account row, a sharing state, markers, a store read) must not be one of those, since a
/// rollback of that state (A8) would get a genuine band, this device's own included, refused, remembered and written
/// over (merge gate r1 on PR #25, finding 2). It is one of these instead:
/// - `SyncKeyringError.trustedKeyUnavailable` where it is not known yet: nothing to verify against yet, or not yet
///   known whether this keyring serves the vault. The engine stops the pass on it where it asks about the vault or
///   the registry (`currentKeyID` before listing, a registry read, any call of a publish), and defers the band where
///   it checks one part-way.
/// - `notPermitted` where the keyring does not serve the vault, or, for its own failure, an error the port does not
///   name (`SyncKeyringError.other`, or one of a type the engine does not know). Each is a stop, reported, with
///   nothing refused, kept aside or remembered.
///
/// `locked` and `unknownKey` are waits, never remembered. No answer to the other questions (`currentKeyID`,
/// `sealBand`, `signBand`, the registry reads) is remembered at all.
public protocol BandKeyring: Sendable {
    /// This keyring for one pass: once the vault has locked after this call, every key operation (`currentKeyID`,
    /// `sealBand`, `openBand`, `signBand`) answers `locked` for good, an unlock since or not
    /// (docs/02-architecture.md §7.11, "The keyring"). What a pass read before a lock is the old unlock's, and nothing
    /// is sealed or signed from it under the next one. The other questions need no key and are not bound. Called with
    /// the vault locked it binds to that state, and answers as the keyring does until the next lock.
    func bound() async -> any BandKeyring

    /// The ID of the vault key bands are sealed under now. Throws `SyncKeyringError.locked` when no key is resident,
    /// `unknownKey` when it holds none for the vault yet, and, by the port's rule above, `trustedKeyUnavailable` or
    /// `notPermitted` where it cannot tell yet, or knows it does not serve the vault. The engine asks this before it
    /// lists anything, and never remembers its answer.
    func currentKeyID(vaultID: UUID) async throws -> UUID

    /// Seals `payload` as an envelope bound to `context` (whose `keyID` names the key). Throws `locked` or
    /// `unknownKey`.
    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8]

    /// Opens an envelope whose expected context the engine derived from where it found it, after `Envelope.parse`
    /// against that context. Throws `locked`, `unknownKey` or `authenticationFailed`. The engine remembers
    /// `authenticationFailed` for the band's bytes, so it rests only on the envelope and the key its context names
    /// (the port's rule above); `trustedKeyUnavailable` and `notPermitted` are open to it as to `currentKeyID`.
    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8]

    /// Signs `BandObject.signedMessage(name:envelope:)` as this device, for an object at `name` it writes. A refusal
    /// here is never remembered: a publish reports a stop, or throws.
    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8]

    /// Checks that `signature` over `message` was made by `author` for the band `message` names in `vaultID`. Needs
    /// public keys only, so it works while locked. Its answers, by the port's rule above:
    /// - `untrustedAuthor` for an author the registry `verificationEpoch` holds does not list as registered and not
    ///   revoked; a revoked device's signature does not verify (decision 3's forward-only rule: what was accepted
    ///   before stays joined).
    /// - `authenticationFailed` for a signature that does not verify under the keys that registry holds, or a message
    ///   that names another band.
    /// - `trustedKeyUnavailable` where it cannot tell yet: no registry or account key to check against, or not yet
    ///   known whether this keyring serves the vault (the production keyring's unlisted vault, missing account row
    ///   and sharing state not yet loaded).
    /// - `notPermitted` for a vault it does not serve.
    ///
    /// Both of the first two are remembered for the band's bytes, so whether `author` may write to `vaultID` is
    /// either the epoch's (the registry) or one of the last two answers, never a refusal resting on other local state.
    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws

    /// Whose bands count for `vaultID` now: the registry's devices that may write to it (registered, not revoked), and
    /// which accounts' lists could not be read or disagree. The engine lists each counted device's bands by its
    /// prefix, and nothing else, so that a sync costs nothing for a device that stopped counting whose bands stay on
    /// the transport, nor for a name under an ID no registry lists (ADR 0011, "Retired bands"). A device whose registry
    /// entry has not arrived yet (registry lag) is listed once it has. Needs public state only, so it works while
    /// locked.
    ///
    /// Throws when this account's own registry cannot be read, never answers empty for it (review finding K10-1): a
    /// device missing from an answer has stopped counting, and every own band is then written again
    /// (docs/02-architecture.md §7.11, rule 3). A `StorageFailure` for the store; `SyncKeyringError.locked`,
    /// `trustedKeyUnavailable` or `unknownKey` where the read must wait (an anchor the Keychain withholds while the
    /// device is locked), which the engine takes as a wait (review finding R20-2: `locked` is reported as locked,
    /// `trustedKeyUnavailable` is a stop that names itself, `unknownKey` is thrown as it is); anything else for the
    /// rest (an anchor or signing key unreadable, a row it names missing), which the engine takes as the keyring's
    /// failure, a stop reported as `stoppedBy == .other`. Each stops the sync where it stands: every read comes before
    /// its step changes anything, so nothing is saved after it, and what earlier steps saved stands. Another member's
    /// registry that cannot be read is `BandTrust.unread`, not an error: one member's damage stops nobody else's sync.
    func trustedAuthors(vaultID: UUID) async throws -> BandTrust

    /// What this device checks a band of `vaultID` against, as opaque bytes of any length compared for equality only
    /// (the engine puts their length before them in its refusal epoch, `BandSyncEngine.refusalEpoch`, merge gate r1 on
    /// PR #25, finding 3): the registry entries it trusts and those it shows revoked, the IDs of the vault keys it
    /// holds, and every value of the keyring's own that its refusals for the bytes depend on (a signature's format and
    /// bounds, a domain: merge gate r3 on PR #24, whose `BandRefusalInputs` holds the engine's own). It changes
    /// whenever any of them does. A band refused for its bytes (a bad signature by a known author, a failed AEAD, a
    /// malformed payload) is not fetched again while its token and this stay as they were, and is fetched again once
    /// either moves (review finding 2). So it holds everything beyond the bytes that a refusal the engine remembers
    /// rests on, and a keyring never gives such a refusal on state it leaves out (the port's rule above). Needs no key;
    /// the production keyring hashes the registry, the key IDs and its refusal inputs (`VaultBandKeyring`,
    /// `BandKeyringRefusalInputs`). Leaving the keys out while locked costs a refetch at most. Throws as
    /// `trustedAuthors` does.
    func verificationEpoch(vaultID: UUID) async throws -> [UInt8]
}

/// The band engine's merger: a `RecordMerger` that can also open a version on its own
/// (docs/adr/0011-state-based-sync.md, "Phase 1 status", departure 7; review finding 3). The log engine stores a remote
/// version this device holds nothing of without opening it, and a band would then carry it on under the reader's own
/// signature; the band engine opens every version on arrival unless it already holds exactly those bytes, so a version
/// that does not open is kept aside, never stored or written into a band. Every kind a band carries has a merger that
/// conforms, and `KindRoutingBandMerger` hands each record to its kind's (docs/02-architecture.md §7.11). A protocol of
/// its own so that `SyncEngine` and its mergers are untouched.
public protocol BandRecordMerger: RecordMerger {
    /// Opens `record` as the record its storage location names (its ID, kind and vault, under the envelope context the
    /// engine has already checked) and decodes it. Throws `BandAdmissionError.doesNotOpen` if, and only if, the bytes
    /// are at fault: they do not open, do not decode, or decode to another record or vault. That is the one answer the
    /// engine takes as the bytes' (kept aside, and the band remembered refused for them). `SyncKeyringError.locked` or
    /// `unknownKey` where it cannot try now; anything else is the reader's own failure (review finding K4-1). From
    /// another device's band the version is kept aside and its band fetched again, as for a merge that failed; from
    /// this device's own band it is kept in the stash under this device, unopened, and the band is written without it
    /// until it opens (review finding R12-1), within that share of the stash, past which the band is held (R13-2).
    func admit(_ record: StoredRecord) async throws

    /// What `admit`'s answers depend on beyond the record's bytes, as opaque bytes compared for equality only (review
    /// finding R20-1): the codec each kind is opened with, and anything else that decides whether a version opens here.
    /// It changes whenever an answer of `doesNotOpen` could change. The engine adds it to the refusal epoch
    /// (`BandSyncState.refusalEpoch`), so a band remembered refused for a version that did not open is read again once
    /// it could open: a codec upgrade, as a keyring's epoch does for its keys. No default: a merger that answered
    /// nothing here would keep such bands unread for good. It is computed from what decides admission, by the code
    /// that decides it, never a constant resting on a convention (review of PR #24, finding M1: `ItemRecordMerger`'s
    /// `[0x01]` relied on every codec change moving `ItemCodec.schemaVersion`, which nothing enforced and the codec's
    /// own history does not follow). `ItemRecordMerger` answers its sealer's (`ItemSealer.admissionEpoch`, in
    /// production `ItemCodec.admission.epoch`), and the mergers of the other kinds their own codec's;
    /// `KindRoutingBandMerger` answers all of them together.
    var admissionEpoch: [UInt8] { get async }
    /// The number of the last edit of `device`'s that `record` says it contains; 0 for none. Asked to find what a
    /// device's own band has lost (docs/02-architecture.md §7.11, rule 3), and of a version another device carried
    /// while this store holds an edit of this device's own that never left (rule 7). It is the record's claim, which
    /// anyone who may write can make, so the engine only marks a band for it, or waits. It opens the version as `admit`
    /// does, moving nothing. No default: a merger that answered 0 would let an edit stay behind where nobody else can
    /// read it, and an older copy of this installation lose one without a trace.
    func known(of device: UUID, in record: StoredRecord) async throws -> UInt64
    /// The same of an erasure of `kind`: the highest write of `device`'s among what its authors had seen and, where the
    /// summary keeps each deletion it joins apart, `device`'s own deletions in it. 0 for a kind whose erasures say
    /// neither.
    func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64
    /// The devices whose deletions an erasure of `kind` joins, as it says: where one of them is read no more, the
    /// erasure may be all that is left of its deletion, whoever's stamp it has (docs/02-architecture.md §7.11, rule 3).
    /// Empty for a kind whose erasures name none. No default, for the reason `known` has none.
    func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID>
}

/// The one failure of `BandRecordMerger.admit` that is the bytes' (review finding K4-1).
public enum BandAdmissionError: Error, Equatable, Sendable {
    /// The version of this record does not open, does not decode, or decodes to another record or vault.
    case doesNotOpen(UUID)
}

extension ItemRecordMerger: BandRecordMerger {
    /// The sealer's (review of PR #24, finding M1): an item opens through its sealer's codec, whose limits, field kinds
    /// and decoding revision the sealer derives its epoch from; the merger's own check (the item is the one its row
    /// names) only narrows admission, and the keys are the keyring's, whose epoch holds them (review finding R20-1).
    public var admissionEpoch: [UInt8] { get async { await sealer.admissionEpoch } }

    /// Only a failure the sealer says is the row's (`ItemSealer.rowDoesNotOpen`), or an item that is not the one its
    /// row names, is `doesNotOpen`; everything else passes through as the reader's own (review finding K4-1). Opened
    /// through `ItemSealer.admitItem`, which moves nothing this device writes from: what is admitted may be stored
    /// nowhere (merge gate r3 on PR #24, the S62 failure).
    public func admit(_ record: StoredRecord) async throws {
        let opened: (id: UUID, vaultID: UUID)
        do {
            let item = try await sealer.admitItem(record)
            opened = (item.id, item.vaultID)
        } catch let error where sealer.rowDoesNotOpen(error) {
            throw BandAdmissionError.doesNotOpen(record.recordID)
        }
        guard opened.id == record.recordID, opened.vaultID == record.vaultID else {
            throw BandAdmissionError.doesNotOpen(record.recordID)
        }
    }

    /// The item's clock, read as every merge reads it (`ItemMerge.canonical`), so never above the row's version.
    public func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 {
        let origin = Revision(version: record.version, device: record.deviceID)
        return ItemMerge.canonical(try await sealer.admitItem(record), origin: origin).clock.entries[device] ?? 0
    }

    public func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
        let erasures = ItemErasures(summary: summary)
        let deletions = erasures.elements.filter { $0.device == device }.map(\.revision.version)
        return max(erasures.seen.entries[device] ?? 0, deletions.max() ?? 0)
    }

    public func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
        Set(ItemErasures(summary: summary).elements.map(\.device))
    }
}

/// The band engine's merger for a set of several kinds (docs/02-architecture.md §7.11; ADR 0011, "Phase 2 needs"):
/// every question about a record goes to the merger of its kind, so no record of one kind reaches another kind's
/// merger. `KindRoutingMerger` for the log, whose kinds' mergers need not be able to admit; here the type says they
/// are, so a kind whose merger could only merge cannot be given to a band engine.
public struct KindRoutingBandMerger: BandRecordMerger {
    private let mergers: [EnvelopeKind: any BandRecordMerger]
    /// What the log's router already does with a record of each kind, over the same mergers.
    private let router: KindRoutingMerger

    public init(_ mergers: [EnvelopeKind: any BandRecordMerger]) {
        self.mergers = mergers
        router = KindRoutingMerger(mergers)
    }

    /// Opens `record` through its own kind's merger. A kind with none is the reader's own failure
    /// (`KindRoutingMerger.NoMerger`), never the bytes': an engine carries no kind it has no merger for, so this is a
    /// configuration that is wrong, and the version is kept.
    public func admit(_ record: StoredRecord) async throws {
        guard let merger = mergers[record.kind] else { throw KindRoutingMerger.NoMerger(kind: record.kind) }
        try await merger.admit(record)
    }

    public func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 {
        guard let merger = mergers[record.kind] else { throw KindRoutingMerger.NoMerger(kind: record.kind) }
        return try await merger.known(of: device, in: record)
    }

    public func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
        guard let merger = mergers[kind] else { throw KindRoutingMerger.NoMerger(kind: kind) }
        return try await merger.known(of: device, inErasure: summary, kind: kind)
    }

    public func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
        guard let merger = mergers[kind] else { throw KindRoutingMerger.NoMerger(kind: kind) }
        return try await merger.deleters(inErasure: summary, kind: kind)
    }

    /// Each kind with the length and the bytes of its merger's epoch, in the order of the kinds' raw values
    /// (`KindRoutingMerger.admissionEpoch`): it moves when any of them does, and no two routings give the same bytes.
    public var admissionEpoch: [UInt8] { get async { await router.admissionEpoch } }

    public func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await router.merge(local: local, remote: remote)
    }

    public func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await router.erasureSummary(of: record)
    }

    public func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await router.resolveErasure(summary, of: record, above: version)
    }

    public func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await router.joinErasureSummaries(first, second, kind: kind)
    }
}
