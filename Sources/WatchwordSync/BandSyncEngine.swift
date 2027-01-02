import Foundation
import WatchwordEnvelope
import WatchwordStore

/// The band engine's settings (docs/adr/0011-state-based-sync.md). Prototype phase 1.
public struct BandSyncConfiguration: Sendable {
    /// The record kinds this device carries, with the schema versions it reads of each (one is bound into every record
    /// envelope's context). A device joins only these kinds; its own bands carry others on unread
    /// (`BandSyncState.stash`).
    public var schemaVersions: [EnvelopeKind: ClosedRange<UInt64>]
    /// The set of bands the engine reads and writes: one engine per vault and set (ADR 0011, "Two sets"), whose
    /// `schemaVersions` are for the set's kinds (`BandSet.kinds`).
    public let set: BandSet
    /// N: how many bands each device keeps of the set (ADR 0011, "Band count"). A power of two; part of the format.
    public var bandCount: Int
    /// Copies of one band name fetched and checked; more are counted, not read.
    public var maximumCopiesPerBand = 16
    /// Conditional writes of one band that lose the compare-and-swap before the publish gives up for this sync.
    public var maximumPutAttempts = 4
    /// Writes of one own band whose outcome may be unknown at a time (`BandSyncState.tried`, §7.11, rule 7). With as
    /// many, no other write of the band is made: the last is put again as it is until one of them is known to be on
    /// the store. So a provider that reports failures and then shows a write it had dropped always shows a known one,
    /// and cannot make this installation take itself for an older copy.
    public var maximumUnresolvedPuts = 8
    /// Record versions and erasure stamps above this are kept aside, never stored (review finding U5, as
    /// `SyncConfiguration.maximumVersion`): far from `UInt64.max`, so no record can be frozen by a version with no room
    /// above it. Part of the band format: a refusal above it is the bytes' alone (`refusesTheEntry`), so it is never
    /// raised without a format bump (review finding R19-4). A row this device already holds above it is left out of its
    /// bands and reported (`BandSyncReport.rowsAboveCeiling`): every reader would refuse it.
    public var maximumVersion: UInt64 = 1 << 62
    /// Versions more than this far above the highest this device holds in the vault are kept aside rather than stored
    /// (U5's implausible jumps, as `SyncConfiguration.maximumVersionJump`), and tried again, lowest first, once the
    /// rest of the pull is joined. A device that holds nothing of the vault takes what it reads as its baseline (Z25).
    public var maximumVersionJump: UInt64 = 1 << 20
    /// Records kept aside per writing device (`BandSyncState.quarantine`); past it a record is not kept on this device,
    /// and the report counts it (`quarantineFull`).
    public var maximumQuarantinedPerDevice = 256
    /// Entries of a kind this device does not carry kept per carrying device (`BandSyncState.stash`), and the bytes
    /// they take (review Info E): a carrier's share is these, once for itself and once more for each other carrier the
    /// stash has entries of that does not count now, whose entries it may be handing on (review finding R5-5). Past it
    /// a band's entries for a record are not kept on this device (the earlier ones stay), and the report counts them
    /// (`stashFull`); they stay in the carrier's bands, and that band is fetched again at the next sync (review finding
    /// R6-4). What this device keeps for its own bands has no carrier's share. What they hand on is replaced by each
    /// later copy read whole, record by record: a record a later copy does not carry keeps its entries, which may be
    /// waiting for room (`BandSyncState.handOnWaiting`; review finding R15-3). What they carry beside (versions opened
    /// here whose join failed) is written into them as far as `maximumBandLength` allows, and stays in the stash until
    /// its join succeeds, bounded by nothing else (review finding R14-2). The versions its own bands held that it has
    /// not opened, which are kept out of them (review finding R12-1), have a share of their own, these bounds times `(1
    /// + R)^2` for R such carriers, past which their band is held instead (review finding R13-2,
    /// `BandSyncReport.ownStashFull`).
    public var maximumStashedPerDevice = 4096
    public var maximumStashedBytesPerDevice = 16 << 20

    /// `bandCount` is the set's (`BandSet.bandCount`) unless a test gives another.
    public init(
        schemaVersions: [EnvelopeKind: ClosedRange<UInt64>], set: BandSet = .items, bandCount: Int? = nil
    ) {
        let count = bandCount ?? set.bandCount
        precondition(BandFormat.bandCounts.contains(count), "a band count must be a power of two up to 256")
        self.schemaVersions = schemaVersions
        self.set = set
        self.bandCount = count
    }

    /// The most one band object may be: by default `BandFormat.maximumBandLength`, a full envelope, a signature and the
    /// container (SEC9: an envelope is at most `Envelope.maximumLength`). A device never writes a band above it
    /// (`BandSyncReport.ownBandsTooLarge`), so a copy of an own band above it is not this device's and may be replaced
    /// unread (review finding N3), and a copy of another device's band above it is refused unread (`overLengthLimit`,
    /// review finding R8-4). Open question 2 is what a device does when its join of a band would pass it. Settable for
    /// tests; every device of a vault must use the same value, and it is part of the refusal epoch, so a reader whose
    /// limit changes reads again what it refused for it.
    public var maximumBandLength = BandFormat.maximumBandLength
}

/// Every value a refusal of a band or record for its bytes (`BandSyncEngine.isIntrinsic`) is checked against, besides
/// the keyring's verification epoch and the merger's admission, read from the constants and settings the checks
/// themselves read (merge gate r3 on PR #24: the refusal epoch held the band format, the kinds, the band limit and the
/// admission, and missed the envelope header version, the entry and erasure caps, the ceiling and the kind ranges, so
/// a later build that moved one of those without a band-format bump left a band refused under it unread after the
/// upgrade, M1's failure). Derived, not asserted beside them: a change to any of these moves the epoch by itself.
///
/// - The band and envelope formats' versions (`BandFormat.version`, `EnvelopeHeader.currentVersion`): what no value
///   names (each format's grammar: magic, field layout, flags, the canonical AAD) changes only with one of them.
/// - The envelope cap (`Envelope.maximumLength`, `tooLarge`) and the container's signature allowance
///   (`BandObject.maximumSignatureLength`, `signatureTooLong`), directly and not only through the default band limit.
/// - The band limit (`overLengthLimit`), the copies read under one name (`copiesLeftUnread`), the caps of an entry's
///   envelope and erasure summary (`RecordFormat.maximumEntryEnvelopeLength` and `maximumErasureLength`:
///   `entryTooLarge`, `erasureTooLarge`, and `checkRecord`'s parse), and U5's ceiling (`maximumVersion`,
///   `versionAboveCeiling`).
/// - The record kinds a band may hold (`BandPayload.recordKinds`, `notARecordKind`), the raw values a reader passes
///   over unknown (`EnvelopeKind.ignorableRawValues`, `unsupportedRecordKind`), and the kinds carried with the whole
///   range of schema versions read of each (a record's context): a record refused as later is read again once the range
///   reaches it, and one below the range once the range is extended down to it.
///
/// Not here: the band count, which is fixed for the state (a different one is `bandCountChanged`, the state refused),
/// and the set, one state for each, so neither can move under a remembered refusal.
struct BandRefusalInputs: Hashable, Sendable {
    var bandFormat: UInt8
    var envelopeVersion: UInt16
    var maximumEnvelopeLength: Int
    var maximumSignatureLength: Int
    var maximumBandLength: Int
    var maximumCopiesPerBand: Int
    var maximumEntryEnvelopeLength: Int
    var maximumErasureLength: Int
    var maximumVersion: UInt64
    var recordKinds: Set<UInt8>
    var ignorableKinds: ClosedRange<UInt8>
    var schemaVersions: [UInt8: ClosedRange<UInt64>]

    init(configuration: BandSyncConfiguration) {
        bandFormat = BandFormat.version
        envelopeVersion = EnvelopeHeader.currentVersion
        maximumEnvelopeLength = Envelope.maximumLength
        maximumSignatureLength = BandObject.maximumSignatureLength
        maximumBandLength = configuration.maximumBandLength
        maximumCopiesPerBand = configuration.maximumCopiesPerBand
        maximumEntryEnvelopeLength = RecordFormat.maximumEntryEnvelopeLength
        maximumErasureLength = RecordFormat.maximumErasureLength
        maximumVersion = configuration.maximumVersion
        recordKinds = Set(BandPayload.recordKinds.map(\.rawValue))
        ignorableKinds = EnvelopeKind.ignorableRawValues
        schemaVersions = Dictionary(
            uniqueKeysWithValues: configuration.schemaVersions.map { ($0.key.rawValue, $0.value) })
    }

    /// The format byte, every number as eight little-endian bytes, then each set counted and in order, so that the
    /// encoding is injective and two inputs that differ never give the same bytes.
    var bytes: [UInt8] {
        var out: [UInt8] = [bandFormat]
        for value in [
            UInt64(envelopeVersion), UInt64(clamping: maximumEnvelopeLength), UInt64(clamping: maximumSignatureLength),
            UInt64(clamping: maximumBandLength), UInt64(clamping: maximumCopiesPerBand),
            UInt64(clamping: maximumEntryEnvelopeLength), UInt64(clamping: maximumErasureLength), maximumVersion,
        ] {
            out += RecordFormat.littleEndian(value)
        }
        out += [ignorableKinds.lowerBound, ignorableKinds.upperBound]
        out += RecordFormat.littleEndian(UInt64(recordKinds.count)) + recordKinds.sorted()
        out += RecordFormat.littleEndian(UInt64(schemaVersions.count))
        for (kind, versions) in schemaVersions.sorted(by: { $0.key < $1.key }) {
            out += [kind] + RecordFormat.littleEndian(versions.lowerBound)
            out += RecordFormat.littleEndian(versions.upperBound)
        }
        return out
    }
}

public enum BandSyncError: Error, Equatable, Sendable {
    /// `sync`, `pull`, `publish` or `erase` was called while another of them was running.
    case syncInProgress
    /// The stored state is for another band count: a different N is a later format (ADR 0011, decision 1).
    case bandCountChanged(stored: Int, configured: Int)
    /// No counter above the last one exists.
    case counterExhausted
    /// The store lists none of this device's bands although it has held some: a reset (§7.10), whether this device's
    /// enrolment had ended or not. Nothing is uploaded unasked; phase 2 wires the person's answer (open question 4).
    case resetSuspected
    /// The store holds, under this own band's name, a band that this device ID signed and this state did not write
    /// (docs/02-architecture.md §7.11, rule 7): this installation was put back to an earlier moment, or runs twice, or
    /// lost its state. Nothing of that band was joined, nor, where a pull met it, of any other device's, and nothing
    /// was written after: an edit made here since would carry a number the other life has used, and a join would take
    /// one for the other. The person's work is all still in the store. The way on is a new device ID that takes the
    /// rows over (ADR 0011, decision 2), which is the session's; until then every sync ends here.
    case olderCopy(BandLocation)
}

/// Why a band was ignored whole (ADR 0011, "Band contents and integrity").
public enum BandRejectionReason: Sendable, Equatable {
    case format(BandFormatError)
    case envelope(EnvelopeError)
    case keyring(SyncKeyringError)
    /// The payload names another vault, device, index, count or counter than where it was found and what its container
    /// and context say.
    case locationMismatch
    /// A record's envelope claims another record, vault, kind, key or version than its entry: a swap inside a validly
    /// signed band. The record alone is kept aside.
    case recordContextMismatch(UUID)
    /// A record that is what its entry names in everything but its schema version, which is above every version this
    /// build reads for its kind: a later version of the app wrote it. The record alone is kept aside, and the report
    /// asks for an update (`requiresNewerVersion`).
    case laterSchemaVersion(UUID)
    /// A version or an erasure in another device's band that claims an edit of this device's which it has not sent,
    /// while it holds one that it has not (docs/02-architecture.md §7.11, rule 7; `BandSyncReport.claimsWaiting`). It
    /// waits for this device's next write of the band; nothing of it is kept aside.
    case claimsUnsentEdit(UUID)
    /// A record whose ID puts it in another band than the one it was found in
    /// (`BandFormat.band(of:vaultID:bandCount:)`, the same on every device and for ever). The record alone is kept
    /// aside.
    case wrongBand(UUID)
    /// A record version that does not open, does not decode, or decodes to another record (`BandRecordMerger.admit`
    /// threw `BandAdmissionError.doesNotOpen`). The record alone is kept aside.
    case recordDoesNotOpen(UUID)
    /// The merger could not say whether a record version opens: `admit` failed for a reason of the reader's own (review
    /// finding K4-1). From another device's band the record alone is kept aside, and its band is fetched again next
    /// sync; from an own band the version is kept for the band in the stash, unopened, and the band is written without
    /// it until it opens (a version that has not opened is never carried on, decision 7; and it costs that version
    /// alone, review finding R12-1). Past the share of such versions it is not stashed, and the band is held instead,
    /// not written over the copy that holds it (`ownStashFull`, review finding R13-2).
    case admissionFailed(UUID)
    /// A record version or erasure stamp above `maximumVersion` (U5). The record alone is kept aside.
    case versionAboveCeiling(UUID)
    /// A record version or erasure stamp more than `maximumVersionJump` above what this device holds (U5), after the
    /// rest of the pull was joined. The record alone is kept aside, and its band is fetched again next sync.
    case versionOutOfReach(UUID)
    /// The merger could not join a record that opens (its join does not fit in one record, or the merge failed). The
    /// record alone is kept aside, and its band is fetched again next sync.
    case mergeFailed(UUID)
    /// The merger returned a result the engine must not store. The record alone is kept aside, and its band is fetched
    /// again next sync.
    case invalidMergeResult(UUID)
    /// A copy of another device's band over this reader's `maximumBandLength`, not read (review finding R8-4): a writer
    /// whose limit is higher (a later version, a version skew) or A1's junk. The band is not accepted: it is held by
    /// its token, as a refusal for its bytes is, and read again once the token moves or the reader's refusal epoch
    /// does, which includes the limit. An own band's copy over the limit is not this device's and is reported apart
    /// (`ownCopiesOversized`).
    case overLengthLimit
    /// Another device's band of which the transport holds more copies than this reader reads under one name
    /// (`maximumCopiesPerBand`): those left may hold what the ones read do not. What was read is joined, and the band
    /// is refused, held by its token, as for a copy over the limit: the token covers every copy, so reading it again
    /// before it moves would take the same ones. An own band with copies left is not written over, and is reported
    /// apart (`ownBandsNotJoined`).
    case copiesLeftUnread
}

public struct BandRejection: Sendable, Equatable {
    public var name: String
    public var reason: BandRejectionReason

    public init(name: String, reason: BandRejectionReason) {
        self.name = name
        self.reason = reason
    }
}

/// What one pull or publish did.
public struct BandSyncReport: Sendable {
    /// Listing entries returned, duplicates included.
    public var listed = 0
    /// Names fetched (each counts once, whatever its copies).
    public var fetched = 0
    /// Copies whose signature was checked.
    public var verified = 0
    /// Copies decrypted.
    public var opened = 0
    /// Copies joined whole.
    public var joined = 0
    /// Records whose stored row or erasure changed.
    public var applied = 0
    /// Copies ignored whole for failing a check of the band itself (P6).
    public var rejected: [BandRejection] = []
    /// Records of copies that passed every check of the band and failed one of their own (their context, their band,
    /// opening, U5's ceiling and jump, the merge), each kept aside alone while the rest of the copy was joined (review
    /// finding 3).
    public var recordsRefused: [BandRejection] = []
    /// Records refused that the quarantine had no room for (`maximumQuarantinedPerDevice`): not kept on this device.
    public var quarantineFull = 0
    /// The carriers whose share of the quarantine was full (`quarantineFull`), as the log engine's `quarantineDropped`
    /// names them (Z38), so that phase 2's screen can say whose versions were not kept (review finding R8-1). Once such
    /// a carrier is revoked, what it carried and this device did not keep is on no band a reader fetches: the accepted
    /// residual of ADR 0011's invariant.
    public var quarantineFullCarriers: Set<UUID> = []
    /// Bands joined although below the high-water mark for their device and band: a rollback, reported.
    public var rollbacks: [BandLocation] = []
    /// Bands held below the counter a later band of their device says they reached: frozen, reported.
    public var frozen: [BandLocation] = []
    /// Bands this reader expects that the listing lacks: withheld or deleted, reported. Of another device that counts
    /// and whose bands it has read, every one; of this device's own, those the store has held.
    public var missing: [BandLocation] = []
    /// A band or record of a later format, of a later schema version or of an unknown critical kind was refused alone,
    /// or an own band is of a later format and is kept as it is (`ownBandsLater`).
    public var requiresNewerVersion = false
    /// Own bands a later version of the app wrote, signed for their place: never written over, so this device's changes
    /// in them wait for the update (docs/02-architecture.md §7.11, rule 6). The other bands go on.
    public var ownBandsLater: [BandLocation] = []
    /// Records whose row here is above `maximumVersion` (only a damaged or edited store holds one): left out of this
    /// device's bands, which every reader would otherwise refuse them from, and kept in the store.
    public var rowsAboveCeiling: [RecordKey] = []
    /// Records of an ignorable kind this version does not carry, passed over unread (ADR 0009) and kept byte for byte
    /// (`BandSyncState.stash`, review finding N5). Phase 2 has a version that learns the kind fetch every band once
    /// again, whatever its token, and join what it kept.
    public var passedOver = 0
    /// Passed-over entries the stash had no room for (`maximumStashedPerDevice`, `maximumStashedBytesPerDevice`): not
    /// kept on this device, and still in their carrier's bands.
    public var stashFull = 0
    /// Bands a full share of the stash left unaccepted that this sync did not fetch again, because their token, the
    /// refusal epoch and their carrier's room in the stash are as they were when they were refused (review finding
    /// R7-3): fetched again once any of them moves. What they hold that was not kept stays in their carrier's bands.
    public var stashFullWaiting: [String] = []
    /// Entries an own band keeps beyond the store's records (versions carried beside them, and what this device hands
    /// on) that the band had no room for beside the store's records (ADR 0011, the invariant; review findings R5-6 and
    /// R6-1): kept in the stash, and the band is written again at the first publish whose fit could differ
    /// (`BandSyncState.handOnWaiting`, review finding R6-2). Lost with the stash (A8), as the ADR says.
    public var handOnDeferred = 0
    /// Devices whose bands could not be listed (review finding R5-4): left for the next sync, and expected of nothing
    /// this one (`missing`). This device's own, at a publish, keeps every band unwritten.
    public var listingsDeferred: [UUID] = []
    /// This device's own bands could not be listed (review Info I): nothing is written until they can be, since only
    /// the listing tells a reset from a deleted band (open question 4), so no edit of this device's reaches anyone
    /// meanwhile. Its own report, beside `listingsDeferred`, because it is the one listing failure that stops this
    /// device publishing: A1 can cause it for good by planting names under the prefix (`listingTooLarge`), and the
    /// person must be told that their changes are not leaving the device. The listing error, as the transport gave it.
    public var ownBandsUnlisted: SyncTransportError?
    /// Bands this sync left for later: a copy that could not be read now (a fetch that failed, a key this device does
    /// not hold yet, the vault locked; another device's band holding a version that waits for a key), or an own band
    /// held past the share of unopened versions, which was read whole. An own band's version this device has not opened
    /// is not here: it costs that version alone (review finding R12-1), named in `recordsRefused` and `unopenedHeld`,
    /// and its band is written without it; only past the share of such versions is its band held, and named here
    /// (`ownStashFull`, review finding R13-2). A list of occasions, not a set (review finding R15-2): another device's
    /// band is named once for each record or passed-over entry in it that waits, and a band is named once by each pass
    /// that leaves it, so a held band, which a sync fetches at the pull and again at the publish's join, is named twice
    /// by a `sync()` whose pull neither locked nor stopped (after one that did, `sync()` publishes nothing).
    public var deferred: [String] = []
    /// The vault locked part-way: reported wherever a keyring or merger call of the pass met it (review K5-2). What was
    /// committed before is kept, and no further keyring or merger call is made; nothing more is fetched, opened or
    /// written.
    public var locked = false
    /// The keyring's answer about the vault itself that ended this pass (review K1-2; ADR 0011, "Phase 1 status"). The
    /// engine asks once, before it lists anything (`currentKeyID`), where `notPermitted` (bands do not serve the vault:
    /// a shared vault, docs/02-architecture.md §7.11), `trustedKeyUnavailable` (not known yet whether they do) and
    /// `other` (a failure the port does not name, an error of a type it does not know, or an answer of a known type the
    /// port does not give to this question, such as `authenticationFailed`: review K6-6) each stop it. Part-way, what
    /// stops depends on where it is met (review K5-5): at a keyring call of a pull, `notPermitted` and `other`
    /// (`trustedKeyUnavailable` there defers the band, and the pull reads on); at a keyring call of a publish, all
    /// three (`keyed`: a publish that cannot seal or sign cannot write); at a merger call, `notPermitted` alone (the
    /// merger's other failures are the record's, `recordDoesNotOpen`, or the reader's own, `admissionFailed` and
    /// `mergeFailed`). A stop leaves the band in hand unjoined, nothing of it kept aside or remembered, and nothing
    /// more fetched or written. The next sync asks again. Only what a keyring or merger call threw is a stop (review
    /// K4-2), and one thing more: a record store error that is not a `StorageFailure`, of whatever type, outside the
    /// port's contract, which ends the pass at every record store call of a pull or publish, reported as `.other`
    /// (`stored`, review K6-2 and K7-1; it says "a failure the port does not name", not which component failed). A
    /// store's `locked` or `notPermitted` is `.other` too, and sets no `locked`: the record store holds no key, so only
    /// the keyring says the vault is locked. A failure of local storage the port names (a `StorageFailure`) and any
    /// failure of the state store are thrown, in a publish as in a pull: a stop promises the saved state as committed
    /// before the band in hand, which a failing state store cannot keep (review K7, accepted). `locked` is reported
    /// beside a stop and never hidden by one, a publish's join of its own band included (review K7-3): the first met
    /// ends the pass, and where a report carries both no publish follows (§7.11). Every stop leaves the saved state as
    /// it was committed before the band in hand.
    public var stoppedBy: SyncKeyringError?
    /// Own bands the transport does not call settled yet (`BandFetch.settled`), by location: what this device wrote
    /// there does not count as sent, and the band is not written again until it has settled. Listed at every sync until
    /// then.
    public var ownBandsUnsettled: [BandLocation] = []
    /// Own bands with as many writes of unknown outcome as they may have
    /// (`BandSyncConfiguration.maximumUnresolvedPuts`) at the end of this pass: no new write of them is made, so later
    /// edits in them stay on this device, marked, until the last of those writes, which every sync puts again, lands.
    public var ownBandsUnresolved: [BandLocation] = []
    /// Own bands whose write the transport refused for a reason of that band's alone (`SyncTransportError.stopsSync` is
    /// false): each stays marked and is written again at the next sync, and the bands after it were written.
    public var ownBandsRefused: [BandLocation] = []
    /// Own bands not uploaded because what would have been written is what the store holds already, by index.
    public var bandsAlreadyThere: [Int] = []
    /// Records whose version or erasure in another device's band claims an edit of this device's that this device has
    /// not sent, while it holds one that it has not (`BandRejectionReason.claimsUnsentEdit`): not joined, and the band
    /// read again at the next sync. They wait for this device's next write of that record's band, and so for as long
    /// as that band cannot be written (`ownBandsTooLarge`, `ownBandsUnsettled`, `ownBandsUnresolved`).
    public var claimsWaiting: [RecordKey] = []
    /// The store changed under a band's join (the person saved meanwhile): nothing of that band was applied, and the
    /// next sync fetches it again. Each band's join is committed alone, so the other bands stand (review finding 15).
    public var storeChanged = false
    /// Own bands written, by index.
    public var bandsWritten: [Int] = []
    /// Own bands left dirty because this sync could not join every copy the transport holds under the name (copies past
    /// `maximumCopiesPerBand`, a copy deferred, a fetch that failed or was withheld): never written over what was not
    /// read (P3; review findings 5 and 6).
    public var ownBandsNotJoined: [BandLocation] = []
    /// Own bands with copies over `maximumBandLength`: never this device's, which writes nothing that large, so not
    /// genuine, and replaced unread by the band's next write (review finding N3).
    public var ownCopiesOversized: [BandLocation] = []
    /// Own bands left dirty because their join is over `maximumBandLength`: not written, since no reader could read
    /// them (open question 2).
    public var ownBandsTooLarge: [BandLocation] = []
    /// Records an own band keeps a version of beside the store's that this device could not join (a merge that failed,
    /// an invalid merge result, a version out of reach), at every write of the band, and at a write the band's size
    /// prevented: the versions stay in the stash and, as far as the fit has room, in the band, side by side, until a
    /// join succeeds (ADR 0011, the invariant; review findings N2, R5-1 and R6-1). Those that did not fit are also
    /// counted in `handOnDeferred`. Nothing is held back from a band any more: every row the store holds is written,
    /// whoever wrote it (review Info C).
    public var carriedUnjoined: [RecordKey] = []
    /// Records of a kind this device carries whose version the stash keeps for an own band (carried beside the store's
    /// row, or handed on) and that this device has not opened (`StashedEntries.opened`): held from the band at each of
    /// its writes, and at a write its size prevented, because only a version this device opened is written under its
    /// signature (decision 7; review finding R10-1). The pull that fails to open one names it in `recordsRefused`; it
    /// is tried again at every pull, and its band is written once it opens.
    public var unopenedHeld: [RecordKey] = []
    /// Versions of this device's own bands that it has not opened and that the share of such versions had no room for
    /// (review finding R13-2; `maximumStashedPerDevice`): not kept in the stash. Their band is not written over the
    /// copy that holds them (K4-1's hold): it is named in `deferred`, and at a publish in `ownBandsNotJoined`, and
    /// fetched again at every sync until the versions fit or open. This device's own edits in that band wait meanwhile.
    public var ownStashFull: [RecordKey] = []
    /// Bytes uploaded in bands.
    public var uploadedBytes = 0
    /// Conditional writes that lost the compare-and-swap and were joined and written again.
    public var lostCompareAndSwap = 0

    public init() {}

    mutating func noteClaimWaiting(_ key: RecordKey) {
        if !claimsWaiting.contains(key) { claimsWaiting.append(key) }
    }

    mutating func absorb(_ other: BandSyncReport) {
        listed += other.listed
        fetched += other.fetched
        verified += other.verified
        opened += other.opened
        joined += other.joined
        applied += other.applied
        rejected += other.rejected
        recordsRefused += other.recordsRefused
        quarantineFull += other.quarantineFull
        quarantineFullCarriers.formUnion(other.quarantineFullCarriers)
        rollbacks += other.rollbacks
        frozen += other.frozen
        missing += other.missing
        requiresNewerVersion = requiresNewerVersion || other.requiresNewerVersion
        ownBandsLater += other.ownBandsLater.filter { !ownBandsLater.contains($0) }
        rowsAboveCeiling += other.rowsAboveCeiling.filter { !rowsAboveCeiling.contains($0) }
        ownBandsUnsettled += other.ownBandsUnsettled.filter { !ownBandsUnsettled.contains($0) }
        ownBandsUnresolved += other.ownBandsUnresolved.filter { !ownBandsUnresolved.contains($0) }
        ownBandsRefused += other.ownBandsRefused.filter { !ownBandsRefused.contains($0) }
        bandsAlreadyThere += other.bandsAlreadyThere
        claimsWaiting += other.claimsWaiting.filter { !claimsWaiting.contains($0) }
        passedOver += other.passedOver
        stashFull += other.stashFull
        stashFullWaiting += other.stashFullWaiting
        handOnDeferred += other.handOnDeferred
        listingsDeferred += other.listingsDeferred
        ownBandsUnlisted = ownBandsUnlisted ?? other.ownBandsUnlisted
        deferred += other.deferred
        locked = locked || other.locked
        stoppedBy = stoppedBy ?? other.stoppedBy
        storeChanged = storeChanged || other.storeChanged
        bandsWritten += other.bandsWritten
        ownBandsNotJoined += other.ownBandsNotJoined
        ownCopiesOversized += other.ownCopiesOversized
        ownBandsTooLarge += other.ownBandsTooLarge
        carriedUnjoined += other.carriedUnjoined
        unopenedHeld += other.unopenedHeld
        ownStashFull += other.ownStashFull.filter { !ownStashFull.contains($0) }
        uploadedBytes += other.uploadedBytes
        lostCompareAndSwap += other.lostCompareAndSwap
    }
}

/// State-based sync over banded files (docs/adr/0011-state-based-sync.md, decision 1), beside `SyncEngine`, which it
/// does not touch. Prototype phase 1: no `VaultSession` integration, no persistence, no staging while locked.
///
/// Each device keeps N bands per vault and set on a `BandTransport`, each holding the device's joined state of the
/// records whose ID falls in it. Nothing is a log: there is no sequence to keep, no gap to stop at, no snapshot.
///
/// The rule it keeps is docs/02-architecture.md §7.11, rule 3: when a publish ends with no own band marked, whatever
/// this device's store holds can be read, under the current key, from the bands of devices that count. So what could
/// have ended that marks the bands it may have ended it for, in the state the same save keeps:
///
/// - all of them: a current key that is not the one they were written under, a device that stopped counting, an account
///   whose device lists newly disagree (`settleBasis`), and a state that starts again (`startAgain`);
/// - one: an own edit or erasure; something joined from a band under another key, or from a band of an account whose
///   lists disagree; and another device's band that lacks what that device itself wrote (`fetchAndJoin`).
///
/// - `publish` writes the marked bands (lazily: merging alone is no reason to write), each with a new counter and the
///   table of the device's band counters, through a conditional replacement that, if it loses, fetches what is there,
///   joins it and writes again. A band's index never changes, so each write contains what it replaces.
/// - `pull` lists the bands of each device the registry trusts, and its own; skips every band whose token has not moved
///   since it was last accepted; checks the container, the kind and the context before decryption, the signature, then
///   the AEAD, the payload, and each record's own context and band, in that order; ignores whole any copy that fails a
///   check; joins every record of every copy that passes through the `RecordMerger`; joins a band below the high-water
///   mark and reports it; and commits the join to the store conditionally on the rows it read.
/// - The bands of a device that stopped counting are never fetched again; what this device joined of them is in its own
///   bands, all written again. They stay on the transport: retired-ID clean-up is deferred (ADR 0011).
///
/// Erasures are part of the joined state (ADR 0011, "Deletions"). `erase` is this device's own permanent deletion.
public actor BandSyncEngine {
    public let vaultID: UUID
    public let deviceID: UUID
    public let store: any RecordStore
    public let stateStore: any BandStateStore
    public let transport: any BandTransport
    public let keyring: any BandKeyring
    /// `keyring` for the pass under way, which ends with the unlock it began in (`BandKeyring.bound`).
    private var passKeyring: any BandKeyring
    public let merger: any BandRecordMerger
    public let configuration: BandSyncConfiguration

    private var running = false
    /// What this engine last joined of each own band that it then decided too large (review finding R9-1), by index:
    /// what lets a later publish decide the band too large from the store alone, without fetching its own copy again.
    /// In memory only: a new engine fetches each such band once.
    private var joinedOwnCopies: [Int: JoinedOwnCopy] = [:]

    public init(
        vaultID: UUID, deviceID: UUID, store: any RecordStore, stateStore: any BandStateStore,
        transport: any BandTransport, keyring: any BandKeyring, merger: any BandRecordMerger,
        configuration: BandSyncConfiguration
    ) {
        self.vaultID = vaultID
        self.deviceID = deviceID
        self.store = store
        self.stateStore = stateStore
        self.transport = transport
        self.keyring = keyring
        passKeyring = keyring
        self.merger = merger
        self.configuration = configuration
    }

    // MARK: - Entry points

    /// A pull, then a publish of whatever own writes changed.
    @discardableResult
    public func sync() async throws -> BandSyncReport {
        try await exclusively {
            var state: BandSyncState
            do {
                state = try await self.loadSettledState()
            } catch let stop as StoreStop {
                return Self.stopped(by: stop)
            }
            var report = try await self.pull(state: &state)
            // A band whose join met a save is fetched again next time; it holds nothing back from publishing, which
            // joins each own band again before writing it.
            if !report.locked, report.stoppedBy == nil {
                report.absorb(try await self.publish(state: &state))
            }
            return report
        }
    }

    @discardableResult
    public func pull() async throws -> BandSyncReport {
        try await exclusively {
            var state: BandSyncState
            do {
                state = try await self.loadSettledState()
            } catch let stop as StoreStop {
                return Self.stopped(by: stop)
            }
            return try await self.pull(state: &state)
        }
    }

    @discardableResult
    public func publish() async throws -> BandSyncReport {
        try await exclusively {
            var state: BandSyncState
            do {
                state = try await self.loadSettledState()
            } catch let stop as StoreStop {
                return Self.stopped(by: stop)
            }
            return try await self.publish(state: &state)
        }
    }

    /// This device's own permanent deletion of a record (PRD F7.6): what it had seen of the record becomes an erasure,
    /// joined with any it knows, the row is deleted conditionally on the version read, and the record's band is
    /// written at the next publish. In Z28's order (review finding 11): the erasure and the dirty band are recorded
    /// first, with the deletion pending, then the deletion commits, then the pending mark goes. A stop in between
    /// leaves the erasure recorded and the deletion applied again at the next load (`settlePendingErasures`); a save
    /// that landed meanwhile withdraws it. Phase 2 decides whether `VaultSession`'s deletions keep going through a
    /// recording store instead, and signs the recorded erasure as the log signs its prepared tombstone.
    public func erase(_ key: RecordKey) async throws {
        try await exclusively {
            var state: BandSyncState
            do {
                state = try await self.loadSettledState()
            } catch let stop as StoreStop {
                // No stop here (review K6-2): what the store threw, as every other failure of `erase`.
                throw stop.error
            }
            guard let row = try await self.store.record(key), row.vaultID == self.vaultID else { return }
            // An erasure stamped above U5's ceiling would be refused by every reader for good (review note I4).
            let (next, overflow) = row.version.addingReportingOverflow(1)
            guard !overflow, next <= self.configuration.maximumVersion else { throw ItemMergeError.versionOverflow }
            let summary = try await self.merger.erasureSummary(of: row)
            let previous = state.erasures[key]
            let erasure = try await self.joined(
                previous,
                Erasure(stamp: RecordStamp(version: next, device: self.deviceID, deleted: true), summary: summary),
                kind: key.kind)
            let band = self.band(of: key.recordID)
            let wasDirty = state.dirtyBands.contains(band)
            let ownBefore = state.ownErasures[key]
            state.pendingErasures[key] = PendingErasure(rowVersion: row.version, previous: previous)
            state.erasures[key] = erasure
            state.ownErasures[key] = OwnErasure(latest: next, sent: ownBefore?.sent ?? 0)
            state.dirtyBands.insert(band)
            try await self.stateStore.saveBandState(state)
            do {
                try await self.store.commit(StoreChange(conditionalDeletions: [row]))
            } catch RecordStoreError.versionConflict(let recordID) {
                // The person saved meanwhile: nothing was deleted, so nothing is recorded.
                state.erasures[key] = previous
                state.ownErasures[key] = ownBefore
                state.pendingErasures[key] = nil
                if !wasDirty { state.dirtyBands.remove(band) }
                try await self.stateStore.saveBandState(state)
                throw RecordStoreError.versionConflict(recordID: recordID)
            }
            state.pendingErasures[key] = nil
            try await self.stateStore.saveBandState(state)
        }
    }

    /// Starts again in a store that lost this device's bands (docs/02-architecture.md §7.10 and §7.11, rule 3): what a
    /// screen calls on the person's yes after `BandSyncError.resetSuspected`, never a sync and never a timer. Every
    /// band of every device is read again whatever its token (a new store may give an old token to other bytes), every
    /// own band is marked, and the device enrols again, so that the next publish writes them all without a listing that
    /// names one. What says what this device did is kept: its counter and its bands' own, what it published, its
    /// erasures, the quarantine, the stash, whose bands counted and the key they were written under.
    public func startAgain() async throws {
        try await exclusively {
            var state: BandSyncState
            do {
                state = try await self.loadSettledState()
            } catch let stop as StoreStop {
                throw stop.error
            }
            state.enrolled = false
            state.enrolledBands = []
            state.accepted = [:]
            state.refused = [:]
            state.stashFullHeld = [:]
            state.dirtyBands.formUnion(0..<state.bandCount)
            try await self.stateStore.saveBandState(state)
            self.joinedOwnCopies = [:]
        }
    }

    /// The state this engine holds now, for tests and phase 2's screens.
    public func currentState() async throws -> BandSyncState {
        try await loadState()
    }

    private func exclusively<T: Sendable>(_ body: () async throws -> T) async throws -> T {
        guard !running else { throw BandSyncError.syncInProgress }
        running = true
        passKeyring = await keyring.bound()
        defer { running = false }
        return try await body()
    }

    /// The stored state, with any deletion recorded and not known to be committed applied again (review finding 11):
    /// committed if the row is still the one read, done if the row is gone; a row written since keeps the erasure,
    /// which removes only what this device had seen.
    ///
    /// And with its owner settled (`settleOwner`, review finding R18-2) and then the stash's marks (`settleMarks`,
    /// review findings R16-1 and R16-2), saved before anything else happens: every entry point that writes gets its
    /// state here, so no band of this device's is written while an entry it keeps for its own band, of a kind this
    /// build carries, is unmarked, or before that mark is saved.
    private func loadSettledState() async throws -> BandSyncState {
        var state = try await loadState()
        let owned = settleOwner(&state)
        let marked = settleMarks(&state)
        guard !state.pendingErasures.isEmpty else {
            if owned || marked { try await stateStore.saveBandState(state) }
            return state
        }
        for (key, pending) in state.pendingErasures.sorted(by: { $0.key.recordID.precedes($1.key.recordID) }) {
            if let row = try await stored({ try await store.record(key) }), row.vaultID == vaultID,
                row.version == pending.rowVersion
            {
                do {
                    try await stored { try await store.commit(StoreChange(conditionalDeletions: [row])) }
                } catch RecordStoreError.versionConflict {
                    // Saved over between the read and the commit: as a save after the deletion, the erasure stays.
                }
            }
            state.pendingErasures[key] = nil
        }
        try await stateStore.saveBandState(state)
        return state
    }

    /// Makes this device the state's owner (`BandSyncState.device`), and returns whether that changed anything. A state
    /// loaded under another device ID than it names is a restore's (ADR 0011, decision 2: a restore onto other hardware
    /// registers a new ID and starts from the backup's state), so that ID goes into `formerDevices`, whose slots keep
    /// their marks (review finding R18-2) and their entries (review finding R19-1). One that names none (only a test
    /// makes one: no released state lacks `device`, review finding R19-8) records no former ID and is taken over like
    /// any other, so bands the store holds under this ID already are an older copy's to it. Phase 2 records a former ID only where the signed device-migration chain names it (review finding
    /// R19-3; ADR 0011, "Phase 2 needs"), never from the state's `device` alone.
    ///
    /// The new ID enrols (§7.11, rule 3): what the earlier one wrote is read only for as long as that ID counts, so
    /// every band is marked, in the save that names the new owner. A stop before the first upload leaves them marked.
    private func settleOwner(_ state: inout BandSyncState) -> Bool {
        guard state.device != deviceID else { return false }
        if let earlier = state.device { state.formerDevices.insert(earlier) }
        state.formerDevices.remove(deviceID)
        state.device = deviceID
        state.enrolled = false
        state.dirtyBands.formUnion(0..<state.bandCount)
        // The own bands of another ID are not this one's (§7.11, rule 7).
        state.ownFiles = [:]
        state.enrolledBands = []
        state.tried = [:]
        state.heldFiles = [:]
        return true
    }

    /// Settles every slot's marks (`StashedEntries.unjoined`) from what the slot holds,
    /// and returns whether any changed.
    ///
    /// Every entry of an own slot of a kind this build carries is a version this device keeps for its band, whatever
    /// brought it there (a park, an unopened version, or a hand-on read back before an upgrade), and is marked (review
    /// finding K6-1). Marking it here, at the load, is what covers the one way in that marks nothing at insertion: an
    /// entry an earlier build took from a copy of the own band, of a kind it passed over, becomes one of a carried kind
    /// at the upgrade. Marked in the pull alone, it was unmarked when a publish before any pull wrote the band without
    /// it, and a downgrade's whole read then replaced it (review finding R16-1). Within a run nothing unmarks: `park`
    /// and `stashUnopened` mark what they insert, `keep` writes only slots of kinds this build passes over, and
    /// `unstash` takes the mark with the entry.
    ///
    /// An own slot of a kind this build passes over keeps only marks on entries it holds (review findings R16-2 and
    /// R16-3): a mark naming an entry the slot lacks (planted, A8, or left by a faulty build on an entry that joined or
    /// was refused for its bytes) is dropped before any read could carry that entry into the slot, so a mark keeps an
    /// entry but never adds one, and an entry taken out for its bytes is never brought back to be signed and handed on
    /// (departure 7). So does the slot of a device ID this state was loaded under before (`formerDevices`, review
    /// finding R18-2): a mark is set only on an own slot, so one there is this installation's own from before a
    /// restore, keeping a version the backup's stash may be the only copy of. Another carrier's slot keeps none (review
    /// finding R17-4): no write here marks one, and a mark planted there (A8) would keep its entry against every later
    /// band of that carrier, which replaces the slot.
    ///
    /// One pass over the stash per load, and one before each band's counter reservation (`publishBands`, R17-2), so
    /// `bandCount` passes at enrolment: linear in the stash, whose own slots have no bound (R14-2, R16-4). A slot is
    /// written only where its marks change.
    private func settleMarks(_ state: inout BandSyncState) -> Bool {
        var changed = false
        for (key, kept) in state.stash {
            let marks = settledMarks(key, kept, former: state.formerDevices)
            guard marks != kept.unjoined else { continue }
            state.stash[key]?.unjoined = marks
            changed = true
        }
        return changed
    }

    /// What `settleMarks` makes `kept.unjoined`: every entry of an own slot of a carried kind (R16-1), the marks an own
    /// slot of a kind passed over, or a former device's slot, holds on its own entries (R16-2, R18-2), and none on
    /// another carrier's slot (R17-4).
    private func settledMarks(_ key: StashKey, _ kept: StashedEntries, former: Set<UUID>) -> Set<OpaqueBandRecord> {
        if key.carriedBy == deviceID, carriedKind(key.rawKind) != nil { return kept.records }
        guard key.carriedBy == deviceID || former.contains(key.carriedBy) else { return [] }
        return kept.unjoined.intersection(kept.records)
    }

    /// Whether `settleMarks` would change nothing: what every write of a band may assume (review finding R16-1).
    private func marksSettled(_ state: BandSyncState) -> Bool {
        state.stash.allSatisfy { key, kept in settledMarks(key, kept, former: state.formerDevices) == kept.unjoined }
    }

    private func loadState() async throws -> BandSyncState {
        guard let state = try await stateStore.loadBandState(vaultID: vaultID, set: configuration.set) else {
            var state = BandSyncState(
                vaultID: vaultID, set: configuration.set, bandCount: configuration.bandCount)
            state.device = deviceID
            return state
        }
        guard state.bandCount == configuration.bandCount else {
            throw BandSyncError.bandCountChanged(stored: state.bandCount, configured: configuration.bandCount)
        }
        return state
    }

    // MARK: - Assignment

    /// A record's band: a function of its ID and the vault's alone (docs/02-architecture.md §7.11, rule 2), so placing
    /// a record asks nobody and cannot fail.
    func band(of recordID: UUID) -> Int {
        BandFormat.band(of: recordID, vaultID: vaultID, bandCount: configuration.bandCount)
    }

    /// The band `index` of `device`, in this engine's set.
    private func location(_ device: UUID, _ index: Int) -> BandLocation {
        BandLocation(vaultID: vaultID, device: device, index: index, set: configuration.set)
    }

    /// The band of this engine's vault and set that a listed name is, if it is one.
    private func location(named name: String) -> BandLocation? {
        BandLocation(name: name).flatMap { $0.vaultID == vaultID && $0.set == configuration.set ? $0 : nil }
    }

    /// One keyring call of a publish (review K4-2). An error that ends a pass (`stopsBeforeListing`: the keyring's
    /// answer about the vault, `trustedKeyUnavailable`, or a failure the port does not name) leaves it as
    /// `PublishStop`, the one error `publish` reports as `stoppedBy`; any other leaves unchanged (a lock, which
    /// `publish` reports apart; a storage failure, a key not held, which are thrown). So `stoppedBy` names only what a
    /// keyring call threw: a failure of the state store, a `StorageFailure` of the record store or a codec's in a
    /// publish is thrown, as in a pull, and never taken for the keyring's answer; a record store error that is not a
    /// `StorageFailure` is a stop of its own (`stored`, review K6-2 and K7-1). `T` is `Sendable` because Swift 6.0 and
    /// 6.1 (Xcode 16.4) refused to send a non-`Sendable` result from the closure's nonisolated context into the actor.
    /// Those compilers are no longer supported (Xcode 27 only); the constraint stays because every caller's result is
    /// `Sendable`, not because a supported compiler is known to need it.
    func keyed<T: Sendable>(_ call: () async throws -> T) async throws -> T {
        do {
            return try await call()
        } catch let error where Self.stopsBeforeListing(error) {
            throw PublishStop(reason: Self.stopReason(error))
        }
    }

    /// The keyring's stop, met at a keyring call of a publish (`keyed`), as `BandSyncReport.stoppedBy` names it.
    struct PublishStop: Error {
        var reason: SyncKeyringError
    }

    /// The key bands are sealed under now, its answer classified once (review K6-3 and K6-6). No answer to this
    /// question is about bytes, since none are in hand: a storage failure is thrown (`isFatal`), a deferral defers, the
    /// keyring's stop stops (`endsPass`), and anything else (an answer the engine takes elsewhere for the bytes', such
    /// as `authenticationFailed`, or an error of a known type outside the port's contract) is the keyring's failure,
    /// `SyncKeyringError.other`: a stop, reported.
    private func currentKey() async throws -> UUID {
        do {
            return try await passKeyring.currentKeyID(vaultID: vaultID)
        } catch let error where Self.isFatal(error) || Self.defers(error) || Self.endsPass(error) {
            throw error
        } catch {
            throw SyncKeyringError.other
        }
    }

    /// One record store call of a pull or publish (review K6-2, K7-1; docs/02-architecture.md §7.11). The rule: a
    /// failure of local storage stops a sync and never rejects the object. The store's port throws `StorageFailure`s
    /// and nothing else; a `StorageFailure` is thrown (the sync stops, as in the log engine). Any other error, whatever
    /// its type, is outside the contract, and a type means what its port says only from that port: an `EnvelopeError`
    /// or `authenticationFailed` from a store is not the bytes', its `locked` is not the keyring's answer, its
    /// `notPermitted` does not say bands do not serve the vault, a transport's or the engine's own error is neither's.
    /// So every such error ends the pass at every record store call alike, as a `StoreStop`, reported as
    /// `stoppedBy == .other` (with no `locked`: the store holds no key, and the keyring's first question at the next
    /// sync reports a lock that is real) and never thrown, with nothing refused, kept aside, stashed, unstashed or
    /// remembered: the settling of pending erasures at load, the join's read, U5's high water, a band's commit, the
    /// publish's scan and `contents`. Where a pull's catch sites enclose the call it is the stop it is (`endsPass`
    /// holds for a `StoreStop`); elsewhere it leaves as a `StoreStop`, which `pull`, `publish` and the entry points
    /// report. Until review K6-2 only the join's read stopped, and every other call threw; until review K7-1 an error
    /// of a type the engine knows kept that type's meaning, so at a join's read an own version was refused for its
    /// bytes (and lost with the quarantine full), stashed for a "lock", or kept aside from the stash. `T` is `Sendable`
    /// as in `keyed`, which says why.
    func stored<T: Sendable>(_ call: () async throws -> T) async throws -> T {
        do {
            return try await call()
        } catch let error where !(error is any StorageFailure) {
            throw StoreStop(error: error)
        }
    }

    /// A record store error that ends the pass (`stored`), always reported as `.other`, with the error as the store
    /// threw it, which `erase`, which has no stop, throws again.
    struct StoreStop: Error {
        var error: any Error
    }

    /// The report of a pass a record store error stopped before it began (`stored`, review K6-2).
    static func stopped(by stop: StoreStop) -> BandSyncReport {
        var report = BandSyncReport()
        report.stoppedBy = .other
        return report
    }

    /// The store's rows of one kind in this vault (`stored`): U5's high water, the publish's scan and `contents`.
    private func rows(of kind: EnvelopeKind) async throws -> [StoredRecord] {
        try await stored { try await store.records(in: vaultID, kind: kind) }
    }

    // MARK: - Registry, and who counts

    /// The registry's answers through the keyring, classified once, here (review findings K10-1 and R20-2, the merge of
    /// PR #24's round 21): a failure of local storage (or any fatal error) passes through, and so does a wait (the
    /// vault locked, a trusted key or a key not held yet: `defers`); anything else, `notPermitted` included, since a
    /// registry read is no answer about the vault, is the keyring's failure, `SyncKeyringError.other`, a stop, reported
    /// (`endsPass`, `stoppedBy == .other`). What a wait becomes is the reader's (`askRegistry`, and a publish's
    /// `keyed`): the vault locked is reported as locked, `trustedKeyUnavailable` is a stop that names itself, a key not
    /// held is thrown as it is; never another failure. Every caller reads before its step changes anything, so nothing
    /// is saved after a stop or a wait, and what the steps before it saved stands. Never an empty answer for one that
    /// could not be read: it would say that every device stopped counting.
    private func registry<T: Sendable>(_ read: () async throws -> T) async throws -> T {
        do {
            return try await read()
        } catch let error where Self.isFatal(error) || Self.defers(error) {
            throw error
        } catch {
            throw SyncKeyringError.other
        }
    }

    private func trustedAuthors() async throws -> BandTrust {
        try await registry { try await passKeyring.trustedAuthors(vaultID: vaultID) }
    }

    /// What one pass reads and marks by (docs/02-architecture.md §7.11, rules 3 and 6): whose bands count, and the key
    /// the vault's bands are sealed under, `nil` where this device does not hold one it can name yet.
    private struct Basis {
        var trust: BandTrust
        var key: UUID?
    }

    /// Brings `state` to whose bands count now and, where `key` is given, the key they are written under, and marks
    /// every own band for what either change may have ended (docs/02-architecture.md §7.11, rule 3):
    ///
    /// - another current key: a device given only that one reads none of the bands under the old;
    /// - a device that stopped counting: what was joined of it may be in no band anyone reads now;
    /// - an account whose device lists newly disagree: others may not read what this device reads of it.
    ///
    /// Returns whether the state changed. The caller then saves it before it lists, reads or writes anything, so the
    /// marks are never apart from what made them, and a device is named in `counted` before anything of its is joined:
    /// a crash in between, or a registry entry that came and went while this device was away, forgets nothing.
    ///
    /// A device of an account whose list could not be read is not lost: it stays counted, unread this time, and its
    /// absence is judged once the list can be read. That holds for its own account alone, so a member whose list cannot
    /// be read holds back what is owed for nobody else. Only `trust.devices` says what is read (rule 6).
    private func settleBasis(_ state: inout BandSyncState, trust: BandTrust, key: UUID?) -> Bool {
        var counted = trust.devices
        for (device, account) in state.counted where trust.unread.contains(account) && counted[device] == nil {
            counted[device] = account
        }
        counted[deviceID] = nil
        let newKey = key != nil && state.sealedUnder != key
        let lost = state.counted.keys.contains { counted[$0] == nil }
        let newDispute = !trust.disputed.isSubset(of: state.disputed)
        guard newKey || state.counted != counted || state.disputed != trust.disputed else { return false }
        if newKey || lost || newDispute { state.dirtyBands.formUnion(0..<state.bandCount) }
        state.counted = counted
        state.disputed = trust.disputed
        if let key { state.sealedUnder = key }
        return true
    }

    /// A registry read of a pull, its answer classified as a publish's keyring call classifies it (`keyed`; review
    /// finding R20-2, the merge of PR #24's round 21): a fatal error and a key not held (`unknownKey`) are thrown as
    /// they are; the vault locked is thrown too, to `pull`, which reports it (`locked`) with nothing saved after it, as
    /// PR #24's engine did; the keyring's stop, or a trusted key not held yet (`stopsBeforeListing`), is reported as
    /// `stoppedBy` naming the answer (`.other` for the keyring's failure, `.trustedKeyUnavailable` for that wait, never
    /// one taken for the other), and `nil` ends the caller's pass before its state changes. Never an empty answer in
    /// its place (review finding K10-1).
    private func askRegistry<T: Sendable>(
        report: inout BandSyncReport, _ read: () async throws -> T
    ) async throws -> T? {
        do {
            return try await read()
        } catch let error where Self.stopsBeforeListing(error) {
            report.stoppedBy = Self.stopReason(error)
            return nil
        }
    }

    // MARK: - Pull

    /// A pull's first question, before anything is listed (review K1-2), with three answers: the key bands are sealed
    /// under; `.some(nil)` where this device holds none yet, which is no reason to stop, since bands under a key it
    /// holds can still be read; and `nil`, which ends the pass, where the keyring's answer ends it
    /// (`stopsBeforeListing`, reported as `stoppedBy`) or the vault is locked (reported as `locked`, review K5-2). A
    /// storage failure is thrown. The answer serves the whole pull: a key that changes meanwhile is met by the publish,
    /// which asks again and marks every own band for it (`settleBasis`).
    private func askCurrentKey(report: inout BandSyncReport) async throws -> UUID?? {
        do {
            return .some(try await currentKey())
        } catch SyncKeyringError.locked {
            report.locked = true
            return nil
        } catch let error where Self.stopsBeforeListing(error) {
            report.stoppedBy = Self.stopReason(error)
            return nil
        } catch SyncKeyringError.unknownKey {
            return .some(nil)
        }
    }

    /// A pull (`pullBands`), with two errors met where no catch site encloses them reported, never thrown. A record
    /// store error that ends the pass (a `StoreStop`: U5's high water, a band's commit) is the stop it is (review
    /// K6-2): the saved state is as it was committed before the band in hand, as at every stop, since a commit is all
    /// or nothing and the state is saved only after it. A lock is reported as locked (review finding R20-2, the merge
    /// of PR #24's round 21): a registry read's (`askRegistry` throws it here), or one any step lets through; every
    /// save the pull made before it was of a complete state, nothing is saved after it, and `sync()` publishes nothing
    /// after it. A lock a step meets and reports itself (a merger's, a key's) keeps that step's handling: what it
    /// joined is committed and saved (K5-2).
    private func pull(state: inout BandSyncState) async throws -> BandSyncReport {
        var report = BandSyncReport()
        do {
            try await pullBands(state: &state, report: &report)
        } catch is StoreStop {
            if report.stoppedBy == nil { report.stoppedBy = .other }
        } catch SyncKeyringError.locked {
            report.locked = true
        }
        return report
    }

    private func pullBands(state: inout BandSyncState, report: inout BandSyncReport) async throws {
        // Asked once, before anything is listed (review K1-2): a vault the keyring does not serve (a shared one,
        // §7.11) is not listed, fetched, refused, kept aside or remembered, and the report says so; one it cannot yet
        // say it serves, or a locked one, is left whole for a later sync. A key not held yet is no reason to stop:
        // bands sealed under a key this device holds can still be read. Locked is `locked`, never `stoppedBy`, and
        // ends the pull of every vault, the Personal one's included, since `currentKeyID` needs the keys (review
        // K3-7): nothing is staged while locked, so nothing is lost. Staging while locked (phase 2) needs a question
        // here that works locked and tells "locked" from "not served", as `verifyBand` does.
        // A key not held yet is read on; any answer the port does not give is a stop (`askCurrentKey`, review K6-6).
        guard let key = try await askCurrentKey(report: &report) else { return }
        // The registry first, all of it, before anything changes (review findings K10-1 and R20-2): one that cannot be
        // read stops the pull here, reported (`askRegistry`), with nothing reset, listed or fetched, and a lock there
        // is thrown to `pull`, which reports it.
        guard let trust = try await askRegistry(report: &report, { try await trustedAuthors() }),
            let epoch = try await askRegistry(report: &report, { try await verificationEpoch() })
        else { return }
        let basis = Basis(trust: trust, key: key)
        // Whose bands count is saved before anything of theirs is listed, so that none is joined from a device this
        // state does not name (§7.11, rule 3). The key is the publish's to settle: a pull writes nothing under it.
        if settleBasis(&state, trust: trust, key: nil) { try await stateStore.saveBandState(state) }
        // What was refused for its bytes is looked at again once what it was checked against has changed.
        if state.refusalEpoch != epoch {
            state.refused = [:]
            state.stashFullHeld = [:]
            state.refusalEpoch = epoch
        }
        // Listed device by device (ADR 0011, "Retired bands"): only devices that count now, and this one (§7.11, rule
        // 6), so that a sync lists, fetches and verifies nothing of the devices that stopped counting whose bands stay
        // on the transport, and nothing under an ID no registry lists, which anyone who can create a file could add.
        // Each device's folder is a failure of its own (review finding R5-4): one that cannot be listed is left for the
        // next sync and reported, and the others are read (`listingDefers`).
        let readable = Set(trust.devices.keys).union([deviceID])
        var listing: [BandListingEntry] = []
        var listed = readable
        for device in readable.sorted(by: { $0.precedes($1) }) {
            let entries: [BandListingEntry]
            do {
                entries = try await transport.list(
                    prefix: BandLocation.prefix(vaultID, device: device, set: configuration.set))
            } catch let error as SyncTransportError where Self.listingDefers(error) {
                report.listingsDeferred.append(device)
                if device == deviceID { report.ownBandsUnlisted = error }
                listed.remove(device)
                continue
            }
            report.listed += entries.count
            listing += entries.filter { location(named: $0.name)?.device == device }
        }
        // A name listed twice with different tokens is fetched: the token cannot be trusted to say it has not moved.
        var tokens: [String: BandChangeToken?] = [:]
        for entry in listing {
            if let existing = tokens[entry.name], existing != entry.token {
                tokens[entry.name] = .some(nil)
            } else if tokens[entry.name] == nil {
                tokens[entry.name] = .some(entry.token)
            }
        }
        var bands: [(BandLocation, BandChangeToken?)] = []
        for (name, token) in tokens {
            if let location = location(named: name) { bands.append((location, token)) }
        }
        // This device's own first (§7.11, rule 7): where one shows that this installation is an older copy, no other
        // device's band is joined. A store that hides it is met by the claims of the others' (`claimsUnsent`).
        bands.sort { a, b in
            let (aIsOwn, bIsOwn) = (a.0.device == deviceID, b.0.device == deviceID)
            return aIsOwn == bIsOwn ? a.0.name < b.0.name : aIsOwn
        }

        var scan: StoreScan?
        try await joinStashedVersions(scan: &scan, state: &state, report: &report)
        if report.stoppedBy != nil { return }
        // A lock met joining the stash ends the fetching too (review K5-2): nothing more is asked of the keyring or the
        // merger, and what the stash join committed is saved below.

        let candidates = bands.filter { location, token in
            guard location.index < state.bandCount else { return false }
            if let token, state.accepted[location.name] == token || state.refused[location.name] == token {
                return false
            }
            return true
        }.filter { location, token in
            // A band a full share left unaccepted is fetched again only once reading it could keep more (review
            // finding R7-3): its token moved, the epoch did (above), or its carrier's share has more room.
            guard let token, let held = state.stashFullHeld[location.name], held.token == token else { return true }
            let room = stashRoom(of: location.device, state: state)
            guard room.entries > held.room.entries || room.bytes > held.room.bytes else {
                report.stashFullWaiting.append(location.name)
                return false
            }
            return true
        }
        if !report.locked, !candidates.isEmpty {
            var store = if let scan { scan } else { try await scanStore(state) }
            try await fetchAndJoin(candidates, basis: basis, scan: &store, state: &state, report: &report)
        }
        if report.stoppedBy != nil { return }
        noteWithholding(bands.map(\.0), listedDevices: listed, state: &state, report: &report)
        try await stateStore.saveBandState(state)
    }

    /// Joins what the stash keeps of a kind this device carries, at every pull (ADR 0011, the invariant): what it kept
    /// before it learnt the kind (review finding NEW-2: a version that learns the kind keeps the stash of the version
    /// before), and the versions an own band carries beside the store's (review findings R6-1, R6-2), through the path
    /// every record of a band takes: its own context and U5's bounds, opening, the merge, one commit conditional on the
    /// rows read. A record joined leaves the stash: that join is what ends a carry. One refused for its bytes is kept
    /// aside in the quarantine with its carrier. From any slot, whoever its carrier (review finding R20-1: this
    /// device's own, that of a carrier that stopped counting, a former device ID's, R19-1, and a live carrier's alike),
    /// it leaves only for a refusal of its bytes alone (`refusesTheEntry`), once the quarantine holds it and unless
    /// marked opened (`unstashRefused`, review finding R18-1), so that it is never written under this device's
    /// signature (review Info F, decision 7); refused for a reason that may be the reader's (it does not open here, a
    /// later schema), it may be a genuine version (R10-6, R11-3), and stays, held from the bands this device writes,
    /// admitted again at the next pull. Until round 21 a live carrier's left for its carrier's bands (R8-1), on the
    /// premise that they are fetched again; an accepted band is not, until its token moves, and never once its carrier
    /// stopped counting. One refused for a reason of this device's own (a merge that failed, a version out of reach,
    /// the vault locked) stays, is tried again at the next pull, and is carried beside the store's row in this device's
    /// band where its carrier is this device or one that does not count (`handOnSlots`). Every carrier's entries are
    /// joined, a live device's included: what is in a slot comes back from the slot, never by a band being read again.
    ///
    /// An entry with a live version not yet opened here (`StashedEntries.opened`) is admitted first, before U5's reach
    /// check, and marked opened once it opens: only an entry marked opened goes into this device's bands (decision 7;
    /// review finding R10-1), and one out of reach is still handed on there. Admission stores nothing and moves nothing
    /// this device writes from (`ItemSealer.admitItem`: merge gate r3 on PR #24, where a version admitted here up to
    /// U5's ceiling raised the session's write clock), so the order costs nothing. One whose admission fails for a
    /// reason of this device's own (`admissionFailed`) stays, not marked opened, named in `recordsRefused`, held from
    /// every write of its band (`unopenedHeld`), and admitted again at the next pull. A write that holds an entry
    /// leaves it out without a mark that brings it back (its dirty mark is spent, and its fit no longer counts the
    /// entry, so `handOnWaiting` may be cleared), so wherever `handOn` takes the entry (its carrier is this device or
    /// one that does not count, `handsOn`), its band is marked dirty when it opens, and is written with it (or with the
    /// store's row it joins into) at the next publish (review finding R11-1). That costs a redundant write of a band
    /// whose copy already held an entry, once, at the upgrade that teaches its kind.
    ///
    /// Any entry that joins marks its band too, a live carrier's included (§7.11, rule 3): the band it was read from
    /// may have been under a key that is not current any more, which was no business of this store while the entry was
    /// unread, and nothing reads that band again.
    ///
    /// An own band's version that did not open when its band was joined (its admission failed or waited for a key, or
    /// something before admission failed for a reason of this device's own) is here too, kept under this device, not
    /// marked opened (`stashUnopened`, review finding R12-1): the band was written without it, and this is where it
    /// rejoins.
    ///
    /// Every entry of an own slot of a kind this device carries is marked as a version it keeps for its band
    /// (`StashedEntries.unjoined`) before this join runs: at the load (`settleMarks`, review findings K6-1 and R16-1).
    ///
    /// An entry that does not parse as a record of its slot's kind is refused for its bytes (review finding R17-3):
    /// named, and taken out with its marks, never skipped, where it stayed for good, marked for every downgrade,
    /// counted in the share of unopened versions and held from every write of its band. It cannot be kept aside (the
    /// quarantine keeps records), so it is dropped, which loses no version: every entry the stash takes from a band was
    /// read by the same entry reader (`BandPayload.parse` reads passed-over entries through it too), so only a planted
    /// one (A8) fails here. That holds across builds only while the entry grammar (`readEntry`'s flags and length
    /// bounds) is part of the persisted state's format, so that a stash with entries a build cannot read is a state of
    /// a later format, refused whole, never entries to drop (review finding R18-7; ADR 0011, "Phase 2 needs"). The
    /// parse calls no port, so no stop is ever taken for the entry's bytes there; a stop later in the join returns
    /// before the join's state is saved, this refusal with it, so the entry stays until a join that ends refuses it
    /// again (the merge of PR #24's round 18; `knownStoreErrorInTheStashJoinKeepsTheEntry`), while a lock later in the
    /// join commits what it joined and saves this refusal with it, as a lock does everywhere (K5-2, review K9-4).
    private func joinStashedVersions(
        scan: inout StoreScan?, state: inout BandSyncState, report: inout BandSyncReport
    ) async throws {
        let learned = state.stash.filter { key, _ in carriedKind(key.rawKind) != nil }
            .flatMap { key, kept in kept.records.map { (key: key, kept: $0) } }
            .sorted {
                let (a, b) = ($0.key, $1.key)
                if (a.recordID, a.rawKind, a.carriedBy) != (b.recordID, b.rawKind, b.carriedBy) {
                    return (a.recordID.uuidString, a.rawKind, a.carriedBy.uuidString)
                        < (b.recordID.uuidString, b.rawKind, b.carriedBy.uuidString)
                }
                return $0.kept.entry.lexicographicallyPrecedes($1.kept.entry)
            }
        guard !learned.isEmpty else { return }
        var store = try await scanStore(state)
        let highWater = store.highest
        var next = state
        var working = Working(erasures: state.erasures)
        var joined: [BandRecord] = []
        var joinedBands: Set<Int> = []
        var stop: (any Error)?
        for (key, kept) in learned {
            let name = "stash/" + key.carriedBy.uuidString
            guard let kind = carriedKind(key.rawKind) else { continue }
            let record: BandRecord
            do {
                record = try BandPayload.record(kept, kind: kind, vaultID: vaultID)
            } catch {
                report.recordsRefused.append(BandRejection(name: name, reason: Self.reason(error)))
                Self.unstash(kept, at: key, in: &next)
                continue
            }
            let before = working.before(record.key)
            do {
                let version = try checkRecord(record)
                if let row = record.row, next.stash[key]?.opened.contains(kept) != true {
                    try await admitted(row)
                    // Held from every write of its band until now (review finding R11-1): the band is written again
                    // with it.
                    if handsOn(key.carriedBy, state: next) { next.dirtyBands.insert(band(of: key.recordID)) }
                    next.stash[key]?.opened.insert(kept)
                }
                guard isWithinReach(version, of: highWater[kind]) else {
                    throw BandRejectionReason.versionOutOfReach(key.recordID)
                }
                try await join(record, into: &working, state: next, fromOwnBand: key.carriedBy == deviceID)
                Self.unstash(kept, at: key, in: &next)
                joinedBands.insert(band(of: key.recordID))
                joined.append(record)
            } catch let error where Self.defers(error) {
                working.undo(to: before)
                if case SyncKeyringError.locked = error {
                    report.locked = true
                    break
                }
            } catch let error where Self.isFatal(error) {
                throw error
            } catch let error where Self.endsPass(error) {
                // Not the entry's fault: nothing of this join is committed, and the entry stays (review K1-2).
                stop = error
                break
            } catch BandRejectionReason.claimsUnsentEdit {
                // It stays in the stash, and is tried again at the next pull.
                working.undo(to: before)
                report.noteClaimWaiting(record.key)
            } catch {
                working.undo(to: before)
                report.recordsRefused.append(BandRejection(name: name, reason: Self.reason(error)))
                if Self.isLaterFormat(error) { report.requiresNewerVersion = true }
                if Self.isIntrinsic(error) {
                    keepAside(record, carriedBy: key.carriedBy, state: &next, report: &report)
                    // Whoever carried it (review finding R20-1): an entry leaves a slot only for a refusal of its bytes
                    // alone, once the quarantine holds it, and never one marked opened (review finding R18-1). One
                    // refused for a reason that may be the reader's stays, held from the bands where this device hands
                    // them on, and is admitted again next pull. A live carrier's too: round 8 let it go "to its bands"
                    // (R8-1), but an accepted band is not read again until its token moves, nor ever once its carrier
                    // is revoked, so nothing brought it back.
                    if Self.refusesTheEntry(error) {
                        Self.unstashRefused(record, carriers: [key.carriedBy], in: &next)
                    }
                }
            }
        }
        if let stop {
            report.stoppedBy = Self.stopReason(stop)
            return
        }
        guard try await commit(working, scan: &store, report: &report) else { return }
        scan = store
        settle(working, into: &next)
        next.dirtyBands.formUnion(joinedBands)
        // The same bytes kept aside in the quarantine leave it, as after a band's join (review Info K, R7-2).
        for record in joined {
            Self.release(joined: record, in: &next)
        }
        state = next
        try await stateStore.saveBandState(state)
    }

    /// Takes one entry out of the stash, and the record's place with it once it holds none.
    static func unstash(_ record: OpaqueBandRecord, at key: StashKey, in state: inout BandSyncState) {
        state.stash[key]?.records.remove(record)
        state.stash[key]?.opened.remove(record)
        state.stash[key]?.unjoined.remove(record)
        if state.stash[key]?.records.isEmpty == true { state.stash[key] = nil }
    }

    /// Takes a record refused for its bytes alone (`refusesTheEntry`) out of every slot whose entries this device
    /// writes into its bands, its own and that of each carrier that does not count (`handsOn`; review findings R17-3
    /// and R18-4), so that no build signs and hands on what no reader would pass (departure 7), and out of any other
    /// carrier's slot by the stash join, on the same terms (review findings R19-1 and R20-1). Only once the quarantine
    /// holds those bytes, and never from a slot where they are marked opened (review finding R18-1): a version leaves
    /// this device only by the invariant's exits, and the stash, the quarantine and the band are where it may live, so
    /// past the quarantine's share the entry stays, marked, and the report counts it (`quarantineFull`).
    static func unstashRefused(_ record: BandRecord, carriers: [UUID], in state: inout BandSyncState) {
        guard state.quarantine.contains(where: { $0.record == record }) else { return }
        let entry = OpaqueBandRecord(record)
        for carrier in carriers {
            let key = StashKey(record, carriedBy: carrier)
            guard state.stash[key]?.opened.contains(entry) != true else { continue }
            unstash(entry, at: key, in: &state)
        }
    }

    /// The carriers whose entries this device writes into its own bands (`handsOn`), this device first.
    private func handOnCarriers(_ state: BandSyncState) -> [UUID] {
        [deviceID] + lostCarriers(state).sorted { $0.precedes($1) }
    }

    /// The carriers the stash has entries of whose bands do not count, and so nobody reads: this device hands on what
    /// it kept of them (`handsOn`), and every share of the stash is once more as large for each (`stashRoom`).
    private func lostCarriers(_ state: BandSyncState) -> [UUID] {
        state.stash.shares.keys.filter { $0 != deviceID && state.counted[$0] == nil }
    }

    /// The kind of `rawKind` if this device carries it.
    private func carriedKind(_ rawKind: UInt8) -> EnvelopeKind? {
        EnvelopeKind(rawValue: rawKind).flatMap { configuration.schemaVersions[$0] != nil ? $0 : nil }
    }

    /// Reports what the listing lacks (ADR 0011, "Withholding"): every band of a device this reader has accepted a band
    /// of, and whose bands it listed, is expected, since an enrolled device always has all N; a band below the floor
    /// its device's later bands set is frozen. Of its own bands it expects those the store has held (`enrolledBands`),
    /// whether its enrolment has ended or not: one the store never takes may keep it from ending for good. Missing own
    /// bands are written again (A1 deleted them, open question 4), unless none is listed, which looks like a reset and
    /// is left to the person. One of another device's that this one has read is gone (`noteGone`), since its device may
    /// never come back to write it.
    private func noteWithholding(
        _ listed: [BandLocation], listedDevices: Set<UUID>, state: inout BandSyncState, report: inout BandSyncReport
    ) {
        let present = Set(listed.map { BandKey(device: $0.device, index: $0.index) })
        // Only a device this reader has accepted a band of, and itself, for the bands the store has held: a name in the
        // listing alone is anyone's to create, so it makes no device expected (review finding 13).
        let devices = Set(state.highWater.keys.map(\.device)).union([deviceID])
        for device in devices.sorted(by: { $0.precedes($1) }) {
            guard listedDevices.contains(device) else { continue }
            let mine = (0..<state.bandCount).map { BandKey(device: device, index: $0) }
            let absent = mine.filter {
                !present.contains($0) && (device != deviceID || state.enrolledBands.contains($0.index))
            }
            if device != deviceID {
                for key in absent { noteGone(key, state: &state) }
            } else if mine.contains(where: present.contains) {
                state.dirtyBands.formUnion(absent.map(\.index))
            }
            report.missing += absent.map { location(device, $0.index) }
            for key in mine where present.contains(key) {
                if let floor = state.floors[key], floor > (state.highWater[key] ?? 0) {
                    report.frozen.append(location(device, key.index))
                }
            }
        }
    }

    /// Nothing genuine is under the name of `key`, a band of another device's (docs/02-architecture.md §7.11, rule 3).
    /// Where this device has read one there, what that band held may be in no other that anyone reads: a band that is
    /// gone is one that went back to nothing. So this device's own of the same index is marked, once, and until the
    /// band is read again no work is left to it (`isReadElsewhere`). One never read here brought nothing here.
    private func noteGone(_ key: BandKey, state: inout BandSyncState) {
        guard state.highWater[key] != nil, state.gone.insert(key).inserted else { return }
        state.dirtyBands.insert(key.index)
    }

    /// Whether everyone reads what `device` wrote, in its own band `index` (docs/02-architecture.md §7.11, rule 3): a
    /// device writes what it writes into its own band, which only another device's that counts can be relied on for,
    /// only while it is there, and only once this device has read it: one that went before that is not in `gone`, and
    /// what it held came here by another's band alone. That it holds all its device wrote is asked as it is read
    /// (`lacks`).
    ///
    /// Having read it is its high-water mark, which nothing clears. A store that is started again (`startAgain`) keeps
    /// it: what the new one lacks is gone by its first listing, and what it has is read again. A change of keys keeps
    /// it: a band still under the old key marks this device's as it is read. A new device ID takes over the state and
    /// the store together, and writes every band.
    private func isReadElsewhere(_ device: UUID, band index: Int, trust: BandTrust, state: BandSyncState) -> Bool {
        let key = BandKey(device: device, index: index)
        return device != deviceID && trust.devices[device] != nil && state.highWater[key] != nil
            && !state.gone.contains(key)
    }

    /// What a band is checked against (`BandSyncState.refusalEpoch`): the keyring's verification epoch (registry, keys
    /// and the keyring's own refusal inputs, `BandKeyring.verificationEpoch`), every value of the formats and settings
    /// a refusal is checked against (`BandRefusalInputs`: the band and envelope format versions, the envelope,
    /// signature, band, entry and erasure caps, U5's ceiling, the kind ranges and the kinds carried with their schema
    /// versions), and the merger's admission (`BandRecordMerger.admissionEpoch`). A refusal for the bytes
    /// (`isIntrinsic`) depends on nothing else but the band count, fixed for the state, and the formats' grammar, which
    /// moves only with their versions: so a band remembered refused is read again whenever the answer could change
    /// (review finding R20-1; merge gate r3 on PR #24, which found the header version, the entry and erasure caps and
    /// the ceiling missing, the last held only by the convention that it moves with `BandFormat.version`, R19-4). The
    /// limit a copy is read under is among the inputs (review finding R8-4): a reader whose limit rises reads again the
    /// bands it refused as over it.
    private func verificationEpoch() async throws -> [UInt8] {
        let keyringEpoch = try await registry { try await passKeyring.verificationEpoch(vaultID: vaultID) }
        return Self.refusalEpoch(
            keyring: keyringEpoch, inputs: BandRefusalInputs(configuration: configuration).bytes,
            admission: await merger.admissionEpoch)
    }

    /// The refusal epoch's bytes: the keyring's epoch preceded by its length (eight little-endian bytes, as
    /// `BandRefusalInputs` writes its numbers), 0xFE, the engine's `BandRefusalInputs`, 0xFC, and the merger's
    /// admission (review finding R20-1: a band refused for a version that did not open is read again once it could
    /// open, a codec upgrade). An injective encoding for any keyring: the port lets a keyring's epoch have any length,
    /// so without the prefix a move in it could be cancelled by one in the inputs (`[1] ‖ 0xFE ‖ [0xFE, 5]` and
    /// `[1, 0xFE] ‖ 0xFE ‖ [5]` were the same bytes), leaving a band remembered refused unread after a value it was
    /// refused against had moved (merge gate r1 on PR #25, finding 3; until then the layout was unambiguous only
    /// because the production keyring's epoch is always 32 bytes). `BandRefusalInputs.bytes` is self-delimiting, and
    /// the admission is last, so neither needs a prefix. A state saved under the earlier layout holds an epoch no build
    /// now makes, so its refusals are dropped once and those bands read again.
    static func refusalEpoch(keyring: [UInt8], inputs: [UInt8], admission: [UInt8]) -> [UInt8] {
        RecordFormat.littleEndian(UInt64(keyring.count)) + keyring + [0xFE] + inputs + [0xFC] + admission
    }

    /// Remembers what became of a name whose bytes were all read: accepted, refused for its bytes (kept until its
    /// token or the epoch moves), or neither, where a refusal was the reader's own and the next sync looks again.
    private func remember(
        _ name: String, token: BandChangeToken, outcome: Outcome, state: inout BandSyncState
    ) {
        switch outcome {
        case .accepted:
            state.accepted[name] = token
            state.refused[name] = nil
        case .refusedForItsBytes:
            state.accepted[name] = nil
            state.refused[name] = token
        case .retry:
            state.accepted[name] = nil
            state.refused[name] = nil
        }
        state.stashFullHeld[name] = nil
    }

    /// What became of a name this sync read (review finding 2).
    private enum Outcome {
        case accepted
        case refusedForItsBytes
        case retry

        /// The outcome of a name after a failure: a failure of the reader's own outweighs one of the bytes.
        mutating func note(_ error: any Error) {
            if BandSyncEngine.isIntrinsic(error) {
                if self == .accepted { self = .refusedForItsBytes }
            } else {
                self = .retry
            }
        }
    }

    // MARK: - Checking and joining bands

    /// One verified copy of a band, opened and parsed.
    private struct OpenedBand {
        var keyID: UUID
        var payload: BandPayload
    }

    /// What each copy read of one band holds of each record, joined here or not. What another device's band is missing
    /// is judged from it (`lacks`).
    private struct Carried {
        private var copies: [[RecordKey: BandRecord]] = []

        mutating func note(_ records: [BandRecord]) {
            copies.append(Dictionary(records.map { ($0.key, $0) }, uniquingKeysWith: { first, _ in first }))
        }

        /// What the copies hold of `key`, one for each copy that holds any.
        func records(of key: RecordKey) -> [BandRecord] { copies.compactMap { $0[key] } }
    }

    /// What the store and the state hold of the kinds this device carries, read once in a pass: every pass over the
    /// whole store would otherwise be made once for each of its bands. Kept as the store is by every join the pass
    /// commits (`note`). A save that lands meanwhile is not in it, and needs no place in it: what this pass writes and
    /// calls sent is what is here, so the row saved is still unsent work, which the next publish finds.
    private struct StoreScan {
        /// The highest version this device holds of each kind, of a row or an erasure: what U5's jump is measured from.
        /// A kind it holds nothing of is absent. By kind, so that a vault's name at the ceiling, which any member
        /// writes, makes no item implausible.
        private(set) var highest: [EnvelopeKind: UInt64] = [:]
        /// Every row and erasure, by the band its record is in, but for the rows above U5's ceiling.
        private(set) var bands: [[RecordKey: BandRecord]]
        /// The rows above U5's ceiling: in no band, since every reader, this device included, would refuse them there.
        private(set) var aboveCeiling: Set<RecordKey> = []
        private let ceiling: UInt64

        init(bandCount: Int, ceiling: UInt64) {
            bands = Array(repeating: [:], count: bandCount)
            self.ceiling = ceiling
        }

        mutating func raise(_ kind: EnvelopeKind, to version: UInt64) {
            highest[kind] = max(highest[kind] ?? 0, version)
        }

        /// Makes `key`, whose record is in `band`, what the store and the state hold of it now.
        mutating func note(_ key: RecordKey, in band: Int, row: StoredRecord?, erasure: Erasure?) {
            if let row { raise(key.kind, to: row.version) }
            if let erasure { raise(key.kind, to: erasure.stamp.version) }
            var held = row
            if let row, row.version > ceiling {
                aboveCeiling.insert(key)
                held = nil
            }
            bands[band][key] =
                held == nil && erasure == nil ? nil : BandRecord(key: key, row: held, erasure: erasure)
        }
    }

    /// A record as another join left it, to go back to when the next one fails (`Working.undo`).
    struct RecordUndo {
        fileprivate var key: RecordKey
        fileprivate var original: StoredRecord??
        fileprivate var row: StoredRecord??
        fileprivate var erasure: Erasure?
        fileprivate var isOwnWrite: Bool
        fileprivate var isMergeWrite: Bool
        fileprivate var isChanged: Bool
        fileprivate var joinsThatChanged: Int
    }

    /// The join in progress: rows and erasures as the bands make them, applied to the store in one commit.
    struct Working: Equatable {
        var original: [RecordKey: StoredRecord?] = [:]
        var rows: [RecordKey: StoredRecord?] = [:]
        /// The erasures the join started from, and the erasures as it makes them.
        let originalErasures: [RecordKey: Erasure]
        var erasures: [RecordKey: Erasure]
        var ownWrites: Set<RecordKey> = []
        var mergeWrites: Set<RecordKey> = []
        var changed: Set<RecordKey> = []
        /// How many joins changed a row or an erasure: what tells a copy that added something from one that did not.
        var joinsThatChanged = 0

        init(erasures: [RecordKey: Erasure]) {
            originalErasures = erasures
            self.erasures = erasures
        }

        /// What `undo` needs to take back whatever the next join does to `key`. A join touches its own record and no
        /// other, so this is all there is to keep: a copy of the whole join for each record would make reading a band
        /// quadratic in its records, which a signed band of tombstones can have tens of thousands of (A4).
        func before(_ key: RecordKey) -> RecordUndo {
            RecordUndo(
                key: key, original: original[key], row: rows[key], erasure: erasures[key],
                isOwnWrite: ownWrites.contains(key), isMergeWrite: mergeWrites.contains(key),
                isChanged: changed.contains(key), joinsThatChanged: joinsThatChanged)
        }

        mutating func undo(to before: RecordUndo) {
            let key = before.key
            if let original = before.original { self.original[key] = .some(original) } else { original[key] = nil }
            if let row = before.row { rows[key] = .some(row) } else { rows[key] = nil }
            erasures[key] = before.erasure
            if !before.isOwnWrite { ownWrites.remove(key) }
            if !before.isMergeWrite { mergeWrites.remove(key) }
            if !before.isChanged { changed.remove(key) }
            joinsThatChanged = before.joinsThatChanged
        }
    }

    /// A record kept aside for now as beyond the jump bound, tried again once the rest of the pull is joined.
    private struct OutOfReach {
        var name: String
        var carriedBy: UUID
        var record: BandRecord
        var version: UInt64
    }

    /// A band whose token waits on its out-of-reach records: remembered once they are all joined, or refused for
    /// their bytes.
    private struct AwaitingRetry {
        var token: BandChangeToken
        var outcome: Outcome
    }

    /// Fetches, checks and joins `bands`, committing each band's join alone, conditionally on the rows it read (review
    /// finding 15): a save that lands meanwhile costs the band whose join it touched, which is fetched again next time,
    /// and nothing else. Every copy of a name is checked alone; one that fails a check of the band itself is ignored
    /// whole and changes nothing (P6). A record that fails one of its own (its context, its band, opening, U5's
    /// ceiling and jump, the merge) is kept aside alone and the rest of its copy is joined, since the copy's signature
    /// and AEAD vouch for every other record in it (review finding 3). A name is looked at again when its token moves,
    /// when what it was checked against changes, or, after a refusal of the reader's own, at the next sync.
    ///
    /// Returns, for each own band it joined whole, the token of what it read (`nil` where the transport had nothing
    /// under the name): every copy read, none deferred, the join committed, and every record of it either joined or
    /// to be carried on as it was (`OwnBandRead`). That token is the only one a `put` of that band may name (P3; review
    /// findings 5, 6 and N2).
    ///
    /// Each band's join marks this device's own band of the same index where nobody else can be relied on to hold what
    /// it brought (§7.11, rule 3): it was sealed under another key than the current one, or its device's account has
    /// device lists that disagree, or it lacks something its own device wrote, which this store still holds (`lacks`),
    /// or it brings work nobody reads in its writer's own band (`handsOnWork`). A band with nothing genuine in it is
    /// one that is not there (`noteGone`; an own one is marked, to be written again).
    /// The mark is in the one save that accepts the band's token: apart, a stop in between would lose it, and nothing
    /// would read the band again. It does not ask whether the join changed anything: after a save that was lost, the
    /// second join of the same band changes nothing, and is the one that must mark.
    @discardableResult
    private func fetchAndJoin(
        _ bands: [(BandLocation, BandChangeToken?)], basis: Basis, scan: inout StoreScan,
        state: inout BandSyncState, report: inout BandSyncReport
    ) async throws -> [Int: OwnBandRead] {
        var joinedWhole: [Int: OwnBandRead] = [:]
        guard !bands.isEmpty else { return joinedWhole }
        // U5: what this device holds of a kind bounds how far a version of it may jump; a device that held nothing of
        // the kind as this read began takes what it reads as its baseline (Z25), held to the ceiling alone.
        let highestBefore = scan.highest
        var highest = highestBefore
        // The same bound for what is passed over, measured also from what the stash holds (review finding NEW-6). It
        // rises only from entries the stash kept, once their band's join is committed (review Info A): never from one
        // refused, dropped for want of room, or of a band whose join did not commit, nor within one band.
        // Entries of a kind this device carries are versions it could not join, not entries it passes over: they raise
        // nothing (review finding R6-1).
        var opaqueHigh = state.stash.filter { carriedKind($0.key.rawKind) == nil }.flatMap(\.value.records)
            .map(\.version).reduce(highest.values.max() ?? 0, max)
        let opaqueBaseline = opaqueHigh == 0
        // The key a band must be under for its content to need nobody else's (§7.11, rule 3). Where the key cannot be
        // named yet, the one this state was last written under: if the key turns out to be another, the publish marks
        // every band for it (`settleBasis`).
        let currentKey = basis.key ?? state.sealedUnder
        var outOfReach: [OutOfReach] = []
        var awaitingRetry: [String: AwaitingRetry] = [:]
        for (location, _) in bands {
            if report.locked || report.stoppedBy != nil { break }
            let fetched: BandFetch?
            do {
                fetched = try await transport.fetch(
                    location.name, maximumLength: configuration.maximumBandLength,
                    maximumCopies: configuration.maximumCopiesPerBand)
            } catch let error as SyncTransportError where !error.stopsSync {
                report.deferred.append(location.name)
                continue
            }
            guard let fetched else {
                // Nothing there to join: a write may name no token, and fails if something is there after all.
                if location.device == deviceID { joinedWhole[location.index] = OwnBandRead(token: nil, settled: true) }
                continue
            }
            report.fetched += 1
            var next = state
            var working = Working(erasures: state.erasures)
            var deferred = false
            // A version past the share of unopened versions holds the band (review finding R13-2), but the band was
            // read whole: unlike `deferred`, a hold leaves no copy unread, so its passed-over entries replace (R14-1).
            var held = false
            // A genuine copy of an own band that only a newer version reads (§7.11, rule 6): the band is not written
            // over, and nothing of it is joined.
            var ownLater = false
            // A genuine copy that only a newer version reads, whoever's band it is: not junk.
            var genuineLater = false
            var outcome = Outcome.accepted
            var joinedCopies = 0
            // What the share of this device's unopened versions has left (review finding R13-2), counted from `next`
            // the first time this band needs it.
            var unopenedRoom: StashShare?
            var joinedRecords: [BandRecord] = []
            var bandHighest: [EnvelopeKind: UInt64] = [:]
            var carried = Carried()
            var broughtSomething = false
            var underAnotherKey = false
            var bandOutOfReach: [OutOfReach] = []
            var verified: [(object: BandObject, context: EnvelopeContext, older: Bool)] = []
            // The copies of an own band that are this installation's own writes, and what they hold.
            var ownWritten: [OwnBandFile] = []
            var ownRecords: [BandRecord] = []
            var ownContents: OwnBandContents?
            // Whether a record waits for an edit of this device's to be sent (`claimsUnsent`).
            var claimsWait = false
            // What the copies read pass over, by record, kind and carrier, kept once the band's join commits.
            var passedOverRead: [StashKey: StashedEntries] = [:]
            // A keyring answer about the vault itself (review K1-2): this band is not joined, nothing of it is kept
            // aside or remembered, and the pass ends here.
            var stop: (any Error)?
            // A copy of another device's band over this reader's limit is not read, and the band is not accepted
            // unread (review finding R8-4): it is refused for it, reported, and held by its token, so a quiet sync
            // fetches it no more, and a reader whose limit rises (the refusal epoch) or a writer who writes again (the
            // token) has it read.
            if location.device != deviceID, fetched.oversized > 0 {
                for _ in 0..<fetched.oversized {
                    report.rejected.append(BandRejection(name: location.name, reason: .overLengthLimit))
                }
                outcome.note(BandRejectionReason.overLengthLimit)
            }
            // Copies the transport has more of than this read took, other than for their size.
            let copiesLeft = fetched.omitted > fetched.oversized
            if location.device != deviceID, copiesLeft {
                report.rejected.append(BandRejection(name: location.name, reason: .copiesLeftUnread))
                outcome.note(BandRejectionReason.copiesLeftUnread)
            }
            // Everything that needs no key first, for every copy (§7.4): what the envelope says of where it belongs,
            // then the signature, and only then whether this version reads the format and count the container names
            // (§7.11, rule 6). Those are outside the signature, but the envelope's context repeats them, so a copy that
            // passes the first two is its device's own word that it is of a later format, and anything else is damage,
            // which a later version would not read either.
            for copy in Self.distinct(fetched.copies) {
                do {
                    let object = try BandObject.parse(copy)
                    let header = try EnvelopeHeader.parse(object.envelope, expecting: .syncBand).header
                    let context = location.envelopeContext(
                        keyID: header.keyID, format: object.format, bandCount: object.bandCount,
                        counter: object.counter)
                    _ = try Envelope.parse(object.envelope, expecting: context)
                    report.verified += 1
                    try await passKeyring.verifyBand(
                        object.signature,
                        over: BandObject.signedMessage(name: location.name, envelope: object.envelope),
                        author: location.device, vaultID: vaultID)
                    // Before anything of it is opened, so that a band under a key not held here is recognised too, and
                    // after the signature, so that no junk is taken for another life's.
                    var older = false
                    if location.device == deviceID {
                        switch standing(ofOwn: object, at: location.index, state: next) {
                        case .written(let file): ownWritten.append(file)
                        case .older: older = true
                        case .notThisInstallations: throw BandSyncError.olderCopy(location)
                        }
                    }
                    guard object.format == BandFormat.version else {
                        throw BandFormatError.laterFormat(object.format)
                    }
                    guard object.bandCount == next.bandCount else {
                        throw BandFormatError.unsupportedBandCount(object.bandCount)
                    }
                    verified.append((object, context, older))
                } catch let error as BandSyncError {
                    throw error
                } catch let error where Self.defers(error) {
                    deferred = true
                    report.deferred.append(location.name)
                    // A lock ends the pass here as anywhere else (review K5-2): production verifies locked, but the
                    // port allows the answer, and a band whose every copy met it used to be passed over unreported.
                    if case SyncKeyringError.locked = error {
                        report.locked = true
                        break
                    }
                } catch let error where Self.isFatal(error) {
                    throw error
                } catch let error where Self.endsPass(error) {
                    stop = error
                    break
                } catch {
                    outcome.note(error)
                    report.rejected.append(BandRejection(name: location.name, reason: Self.reason(error)))
                    if Self.isLaterFormat(error) {
                        report.requiresNewerVersion = true
                        genuineLater = true
                        ownLater = ownLater || location.device == deviceID
                    }
                }
            }
            if let stop {
                report.stoppedBy = Self.stopReason(stop)
                break
            }
            // Locked while verifying: nothing of this band is opened or joined, and nothing more is fetched.
            if report.locked { break }
            // Then, with the vault key, the AEAD and the payload, a copy at a time; then each record alone.
            copyLoop: for (object, context, older) in verified {
                let opened: OpenedBand
                do {
                    opened = try await open(object, context: context, at: location, state: next)
                } catch let error where Self.defers(error) {
                    deferred = true
                    report.deferred.append(location.name)
                    if case SyncKeyringError.locked = error {
                        report.locked = true
                        break copyLoop
                    }
                    continue copyLoop
                } catch let error where Self.isFatal(error) {
                    throw error
                } catch let error where Self.endsPass(error) {
                    stop = error
                    break copyLoop
                } catch {
                    outcome.note(error)
                    report.rejected.append(BandRejection(name: location.name, reason: Self.reason(error)))
                    if Self.isLaterFormat(error) {
                        report.requiresNewerVersion = true
                        genuineLater = true
                        ownLater = ownLater || location.device == deviceID
                    }
                    continue copyLoop
                }
                report.opened += 1
                // An empty band brought nothing that another could miss.
                if !opened.payload.records.isEmpty || !opened.payload.passedOverRecords.isEmpty {
                    broughtSomething = true
                    if opened.keyID != currentKey { underAnotherKey = true }
                }
                let key = BandKey(device: location.device, index: location.index)
                if let mark = next.highWater[key], opened.payload.counter < mark {
                    report.rollbacks.append(location)
                }
                let changesBefore = working.joinsThatChanged
                if location.device == deviceID {
                    ownContents = OwnBandContents(
                        keyID: opened.keyID, records: opened.payload.records,
                        others: opened.payload.passedOverRecords)
                    if !older { ownRecords += opened.payload.records }
                }
                carried.note(opened.payload.records)
                for record in opened.payload.records {
                    let before = working.before(record.key)
                    // Whether this record counts as opened here, as its join observed it (review finding R11-2).
                    var recordOpened = false
                    do {
                        let version = try checkRecord(record)
                        try checkBand(of: record, at: location)
                        let kind = record.key.kind
                        guard highestBefore[kind] == nil || isWithinReach(version, of: highest[kind]) else {
                            // Kept aside now, so that a lock or a crash before the retry loses nothing of it.
                            bandOutOfReach.append(
                                OutOfReach(
                                    name: location.name, carriedBy: location.device, record: record, version: version))
                            keepAside(record, carriedBy: location.device, state: &next, report: &report)
                            continue
                        }
                        try await join(
                            record, into: &working, state: next, fromOwnBand: location.device == deviceID,
                            opened: &recordOpened)
                        joinedRecords.append(record)
                        bandHighest[kind] = max(bandHighest[kind] ?? 0, version)
                    } catch let error where Self.isFatal(error) {
                        throw error
                    } catch let error where Self.endsPass(error) {
                        // A keyring error that is not the bytes' never keeps a record aside (review K1-2). Asked before
                        // the deferral arm, which stashes an own band's version (the merge of PR #24's round 12, review
                        // finding R13-4): the predicates are disjoint (`endsPass` excludes a deferral), so the order
                        // decides nothing today, and it keeps a stop from ever being stashed if either changes.
                        working.undo(to: before)
                        stop = error
                        break copyLoop
                    } catch let error where Self.defers(error) {
                        working.undo(to: before)
                        if case SyncKeyringError.locked = error {
                            deferred = true
                            report.deferred.append(location.name)
                            report.locked = true
                            break copyLoop
                        }
                        guard location.device == deviceID else {
                            deferred = true
                            report.deferred.append(location.name)
                            continue
                        }
                        // An own band's version waiting for a key costs that version alone (review finding R12-1): it
                        // is kept for the band in the stash, named, and the band is written without it until it opens,
                        // never held back for it. One that opened here and then waited (a merge asking for a key) is
                        // kept marked, as a merge that failed is.
                        report.recordsRefused.append(BandRejection(name: location.name, reason: Self.reason(error)))
                        if recordOpened {
                            Self.park(record, carriedBy: deviceID, in: &next)
                        } else if !keepUnopened(
                            record, room: &unopenedRoom, state: &next, report: &report)
                        {
                            held = true
                            if !report.deferred.contains(location.name) { report.deferred.append(location.name) }
                        }
                    } catch BandRejectionReason.claimsUnsentEdit {
                        // Not the bytes' fault and not this reader's: nothing of it is kept aside, and the band is read
                        // again (`BandSyncReport.claimsWaiting`).
                        working.undo(to: before)
                        claimsWait = true
                        report.noteClaimWaiting(record.key)
                    } catch BandRejectionReason.admissionFailed(let id) where location.device == deviceID {
                        // An own band's version whose opening the merger could not judge is neither parked nor
                        // carried on (decision 7) nor dropped, and costs that version alone (departure 7, review
                        // finding R12-1): it is kept for the band in the stash, unopened, and named (review finding
                        // R10-4); the band is written without it (`handOn` holds it, `unopenedHeld`) until it opens at
                        // a pull (`joinStashedVersions`), which marks its band to be written again with it (R11-1).
                        // Until round 12 the band was left unwritten instead (K4-1), so a version this device can
                        // never open kept every later edit in the band on this device. That hold is now the fallback
                        // only past the share of such versions (`keepUnopened`, review finding R13-2).
                        working.undo(to: before)
                        report.recordsRefused.append(BandRejection(name: location.name, reason: .admissionFailed(id)))
                        if !keepUnopened(
                            record, room: &unopenedRoom, state: &next, report: &report)
                        {
                            held = true
                            if !report.deferred.contains(location.name) { report.deferred.append(location.name) }
                        }
                    } catch {
                        working.undo(to: before)
                        outcome.note(error)
                        refuse(
                            record, carriedBy: location.device, name: location.name, error, state: &next,
                            report: &report)
                        // An own band's record this device opened and then refused for a reason of its own (a merge
                        // that failed, an invalid merge result) is kept for the band in the stash, marked opened, to be
                        // carried on beside the store's version (N2, R5-1, R6-1). One it refused before it could judge
                        // it (an error outside its port's contract before admission) is not opened: as for a version
                        // whose admission failed, it is kept for the band in the stash, not marked opened, never
                        // carried on (review finding R11-2), and costs that version alone (review finding R12-1). No
                        // port reaches that branch: a store's error of any type but a `StorageFailure` is a stop
                        // (`stored`, review K6-2 and K7-1) and the merger's are mapped (`admitted`), each taken by the
                        // stop arm above, and the band check asks no port. It stays as defence in depth. One refused
                        // for its bytes alone leaves every slot this device writes into the band, once the quarantine
                        // holds it, unless marked opened (review findings R17-3, R18-1 and R18-4): kept there, a
                        // downgraded build before the next pull would sign it and hand it on (departure 7). One refused
                        // for a reason that may be the reader's (it does not open here, a later schema, misfiled) stays
                        // on this device (R18-1), and is kept for the band in the stash, unopened, as a version whose
                        // admission failed is, whatever the quarantine holds (review finding R19-6): there it is
                        // admitted again at every pull and joins once it opens, where the quarantine alone waits for
                        // the person. Past that share the band is held. `wrongBand` is not the bytes' alone, so it
                        // evicts nothing (`refusesTheEntry`, review K9-1). No stop gets here: none is of an intrinsic
                        // type, since each boundary maps what a port throws outside its contract (`stored`, the
                        // keyring's `bandStoreRead` for its own store reads, `admitted`), and the stop arms above take
                        // it (review K9-2). A stop (`isFatal`, `endsPass`) met later in this copy discards the copy's
                        // state, this keeping with it; a lock met later commits the copy's join and saves it, beside
                        // its keep-aside (K5-2, review K9-4).
                        if location.device == deviceID, Self.isIntrinsic(error) {
                            if Self.refusesTheEntry(error) {
                                Self.unstashRefused(record, carriers: handOnCarriers(next), in: &next)
                            } else if !keepUnopened(
                                record, room: &unopenedRoom, state: &next, report: &report)
                            {
                                held = true
                                if !report.deferred.contains(location.name) { report.deferred.append(location.name) }
                            }
                        }
                        // A former device ID's band is this installation's own for a version refused for a reason that
                        // may be the reader's (review finding R20-3, as R19-1 for its slot): kept in that ID's slot,
                        // unopened and marked, within the share of unopened versions, and past it the band is not
                        // remembered, so it is read again. Left to the quarantine alone, it was gone from the device
                        // past the quarantine's share, and in any case once the person retires the old ID, whose bands
                        // are never read again.
                        if location.device != deviceID, next.formerDevices.contains(location.device),
                            Self.isIntrinsic(error), !Self.refusesTheEntry(error),
                            !keepUnopened(
                                record, carriedBy: location.device, room: &unopenedRoom, state: &next,
                                report: &report)
                        {
                            held = true
                            if !report.deferred.contains(location.name) { report.deferred.append(location.name) }
                        }
                        if location.device == deviceID, !Self.isIntrinsic(error) {
                            if recordOpened {
                                Self.park(record, carriedBy: deviceID, in: &next)
                            } else if !keepUnopened(
                                record, room: &unopenedRoom, state: &next, report: &report)
                            {
                                held = true
                                if !report.deferred.contains(location.name) { report.deferred.append(location.name) }
                            }
                        }
                    }
                }
                report.passedOver += opened.payload.passedOver
                for record in opened.payload.passedOverRecords {
                    do {
                        try checkPassedOver(record, at: location, high: opaqueHigh, baseline: opaqueBaseline)
                        let key = StashKey(
                            recordID: record.recordID, rawKind: record.rawKind, carriedBy: location.device)
                        var read = passedOverRead[key] ?? StashedEntries(counter: opened.payload.counter, records: [])
                        read.counter = max(read.counter, opened.payload.counter)
                        read.records.insert(record)
                        passedOverRead[key] = read
                    } catch {
                        outcome.note(error)
                        report.recordsRefused.append(BandRejection(name: location.name, reason: Self.reason(error)))
                    }
                }
                joinedCopies += 1
                next.highWater[key] = max(next.highWater[key] ?? 0, opened.payload.counter)
                for (index, value) in opened.payload.counters.enumerated() where value > 0 {
                    let other = BandKey(device: location.device, index: index)
                    next.floors[other] = max(next.floors[other] ?? 0, value)
                }
                if location.device == deviceID {
                    // A copy of an own band: never reuse a counter. The band is written again only for what this
                    // device must carry on: a copy whose join changed what it holds, or an older band in the place of
                    // the one it wrote (below). A stale or replayed copy beside that one adds nothing, is A1's to
                    // serve, and costs no upload (review finding 16).
                    next.counter = max(next.counter, opened.payload.counter)
                    if working.joinsThatChanged > changesBefore { next.dirtyBands.insert(location.index) }
                }
            }
            if let stop {
                report.stoppedBy = Self.stopReason(stop)
                break
            }
            // A read that left a copy unread (deferred, or past the copy bound other than for its size) only adds: the
            // copy it missed may hold what it would replace (review finding R5-2). A band held past the share of
            // unopened versions was read whole, and replaces (review finding R14-1).
            let fullBefore = report.stashFull
            let kept = keep(
                passedOverRead, replacing: !deferred && !copiesLeft, state: &next,
                report: &report)
            // A band whose entries the stash had no room for is not accepted: it is fetched again until the stash keeps
            // them (review finding R6-4), as a band refused for a reason of the reader's own is. Accepted, it was read
            // again only if its carrier wrote it again, never once it stopped counting. Where room was all that kept
            // it, it is held with its carrier's room, and fetched again only once that grows (review finding R7-3).
            let full = report.stashFull > fullBefore
            // Why the band must be read again whatever its token says, each to be met by the next read and by nothing
            // else: a record refused for a reason of this reader's own, one that waits for an edit of this device's to
            // be sent, and an own band the transport does not call settled. Only a band with none of these may wait for
            // room in the stash: held for room, it is not fetched while the room stays as it is, whatever else has
            // changed here.
            let readAgain = outcome == .retry || claimsWait || (!fetched.settled && location.device == deviceID)
            let heldForRoom = full && !readAgain
            if full || readAgain { outcome = .retry }
            let key = BandKey(device: location.device, index: location.index)
            if joinedCopies > 0 {
                next.gone.remove(key)
            } else if outcome != .retry, !deferred, !genuineLater {
                // All that a reader takes of the name was read, and none of it is its device's word: the band is not
                // there. Nor is it under a copy over the limit, which nothing here can read and this device never
                // writes, or under more copies than a reader takes: an own band is then not written over
                // (`joinedWhole` below), since one further on may be genuine, but stays marked, and is named.
                if location.device == deviceID {
                    next.dirtyBands.insert(location.index)
                } else {
                    noteGone(key, state: &next)
                }
            }
            // Rule 3's four marks a band that is there can make. Only what it lacks is asked once every copy read joined.
            let disputed = basis.trust.devices[location.device].map(basis.trust.disputed.contains) ?? false
            // A copy left unread for the number of copies may hold what these lack, and may be junk over an older band
            // put back: nobody reads it here while the token stands, so nothing it may hold is relied on.
            let readAsFarAsItGoes = joinedCopies > 0 && joinedCopies == verified.count && !deferred
            var marks = underAnotherKey || (broughtSomething && disputed && location.device != deviceID)
            if !marks, location.device != deviceID {
                do {
                    if readAsFarAsItGoes {
                        marks = try await lacks(
                            carried, held: scan.bands[location.index], by: location.device, after: working,
                            state: state)
                    }
                    if !marks {
                        marks = try await handsOnWork(
                            joinedRecords, in: location.index, after: working, trust: basis.trust, state: next)
                    }
                } catch SyncKeyringError.locked {
                    // What was joined is committed, as by every lock, and the band is accepted with the question open:
                    // so it counts as lacking, since nothing would read it again to ask.
                    report.locked = true
                    marks = true
                } catch let error where Self.refusesVault(error) {
                    report.stoppedBy = Self.stopReason(error)
                    break
                }
            }
            // Commit this band's join, conditionally on every row it read; a save meanwhile costs this band alone.
            guard try await commit(working, scan: &scan, report: &report) else { continue }
            report.joined += joinedCopies
            highest.merge(bandHighest, uniquingKeysWith: max)
            opaqueHigh = kept.reduce(opaqueHigh) { max($0, $1.version) }
            settle(working, into: &next)
            if marks { next.dirtyBands.insert(location.index) }
            for record in joinedRecords {
                Self.release(joined: record, in: &next)
                // A version kept for this carrier's bands that is joined now is in the store's row: it is carried no
                // longer.
                Self.unstash(OpaqueBandRecord(record), at: StashKey(record, carriedBy: location.device), in: &next)
            }
            if location.device == deviceID {
                // Own band: the next write replaces exactly what was read. A copy that failed is junk the next write
                // removes, but is no reason for one while a genuine copy is beside it (above): A1 could plant junk at
                // every sync (review finding 16). So is a copy over the size limit, which this device never writes,
                // though nobody can read it (review finding N3): anything else left unread holds the write back. A copy
                // is refused here only for its bytes: a failure of storage or of the keyring's own stops the sync
                // instead (review findings R13-1 and R13-3). A record refused for a reason of this device's own is in
                // the stash now, and is carried on from there (ADR 0011, the invariant), or, unopened past its share,
                // holds the write back (review finding R13-2).
                if fetched.settled {
                    // What the store holds of this installation's writes is sent, by whichever read that is learnt: the
                    // one after a stop between a `put` and its save, or after one whose answer never came.
                    if let latest = ownWritten.max(by: { $0.counter < $1.counter }) {
                        resolve(latest, at: location.index, state: &next)
                        noteSent(ownRecords, state: &next)
                    } else if verified.contains(where: \.older) {
                        next.dirtyBands.insert(location.index)
                    }
                } else if !report.ownBandsUnsettled.contains(location) {
                    report.ownBandsUnsettled.append(location)
                }
                if fetched.oversized > 0 { report.ownCopiesOversized.append(location) }
                if ownLater, !report.ownBandsLater.contains(location) { report.ownBandsLater.append(location) }
                if !deferred, !held, !ownLater, !copiesLeft {
                    let only = fetched.copies.count == 1 && fetched.omitted == 0 && joinedCopies == 1
                    joinedWhole[location.index] = OwnBandRead(
                        token: fetched.token, settled: fetched.settled,
                        contents: only && !ownWritten.isEmpty ? ownContents : nil)
                }
            }
            if !deferred, !held {
                if bandOutOfReach.isEmpty {
                    remember(location.name, token: fetched.token, outcome: outcome, state: &next)
                    if heldForRoom {
                        next.stashFullHeld[location.name] = StashFullHold(
                            token: fetched.token,
                            room: stashRoom(of: location.device, state: next))
                    }
                } else {
                    remember(location.name, token: fetched.token, outcome: .retry, state: &next)
                    awaitingRetry[location.name] = AwaitingRetry(token: fetched.token, outcome: outcome)
                }
            } else {
                // Read again too, so no longer held for room: the room this read took would keep it held.
                next.stashFullHeld[location.name] = nil
            }
            outOfReach += bandOutOfReach
            state = next
            try await stateStore.saveBandState(state)
        }
        if report.stoppedBy != nil { return joinedWhole }
        let notJoined = try await retryOutOfReach(
            outOfReach, awaitingRetry: awaitingRetry, highest: highest, trust: basis.trust, scan: &scan, state: &state,
            report: &report)
        // After a lock nothing more is admitted (review K5-2): what an own band held out of reach is in the quarantine
        // already and its band is fetched again (`awaitingRetry` remembered it to be), and a publish returns on the
        // lock before it reads `joinedWhole`.
        if report.locked || report.stoppedBy != nil { return joinedWhole }
        // What an own band held that stays out of reach, or that its retry refused for a reason of this device's own or
        // one that may be the reader's (`recordDoesNotOpen`), is kept for the band too: parked once it opens (decision
        // 7: a version that does not open is never carried on), kept unopened where it does not (review finding R18-3).
        // Admitted out of reach on purpose: admission moves nothing this device writes from (merge gate r3 on PR #24).
        var next = state
        var parked = false
        var unopenedRoom: StashShare?
        for (entry, intrinsic) in notJoined {
            guard !intrinsic, let location = BandLocation(name: entry.name), location.device == deviceID else {
                continue
            }
            if let row = entry.record.row {
                do {
                    try await admitted(row)
                } catch let error where Self.isFatal(error) {
                    throw error
                } catch SyncKeyringError.locked {
                    // Locked: the band is not written over the copy that holds the version, and the lock is reported
                    // and ends the parking, as it ends the pass anywhere else (review K5-2; PR #24's review R13-6): no
                    // later entry is admitted, a publish returns on it, and `sync()` publishes nothing after it. What
                    // was parked or stashed before it is saved below.
                    joinedWhole[location.index] = nil
                    report.deferred.append(location.name)
                    report.locked = true
                    break
                } catch let error where Self.refusesVault(error) {
                    // The keyring's answer, through the merger, as at every other merger call (review K3-2): not "does
                    // not open". Nothing is parked, and the pass ends before a publish could write the band without the
                    // version. The merger's other failures keep their meaning here too.
                    report.stoppedBy = Self.stopReason(error)
                    return joinedWhole
                } catch let error where Self.defers(error) || Self.admissionFailed(error) {
                    // Not judged now (a key not held, or the merger failed for a reason of its own): the version is
                    // kept for the band in the stash unopened and named once (review finding R10-4), and costs itself
                    // alone (review finding R12-1): the band is written without it until it opens. Kept within the
                    // share of such versions (review finding R13-2), into `next`, which the loop saves below: a version
                    // kept into `state` would be overwritten there and lost (the merges of PR #24's rounds 12 and 13).
                    let refusal = BandRejection(name: location.name, reason: Self.reason(error))
                    if !report.recordsRefused.contains(refusal) { report.recordsRefused.append(refusal) }
                    guard
                        keepUnopened(
                            entry.record, room: &unopenedRoom, state: &next,
                            report: &report)
                    else {
                        // Past the share (review finding R13-2): K4-1's hold, the copy keeps the version.
                        joinedWhole[location.index] = nil
                        report.deferred.append(location.name)
                        continue
                    }
                    parked = true
                    continue
                } catch BandRejectionReason.recordDoesNotOpen(let id) {
                    // It does not open here, for a reason that may be the reader's (review findings R18-1 and R18-3):
                    // named once, never evicted, and kept on this device as the record loop keeps it. It was kept
                    // aside when it was set aside as out of reach, or by the retry's refusal; it is kept for the band
                    // in the stash unopened too, whatever the quarantine holds (review finding R19-6), and past that
                    // share the band is held.
                    let refusal = BandRejection(name: location.name, reason: .recordDoesNotOpen(id))
                    if !report.recordsRefused.contains(refusal) { report.recordsRefused.append(refusal) }
                    guard
                        keepUnopened(
                            entry.record, room: &unopenedRoom, state: &next,
                            report: &report)
                    else {
                        joinedWhole[location.index] = nil
                        report.deferred.append(location.name)
                        continue
                    }
                    parked = true
                    continue
                } catch {
                    // Nothing else reaches here: `admitted` throws only the arms above.
                    continue
                }
            }
            // `admitted` returned for its version above, or it has none: opened (review finding R11-2).
            Self.park(entry.record, carriedBy: deviceID, in: &next)
            parked = true
        }
        if parked {
            state = next
            try await stateStore.saveBandState(state)
        }
        return joinedWhole
    }

    /// An own band as one attempt read it whole: the token a `put` of it may name, and whether one may be made
    /// (`BandFetch.settled`). What it held that this device could not join is in the stash, and the write carries it on
    /// from there (`handOnSlots`).
    struct OwnBandRead {
        var token: BandChangeToken?
        var settled: Bool
        /// What the band held, where the transport had one copy of it and that was this installation's latest: nothing
        /// is uploaded where that is what would be written.
        var contents: OwnBandContents?
    }

    /// Everything a band says, as a set of its entries: two bands that hold the same ones under one key are the same to
    /// every reader. By their bytes, so that a version carried beside the store's row is the same entry whether it was
    /// read from the band as a record or comes from the stash.
    struct OwnBandContents: Equatable {
        var keyID: UUID
        var entries: Set<OpaqueBandRecord>

        init(keyID: UUID, records: [BandRecord], others: [OpaqueBandRecord]) {
            self.keyID = keyID
            entries = Set(records.map(OpaqueBandRecord.init)).union(others)
        }
    }

    /// Whose a genuine own band is (docs/02-architecture.md §7.11, rule 7).
    private enum OwnStanding {
        /// This installation's: the last known to be on the store, or one it was about to write.
        case written(OwnBandFile)
        /// Below the last known: an older band of its own, which someone put back.
        case older
        /// Neither: this device ID wrote it in another life.
        case notThisInstallations
    }

    /// Judged by what this installation wrote down before each write, never by what the band holds.
    private func standing(ofOwn object: BandObject, at index: Int, state: BandSyncState) -> OwnStanding {
        let file = OwnBandFile(counter: object.counter, signature: object.signature)
        if state.ownFiles[index] == file || state.tried[index]?.contains(file) == true { return .written(file) }
        if let known = state.ownFiles[index], file.counter < known.counter { return .older }
        return .notThisInstallations
    }

    /// `file` is on the store under this own band, and has settled. Writes up to its counter are no longer in question:
    /// one of them that turns up after all is an older band of this installation's.
    private func resolve(_ file: OwnBandFile, at index: Int, state: inout BandSyncState) {
        let latest = state.ownFiles[index].map { $0.counter > file.counter ? $0 : file } ?? file
        state.ownFiles[index] = latest
        state.enrolledBands.insert(index)
        let open = state.tried[index, default: []].filter { $0.counter > latest.counter }
        state.tried[index] = open.isEmpty ? nil : open
        if open.count < configuration.maximumUnresolvedPuts { state.heldFiles[index] = nil }
    }

    /// `records` are on the store in an own band: none is unsent work, whatever this store holds of them since. A row
    /// written over one of them here is another row, and unsent still. In order of version, so that where several
    /// copies hold one record the latest stands. An erasure is sent where it is the one this device holds: one joined
    /// with another since is not in the band.
    private func noteSent(_ records: some Sequence<BandRecord>, state: inout BandSyncState) {
        for record in records.sorted(by: { $0.row?.version ?? 0 < $1.row?.version ?? 0 }) {
            if let row = record.row { state.published[record.key] = RecordSeal(row) }
            if let erasure = record.erasure, erasure == state.erasures[record.key],
                let own = state.ownErasures[record.key]
            {
                state.ownErasures[record.key]?.sent = own.latest
            }
        }
    }

    /// Keeps a version of a kind this device carries that it could not join, for the bands of `carrier` (this device,
    /// for its own band), in the stash beside every other version kept of the record (review findings R6-1 to R6-3):
    /// none is taken to hold another, since only a join that succeeds here shows that a version contains one (ADR 0011,
    /// the invariant), and a version kept here is one whose join did not. It leaves only when its join succeeds
    /// (`joinStashedVersions`, or a band's join of the same bytes). This device's own parked entries have no carrier's
    /// share of the stash: they are what its own band held, and the band bounds what is written of them, not what is
    /// kept here (review finding R14-2); those it has not opened have a share of their own (`keepUnopened`).
    ///
    /// What is parked is marked opened (`StashedEntries.opened`, review finding R10-1), and every caller parks only a
    /// version it has seen open (review finding R11-2): the record loop parks only where its join recorded that the
    /// record counts as opened (`join(_:into:state:opened:)`: `admitted` returned, the store's own row byte for byte,
    /// or an erasure alone, which has nothing to open), never by which error stopped it; the parking loop parks after
    /// `admitted` returned, or an erasure alone.
    ///
    /// A parked version is kept as one this device could not join (`StashedEntries.unjoined`, review finding K6-1): it
    /// goes into the band only as far as the fit has room, so a later copy of the band that lacks it never replaces it.
    static func park(_ record: BandRecord, carriedBy carrier: UUID, in state: inout BandSyncState) {
        let key = StashKey(record, carriedBy: carrier)
        var kept = state.stash[key] ?? StashedEntries(counter: 0, records: [])
        let entry = OpaqueBandRecord(record)
        let inserted = kept.records.insert(entry).inserted
        let marked = kept.opened.insert(entry).inserted
        let unjoined = kept.unjoined.insert(entry).inserted
        guard inserted || marked || unjoined else { return }
        state.stash[key] = kept
    }

    /// Keeps an own band's version this device has not opened (its admission failed or waits for a key, or something
    /// before admission failed for a reason of this device's own) in the stash under `carrier`, this device, not marked
    /// opened (review finding R12-1): byte for byte, never dropped, and not put in the quarantine for it, where
    /// versions another device planted would count against this device's own share (one refused for a reason that may
    /// be the reader's is kept aside there as well, by its refusal: review findings R18-1 and R19-6). Called only
    /// through `keepUnopened`, within the share of such versions (review finding R13-2). `handOn` holds it from every
    /// write of its band and names it (`unopenedHeld`, decision 7), so the band is written without it;
    /// `joinStashedVersions` admits it again at every pull, and once it opens marks it opened and its band dirty
    /// (R11-1), so the band is written again with it. A mark it already has is kept. Its erasure, if it carries one
    /// this device has not joined, waits with it.
    ///
    /// It is kept as a version this device could not join (`StashedEntries.unjoined`, review finding K6-1): the band is
    /// written without it, so the stash is the only copy this device holds, and a later copy of the band read whole,
    /// even by a build that no longer carries the kind, never replaces it. One that was in the own slot already when
    /// the state was loaded (a version handed on unread before an upgrade) was marked then (`settleMarks`, review
    /// finding R16-1).
    static func stashUnopened(_ record: BandRecord, carriedBy carrier: UUID, in state: inout BandSyncState) {
        let key = StashKey(record, carriedBy: carrier)
        var kept = state.stash[key] ?? StashedEntries(counter: 0, records: [])
        let entry = OpaqueBandRecord(record)
        guard kept.records.insert(entry).inserted else { return }
        kept.unjoined.insert(entry)
        state.stash[key] = kept
    }

    /// Keeps an own band's version this device has not opened in the stash (`stashUnopened`) while the share of such
    /// versions has room (review finding R13-2), and returns whether it is kept. Under `carrier` where given: a former
    /// device ID of this installation's, whose band is this installation's own for such a version (review finding
    /// R20-3). One already kept costs nothing. Where it is not kept, it is named (`ownStashFull`) and the caller holds
    /// the band, K4-1's hold: the band is not written over the copy that holds the version, so nothing is lost, nothing
    /// unopened is signed, and the version is tried again at the band's next join. `room` is what the share has left,
    /// counted once (`unopenedRoom(_:)`) and then kept here, so that a band of many such versions costs one pass over
    /// the stash.
    private func keepUnopened(
        _ record: BandRecord, carriedBy carrier: UUID? = nil, room: inout StashShare?,
        state: inout BandSyncState, report: inout BandSyncReport
    ) -> Bool {
        let carrier = carrier ?? deviceID
        let entry = OpaqueBandRecord(record)
        // Kept already, and marked already as a version this device could not join: at the load if it was there then,
        // or by `stashUnopened` or `park` since (`settleMarks`, review findings K6-1 and R16-1).
        if state.stash[StashKey(record, carriedBy: carrier)]?.records.contains(entry) == true { return true }
        var left = room ?? unopenedRoom(state)
        guard left.entries >= 1, left.bytes >= entry.storedLength else {
            room = left
            if !report.ownStashFull.contains(record.key) { report.ownStashFull.append(record.key) }
            return false
        }
        left.entries -= 1
        left.bytes -= entry.storedLength
        room = left
        Self.stashUnopened(record, carriedBy: carrier, in: &state)
        return true
    }

    /// What the share of this device's unopened versions has left, in entries and bytes (review finding R13-2): the
    /// share is `maximumStashedPerDevice` and `maximumStashedBytesPerDevice` times `(1 + R)^2`, R the carriers in the
    /// stash that do not count (`lostCarriers`), less the entries not marked opened, of kinds this device carries, that
    /// the stash keeps under this device or a former device ID of this installation's (`formerDevices`, review finding
    /// R20-3: one installation's share). What such a carrier's hand-on can bring into it is at most that carrier's own
    /// share, `(1 + R)` times the bound (`keep`), and there are R of them, so the share holds every one of them and
    /// this device's own `(1 + R)` besides (a second installation, A8, a failure of the reader's own): a removed member
    /// never reaches the hold. A bound that overflows leaves room unbounded. Counting passes over the whole stash, once
    /// per band that needs room: a band held past the share needs it at every fetch, and a `sync()` fetches it twice
    /// (the pull, since a held band is not remembered, and the publish's join, since it stays dirty), so while the hold
    /// lasts each sync costs two passes, two downloads and two joins of the band (review findings R14-5 and R15-2); one
    /// whose pull locked or stopped publishes nothing, and costs one of each.
    private func unopenedRoom(_ state: BandSyncState) -> StashShare {
        let lost = lostCarriers(state).count
        let (shares, sharesOverflow) = (1 + lost).multipliedReportingOverflow(by: 1 + lost)
        let (entryLimit, entryOverflow) = configuration.maximumStashedPerDevice.multipliedReportingOverflow(by: shares)
        let (byteLimit, byteOverflow) = configuration.maximumStashedBytesPerDevice.multipliedReportingOverflow(
            by: shares)
        var used = StashShare()
        let installation = state.formerDevices.union([deviceID])
        for (key, kept) in state.stash where installation.contains(key.carriedBy) && carriedKind(key.rawKind) != nil {
            for entry in kept.records where !kept.opened.contains(entry) {
                used.entries += 1
                used.bytes += entry.storedLength
            }
        }
        return StashShare(
            entries: sharesOverflow || entryOverflow ? .max : entryLimit - used.entries,
            bytes: sharesOverflow || byteOverflow ? .max : byteLimit - used.bytes)
    }

    /// Tries again, lowest version first, what this pull kept aside as beyond the jump bound, now that the rest is
    /// joined (U5, as the log engine's `retryOutOfReach`, Z25): bands are read in name order and a band in record-ID
    /// order, so a version can be met before the ones that bring this device within reach of it. One still out of reach
    /// stays aside, reported, and its band is fetched again at the next sync; a band whose every such record is joined
    /// now is remembered as it would have been.
    ///
    /// Returns what it did not join, each with whether the refusal was the bytes' alone (`refusesTheEntry`, never true
    /// here: review finding R18-1), so that the parking loop keeps the rest of an own band's on this device.
    @discardableResult
    private func retryOutOfReach(
        _ waiting: [OutOfReach], awaitingRetry: [String: AwaitingRetry], highest initial: [EnvelopeKind: UInt64],
        trust: BandTrust, scan: inout StoreScan, state: inout BandSyncState, report: inout BandSyncReport
    ) async throws -> [(OutOfReach, intrinsic: Bool)] {
        guard !waiting.isEmpty, !report.locked, report.stoppedBy == nil else {
            return waiting.map { ($0, intrinsic: false) }
        }
        var notJoined: [(OutOfReach, intrinsic: Bool)] = []
        var highest = initial
        var next = state
        var working = Working(erasures: state.erasures)
        var joined: [OutOfReach] = []
        var unresolved: Set<String> = []
        var outcomes = awaitingRetry.mapValues(\.outcome)
        let sorted = waiting.sorted {
            ($0.version, $0.name, $0.record.key.recordID.uuidString, $0.record.key.kind.rawValue)
                < ($1.version, $1.name, $1.record.key.recordID.uuidString, $1.record.key.kind.rawValue)
        }
        for (offset, entry) in sorted.enumerated() {
            let kind = entry.record.key.kind
            guard isWithinReach(entry.version, of: highest[kind]) else {
                // Ascending, so every later one of its kind is out of reach too; each is asked and named.
                unresolved.insert(entry.name)
                notJoined.append((entry, intrinsic: false))
                report.recordsRefused.append(
                    BandRejection(name: entry.name, reason: .versionOutOfReach(entry.record.key.recordID)))
                continue
            }
            let before = working.before(entry.record.key)
            do {
                try await join(
                    entry.record, into: &working, state: next, fromOwnBand: entry.carriedBy == deviceID)
                highest[kind] = max(highest[kind] ?? 0, entry.version)
                joined.append(entry)
            } catch let error where Self.defers(error) {
                working.undo(to: before)
                unresolved.insert(entry.name)
                notJoined.append((entry, intrinsic: false))
                if case SyncKeyringError.locked = error {
                    report.locked = true
                    for rest in sorted[(offset + 1)...] {
                        unresolved.insert(rest.name)
                        notJoined.append((rest, intrinsic: false))
                    }
                    break
                }
            } catch let error where Self.isFatal(error) {
                throw error
            } catch let error where Self.endsPass(error) {
                // Nothing of this retry is committed or kept aside, and nothing is remembered (review K1-2).
                report.stoppedBy = Self.stopReason(error)
                return waiting.map { ($0, intrinsic: false) }
            } catch BandRejectionReason.claimsUnsentEdit {
                // As in the record loop: its band is read again. It stays kept aside as out of reach until it joins.
                working.undo(to: before)
                unresolved.insert(entry.name)
                notJoined.append((entry, intrinsic: false))
                report.noteClaimWaiting(entry.record.key)
            } catch {
                working.undo(to: before)
                outcomes[entry.name, default: .accepted].note(error)
                refuse(entry.record, carriedBy: entry.carriedBy, name: entry.name, error, state: &next, report: &report)
                // The retry joins records the record loop checked already, so it refuses none for its bytes alone
                // (`refusesTheEntry`): only for a reason that may be the reader's (`recordDoesNotOpen`), or a merge's.
                // Nothing leaves a slot here (review finding R18-1); an own version goes to the parking loop, which
                // keeps it for the band in the stash (review findings R18-3 and R19-6). No stop gets here (the arms
                // above, review K9-2); a stop met for a later entry returns before `next` is saved, this refusal's
                // keep-aside with it, while a lock commits what the retry joined and saves it (K5-2, review K9-4).
                notJoined.append((entry, intrinsic: Self.refusesTheEntry(error)))
            }
        }
        guard try await commit(working, scan: &scan, report: &report) else {
            return waiting.map { ($0, intrinsic: false) }
        }
        settle(working, into: &next)
        for entry in joined {
            Self.release(joined: entry.record, in: &next)
            // Its band was asked what it brings before this record joined (`handsOnWork`). An erasure marks without a
            // question: a mark that asks for nothing costs one read.
            let index = band(of: entry.record.key.recordID)
            let writer = entry.record.row?.deviceID ?? entry.carriedBy
            if entry.carriedBy != deviceID,
                entry.record.erasure != nil || !isReadElsewhere(writer, band: index, trust: trust, state: next)
            {
                next.dirtyBands.insert(index)
            }
        }
        for (name, awaiting) in awaitingRetry where !unresolved.contains(name) {
            remember(name, token: awaiting.token, outcome: outcomes[name] ?? .retry, state: &next)
        }
        state = next
        try await stateStore.saveBandState(state)
        return notJoined
    }

    /// Reads the store and the state's erasures once, for all a pass asks of them (`StoreScan`).
    private func scanStore(_ state: BandSyncState) async throws -> StoreScan {
        var scan = StoreScan(bandCount: state.bandCount, ceiling: configuration.maximumVersion)
        for (key, erasure) in state.erasures {
            scan.raise(key.kind, to: erasure.stamp.version)
            guard configuration.schemaVersions[key.kind] != nil else { continue }
            scan.note(key, in: band(of: key.recordID), row: nil, erasure: erasure)
        }
        for kind in configuration.schemaVersions.keys {
            for row in try await rows(of: kind) {
                scan.note(row.key, in: band(of: row.recordID), row: row, erasure: state.erasures[row.key])
            }
        }
        return scan
    }

    /// Whether `version` is no further above what this device holds of its kind than U5 allows; anything is, where it
    /// holds nothing of the kind (Z25).
    private func isWithinReach(_ version: UInt64, of held: UInt64?) -> Bool {
        guard let held else { return true }
        let (ceiling, overflow) = held.addingReportingOverflow(configuration.maximumVersionJump)
        return overflow || version <= ceiling
    }

    /// Whether `device`'s band, as far as it is read here, lacks something `device` itself wrote that is `held` here
    /// (docs/02-architecture.md §7.11, rule 3). A device writes what it writes into its own band and its bands only
    /// grow (rule 2), so its band went back: it was put back to an older copy of itself, or someone put an older band
    /// back, under more junk than is read if they like. Nobody else may hold what is missing.
    ///
    /// The question is whose *work* a record here holds, not whose row it is. What `device` wrote is here in one of
    /// three places, and each is looked at:
    ///
    /// - a row of its own. The band lacks it where it holds no row of the record, holds it at a lower version, or holds
    ///   one that did not take its place when the two joined, since a device's later version contains its earlier ones;
    /// - a merge result of this device's that is in none of its bands (`BandSyncState.mergeWritten`), which may be the
    ///   only row left that holds the edit. Any other row that holds it is read by everyone: another device's is in
    ///   that device's band, and an own one that is in no band yet marks its band;
    /// - an erasure of its own, or one of another device's that has taken it in.
    ///
    /// For the last two the answer is in numbers: the highest write of `device`'s that the record here contains,
    /// against the same of what the band holds. A record the two together leave erased lacks nothing. A question the
    /// merger cannot answer counts as lacking: the band is accepted in the same save, so it is not asked again, and a
    /// mark too many costs one read.
    ///
    /// The band of a device that only wrote late is found lacking too, and costs one upload of this device's: the next
    /// time the row here is not `device`'s any more, or its band holds it.
    private func lacks(
        _ carried: Carried, held: [RecordKey: BandRecord], by device: UUID, after working: Working,
        state: BandSyncState
    ) async throws -> Bool {
        // In one order, so that which of two questions that end the pass is asked first is the same every time.
        let inOrder = held.keys.sorted {
            $0.recordID != $1.recordID ? $0.recordID.precedes($1.recordID) : $0.kind.rawValue < $1.kind.rawValue
        }
        for key in inOrder {
            guard let here = held[key] else { continue }
            let there = carried.records(of: key)
            if there.contains(here) { continue }
            if let erasure = here.erasure, !there.contains(where: { $0.erasure == erasure }) {
                let stamps = there.compactMap { $0.erasure?.stamp.version }.max() ?? 0
                if erasure.stamp.device == device, stamps < erasure.stamp.version { return true }
                // By what it says it saw alone: a kind whose erasures say nothing has none that takes another in.
                if try await contains(
                    more: { try await merger.known(of: device, inErasure: erasure.summary, kind: key.kind) },
                    of: device, than: there)
                {
                    return true
                }
            }
            guard let row = here.row else { continue }
            let isUnsentMerge =
                row.deviceID == deviceID && state.mergeWritten[key] == RecordSeal(row)
                && state.published[key] != RecordSeal(row)
            guard row.deviceID == device || isUnsentMerge else { continue }
            if let after = working.rows[key], after == nil { continue }
            if row.deviceID == device {
                guard let latest = there.compactMap(\.row).max(by: { $0.version < $1.version }),
                    latest.version >= row.version, let after = working.rows[key], after == latest
                else { return true }
            } else if try await contains(
                more: { try await merger.known(of: device, in: row) }, of: device, than: there)
            {
                return true
            }
        }
        return false
    }

    /// Whether `joined`, the records of another device's band just joined, bring work nobody reads in its writer's own
    /// band (`isReadElsewhere`; docs/02-architecture.md §7.11, rule 3): the carrier handed it on, and may lose it, so
    /// this device hands it on too. Asked as each band is read, since a device that stopped counting before this one
    /// ever counted it is no loss `settleBasis` sees.
    ///
    /// - A row: what stands here after the join is asked, not what was brought. Where that is a row of a device whose
    ///   own band is read, the work is in there; where this device's bands hold that very row (`published`), it is in
    ///   them.
    /// - An erasure: each deletion it joins has its own writer. Only one this device did not know yet, since what it
    ///   knew was marked for as it came, or as its writer stopped counting; the erasures are saved with the mark.
    ///
    /// A question the merger cannot answer counts as bringing some, as in `lacks`.
    private func handsOnWork(
        _ joined: [BandRecord], in index: Int, after working: Working, trust: BandTrust, state: BandSyncState
    ) async throws -> Bool {
        func isLeftToNobody(_ writer: UUID) -> Bool {
            !isReadElsewhere(writer, band: index, trust: trust, state: state)
        }
        for record in joined {
            if let brought = record.row, isLeftToNobody(brought.deviceID), let after = working.rows[record.key] ?? nil,
                isLeftToNobody(after.deviceID), state.published[record.key] != RecordSeal(after)
            {
                return true
            }
            guard let erasure = record.erasure, working.erasures[record.key] != state.erasures[record.key] else {
                continue
            }
            if isLeftToNobody(erasure.stamp.device) { return true }
            do {
                let deleters = try await merger.deleters(inErasure: erasure.summary, kind: record.key.kind)
                if deleters.contains(where: isLeftToNobody) { return true }
            } catch let error where Self.isFatal(error) || Self.refusesVault(error) {
                throw error
            } catch SyncKeyringError.locked {
                throw SyncKeyringError.locked
            } catch {
                return true
            }
        }
        return false
    }

    /// Whether `here`, the highest write of `device`'s in something held here, is above what any of `there` contains;
    /// `true` where the merger cannot say. A lock, a refusal of the vault and a failure of storage are thrown.
    private func contains(
        more here: () async throws -> UInt64, of device: UUID, than there: [BandRecord]
    ) async throws -> Bool {
        do {
            let least = try await here()
            guard least > 0 else { return false }
            for record in there where try await latest(of: device, in: record) >= least { return false }
            return true
        } catch let error where Self.isFatal(error) || Self.refusesVault(error) {
            throw error
        } catch SyncKeyringError.locked {
            throw SyncKeyringError.locked
        } catch {
            return true
        }
    }

    /// The highest write of `device`'s that `record`'s version or its erasure contains (`BandRecordMerger.known`).
    private func latest(of device: UUID, in record: BandRecord) async throws -> UInt64 {
        var latest: UInt64 = 0
        if let row = record.row { latest = try await merger.known(of: device, in: row) }
        if let erasure = record.erasure {
            if erasure.stamp.device == device { latest = max(latest, erasure.stamp.version) }
            latest = max(latest, try await merger.known(of: device, inErasure: erasure.summary, kind: record.key.kind))
        }
        return latest
    }

    /// Takes out of the quarantine every entry that is `record`'s own bytes, now joined into the store's row (ADR 0011,
    /// the invariant's exit 1: a successful join, or the same bytes). Nothing else takes an entry out but the person
    /// (exit 3). A later version is not taken to hold an earlier one, whoever wrote or carried it (review finding
    /// R7-2): not another writer's or carrier's (review finding R5-1), not this device's own (review finding R6-3),
    /// and not the carrier's own either, whose signed band may carry the earlier version beside the later one,
    /// unjoined, after its store was rolled back (A8 on the carrier). Stale entries stay until the person discards
    /// them, within each carrier's share (`maximumQuarantinedPerDevice`, past which `quarantineFull` counts what is not
    /// kept): an accepted residual (ADR 0011).
    static func release(joined record: BandRecord, in state: inout BandSyncState) {
        guard !state.quarantine.isEmpty else { return }
        state.quarantine = state.quarantine.filter { $0.record != record }
    }

    /// The checks a passed-over record can have without being read (review findings N5 and NEW-6): U5's ceiling, its
    /// band, and U5's jump bound, measured from the highest version this device holds in the vault or keeps in the
    /// stash before this band, for any carrier but this device (its own band's entries are what it wrote; review Info
    /// A: the bound does not rise within a band, nor from an entry that is not kept). A version beyond the bound
    /// is the reader's own refusal (`versionOutOfReach`): the band is fetched again at the next sync, by when a version
    /// within reach may have raised the bound, and the version stays in its carrier's bands meanwhile. So a carrier
    /// cannot plant an entry at any version it likes to lie beside the genuine ones in every reader's hand-on.
    private func checkPassedOver(
        _ record: OpaqueBandRecord, at location: BandLocation, high: UInt64, baseline: Bool
    ) throws {
        guard record.version <= configuration.maximumVersion else {
            throw BandRejectionReason.versionAboveCeiling(record.recordID)
        }
        guard band(of: record.recordID) == location.index else {
            throw BandRejectionReason.wrongBand(record.recordID)
        }
        if location.device != deviceID {
            let (ceiling, overflow) = high.addingReportingOverflow(configuration.maximumVersionJump)
            guard baseline || overflow || record.version <= ceiling else {
                throw BandRejectionReason.versionOutOfReach(record.recordID)
            }
        }
    }

    /// The room `carrier`'s share of the stash has left, in entries and bytes: once for itself and once more for each
    /// carrier in the stash that does not count (`keep`), less what its entries take now. A bound that overflows leaves
    /// room unbounded.
    ///
    /// A hold (`stashFullHeld`) compares this room with what it was when the band was refused, so a carrier that stops
    /// counting, which adds a share, has the band fetched again, as any growth of the room does.
    private func stashRoom(of carrier: UUID, state: BandSyncState) -> StashShare {
        let shares = 1 + lostCarriers(state).count
        let (entryLimit, entryOverflow) = configuration.maximumStashedPerDevice.multipliedReportingOverflow(by: shares)
        let (byteLimit, byteOverflow) = configuration.maximumStashedBytesPerDevice.multipliedReportingOverflow(
            by: shares)
        let used = state.stash.share(of: carrier)
        return StashShare(
            entries: entryOverflow ? .max : entryLimit - used.entries,
            bytes: byteOverflow ? .max : byteLimit - used.bytes)
    }

    /// Keeps what one band's copies passed over with the device whose band carried them (review findings N5 and NEW-6),
    /// by record and kind (`StashedEntries`): a later band of the carrier replaces what an earlier one held, copies of
    /// the same counter add to it, and an earlier band (a replay, or a rollback) changes nothing. A read that left a
    /// copy unread (`replacing` false: a copy deferred, or past the copy bound for anything but its size, review
    /// finding R5-2) only adds, since the copy it missed may hold what it would replace; a band held past the share of
    /// unopened versions was read whole, and replaces (review finding R14-1). Entries are never chosen between: every
    /// one is kept and written on. Past the carrier's share of the stash, in entries or bytes
    /// (`maximumStashedPerDevice`, `maximumStashedBytesPerDevice`, once for the carrier and once for each carrier in
    /// the stash that does not count, whose entries it may hand on: review findings R5-5 and Info E), what the band
    /// held of a record is not kept (what was kept of it stays), and the report counts it. This device's own slot has
    /// no share: each later copy of an own band read whole replaces its entries record by record, and a record no later
    /// copy carries keeps its entries (review finding R15-3). What it replaces is what the slot took from copies of the
    /// band, never what it kept as versions this device could not join (`StashedEntries.unjoined`, review finding
    /// K6-1), which a build that no longer carries their kind finds here after a downgrade. A copy may be a second
    /// installation's under this device's ID (review finding R13-2), and after a loss of the sync state the own band is
    /// the only band left carrying what this device handed on (review finding R5-5). Each record costs a lookup of its
    /// slot and of its carrier's share (`BandStash.shares`), whatever else the stash holds (review finding R5-3).
    ///
    /// Returns the entries of `read` the stash holds now: what U5's bound for passed-over entries may rise from (review
    /// Info A).
    private func keep(
        _ read: [StashKey: StashedEntries], replacing: Bool, state: inout BandSyncState, report: inout BandSyncReport
    ) -> [OpaqueBandRecord] {
        let shares = 1 + lostCarriers(state).count
        let (entryLimit, entryOverflow) = configuration.maximumStashedPerDevice.multipliedReportingOverflow(by: shares)
        let (byteLimit, byteOverflow) = configuration.maximumStashedBytesPerDevice.multipliedReportingOverflow(
            by: shares)
        let ordered = read.sorted {
            ($0.key.recordID.uuidString, $0.key.rawKind) < ($1.key.recordID.uuidString, $1.key.rawKind)
        }
        var kept: [OpaqueBandRecord] = []
        for (key, entries) in ordered {
            let before = state.stash[key]
            var next = entries
            if let before {
                if replacing, entries.counter < before.counter { continue }
                if !replacing || entries.counter == before.counter {
                    next.records.formUnion(before.records)
                    next.counter = max(next.counter, before.counter)
                }
                // No opened marks are kept here (review finding R11-5): what is passed over is of a kind this device
                // does not carry, whose entries `handOn` never asks marks of. A mark on such a slot exists only after a
                // downgrade, and dropping it fails closed: the entry is admitted again after a later upgrade.
                // What the slot kept as versions this device could not join stays, read whole or not (review finding
                // K6-1): such a slot exists only after a downgrade, and the band may lack them because this device left
                // them out, so the copy is no evidence that anything holds them. Each mark names an entry the slot
                // holds (`settleMarks`, at the load: review finding R16-2), so this keeps entries and adds none, and
                // only an own slot, or a former device ID's of this state (a restore's, review finding R18-2), has
                // marks (the same load, review finding R17-4), so another carrier's later band replaces its slot
                // whatever was planted there.
                next.records.formUnion(before.unjoined)
                next.unjoined = before.unjoined
            }
            guard next != before else {
                kept += entries.records
                continue
            }
            if key.carriedBy != deviceID {
                var share = state.stash.share(of: key.carriedBy)
                let (old, new) = (StashShare(before), StashShare(next))
                share.entries += new.entries - old.entries
                share.bytes += new.bytes - old.bytes
                guard entryOverflow || share.entries <= entryLimit, byteOverflow || share.bytes <= byteLimit else {
                    report.stashFull += next.records.subtracting(before?.records ?? []).count
                    continue
                }
            }
            state.stash[key] = next
            kept += entries.records.intersection(next.records)
        }
        return kept
    }

    /// What an own band keeps beyond the store's records (ADR 0011, the invariant): every entry the stash keeps for
    /// this device's own band or for a carrier that does not count, side by side. Of a kind this device carries, the
    /// versions it could not join, carried beside the store's row (review findings N2, R5-1, R6-1); of a kind it does
    /// not carry, what it hands on (review findings N5, NEW-3 and NEW-6). A reader that cannot open a kind, or could
    /// not join a version, cannot tell which of two entries holds the other, so it chooses none: nothing kept here
    /// displaces a version another carrier wrote, and a device that joins them joins them all. The entries of a device
    /// that counts stay in its own bands (lazy writing).
    func opaqueContents(of index: Int, state: BandSyncState) -> [OpaqueBandRecord] {
        handOnSlots(of: index, state: state).flatMap(\.records).sorted {
            OpaqueBandRecord.precedes(($0.recordID, $0.rawKind, $0.entry), ($1.recordID, $1.rawKind, $1.entry))
        }
    }

    /// One record and kind of what an own band keeps beyond the store's records, every entry together.
    struct HandOnSlot {
        var recordID: UUID
        var rawKind: UInt8
        /// Whether this device carries the kind: the entries are versions it could not join, carried beside the row.
        var carriedBeside: Bool
        var records: [OpaqueBandRecord]

        /// What the fit reads of the slot (`BandFitInputs`).
        var fitInput: BandFitInputs.Slot {
            BandFitInputs.Slot(
                recordID: recordID, rawKind: rawKind, entries: records.count,
                length: records.reduce(0) { $0 + $1.storedLength })
        }
    }

    /// `opaqueContents` by record and kind, in the order a band with too little room takes them (ADR 0011, the
    /// invariant; review findings R5-6 and R6-1): versions carried beside the store's rows first, this device's own
    /// before those of a carrier that does not count, then what this device's own band handed on before, so that a
    /// later hand-on never pushes it out, then what it hands on newly; within each, by record and kind.
    func handOnSlots(of index: Int, state: BandSyncState) -> [HandOnSlot] {
        handOn(of: index, state: state).slots
    }

    /// `handOnSlots`, and the records whose entries were held from them (`unopenedHeld`).
    struct HandOn {
        var slots: [HandOnSlot]
        var held: [RecordKey]
    }

    /// What an own band keeps beyond the store's records (`handOnSlots`), less what this device has not opened (review
    /// finding R10-1): of a kind it carries, an entry with a live version goes in only once marked opened
    /// (`StashedEntries.opened`), whoever carried it (this device, or one that does not count) and whether its slot
    /// holds it alone or beside others; an entry with no live version has nothing to open, and one that does not parse
    /// holds nothing this device can vouch for and is held too. Every path that carries the stash into a band (a write,
    /// the fit a waiting band is measured by, a band decided too large) reads the slots through here. A kind this
    /// device does not carry is handed on unread (ADR 0009, departure 9), outside the rule. An entry held here is
    /// written once it opens: its opening marks its band dirty (`joinStashedVersions`, review finding R11-1).
    func handOn(of index: Int, state: BandSyncState) -> HandOn {
        struct Held {
            var own = false
            var records: Set<OpaqueBandRecord> = []
        }
        var slots: [StashKey: Held] = [:]
        var heldBack: Set<RecordKey> = []
        for (key, kept) in state.stash {
            guard handsOn(key.carriedBy, state: state), band(of: key.recordID) == index else { continue }
            var records = kept.records
            if let kind = carriedKind(key.rawKind) {
                let unopened = records.filter { entry in
                    guard !kept.opened.contains(entry) else { return false }
                    guard let record = try? BandPayload.record(entry, kind: kind, vaultID: vaultID) else { return true }
                    return record.row != nil
                }
                if !unopened.isEmpty {
                    records.subtract(unopened)
                    heldBack.insert(RecordKey(recordID: key.recordID, kind: kind))
                }
            }
            guard !records.isEmpty else { continue }
            let slot = StashKey(recordID: key.recordID, rawKind: key.rawKind, carriedBy: deviceID)
            var held = slots[slot] ?? Held()
            held.own = held.own || key.carriedBy == deviceID
            held.records.formUnion(records)
            slots[slot] = held
        }
        let ordered = slots.map { key, held in
            let carried = carriedKind(key.rawKind) != nil
            let category = (carried ? 0 : 2) + (held.own ? 0 : 1)
            return (
                category,
                HandOnSlot(
                    recordID: key.recordID, rawKind: key.rawKind, carriedBeside: carried,
                    records: held.records.sorted { $0.entry.lexicographicallyPrecedes($1.entry) })
            )
        }
        let sorted = ordered.sorted {
            if $0.0 != $1.0 { return $0.0 < $1.0 }
            if $0.1.recordID != $1.1.recordID { return $0.1.recordID.precedes($1.1.recordID) }
            return $0.1.rawKind < $1.1.rawKind
        }.map(\.1)
        let held = heldBack.sorted {
            $0.recordID != $1.recordID ? $0.recordID.precedes($1.recordID) : $0.kind.rawValue < $1.kind.rawValue
        }
        return HandOn(slots: sorted, held: held)
    }

    /// Whether this device's bands carry what `carrier`'s entries in the stash hold (`handOn`): its own, and a device's
    /// that does not count (`BandSyncState.counted`), whose bands nobody reads. The entries of one that counts are not
    /// written into this device's bands (lazy writing); those its slot here keeps stay there until they join (review
    /// finding R20-1). One whose account's registry cannot be read now still counts for this: its bands are read again
    /// once it can be. The one test of it, so that what a write takes and what an opening marks dirty cannot differ
    /// (review finding R11-1).
    private func handsOn(_ carrier: UUID, state: BandSyncState) -> Bool {
        carrier == deviceID || state.counted[carrier] == nil
    }

    /// Keeps a record aside, with the device whose band carried it, unless the quarantine has no room for that device.
    private func keepAside(
        _ record: BandRecord, carriedBy device: UUID, state: inout BandSyncState, report: inout BandSyncReport
    ) {
        let entry = QuarantinedRecord(record: record, carriedBy: device)
        guard !state.quarantine.contains(entry) else { return }
        guard state.quarantine.filter({ $0.carriedBy == device }).count < configuration.maximumQuarantinedPerDevice
        else {
            report.quarantineFull += 1
            report.quarantineFullCarriers.insert(device)
            return
        }
        state.quarantine.insert(entry)
    }

    /// Refuses one record alone: reported, and kept aside.
    private func refuse(
        _ record: BandRecord, carriedBy device: UUID, name: String, _ error: any Error, state: inout BandSyncState,
        report: inout BandSyncReport
    ) {
        report.recordsRefused.append(BandRejection(name: name, reason: Self.reason(error)))
        if Self.isLaterFormat(error) { report.requiresNewerVersion = true }
        keepAside(record, carriedBy: device, state: &state, report: &report)
    }

    /// Commits one band's join conditionally on every row it read. `false`, with `storeChanged` reported, when a row
    /// changed meanwhile (the person saved): nothing of the band is applied, and it is fetched again next time.
    private func commit(
        _ working: Working, scan: inout StoreScan, report: inout BandSyncReport
    ) async throws -> Bool {
        var change = StoreChange()
        for key in working.changed {
            let original = working.original[key] ?? nil
            let result = working.rows[key] ?? nil
            change.expectations[key] = .asRead(original)
            if let result {
                if result != original { change.upserts.append(result) }
            } else if original != nil {
                change.deletions.append(key)
            }
        }
        if !change.upserts.isEmpty || !change.deletions.isEmpty {
            do {
                try await stored { try await store.commit(change) }
            } catch RecordStoreError.versionConflict {
                report.storeChanged = true
                return false
            }
        }
        report.applied += working.changed.count
        for key in working.rows.keys {
            scan.note(
                key, in: band(of: key.recordID), row: working.rows[key] ?? nil, erasure: working.erasures[key])
        }
        noteCommitted(working)
        return true
    }

    /// What a committed join leaves in the state: its erasures, the bands its own writes mark, and the merge results
    /// it stored, which alone are no reason to write.
    private func settle(_ working: Working, into next: inout BandSyncState) {
        next.erasures = working.erasures
        next.dirtyBands.formUnion(working.ownWrites.map { band(of: $0.recordID) })
        for key in working.mergeWrites.subtracting(working.ownWrites) {
            if let row = working.rows[key] ?? nil, row.deviceID == deviceID {
                next.mergeWritten[key] = RecordSeal(row)
            }
        }
    }

    /// Opens one verified copy: the AEAD, and the payload, which must say where it was found. Each record's own checks
    /// follow, one record at a time (`checkRecord`, `checkBand`).
    private func open(
        _ object: BandObject, context: EnvelopeContext, at location: BandLocation, state: BandSyncState
    ) async throws -> OpenedBand {
        let plaintext = try await passKeyring.openBand(object.envelope, context: context)
        let payload = try BandPayload.parse(plaintext, allowedKinds: Set(configuration.schemaVersions.keys))
        guard payload.isNamed(location), payload.bandCount == object.bandCount, payload.counter == object.counter,
            payload.counters.count == payload.bandCount, payload.counters[location.index] == payload.counter
        else { throw BandRejectionReason.locationMismatch }
        return OpenedBand(keyID: context.keyID, payload: payload)
    }

    /// A record's own checks that need no key: its envelope's context against its entry (a swap inside a signed band),
    /// and U5's ceiling on its version and its erasure's stamp. Returns the highest version it names.
    private func checkRecord(_ record: BandRecord) throws -> UInt64 {
        if let row = record.row { try checkEnvelope(of: row) }
        let version = max(record.row?.version ?? 0, record.erasure?.stamp.version ?? 0)
        guard version <= configuration.maximumVersion else {
            throw BandRejectionReason.versionAboveCeiling(record.key.recordID)
        }
        return version
    }

    /// A row's envelope must be the one its entry names, of a schema version this build reads.
    private func checkEnvelope(of row: StoredRecord) throws {
        guard let schemas = configuration.schemaVersions[row.kind] else {
            throw BandRejectionReason.recordContextMismatch(row.recordID)
        }
        let context = EnvelopeContext(
            recordID: row.recordID, vaultID: vaultID, schemaVersion: schemas.upperBound, kind: row.kind,
            keyID: row.keyID, recordVersion: row.version)
        do {
            _ = try Envelope.parse(
                row.envelope, expecting: context, schemas: schemas,
                maximumLength: RecordFormat.maximumEntryEnvelopeLength)
        } catch EnvelopeError.laterSchemaVersion {
            throw BandRejectionReason.laterSchemaVersion(row.recordID)
        } catch {
            throw BandRejectionReason.recordContextMismatch(row.recordID)
        }
    }

    /// Refuses to go on over a row of the store that a later version of the app wrote (§7.11, rule 6): it is left as it
    /// is until the update, whatever is read beside it, and the report asks for the update. Any other row that is not
    /// what its place says is the merger's to judge, as one that does not open is.
    private func requireReadableSchema(of row: StoredRecord) throws {
        do {
            try checkEnvelope(of: row)
        } catch BandRejectionReason.recordContextMismatch {
            return
        }
    }

    /// A record must be in the band its ID puts it in (§7.11, rule 2).
    private func checkBand(of record: BandRecord, at location: BandLocation) throws {
        guard band(of: record.key.recordID) == location.index else {
            throw BandRejectionReason.wrongBand(record.key.recordID)
        }
    }

    /// Asks the merger whether a version opens (`BandRecordMerger.admit`). Only its verdict on the bytes
    /// (`BandAdmissionError.doesNotOpen`) is the bytes' (`recordDoesNotOpen`, intrinsic); the keyring's answer that
    /// bands do not serve the vault, reached through the merger, ends the pass as at every merger call (`refusesVault`,
    /// review K1-2); any other failure that is not fatal and does not defer is the reader's own (`admissionFailed`),
    /// never a reason to refuse the band for its bytes (review finding K4-1).
    private func admitted(_ row: StoredRecord) async throws {
        do {
            try await merger.admit(row)
        } catch let error where Self.isFatal(error) || Self.defers(error) || Self.refusesVault(error) {
            throw error
        } catch BandAdmissionError.doesNotOpen {
            throw BandRejectionReason.recordDoesNotOpen(row.recordID)
        } catch {
            throw BandRejectionReason.admissionFailed(row.recordID)
        }
    }

    /// Joins one record's state from a band into the join in progress (ADR 0011, "Deletions"; docs/10 §5): the
    /// erasures join first; the band's version is settled against them; the local version is settled again if they
    /// grew; then the two versions merge.
    private func join(
        _ record: BandRecord, into working: inout Working, state: BandSyncState, fromOwnBand: Bool
    ) async throws {
        var opened = false
        try await join(record, into: &working, state: state, fromOwnBand: fromOwnBand, opened: &opened)
    }

    /// `join`, noting in `opened` the moment the record counts as opened here (review finding R11-2): it has no live
    /// version, or its version is the store's row byte for byte (opened when it was stored), or `admitted` returned.
    /// What the record loop parks is marked opened by this fact, never by which error stopped the join.
    private func join(
        _ record: BandRecord, into working: inout Working, state: BandSyncState, fromOwnBand: Bool,
        opened: inout Bool
    ) async throws {
        let key = record.key
        if working.rows[key] == nil {
            let row = try await stored { try await store.record(key) }
            let local = row.flatMap { $0.vaultID == vaultID ? $0 : nil }
            working.original[key] = .some(local)
            working.rows[key] = .some(local)
            // An own write not yet published, read now: its band is written whatever the merge makes of the row.
            if let local, isUnpublishedOwnWrite(local, state: state) {
                working.ownWrites.insert(key)
            }
        }
        let local = working.rows[key] ?? nil
        // Every version is opened on arrival unless this device holds exactly those bytes, so that one which does not
        // open is never stored and never carried on in a band of this device's (review finding 3).
        if let row = record.row, row != local {
            try await admitted(row)
        }
        opened = true
        if !fromOwnBand, let original = working.original[key], record.row != local || record.erasure != nil,
            try await claimsUnsent(record, held: original, state: state)
        {
            throw BandRejectionReason.claimsUnsentEdit(key.recordID)
        }
        var erasure = working.erasures[key]
        var erasureGrew = false
        if let remote = record.erasure {
            let joined = try await joined(erasure, remote, kind: key.kind)
            if joined != erasure {
                erasure = joined
                erasureGrew = true
            }
        }
        var remoteRow = record.row
        if let erasure, let row = remoteRow {
            switch try await resolve(erasure, of: row) {
            case .erase: remoteRow = nil
            case .keep: break
            case .replace(let kept):
                try check(kept, replacing: [row], erasure: erasure)
                remoteRow = kept
                working.ownWrites.insert(key)
            }
        }
        var localRow = local
        if erasureGrew, let erasure, let row = localRow {
            switch try await resolve(erasure, of: row) {
            case .erase: localRow = nil
            case .keep: break
            case .replace(let kept):
                try check(kept, replacing: [row], erasure: erasure)
                localRow = kept
                working.ownWrites.insert(key)
            }
        }
        var result: StoredRecord?
        switch (localRow, remoteRow) {
        case (nil, nil):
            result = nil
        case (nil, let remote?):
            result = remote
        case (let mine?, nil):
            result = mine
        case (let mine?, let remote?):
            if mine == remote {
                result = mine
            } else {
                switch try await mergeOrFail(local: mine, remote: remote) {
                case .keepLocal:
                    result = mine
                case .adoptRemote:
                    guard remote.version > mine.version else {
                        throw BandRejectionReason.invalidMergeResult(key.recordID)
                    }
                    result = remote
                case .replace(let merged):
                    try check(merged, replacing: [mine, remote], erasure: nil)
                    result = merged
                    working.mergeWrites.insert(key)
                }
            }
        }
        if result != local || erasure != working.erasures[key] {
            working.changed.insert(key)
            working.joinsThatChanged += 1
        }
        working.rows[key] = .some(result)
        working.erasures[key] = erasure
    }

    /// Whether `record`, from another device's band, claims an edit of this device's that never left, while this store
    /// holds one that did not (docs/02-architecture.md §7.11, rule 7). Nobody can have seen an edit that never left, so
    /// either the claim is false, or this installation is an older copy whose newer band the store hides or has not
    /// shown yet. Joined, a claim that is true would take the edit made here for one its author had seen, and drop it
    /// with no conflict shown.
    ///
    /// The entry waits, and only while there is something to lose: while the row here is this device's own and not in
    /// its bands (`isUnpublishedOwnWrite`), or its own erasure of the record is not. An entry is never judged by its
    /// clock alone, since anyone who may write can claim any number, and work that was sent, or came from others, holds
    /// nothing. The next write of this device's band ends the wait: it meets the hidden band (`standing(ofOwn:)`), or
    /// it lands and nothing here is unsent. It is never a reason to give the ID up.
    private func claimsUnsent(_ record: BandRecord, held: StoredRecord?, state: BandSyncState) async throws -> Bool {
        let key = record.key
        let ownErasure = state.ownErasures[key]
        let unsentRow = held.map { isUnpublishedOwnWrite($0, state: state) } ?? false
        guard unsentRow || ownErasure?.isUnsent == true else { return false }
        let sent = max(state.published[key]?.stamp.version ?? 0, ownErasure?.sent ?? 0)
        do {
            return try await latest(of: deviceID, in: record) > sent
        } catch let error where Self.isFatal(error) || Self.defers(error) || Self.refusesVault(error) {
            throw error
        } catch {
            throw BandRejectionReason.mergeFailed(key.recordID)
        }
    }

    /// The merger's judgement of a version against an erasure; a failure that is not storage or the keys is the
    /// merger's, the reader's own (`mergeFailed`).
    private func resolve(_ erasure: Erasure, of row: StoredRecord) async throws -> ErasureDecision {
        try requireReadableSchema(of: row)
        do {
            return try await merger.resolveErasure(erasure.summary, of: row, above: erasure.stamp.version)
        } catch let error where Self.isFatal(error) || Self.defers(error) || Self.refusesVault(error) {
            throw error
        } catch {
            throw BandRejectionReason.mergeFailed(row.recordID)
        }
    }

    private func mergeOrFail(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        // The band's version was held to this build's range as it was read; the store's row was not.
        try requireReadableSchema(of: local)
        do {
            return try await merger.merge(local: local, remote: remote)
        } catch let error where Self.isFatal(error) || Self.defers(error) || Self.refusesVault(error) {
            throw error
        } catch {
            throw BandRejectionReason.mergeFailed(remote.recordID)
        }
    }

    /// A version the merger wrote must be of the same record and vault, by this device, above what it replaces, and
    /// within U5's ceiling.
    private func check(_ row: StoredRecord, replacing: [StoredRecord], erasure: Erasure?) throws {
        let first = replacing[0]
        let floor = max(replacing.map(\.version).max() ?? 0, erasure?.stamp.version ?? 0)
        guard row.recordID == first.recordID, row.kind == first.kind, row.vaultID == vaultID,
            row.deviceID == deviceID, row.version > floor, row.version <= configuration.maximumVersion
        else { throw BandRejectionReason.invalidMergeResult(first.recordID) }
    }

    /// The join of two erasures of one record (`RecordMerger.joinErasureSummaries`), stamped with the later stamp; a
    /// join too large for a band keeps the later erasure, which erases no more than the join would.
    ///
    /// The failure is not reported, by choice (review of round 7): it can only err towards keeping. What the earlier
    /// erasure had seen and the later one had not is erased by neither here, so a version only the earlier one covered
    /// stays (kept after a deletion, F7.6), and a deletion of this device's own that loses to a later-stamped erasure
    /// is undone at the next merge of a copy it would have erased, which the person sees as an item back in the vault,
    /// never as data gone. A join fails short of a storage or locking error only for summaries past the merger's
    /// limits. Phase 2 decides whether the report counts these.
    private func joined(_ first: Erasure?, _ second: Erasure, kind: EnvelopeKind) async throws -> Erasure {
        guard let first else { return second }
        if first == second { return first }
        let stamp = max(first.stamp, second.stamp)
        do {
            return Erasure(
                stamp: stamp, summary: try await merger.joinErasureSummaries(first.summary, second.summary, kind: kind))
        } catch let error where Self.isFatal(error) || Self.defers(error) || Self.refusesVault(error) {
            throw error
        } catch {
            return first.stamp >= second.stamp ? first : second
        }
    }

    /// A row this device wrote that its bands do not carry yet, and that is not a merge result it merely stored.
    private func isUnpublishedOwnWrite(_ row: StoredRecord, state: BandSyncState) -> Bool {
        guard row.deviceID == deviceID else { return false }
        let seal = RecordSeal(row)
        return state.published[row.key] != seal && state.mergeWritten[row.key] != seal
    }

    // MARK: - Publish

    /// Writes the bands an own write changed (`publishBands`), after asking the keyring first, before anything is
    /// listed (review K1-2): a vault the keyring does not serve, or cannot yet say it does, writes nothing and lists
    /// nothing (`stoppedBy`); one that turns out not to be served part-way, or a keyring failure the port does not name
    /// (`.other`, review K3-3), stops there, reported, rather than failing the sync. A local storage failure fails it
    /// (`isFatal`). A lock anywhere in it is reported, never thrown (review findings R9-2 and K4-6), as in a pull: the
    /// keyring answers `locked` at whichever call it reaches first (the questions before the listing, sealing, signing,
    /// or the join of an own band's copy), and every save the publish made before it was of a complete state. `state`
    /// is the caller's local, which `sync()` does not save after the publish, and what the publish marked or measured
    /// in memory alone (dirty bands, a waiting band's inputs) is worked out again at the next publish.
    private func publish(state: inout BandSyncState) async throws -> BandSyncReport {
        var report = BandSyncReport()
        let keyID: UUID
        do {
            // An answer the port does not give to this question is the keyring's failure, a stop, as in a pull
            // (`currentKey`, review K6-6); a key not held is thrown, as before.
            keyID = try await currentKey()
        } catch SyncKeyringError.locked {
            report.locked = true
            return report
        } catch let error where Self.stopsBeforeListing(error) {
            report.stoppedBy = Self.stopReason(error)
            return report
        }
        do {
            try await publishBands(keyID: keyID, state: &state, report: &report)
        } catch SyncKeyringError.locked {
            report.locked = true
        } catch let stop as PublishStop {
            // As in a pull (§7.11): the keyring's answer, or a failure the port does not name, met at a keyring call
            // (`keyed`) ends the publish with a report. Anything else, the state store's failure or the record store's
            // `StorageFailure` above all, is thrown, as in a pull (review K4-2).
            report.stoppedBy = stop.reason
        } catch is StoreStop {
            // A record store error that ends the pass, met outside a join's catch sites (the scan, `contents`, U5's
            // high water or a commit of the own copy's join): reported, as in a pull (review K6-2), beside a lock the
            // own copy's join met before it (review K7-3).
            if report.stoppedBy == nil { report.stoppedBy = .other }
        }
        return report
    }

    private func publishBands(keyID: UUID, state: inout BandSyncState, report: inout BandSyncReport) async throws {
        // Whose bands count, and the key they are written under, are settled and saved before the own writes are looked
        // for and before anything is written (§7.11, rule 3): a publish stopped half-way leaves the rest marked. A
        // registry that cannot be read is the publish's stop (`PublishStop`), never "nobody counts" (review K10-1).
        let basis = Basis(trust: try await keyed { try await trustedAuthors() }, key: keyID)
        if settleBasis(&state, trust: basis.trust, key: keyID) { try await stateStore.saveBandState(state) }
        // Each own band's token as listed now, where a listing was read (the store has held one): what a band decided
        // too large from the store is checked against (`JoinedOwnCopy`). A name listed with two tokens has none.
        var listedTokens: [String: BandChangeToken?] = [:]
        if !state.enrolledBands.isEmpty {
            // Nothing is written without the listing that tells a reset from a deleted band (open question 4): one
            // that fails without stopping the sync leaves every band for the next (review finding R5-4).
            let own: [BandListingEntry]
            do {
                own = try await transport.list(
                    prefix: BandLocation.prefix(vaultID, device: deviceID, set: configuration.set))
            } catch let error as SyncTransportError where Self.listingDefers(error) {
                report.listingsDeferred.append(deviceID)
                report.ownBandsUnlisted = error
                return
            }
            if !own.contains(where: { location(named: $0.name)?.device == deviceID }) {
                throw BandSyncError.resetSuspected
            }
            for entry in own where location(named: entry.name)?.device == deviceID {
                if let listed = listedTokens[entry.name], listed != entry.token {
                    listedTokens[entry.name] = .some(nil)
                } else {
                    listedTokens[entry.name] = .some(entry.token)
                }
            }
        }
        // An own write not yet published marks its band, and the same scan measures each band with the store's records
        // alone (review finding R8-2).
        var scan = try await scanStore(state)
        let storeOnly = markOwnWritesAndMeasure(scan, state: &state, report: &report)
        // Enrolment writes every band once: those not written yet, not every band at every publish while one cannot be
        // written.
        if !state.enrolled {
            state.dirtyBands.formUnion((0..<state.bandCount).filter { !state.enrolledBands.contains($0) })
        }
        // A band whose last write left something out is written again once its fit could differ (review finding R6-2):
        // the limit changed, or what it keeps beyond the store's records did (an entry joined at last, another carried
        // beside it). Where only the store's records changed (a merge of another device's edit), it is written again
        // only if more slots would fit now than it holds (review finding R7-4): a merge into a full band would
        // otherwise cost a whole band's upload with no edit of this device's, and those are the fullest bands.
        for (index, waiting) in state.handOnWaiting where !state.dirtyBands.contains(index) {
            guard index < state.bandCount else {
                state.handOnWaiting[index] = nil
                continue
            }
            let records = Array(scan.bands[index].values)
            let slots = handOnSlots(of: index, state: state)
            let inputs = fitInputs(records, slots)
            guard inputs != waiting.inputs else { continue }
            if inputs.limit == waiting.inputs.limit, inputs.slots == waiting.inputs.slots,
                fittedSlots(records, slots, index: index, keyID: keyID, bandCount: state.bandCount) <= waiting.handedOn
            {
                state.handOnWaiting[index]?.inputs = inputs
                continue
            }
            state.dirtyBands.insert(index)
        }

        // Whether a band was left unwritten with its dirty mark not saved: it is saved once afterwards.
        var unsaved = false
        for index in state.dirtyBands.sorted() {
            let location = location(deviceID, index)
            let room =
                configuration.maximumBandLength
                - Self.sealingOverhead(at: location, keyID: keyID, bandCount: state.bandCount)
            // A band whose store records alone pass the room is not written (open question 2): the fit puts the
            // store's records first, whole. It is reported and stays dirty, and is decided from the store, without
            // fetching, joining and encoding its own copy again (which cost a whole band's download and
            // `log2(slots) + 1` encodings at every sync, quiet or not, review finding R8-2), only where that join
            // could change nothing (`JoinedOwnCopy`): this engine joined the copy the listing names and decided the
            // band too large, and the band's records in the store are as that join and this engine's later joins left
            // them. Anything else, a store rolled back on its own (A8) above all, which the pull does not heal while
            // the token holds still, has the copy fetched and joined first, below (review finding R9-1). Nothing is
            // written either way, so nothing leaves the band (P3).
            if storeOnly[index].length > room, let copy = joinedOwnCopies[index],
                copy.fingerprint == storeOnly[index].fingerprint,
                let listed = listedTokens[location.name] ?? nil, listed == copy.token
            {
                tooLarge(location, handOn: handOn(of: index, state: state), report: &report)
                unsaved = true
                continue
            }
            var attempts = 0
            var putAgain = false
            while attempts < configuration.maximumPutAttempts {
                attempts += 1
                // Before rewriting a band, join every copy of it on the transport: this device may hold less than its
                // band does (a rolled-back store, a restore over itself), and the new band must contain the old one,
                // but for a version this device has not opened, which the join keeps in the stash instead and the write
                // leaves out (review finding R12-1), or, past that share, holds the band for (R13-2). Whatever leaves
                // the join, its report is absorbed first (review K7-3): a `StoreStop` from its commit or U5's high
                // water is reported beside the lock the join met before it, never in its place (K5-2).
                var joinReport = BandSyncReport()
                let joined: [Int: OwnBandRead]
                do {
                    joined = try await fetchAndJoin(
                        [(location, nil)], basis: basis, scan: &scan, state: &state, report: &joinReport)
                } catch {
                    report.absorb(joinReport)
                    throw error
                }
                report.absorb(joinReport)
                if joinReport.locked || joinReport.storeChanged || joinReport.stoppedBy != nil { return }
                // Only over what this attempt read and joined whole: a band with copies left unread, deferred, or
                // whose fetch failed or was withheld waits, dirty and reported, for a sync that can (P3).
                guard let read = joined[index] else {
                    report.ownBandsNotJoined.append(location)
                    break
                }
                // What the transport does not call settled may be replaced by what it has not shown yet: writing over
                // it would put this band beside a newer one, and two bands of one device that neither has seen are two
                // lives of it (§7.11, rule 7). `fetchAndJoin` named it.
                guard read.settled else {
                    unsaved = true
                    break
                }
                // As many writes of this band as may be in question are: the last is put again, as it is. It was made
                // from a join of everything that was under the name, and everything read there since was one of these
                // writes or older, so it replaces nothing it does not hold (rule 2). Once it, or another of them, is
                // read back, the band is written with what came after.
                if state.tried[index, default: []].count >= configuration.maximumUnresolvedPuts {
                    unsaved = true
                    guard !putAgain, let held = state.heldFiles[index] else { break }
                    putAgain = true
                    do {
                        _ = try await transport.put(location.name, contents: held, expecting: read.token)
                        report.uploadedBytes += held.count
                    } catch BandTransportError.changedSinceLastRead {
                        report.lostCompareAndSwap += 1
                    } catch let error as SyncTransportError where !error.stopsSync {
                        report.ownBandsRefused.append(location)
                        break
                    }
                    continue
                }
                // The store's records, whoever wrote them (review Info C), then what the band keeps beyond them, from
                // the stash (ADR 0011, the invariant): the versions this device could not join, carried beside the
                // store's version (review findings N2, R5-1, R6-1), and what it hands on.
                let records = Array(scan.bands[index].values)
                let handOn = handOn(of: index, state: state)
                let slots = handOn.slots
                // The rule every write keeps (review finding R16-1): each entry kept for an own band, of a carried
                // kind, is marked, and no mark names an entry its slot lacks or lies on another carrier's slot. Settled
                // at the load and kept by every write into the stash since, so this changes nothing on any path known;
                // it is here for one that breaks the rule (review finding R17-2). A debug build traps; a release build,
                // where an assertion is compiled out, settles the marks here instead, and the save below stores them
                // before the `put`. `settleMarks` is the condition, never an assertion's argument, so it runs in every
                // configuration. Nothing between here and the save writes the stash.
                if settleMarks(&state) {
                    assertionFailure("a band about to be written with the stash's marks unsettled")
                }
                let (counter, overflow) = state.counter.addingReportingOverflow(1)
                guard !overflow else { throw BandSyncError.counterExhausted }
                var counters = state.ownCounters
                counters[index] = counter
                let bandCount = state.bandCount
                let payload = { (handedOn: Int) in
                    BandPayload(
                        vaultID: self.vaultID, device: self.deviceID, index: index, bandCount: bandCount,
                        counter: counter, counters: counters, records: records,
                        passedOverRecords: slots[..<handedOn].flatMap(\.records))
                }
                let context = location.envelopeContext(keyID: keyID, bandCount: bandCount, counter: counter)
                // The store's records come first, and what the band keeps beyond them fills the room left, whole slots
                // in `handOnSlots`' order (review findings R5-6, R6-1): nothing kept beside them keeps this device's
                // own edits from being written. What does not fit stays in the stash, reported, and the band is written
                // again once more of it would fit (`handOnWaiting`, R6-2, R7-4). The size is decided on the plaintext,
                // under a bound on what sealing adds that is certain to seal (review finding R7-1): measuring the
                // sealed band instead let the sealer refuse a band past the envelope cap first, and its error left the
                // publish, and every band after this one, unwritten.
                var handedOn = slots.count
                var plaintext = payload(handedOn).encoded()
                if plaintext.count > room, !slots.isEmpty {
                    handedOn = Self.fitted(slots.count - 1, room: room) { payload($0).encoded().count }
                    plaintext = payload(handedOn).encoded()
                }
                // Only the store's records can pass the limit now (open question 2), as the join grew them: the band
                // is not written, and is reported with everything it keeps beyond them. One band's size never ends the
                // publish; the next is written.
                guard plaintext.count <= room else {
                    tooLarge(location, handOn: handOn, report: &report)
                    // What this attempt joined, and the band's records in the store as it read them after the join:
                    // a later publish decides the band from the store alone while both hold (review finding R9-1).
                    joinedOwnCopies[index] = JoinedOwnCopy(
                        token: read.token, fingerprint: Self.fingerprint(of: records))
                    unsaved = true
                    break
                }
                // What a band that holds all this says of itself, sent now or already there.
                let sent = { (state: inout BandSyncState, report: inout BandSyncReport) in
                    self.noteSent(records, state: &state)
                    report.carriedUnjoined += Self.carriedBeside(slots)
                    report.unopenedHeld += handOn.held
                    report.handOnDeferred += slots[handedOn...].reduce(0) { $0 + $1.records.count }
                    state.handOnWaiting[index] =
                        handedOn < slots.count
                        ? BandWaiting(inputs: self.fitInputs(records, slots), handedOn: handedOn) : nil
                    state.dirtyBands.remove(index)
                }
                // Already there: one copy, this installation's latest, and all that would be written is in it, under
                // the key it would be written under. Compared is what was just read with what was just built; nothing
                // is remembered for it. So a mark that turns out to ask for nothing (rule 3's all err on that side)
                // costs one read.
                let contents = OwnBandContents(
                    keyID: keyID, records: records, others: slots[..<handedOn].flatMap(\.records))
                if read.contents == contents {
                    sent(&state, &report)
                    report.bandsAlreadyThere.append(index)
                    try await stateStore.saveBandState(state)
                    break
                }
                plaintext = BandPayload.padded(plaintext, room: room)
                let object: BandObject
                do {
                    object = try await sealed(
                        plaintext, at: location, context: context, bandCount: bandCount, counter: counter)
                } catch EnvelopeError.tooLarge {
                    // A sealer that adds more than the bound allows: too large all the same, never a throw (R7-1).
                    tooLarge(location, handOn: handOn, report: &report)
                    unsaved = true
                    break
                }
                let bytes = object.serialized()
                // Never above the limit, so that a copy of an own band above it is provably not this device's (review
                // finding N3). The bound makes this hold; it is checked, not assumed.
                guard bytes.count <= configuration.maximumBandLength else {
                    tooLarge(location, handOn: handOn, report: &report)
                    unsaved = true
                    break
                }
                // Written down before it is written: the counter, so that a crash never reuses it, and the signature,
                // so that the band is known for this installation's whenever it turns up, whatever becomes of the
                // `put` and of what follows it (§7.11, rule 7). This save also stores the marks just settled: the
                // tripwire before the `put` vouches for the stored row as well as the state in memory only because
                // nothing writes the stash between this save and the `put` (review finding R17-2).
                let file = OwnBandFile(counter: counter, signature: object.signature)
                state.counter = counter
                state.tried[index, default: []].append(file)
                if state.tried[index, default: []].count >= configuration.maximumUnresolvedPuts {
                    state.heldFiles[index] = bytes
                }
                try await stateStore.saveBandState(state)
                // The marks settled before that save, unchanged since (R16-1, R17-2): a debug tripwire for a stash
                // write between it and this `put`.
                assert(marksSettled(state), "a band written with the stash's marks unsettled")
                do {
                    let write = try await transport.put(location.name, contents: bytes, expecting: read.token)
                    report.bandsWritten.append(index)
                    report.uploadedBytes += bytes.count
                    // Sent once the store as a whole holds it, and not before (§7.11, rule 7): until a read says so,
                    // the band stays marked and its signature stays in `tried`.
                    guard write.settled else {
                        report.ownBandsUnsettled.append(location)
                        break
                    }
                    resolve(file, at: index, state: &state)
                    // What the band carries beside the store's rows is joined again from the stash at every pull
                    // (`joinStashedVersions`), so the band itself need not be fetched again.
                    state.accepted[location.name] = write.token
                    let key = BandKey(device: deviceID, index: index)
                    state.highWater[key] = max(state.highWater[key] ?? 0, counter)
                    sent(&state, &report)
                    try await stateStore.saveBandState(state)
                    break
                } catch BandTransportError.changedSinceLastRead {
                    // Not an error to recover from: fetch what is there, join it, and write again (ADR 0011,
                    // "Transports", CloudKit). Every save is a join, so any order of them gives the same state.
                    report.lostCompareAndSwap += 1
                } catch let error as SyncTransportError where !error.stopsSync {
                    // One band's failure, which says nothing of whether it landed: the band stays marked and its
                    // signature in `tried`, for the next sync to find out, and the bands after it are written.
                    report.ownBandsRefused.append(location)
                    break
                }
            }
            if state.tried[index, default: []].count >= configuration.maximumUnresolvedPuts {
                report.ownBandsUnresolved.append(location)
            }
        }
        // A device has enrolled once each band is written, or is too large to write (open question 2, review finding
        // R7-1): that band stays dirty and reported at every publish, and the device's other bands are written lazily
        // meanwhile, as any enrolled device's. At least one band must be written (review finding R8-3): an enrolled
        // device reads a listing with none of its bands as a reset (`resetSuspected`), so one that enrolled with every
        // band too large stopped at every later sync. Until one is written it stays unenrolled, reports every band too
        // large, and tries again at each publish.
        if unsaved { try await stateStore.saveBandState(state) }
        let tooLargeNow = Set(report.ownBandsTooLarge.map(\.index))
        if !state.enrolled, !state.enrolledBands.isEmpty,
            (0..<state.bandCount).allSatisfy({ state.enrolledBands.contains($0) || tooLargeNow.contains($0) })
        {
            state.enrolled = true
            try await stateStore.saveBandState(state)
        }
    }

    /// Marks the band of every own write not yet published, and measures each band's plaintext with the store's records
    /// alone: what decides a band too large before anything is fetched for it. Measured by
    /// `BandPayload.measuredLength`, the encoder's own measure, and fingerprinted as `JoinedOwnCopy` remembers it. By
    /// index.
    ///
    /// A row above U5's ceiling (`maximumVersion`) is in no band: every reader, this device included, would refuse it
    /// there. It is named (`rowsAboveCeiling`), stays in the store, and marks nothing, so its band is written without
    /// it and the other records of the band are not held up by it.
    private func markOwnWritesAndMeasure(
        _ scan: StoreScan, state: inout BandSyncState, report: inout BandSyncReport
    ) -> [StoreMeasure] {
        report.rowsAboveCeiling += scan.aboveCeiling.sorted {
            $0.recordID != $1.recordID ? $0.recordID.precedes($1.recordID) : $0.kind.rawValue < $1.kind.rawValue
        }
        for (index, records) in scan.bands.enumerated()
        where records.values.contains(where: { $0.row.map { isUnpublishedOwnWrite($0, state: state) } ?? false }) {
            state.dirtyBands.insert(index)
        }
        return scan.bands.map {
            StoreMeasure(
                length: BandPayload.measuredLength(of: $0.values, bandCount: state.bandCount),
                fingerprint: Self.fingerprint(of: $0.values))
        }
    }

    /// One band's records in the store as the publish's scan measures them: their plaintext alone, and their
    /// fingerprint.
    struct StoreMeasure {
        var length: Int
        var fingerprint: UInt64
    }

    /// An own band's copy as this engine last joined it, before deciding the band too large (review finding R9-1): the
    /// token the join read, and the fingerprint of the band's records in the store (its rows and erasures) as the join
    /// left them, moved since by every join this engine committed (`noteCommitted`). While the listing names that token
    /// and the store's records still have that fingerprint, joining the copy again changes nothing: a join is
    /// idempotent and only ever adds (docs/10-sync-correctness.md), so after it the store holds everything the copy
    /// does, and this engine's own joins keep that so. Anything else that changes the band's records (the person's edit
    /// or deletion, a store or band state rolled back, A8) changes the fingerprint, and the copy is fetched and joined
    /// again: the heal of a rolled-back store the publish's join is for, which the pull does not do while the token
    /// holds still.
    struct JoinedOwnCopy {
        var token: BandChangeToken?
        var fingerprint: UInt64
    }

    /// The fingerprint of a band's records: the wrapping sum of a 64-bit hash of each row's record key and sealing
    /// (`RecordSeal`, unique to each sealing) and of each erasure, so it does not depend on order and moves by
    /// differences (`noteCommitted`). The hash is Swift's `Hasher`, keyed afresh in each process, so neither A8 nor
    /// anyone else can aim at a collision; a collision would only delay a heal, since a band decided too large is not
    /// written. Kept in this engine's memory alone, never stored.
    static func fingerprint(of records: some Sequence<BandRecord>) -> UInt64 {
        records.reduce(0) { $0 &+ fingerprint($1.key, row: $1.row, erasure: $1.erasure) }
    }

    static func fingerprint(_ key: RecordKey, row: StoredRecord?, erasure: Erasure?) -> UInt64 {
        var total: UInt64 = 0
        if let row {
            var hasher = Hasher()
            hasher.combine(0 as UInt8)
            hasher.combine(key)
            hasher.combine(RecordSeal(row))
            total &+= UInt64(UInt(bitPattern: hasher.finalize()))
        }
        if let erasure {
            var hasher = Hasher()
            hasher.combine(1 as UInt8)
            hasher.combine(key)
            hasher.combine(erasure)
            total &+= UInt64(UInt(bitPattern: hasher.finalize()))
        }
        return total
    }

    /// Moves every remembered own copy's fingerprint (`JoinedOwnCopy`) by what a join this engine committed changed in
    /// that band: a join only adds, so the store still holds everything the copy does.
    private func noteCommitted(_ working: Working) {
        guard !joinedOwnCopies.isEmpty else { return }
        for key in working.changed {
            let before = Self.fingerprint(
                key, row: working.original[key] ?? nil, erasure: working.originalErasures[key])
            let after = Self.fingerprint(key, row: working.rows[key] ?? nil, erasure: working.erasures[key])
            joinedOwnCopies[band(of: key.recordID)]?.fingerprint &+= after &- before
        }
    }

    /// Reports an own band too large to write (open question 2), with everything it keeps beyond the store's records:
    /// the versions carried beside (`carriedUnjoined`) and every entry it would carry or hand on (`handOnDeferred`).
    private func tooLarge(_ location: BandLocation, handOn: HandOn, report: inout BandSyncReport) {
        report.ownBandsTooLarge.append(location)
        report.carriedUnjoined += Self.carriedBeside(handOn.slots)
        report.handOnDeferred += handOn.slots.reduce(0) { $0 + $1.records.count }
        report.unopenedHeld += handOn.held
    }

    /// The records whose versions an own band carries beside the store's (`HandOnSlot.carriedBeside`).
    static func carriedBeside(_ slots: [HandOnSlot]) -> [RecordKey] {
        slots.filter(\.carriedBeside).compactMap { slot in
            EnvelopeKind(rawValue: slot.rawKind).map { RecordKey(recordID: slot.recordID, kind: $0) }
        }
    }

    /// How many of `slots`, whole and in order, band `index` would take beside `records` if written now, as `publish`
    /// decides it (review finding R7-4). A band's encoding has fixed-width counters, so its length does not depend on
    /// the counter a write would use.
    private func fittedSlots(_ records: [BandRecord], _ slots: [HandOnSlot], index: Int, keyID: UUID, bandCount: Int)
        -> Int
    {
        let location = location(deviceID, index)
        let room =
            configuration.maximumBandLength - Self.sealingOverhead(at: location, keyID: keyID, bandCount: bandCount)
        return Self.fitted(slots.count, room: room) { handedOn in
            BandPayload(
                vaultID: self.vaultID, device: self.deviceID, index: index, bandCount: bandCount, counter: 0,
                counters: Array(repeating: 0, count: bandCount), records: records,
                passedOverRecords: slots[..<handedOn].flatMap(\.records)
            ).encoded().count
        }
    }

    /// What a band's fit is made from (`BandFitInputs`): the store's records' lengths and each slot's, in order.
    private func fitInputs(_ records: [BandRecord], _ slots: [HandOnSlot]) -> BandFitInputs {
        BandFitInputs(
            limit: configuration.maximumBandLength,
            storeLength: records.reduce(0) { $0 + OpaqueBandRecord($1).storedLength }, slots: slots.map(\.fitInput))
    }

    /// The most sealing, signing and the container add to a band's plaintext at `location` (review finding R7-1): the
    /// container, the longest signature `BandObject` reads, the envelope's header with the band's context at the
    /// highest counter (whose encoding is the longest), and the tag. A plaintext within `maximumBandLength` less this
    /// makes a band within the limit whatever the counter, and at the default limit an envelope within
    /// `Envelope.maximumLength`, which the sealer never refuses for its size.
    static func sealingOverhead(at location: BandLocation, keyID: UUID, bandCount: Int) -> Int {
        let context = location.envelopeContext(keyID: keyID, bandCount: bandCount, counter: .max)
        return BandObject.containerLength + BandObject.maximumSignatureLength + EnvelopeHeader.fixedPrefixLength
            + context.canonicalAAD().count + Envelope.tagLength
    }

    /// How many of `count` slots, whole and in order, a band takes beside the store's records: all where their
    /// plaintext fits in `room`, else the most that do (none where the store's records alone do not). A band's
    /// encoding grows with every slot it takes (entries are deduplicated within a slot), so the search is exact.
    static func fitted(_ count: Int, room: Int, plaintextLength: (Int) -> Int) -> Int {
        if plaintextLength(count) <= room { return count }
        var (low, high) = (0, count - 1)
        while low < high {
            let middle = (low + high + 1) / 2
            if plaintextLength(middle) <= room {
                low = middle
            } else {
                high = middle - 1
            }
        }
        return low
    }

    /// One band's plaintext sealed, signed and put in its container.
    private func sealed(
        _ plaintext: [UInt8], at location: BandLocation, context: EnvelopeContext, bandCount: Int, counter: UInt64
    ) async throws -> BandObject {
        let envelope = try await keyed { try await passKeyring.sealBand(plaintext, context: context) }
        let signature = try await keyed {
            try await passKeyring.signBand(
                BandObject.signedMessage(name: location.name, envelope: envelope), author: deviceID)
        }
        // A signature longer than a container holds is refused by every reader, this device included
        // (`signatureTooLong`), and one past 65,535 bytes does not fit the container's length field. Refused here,
        // before anything is encoded or uploaded, as the engine's own check, not an answer the keyring gave: it is
        // thrown out of the publish, as any error that is neither the keyring's stop nor a lock is (review 8's note;
        // `sealingOverhead` allows `maximumSignatureLength` and no more).
        guard signature.count <= BandObject.maximumSignatureLength else {
            throw BandFormatError.signatureTooLong(signature.count)
        }
        return BandObject(bandCount: bandCount, counter: counter, signature: signature, envelope: envelope)
    }

    // MARK: - Errors

    /// Whether a listing of one device's bands that failed leaves that device for the next sync rather than ending it
    /// (review finding R5-4): each device's folder is a failure of its own, one damaged directory, one coordination
    /// timeout or one folder planted too full to list (`listingTooLarge`), and must not keep every other device from
    /// being read. What stops the sync is what says the store itself cannot be used now (`stopsSync` but for
    /// `listingTooLarge`: unavailable, rate-limited, over quota, not authenticated, or reset); any error that is not a
    /// `SyncTransportError` stops it too.
    static func listingDefers(_ error: SyncTransportError) -> Bool {
        if case .listingTooLarge = error { return true }
        return !error.stopsSync
    }

    /// Errors that end the sync where it stands: local storage, and a transport that cannot be used now. Local storage
    /// is any `StorageFailure`, as in the log engine: `SQLiteRecordStore` lets its connection's failure through from a
    /// read or a commit, and a keyring or merger that reads the store passes it on (review K3-3). Never the keyring's
    /// answer about the vault, never a band or record refused.
    static func isFatal(_ error: any Error) -> Bool {
        if error is any StorageFailure { return true }
        if let error = error as? SyncTransportError { return error.stopsSync }
        if error is BandSyncError { return true }
        return false
    }

    /// Errors that leave a band for a later sync rather than failing it: the vault locked, a key not held yet, or
    /// nothing to verify against yet or not yet known whether bands serve the vault (`trustedKeyUnavailable`, which
    /// ends the pass instead where the engine asks about the vault or the registry, and in a publish:
    /// `stopsBeforeListing`, `askRegistry`, `keyed`).
    static func defers(_ error: any Error) -> Bool {
        switch error as? SyncKeyringError {
        case .locked?, .unknownKey?, .trustedKeyUnavailable?: return true
        default: return false
        }
    }

    /// Failures that are the same for this reader at every sync until its registry, keys or format change (review
    /// findings 2 and N4), so that the name is remembered under the verification epoch: the container, kind, context
    /// and payload, a bad signature by an author the registry lists, a signature by an author the registry does not
    /// list (`untrustedAuthor`: the epoch moves with the registry, `BandKeyring.verificationEpoch`, so a registry that
    /// lagged is looked at again once it catches up, while a name under a device ID anyone made up costs one fetch per
    /// change of registry, not one per sync), a failed AEAD, and what the payload says against where it was found.
    /// Anything else (a merge that failed, a version out of reach) is the reader's, and the
    /// name is fetched again next sync.
    static func isIntrinsic(_ error: any Error) -> Bool {
        if error is BandFormatError || error is EnvelopeError { return true }
        switch error as? SyncKeyringError {
        case .authenticationFailed?, .untrustedAuthor?: return true
        default: break
        }
        switch error as? BandRejectionReason {
        case .locationMismatch?, .recordContextMismatch?, .laterSchemaVersion?, .wrongBand?, .recordDoesNotOpen?,
            .versionAboveCeiling?, .overLengthLimit?, .copiesLeftUnread?:
            return true
        default: return false
        }
    }

    /// Whether a record's refusal is its bytes' alone, so that an entry of the same bytes may leave a slot this device
    /// writes into its bands (review findings R17-3 and R18-1; `unstashRefused`): no build of any reader would pass it.
    /// That is U5's ceiling (`versionAboveCeiling`), which is part of the band format (`BandSyncConfiguration
    /// .maximumVersion`, never raised without a format bump), so no build of this format reads above it. That no writer
    /// writes above it is a requirement on the writers, not yet a fact (review finding R19-4: the session's saves stop
    /// at `UInt64.max` today, ADR 0011, "Phase 2 needs"); the eviction loses nothing either way, since it waits for the
    /// quarantine to hold the bytes. Not `recordDoesNotOpen`, which a codec too old (R10-6) or a genuine version under
    /// a squatted key ID (R11-3) makes as well as junk; not `laterSchemaVersion` (the honest skew) nor
    /// `recordContextMismatch`, which a build that reads another range may not find; not `wrongBand`, which says where
    /// a copy put the record, not what it is (R17-3). Those leave the entry where it is: a version some later build, or
    /// another device, may open. The stash join's entry that does not parse has a rule of its own
    /// (`joinStashedVersions`).
    static func refusesTheEntry(_ error: any Error) -> Bool {
        if case .versionAboveCeiling? = error as? BandRejectionReason { return true }
        return false
    }

    static func admissionFailed(_ error: any Error) -> Bool {
        if case .admissionFailed? = error as? BandRejectionReason { return true }
        return false
    }

    static func isLaterFormat(_ error: any Error) -> Bool {
        if case .laterSchemaVersion? = error as? BandRejectionReason { return true }
        switch error as? BandFormatError {
        case .laterFormat?, .unsupportedBandCount?, .unsupportedRecordKind?: return true
        default: return false
        }
    }

    /// Why a band or record was refused, as the report names it. An error of a type the engine does not know (a
    /// keyring's, a merger's or a record store's outside their ports' contracts) is the reader's failure, never the
    /// bytes': `.keyring(.other)`, not intrinsic, never a malformed band (review K1-2; review finding R13-5). Wherever
    /// a pass meets it, from `verifyBand`, `openBand` or a record store alike, it ends the pass with a report
    /// (`endsPass`, `stoppedBy == .other`), never a throw: PR #24's engine threw `BandSyncError.keyringFailure` for the
    /// three keyring calls (R12-3, R13-3) and named a store's as the record's refusal; PR #25, merging PR #24's rounds
    /// 12 and 13, kept the reported stop and removed `keyringFailure` (review R13-4).
    static func reason(_ error: any Error) -> BandRejectionReason {
        if let reason = error as? BandRejectionReason { return reason }
        if let error = error as? BandFormatError { return .format(error) }
        if let error = error as? EnvelopeError { return .envelope(error) }
        if let error = error as? SyncKeyringError { return .keyring(error) }
        return .keyring(.other)
    }

    /// Whether an error is the keyring's answer about the vault rather than about one band or record, and so ends the
    /// vault's pass (review K1-2): `notPermitted` (bands do not serve the vault), or a failure the port does not name
    /// (`other`, or an error of any other type, a transport's included: review K4-3). Never intrinsic: the band in hand
    /// is not joined, nothing of it is kept aside or remembered, and the next sync looks again. Not a fatal error, nor
    /// one that defers a band (`locked`, `unknownKey`, `trustedKeyUnavailable`), each of which keeps its own handling.
    /// Asked only where a keyring call can be what threw: a pull's catch sites, whose `do` blocks call no transport
    /// (the listing and the fetch have catches of their own), and a publish's `keyed`, which encloses one
    /// keyring call and nothing else (review K4-2). So a transport's error met here came through the keyring, and is
    /// its failure; one from the transport itself keeps its own handling where the transport is called. A `PublishStop`
    /// (a type `reason` does not know) is a stop too, whose answer `stopReason` keeps (review K5-6). A pull's catch
    /// sites also enclose the record store's read inside a join, whose port throws only `StorageFailure`s (fatal,
    /// review R12-2); one that threw an error of some other type is outside that contract and is a stop here too, by
    /// rule (the merge of PR #24's round 12, review R13-4): an error nothing can attribute is no record's, so it ends
    /// the pass with nothing refused, stashed, written or remembered, where PR #24's engine stashed the version as the
    /// reader's own (R12-1). Reported as `.other`, it says "a failure the port does not name", not which component
    /// failed. Every other record store call of a pull or publish stops on the same errors (`stored`, review K6-2), as
    /// a `StoreStop`, which this predicate holds for too.
    static func endsPass(_ error: any Error) -> Bool {
        if isFatal(error) || defers(error) { return false }
        switch error as? SyncKeyringError {
        case .notPermitted?, .other?: return true
        default: return reason(error) == .keyring(.other)
        }
    }

    /// What ends a pass before anything is listed (review K1-2): what ends one part-way, and `trustedKeyUnavailable`,
    /// which then says the keyring cannot tell yet whether it serves the vault at all (§7.11), so the pass is left
    /// whole for a later sync.
    static func stopsBeforeListing(_ error: any Error) -> Bool {
        endsPass(error) || (error as? SyncKeyringError) == .trustedKeyUnavailable
    }

    /// The keyring's answer as `BandSyncReport.stoppedBy` names it. A `PublishStop` keeps the answer it carries
    /// (review K5-6): a `keyed` call inside another, or a pull path that met one, reports the keyring's answer, not
    /// `.other`. A `StoreStop` is `.other` whatever the store threw (review K7-1): a store's `notPermitted` is not the
    /// keyring's answer about the vault.
    static func stopReason(_ error: any Error) -> SyncKeyringError {
        if let stop = error as? PublishStop { return stop.reason }
        return (error as? SyncKeyringError) ?? .other
    }

    /// Whether the keyring said that bands do not serve this vault. The merger's own failures become the record's
    /// refusal (`recordDoesNotOpen`, `mergeFailed`); this one passes through, to end the pass (review K1-2).
    static func refusesVault(_ error: any Error) -> Bool {
        if case .notPermitted? = error as? SyncKeyringError { return true }
        return false
    }

    static func distinct(_ copies: [[UInt8]]) -> [[UInt8]] {
        var seen: Set<[UInt8]> = []
        return copies.filter { seen.insert($0).inserted }
    }
}

extension BandRejectionReason: Error {}
