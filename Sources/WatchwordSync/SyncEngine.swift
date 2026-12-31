import Foundation
import WatchwordEnvelope
import WatchwordStore

public struct SyncConfiguration: Sendable {
    /// The record kinds sync carries, and the schema versions this build reads of each (`ItemCodec.schemaVersions` for
    /// items), one of which each record's envelope must claim. A record of a later version stops its stream, as an
    /// entry of a critical kind this build does not know does (`SyncRejectionReason.laterSchemaVersion`, §7.5).
    public var schemaVersions: [EnvelopeKind: ClosedRange<UInt64>]
    public var maximumEntriesPerSegment = 256
    /// Segments are split well below the envelope cap, so one large edit cannot make a segment unwritable.
    public var maximumSegmentPayloadLength = 8 << 20
    /// Remote versions above this are refused outright: far from `UInt64.max`, so no item can be frozen by a version
    /// with no room above it (review finding U5).
    public var maximumVersion: UInt64 = 1 << 62
    /// Remote versions more than this far above the highest version this device has seen in the vault are quarantined
    /// rather than merged (review finding U5: implausible jumps).
    public var maximumVersionJump: UInt64 = 1 << 20
    /// Segments not yet covered by a snapshot before the elected device writes one. Never fewer than twice the number
    /// of streams, so the acknowledgement segments a snapshot causes can never trigger the next one.
    public var snapshotThreshold = 64
    /// Sequence numbers and acknowledgement values above this are refused (a stream would need trillions of segments
    /// to reach it), so no arithmetic on them can overflow.
    public var maximumSequence: UInt64 = 1 << 48
    /// Whether this device writes snapshots and collects its own segments. Off for a shared vault: a write cut is
    /// judged against the departing account's own segments, so they must stay on the transport for every device
    /// that has yet to judge it (docs/02-architecture.md §8.8, "a departed account's log").
    public var maintainsLog = true
    /// In a vault whose log is never collected (`maintainsLog` off, a shared vault): the devices whose word about this
    /// device's own stream it takes, its own account's (round 5's L-M2). A snapshot's coverage or a segment's
    /// acknowledgement from one of them, not revoked, that says it merged this stream at or past the next number
    /// moves this device's next number above it (`push`): its state is older than what it published (a restored
    /// backup, A8), and those numbers were taken out of the store since (a member with delete access), so nothing
    /// listed shows them; publishing there anew, a device that merged them would never read it. A move, never a hold:
    /// the numbers are gone, and a hold would never end. Another account's word moves nothing: any member could
    /// otherwise push this device's numbering out of reach (Z154). `nil` takes nobody's word, as before.
    public var ownStreamWitnesses: Set<UUID>?
    /// Entries of ignorable record kinds this version does not carry that one vault keeps aside (`SyncStash`, ADR
    /// 0009), and their bytes, in all and for what any one device's objects carried. Past any of them, an entry is
    /// not kept (`SyncReport.unknownEntriesDropped`, `SyncStash.overflow`): the stream still merges, the device writes
    /// no ordinary snapshot, and the version that learns the kind replays the log. Generous: one per record, writing
    /// device and deletion, a few hundred bytes each; the per-device share keeps one device from crowding out the rest.
    public var maximumStashedEntries = 4096
    public var maximumStashedBytes = 4 << 20
    public var maximumStashedEntriesPerAuthor = 2048
    public var maximumStashedBytesPerAuthor = 2 << 20
    /// Copies of one name that are fetched and checked when the transport holds several (an iCloud Drive conflict
    /// version, a renamed second create, or anything A1 plants as one; docs/02-architecture.md §7.5, "Conflict
    /// copies"). More are counted, not read: a genuine copy behind that many planted ones is a withheld object.
    public var maximumCopiesPerObject = 16
    /// Once a sync has fetched this many copies of such names, it looks at no further name's copies (the name it is
    /// on is finished, so a name is never half examined): a name the stream needs is fetched as its current file
    /// alone, and the rest wait for a later sync. A flood of copies so costs a bounded number of reads and signature
    /// checks, fewer than this plus `maximumCopiesPerObject`, and stalls nothing. Half of it is kept for copies under
    /// names this device has already merged, so that junk under names it is still waiting for, which is examined
    /// again at every sync, cannot keep a late copy, a fork of its own stream included, from ever being read (review
    /// finding R13).
    public var maximumCopiesPerSync = 512
    /// Versions one vault keeps aside for the person (the quarantine), and their bytes, in all and for the versions
    /// any one device wrote (review finding Z27). Past any of them a version is not kept on this device
    /// (`SyncReport.quarantineFull`): the object that carried it is still merged or passed as before, and a shared
    /// vault's log, which is never collected, still holds it. Generous for honest use, where a kept version is rare,
    /// and small enough that someone whose segments are accepted only to be held aside (a former member, A5) cannot
    /// fill a device's disk or make each sync reread it all.
    public var maximumQuarantinedEntries = 2048
    public var maximumQuarantinedBytes = 64 << 20
    public var maximumQuarantinedEntriesPerAuthor = 512
    public var maximumQuarantinedBytesPerAuthor = 16 << 20

    public init(schemaVersions: [EnvelopeKind: ClosedRange<UInt64>]) {
        self.schemaVersions = schemaVersions
    }

    /// The most a single object may be: a full envelope, a signature and the container.
    public var maximumObjectLength: Int {
        Envelope.maximumLength + SignedObject.maximumSignatureLength + 7
    }
}

public enum SyncError: Error, Equatable, Sendable {
    /// `sync` was called while another sync of the same engine was in flight.
    case syncInProgress
}

/// Why an object or a record from the transport was not merged.
public enum SyncRejectionReason: Sendable, Equatable {
    case format(SyncFormatError)
    case envelope(EnvelopeError)
    case keyring(SyncKeyringError)
    case transport(SyncTransportError)
    /// The payload names another vault, author, number or kind than the object's location.
    case locationMismatch
    /// An acknowledgement or coverage value beyond any sequence number a stream can reach.
    case vectorOutOfRange
    /// A segment carried a record version written by a device other than its author.
    case entryFromAnotherDevice(UUID)
    /// A record's envelope claims another record, vault, kind, key or version than the entry carrying it: a record
    /// swap or relabel inside a validly signed segment.
    case recordContextMismatch(UUID)
    /// A record is what its entry names in everything but its schema version, which is above every version this build
    /// reads for its kind (`SyncConfiguration.schemaVersions`): a later version of the app wrote it. The claim is its
    /// writer's, inside a segment that verified.
    case laterSchemaVersion(UUID)
    /// The merger could not merge the remote version (it does not open, or opens to another item).
    case mergeFailed(UUID)
    /// The merger returned a result the engine must not store.
    case invalidMergeResult(UUID)
    /// An account-level object (a registry entry, an account header, a vault-directory object) that is not what its
    /// name says, or is not signed by the account key and a registered device (docs/02-architecture.md §7.7).
    case accountObjectRefused
    case other(String)

    /// Whether the object is whole and signed, and only this build cannot read it: an entry of a critical kind it does
    /// not know (ADR 0009), or a record of a later schema version. It waits for an update of the app, staged; nothing
    /// about it failed verification.
    public var requiresNewerVersion: Bool {
        switch self {
        case .format(.unsupportedRecordKind), .laterSchemaVersion: return true
        default: return false
        }
    }
}

public struct SyncRejection: Sendable, Equatable {
    public var name: String
    public var reason: SyncRejectionReason

    public init(name: String, reason: SyncRejectionReason) {
        self.name = name
        self.reason = reason
    }
}

/// What one sync did. Nothing here is fatal: a rejected object is reported and skipped, never repaired and never
/// allowed to stop the other streams (fail closed per object).
public struct SyncReport: Sendable, Equatable {
    /// Objects downloaded.
    public var fetched = 0
    /// Local records inserted, replaced, merged or deleted.
    public var applied = 0
    /// Record versions and deletions published.
    public var pushedEntries = 0
    public var segmentsWritten = 0
    public var snapshotsWritten = 0
    /// This device's superseded segments and snapshots deleted.
    public var collected = 0
    public var rejected: [SyncRejection] = []
    /// Remote versions refused as implausible (U5), or whose merge with the local version cannot be sealed (Y37).
    /// Kept in `SyncStateStore.quarantined` until the person discards them (PRD F7.7).
    public var quarantined: [RecordKey] = []
    /// Remote versions held aside because they carry work that does not count in a shared vault (a write outside
    /// its author's write cut, docs/02-architecture.md §8.7). Kept in the quarantine like the others.
    public var heldAside: [RecordKey] = []
    /// Remote versions whose record ID a record of *another vault* holds on this device (the local store keys
    /// records by ID and kind across vaults). Not merged, and the other vault's row is not touched: kept in the
    /// quarantine like the others, while the rest of the object and its stream are merged (review finding Z22).
    public var collided: [RecordKey] = []
    /// Streams stopped at a missing or rejected segment: the next sequence number each is waiting for. Later segments
    /// are never applied over a gap.
    public var waiting: [UUID: UInt64] = [:]
    /// Snapshots whose coverage this device had already merged. Their entries are merged all the same (it is
    /// idempotent): a snapshot may carry what its author merged from a device revoked since.
    public var staleSnapshots = 0
    /// Names in the vault's prefix that are not sync objects.
    public var ignoredNames = 0
    /// The vault was locked: objects were downloaded and checked, but merging and publishing wait for unlock (§7.4).
    public var deferredUntilUnlock = false
    /// The transport could not be reached. Objects downloaded earlier were still merged; nothing was published.
    public var transportUnavailable = false
    /// Why, when the transport said: offline (`unavailable`), throttled with the wait it asked for, out of storage,
    /// signed out, or reset (`SyncTransportError.stopsSync`).
    public var transportFailure: SyncTransportError?
    /// This device's next sequence number was already taken: a crash after publishing, or another installation using
    /// this device ID (a restored backup). The object is merged on the next sync and nothing is overwritten.
    public var ownStreamConflict: UInt64?
    /// The lowest number of this device's own stream at which a shared vault's judge stepped over (held aside or passed
    /// over) a segment this device's own keys did not sign: another account's device listed under this device's ID
    /// (S33) wrote there (review finding Z146). Below this device's first segment there, every other device may take
    /// the stream for that account's and hold aside what this device publishes in it, so the person is told.
    public var ownStreamSteppedOver: UInt64?
    /// An object in this device's own stream, at or beyond its next sequence number, that could not be fetched or
    /// checked in this sync (listed and not there yet, unreadable, or no key to check it with): the lowest such
    /// number. Whether this device wrote it decides where its next segment goes — a state older than the transport
    /// must not reuse a number, and a name anyone can create must not move it — so nothing was published, and the
    /// next sync asks again (review finding Z24).
    public var ownStreamUnverified: UInt64?
    /// This device's next sequence number is beyond `SyncConfiguration.maximumSequence`, where no reader lists a
    /// segment: nothing was published, and nothing was marked as published (review finding Z21). Not reachable by
    /// publishing; it means the stream's position was damaged, and this device cannot publish in this vault.
    public var ownStreamExhausted = false
    /// Objects on the transport written by a device since revoked: not fetched, not counted as waiting, and not
    /// waited for by garbage collection (review finding Y6).
    public var retiredObjects = 0
    /// This device has been revoked: nothing it publishes would be accepted, so it publishes nothing.
    public var deviceRevoked = false
    /// This device is not in the account's device registry as it sees it (its registration has not been accepted,
    /// or was made with a password since changed): it downloads, and publishes nothing until it is registered.
    public var deviceNotRegistered = false
    /// The account password was changed on another device and has not been entered on this one yet. Until it is,
    /// this device downloads but neither merges nor publishes (docs/02-architecture.md §7.8).
    public var awaitingNewPassword = false
    /// Deletions made on this device that were held back (`sync(deferringDeletions: true)`): still pending, still
    /// counted as erasures here, published by a later sync.
    public var deletionsDeferred = 0
    /// A stream stopped at an object that carries an entry of a critical record kind this version does not know
    /// (`SyncFormatError.unsupportedRecordKind`, ADR 0009), or a record of a later schema version than it reads
    /// (`SyncRejectionReason.laterSchemaVersion`). Nothing past it is merged and nothing in it is skipped;
    /// the object stays staged, and the app must be updated to go on. Shown as "update the app".
    public var requiresNewerVersion = false
    /// Entries of ignorable record kinds this version does not know, newly kept aside (ADR 0009); the streams
    /// carrying them were merged.
    public var unknownEntriesKept = 0
    /// Such entries not kept, the stash being full. Nothing is lost for other devices; this one replays the log once
    /// it learns the kind.
    public var unknownEntriesDropped = 0
    /// Entries kept aside by an earlier version and processed now that this one carries their kind.
    public var unknownEntriesProcessed = 0
    /// This device was due to write a snapshot and did not, because it holds entries it cannot read (ADR 0009).
    public var snapshotWithheld = false
    /// The trusted devices whose objects carried those entries: the ones to update, or, if no version reads the kind,
    /// to look at (an insider can hold back snapshots this way for as long as it is trusted).
    public var snapshotWithheldBy: Set<UUID> = []
    /// This device was due to write a snapshot and did not, because its quarantine holds versions written by devices
    /// still trusted: a snapshot would cover their segments without carrying them (review finding Z26). Ends when
    /// the person discards them (they are listed as held aside), or another device steps in.
    public var snapshotWithheldForQuarantine = false
    /// Versions that were to be kept aside and were not, the vault's quarantine being full (review finding Z27). The
    /// same version offered again by a replay is counted again, but in a shared vault's report from the session, which
    /// counts the versions `notKept` names.
    public var quarantineFull = 0
    /// Which versions the engine counted there, by record. For a shared vault the session adds what its take-out could
    /// not keep, and leaves only what is kept nowhere as the sync reports (review finding Z299).
    public var notKept: [RecordKey: Set<RecordStamp>] = [:]
    /// The stash was incomplete (entries of a kind this version carries dropped past the caps, or a stash not saved
    /// after a sync), or a shared vault holds kept entries this version can now read: the vault's log had to be
    /// replayed. The engine does it itself unless the vault has a judge, whose session replays it in the same sync.
    public var replayNeeded = false
    /// Copies fetched and checked under names the transport listed with more than the one object
    /// (docs/02-architecture.md §7.5, "Conflict copies").
    public var copiesExamined = 0
    /// Of those, copies that did not parse or verify: junk beside (or in front of) an object. Never staged.
    public var copiesRefused = 0
    /// Copies the transport held and did not hand over (past `maximumCopiesPerObject` or the size limit), and names
    /// listed with copies that were left for a later sync because `maximumCopiesPerSync` was spent.
    public var copiesNotExamined = 0
    /// Names listed with copies that a vault with a judge left unfetched in this sync, its bound of copies spent
    /// (`maximumCopiesPerSync`; counted in `copiesNotExamined` too): never fetched as the current file alone, which
    /// such a vault would then merge though it refuses a fork (§7.5, "Conflict copies"; a merge review of round 17,
    /// V59). Their streams wait at them for a sync with the budget to examine them whole, and a restore's carry waits
    /// for that sync where one would bound it (`copyWaits`, V62).
    public var copiesLeftUnfetched: [String] = []
    /// Names under which more than one copy verified, all of which were merged: a device signed different bytes under
    /// one name (its state was rolled back and it wrote again before seeing what it had published).
    public var forkedObjects: [String] = []
    /// This device owes a snapshot for a fork of its own stream and has not been able to write it yet
    /// (`SyncState.handOnOwed`); until it has, it collects nothing.
    public var handOnOwed = false
    /// The transport no longer holds what this device published and merged: an object of its own that it never
    /// collected was not listed, and it has merged something nothing listed stands for (docs/02-architecture.md
    /// §7.10; `SyncState.storeResetSuspected`). The store was reset, and perhaps started again by another device.
    /// Nothing is uploaded again for it: this device writes no snapshot and collects nothing until the person has
    /// answered (`VaultSession.reuploadAfterStoreReset`). New edits are still published.
    public var storeLacksObjects = false
    /// This vault's log holds something the store lacks and cannot be uploaded again from this device, and why: a
    /// shared vault (whether or not the person has been asked), or, once they asked, a vault too large for one
    /// snapshot. Nothing was uploaded again for it and nothing was dropped.
    public var reuploadRefused: ReuploadRefusal?
    /// A replay of the log was asked for (`sync(reconcile: true)`, or the stash needs one) and was not begun,
    /// because the log could not be listed or the store was reset: a replay from a log that is gone rebuilds nothing
    /// (§7.10). This device's state is as it was; a later sync replays.
    public var replayPostponed = false

    public init() {}

    /// The names a vault with a judge does not merge past for their copies, as this sync's download found them: those
    /// it refused for two verifying copies (`conflictingVersions`; a name with copies is never staged there, so every
    /// download examines it again and refuses it again). What a restore's carry stops at
    /// (`SyncEngine.mergeReach(of:stoppedAt:)`; a merge review of round 17, V58): a position that is merely not
    /// downloaded yet is not one, nor a name left unfetched for want of the sync's bound of copies (`copyWaits`),
    /// which A1 could otherwise make one by planting a junk copy beside a genuine name and spending the bound (V62).
    public var copyStops: Set<SyncObjectLocation> {
        var stops: Set<SyncObjectLocation> = []
        for rejection in rejected {
            if case .transport(.conflictingVersions(let name)) = rejection.reason,
                let location = SyncObjectLocation(name: name)
            {
                stops.insert(location)
            }
        }
        return stops
    }

    /// The names a vault with a judge left unfetched in this sync for want of its bound of copies
    /// (`copiesLeftUnfetched`): undecided, a stop if they are forks and none if they are not. A restore's carry waits
    /// while one of them would bound what it counts of an earlier ID's stream (a merge review of the hygiene branch,
    /// V62): the bound refills at the next sync, which examines them whole. Everything else that bounds a restore
    /// (the hold, the records a lost state makes) counts them as stops, which only holds or records more.
    public var copyWaits: Set<SyncObjectLocation> {
        Set(copiesLeftUnfetched.compactMap(SyncObjectLocation.init(name:)))
    }

    /// Records that the transport could not be used, and why. The first reason in a sync is kept.
    public mutating func noteTransportFailure(_ error: SyncTransportError) {
        transportUnavailable = true
        if transportFailure == nil { transportFailure = error }
    }
}

/// The sync engine for one vault on one device (docs/02-architecture.md §7, PRD F7.2–F7.5).
///
/// Each device appends signed, sealed log segments to its own stream and never writes anyone else's object, so the
/// transport never sees a write conflict. A sync:
///
/// 1. **Downloads** (`pull`): lists the vault, fetches every snapshot not yet merged and every segment past what has
///    been merged, checks each signature against its author, and stages it. Needs no keys, so it runs while locked
///    (§7.4).
/// 2. **Merges** staged objects, which needs the vault key: per stream strictly in sequence order, stopping at a gap
///    rather than skipping it unless a merged snapshot covers it. Each record version goes through the
///    `RecordMerger` (field-level and conflict-keeping, F7.4, F7.6), and each erasure through its `resolveErasure`.
///    A value is only ever replaced by one written knowing about it, so an older version can never displace a newer
///    one: the sync layer's monotonic check (§5). Nothing received is discarded (F7.7).
/// 3. **Publishes** this device's new versions and deletions as the next segment of its stream.
/// 4. **Maintains**: the elected device writes a snapshot once enough segments are uncovered, and each device deletes
///    its own segments once every other device has acknowledged them and a snapshot covers them.
///
/// `sync(reconcile: true)` forgets everything but the pending deletions and replays the whole log. Because merging is
/// idempotent that changes nothing on a healthy device, and on a damaged one it restores rows that were rolled back or
/// deleted in the local file (A8) from the signed log, which lives outside that file.
public actor SyncEngine {
    public let vaultID: UUID
    public let deviceID: UUID
    let store: any RecordStore
    let syncState: any SyncStateStore
    let transport: any SyncTransport
    let keyring: any SyncKeyring
    let merger: any RecordMerger
    let configuration: SyncConfiguration
    let judge: (any WriteJudge)?
    private var running = false
    /// The stash of the sync in progress (ADR 0009): loaded when it starts, saved once when it ends.
    private var stash = SyncStash()
    /// The stash may lack entries of segments counted as merged, and this vault's log has not been replayed yet.
    private var stashIncomplete = false
    /// What the vault's quarantine holds, as the sync in progress found it and has added to it; loaded when first
    /// needed (`keepAside`).
    private var quarantineUsage: QuarantineUsage?
    /// Entries the merge in progress refused as beyond the version-jump ceiling, to be tried again once everything
    /// else in the pass has been merged (`retryOutOfReach`, review finding Z25).
    private var outOfReach: [SyncEntry] = []
    /// A retry owed by an earlier pass (`SyncState.retryUnfinished`) that this pass, not a replay, cannot settle.
    private var retryOwedEarlier = false

    /// `store` is the underlying record store; the session writes through a `DeletionRecordingStore` around the same
    /// store, so the engine's own deletions (applying remote tombstones) are not re-published as local ones.
    public init(
        vaultID: UUID,
        deviceID: UUID,
        store: any RecordStore,
        syncState: any SyncStateStore,
        transport: any SyncTransport,
        keyring: any SyncKeyring,
        merger: any RecordMerger,
        configuration: SyncConfiguration,
        judge: (any WriteJudge)? = nil
    ) {
        self.vaultID = vaultID
        self.deviceID = deviceID
        self.store = store
        self.syncState = syncState
        self.transport = transport
        self.keyring = keyring
        self.merger = merger
        self.configuration = configuration
        self.judge = judge
    }

    // MARK: - Entry points

    /// Downloads, merges, publishes and maintains. While locked, only the download happens and the report says so.
    ///
    /// `deferringDeletions` publishes everything but this device's pending deletions, and any version written after
    /// one of them (which must follow its deletion): they stay pending, count as erasures here as before, and go out
    /// at a later sync. The session uses it so that a deletion in one vault is never on the transport before what
    /// this device wrote in another — a move's copy before its original's deletion (docs/02-architecture.md §7.7).
    ///
    /// `publishing: false` downloads and merges and publishes nothing: a member of a shared vault who may not write
    /// keeps a merged copy and writes nothing other devices would refuse (docs/02-architecture.md §8.7).
    ///
    /// `transportStopped` is a failure the caller already met in this sync (another vault's listing was throttled,
    /// the account is signed out): the engine then makes no call to the transport, merges what it downloaded earlier,
    /// publishes nothing and reports that failure, so one sync asks a stopped transport once, not once per vault.
    ///
    /// `handingOn` is the person's answer to a reset (docs/02-architecture.md §7.10), passed only by
    /// `VaultSession.reuploadAfterStoreReset`: if this device holds something the store lacks, it writes one
    /// snapshot of everything it holds. Without it nothing a reset removed is ever uploaded again. A shared vault
    /// refuses (`SyncReport.reuploadRefused`).
    public func sync(
        reconcile: Bool = false, deferringDeletions: Bool = false, publishing: Bool = true,
        transportStopped: SyncTransportError? = nil, handingOn: Bool = false
    ) async throws -> SyncReport {
        guard !running else { throw SyncError.syncInProgress }
        running = true
        defer { running = false }
        var report = SyncReport()
        quarantineUsage = nil
        let retired = await keyring.retiredAuthors(vaultID: vaultID)
        guard !retired.contains(deviceID) else {
            report.deviceRevoked = true
            return report
        }
        var state = try await syncState.loadState(vaultID: vaultID) ?? SyncState(vaultID: vaultID)
        let (loadedStash, stashDropped) = try await loadStash(rebuilding: &state)
        stash = loadedStash
        // What a revoked device carried is not read any more (§7.8): its own versions stay, and hold nothing back.
        let freed = stash.forgetRetired(retired)
        let forgotten = stash
        // The listing first: whether the store still holds what this device published decides what may be done
        // with it (§7.10).
        var listing: Listing?
        if let transportStopped {
            report.noteTransportFailure(transportStopped)
        } else {
            do {
                listing = try await list(retired: retired, report: &report)
            } catch let error as SyncTransportError where error.stopsSync {
                // Offline (PRD N3), throttled, signed out: still merge what was downloaded earlier, perhaps locked.
                report.noteTransportFailure(error)
            }
        }
        if let listing {
            noteCovered(&state, listing: listing)
            // Before anything listed is merged, while what another device may have uploaded since cannot yet hide
            // it: objects of this device's own are gone, and it holds what nothing listed stands for. Remembered
            // until the store stands for everything this device has merged again.
            if ownObjectsMissing(state, listing: listing),
                !lackingStreams(state, listing: listing, retired: retired).isEmpty
            {
                state.storeResetSuspected = true
            }
        }
        var reconcile = reconcile
        let carried = carriedRawKinds
        // An earlier version dropped entries of a kind this one carries, the stash being full; the stash was not
        // saved after a sync that counted segments as merged, or its row is not the one the state names; or room was
        // freed where entries had been crowded out. The log still holds what is missing, in its segments or in a
        // snapshot by a device that read it (ADR 0009).
        let incomplete =
            state.stashUnsaved || (freed && !stash.crowdedOut.isEmpty)
            || !stash.crowdedOut.isDisjoint(with: carried)
            || stash.overflow.values.contains { !$0.isDisjoint(with: carried) }
        if incomplete {
            if judge == nil { reconcile = true } else { report.replayNeeded = true }
        }
        // A replay rebuilds this device's state from the log. From a log that is gone, or cannot be listed now, it
        // would rebuild nothing: the outbox would then publish every row this device ever wrote again, unasked, and
        // what it had merged of other streams, which decides what it hands on, would be forgotten (§7.10). The state
        // is kept, and a later sync replays.
        if reconcile, listing == nil || state.storeResetSuspected {
            reconcile = false
            report.replayPostponed = true
        }
        stashIncomplete = incomplete && !reconcile
        // A pass that refused versions as out of reach and was stopped before it tried them again (review finding
        // Z33), or versions not kept aside for want of room that now have it (Z38): only the log offers them again.
        var offerAgain = state.retryUnfinished
        if !state.quarantineDropped.isEmpty {
            let usage = try await syncState.quarantineUsage(vaultID: vaultID)
            quarantineUsage = usage
            // A version the store refused for a crowded digest is offered again only once something has left the
            // quarantine: the caps alone had room, and a replay at every sync dropped it again (review finding Z147).
            offerAgain =
                offerAgain
                || (state.quarantineDropped.allSatisfy { hasRoom(usage, for: $0) }
                    && state.quarantineCrowded.map { UInt64(usage.entries) < $0 } ?? true)
        }
        if offerAgain {
            if judge == nil { reconcile = true } else { report.replayNeeded = true }
        }
        retryOwedEarlier = state.retryUnfinished && !reconcile
        if reconcile {
            // Everything but what this device has done itself is rebuilt from the log. Erasures are kept too: they
            // are facts the log also holds, and keeping them stops a replay from putting an erased record back. Not
            // in a vault with a judge: its log is whole (no snapshots, no collection), and an erasure merged before
            // its author's work stopped counting must not outlive the replay that holds its segment aside (S40).
            let kept = state
            state = SyncState(vaultID: vaultID)
            state.nextSequence = kept.nextSequence
            state.publishedAcknowledgement = kept.publishedAcknowledgement
            state.lastPublishedSequence = kept.lastPublishedSequence
            state.collectedThrough = kept.collectedThrough
            // What a restore has still to carry over is this device's own record, which no log holds.
            state.restoredUnpublished = kept.restoredUnpublished
            if judge == nil { state.erasures = kept.erasures }
            state.stashGeneration = kept.stashGeneration
            // What this device owes and what it knows of its own stream on the transport are not in the log either.
            state.handOnOwed = kept.handOnOwed
            state.ownUnlistedThrough = kept.ownUnlistedThrough
            state.handedOn = kept.handedOn
            state.highestOwnSnapshot = kept.highestOwnSnapshot
            state.syncedBefore = kept.syncedBefore
            state.startedOverByMove = kept.startedOverByMove
            // The replay brings back everything the log holds. A revoked device's own versions it no longer reads,
            // so those are kept across it.
            var replayed = SyncStash()
            for entry in stash.entries where retired.contains(entry.author) { replayed.insert(entry) }
            stash = replayed
        }
        if stash != loadedStash { state.stashUnsaved = true }
        state.nextSequence = max(state.nextSequence, 1)
        if var fetched = listing {
            do {
                try await fetch(&fetched, state: &state, report: &report)
            } catch let error as SyncTransportError where error.stopsSync {
                report.noteTransportFailure(error)
            }
            // Never reuse a number this stream has used: state may be older than the transport (a restored backup, a
            // rolled-back file), and a collected number would otherwise be free to create again, unseen by anyone.
            // Taken from this stream's objects that verify, never from a name: anyone who can create a file under the
            // vault's prefix can list one, and a number taken from it would leave a hole no device can fill, or put
            // every later segment out of range (review finding Z24).
            state.nextSequence = max(state.nextSequence, fetched.ownVerified + 1)
            listing = fetched
        }
        // The furthest this device's own stream can have got: what it remembers publishing or merging of it, and
        // its own objects on the transport that verify. A snapshot's word for it counts no further (review finding
        // Z21).
        let ownHead = max(state.lastPublishedSequence, state.merged[deviceID] ?? 0, listing?.ownVerified ?? 0)
        do {
            try await mergeStaged(
                state: &state, retired: retired, reconciling: reconcile, ownHead: ownHead, report: &report)
            state.nextSequence = max(state.nextSequence, (state.merged[deviceID] ?? 0) + 1)
            // With everything listed merged: what this device holds that nothing on the transport stands for.
            var lacking: Set<UUID> = []
            if let listing {
                noteCovered(&state, listing: listing)
                lacking = lackingStreams(state, listing: listing, retired: retired)
                // The store stands for everything again (another device uploaded it, or this one did): no question.
                // Except in a state a device move started over that has not handed on since (V49): it holds no
                // record of what it merged, so nothing lacking says nothing, and only its own hand-on ends the
                // question. That is a one-shot bit the hand-on clears (`startedOverByMove`, V52), never "no hand-on
                // held now": the hand-on is collected once superseded, and every later suspicion would then have
                // needed the person's yes however much another device uploaded. Where the log is kept whole (a
                // shared vault) nothing is handed on, and the rule is as it was.
                let unknowable = state.startedOverByMove && configuration.maintainsLog
                if lacking.isEmpty, !unknowable { state.storeResetSuspected = false }
                report.storeLacksObjects = state.storeResetSuspected
                // A shared vault writes no snapshot, so it has nothing to hand on with (§7.10): said whether or not
                // the person has been asked, so that nobody is asked about a vault that cannot be uploaded.
                if !configuration.maintainsLog, !lacking.isEmpty, handingOn || state.storeResetSuspected {
                    report.reuploadRefused = .sharedVault
                }
            }
            try await syncState.saveState(state)
            // Where this device's state could be older than its stream, and the stream cannot show which numbers it
            // used: publishing waits for the sync that can tell (Z24, Z31, Z32).
            if !report.transportUnavailable, let listing {
                report.ownStreamUnverified = ownStreamHold(state: state, listing: listing, retired: retired)
            }
            if !report.transportUnavailable, publishing, let listing, report.ownStreamUnverified == nil {
                try await push(
                    state: &state, retired: retired, deferringDeletions: deferringDeletions, report: &report)
                // While the store lacks what this device holds and the person has not answered, no snapshot (elected
                // or owed: either would carry the whole vault) and no collection.
                if report.ownStreamConflict == nil, !report.ownStreamExhausted, configuration.maintainsLog,
                    handingOn || !state.storeResetSuspected
                {
                    try await maintain(
                        state: &state, listing: listing, retired: retired,
                        handingOn: handingOn && (!lacking.isEmpty || state.storeResetSuspected), report: &report)
                }
            }
        } catch SyncKeyringError.locked {
            report.deferredUntilUnlock = true
        } catch let error as SyncTransportError where error.stopsSync {
            report.noteTransportFailure(error)
        }
        // The stash once per sync, under the next generation, then the state that names it. Locked, the session
        // cannot sign it: a stash changed only by forgetting what revoked devices carried is worked out again next
        // time; one changed otherwise (a replay begun) is marked, so the next sync replays.
        var stashSaved = true
        if stashDropped || stash != loadedStash {
            stash.generation = state.stashGeneration &+ 1
            do {
                try await syncState.saveStash(stash.encoded(), vaultID: vaultID)
                state.stashGeneration = stash.generation
            } catch SyncKeyringError.locked {
                stashSaved = stash == forgotten && !stashDropped
            }
        }
        state.stashUnsaved = stashIncomplete || !stashSaved
        do {
            try await syncState.saveState(state)
        } catch SyncKeyringError.locked {
            // Locked meanwhile: the session cannot sign the state (review finding Z20). The row saved after the last
            // segment merged or published stands; what this one would have added is worked out again next time.
            report.deferredUntilUnlock = true
        }
        return report
    }

    /// The stored stash, held to this engine's caps. One that does not parse or is over them (the file was edited,
    /// A8) is dropped, and the state marked so that the log is replayed to rebuild it.
    private func loadStash(rebuilding state: inout SyncState) async throws -> (SyncStash, dropped: Bool) {
        guard let bytes = try await syncState.stash(vaultID: vaultID) else {
            // None, though the state names one that was saved (A8 deleted it): not taken as empty.
            if state.stashGeneration != 0 { state.stashUnsaved = true }
            return (SyncStash(), state.stashGeneration != 0)
        }
        guard
            let parsed = try? SyncStash.parse(
                bytes, maximumEntries: configuration.maximumStashedEntries,
                maximumBytes: configuration.maximumStashedBytes),
            parsed.generation == state.stashGeneration
        else {
            state.stashUnsaved = true
            return (SyncStash(), true)
        }
        return (parsed, false)
    }

    /// Downloads and signature-checks new objects only. Needs no keys (§7.4). With `transportStopped`, does nothing
    /// but report it (see `sync`).
    ///
    /// What it learns of conflict copies is saved in the vault's state unless `savingState` is off: a session whose
    /// move to a new device ID is under way (`AccountRecord.migration`) passes `false`, since the state it would save
    /// is one started over for the new ID wherever no state verifies for it, which the move then read as a move begun
    /// and recorded nothing of the earlier IDs' work (a merge review of the hygiene branch, V60). The move starts every
    /// state over, examined copies included, so nothing is lost but a second look at the copies.
    public func download(transportStopped: SyncTransportError? = nil, savingState: Bool = true) async throws
        -> SyncReport
    {
        guard !running else { throw SyncError.syncInProgress }
        running = true
        defer { running = false }
        var report = SyncReport()
        if let transportStopped {
            report.noteTransportFailure(transportStopped)
            return report
        }
        var state = try await syncState.loadState(vaultID: vaultID) ?? SyncState(vaultID: vaultID)
        let examined = state.examinedCopies
        let unread = state.unreadCopies
        let unreadExamined = state.unreadCopiesExamined
        do {
            var listing = try await list(retired: await keyring.retiredAuthors(vaultID: vaultID), report: &report)
            try await fetch(&listing, state: &state, report: &report)
        } catch let error as SyncTransportError where error.stopsSync {
            report.noteTransportFailure(error)
        }
        // Which copies were looked at and found to be junk is remembered, so they are not read again, and which could
        // not be read, so they wait behind the rest and take turns (R17, R19): where the state can be saved, which a
        // session that signs it (Z20) cannot do while locked.
        if savingState,
            state.examinedCopies != examined || state.unreadCopies != unread
                || state.unreadCopiesExamined != unreadExamined
        {
            do {
                try await syncState.saveState(state)
            } catch SyncKeyringError.locked {
                // The session signs the state (review finding Z20) and cannot while locked: what was examined is
                // examined again by the next sync, which is all this costs.
            }
        }
        return report
    }

    /// The entries for `keys` that the staged segments of the streams of `authors` carry in this vault, downloaded and
    /// not merged yet, each entry its segment's author's own. Each segment is opened (`open`: kind, context, both
    /// signatures, AEAD, payload location) and its entries' structure checked (`validate`); a segment that fails gives
    /// nothing, and so does a retired author's (`SyncKeyring.retiredAuthors`), which no pass reads. In a vault with a
    /// judge, only a segment within its stream's reach (`mergeReach(of:stoppedAt:)`) counts: nothing at or past a name
    /// the merge does not pass for its copies, one that this sync's download refused for two verifying copies
    /// (`stops`, `SyncReport.copyStops`, to which a caller adds the names it left unfetched, `copyWaits`, to count
    /// less), or one staged with copies (a merge review of round 16, Z221; of round 17, V56 and V58; V62). A position
    /// that is merely not here (not downloaded yet, unreadable, collected) stops nothing: the merge waits there for a
    /// while, never for good, and counting only the run up to it renamed published work as this device's at the first
    /// sync after every restore whose earlier ID's stream had a gap (V58). Nothing
    /// else a merge asks is asked here: not the shared vault's judge (a segment's standing, write cuts, what a version
    /// claims of other devices' work), nor the version bounds that quarantine (U5). So what a segment says of its own
    /// author's versions is all a caller may take from it: a restore's carry, which needs to know, after a `download`
    /// and before the pass that merges it, what the earlier device ID's own stream carried of those records
    /// (docs/10-sync-correctness.md §9; review of round 14, L1, and of round 15, Z208: a third device's claim read here
    /// had never been judged). Merges nothing; throws what the state store threw.
    public func stagedEntries(
        of keys: Set<RecordKey>, authoredBy authors: Set<UUID>, stoppedAt stops: Set<SyncObjectLocation>
    ) async throws -> [SyncEntry] {
        guard !keys.isEmpty, !authors.isEmpty else { return [] }
        let retired = await keyring.retiredAuthors(vaultID: vaultID)
        var segments = try await syncState.staged(vaultID: vaultID).filter {
            $0.location.kind == .segment && authors.contains($0.location.author)
                && !retired.contains($0.location.author)
        }
        if judge != nil {
            // In a vault with a judge a stream is merged strictly in sequence and never past a name it refuses for its
            // copies (`examine`, `openCopies`), unless a snapshot covers it: nothing at or past such a name counts as
            // carried (Z221, V56, V58).
            let reach = try await mergeReach(of: Set(segments.map(\.location.author)), stoppedAt: stops)
            segments.removeAll { $0.location.number > reach[$0.location.author] ?? 0 }
        }
        var entries: [SyncEntry] = []
        for staged in segments {
            // One that waits for a newer version says which versions it carries all the same.
            guard let payload = try? await openUnapplied(staged.object, at: staged.location) else { continue }
            entries += payload.entries.filter { keys.contains($0.key) && $0.device == staged.location.author }
        }
        return entries
    }

    /// How far a merge here can take each of `authors`' streams in sequence before a name it does not pass for its
    /// copies (a merge review of round 17, V56 and V58): the position before the lowest such name above what the
    /// stream has settled here (`settledReach`) or a staged snapshot covers of it, or `UInt64.max` where there is none.
    /// Such a name is one this sync's download refused for two verifying copies (`stops`, `SyncReport.copyStops`: a
    /// name with copies is never staged in a vault with a judge, so every download examines it again and refuses it
    /// again, and no signed field needs to remember it; a caller may add those left unfetched for want of budget,
    /// `copyWaits`, which may or may not be forks, to count less, V62), or one staged with copies
    /// (which such a vault refuses at the merge, `openCopies`). The merge passes a refused position a snapshot covers,
    /// so a staged one's coverage counts as the merge would take it, opened here (`openCopies`); one that does not
    /// open covers nothing. A position merely not staged (not downloaded yet, an iCloud placeholder; unreadable for
    /// now; collected) is passed: the merge waits there only until it arrives, and stopping at it renamed what the
    /// earlier ID published at the first sync after every restore that met one, which every member then held twice
    /// (V58, bringing back round 13's M2). What a restore's carry counts of the stream index
    /// (`highestVersionCarried(by:of:kind:through:)` in the session) and of the staged segments (`stagedEntries`).
    /// Throws what the state store threw.
    public func mergeReach(of authors: Set<UUID>, stoppedAt stops: Set<SyncObjectLocation>) async throws
        -> [UUID: UInt64]
    {
        let state = try await syncState.loadState(vaultID: vaultID)
        let staged = try await syncState.staged(vaultID: vaultID)
        let retired = await keyring.retiredAuthors(vaultID: vaultID)
        var covered: [UUID: UInt64] = [:]
        for snapshot in staged
        where snapshot.location.kind == .snapshot && !retired.contains(snapshot.location.author)
            && snapshot.location.number <= configuration.maximumVersion
        {
            guard let copies = try? await openCopies(snapshot) else { continue }
            for copy in copies { covered.merge(copy.payload.vector, uniquingKeysWith: max) }
        }
        return Self.mergeReach(of: authors, state: state, staged: staged, stoppedAt: stops, covered: covered)
    }

    /// `mergeReach(of:stoppedAt:)` from `state`, the staging area and what staged snapshots `covered` of each stream,
    /// read by the caller (a session asking without an engine passes none, which only lowers it). Reads nothing of a
    /// staged segment but its place and its count of copies: a row planted in the staging area (A8) with copies can
    /// lower it, and the bound it sets counts only carriers the signed stream index records or segments that open.
    public static func mergeReach(
        of authors: Set<UUID>, state: SyncState?, staged: [StagedObject], stoppedAt stops: Set<SyncObjectLocation>,
        covered: [UUID: UInt64] = [:]
    ) -> [UUID: UInt64] {
        var stopping: [UUID: [UInt64]] = [:]
        for location in stops where location.kind == .segment && authors.contains(location.author) {
            stopping[location.author, default: []].append(location.number)
        }
        for object in staged
        where object.location.kind == .segment && authors.contains(object.location.author)
            && !object.alternates.isEmpty
        {
            stopping[object.location.author, default: []].append(object.location.number)
        }
        var reach: [UUID: UInt64] = [:]
        for author in authors {
            let settled = max(settledReach(of: author, in: state), covered[author] ?? 0)
            let first = (stopping[author] ?? []).filter { $0 > settled }.min()
            reach[author] = first.map { $0 - 1 } ?? .max
        }
        return reach
    }

    /// The most of `author`'s stream that `state` has merged or that a merged snapshot covers: a merge goes on from
    /// the position after it, and passes a refused segment a merged snapshot covers.
    static func settledReach(of author: UUID, in state: SyncState?) -> UInt64 {
        max(state?.merged[author] ?? 0, state?.snapshotCoverage[author] ?? 0)
    }

    // MARK: - Download

    struct Listing {
        var segments: [UUID: [UInt64]] = [:]
        var snapshots: [SyncObjectLocation] = []
        /// Names the transport holds more than the one object under, and how many copies it says it holds.
        var copies: [SyncObjectLocation: Int] = [:]
        /// The highest number in this device's own stream whose object was fetched (now or earlier) and carries this
        /// device's own signatures (`SyncKeyring.verifyOwn`). Zero if none.
        var ownVerified: UInt64 = 0
        /// Numbers listed in this device's own stream, past what it has merged, whose objects could be neither
        /// verified as this device's nor shown not to be: not fetched, unreadable, or no key to check them with.
        var ownUndecided: [UInt64] = []
        /// Whether the listing holds an object of this device's own stream that is known to be this device's: one
        /// that verified as its own in this sync, or the one at the number its signed state last published. Its
        /// segments are collected lowest first, and never the newest, so while one of them is listed none above it
        /// has been collected: a number at or past the next one is then either free or listed, and creating at a
        /// listed one is refused (objects are never overwritten), so publishing reuses nothing (review finding Z31).
        var ownAnchored = false
    }

    /// Whether a failure to stage or check an object of this device's own stream shows that this device did not write
    /// it: it was read in full and is not a signed object, it is over the size cap, or its signatures are not this
    /// device's (`untrustedAuthor` included: another account's device under this ID, Z30). Anything else (it could not
    /// be read, there is no key to check it with) leaves the question open.
    static func isNotOwn(_ error: any Error) -> Bool {
        switch error {
        case is SyncFormatError: return true
        case SyncKeyringError.authenticationFailed: return true
        case SyncKeyringError.untrustedAuthor: return true
        case SyncTransportError.objectTooLarge: return true
        default: return false
        }
    }

    /// Whether this device's own stream holds back its publishing in this vault, and from which number (review
    /// findings Z24, Z31, Z32, Z145). A device whose state may be older than the transport (a restored backup, an
    /// earlier row put back) must not publish at a number it used and collected, where no reader looks. With an object
    /// of its own stream known to be its own listed (`Listing.ownAnchored`) that cannot happen: its genuine head is
    /// never collected (Z135), so nothing above a listed own object has gone. Without one it holds back:
    ///
    /// - while an object of its stream at or past its next number cannot be told from its own (`ownUndecided`): a
    ///   name shown to be someone else's (junk, another's signatures) is not one, since anyone who can create a file
    ///   can list it, and with a snapshot's claim it held for good a device that never published there (Z145, Z139);
    /// - and, for a device that has published in a vault whose log is collected (`maintainsLog`; a shared vault's is
    ///   not, so nothing there was freed for reuse, Z154), while a device still trusted says, by a snapshot's
    ///   coverage or a segment's acknowledgement, that it merged this stream further than this state's next number.
    ///   A current state's head is listed unless the store withholds it, and nobody can have merged beyond it; an older
    ///   state whose head is missing from this listing (withheld, a stale listing, A8) would otherwise publish over a
    ///   collected number, unread by every device that merged past it (Z145). Read from the state as it is now, so a
    ///   signer revoked, or the head listed again, ends it; it never moves the numbering. A device that never
    ///   published (its signed state says so) is not held by a claim: a lost state is Z32's residual, and a claim about
    ///   a device that never wrote, which an honest device carries on, would hold it for good (Z139).
    private func ownStreamHold(state: SyncState, listing: Listing, retired: Set<UUID>) -> UInt64? {
        guard !listing.ownAnchored else { return nil }
        let next = state.nextSequence
        if let undecided = listing.ownUndecided.filter({ $0 >= next }).min() { return undecided }
        // A vault that keeps its whole log (a shared vault) collects nothing, so no number of this stream was freed
        // for reuse, and creating at a used one is refused: a claim guards nothing there, and a member's
        // acknowledgement, re-made by every replay, held the device for good once its head was gone (review finding
        // Z154).
        guard state.lastPublishedSequence > 0, configuration.maintainsLog else { return nil }
        let covered =
            state.snapshots.filter { !retired.contains($0.key.author) }.values.map { $0[deviceID] ?? 0 }.max() ?? 0
        let acknowledged =
            state.acknowledgements.filter { $0.key != deviceID && !retired.contains($0.key) }.values
            .map { $0[deviceID] ?? 0 }.max() ?? 0
        return max(covered, acknowledged) >= next ? next : nil
    }

    /// What the transport lists for this vault: metadata only, nothing fetched.
    private func list(retired: Set<UUID>, report: inout SyncReport) async throws -> Listing {
        var listing = Listing()
        let listed = try await transport.listWithCopies(prefix: SyncObjectLocation.vaultPrefix(vaultID))
        // A listing may name an object twice (providers do); each is fetched once.
        for name in Set(listed.names) {
            guard let location = SyncObjectLocation(name: name), location.vaultID == vaultID,
                location.number
                    <= (location.kind == .segment
                        ? configuration.maximumSequence : configuration.maximumVersion)
            else {
                report.ignoredNames += 1
                continue
            }
            // A revoked device's objects are not read at all: what it wrote before the revocation reaches a device
            // that lacks it through a snapshot written by a device still trusted (§7.8).
            guard !retired.contains(location.author) else {
                report.retiredObjects += 1
                continue
            }
            switch location.kind {
            case .segment: listing.segments[location.author, default: []].append(location.number)
            case .snapshot: listing.snapshots.append(location)
            }
            if let count = listed.copied[name], count > 0 { listing.copies[location] = count }
        }
        return listing
    }

    /// Downloads and checks what a listing holds that this device has not merged, and stages it; and files what it
    /// learns of this device's own stream in `listing` (`ownVerified`, `ownUndecided`, `ownAnchored`).
    private func fetch(_ listing: inout Listing, state: inout SyncState, report: inout SyncReport) async throws {
        // What was decided about copies is remembered only for names that still have them.
        state.examinedCopies = state.examinedCopies.filter { listing.copies[$0.key] != nil }
        state.unreadCopies = state.unreadCopies.filter { listing.copies[$0.key] != nil }
        state.unreadCopiesExamined = state.unreadCopiesExamined.filter { state.unreadCopies[$0.key] != nil }
        // Above every turn taken so far: what is examined in this sync goes behind every name examined before (R19).
        let turn = (state.unreadCopiesExamined.values.max() ?? 0) &+ 1
        let listedOwn = Set(listing.segments[deviceID] ?? [])
        if state.lastPublishedSequence > 0, listedOwn.contains(state.lastPublishedSequence) {
            listing.ownAnchored = true
        }

        // Every snapshot not yet merged, not only the newest: which one is newest is not which one covers most, and a
        // device's own garbage collection may rely on any of them.
        var wanted = listing.snapshots.filter { state.snapshots[$0] == nil }
        for (author, sequences) in listing.segments {
            let merged = state.merged[author] ?? 0
            wanted += sequences.filter { $0 > merged }.map {
                SyncObjectLocation.segment(vaultID: vaultID, author: author, sequence: $0)
            }
        }

        let alreadyStaged = Set(try await syncState.staged(vaultID: vaultID).map(\.location))
        // A staged snapshot no longer listed was collected by its author, who does so only once another listed
        // snapshot covers it. Mostly these are snapshots kept for a version that can read them (ADR 0009); dropping
        // them keeps what waits staged no larger than what the transport lists.
        let listedSnapshots = Set(listing.snapshots)
        let collected = alreadyStaged.filter { $0.kind == .snapshot && !listedSnapshots.contains($0) }
        if !collected.isEmpty { try await syncState.unstage(Array(collected)) }
        // Half for the names this sync waits on, the rest (and whatever they left) for copies found late (R13).
        let allowance = max(0, configuration.maximumCopiesPerSync)
        var budget = allowance - allowance / 2
        let isOwn = { (location: SyncObjectLocation) in location.kind == .segment && location.author == self.deviceID }
        // The names with copies, which alone spend the bound, after the rest: first those at the next position of
        // their stream, which the merge waits on, then the others (snapshots, later positions), each group by name, so
        // that every sync and every device takes them in one order (a merge review of the hygiene branch, V64: it was
        // the order of a set and a dictionary, which differs from process to process). So in a vault with a judge,
        // where a name with copies is never fetched alone (below), what a stream waits on is examined in every sync
        // unless the next positions of other streams, ahead of it by name, spend the bound first. Each costs at most
        // `maximumCopiesPerObject`, so that takes 16 streams (by default) holding copies at their next position, which
        // an honest household's forks do not reach and A1's junk under authors of its own does (a merge review of
        // round 17, V59; held, as R17: the store can stop any stream by withholding its object, and nothing is merged
        // from such a name, so only liveness is at stake).
        let settled = state
        let waitedOn = { (location: SyncObjectLocation) in
            location.kind == .segment && location.number == Self.settledReach(of: location.author, in: settled) &+ 1
        }
        let flagged = wanted.filter { listing.copies[$0] != nil }.sorted { $0.name < $1.name }
        let unflagged = wanted.filter { listing.copies[$0] == nil }
        let waitedOnFirst = flagged.filter(waitedOn)
        let flaggedRest = flagged.filter { !waitedOn($0) }
        wanted = unflagged + waitedOnFirst + flaggedRest
        for location in wanted where !alreadyStaged.contains(location) {
            var decided = false
            do {
                // Several copies under one name: each is checked alone, and what verifies is staged together.
                if let count = listing.copies[location], budget > 0 {
                    try await examine(
                        location, listed: count, late: false, turn: turn, budget: &budget, listing: &listing,
                        state: &state, report: &report)
                    continue
                }
                // With the sync's bound spent: in a vault with a judge, nothing, so that the stream waits there for a
                // sync with the budget to examine the name whole. Fetched alone, whichever copy the provider calls
                // current, one copy of a fork was staged and merged where every member that examined the name refuses
                // it, so that members could merge different objects at one position, which a write cut's chain
                // assumes never happens (V59). Elsewhere the current file alone, as for any name; its copies are
                // looked at later.
                if listing.copies[location] != nil, judge != nil {
                    report.copiesNotExamined += 1
                    report.copiesLeftUnfetched.append(location.name)
                    if location.kind == .segment {
                        report.waiting[location.author] = min(report.waiting[location.author] ?? .max, location.number)
                    }
                    if isOwn(location) { listing.ownUndecided.append(location.number) }
                    continue
                }
                guard
                    let bytes = try await transport.fetch(
                        location.name, maximumLength: configuration.maximumObjectLength)
                else {
                    // Listed and not there (not downloaded yet, or deleted since): of this device's own stream,
                    // not known to be anyone else's.
                    if isOwn(location) { listing.ownUndecided.append(location.number) }
                    continue
                }
                report.fetched += 1
                let object = try SignedObject.parse(bytes)
                if isOwn(location) {
                    // Whether this device wrote it, asked apart from whether the vault accepts it: in a shared vault
                    // another member's device can be listed under this ID, and its object verifies (Z30).
                    decided = true
                    await classifyOwn(object, at: location, listed: true, into: &listing)
                }
                try await keyring.verify(object.signature, over: object.envelope, at: location)
                try await syncState.stage(StagedObject(location: location, object: object))
            } catch let error as SyncTransportError where error.stopsSync {
                throw error
            } catch let error where error is any StorageFailure {
                // Local storage failing (staging the object, or reading what is staged) is no fault of the object:
                // it stops the sync, as while merging (review findings Z39, Z142).
                throw error
            } catch {
                report.rejected.append(SyncRejection(name: location.name, reason: Self.reason(error)))
                if location.kind == .segment {
                    report.waiting[location.author] = min(report.waiting[location.author] ?? .max, location.number)
                }
                if isOwn(location), !decided, !Self.isNotOwn(error) { listing.ownUndecided.append(location.number) }
            }
        }
        // Staged earlier (downloaded while locked, or waiting behind a gap): checked again, since the staging area is
        // a local file (A8), before its number counts. Its name must be one a reader lists: a staged row is not bound
        // by the listing's range check (review finding Z39). The merge checks it once more and unstages what fails.
        for object in try await syncState.staged(vaultID: vaultID)
        where isOwn(object.location) && alreadyStaged.contains(object.location)
            && object.location.number <= configuration.maximumSequence
        {
            await classifyOwn(
                object.object, at: object.location, listed: listedOwn.contains(object.location.number),
                into: &listing)
        }
        // Copies under a name this device has already merged (a second copy that appeared since, or junk planted
        // beside the object): looked at once per count the transport gives, and what verifies is applied late. A
        // name whose copies could not all be read when last examined goes after every other (R17), at whatever count
        // is listed now (R19: A1 alternating the count does not bring it forward): read again, since it may be
        // readable now, but never ahead of a copy that is. Those names take turns, least recently examined first, so
        // however many there are, each is examined again within a bounded number of syncs (R19), a fork of this
        // device's own stream unread when first seen included.
        budget = max(0, budget) + allowance / 2
        let wantedNames = Set(wanted)
        let examined = state.examinedCopies
        let unread = state.unreadCopies
        let unreadExamined = state.unreadCopiesExamined
        let late = listing.copies.filter { location, count in
            !wantedNames.contains(location) && !alreadyStaged.contains(location) && examined[location] != count
        }.sorted { lhs, rhs in
            let left = unread[lhs.key] != nil
            let right = unread[rhs.key] != nil
            if left != right { return right }
            if left {
                let leftTurn = unreadExamined[lhs.key] ?? 0
                let rightTurn = unreadExamined[rhs.key] ?? 0
                if leftTurn != rightTurn { return leftTurn < rightTurn }
            }
            return lhs.key.name < rhs.key.name
        }
        for (location, count) in late {
            guard budget > 0 else {
                report.copiesNotExamined += 1
                continue
            }
            do {
                try await examine(
                    location, listed: count, late: true, turn: turn, budget: &budget, listing: &listing, state: &state,
                    report: &report)
            } catch let error as SyncTransportError where error.stopsSync {
                throw error
            } catch {
                report.rejected.append(SyncRejection(name: location.name, reason: Self.reason(error)))
            }
        }
    }

    // MARK: - A store that was reset (docs/02-architecture.md §7.10)

    /// For each stream, the most that the listed snapshots this device has merged or written cover, and what the
    /// snapshot it last handed everything on in holds, while that one is listed.
    private func listedCoverage(_ state: SyncState, listing: Listing) -> [UUID: UInt64] {
        var covered: [UUID: UInt64] = [:]
        for location in listing.snapshots {
            covered.merge(state.snapshots[location] ?? [:], uniquingKeysWith: max)
            if let handedOn = state.handedOn, handedOn.snapshot == location {
                covered.merge(handedOn.holding, uniquingKeysWith: max)
            }
        }
        return covered
    }

    /// Keeps `ownUnlistedThrough` up to date: this device's own segments up to what a listed snapshot covers need not
    /// be listed (it may have collected them). A state from before this was kept takes the stream as whole at its
    /// first listing: everything below the lowest segment listed was collected.
    ///
    /// Never the newest segment it published, which it never collects (`collectGarbage`), so an honest store always
    /// lists it: a snapshot of another device's that covers this device's whole stream says nothing about whether the
    /// store still holds it. Only the snapshot this device hands everything on in after a reset stands for its newest
    /// segment (`writeSnapshotIfElected`). Without that bound every device that was not the snapshot writer lost its
    /// own sign of a reset (review finding SR19).
    private func noteCovered(_ state: inout SyncState, listing: Listing) {
        let newest = state.lastPublishedSequence
        let belowNewest = newest > 0 ? newest - 1 : 0
        var through = state.ownUnlistedThrough
        if through == nil {
            let lowest = listing.segments[deviceID]?.min() ?? (newest &+ 1)
            through = min(lowest > 0 ? lowest - 1 : 0, belowNewest)
        }
        let covered = min(listedCoverage(state, listing: listing)[deviceID] ?? 0, belowNewest)
        state.ownUnlistedThrough = max(through ?? 0, covered)
    }

    /// Whether an object this device wrote, and did not delete, is no longer listed: a segment it published past
    /// what it may have collected, or a snapshot it remembers writing. A device sees its own objects at once, keeps
    /// its newest segment, and nobody else deletes its objects, so an honest store lists them all. (A state restored
    /// from a backup remembers objects its later self collected; that alone asks nothing, see `sync`.) Linear in the
    /// listing.
    private func ownObjectsMissing(_ state: SyncState, listing: Listing) -> Bool {
        let listed = Set(listing.snapshots)
        if state.snapshots.keys.contains(where: { $0.author == deviceID && !listed.contains($0) }) { return true }
        if let handedOn = state.handedOn, !listed.contains(handedOn.snapshot) { return true }
        let after = state.ownUnlistedThrough ?? 0
        let last = state.lastPublishedSequence
        guard last > after else { return false }
        let own = Set((listing.segments[deviceID] ?? []).filter { $0 > after && $0 <= last })
        return UInt64(own.count) < last - after
    }

    /// The streams of which this device has merged something that nothing listed stands for: a segment past what
    /// the listed snapshots cover, and up to what it has merged, is not listed. A revoked device's segments are not
    /// listed or read at all, so what was merged from one is lacking unless a listed snapshot (of this device's, or
    /// another trusted device's that it merged) covers it: that snapshot is the only carrier of that work (§7.8).
    /// Without this, a device that had merged nothing but a revoked device's stream, and had handed it on, saw nothing
    /// lacking once the store lost that snapshot, was not asked, and then wrote the whole vault again unasked, as the
    /// snapshot it owed for the revoked device's work (review finding SR27). A vault that keeps its whole log (a
    /// shared vault, `maintainsLog` off) hands nothing on in snapshots, so there a revoked stream is not counted.
    private func lackingStreams(_ state: SyncState, listing: Listing, retired: Set<UUID>) -> Set<UUID> {
        let covered = listedCoverage(state, listing: listing)
        var lacking: Set<UUID> = []
        for (author, merged) in state.merged {
            let after = covered[author] ?? 0
            guard merged > after else { continue }
            guard !retired.contains(author) else {
                if configuration.maintainsLog { lacking.insert(author) }
                continue
            }
            let listed = Set((listing.segments[author] ?? []).filter { $0 > after && $0 <= merged })
            if UInt64(listed.count) < merged - after { lacking.insert(author) }
        }
        return lacking
    }

    /// Fetches the copies the transport holds under one name and checks each alone: the container, the envelope's
    /// kind and context against the name, then the signatures against the author the name gives
    /// (docs/02-architecture.md §7.5, "Conflict copies"). Every copy that passes is staged, together; the rest are
    /// counted and dropped, each having cost at most one signature check. Identical bytes are one copy.
    ///
    /// No copy verifying throws the first refusal, which the caller reports against the name as it would a damaged
    /// object. In a vault with a judge, more than one verifying copy is refused (`conflictingVersions`): a write cut
    /// binds one digest per position (§8.10). `late` is a name whose position this device has already merged: nothing
    /// waits on it, a refusal is only reported, and the count is remembered so the copies are not read again.
    ///
    /// Each copy under a name of this device's own stream is also filed as its own, not its own, or undecided
    /// (`classifyOwn`), as a single object is, and a copy that could not be read leaves the number undecided: a copy
    /// says nothing about the stream that the object would not (review findings Z24, Z30, Z31).
    private func examine(
        _ location: SyncObjectLocation, listed count: Int, late: Bool, turn: UInt64, budget: inout Int,
        listing: inout Listing, state: inout SyncState, report: inout SyncReport
    ) async throws {
        let isOwn = location.kind == .segment && location.author == deviceID
        let name = location.name
        let found = try await transport.fetchCopies(
            name, maximumLength: configuration.maximumObjectLength,
            maximumCopies: max(1, configuration.maximumCopiesPerObject))
        budget -= max(1, found.copies.count)
        report.copiesNotExamined += found.omitted + found.unread
        // Deleted since the listing: no object.
        guard !found.copies.isEmpty || found.omitted > 0 || found.unread > 0 else { return }
        // A copy that cannot be read now may be read later: the name is not examined in full, so nothing about it is
        // remembered as examined and the next sync looks again (review finding R11), after the names whose copies
        // could be read (R17). Its author does not collect it meanwhile.
        let whole = found.unread == 0
        if isOwn, !whole || found.omitted > 0 { listing.ownUndecided.append(location.number) }
        state.unreadCopies[location] = whole ? nil : count
        state.unreadCopiesExamined[location] = whole ? nil : turn
        report.fetched += found.copies.count
        var seen: Set<[UInt8]> = []
        var verified: [(bytes: [UInt8], object: SignedObject)] = []
        var refusal: (any Error)?
        // Whether every refusal says the copy itself is not genuine, rather than that this device cannot tell yet
        // (no registry or account key to check against, an author it has not heard of).
        var conclusive = true
        for bytes in found.copies where seen.insert(bytes).inserted {
            report.copiesExamined += 1
            do {
                let object = try SignedObject.parse(bytes)
                if isOwn { await classifyOwn(object, at: location, listed: true, into: &listing) }
                // Kind and context need no key, so a copy sealed for another name is junk here already, whatever
                // signed it; then the signatures.
                let header = try EnvelopeHeader.parse(object.envelope, expecting: location.envelopeKind).header
                _ = try Envelope.parse(object.envelope, expecting: location.envelopeContext(keyID: header.keyID))
                try await keyring.verify(object.signature, over: object.envelope, at: location)
                verified.append((bytes, object))
            } catch let error as SyncTransportError where error.stopsSync {
                throw error
            } catch {
                report.copiesRefused += 1
                if let error = error as? SyncKeyringError, error != .authenticationFailed {
                    // The reason reported for the name is this one: it is why nothing could be told, not a verdict.
                    if conclusive { refusal = error }
                    conclusive = false
                }
                refusal = refusal ?? error
            }
        }
        // One order on every device and in every sync, whatever order the transport gave.
        verified.sort { $0.bytes.lexicographicallyPrecedes($1.bytes) }
        var failure: (any Error)?
        if verified.isEmpty {
            failure =
                refusal ?? (whole ? SyncTransportError.objectTooLarge(name) : SyncTransportError.objectUnreadable(name))
        } else if judge != nil, verified.count > 1 {
            failure = SyncTransportError.conflictingVersions(name)
        }
        if let failure {
            guard late else { throw failure }
            if conclusive, whole { state.examinedCopies[location] = count }
            report.rejected.append(SyncRejection(name: name, reason: Self.reason(failure)))
            return
        }
        if !late, judge != nil, !whole || found.omitted > 0 {
            // One copy verified, and the name was not read whole: a copy listed and not readable yet (an iCloud
            // conflict version not downloaded, or A1's `.N 2.wwe.icloud`, R21), or one past `maximumCopiesPerObject`.
            // Staged alone it was merged, and a member that read every copy refuses the name for good: members merged
            // different objects at one position, or one merged what the rest refuse, which a write cut's chain assumes
            // never happens (a merge review of the hygiene branch, V61; V59's harm by another door). Refused for now,
            // its stream waits here, and the sync says so (`rejected`, `waiting`); every sync examines the name again,
            // asking the provider for the copy, until one reads it whole. A copy that never becomes readable stops the
            // stream as a withheld object does (R17), shown to the person as a refused object at each sync.
            throw SyncTransportError.objectUnreadable(name)
        }
        if late, judge != nil {
            // One verifying copy at a position already merged and judged: nothing to apply.
            if conclusive, whole { state.examinedCopies[location] = count }
            return
        }
        // `copies` is what `noteExamined` remembers; zero remembers nothing.
        try await syncState.stage(
            StagedObject(
                location: location, object: verified[0].object, alternates: verified.dropFirst().map(\.object),
                copies: whole ? count : 0))
    }

    /// Files an object of this device's own stream as its own (it numbers the stream, and anchors it if listed), as
    /// shown not to be its own (it moves nothing), or as undecided.
    private func classifyOwn(
        _ object: SignedObject, at location: SyncObjectLocation, listed: Bool, into listing: inout Listing
    ) async {
        do {
            try await keyring.verifyOwn(object.signature, over: object.envelope, at: location)
            listing.ownVerified = max(listing.ownVerified, location.number)
            if listed { listing.ownAnchored = true }
        } catch {
            if !Self.isNotOwn(error) { listing.ownUndecided.append(location.number) }
        }
    }

    // MARK: - Merge

    /// The raw values of the record kinds this engine carries; every other kind is unknown to it (ADR 0009).
    private var carriedRawKinds: Set<UInt8> {
        Set(configuration.schemaVersions.keys.map(\.rawValue))
    }

    private func mergeStaged(
        state: inout SyncState, retired: Set<UUID>, reconciling: Bool, ownHead: UInt64, report: inout SyncReport
    ) async throws {
        var staged = try await syncState.staged(vaultID: vaultID)
        // A staged name no reader lists (the staging area is a local file, A8): dropped, so no number past the bounds
        // reaches the arithmetic below (review finding Z39).
        let outOfRange = staged.filter {
            $0.location.number
                > ($0.location.kind == .segment ? configuration.maximumSequence : configuration.maximumVersion)
        }
        if !outOfRange.isEmpty {
            try await syncState.unstage(outOfRange.map(\.location))
            staged.removeAll {
                $0.location.number
                    > ($0.location.kind == .segment ? configuration.maximumSequence : configuration.maximumVersion)
            }
        }
        // Staged before its author was revoked: dropped unmerged, like anything else that device wrote.
        let fromRetired = staged.filter { retired.contains($0.location.author) }
        if !fromRetired.isEmpty {
            try await syncState.unstage(fromRetired.map(\.location))
            staged.removeAll { retired.contains($0.location.author) }
        }
        // Kept aside by an earlier version that did not know their kind, and readable now (ADR 0009). A vault with a
        // judge replays its whole log instead, so the judge sees every segment that carried them (§8.8); what a
        // revoked device carried, which no replay reads, is processed here in either case.
        let carried = carriedRawKinds
        var ready = stash.entries.filter { carried.contains($0.entry.rawKind) }
        if judge != nil, ready.contains(where: { !retired.contains($0.author) }) {
            report.replayNeeded = true
            ready.removeAll { !retired.contains($0.author) }
        }
        guard !staged.isEmpty || !ready.isEmpty else { return }
        var highWater = try await vaultHighWater(state)
        outOfReach = []
        // A device that holds nothing of the vault has no history to measure a jump against: the snapshots it starts
        // from are its baseline, held to `maximumVersion` alone (review finding Z25). Each is the state of a device
        // of this account that accepted every version in it; without this, a jump every earlier device accepted, or
        // a million honest writes, cut every later device off from all that was written since. Not in a vault with a
        // judge, whose log is whole and replayed from its first segment.
        let takesBaseline = highWater == 0 && judge == nil
        // A deletion made here but not yet published is as much an erasure as a published one: without it, a
        // snapshot or segment written before the deletion would put the record back on this device only.
        let pending = try await syncState.pendingDeletions(vaultID: vaultID)
        if !ready.isEmpty {
            try await processStashed(
                ready, pending: pending, reconciling: reconciling, state: &state, highWater: &highWater,
                report: &report)
        }
        let segments = Dictionary(grouping: staged.filter { $0.location.kind == .segment }, by: \.location.author)
        // What the snapshots cover of a stream, as far as it is believed. Of another device's stream, all of it: its
        // author signed for what it merged. Of this device's own, no further than the stream can have got (`ownHead`):
        // this device's next sequence number follows from it, and a snapshot that claimed 2^48 would otherwise move
        // every later segment of this device to a name no reader lists, for good (review finding Z21). Not from a
        // segment of it merely staged here: the staging area is a local file, and a row planted there at 2^48 would
        // count for as much (review finding Z39). A claim beyond it holds publishing back instead (`ownStreamHold`).
        let ownLimit = ownHead
        func covered(_ author: UUID, _ state: SyncState) -> UInt64 {
            let claimed = state.snapshotCoverage[author] ?? 0
            return author == deviceID ? min(claimed, ownLimit) : claimed
        }

        // A shared vault's judge sees every segment of the pass before it judges anything: which stream first carried
        // a version decides whose work it is, and a write cut binds a run of segments (docs/02-architecture.md §8.8).
        // Before the snapshots too, whose tombstones are judged against the same index: judged first, a device joining
        // believed their claims about members' streams it had not yet recorded (review finding Z34).
        if let judge {
            for object in segments.values.joined().sorted(by: { $0.location.name < $1.location.name }) {
                // One digest per position: a position staged with several copies (only by an edit of the file, A8;
                // the download refuses them in a vault with a judge) is refused below, and binds nothing here.
                guard object.alternates.isEmpty else { continue }
                let payload: SyncPayload
                do {
                    payload = try await open(object)
                    try validate(payload, at: object.location)
                } catch {
                    // Signed by a device the vault's members list (`open` checks that before it asks for the key),
                    // and sealed under a key this device does not hold or holding what only a newer version reads.
                    // Which object it is and whose keys signed it need neither, and every device must agree on both:
                    // a write cut's chain runs over every object of a stream (review finding Z51), and a hole in it
                    // takes out every write of the account whose role ended.
                    let reason: UnreadSegment
                    if case SyncKeyringError.unknownKey = error {
                        reason = .keyNotHeld
                    } else if Self.requiresNewerVersion(error) {
                        reason = .laterVersion
                    } else {
                        continue
                    }
                    try await judge.recordUnread(
                        segment: object.location, signature: object.object.signature,
                        envelope: object.object.envelope, because: reason)
                    continue
                }
                try await judge.record(
                    segment: object.location, signature: object.object.signature,
                    envelope: object.object.envelope, entries: payload.entries)
            }
        }

        // Snapshots first: they bootstrap a new device and fill gaps left by garbage collection.
        let snapshots = staged.filter { $0.location.kind == .snapshot }.sorted {
            Self.snapshotOrder($0.location, $1.location)
        }
        var waitingForNewerVersion: Set<SyncObjectLocation> = []
        for snapshot in snapshots {
            do {
                // Every copy that verified (nearly always the one), each checked and opened before any is applied.
                let copies = try await openCopies(snapshot)
                for copy in copies {
                    try await judge?.recordSnapshot(snapshot.location, covering: copy.payload.vector)
                }
                // A snapshot that covers nothing new is counted, and merged all the same: merging is idempotent, and
                // a snapshot can hold what no segment this device accepts does — what its author merged from a
                // device revoked since (§7.8).
                if copies.allSatisfy({ Self.covers(state.merged, $0.payload.vector) }) { report.staleSnapshots += 1 }
                // Of several copies, the most any covers: once the entries of each are applied, the effects of the
                // segments each names are in the store (§7.5, "Conflict copies").
                var coverage = state.snapshots[snapshot.location] ?? [:]
                for copy in copies {
                    let keyID = try EnvelopeHeader.parse(
                        copy.object.envelope, expecting: snapshot.location.envelopeKind
                    ).header.keyID
                    for entry in copy.payload.entries {
                        if entry.isDeletion, let judge,
                            !(try await judge.admitsErasure(entry, in: snapshot.location, sealedUnder: keyID))
                        {
                            // A snapshot's tombstone is its author's claim like a segment's, and is judged like one
                            // (review finding Z21): not admitted, it is kept for the person and erases nothing.
                            report.heldAside.append(entry.key)
                            try await keepAside(entry, state: &state, report: &report)
                            continue
                        }
                        try await apply(
                            entry, pending: pending[entry.key], reconciling: reconciling, exemptFromJump: takesBaseline,
                            state: &state, highWater: &highWater, report: &report)
                    }
                    keep(copy.payload.unknownEntries, from: snapshot.location, state: &state, report: &report)
                    coverage.merge(copy.payload.vector, uniquingKeysWith: max)
                }
                state.snapshots[snapshot.location] = coverage
                state.snapshotCoverage.merge(coverage, uniquingKeysWith: max)
                noteExamined(snapshot, verified: copies.count, state: &state, report: &report)
            } catch let error where Self.isFatal(error) {
                throw error
            } catch {
                report.rejected.append(SyncRejection(name: snapshot.location.name, reason: Self.reason(error)))
                if Self.requiresNewerVersion(error) {
                    // Complete and authentic, and unreadable by this version: kept staged, so the version that can
                    // read it merges it without downloading it again.
                    report.requiresNewerVersion = true
                    waitingForNewerVersion.insert(snapshot.location)
                }
            }
        }
        try await syncState.unstage(snapshots.map(\.location).filter { !waitingForNewerVersion.contains($0) })

        // A stream whose next segment is not here continues from what the snapshots cover: their effects are in
        // the store. One whose next segment is here is merged from its own segments.
        for author in state.snapshotCoverage.keys where covered(author, state) > (state.merged[author] ?? 0) {
            let next = (state.merged[author] ?? 0) + 1
            if !(segments[author] ?? []).contains(where: { $0.location.number == next }) {
                state.merged[author] = covered(author, state)
            }
        }

        for author in segments.keys.sorted(by: { $0.precedes($1) }) {
            var next = (state.merged[author] ?? 0) + 1
            for object in segments[author]!.sorted(by: { $0.location.number < $1.location.number }) {
                let sequence = object.location.number
                if sequence > next, next <= covered(author, state) {
                    // A gap the snapshots cover (the missing segment was collected after they were merged).
                    state.merged[author] = covered(author, state)
                    next = state.merged[author]! + 1
                }
                if sequence < next {
                    // A position already merged. Copies found under it since are applied late, as a stale
                    // snapshot's entries are; anything else staged below the stream's position is spent.
                    var waitsForNewerVersion = false
                    if object.copies > 0, judge == nil {
                        waitsForNewerVersion = try await applyLate(
                            object, pending: pending, reconciling: reconciling, state: &state, highWater: &highWater,
                            report: &report)
                    }
                    if !waitsForNewerVersion { try await syncState.unstage([object.location]) }
                    continue
                }
                if sequence > next {
                    report.waiting[author] = next
                    break
                }
                let acknowledgement: [UUID: UInt64]
                var waitsForJudge = false
                do {
                    // Every copy of the position that verified, each checked and opened before any entry of any is
                    // applied: the position is passed whole or not at all.
                    let (copies, admission) = try await openAdmitted(object)
                    let payload = copies[0].payload
                    switch admission {
                    case .apply:
                        break
                    case .wait:
                        // The write cut cannot be checked yet: wait here, as at a gap.
                        report.waiting[author] = next
                        waitsForJudge = true
                    case .holdAside, .passOver:
                        // Kept for the person, never merged, never published on; the stream carries on past it and
                        // its acknowledgements count for nothing (docs/02-architecture.md §8.7). Passed over, nothing
                        // of it is kept either: its signer's work cannot count here (Z137).
                        if admission == .holdAside {
                            for entry in payload.entries {
                                report.heldAside.append(entry.key)
                                try await keepAside(entry, state: &state, report: &report)
                            }
                        }
                        if author == deviceID,
                            (try? await keyring.verifyOwn(
                                object.object.signature, over: object.object.envelope, at: object.location)) == nil
                        {
                            report.ownStreamSteppedOver = min(report.ownStreamSteppedOver ?? .max, sequence)
                        }
                        state.merged[author] = sequence
                        next = sequence + 1
                        try await syncState.saveState(state)
                        try await syncState.unstage([object.location])
                        continue
                    }
                    if waitsForJudge { break }
                    for copy in copies {
                        let keyID = try EnvelopeHeader.parse(
                            copy.object.envelope, expecting: object.location.envelopeKind
                        ).header.keyID
                        for entry in copy.payload.entries {
                            if entry.isDeletion, let judge,
                                !(try await judge.admitsErasure(entry, in: object.location, sealedUnder: keyID))
                            {
                                // What its author had seen does not all count (review finding S45): kept for the
                                // person, never applied, and judged again by a replay.
                                report.heldAside.append(entry.key)
                                try await keepAside(entry, state: &state, report: &report)
                                continue
                            }
                            try await apply(
                                entry, pending: pending[entry.key], reconciling: reconciling, state: &state,
                                highWater: &highWater, report: &report)
                        }
                        // Kept aside, and the stream goes on: an ignorable kind this version does not know (ADR 0009).
                        keep(copy.payload.unknownEntries, from: object.location, state: &state, report: &report)
                    }
                    // An acknowledgement lets its readers collect their segments, so of several copies only what
                    // every one of them acknowledges counts (§7.5, "Conflict copies").
                    acknowledgement = copies.dropFirst().reduce(payload.vector) { lowest, copy in
                        lowest.filter { copy.payload.vector[$0.key] != nil }.merging(
                            copy.payload.vector.filter { lowest[$0.key] != nil }, uniquingKeysWith: min)
                    }
                } catch let error where Self.isFatal(error) {
                    throw error
                } catch {
                    if case SyncKeyringError.unknownKey(let keyID) = error, let judge,
                        await judge.passesOverSegment(sealedUnder: keyID, vaultID: vaultID)
                    {
                        // Sealed under a key this account was never entitled to (a shared vault's member who joined
                        // after a rotation): it never opens here, and rotation sealed what it carried again under a
                        // later key.
                        state.merged[author] = sequence
                        next = sequence + 1
                        try await syncState.saveState(state)
                        try await syncState.unstage([object.location])
                        continue
                    }
                    let isCovered = sequence <= covered(author, state)
                    // One that a merged snapshot covers and a newer version would read is neither refused nor waited
                    // for: there is nothing to say of it.
                    if !(isCovered && Self.requiresNewerVersion(error)) {
                        report.rejected.append(SyncRejection(name: object.location.name, reason: Self.reason(error)))
                    }
                    if Self.requiresNewerVersion(error), !isCovered {
                        // A critical kind this version does not know (ADR 0009), or a record of a later schema version
                        // than it reads: the stream stops here and skips nothing. The segment is complete and
                        // authentic, so it stays staged for the version that can read it. (One a merged snapshot covers
                        // is passed below, as any refused segment is.)
                        report.requiresNewerVersion = true
                    } else {
                        // Unstaged, so the next sync fetches it again: a partially visible file may since have
                        // completed.
                        try await syncState.unstage([object.location])
                    }
                    if isCovered {
                        // Its effects are in a merged snapshot already: continue past it rather than stall.
                        state.merged[author] = covered(author, state)
                        next = state.merged[author]! + 1
                        continue
                    }
                    report.waiting[author] = next
                    break
                }
                state.merged[author] = sequence
                noteExamined(object, verified: object.all.count, state: &state, report: &report)
                if author == deviceID {
                    // Not one this device remembers publishing: a crash after publishing, or another installation
                    // using this device ID (a restored backup). Merged like any other, and reported.
                    if sequence > state.lastPublishedSequence { report.ownStreamConflict = sequence }
                    state.nextSequence = max(state.nextSequence, sequence + 1)
                } else {
                    state.acknowledgements[author] = acknowledgement
                }
                next = sequence + 1
                try await syncState.saveState(state)
                try await syncState.unstage([object.location])
            }
        }
        try await retryOutOfReach(
            pending: pending, reconciling: reconciling, state: &state, highWater: &highWater, report: &report)
    }

    /// Tries again, lowest version first, what this pass refused as beyond the version-jump ceiling, now that the
    /// rest of the pass is merged (review finding Z25). A log is read one stream after another and a segment in
    /// record-ID order, so a version can be met before the ones written between it and the last this device knew;
    /// measured where the device stood then, it looked like a jump. Each entry was kept in the quarantine when it
    /// was refused, so a lock or a crash before this point loses nothing of it; and the state saved meanwhile says a
    /// retry is owed (`SyncState.retryUnfinished`), so the next sync replays the log to offer it again (review finding
    /// Z33). One that is merged now is taken out of the quarantine again, after the state that records its merge is
    /// saved (a lock in between leaves it kept, never lost, Z39); one still out of reach stays for the person. One
    /// whose merge fails now stays where it is, as it would have in the loops (Z36). Only entries of this pass,
    /// which came from objects whose signatures were just checked: the quarantine itself is a local file and is
    /// never merged from.
    private func retryOutOfReach(
        pending: [RecordKey: PendingDeletion], reconciling: Bool, state: inout SyncState, highWater: inout UInt64,
        report: inout SyncReport
    ) async throws {
        guard !outOfReach.isEmpty else { return }
        let waiting = outOfReach.sorted {
            ($0.version, $0.device.uuidString, $0.recordID.uuidString, $0.kind.rawValue)
                < ($1.version, $1.device.uuidString, $1.recordID.uuidString, $1.kind.rawValue)
        }
        outOfReach = []
        for entry in waiting {
            let (ceiling, overflow) = highWater.addingReportingOverflow(configuration.maximumVersionJump)
            // Ascending: once one is out of reach, so is every one after it.
            guard overflow || entry.version <= ceiling else { break }
            let kept = report.quarantined.count + report.heldAside.count + report.collided.count
            do {
                try await apply(
                    entry, pending: pending[entry.key], reconciling: reconciling, retrying: true, state: &state,
                    highWater: &highWater, report: &report)
            } catch let error where Self.isFatal(error) {
                throw error
            } catch {
                // It does not merge (it does not open, or the merger's result cannot be stored): it stays in the
                // quarantine, and the rest are tried.
                continue
            }
            // No longer refused as a jump: reported as whatever became of it now.
            if let index = report.quarantined.firstIndex(of: entry.key) { report.quarantined.remove(at: index) }
            if report.quarantined.count + report.heldAside.count + report.collided.count < kept {
                try await syncState.saveState(state)
                try await syncState.discardQuarantined([entry], vaultID: vaultID)
                quarantineUsage = nil
            }
        }
        // Owed by an earlier pass whose replay this sync has asked for: it stays owed until that replay has run.
        state.retryUnfinished = retryOwedEarlier
        try await syncState.saveState(state)
    }

    /// Checks and opens a staged object: kind and context before decryption, the signature again (staged objects sit
    /// in a local file an attacker may edit), then the AEAD, then the payload, whose own location must match.
    private func open(
        _ object: SignedObject, at location: SyncObjectLocation, refusingCriticalKinds: Bool = true
    ) async throws -> SyncPayload {
        let header = try EnvelopeHeader.parse(object.envelope, expecting: location.envelopeKind).header
        let context = location.envelopeContext(keyID: header.keyID)
        _ = try Envelope.parse(object.envelope, expecting: context)
        try await keyring.verify(object.signature, over: object.envelope, at: location)
        let plaintext = try await keyring.open(object.envelope, context: context)
        let payload = try SyncPayload.parse(
            plaintext, allowedKinds: Set(configuration.schemaVersions.keys),
            refusingCriticalKinds: refusingCriticalKinds)
        guard payload.location == location else { throw Rejection(reason: .locationMismatch) }
        return payload
    }

    /// Opens a staged object of which nothing is to be applied, although it waits for a newer version of the app:
    /// everything `open` and `validate` check, but for what makes it wait. Entries of a critical kind this build does
    /// not know are among `unknownEntries`, and a record of a later schema version is among `entries`, unread.
    private func openUnapplied(_ object: SignedObject, at location: SyncObjectLocation) async throws -> SyncPayload {
        let payload = try await open(object, at: location, refusingCriticalKinds: false)
        do {
            try validate(payload, at: location)
        } catch let error where Self.requiresNewerVersion(error) {}
        return payload
    }

    /// A segment's copies, opened and checked (`openCopies`), and what the judge makes of the segment.
    ///
    /// One that waits for a newer version of the app is judged too: whose work it is, and where in its stream, needs
    /// nothing of it read. If it does not count it waits for nothing, so that a member who may not write, or no longer
    /// may, cannot ask every device for an update for good by claiming one; it is passed over, or held aside with
    /// what this build knows of it. A kind it does not know is not kept, as an ignorable one of any segment held aside
    /// is not: a shared vault's log keeps the object.
    private func openAdmitted(_ object: StagedObject) async throws -> (
        copies: [(object: SignedObject, payload: SyncPayload)], admission: SegmentAdmission
    ) {
        let copies: [(object: SignedObject, payload: SyncPayload)]
        do {
            copies = try await openCopies(object)
        } catch let error where Self.requiresNewerVersion(error) {
            let admission = try await judge?.admitsSegment(
                object.location, signature: object.object.signature, envelope: object.object.envelope)
            guard admission == .holdAside || admission == .passOver else { throw error }
            return ([(object.object, try await openUnapplied(object.object, at: object.location))], admission!)
        }
        let admission = try await judge?.admitsSegment(
            object.location, signature: object.object.signature, envelope: object.object.envelope)
        return (copies, admission ?? .apply)
    }

    /// Whether an object of `author`'s in this vault that verified waits here for a newer version of the app: dropping
    /// its stage would then lose what this device has received and nobody here has read, with whatever its stream holds
    /// behind that (docs/02-architecture.md §7.8). Reads the stage and merges nothing. Throws where the stage cannot be
    /// read or the vault is locked.
    public func holdsWorkForNewerVersion(from author: UUID) async throws -> Bool {
        for staged in try await syncState.staged(vaultID: vaultID) where staged.location.author == author {
            if try await waitsForNewerVersion(staged) { return true }
        }
        return false
    }

    /// The same of one segment of `author`'s: whether it is what its stream waits at.
    public func waitsForNewerVersion(segment sequence: UInt64, of author: UUID) async throws -> Bool {
        for staged in try await syncState.staged(vaultID: vaultID)
        where staged.location.kind == .segment && staged.location.author == author && staged.location.number == sequence
        {
            if try await waitsForNewerVersion(staged) { return true }
        }
        return false
    }

    private func waitsForNewerVersion(_ staged: StagedObject) async throws -> Bool {
        do {
            for entry in try await openCopies(staged).flatMap(\.payload.entries) {
                // Readable, and refused all the same where this device's own row of it is a newer version's.
                if let row = try await store.record(entry.key), row.vaultID == vaultID { try checkNotLater(row) }
            }
            return false
        } catch let error where Self.isFatal(error) {
            throw error
        } catch {
            return Self.requiresNewerVersion(error)
        }
    }

    /// `open` for a staged object's first copy (the only one, in a vault with a judge).
    private func open(_ staged: StagedObject) async throws -> SyncPayload {
        try await open(staged.object, at: staged.location)
    }

    /// Every staged copy of one name, each checked and opened as `open` does and its entries validated: all of
    /// them, or the first failure, so that nothing of a name is applied in part (§7.5, "Conflict copies"). A vault
    /// with a judge takes one copy only: a write cut binds one digest per position, and the staging area is a file
    /// A8 can edit.
    private func openCopies(_ staged: StagedObject) async throws -> [(object: SignedObject, payload: SyncPayload)] {
        guard staged.alternates.isEmpty || judge == nil else {
            throw SyncTransportError.conflictingVersions(staged.location.name)
        }
        guard staged.all.count <= max(1, configuration.maximumCopiesPerObject) else {
            throw Rejection(reason: .other("tooManyCopies"))
        }
        var copies: [(object: SignedObject, payload: SyncPayload)] = []
        for object in staged.all {
            let payload = try await open(object, at: staged.location)
            try validate(payload, at: staged.location)
            copies.append((object, payload))
        }
        return copies
    }

    /// Applies the copies staged under a name whose position is already merged: every entry of every copy, through
    /// the path of any entry, and nothing else — the stream's position and its acknowledgement stay as they are. The
    /// same as merging a stale snapshot: idempotent, and unable to displace what was written knowing more. A copy
    /// that does not open refuses the name, which is reported and looked at again by the next sync. Returns whether the
    /// name waits for a newer version of the app: it then stays staged, so that it is not downloaded at every sync until
    /// the update that can read it.
    private func applyLate(
        _ staged: StagedObject, pending: [RecordKey: PendingDeletion], reconciling: Bool, state: inout SyncState,
        highWater: inout UInt64, report: inout SyncReport
    ) async throws -> Bool {
        do {
            let copies = try await openCopies(staged)
            for copy in copies {
                for entry in copy.payload.entries {
                    try await apply(
                        entry, pending: pending[entry.key], reconciling: reconciling, state: &state,
                        highWater: &highWater, report: &report)
                }
                keep(copy.payload.unknownEntries, from: staged.location, state: &state, report: &report)
            }
            noteExamined(staged, verified: copies.count, state: &state, report: &report)
            try await syncState.saveState(state)
            return false
        } catch let error where Self.isFatal(error) {
            throw error
        } catch {
            report.rejected.append(SyncRejection(name: staged.location.name, reason: Self.reason(error)))
            guard Self.requiresNewerVersion(error) else { return false }
            report.requiresNewerVersion = true
            return true
        }
    }

    /// Remembers that the copies under a name have been dealt with, and what a fork means: reported, and, in this
    /// device's own stream, a snapshot owed, because no other device can be assumed to have read both copies.
    private func noteExamined(
        _ staged: StagedObject, verified: Int, state: inout SyncState, report: inout SyncReport
    ) {
        if staged.copies > 0 { state.examinedCopies[staged.location] = staged.copies }
        guard verified > 1 else { return }
        report.forkedObjects.append(staged.location.name)
        if staged.location.author == deviceID { state.handOnOwed = true }
    }

    /// Structural checks on every entry before any is applied, so a malformed segment changes nothing. A record of a
    /// later schema version is reported only once everything else has passed: a payload with a mismatch in it too is
    /// one no version could read, and does not wait for an update.
    private func validate(_ payload: SyncPayload, at location: SyncObjectLocation) throws {
        guard payload.vector.values.allSatisfy({ $0 <= configuration.maximumSequence }) else {
            throw Rejection(reason: .vectorOutOfRange)
        }
        var later: UUID?
        for entry in payload.entries {
            if location.kind == .segment, entry.device != location.author {
                throw Rejection(reason: .entryFromAnotherDevice(entry.recordID))
            }
            guard entry.version > 0 else { throw SyncFormatError.malformedEntry }
            guard let envelope = entry.envelope else { continue }
            do {
                try checkContext(of: entry, envelope: envelope, schemas: configuration.schemaVersions[entry.kind]!)
            } catch let rejection as Rejection where rejection.reason.requiresNewerVersion {
                later = later ?? entry.recordID
            }
        }
        // Entries of a kind this version does not know get every check it can make without knowing the kind: their
        // record's schema version is unknown here, so the rest of the context is checked when they are processed.
        for entry in payload.unknownEntries {
            if location.kind == .segment, entry.device != location.author {
                throw Rejection(reason: .entryFromAnotherDevice(entry.recordID))
            }
            guard entry.version > 0 else { throw SyncFormatError.malformedEntry }
            guard let envelope = entry.envelope else { continue }
            // The record's own header must name the kind and key the entry does, so a record of a known kind cannot
            // be filed under an ignorable label and passed over here.
            guard Self.headerNames(entry, envelope: envelope) else {
                throw Rejection(reason: .recordContextMismatch(entry.recordID))
            }
        }
        if let later { throw Rejection(reason: .laterSchemaVersion(later)) }
    }

    /// Whether a record's envelope is the one its entry names, at one of the schema versions this build reads of its
    /// kind. A later one is told apart from any other difference (`SyncRejectionReason.laterSchemaVersion`).
    private func checkContext(of entry: SyncEntry, envelope: [UInt8], schemas: ClosedRange<UInt64>) throws {
        let context = EnvelopeContext(
            recordID: entry.recordID, vaultID: vaultID, schemaVersion: schemas.upperBound, kind: entry.kind,
            keyID: entry.keyID, recordVersion: entry.version)
        do {
            _ = try Envelope.parse(
                envelope, expecting: context, schemas: schemas,
                maximumLength: SyncPayload.maximumEntryEnvelopeLength)
        } catch EnvelopeError.laterSchemaVersion {
            throw Rejection(reason: .laterSchemaVersion(entry.recordID))
        } catch {
            throw Rejection(reason: .recordContextMismatch(entry.recordID))
        }
    }

    /// Whether an envelope's header (magic, version, kind, key) is the one its entry names, read without knowing the
    /// kind. In simple steps: one long boolean of mixed operators was a type-checker risk on Swift 6.1, no longer
    /// supported.
    static func headerNames(_ entry: UnknownSyncEntry, envelope: [UInt8]) -> Bool {
        guard envelope.count >= EnvelopeHeader.fixedPrefixLength else { return false }
        guard Array(envelope[0..<4]) == EnvelopeHeader.magic else { return false }
        let low = UInt16(envelope[4])
        let high = UInt16(envelope[5]) << 8
        guard low | high == EnvelopeHeader.currentVersion else { return false }
        guard envelope[6] == entry.rawKind else { return false }
        return Array(envelope[7..<23]) == SyncPayload.bytes(entry.keyID)
    }

    /// Keeps entries of ignorable kinds this version does not know (ADR 0009), within the stash's caps, each with the
    /// device whose object carried it. An entry already contained in one held is not kept again: the same entry, or
    /// a lower version by the same writer (from a segment, only one its writer's own stream carried, because a
    /// snapshot may attribute a version to any device). An entry from a segment is its author's own (`validate`), and
    /// a version a device writes contains its earlier ones, so it replaces that device's lower versions of the record
    /// (a deletion only a deletion). Past a cap, overall or for that author, the entry is not kept and the kind is
    /// recorded against the author: the stream still merges, this device writes no ordinary snapshot, and the version
    /// that learns the kind replays the log, which still holds the entry. A lookup per entry, not a scan.
    private func keep(
        _ entries: [UnknownSyncEntry], from location: SyncObjectLocation, state: inout SyncState,
        report: inout SyncReport
    ) {
        guard !entries.isEmpty else { return }
        let author = location.author
        let fromSegment = location.kind == .segment
        let before = stash
        for entry in entries {
            let held = stash.held(in: SyncStash.Slot(entry))
            if held.contains(where: { $0.entry == entry }) { continue }
            // Only the writer's own word, or this carrier's, counts: an entry another carrier attributed to the
            // writer keeps out nothing (an insider's high version would otherwise suppress the genuine one, N15).
            let contained = held.contains { kept in
                kept.entry.version >= entry.version && (kept.isAuthorsOwn || kept.author == author)
            }
            if contained { continue }
            if fromSegment {
                for old in held where old.entry.version < entry.version { stash.remove(old) }
            }
            let used = stash.usage(of: author)
            guard
                used.count < configuration.maximumStashedEntriesPerAuthor,
                used.bytes + entry.length <= configuration.maximumStashedBytesPerAuthor
            else {
                // Its own share is full: held against it.
                stash.overflow[author, default: []].insert(entry.rawKind)
                report.unknownEntriesDropped += 1
                continue
            }
            guard
                stash.count < configuration.maximumStashedEntries,
                stash.bytes + entry.length <= configuration.maximumStashedBytes
            else {
                // The vault's stash is full of what others carried: held against nobody (N17).
                stash.crowdedOut.insert(entry.rawKind)
                report.unknownEntriesDropped += 1
                continue
            }
            stash.insert(SyncStash.Kept(entry: entry, author: author))
            report.unknownEntriesKept += 1
        }
        // Saved with the state that counts this object as merged, so a crash before the stash is saved is noticed.
        if stash != before { state.stashUnsaved = true }
    }

    /// Processes kept entries whose kind this version carries, as if they had just arrived: every context check, then
    /// the merger, in ascending version order, so the U5 ceiling climbs through them as it would have for a device
    /// that read them on arrival. One that does not check or merge is kept for the person in the quarantine (PRD F7.7)
    /// rather than stopping a stream that has long moved on. One of a later schema version than this build reads stays
    /// kept, and asks for an update: it is what the kept entries are for. Only ignorable kinds are ever kept aside; an
    /// entry of a critical kind here was planted in the file (A8) and is dropped unread.
    private func processStashed(
        _ ready: [SyncStash.Kept], pending: [RecordKey: PendingDeletion], reconciling: Bool,
        state: inout SyncState, highWater: inout UInt64, report: inout SyncReport
    ) async throws {
        let order = ready.sorted {
            ($0.entry.version, $0.entry.device.uuidString, $0.entry.recordID.uuidString, $0.entry.rawKind)
                < ($1.entry.version, $1.entry.device.uuidString, $1.entry.recordID.uuidString, $1.entry.rawKind)
        }
        state.stashUnsaved = true
        for kept in order {
            let stashed = kept.entry
            guard EnvelopeKind.criticality(ofRawValue: stashed.rawKind) == .ignorable,
                let kind = EnvelopeKind(rawValue: stashed.rawKind), let schemas = configuration.schemaVersions[kind]
            else {
                stash.remove(kept)
                continue
            }
            let entry = stashed.known(as: kind)
            if entry.isDeletion, judge != nil {
                // A shared vault judges a tombstone by the segment that carried it (`admitsErasure`, S45), and a kept
                // one has no segment left to judge it by: processed here, it is a revoked device's (its other kept
                // entries wait for the replay). Held aside, as one not admitted would be: the record stays.
                report.heldAside.append(entry.key)
                try await keepAside(entry, state: &state, report: &report)
                stash.remove(kept)
                report.unknownEntriesProcessed += 1
                continue
            }
            do {
                if let envelope = entry.envelope { try checkContext(of: entry, envelope: envelope, schemas: schemas) }
                try await apply(
                    entry, pending: pending[entry.key], reconciling: reconciling, state: &state,
                    highWater: &highWater, report: &report)
            } catch let error where Self.isFatal(error) {
                throw error
            } catch let error where Self.requiresNewerVersion(error) {
                report.requiresNewerVersion = true
                continue
            } catch {
                report.quarantined.append(entry.key)
                try await keepAside(entry, state: &state, report: &report)
            }
            // Taken out only once it is applied or quarantined: a lock part-way leaves the rest kept.
            stash.remove(kept)
            report.unknownEntriesProcessed += 1
        }
        try await syncState.saveState(state)
    }

    private func apply(
        _ entry: SyncEntry, pending: PendingDeletion?, reconciling: Bool, exemptFromJump: Bool = false,
        retrying: Bool = false, state: inout SyncState, highWater: inout UInt64, report: inout SyncReport
    ) async throws {
        let (ceiling, overflow) = highWater.addingReportingOverflow(configuration.maximumVersionJump)
        guard entry.version <= configuration.maximumVersion, exemptFromJump || overflow || entry.version <= ceiling
        else {
            // Not merged, but kept: only the person may discard it (PRD F7.7). One refused only as a jump is tried
            // once more when the pass has merged everything else (`retryOutOfReach`).
            report.quarantined.append(entry.key)
            try await keepAside(entry, state: &state, report: &report)
            if entry.version <= configuration.maximumVersion, !retrying {
                outOfReach.append(entry)
                // Saved with every state from here until the retry has run, so a lock before then is noticed.
                state.retryUnfinished = true
            }
            return
        }
        // Every erasure of the record this device knows of, taken together: the ones it merged, and its own if it
        // has one that is not published yet.
        var erasure = state.erasures[entry.key]
        if let pending {
            erasure = try await join(
                erasure, Erasure(stamp: pending.stamp, summary: try await summary(of: pending.record)),
                kind: entry.kind)
        }
        // An erasure this device already holds — the same one again in a later snapshot, or one that adds nothing to
        // what it knows — has had its say about the local version: it erased it, or it was kept. Applied a second
        // time it would put back in the trash an item the person has since restored. Only a reconciling sync judges
        // again, because it does not trust the local file.
        var alreadyJudged = false
        if entry.isDeletion, !reconciling, let known = state.erasures[entry.key], known.stamp >= entry.stamp {
            let joined = try await join(
                known, Erasure(stamp: entry.stamp, summary: entry.erasure), kind: entry.kind)
            alreadyJudged = joined.summary == known.summary
        }
        var attempt = 0
        while !alreadyJudged {
            do {
                if try await applyOnce(entry, erasure: erasure) { report.applied += 1 }
                break
            } catch RecordStoreError.versionConflict where attempt < 4 {
                // The session wrote the same record while the merger ran: merge against the new local version.
                attempt += 1
            } catch ItemMergeError.resultNotSealable {
                // The two versions are each valid and their join does not fit in one record (review finding Y37):
                // the local version stays, the remote one is kept for the person (PRD F7.7), and the stream goes on
                // to the entries and segments after it instead of waiting here for good.
                report.quarantined.append(entry.key)
                try await keepAside(entry, state: &state, report: &report)
                return
            } catch is RecordElsewhere {
                // Another vault's record holds this ID on this device (review finding Z22). Whoever got the ID into
                // the store first must not decide which vault's stream stops: this entry alone is kept for the
                // person, the other vault's row stays as it is, and the object and the stream go on.
                report.collided.append(entry.key)
                try await keepAside(entry, state: &state, report: &report)
                return
            } catch is HeldAside {
                // Carries work that does not count in this shared vault (docs/02-architecture.md §8.7): kept for the
                // person, never merged, never published on.
                report.heldAside.append(entry.key)
                try await keepAside(entry, state: &state, report: &report)
                return
            }
        }
        // The ceiling moves only for what merged (review findings S62, Z140): raised before the merge was tried, each
        // entry that then failed lifted it a step, so a chain of them one ceiling apart carried a version past U5; and
        // one held aside or quarantined is in no store, so it moves no other device's ceiling.
        highWater = max(highWater, entry.version)
        state.known[entry.key] = max(state.known[entry.key] ?? entry.stamp, entry.stamp)
        if entry.isDeletion {
            state.erasures[entry.key] = try await join(
                state.erasures[entry.key], Erasure(stamp: entry.stamp, summary: entry.erasure), kind: entry.kind)
        }
        if entry.device == deviceID, try await isHeldAsPublished(entry, pending: pending, state: state) {
            state.published[entry.key] = max(state.published[entry.key] ?? entry.stamp, entry.stamp)
        }
    }

    /// Whether a version found in the log under this device's name is one it need not publish: exactly the row it
    /// holds, or a deletion that is its own (pending, or already published at that stamp). The log is believed about
    /// what this device *published* only that far (review findings Z29, Z35): an entry naming this device at a stamp
    /// above its row, whose content the row already contains, changes nothing in the store, and marking its stamp as
    /// published would pass over a row that holds an edit nobody else has, and every later edit below the stamp. A
    /// row that differs is published again, which costs a segment and merges to nothing. A deletion where no row is
    /// held is no exception (Z138): a record's ID can be predicted (a move's copy), and a planted tombstone for it,
    /// counted as published, passed over the record's first version when this device wrote it, and a later genuine
    /// deletion of it as already sent. One of this device's own that a replay meets again is not marked, and costs
    /// nothing, there being no row to publish.
    private func isHeldAsPublished(_ entry: SyncEntry, pending: PendingDeletion?, state: SyncState) async throws
        -> Bool
    {
        if entry.isDeletion {
            if let pending, pending.stamp == entry.stamp { return true }
            return state.published[entry.key] == entry.stamp
        }
        guard let row = try await store.record(entry.key) else { return false }
        return row.vaultID == vaultID && row.version == entry.version && row.deviceID == entry.device
            && row.keyID == entry.keyID && row.envelope == entry.envelope
    }

    /// Returns whether the local store changed. `erasure` is the latest erasure of the record known here, published
    /// or not.
    private func applyOnce(_ entry: SyncEntry, erasure: Erasure?) async throws -> Bool {
        let key = entry.key
        let local = try await store.record(key)
        if let local, local.vaultID != vaultID { throw RecordElsewhere() }

        if let remote = entry.record(in: vaultID), let judge, !(try await judge.admits(remote)) {
            throw HeldAside()
        }
        guard let remote = entry.record(in: vaultID) else {
            // An erasure removes the local version only if its author had seen all of it; an edit it never saw is
            // kept, in the trash (PRD F7.6).
            guard let local else { return false }
            // Judged against this erasure together with every other one known: which of two erasures of a record a
            // device learns of first must not decide what it keeps.
            let erasure = try await join(
                erasure, Erasure(stamp: entry.stamp, summary: entry.erasure), kind: entry.kind)
            switch try await resolve(erasure, of: local) {
            case .erase:
                try await store.commit(StoreChange(conditionalDeletions: [local]))
            case .keep:
                return false
            case .replace(let kept):
                try validateKept(kept, above: max(local.version, entry.version), key: key)
                try await store.commit(StoreChange(upserts: [kept], expectations: [key: .row(local)]))
            }
            return true
        }
        guard let local else {
            var stored = remote
            if let erasure {
                switch try await resolve(erasure, of: remote) {
                case .erase: return false  // Erased by someone who had seen all of this version.
                case .keep: break
                case .replace(let kept):
                    try validateKept(kept, above: max(remote.version, erasure.stamp.version), key: key)
                    stored = kept
                }
            }
            try await store.commit(StoreChange(upserts: [stored], expectations: [key: .absent]))
            return true
        }
        if local.version == remote.version, local.deviceID == remote.deviceID, local.keyID == remote.keyID,
            local.envelope == remote.envelope
        {
            return false
        }

        try checkNotLater(local)
        let decision: MergeDecision
        do {
            decision = try await merger.merge(local: local, remote: remote)
        } catch let error where Self.isFatal(error) {
            throw error
        } catch ItemMergeError.resultNotSealable(let id) {
            throw ItemMergeError.resultNotSealable(id)
        } catch {
            throw Rejection(reason: .mergeFailed(entry.recordID))
        }
        switch decision {
        case .keepLocal:
            return false
        case .adoptRemote:
            guard remote.version > local.version else { throw Rejection(reason: .invalidMergeResult(entry.recordID)) }
            try await store.commit(StoreChange(upserts: [remote], expectations: [key: .row(local)]))
        case .replace(let merged):
            guard merged.key == key, merged.vaultID == vaultID, merged.deviceID == deviceID,
                merged.version > max(local.version, remote.version), merged.version <= configuration.maximumVersion
            else { throw Rejection(reason: .invalidMergeResult(entry.recordID)) }
            try await store.commit(StoreChange(upserts: [merged], expectations: [key: .row(local)]))
        }
        return true
    }

    /// Keeps an entry aside for the person (PRD F7.7), within the quarantine's caps (review finding Z27): for the
    /// vault, and for the versions any one device wrote, so that one writer cannot crowd the rest out. An entry
    /// already held is found by an indexed lookup, never by reading the quarantine. Past a cap the entry is not kept
    /// here and the report counts it; nothing else about the object changes.
    private func keepAside(_ entry: SyncEntry, state: inout SyncState, report: inout SyncReport) async throws {
        var usage: QuarantineUsage
        if let known = quarantineUsage {
            usage = known
        } else {
            usage = try await syncState.quarantineUsage(vaultID: vaultID)
        }
        quarantineUsage = usage
        guard fits(entry.storedLength, in: usage, for: entry.device) else {
            if !(try await syncState.holdsQuarantined(entry, vaultID: vaultID)) {
                report.quarantineFull += 1
                report.notKept[entry.key, default: []].insert(entry.stamp)
                // Remembered, signed with the state: this device withholds its snapshots, and replays the log once
                // there is room (review finding Z38).
                state.quarantineDropped.insert(entry.device)
            }
            return
        }
        if try await syncState.quarantine(entry, vaultID: vaultID) {
            usage.add(entry)
            quarantineUsage = usage
        } else if !(try await syncState.holdsQuarantined(entry, vaultID: vaultID)) {
            // Neither kept nor held: the store would not keep it (the SQLite store's lookup digest is not keyed, and
            // entries crafted to share it crowd it, Z39). A drop like one past a cap, counted and, where this device
            // writes snapshots, remembered (review finding Z141). In a shared vault, which writes none and replays
            // its whole log at every change of head, remembering it would replay at every sync while the crowding
            // stands, for nothing a replay can bring back.
            report.quarantineFull += 1
            report.notKept[entry.key, default: []].insert(entry.stamp)
            if configuration.maintainsLog {
                state.quarantineDropped.insert(entry.device)
                state.quarantineCrowded = max(state.quarantineCrowded ?? 0, UInt64(usage.entries))
            }
        }
    }

    /// Whether `length` more bytes of `device`'s versions fit the quarantine's caps. Counted without overflow: the
    /// sizes come from a local file (A8), and a sum near `Int.max` must read as full, never trap (review finding
    /// Z39).
    private func fits(_ length: Int, in usage: QuarantineUsage, for device: UUID) -> Bool {
        let share = usage.devices[device] ?? QuarantineUsage.Share()
        let (total, totalOverflow) = usage.bytes.addingReportingOverflow(length)
        let (own, ownOverflow) = share.bytes.addingReportingOverflow(length)
        return usage.entries < configuration.maximumQuarantinedEntries
            && !totalOverflow && total <= configuration.maximumQuarantinedBytes
            && share.entries < configuration.maximumQuarantinedEntriesPerAuthor
            && !ownOverflow && own <= configuration.maximumQuarantinedBytesPerAuthor
    }

    /// Whether the quarantine has room again for a version of `device`'s that was not kept (Z38), of the largest size
    /// an entry can be: a replay for less would drop it again, at every sync.
    private func hasRoom(_ usage: QuarantineUsage, for device: UUID) -> Bool {
        fits(SyncPayload.maximumEntryEnvelopeLength + SyncPayload.maximumErasureLength, in: usage, for: device)
    }

    /// A row of this device's that a newer version of the app wrote (the app was put back to an older one) is what its
    /// place in the store says in everything but its schema version. A merger that cannot open it would take it for
    /// damage and put the remote version in its place, above it: the object waits for the update instead, and the row
    /// stays. Asked here, before any merger is given a stored row. A row that differs in anything else is damage, and
    /// the merger's to judge.
    private func checkNotLater(_ row: StoredRecord) throws {
        guard let schemas = configuration.schemaVersions[row.kind] else { return }
        do {
            try checkContext(of: SyncEntry(row), envelope: row.envelope, schemas: schemas)
        } catch let rejection as Rejection where rejection.reason.requiresNewerVersion {
            throw rejection
        } catch {}
    }

    private func resolve(_ erasure: Erasure, of record: StoredRecord) async throws -> ErasureDecision {
        try checkNotLater(record)
        do {
            // The stamp alone, not the version in question: the same for every device that knows the same erasures.
            return try await merger.resolveErasure(erasure.summary, of: record, above: erasure.stamp.version)
        } catch let error where Self.isFatal(error) {
            throw error
        } catch {
            throw Rejection(reason: .mergeFailed(record.recordID))
        }
    }

    /// Two erasures of one record as one: the later stamp, and everything either author had seen.
    private func join(_ known: Erasure?, _ other: Erasure, kind: EnvelopeKind) async throws -> Erasure {
        guard let known else { return other }
        guard known.summary != other.summary else {
            return Erasure(stamp: max(known.stamp, other.stamp), summary: known.summary)
        }
        do {
            return Erasure(
                stamp: max(known.stamp, other.stamp),
                summary: try await merger.joinErasureSummaries(known.summary, other.summary, kind: kind))
        } catch let error where Self.isFatal(error) {
            throw error
        } catch {
            // Undecidable: the one with the later stamp, as before either was joined. Nothing is erased on a guess.
            return known.stamp < other.stamp ? other : known
        }
    }

    private func validateKept(_ kept: StoredRecord, above version: UInt64, key: RecordKey) throws {
        guard kept.key == key, kept.vaultID == vaultID, kept.deviceID == deviceID, kept.version > version,
            kept.version <= configuration.maximumVersion
        else { throw Rejection(reason: .invalidMergeResult(key.recordID)) }
    }

    /// What this device had seen of a record it erased. A summary that cannot be made (the row does not open) is
    /// empty, which claims to have seen nothing: every other version of the record is then kept, never erased.
    private func summary(of record: StoredRecord) async throws -> [UInt8] {
        do {
            return try await merger.erasureSummary(of: record)
        } catch let error where Self.isFatal(error) {
            throw error
        } catch {
            return []
        }
    }

    private func vaultHighWater(_ state: SyncState) async throws -> UInt64 {
        var highest = state.known.values.map(\.version).max() ?? 0
        for kind in configuration.schemaVersions.keys {
            highest = max(highest, try await store.records(in: vaultID, kind: kind).map(\.version).max() ?? 0)
        }
        return highest
    }

    // MARK: - Publish

    private func push(
        state: inout SyncState, retired: Set<UUID>, deferringDeletions: Bool, report: inout SyncReport
    ) async throws {
        try await settlePendingDeletions(state: state)
        var entries: [RecordKey: SyncEntry] = [:]
        for kind in configuration.schemaVersions.keys {
            for row in try await store.records(in: vaultID, kind: kind) where row.deviceID == deviceID {
                if let published = state.published[row.key], published >= RecordStamp(row) { continue }
                entries[row.key] = SyncEntry(row)
            }
        }
        let pending = try await syncState.pendingDeletions(vaultID: vaultID)
        var obsolete: [RecordKey: RecordStamp] = [:]
        // A version written after the deletion (a trashed copy kept for an edit the deletion had not seen) follows
        // the deletion in a later segment, so every device applies them in that order.
        var later: [SyncEntry] = []
        for (key, deletion) in pending {
            if try await isPublished(deletion, key: key, state: state) {
                obsolete[key] = deletion.stamp
                continue
            }
            if deferringDeletions {
                // Neither the deletion nor a version written after it: that one must follow the deletion.
                entries.removeValue(forKey: key)
                report.deletionsDeferred += 1
                continue
            }
            if let row = entries.removeValue(forKey: key) { later.append(row) }
            entries[key] = .tombstone(key, stamp: deletion.stamp, erasure: try await summary(of: deletion.record))
        }
        // Another device collects its segments once every device acknowledges them and a snapshot covers them; tell
        // it when this device has merged further into that covered range than it last said.
        let needsAcknowledgement = state.merged.contains { author, merged in
            author != deviceID && !retired.contains(author)
                && min(merged, state.snapshotCoverage[author] ?? 0) > (state.publishedAcknowledgement[author] ?? 0)
        }
        guard !entries.isEmpty || !later.isEmpty || needsAcknowledgement else {
            try await syncState.removePendingDeletions(obsolete, vaultID: vaultID)
            return
        }

        var batches = chunks(entries.values.sorted(by: SyncPayload.entryOrder))
        if !later.isEmpty { batches += chunks(later.sorted(by: SyncPayload.entryOrder)) }
        if batches.count > 1, batches[0].isEmpty { batches.removeFirst() }
        let floor = witnessedFloor(state: state, retired: retired)
        for chunk in batches {
            // Above what a device of this account says it merged of this stream (`ownStreamWitnesses`), and never
            // saved there unless published: a claim that a later revocation discounts moves nothing for good.
            let sequence = max(state.nextSequence, floor)
            guard sequence <= configuration.maximumSequence else {
                // No reader lists a name beyond this: published there, these rows would be marked as sent and never
                // seen (review finding Z21). Nothing is written and nothing marked.
                report.ownStreamExhausted = true
                return
            }
            var vector = state.merged
            vector[deviceID] = sequence - 1
            let location = SyncObjectLocation.segment(vaultID: vaultID, author: deviceID, sequence: sequence)
            let payload = SyncPayload(
                kind: .segment, vaultID: vaultID, author: deviceID, number: sequence, vector: vector, entries: chunk)
            let envelope = try await keyring.seal(payload.encoded(), at: location)
            let signature = try await keyring.sign(envelope, at: location)
            do {
                try await transport.create(
                    location.name, contents: SignedObject(signature: signature, envelope: envelope).serialized())
            } catch SyncTransportError.objectExists {
                report.ownStreamConflict = sequence
                return
            }
            // Merged through this one only if it follows on from what was merged. Published above a witnessed claim,
            // the numbers between were used by this stream and are not here: gone from the store, or not listed yet
            // (a lagging listing, a store holding them back). Counted as merged, they would never be read once they
            // were listed again, and the edits they carry, made before a restore, would never come back to this
            // device (round 6's L1). Left unmerged, they are fetched and merged in sequence when they appear, and the
            // stream waits at the first missing one for as long as it is gone, publishing on all the same.
            if (state.merged[deviceID] ?? 0) == sequence - 1 {
                state.merged[deviceID] = sequence
            }
            state.nextSequence = sequence + 1
            state.lastPublishedSequence = sequence
            var published: [RecordKey: RecordStamp] = [:]
            for entry in chunk {
                state.known[entry.key] = max(state.known[entry.key] ?? entry.stamp, entry.stamp)
                state.published[entry.key] = max(state.published[entry.key] ?? entry.stamp, entry.stamp)
                if entry.isDeletion {
                    published[entry.key] = entry.stamp
                    state.erasures[entry.key] = try await join(
                        state.erasures[entry.key], Erasure(stamp: entry.stamp, summary: entry.erasure),
                        kind: entry.kind)
                }
            }
            state.publishedAcknowledgement = vector
            try await judge?.record(segment: location, signature: signature, envelope: envelope, entries: chunk)
            report.segmentsWritten += 1
            report.pushedEntries += chunk.count
            try await syncState.saveState(state)
            try await syncState.removePendingDeletions(published, vaultID: vaultID)
        }
        try await syncState.removePendingDeletions(obsolete, vaultID: vaultID)
    }

    /// The lowest number this device may publish at given what its own account's other devices say they merged of its
    /// stream (`SyncConfiguration.ownStreamWitnesses`): one above the furthest claim, or 1 for none.
    private func witnessedFloor(state: SyncState, retired: Set<UUID>) -> UInt64 {
        guard let witnesses = configuration.ownStreamWitnesses else { return 1 }
        let counts = { (author: UUID) in
            author != self.deviceID && witnesses.contains(author) && !retired.contains(author)
        }
        let covered = state.snapshots.filter { counts($0.key.author) }.values.map { $0[deviceID] ?? 0 }.max() ?? 0
        let acknowledged = state.acknowledgements.filter { counts($0.key) }.values.map { $0[deviceID] ?? 0 }.max() ?? 0
        let claim = max(covered, acknowledged)
        return claim >= configuration.maximumSequence ? configuration.maximumSequence + 1 : claim + 1
    }

    /// Whether a pending deletion is on the transport already: this device published a deletion of the record at or
    /// after its stamp, and the erasures it knows of hold everything this one had seen. Another device's erasure of
    /// the same record, however late its stamp, is not this one: its author may have seen less (W13). Nor is this
    /// device's own earlier erasure, when the person deletes a version that erasure had kept: a kept version keeps
    /// its own number, so the second deletion's stamp can be the lower of the two (W18). Both found by the vault
    /// simulation.
    private func isPublished(_ deletion: PendingDeletion, key: RecordKey, state: SyncState) async throws -> Bool {
        guard let published = state.published[key], published.deleted, published >= deletion.stamp,
            let known = state.erasures[key]
        else { return false }
        let joined = try await join(
            known, Erasure(stamp: deletion.stamp, summary: try await summary(of: deletion.record)), kind: key.kind)
        return joined.summary == known.summary
    }

    /// A row that came back while its deletion was being made — merged from another device between the session's
    /// read and its delete — is settled the way the deletion will settle it on every other device, so this device does
    /// not keep a record everyone else erases.
    private func settlePendingDeletions(state: SyncState) async throws {
        for (key, deletion) in try await syncState.pendingDeletions(vaultID: vaultID) {
            if try await isPublished(deletion, key: key, state: state) { continue }
            guard let row = try await store.record(key), row.vaultID == vaultID else { continue }
            let erasure = try await join(
                state.erasures[key], Erasure(stamp: deletion.stamp, summary: try await summary(of: deletion.record)),
                kind: key.kind)
            let decision: ErasureDecision
            do {
                decision = try await resolve(erasure, of: row)
            } catch let error where Self.isFatal(error) {
                throw error
            } catch {
                continue  // Undecidable: keep the row; nothing is erased on a guess.
            }
            switch decision {
            case .erase:
                try await store.commit(StoreChange(conditionalDeletions: [row]))
            case .keep:
                break
            case .replace(let kept):
                try validateKept(kept, above: max(row.version, deletion.stamp.version), key: key)
                try await store.commit(StoreChange(upserts: [kept], expectations: [key: .row(row)]))
            }
        }
    }

    /// Splits entries by count and size; always at least one chunk, so an acknowledgement-only segment can be written.
    private func chunks(_ entries: [SyncEntry]) -> [[SyncEntry]] {
        var result: [[SyncEntry]] = [[]]
        var size = 0
        for entry in entries {
            let entrySize = SyncPayload.minimumEntryLength + (entry.envelope?.count ?? entry.erasure.count)
            if !result[result.count - 1].isEmpty,
                result[result.count - 1].count >= configuration.maximumEntriesPerSegment
                    || size + entrySize > configuration.maximumSegmentPayloadLength
            {
                result.append([])
                size = 0
            }
            result[result.count - 1].append(entry)
            size += entrySize
        }
        return result
    }

    // MARK: - Snapshots and garbage collection

    /// A snapshot's coverage is what this device has merged, whatever else failed in the sync, so a rejected or
    /// missing object elsewhere never stops snapshots (or, through them, garbage collection).
    private func maintain(
        state: inout SyncState, listing: Listing, retired: Set<UUID>, handingOn: Bool, report: inout SyncReport
    ) async throws {
        let before = Set(state.snapshots.keys)
        try await writeSnapshotIfElected(state: &state, retired: retired, handingOn: handingOn, report: &report)
        // A snapshot written in this sync is not in the listing taken before it, and is remembered all the same: it
        // is on the transport, and forgetting it until the next sync re-read it left a window in which a store that
        // lost it showed no object of this device's missing (review finding SR27).
        let written = state.snapshots.filter { !before.contains($0.key) }
        try await collectGarbage(state: &state, listing: listing, retired: retired, report: &report)
        state.snapshots.merge(written) { kept, _ in kept }
    }

    /// Whether this device holds something merged from a revoked device that no snapshot by a trusted device is known
    /// to carry: segments past what such snapshots cover, or a snapshot the revoked device wrote. Every other device
    /// refuses that device's objects from now on, so this one must hand on what it merged in good faith, in a
    /// snapshot of its own; otherwise devices that had not merged it yet would never converge with this one, and an
    /// edit made on the lost device before it was revoked could exist here alone (PRD F7.7).
    private func holdsUnsharedRetiredContent(_ state: SyncState, retired: Set<UUID>) -> Bool {
        guard !retired.isEmpty else { return false }
        if state.snapshots.keys.contains(where: { retired.contains($0.author) }) { return true }
        let trusted = state.snapshots.filter { !retired.contains($0.key.author) }.values
        return retired.contains { device in
            let merged = state.merged[device] ?? 0
            return merged > (trusted.map { $0[device] ?? 0 }.max() ?? 0)
        }
    }

    private func writeSnapshotIfElected(
        state: inout SyncState, retired: Set<UUID>, handingOn: Bool, report: inout SyncReport
    ) async throws {
        // Owed for a revoked device's work, for a fork of this device's own stream (§7.5, "Conflict copies"), or
        // because the person asked for everything to be uploaded again after a reset (§7.10).
        let owed = holdsUnsharedRetiredContent(state, retired: retired) || state.handOnOwed || handingOn
        if !owed {
            let uncovered = state.merged.reduce(0) { total, element in
                total + Int(clamping: element.value &- min(element.value, state.snapshotCoverage[element.key] ?? 0))
            }
            guard uncovered >= max(configuration.snapshotThreshold, 2 * state.merged.count) else { return }
            // The lowest device ID among those that wrote since the last snapshot (§7.1); the others wait for it,
            // unless it has fallen so far behind (it may be offline for good) that any device steps in. A revoked
            // device is never waited for. Two snapshots at once are harmless: each has its own name.
            let active = state.merged.filter {
                !retired.contains($0.key) && $0.value > (state.snapshotCoverage[$0.key] ?? 0)
            }.keys
            guard
                active.min(by: { $0.precedes($1) }) == deviceID || uncovered >= 4 * configuration.snapshotThreshold
            else { return }
        }
        // A device holding entries it cannot read, carried by a device still trusted, writes no ordinary snapshot
        // (ADR 0009): its snapshot would cover their segments without carrying them, and once those segments were
        // collected, a device that reads the kind and has not merged them yet would never see them. Ordinary
        // snapshots come only from devices that read everything they merged, so whatever covers a segment carries
        // what it said; the others step in at four times the threshold. The one it owes for a revoked device's work
        // (§7.8) it still writes, covering only revoked devices' streams, which nobody collects or reads: it hands
        // that work on and makes nothing collectable.
        var vector = state.merged
        let holding = stash.authorsHoldingBackSnapshots(retired: retired)
        // The same holds for a version this device kept aside instead of merging (an implausible jump, a join that
        // does not fit in one record, a record ID another vault holds): its segment counts as merged, so an ordinary
        // snapshot would cover it without carrying it, and once the segment was collected a device joining later
        // would never be shown that version (review finding Z26). While the quarantine holds a version written by a
        // device still trusted, this device writes only the snapshot it owes.
        var usage: QuarantineUsage
        if let known = quarantineUsage {
            usage = known
        } else {
            usage = try await syncState.quarantineUsage(vaultID: vaultID)
        }
        quarantineUsage = usage
        // A version that was to be kept and found no room (Z38) is as uncarried as one kept.
        let keptAside =
            usage.devices.keys.contains { !retired.contains($0) }
            || state.quarantineDropped.contains { !retired.contains($0) }
        if !holding.isEmpty || !stash.crowdedOut.isEmpty || stashIncomplete || keptAside {
            guard owed else {
                report.snapshotWithheld = true
                report.snapshotWithheldBy = holding
                report.snapshotWithheldForQuarantine = keptAside
                return
            }
            vector = state.merged.filter { retired.contains($0.key) }
            if handingOn {
                // After a reset the segments are gone whatever this snapshot covers, and a reader must be able to
                // pass the gap in this device's own stream, whose segments carried nothing it could not read. No
                // other trusted device's stream is covered: a kept entry names the device whose object carried it,
                // which for a snapshot is not the device whose segment did, so the stash cannot say which streams
                // carried none. A reader waits at those streams until their own devices, which read the kind and
                // hold it as rows, upload again (§7.10).
                vector = state.merged.filter { retired.contains($0.key) || $0.key == deviceID }
                report.snapshotWithheldBy = holding
            }
        }

        var entries: [SyncEntry] = []
        var present: Set<RecordKey> = []
        for kind in configuration.schemaVersions.keys {
            for row in try await store.records(in: vaultID, kind: kind) {
                entries.append(SyncEntry(row))
                present.insert(row.key)
            }
        }
        for (key, erasure) in state.erasures where !present.contains(key) {
            entries.append(.tombstone(key, stamp: erasure.stamp, erasure: erasure.summary))
        }
        // Never a name this device has used for a snapshot, whatever kind of snapshot this is: after a reset the store
        // no longer refuses a second create of it, and a device that merged the earlier snapshot under that name would
        // not read this one (SR4 for the hand-on; review finding R15 for one owed for a revoked device or a fork).
        var lamport = max(entries.map(\.version).max() ?? 0, 1)
        let used = state.snapshots.keys.filter { $0.author == deviceID }.map(\.number)
        let highest = max(state.highestOwnSnapshot, used.max() ?? 0, state.handedOn?.snapshot.number ?? 0)
        if highest > 0 { lamport = max(lamport, min(highest, configuration.maximumVersion) + 1) }
        // A snapshot this device owes must be written even if it already wrote one at this Lamport time (nothing
        // newer has been stored since): the next free number is as good a name.
        for _ in 0..<(owed ? 16 : 1) {
            guard lamport <= configuration.maximumVersion else { return }
            let location = SyncObjectLocation.snapshot(vaultID: vaultID, author: deviceID, lamport: lamport)
            let payload = SyncPayload(
                kind: .snapshot, vaultID: vaultID, author: deviceID, number: lamport, vector: vector, entries: entries
            ).encoded()
            guard payload.count < Envelope.maximumLength - 4096 else {
                if handingOn { report.reuploadRefused = .tooLarge }
                return
            }
            let envelope = try await keyring.seal(payload, at: location)
            let signature = try await keyring.sign(envelope, at: location)
            do {
                try await transport.create(
                    location.name, contents: SignedObject(signature: signature, envelope: envelope).serialized())
            } catch SyncTransportError.objectExists {
                lamport += 1
                continue
            }
            state.snapshots[location] = vector
            state.highestOwnSnapshot = max(state.highestOwnSnapshot, lamport)
            state.snapshotCoverage.merge(vector, uniquingKeysWith: max)
            // Handed on: what this device merged from revoked devices is now in a snapshot of its own.
            state.snapshots = state.snapshots.filter { !retired.contains($0.key.author) }
            state.handOnOwed = false
            // Its own segments up to what this snapshot covers need not be listed any more, but for the newest, which
            // is kept, unless this is the hand-on after a reset, which stands for every segment it published (SR19).
            let newest = state.lastPublishedSequence
            state.ownUnlistedThrough = max(
                state.ownUnlistedThrough ?? 0,
                min(vector[deviceID] ?? 0, handingOn ? newest : newest > 0 ? newest - 1 : 0))
            if handingOn {
                // It holds everything this device had merged, whatever it could claim to cover.
                state.handedOn = HandedOn(snapshot: location, holding: state.merged)
                state.storeResetSuspected = false
                // Everything the device holds is in a snapshot now, so `merged` stands for it (V52).
                state.startedOverByMove = false
                report.storeLacksObjects = false
            }
            report.snapshotsWritten += 1
            return
        }
    }

    /// Deletes this device's own segments that every other known device has acknowledged merging and that some
    /// listed snapshot covers (so a device joining later gets their effects from it), always keeping the newest, so the
    /// stream's position and acknowledgement stay visible. Also deletes this device's own snapshots that another listed
    /// snapshot covers entirely. A device joining merges every listed snapshot, so it never depends on which one is
    /// "newest".
    private func collectGarbage(
        state: inout SyncState, listing: Listing, retired: Set<UUID>, report: inout SyncReport
    ) async throws {
        let listed = Set(listing.snapshots)
        // A revoked device's snapshots are not listed (they are not read); what this device merged from one is
        // remembered until it has written the snapshot that hands it on.
        state.snapshots = state.snapshots.filter { listed.contains($0.key) || retired.contains($0.key.author) }
        // A fork of this device's own stream is not collected (its copies go with the object) before the snapshot
        // that hands both copies on is on the transport.
        guard !state.handOnOwed else {
            report.handOnOwed = true
            return
        }
        let covered = listed.reduce(UInt64(0)) { highest, location in
            max(highest, state.snapshots[location]?[deviceID] ?? 0)
        }
        // A revoked device's acknowledgement never comes, and is not waited for (review finding Y6).
        let others = state.merged.keys.filter { $0 != deviceID && !retired.contains($0) }
        let acknowledged = others.map { state.acknowledgements[$0]?[deviceID] ?? 0 }.min() ?? covered
        let limit = min(covered, acknowledged)
        // Lowest first: while any segment of this stream is listed, none above it has been collected, which is what
        // lets a device whose state is older than its stream publish without reusing a number (`Listing.ownAnchored`,
        // review finding Z31). A failed delete stops the loop, so a gap can never open below a listed segment; and so
        // does a number missing from the listing (a provider's listing that left it out, or a store withholding it):
        // deleting past it would leave it listed with higher numbers gone (review finding Z135). The newest kept is
        // this device's own genuine head (what it published, or what verified as its own) or the highest listed number
        // below it, never a listed name above it: anyone who can create a file can list one far ahead, and keeping
        // that in place of the head deleted the anchor.
        // The run starts above what this device has collected already (review finding Z149): a name planted below it,
        // in the range already collected, was otherwise the run's start, deleted alone at each pass, and the gap above
        // it stopped the run there for as long as the name was planted again.
        // A name of its own under which the store holds copies this device has not examined in full is never
        // collected: deleting it removes every copy (`SyncTransport.delete`), and one it has not read may be a fork
        // that no other device has read either (review finding R11). It stops the run as a refused delete does.
        let examined = state.examinedCopies
        let unexamined = { (location: SyncObjectLocation) in
            listing.copies[location].map { examined[location] != $0 } ?? false
        }
        let own = (listing.segments[deviceID] ?? []).filter { $0 > state.collectedThrough }.sorted()
        let newest = min(own.last ?? 0, max(state.lastPublishedSequence, listing.ownVerified))
        var expected = own.first
        for sequence in own {
            guard sequence == expected, sequence <= limit, sequence < newest else { break }
            let location = SyncObjectLocation.segment(vaultID: vaultID, author: deviceID, sequence: sequence)
            guard !unexamined(location), try await collect(location.name, report: &report) else { break }
            report.collected += 1
            state.collectedThrough = max(state.collectedThrough, sequence)
            expected = sequence + 1
        }
        for (location, written) in state.snapshots where location.author == deviceID && !unexamined(location) {
            // The snapshot that handed everything on after a reset stands for all it holds (§7.10), so only a
            // snapshot covering that much supersedes it.
            var coverage = written
            if let handedOn = state.handedOn, handedOn.snapshot == location {
                coverage.merge(handedOn.holding, uniquingKeysWith: max)
            }
            let superseded = state.snapshots.contains { other, otherCoverage in
                other != location && !retired.contains(other.author) && Self.covers(otherCoverage, coverage)
                    && (!Self.covers(coverage, otherCoverage) || Self.snapshotOrder(location, other))
            }
            guard superseded, try await collect(location.name, report: &report) else { continue }
            state.snapshots[location] = nil
            if state.handedOn?.snapshot == location { state.handedOn = nil }
            report.collected += 1
        }
    }

    /// Deletes one object of this device's own; `false` if the transport refused that object alone (its conflict
    /// versions could not be removed, say), which is reported and tried again at a later collection rather than
    /// failing the sync (review finding SR23). An error that stops the sync still does.
    private func collect(_ name: String, report: inout SyncReport) async throws -> Bool {
        do {
            try await transport.delete(name)
            return true
        } catch let error as SyncTransportError where !error.stopsSync {
            report.rejected.append(SyncRejection(name: name, reason: Self.reason(error)))
            return false
        }
    }

    // MARK: - Helpers

    struct Rejection: Error {
        let reason: SyncRejectionReason
    }

    /// A version the judge did not admit.
    struct HeldAside: Error {}

    /// An entry whose record ID a record of another vault holds on this device.
    struct RecordElsewhere: Error {}

    /// Errors that stop the sync rather than reject one object: the vault locked, the transport went away, or the
    /// local store failed.
    static func isFatal(_ error: any Error) -> Bool {
        switch error {
        case SyncKeyringError.locked: return true
        case let error as SyncTransportError: return error.stopsSync
        case is any StorageFailure: return true
        default: return false
        }
    }

    /// Whether an object was refused only because this version cannot read it yet
    /// (`SyncRejectionReason.requiresNewerVersion`).
    static func requiresNewerVersion(_ error: any Error) -> Bool {
        reason(error).requiresNewerVersion
    }

    static func reason(_ error: any Error) -> SyncRejectionReason {
        switch error {
        case let rejection as Rejection: return rejection.reason
        case let error as SyncFormatError: return .format(error)
        case let error as EnvelopeError: return .envelope(error)
        case let error as SyncKeyringError: return .keyring(error)
        case let error as SyncTransportError: return .transport(error)
        default: return .other(String(describing: type(of: error)))
        }
    }

    /// Whether `vector` has merged at least everything `coverage` names (optionally ignoring one stream: a device
    /// has always merged its own).
    static func covers(_ vector: [UUID: UInt64], _ coverage: [UUID: UInt64], excluding: UUID? = nil) -> Bool {
        coverage.allSatisfy { $0.key == excluding || (vector[$0.key] ?? 0) >= $0.value }
    }

    static func snapshotOrder(_ a: SyncObjectLocation, _ b: SyncObjectLocation) -> Bool {
        if a.number != b.number { return a.number < b.number }
        return a.author.precedes(b.author)
    }
}
