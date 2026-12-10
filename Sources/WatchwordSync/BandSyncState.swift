import Foundation
import WatchwordEnvelope
import WatchwordStore

/// One band of one device: what a reader keeps a high-water mark for (docs/adr/0011-state-based-sync.md, "Reading").
public struct BandKey: Hashable, Sendable {
    public var device: UUID
    public var index: Int

    public init(device: UUID, index: Int) {
        self.device = device
        self.index = index
    }
}

/// One version of a record as this device sealed it: its stamp and its sealing (review finding 12). A stamp alone does
/// not name a version: after a rollback of the record store (A8, or a database restored without its band state) the
/// next edit can be given a `(version, device)` already published, and would read as published, never to be written.
/// The sealing is the envelope's header up to and including its nonce (magic, version, kind, key ID, nonce), unique
/// to each sealing under a key (`NonceLedger`), so two versions under one stamp differ in it. Phase 2 may keep a
/// SHA-256 of the envelope instead, through the keyring.
public struct RecordSeal: Hashable, Sendable {
    public static let sealingLength = 4 + 2 + 1 + 16 + EnvelopeHeader.nonceLength

    public var stamp: RecordStamp
    public var sealing: [UInt8]

    public init(_ row: StoredRecord) {
        stamp = RecordStamp(row)
        sealing = Array(row.envelope.prefix(Self.sealingLength))
    }
}

/// A permanent deletion this device recorded before committing it (review finding 11, Z28's order): the version of the
/// row it deletes, and the erasure the record had before, to put back if the deletion does not happen.
public struct PendingErasure: Hashable, Sendable {
    public var rowVersion: UInt64
    public var previous: Erasure?

    public init(rowVersion: UInt64, previous: Erasure?) {
        self.rowVersion = rowVersion
        self.previous = previous
    }
}

/// A record a band carried that this device refused alone, with the device whose band carried it.
public struct QuarantinedRecord: Hashable, Sendable {
    public var record: BandRecord
    public var carriedBy: UUID

    public init(record: BandRecord, carriedBy: UUID) {
        self.record = record
        self.carriedBy = carriedBy
    }
}

/// Where a passed-over record is kept: its record, its kind's raw value, and the device whose band carried it.
public struct StashKey: Hashable, Sendable {
    public var recordID: UUID
    public var rawKind: UInt8
    public var carriedBy: UUID

    public init(recordID: UUID, rawKind: UInt8, carriedBy: UUID) {
        self.recordID = recordID
        self.rawKind = rawKind
        self.carriedBy = carriedBy
    }

    /// Where a version of `record` that `carrier`'s band held is kept.
    public init(_ record: BandRecord, carriedBy carrier: UUID) {
        self.init(recordID: record.key.recordID, rawKind: record.key.kind.rawValue, carriedBy: carrier)
    }
}

/// What one carrier's bands held, unread, of one record of a kind this device does not carry (review finding NEW-6):
/// every entry its latest band held for the record and kind (one, unless it carried on versions it could not join
/// either), and the counter of that band. A later band of the carrier replaces them, since it contains the earlier
/// (P3: a writer joins its own band before writing it), except, in this device's own slot, the entries it keeps as
/// versions it could not join (`unjoined`, review finding K6-1), which no copy replaces; copies of one counter add to
/// them; an earlier band changes nothing. No rule here chooses between two entries: a device that cannot read them
/// cannot tell which holds the other.
public struct StashedEntries: Hashable, Sendable {
    public var counter: UInt64
    public var records: Set<OpaqueBandRecord>
    /// The entries of `records` whose version this device has opened (`BandRecordMerger.admit` succeeded on their
    /// bytes here): of a kind it carries, only these, and entries with no live version, go into its own bands, since
    /// only a version this device opened is written under its signature (decision 7; review finding R10-1). Marked when
    /// a join admits an entry (`BandSyncEngine.park`, `joinStashedVersions`), and lost with an entry. A mark lost (A8)
    /// holds an entry back until the next pull opens it again: it fails closed.
    public var opened: Set<OpaqueBandRecord>
    /// The entries of `records` this device keeps for its own band as versions of a kind it carries that it could not
    /// join (review finding K6-1): parked (`BandSyncEngine.park`), stashed unopened (`stashUnopened`), or found in an
    /// own slot by a build that carries the kind, which marks every such entry when it loads the state, before any
    /// write (`settleMarks`, review finding R16-1). The stash is their copy of record: the band may lack them because
    /// this device left them out (held unopened, or past the room), so a later copy of the band that lacks them says
    /// nothing about them, and `keep` never replaces them, even once a build that no longer carries the kind reads the
    /// band whole (a downgrade). They leave only by the invariant's exits (`unstash`: a join), or for a refusal of
    /// their bytes alone once the quarantine holds them, which takes the mark with the entry in the run that refuses it
    /// (review findings R17-3 and R18-1); a refusal that may be the reader's (a version that does not open here, a
    /// later schema) leaves them where they are. Always a subset of `records` (review findings R16-2 and R16-3): the
    /// load drops a mark on an entry the slot lacks, so a mark keeps an entry and never adds one. Only an own slot has
    /// them, or the slot of a device ID this state was loaded under before (`BandSyncState.formerDevices`: this
    /// installation's own before a restore, review finding R18-2): the load drops any on another carrier's slot, where
    /// a planted one would keep its entry against that carrier's later bands (review finding R17-4). A build that does
    /// not carry the kind hands them on unread, as every entry of such a kind (departure 9), and an upgrade joins those
    /// that open (the rest stay, review finding R13-5). Phase 2 persists them in the signed band state's first released
    /// format (ADR 0011, "Phase 2 needs").
    public var unjoined: Set<OpaqueBandRecord>

    public init(
        counter: UInt64, records: Set<OpaqueBandRecord>, opened: Set<OpaqueBandRecord> = [],
        unjoined: Set<OpaqueBandRecord> = []
    ) {
        self.counter = counter
        self.records = records
        self.opened = opened
        self.unjoined = unjoined
    }
}

/// How much of the stash one carrier's entries take: what its share is measured in
/// (review findings R5-3, R5-5, Info E).
public struct StashShare: Hashable, Sendable {
    public var entries = 0
    public var bytes = 0

    public init(entries: Int = 0, bytes: Int = 0) {
        self.entries = entries
        self.bytes = bytes
    }

    /// What `kept` takes: its entries, and each entry's bytes with its record ID and kind.
    public init(_ kept: StashedEntries?) {
        entries = kept?.records.count ?? 0
        bytes = kept?.records.reduce(0) { $0 + $1.storedLength } ?? 0
    }
}

/// Counts every element and slot a stash is asked for, while a test counts (`BandStashMeter.counting`): what the cost
/// test reads to show that keeping one band's entries costs the same whatever else the stash holds (review finding
/// R5-3), counted rather than timed. Each visit is yielded to a stream the test drains afterwards, so nothing here is
/// shared and mutable. Internal, for `@testable` tests only, and compiled out of a release build, so production code
/// neither offers it nor reads a task-local on every stash access (review Info H); in a debug build outside a count the
/// task-local is nil and a visit costs its read.
enum BandStashMeter {
    @TaskLocal static var current: AsyncStream<Int>.Continuation?

    @inline(__always)
    static func note(_ n: Int = 1) {
        #if DEBUG
            current?.yield(n)
        #endif
    }

    /// Runs `body`, and returns its result with the number of slots and elements of any stash visited meanwhile (none
    /// in a release build).
    static func counting<Result>(_ body: () async throws -> Result) async rethrows -> (Result, operations: Int) {
        let (visits, continuation) = AsyncStream<Int>.makeStream(bufferingPolicy: .unbounded)
        let result = try await $current.withValue(continuation) { try await body() }
        continuation.finish()
        var operations = 0
        for await n in visits { operations += n }
        return (result, operations)
    }
}

/// A band its carrier's share of the stash had no room for (`BandSyncReport.stashFull`), read whole otherwise (review
/// finding R7-3): the token read, and the room the share had left once the band's entries were kept, in entries and
/// bytes below the share's bounds. Reading it again with the same token and no more room would refuse the same
/// entries, so it is fetched again only once its token moves, the reader's refusal epoch does, or its carrier's share
/// has more room in either measure than this.
public struct StashFullHold: Hashable, Sendable {
    public var token: BandChangeToken
    public var room: StashShare

    public init(token: BandChangeToken, room: StashShare) {
        self.token = token
        self.room = room
    }
}

/// An own band whose last write left part of what it keeps beyond the store's records out
/// (`BandSyncState.handOnWaiting`): what the fit is made from now, and how many slots, whole and in order, the band
/// holds (review finding R7-4).
public struct BandWaiting: Hashable, Sendable {
    public var inputs: BandFitInputs
    public var handedOn: Int

    public init(inputs: BandFitInputs, handedOn: Int) {
        self.inputs = inputs
        self.handedOn = handedOn
    }
}

/// What an own band's fit is made from (ADR 0011, the invariant; review finding R6-2): the limit, the length of the
/// store's records' entries, and each slot of what the band keeps beyond them, in the order the fit takes them, with
/// its entries' count and length. The fit is a function of these alone, so a band whose last write left something out
/// needs writing again only once they change.
public struct BandFitInputs: Hashable, Sendable {
    public var limit: Int
    public var storeLength: Int
    public var slots: [Slot]

    public struct Slot: Hashable, Sendable {
        public var recordID: UUID
        public var rawKind: UInt8
        public var entries: Int
        public var length: Int

        public init(recordID: UUID, rawKind: UInt8, entries: Int, length: Int) {
            self.recordID = recordID
            self.rawKind = rawKind
            self.entries = entries
            self.length = length
        }
    }

    public init(limit: Int, storeLength: Int, slots: [Slot]) {
        self.limit = limit
        self.storeLength = storeLength
        self.slots = slots
    }
}

/// The stash (`BandSyncState.stash`): every carrier's entries by slot, with each carrier's share kept up to date at
/// every change, so that checking a carrier's share costs one lookup whatever the stash holds (review finding R5-3,
/// where `keep` used to filter the whole stash for every record of a band read). Reads like a dictionary.
public struct BandStash: Hashable, Sendable, Sequence {
    public typealias Element = (key: StashKey, value: StashedEntries)

    private var slots: [StashKey: StashedEntries] = [:]
    /// What each carrier's entries take now, changed with every slot.
    public private(set) var shares: [UUID: StashShare] = [:]

    public init() {}

    public subscript(key: StashKey) -> StashedEntries? {
        get {
            BandStashMeter.note()
            return slots[key]
        }
        set {
            BandStashMeter.note()
            let (before, after) = (StashShare(slots[key]), StashShare(newValue))
            slots[key] = newValue
            var share = shares[key.carriedBy] ?? StashShare()
            share.entries += after.entries - before.entries
            share.bytes += after.bytes - before.bytes
            shares[key.carriedBy] = share.entries == 0 ? nil : share
        }
    }

    /// What `carrier`'s entries take now.
    public func share(of carrier: UUID) -> StashShare {
        BandStashMeter.note()
        return shares[carrier] ?? StashShare()
    }

    public var isEmpty: Bool { slots.isEmpty }
    public var count: Int { slots.count }

    public var keys: [StashKey] {
        BandStashMeter.note(slots.count)
        return Array(slots.keys)
    }

    public var values: [StashedEntries] {
        BandStashMeter.note(slots.count)
        return Array(slots.values)
    }

    public func makeIterator() -> AnyIterator<Element> {
        var base = slots.makeIterator()
        return AnyIterator {
            guard let next = base.next() else { return nil }
            BandStashMeter.note()
            return (key: next.key, value: next.value)
        }
    }
}

/// What the band engine keeps between syncs for one vault (docs/adr/0011-state-based-sync.md, "Retired bands",
/// "Rollback", "Withholding"). Prototype phase 1: kept in memory (`InMemoryBandStateStore`); phase 2 persists it,
/// signed, as the log's state is (`SyncState.authenticator`), and moves `counter` to a `ThisDeviceOnly` Keychain
/// reservation taken in blocks, out of a rolled-back file's reach.
///
/// Nothing here is a reason to trust a band: every band is checked whole whenever it is fetched. What is here decides
/// what to fetch (tokens), what to report (high-water marks and floors), and what to write (the dirty bands and the
/// stamps behind them). A rollback of it costs downloads and reports, and is harmless in a join, except `erasures`,
/// which are part of the joined state, as `SyncState.erasures` is today.
public struct BandSyncState: Sendable, Hashable {
    public var vaultID: UUID
    public var bandCount: Int
    /// The last counter this device used for a band of this vault; one number across all its bands, only ever going
    /// up, saved before the band that uses it is uploaded (ADR 0011, "The counter is per device, per vault").
    public var counter: UInt64 = 0
    /// Whether this device has written all its bands once (ADR 0011, "Every band once at enrolment").
    public var enrolled = false
    /// The counter of each of this device's own bands as last confirmed uploaded; 0 where none was.
    public var ownCounters: [UInt64]
    /// The token of each own band as last written, or as last read whole and joined (neither deferred nor held past the
    /// share of unopened versions), and none after a conditional write lost. A record of what this device last saw of
    /// its own bands, which nothing in the engine reads: a conditional `put` names the token of the read just made
    /// (review finding R15-3). Kept for tests, as evidence that a sync wrote nothing: a stop, in a pull or a publish,
    /// is reported before a read is recorded here or a band written, so it leaves this as it was
    /// (`BandKeyringStopTests.stopWhilePublishing`).
    public var ownTokens: [Int: BandChangeToken] = [:]
    /// Own bands an own write changed since they were last uploaded: written at the next publish.
    public var dirtyBands: Set<Int> = []
    /// For each record, the live version this device's bands last carried, by stamp and sealing. A row this device
    /// wrote that is not this one is an own write not yet published.
    public var published: [RecordKey: RecordSeal] = [:]
    /// Rows this engine stored as a merge result written by this device: no reason to write a band (ADR 0011,
    /// "Writing (lazy)": anyone can compute the same join).
    public var mergeWritten: [RecordKey: RecordSeal] = [:]
    /// The join of every erasure of each record this device knows: part of the joined state.
    public var erasures: [RecordKey: Erasure] = [:]
    /// This device's own deletions recorded in `erasures` and not yet known to be committed: applied again, if the row
    /// is still the one read, whenever the state is loaded (review finding 11).
    public var pendingErasures: [RecordKey: PendingErasure] = [:]
    /// For every band name, the token it had when this device last accepted it: it is fetched
    /// again only when the token moves.
    public var accepted: [String: BandChangeToken] = [:]
    /// For every name refused, or held, for a reason that stands until the token or the reader's registry, keys or
    /// format change (a bad signature by a known author, an author the registry does not list, a failed AEAD, a
    /// malformed payload), the token it had: it is fetched again when
    /// the token moves, or when `refusalEpoch` does (review findings 2, 14 and N4). A refusal that is the reader's (a
    /// merge that failed, a version out of reach, the vault locked) is never here: such a name is fetched again at the
    /// next sync.
    public var refused: [String: BandChangeToken] = [:]
    /// What the names in `refused` were checked against: the keyring's verification epoch, every value of the formats
    /// and settings a refusal is checked against (`BandRefusalInputs`: format versions, caps, U5's ceiling, kinds) and
    /// the merger's admission (review finding R20-1; merge gate r3 on PR #24). A refusal for the bytes depends on
    /// nothing else but the band count, fixed for the state, and the formats' grammar, which moves only with their
    /// versions. When it changes, `refused` is emptied.
    public var refusalEpoch: [UInt8] = []
    /// The highest verifying counter accepted for each band.
    public var highWater: [BandKey: UInt64] = [:]
    /// The least counter each band must have, from the counters tables of later bands of its device: a band served
    /// below it is frozen (ADR 0011, "Withholding").
    public var floors: [BandKey: UInt64] = [:]
    /// Bands whose accepted versions held at least one record: what a hand-on has to carry on. An empty
    /// band of a retired device brought nothing, so it costs no rewrite.
    public var carrying: Set<BandKey> = []
    /// Records refused alone, kept aside with the device whose band carried them (review finding 3, U5): never stored,
    /// never merged from, never written into a band; only the person may discard one (PRD F7.7). One joined later from
    /// the same band bytes leaves. Phase 2 persists and signs it as the log's quarantine is.
    public var quarantine: Set<QuarantinedRecord> = []
    /// Records of an ignorable kind this device does not carry, passed over unread and kept byte for byte with the
    /// device whose band carried them (review finding N5), as the log engine's `SyncStash` keeps them: every entry the
    /// carrier's latest band held for the record and kind (`StashedEntries`). What this device's own bands, and the
    /// bands of a device retired here, carried is written on in this device's own bands, every entry of every such
    /// carrier side by side (`BandSyncEngine.opaqueContents`), so that a hand-on loses none of it and displaces nothing
    /// (review finding NEW-6). Never stored, merged or opened while the kind is not carried; once a version carries
    /// it, each entry is joined through the path a band's record takes and leaves (review finding NEW-2). Phase 2
    /// persists and signs it as the log's stash is.
    public var stash = BandStash()
    /// Retired devices whose joined content this device has handed on by rewriting its own bands (ADR 0011,
    /// decision 3, "The hand-on").
    public var handedOn: Set<UUID> = []
    /// Own bands whose last write left part of what they keep beyond the store's records out (`handOnDeferred`), with
    /// what that write's fit was made from and how many slots it took: a publish writes such a band again once its fit
    /// could differ (review finding R6-2), and where only the store's records changed, once more slots would fit than
    /// it took (review finding R7-4).
    public var handOnWaiting: [Int: BandWaiting] = [:]
    /// Bands of another device whose entries its share of the stash had no room for, by name: not fetched again while
    /// their token, the refusal epoch and their carrier's room stay as they were (review finding R7-3).
    public var stashFullHeld: [String: StashFullHold] = [:]
    /// Own writes a committed join read whose band could not be placed then (the vault locked, or no current key): the
    /// next publish's scan places each and marks its band dirty, then empties this (review finding R10-3). Only those
    /// bands are written for them, where every band used to be.
    public var unplacedOwnWrites: Set<RecordKey> = []
    /// The device whose engine last loaded this state (`BandSyncEngine.loadSettledState`), or none before one did.
    public var device: UUID?
    /// The device IDs this state was loaded under before `device` (review finding R18-2): a restore onto other hardware
    /// registers a new ID and starts from the backup's state (ADR 0011, decision 2), so the earlier ID's slots of the
    /// stash are this installation's own, whose marks (`StashedEntries.unjoined`) keep the versions it could not join,
    /// and whose entries leave only as an own slot's do (review finding R19-1). In phase 1 A8 can name one (the state
    /// is unsigned), which pins no more than planting entries in an own slot does. Phase 2 records an ID here only
    /// where the verified device-migration record (`AccountRecord.migration`, `SignatureDomain.deviceMigration`) or the
    /// restored chain (`SharingStateKey.restoredChain`) names it, never from a state row's `device` alone: a sibling
    /// device's genuine row verifies under the session's signature too (review finding R19-3).
    public var formerDevices: Set<UUID> = []

    public init(vaultID: UUID, bandCount: Int) {
        self.vaultID = vaultID
        self.bandCount = bandCount
        ownCounters = Array(repeating: 0, count: bandCount)
    }
}

/// Where the band engine keeps its state (ADR 0011, "Prototype plan": "its local state (high-water marks, change
/// tokens) and store port with an in-memory store"). Phase 2 adds a persistent, signed implementation.
public protocol BandStateStore: Sendable {
    func loadBandState(vaultID: UUID) async throws -> BandSyncState?
    func saveBandState(_ state: BandSyncState) async throws
}

public actor InMemoryBandStateStore: BandStateStore {
    private var states: [UUID: BandSyncState] = [:]

    public init() {}

    public func loadBandState(vaultID: UUID) -> BandSyncState? {
        states[vaultID]
    }

    public func saveBandState(_ state: BandSyncState) {
        states[state.vaultID] = state
    }

    /// Replaces or removes the stored state without checks: a restored backup or a damaged file (A8).
    public func tamper(vaultID: UUID, _ state: BandSyncState?) {
        states[vaultID] = state
    }
}
