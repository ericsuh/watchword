import Foundation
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
    /// The token of each own band as last written or read, which the next conditional `put` names.
    public var ownTokens: [Int: BandChangeToken] = [:]
    /// Own bands an own write changed since they were last uploaded: written at the next publish.
    public var dirtyBands: Set<Int> = []
    /// For each record, the stamp of the live version this device's bands last carried. A row this device wrote at
    /// another stamp is an own write not yet published.
    public var published: [RecordKey: RecordStamp] = [:]
    /// Rows this engine stored as a merge result written by this device: no reason to write a band (ADR 0011,
    /// "Writing (lazy)": anyone can compute the same join).
    public var mergeWritten: [RecordKey: RecordStamp] = [:]
    /// The join of every erasure of each record this device knows: part of the joined state.
    public var erasures: [RecordKey: Erasure] = [:]
    /// For every band name, the token it had when this device last accepted it, or ignored it whole as failing its
    /// checks: it is fetched again only when the token moves.
    public var accepted: [String: BandChangeToken] = [:]
    /// The highest verifying counter accepted for each band.
    public var highWater: [BandKey: UInt64] = [:]
    /// The least counter each band must have, from the counters tables of later bands of its device: a band served
    /// below it is frozen (ADR 0011, "Withholding").
    public var floors: [BandKey: UInt64] = [:]
    /// Bands whose accepted versions held at least one record: what a hand-on or a clean-up has to carry on. An empty
    /// band of a retired device brought nothing, so it costs no rewrite.
    public var carrying: Set<BandKey> = []
    /// Retired devices whose retirement record this device acted on: their bands are junk from then on.
    public var cleanedUp: Set<UUID> = []
    /// Retired devices whose joined content this device has handed on by rewriting its own bands (ADR 0011,
    /// decision 3, "The hand-on").
    public var handedOn: Set<UUID> = []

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
