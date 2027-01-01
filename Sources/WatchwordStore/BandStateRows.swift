import Foundation

/// Which saved state of the band engine a row belongs to (ADR 0011): one of a vault's sets of files.
public struct BandStateSet: Sendable, Hashable {
    public var vaultID: UUID
    /// The set, by the engine's number for it. The store gives it no meaning.
    public var set: UInt8

    public init(vaultID: UUID, set: UInt8) {
        self.vaultID = vaultID
        self.set = set
    }
}

/// One part of a saved state. The store reads nothing in it: the engine signs the first part, and that names the others
/// by digest.
public struct BandStateRow: Sendable, Hashable {
    public var set: BandStateSet
    /// The state is saved around every upload and is small; what is kept aside is large and seldom changes. So they are
    /// separate parts, and what is kept aside can take more than one if it outgrows what one row may hold.
    public var part: UInt32
    public var bytes: [UInt8]

    public init(set: BandStateSet, part: UInt32, bytes: [UInt8]) {
        self.set = set
        self.part = part
        self.bytes = bytes
    }
}

/// What a commit does to the saved states.
public struct BandStateChange: Sendable, Hashable {
    /// Every part of these goes, before `rows` are put.
    public var removals: [BandStateSet]
    /// Each in place of the one stored under its set and part, a later one in place of an earlier. Parts that are not
    /// named stay.
    public var rows: [BandStateRow]

    public init(removals: [BandStateSet] = [], rows: [BandStateRow] = []) {
        self.removals = removals
        self.rows = rows
    }
}

/// What the band engine keeps beside the records, in the record store's own storage (docs/02-architecture.md §6.1): its
/// saved states, and the journal of deletions it has still to send.
///
/// A port of its own, so that whoever holds a `RecordStore` knows nothing of bands; but never another storage than the
/// records': a saved state says what the rows beside it were, and the two must go back together when a backup is
/// restored. An implementation is therefore a `RecordStore` too, and `commit(_:saving:)` is its `commit(_:)` with the
/// states in the same atomic step. A save alone is a change that names only `expectedDeviceID`.
///
/// Held to one contract (`BandStateRowsContract`). Nothing in production calls it until the session changes to the band
/// engine (ADR 0011, change 5).
public protocol BandStateRows: RecordStore {
    /// The parts saved for `set`, by number; empty where none is.
    func bandState(_ set: BandStateSet) async throws -> [UInt32: [UInt8]]
    /// The journal rows of `vaultID`, in the order of record, kind, version and device. Written by
    /// `StoreChange.journal`.
    func deletionJournal(in vaultID: UUID) async throws -> [DeletionJournalRow]
    /// Applies `change` as `commit(_:)` does and `state` with it: both, or neither.
    func commit(_ change: StoreChange, saving state: BandStateChange) async throws
}
