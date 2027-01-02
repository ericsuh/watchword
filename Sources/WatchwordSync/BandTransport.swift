import Foundation

/// A provider's cheap token for what is under a name now (docs/adr/0011-state-based-sync.md, "Retired bands cost one
/// listing entry each"): a file's modification date and size on iCloud Drive, a record's change tag on CloudKit, a
/// counter in memory. Opaque, compared for equality only, and a claim by the store (A1): a token moved without a change
/// costs a download and a verification, and a token held still over a change hides that band, which is withholding,
/// which A1 can do anyway.
public struct BandChangeToken: Sendable, Hashable {
    public var bytes: [UInt8]

    public init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }
}

/// One line of a band transport's listing: a name and its change token. A listing is a list, not a map, because a
/// provider can return a name twice (with the same token or different ones) and in any order; the engine decides what
/// that means.
public struct BandListingEntry: Sendable, Hashable {
    public var name: String
    public var token: BandChangeToken

    public init(name: String, token: BandChangeToken) {
        self.name = name
        self.token = token
    }
}

/// Every copy a band transport holds under one name, the one it calls current first, and the token of what was read:
/// the token a conditional `put` names to replace exactly what the caller has joined. Bytes and nothing else: the
/// transport does not say which copy is genuine, and the engine does not ask (ADR 0011, "Conflict copies of a device's
/// own band").
public struct BandFetch: Sendable, Hashable {
    public var copies: [[UInt8]]
    /// Copies not returned: past the caller's count or over its size limit.
    public var omitted: Int
    /// Of `omitted`, the copies over the caller's size limit, whatever their place: a copy no reader can ever read, and
    /// that no writer of the band writes (review finding N3). A provider knows a file's size, so this is as good as
    /// anything else the store says, and a store that lies about it could delete the copy anyway.
    public var oversized: Int
    public var token: BandChangeToken
    /// Whether the provider says that what it returned is what the whole store holds under the name now: current, and
    /// uploaded (docs/02-architecture.md §7.11, rule 7). A folder kept by another program holds a band this device
    /// wrote before anyone else can read it, and may hold an old one it has not replaced yet; then this is `false`. It
    /// is the store's claim like everything else here: the engine waits on `false`, and no check is skipped on `true`.
    public var settled: Bool

    public init(copies: [[UInt8]], omitted: Int = 0, oversized: Int = 0, token: BandChangeToken, settled: Bool) {
        self.copies = copies
        self.omitted = omitted
        self.oversized = oversized
        self.token = token
        self.settled = settled
    }
}

/// What a `put` did: the token the name has now, and whether the store as a whole holds the band already
/// (`BandFetch.settled`, asked of the band just written).
public struct BandWrite: Sendable, Hashable {
    public var token: BandChangeToken
    public var settled: Bool

    public init(token: BandChangeToken, settled: Bool) {
        self.token = token
        self.settled = settled
    }
}

public enum BandTransportError: Error, Equatable, Sendable {
    /// A conditional `put` found the name changed since the token it named (CloudKit's lost compare-and-swap: the
    /// device's own earlier write it had not seen, a response lost after a save that succeeded, or A1). Not damage:
    /// the engine fetches what is there, verifies and joins it, and writes again (ADR 0011, "Transports").
    case changedSinceLastRead(String)
    /// A name the transport will not touch.
    case invalidName(String)
}

/// The band transport port (docs/adr/0011-state-based-sync.md, decision 1, "Transports"): the state-based sync's view
/// of the store, beside `SyncTransport`, which keeps its rule that an object is never overwritten (CLAUDE.md,
/// `SyncEngine` invariants). Prototype phase 1.
///
/// What it adds is exactly what the ADR asks for and nothing else: a listing returns each name's change token, and a
/// device *replaces* a band of its own (`put`), conditional on the token of what it last wrote or read. Nothing
/// deletes: a retired ID's bands stay on the transport, never fetched again, while retired-ID clean-up is deferred
/// (ADR 0011, "Deferred: retired-ID clean-up"). Adapters stay thin: they map names to storage and the
/// provider's failures to errors, and decide nothing about trust; every check is the engine's. Transports carry
/// ciphertext only (PRD F7.3).
///
/// Implementations: `InMemoryBandTransport` (tests and simulations). Phase 2 drafts the same over CloudKit (one record
/// per band, `.ifServerRecordUnchanged` with the change tag) and iCloud Drive (one file per band, replaced under file
/// coordination; the token is the modification date and size), which only a Mac can build.
public protocol BandTransport: Sendable {
    /// Every name under `prefix` with its token, in no particular order, a name possibly more than once.
    func list(prefix: String) async throws -> [BandListingEntry]
    /// Every copy under `name`, the current one first, at most `maximumCopies` of at most `maximumLength` bytes each
    /// (more are counted in `omitted`, never thrown, and those over `maximumLength` also in `oversized`), or `nil` if
    /// nothing is there (including a name deleted since the listing).
    func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch?
    /// Replaces everything under `name` (the current object and every copy beside it) with `contents`, if what is there
    /// still has the token `expecting` (`nil`: nothing is there). Throws `changedSinceLastRead` otherwise, where the
    /// provider can tell (CloudKit); a provider that cannot (a file provider) may keep the loser as a conflict copy
    /// instead, which every reader joins. Returns the new token, and whether the band has settled. An error says
    /// nothing about whether the band landed: the engine finds out at its next read.
    func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandWrite
}

/// A band transport in memory, shared by every simulated device that should see the same store, with seams for what a
/// provider does on its own and what A1 can do to what is stored (docs/adr/0011-state-based-sync.md, "Threat model"):
/// conflict copies of a device's own band, tampering, rollback to an older file, and a token moved or held still.
/// What A1 can do to listings and fetches (dropped, stale, duplicated and reordered listings, withheld objects) is
/// `WatchwordTestSupport.HostileBandTransport`, a wrapper around any band transport.
public actor InMemoryBandTransport: BandTransport {
    /// How a `put` whose expectation does not hold behaves.
    public enum ConflictBehaviour: Sendable {
        /// CloudKit: the save is refused (`changedSinceLastRead`).
        case refuse
        /// A file provider: the new contents become current, what was there stays as a conflict copy, and the name then
        /// lists under a token the writer was not given, as a provider reports a conflict version after the fact.
        case keepBoth
    }

    struct Entry {
        var current: [UInt8]?
        var copies: [[UInt8]]
        var token: BandChangeToken
        /// Every contents ever current under the name, oldest first, for `rollBack`.
        var history: [[UInt8]]
    }

    private var entries: [String: Entry] = [:]
    private var nextToken: UInt64 = 1
    public var conflictBehaviour: ConflictBehaviour

    public init(conflictBehaviour: ConflictBehaviour = .refuse) {
        self.conflictBehaviour = conflictBehaviour
    }

    public func setConflictBehaviour(_ behaviour: ConflictBehaviour) {
        conflictBehaviour = behaviour
    }

    private func newToken() -> BandChangeToken {
        defer { nextToken += 1 }
        return BandChangeToken((0..<8).map { UInt8(truncatingIfNeeded: nextToken >> (8 * $0)) })
    }

    public func list(prefix: String) -> [BandListingEntry] {
        entries.filter { $0.key.hasPrefix(prefix) && ($0.value.current != nil || !$0.value.copies.isEmpty) }
            .map { BandListingEntry(name: $0.key, token: $0.value.token) }.sorted { $0.name < $1.name }
    }

    public func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) -> BandFetch? {
        guard let entry = entries[name] else { return nil }
        let all = (entry.current.map { [$0] } ?? []) + entry.copies
        guard !all.isEmpty else { return nil }
        var fetched = BandFetch(copies: [], token: entry.token, settled: true)
        for bytes in all {
            if fetched.copies.count < maximumCopies, bytes.count <= maximumLength {
                fetched.copies.append(bytes)
            } else {
                fetched.omitted += 1
                if bytes.count > maximumLength { fetched.oversized += 1 }
            }
        }
        return fetched
    }

    public func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) throws -> BandWrite {
        let existing = entries[name].flatMap { $0.current != nil || !$0.copies.isEmpty ? $0 : nil }
        if existing?.token == expecting || (existing == nil && expecting == nil) {
            let token = newToken()
            var history = existing?.history ?? []
            history.append(contents)
            entries[name] = Entry(current: contents, copies: [], token: token, history: history)
            return BandWrite(token: token, settled: true)
        }
        switch conflictBehaviour {
        case .refuse:
            throw BandTransportError.changedSinceLastRead(name)
        case .keepBoth:
            // The writer gets a token for its own write; the provider then reports the conflict version it kept, so
            // the name lists under a token the writer has not seen and the writer looks again.
            let written = newToken()
            var entry = existing ?? Entry(current: nil, copies: [], token: written, history: [])
            if let current = entry.current { entry.copies.append(current) }
            entry.current = contents
            entry.history.append(contents)
            entry.token = newToken()
            entries[name] = entry
            return BandWrite(token: written, settled: true)
        }
    }

    // MARK: - Seams: what the provider does on its own, and what A1 can do to what is stored.

    /// Deletes everything under `name` without checks: A1 removing a band, or a provider losing it. No engine deletes.
    public func delete(_ name: String) {
        entries[name] = nil
    }

    /// The current bytes of every name, for inspecting what reached the store.
    public var allObjects: [String: [UInt8]] {
        entries.compactMapValues(\.current)
    }

    /// Every contents ever current under `name`, oldest first.
    public func history(of name: String) -> [[UInt8]] {
        entries[name]?.history ?? []
    }

    /// Every name's history, as `history(of:)` gives it.
    public var allHistories: [String: [[UInt8]]] {
        entries.mapValues(\.history)
    }

    /// The copies beside the current object of `name`.
    public func copies(of name: String) -> [[UInt8]] {
        entries[name]?.copies ?? []
    }

    /// Adds a copy beside whatever is under `name` (a conflict version the provider kept, or junk A1 or a member
    /// planted), moving the token as a provider would.
    public func plantCopy(_ name: String, contents: [UInt8]) {
        var entry = entries[name] ?? Entry(current: nil, copies: [], token: newToken(), history: [])
        entry.copies.append(contents)
        entry.token = newToken()
        entries[name] = entry
    }

    /// Writes `contents` as the current object of `name` without any checks (A1), moving the token unless
    /// `keepingToken`, which hides the change from a reader that trusts the token.
    public func tamper(_ name: String, contents: [UInt8], keepingToken: Bool = false) {
        var entry = entries[name] ?? Entry(current: nil, copies: [], token: newToken(), history: [])
        entry.current = contents
        entry.history.append(contents)
        if !keepingToken { entry.token = newToken() }
        entries[name] = entry
    }

    /// Serves an earlier contents of `name` as current: `back` versions before the newest (a rollback, a restored
    /// folder, or A1 replaying). The token moves unless `keepingToken`.
    public func rollBack(_ name: String, by back: Int = 1, keepingToken: Bool = false) {
        guard var entry = entries[name], entry.history.count > back else { return }
        entry.current = entry.history[entry.history.count - 1 - back]
        entry.copies = []
        if !keepingToken { entry.token = newToken() }
        entries[name] = entry
    }

    /// Moves the token of `name` without changing what is there: costs a reader a download and a verification.
    public func moveToken(_ name: String) {
        entries[name]?.token = newToken()
    }
}
