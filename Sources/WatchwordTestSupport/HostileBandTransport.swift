import Foundation
import WatchwordSync

/// What a `HostileBandTransport` counted: the work a sync costs (ADR 0011, exit criterion 6, "Flat cost").
public struct BandTransportCounts: Sendable, Hashable {
    public var lists = 0
    public var listedEntries = 0
    public var fetches = 0
    public var fetchedBytes = 0
    public var puts = 0
    public var putBytes = 0

    public init() {}
}

/// A band transport as A1 and a lagging provider present it to one device (docs/adr/0011-state-based-sync.md,
/// "Threat model"), around any band transport: listings that drop names, come back stale, repeat a name and arrive
/// shuffled; fetches that withhold an object; and a count of everything asked of it. Randomness only from its seed.
public actor HostileBandTransport: BandTransport {
    public let base: any BandTransport
    private var generator: SeededGenerator
    public private(set) var counts = BandTransportCounts()
    /// Names left out of every listing until healed.
    public private(set) var dropped: Set<String> = []
    /// Names whose fetch returns nothing until healed (still listed).
    public private(set) var withheld: Set<String> = []
    /// Prefixes under which every fetch throws `SyncTransportError.objectUnreadable` until healed: an object the
    /// provider cannot serve (a damaged download, a coordination timeout), one object at a time.
    public private(set) var unreadablePrefixes: Set<String> = []
    /// Prefixes whose listing throws until healed, and what: one device's folder the provider cannot list (a damaged
    /// directory, a coordination timeout, too many names), or A1 refusing it (review finding R5-4).
    public private(set) var unlistablePrefixes: [String: SyncTransportError] = [:]
    /// Every name fetched since the counts were last reset: what a reader asked the store for, whatever came back.
    public private(set) var fetchedNames: Set<String> = []
    /// How many times each name was fetched since the last `resetCounts`: what shows a name was fetched again after a
    /// moment, where `fetchedNames` shows only that it was fetched at all.
    public private(set) var fetchCounts: [String: Int] = [:]
    /// Whether each listing repeats some entries and comes back shuffled.
    public var duplicatesAndReorders: Bool
    /// The probability, in percent, that any one name is left out of a listing.
    public var dropPercent: Int
    private var frozenListing: [BandListingEntry]?
    private var races: [String: [UInt8]] = [:]
    /// Earlier contents of names, served now and then in place of the current one (`serveStale`).
    private var staleHistory: [String: [[UInt8]]] = [:]
    private var stalePercent = 0
    private var servingStale: [String: Int] = [:]
    /// What the next `put`s do in turn, each of which answers `unavailable`.
    private var failures: [FailedPut] = []
    /// The bytes of every `put` that failed, by name, oldest first: what the provider can still show.
    public private(set) var failedPuts: [String: [[UInt8]]] = [:]
    /// Names whose every `put` throws `SyncTransportError.objectUnreadable` and stores nothing: one band the provider
    /// cannot write, for as long as it lasts.
    public private(set) var unwritable: Set<String> = []
    /// Names whose bands the provider does not call settled: written and readable here, not uploaded, or not known to
    /// be the newest (`BandFetch.settled`).
    public private(set) var unsettled: Set<String> = []

    /// What a `put` that reported a failure did.
    public enum FailedPut: Sendable {
        case dropped
        /// The band was stored all the same, and only the answer was lost.
        case landed
    }

    public init(base: any BandTransport, seed: UInt64 = 1, duplicatesAndReorders: Bool = false, dropPercent: Int = 0) {
        self.base = base
        generator = SeededGenerator(seed: seed)
        self.duplicatesAndReorders = duplicatesAndReorders
        self.dropPercent = dropPercent
    }

    public func list(prefix: String) async throws -> [BandListingEntry] {
        counts.lists += 1
        if let error = unlistablePrefixes[prefix] { throw error }
        var listing: [BandListingEntry]
        if let frozenListing {
            listing = frozenListing.filter { $0.name.hasPrefix(prefix) }
        } else {
            listing = try await base.list(prefix: prefix)
        }
        listing.removeAll { dropped.contains($0.name) }
        // What a listing of this prefix chose to serve stale is chosen again; other prefixes' choices stand.
        servingStale = servingStale.filter { !$0.key.hasPrefix(prefix) }
        if stalePercent > 0 {
            for index in listing.indices {
                let name = listing[index].name
                guard let history = staleHistory[name], history.count > 1,
                    Int.random(in: 0..<100, using: &generator) < stalePercent
                else { continue }
                let version = Int.random(in: 0..<(history.count - 1), using: &generator)
                servingStale[name] = version
                listing[index].token = Self.staleToken(version)
            }
        }
        if dropPercent > 0 {
            listing.removeAll { _ in Int.random(in: 0..<100, using: &generator) < dropPercent }
        }
        if duplicatesAndReorders, !listing.isEmpty {
            for _ in 0..<Int.random(in: 0...2, using: &generator) {
                listing.append(listing[Int.random(in: 0..<listing.count, using: &generator)])
            }
            listing.shuffle(using: &generator)
        }
        counts.listedEntries += listing.count
        return listing
    }

    public func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
        counts.fetches += 1
        fetchedNames.insert(name)
        fetchCounts[name, default: 0] += 1
        if unreadablePrefixes.contains(where: { name.hasPrefix($0) }) {
            throw SyncTransportError.objectUnreadable(name)
        }
        guard !withheld.contains(name) else { return nil }
        if let version = servingStale[name], let bytes = staleHistory[name]?[version] {
            counts.fetchedBytes += bytes.count
            return BandFetch(
                copies: [bytes], token: Self.staleToken(version), settled: !unsettled.contains(name))
        }
        var fetched = try await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
        if unsettled.contains(name) { fetched?.settled = false }
        counts.fetchedBytes += fetched?.copies.reduce(0) { $0 + $1.count } ?? 0
        return fetched
    }

    public func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandWrite {
        if let racing = races.removeValue(forKey: name) {
            // Another writer of the same name gets there first: the base sees two writes over one token.
            let current = try await base.fetch(name, maximumLength: Int.max, maximumCopies: 1)?.token
            _ = try await base.put(name, contents: racing, expecting: current)
        }
        counts.puts += 1
        counts.putBytes += contents.count
        if unwritable.contains(name) { throw SyncTransportError.objectUnreadable(name) }
        if !failures.isEmpty {
            failedPuts[name, default: []].append(contents)
            if failures.removeFirst() == .landed {
                _ = try await base.put(name, contents: contents, expecting: expecting)
            }
            throw SyncTransportError.unavailable
        }
        var write = try await base.put(name, contents: contents, expecting: expecting)
        if unsettled.contains(name) { write.settled = false }
        return write
    }

    /// Makes the next `outcomes.count` puts fail, each with what it did.
    public func failPuts(_ outcomes: [FailedPut]) {
        failures = outcomes
    }

    /// Makes every `put` of `names`, and of no other, fail for a reason of that band's alone.
    public func refusePuts(of names: Set<String>) {
        unwritable = names
    }

    /// Says of `names`, and of no other, that they have not settled.
    public func setUnsettled(_ names: Set<String>) {
        unsettled = names
    }

    /// At the next `put` of `name`, writes `contents` there first, over whatever is current: a second installation
    /// of the same device (restored over itself) racing this one, which then loses the compare-and-swap.
    public func raceNextPut(_ name: String, with contents: [UInt8]) {
        races[name] = contents
    }

    /// From now on, each listed name with earlier contents in `history` (oldest first, the current one last) is,
    /// `percent` times in a hundred, listed and served as one of them, chosen at random, under a token of its own: A1
    /// replaying a band, or a provider serving a rolled-back file.
    public func serveStale(history: [String: [[UInt8]]], percent: Int) {
        staleHistory = history
        stalePercent = percent
    }

    static func staleToken(_ version: Int) -> BandChangeToken {
        BandChangeToken([0xFE] + (0..<8).map { UInt8(truncatingIfNeeded: version >> (8 * $0)) })
    }

    public func resetCounts() {
        counts = BandTransportCounts()
        fetchedNames = []
        fetchCounts = [:]
    }

    public func drop(_ names: Set<String>) {
        dropped.formUnion(names)
    }

    public func withhold(_ names: Set<String>) {
        withheld.formUnion(names)
    }

    /// Makes every fetch of a name under `prefix` throw `objectUnreadable` until healed.
    public func makeUnreadable(prefix: String) {
        unreadablePrefixes.insert(prefix)
    }

    /// Makes a listing of `prefix` fail with `error` (by default one that does not stop a sync) until `heal`.
    public func makeUnlistable(prefix: String, error: SyncTransportError? = nil) {
        unlistablePrefixes[prefix] = error ?? .objectUnreadable(prefix)
    }

    public func setDropPercent(_ percent: Int) {
        dropPercent = percent
    }

    public func setDuplicatesAndReorders(_ on: Bool) {
        duplicatesAndReorders = on
    }

    /// Serves the listing as it is now at every `list` until healed: a stale listing.
    public func freezeListing(prefix: String) async throws {
        frozenListing = try await base.list(prefix: prefix)
    }

    /// Ends every drop, withholding and frozen listing.
    public func heal() {
        dropped = []
        withheld = []
        unreadablePrefixes = []
        unlistablePrefixes = [:]
        frozenListing = nil
        dropPercent = 0
        stalePercent = 0
        servingStale = [:]
    }
}
