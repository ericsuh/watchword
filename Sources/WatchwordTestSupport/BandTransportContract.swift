import Foundation
import WatchwordSync

/// The `BandTransport` contract (docs/adr/0011-state-based-sync.md, "Transports"), as checks any test target can run
/// against any band transport, as `SyncTransportContract` does for `SyncTransport`: names listed by prefix with a
/// token that moves with every change and only then; copies fetched within bounds, the current one first; a device's
/// own band replaced only over the token it read; deletion of every copy; retirement records written once. Each check
/// returns what it found wrong.
public enum BandTransportContract {
    public static let vault = UUID(uuidString: "0A0A0A0A-0000-4000-8000-00000000000A")!
    public static let otherVault = UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!
    public static let deviceA = UUID(uuidString: "D0000000-0000-4000-8000-0000000000A0")!
    public static let deviceB = UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!

    public static var name: String { BandLocation(vaultID: vault, device: deviceA, index: 3).name }
    public static var prefix: String { BandLocation.prefix(vault) }

    /// How a transport answers a replacement over a token that is no longer current.
    public enum StaleWrites: Sendable {
        /// Refused with `changedSinceLastRead` (CloudKit).
        case refused
        /// Taken, with what was there kept as a copy beside it, under a token the writer was not given, so that it
        /// looks again (a file provider reporting a conflict version).
        case keptAsCopies
    }

    /// Every check, by name, each on a fresh transport from `make`.
    public static func violations(
        staleWrites: StaleWrites, _ make: () async throws -> any BandTransport
    ) async throws -> [String] {
        var found: [String] = []
        found += try await listingAndTokens(try await make())
        found += try await conditionalReplacement(try await make(), staleWrites: staleWrites)
        found += try await bounds(try await make())
        found += try await deletion(try await make())
        found += try await retirementRecords(try await make())
        return found
    }

    public static func listingAndTokens(_ transport: any BandTransport) async throws -> [String] {
        var found: [String] = []
        if try await !transport.list(prefix: prefix).isEmpty { found.append("a new transport lists bands") }
        if try await transport.fetch(name, maximumLength: 100, maximumCopies: 4) != nil {
            found.append("a missing band fetched")
        }
        let first = try await transport.put(name, contents: [1, 2, 3], expecting: nil)
        let other = BandLocation(vaultID: otherVault, device: deviceB, index: 0).name
        _ = try await transport.put(other, contents: [9], expecting: nil)
        let listing = try await transport.list(prefix: prefix)
        if listing != [BandListingEntry(name: name, token: first)] {
            found.append("listing by prefix gave \(listing)")
        }
        let fetched = try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)
        if fetched != BandFetch(copies: [[1, 2, 3]], token: first) {
            found.append("fetched \(String(describing: fetched))")
        }
        if try await transport.list(prefix: prefix).map(\.token) != [first] {
            found.append("a token moved without a change")
        }
        let second = try await transport.put(name, contents: [4], expecting: first)
        if second == first { found.append("a replacement kept the token") }
        if try await transport.list(prefix: prefix).map(\.token) != [second] {
            found.append("the listing did not show the new token")
        }
        if try await transport.list(prefix: "vault/").count != 2 { found.append("listing vault/ did not give both") }
        return found
    }

    public static func conditionalReplacement(
        _ transport: any BandTransport, staleWrites: StaleWrites
    ) async throws -> [String] {
        var found: [String] = []
        let first = try await transport.put(name, contents: [1], expecting: nil)
        let second = try await transport.put(name, contents: [2], expecting: first)
        do {
            let third = try await transport.put(name, contents: [3], expecting: first)
            switch staleWrites {
            case .refused:
                found.append("a write over a stale token was taken")
            case .keptAsCopies:
                let fetched = try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)
                if fetched?.copies.first != [3] || fetched?.copies.contains([2]) != true || fetched?.token == third {
                    found.append("a stale write did not keep what was there as a copy: \(String(describing: fetched))")
                }
            }
        } catch BandTransportError.changedSinceLastRead(let refused) {
            if staleWrites != .refused { found.append("a stale write was refused") }
            if refused != name { found.append("changedSinceLastRead named \(refused)") }
            if try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)?.copies != [[2]] {
                found.append("a refused write changed the band")
            }
            do {
                _ = try await transport.put(name, contents: [5], expecting: nil)
                found.append("a write expecting nothing replaced a band")
            } catch BandTransportError.changedSinceLastRead {
            }
            if try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)?.token != second {
                found.append("a refused write moved the token")
            }
        }
        // A replacement over the current token takes away every copy beside it: the owner joined them first.
        let current = try await transport.fetch(name, maximumLength: 100, maximumCopies: 8)!.token
        let replaced = try await transport.put(name, contents: [6], expecting: current)
        if try await transport.fetch(name, maximumLength: 100, maximumCopies: 8)
            != BandFetch(copies: [[6]], token: replaced)
        {
            found.append("a replacement over the current token left copies")
        }
        return found
    }

    public static func bounds(_ transport: any BandTransport) async throws -> [String] {
        _ = try await transport.put(name, contents: Array(repeating: 7, count: 101), expecting: nil)
        let fetched = try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)
        guard let fetched, fetched.copies.isEmpty, fetched.omitted == 1, fetched.oversized == 1 else {
            return ["a band over the limit was not counted as omitted and oversized: \(String(describing: fetched))"]
        }
        _ = try await transport.put(name, contents: [1], expecting: fetched.token)
        let one = try await transport.fetch(name, maximumLength: 100, maximumCopies: 0)
        guard let one, one.copies.isEmpty, one.omitted == 1, one.oversized == 0 else {
            return ["a copy past the count was counted as oversized: \(String(describing: one))"]
        }
        return []
    }

    public static func deletion(_ transport: any BandTransport) async throws -> [String] {
        _ = try await transport.put(name, contents: [1], expecting: nil)
        try await transport.delete(name)
        try await transport.delete(name)
        var found: [String] = []
        if try await !transport.list(prefix: prefix).isEmpty { found.append("a deleted band is still listed") }
        if try await transport.fetch(name, maximumLength: 100, maximumCopies: 4) != nil {
            found.append("a deleted band fetched")
        }
        if (try? await transport.put(name, contents: [2], expecting: nil)) == nil {
            found.append("a deleted band could not be written again")
        }
        return found
    }

    public static func retirementRecords(_ transport: any BandTransport) async throws -> [String] {
        var found: [String] = []
        let record = RetirementLocation(vaultID: vault, retired: deviceB, cleaner: deviceA).name
        try await transport.create(record, contents: [1])
        do {
            try await transport.create(record, contents: [2])
            found.append("a retirement record was written twice")
        } catch BandTransportError.objectExists(let existing) {
            if existing != record { found.append("objectExists named \(existing)") }
        }
        if try await transport.fetch(record, maximumLength: 100, maximumCopies: 4)?.copies != [[1]] {
            found.append("the retirement record changed")
        }
        if try await transport.list(prefix: RetirementLocation.prefix(vault)).map(\.name) != [record] {
            found.append("the retirement record is not listed")
        }
        return found
    }
}
