import Foundation
import WatchwordSync

/// The `BandTransport` contract (docs/adr/0011-state-based-sync.md, "Transports"), as checks any test target can run
/// against any band transport, as `SyncTransportContract` does for `SyncTransport`: names listed by prefix with a
/// token that moves with every change and only then; copies fetched within bounds, the current one first; a device's
/// own band replaced only over the token it read. Each check returns what it found wrong.
/// `mise-tasks/test/contract-runs.txt` lists every transport and where it runs.
public enum BandTransportContract {
    package static let port = "BandTransport"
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

    /// The run of the contract over one transport: every check, each on a fresh one from `make`, with the line that
    /// says it ran.
    package static func violations<Transport: BandTransport>(
        staleWrites: StaleWrites, _ make: () async throws -> Transport
    ) async throws -> [String] {
        try ContractRun.began(port, by: Transport.self)
        return try await findings(staleWrites: staleWrites, make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Transport: BandTransport>(
        staleWrites: StaleWrites, _ make: () async throws -> Transport
    ) async throws -> [String] {
        var found: [String] = []
        found += try await listingAndTokens(try await make())
        found += try await conditionalReplacement(try await make(), staleWrites: staleWrites)
        found += try await expectsWhatIsThere(try await make(), staleWrites: staleWrites)
        found += try await oneOfTwoReplacementsWins(try await make(), staleWrites: staleWrites)
        found += try await bounds(try await make())
        return found
    }

    public static func listingAndTokens(_ transport: any BandTransport) async throws -> [String] {
        var found: [String] = []
        if try await !transport.list(prefix: prefix).isEmpty { found.append("a new transport lists bands") }
        if try await transport.fetch(name, maximumLength: 100, maximumCopies: 4) != nil {
            found.append("a missing band fetched")
        }
        let first = try await transport.put(name, contents: [1, 2, 3], expecting: nil).token
        let other = BandLocation(vaultID: otherVault, device: deviceB, index: 0).name
        _ = try await transport.put(other, contents: [9], expecting: nil)
        let listing = try await transport.list(prefix: prefix)
        if listing != [BandListingEntry(name: name, token: first)] {
            found.append("listing by prefix gave \(listing)")
        }
        let fetched = try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)
        if fetched != BandFetch(copies: [[1, 2, 3]], token: first, settled: true) {
            found.append("fetched \(String(describing: fetched))")
        }
        if try await transport.list(prefix: prefix).map(\.token) != [first] {
            found.append("a token moved without a change")
        }
        let second = try await transport.put(name, contents: [4], expecting: first).token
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
        let first = try await transport.put(name, contents: [1], expecting: nil).token
        let second = try await transport.put(name, contents: [2], expecting: first).token
        do {
            let third = try await transport.put(name, contents: [3], expecting: first).token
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
        let replaced = try await transport.put(name, contents: [6], expecting: current).token
        if try await transport.fetch(name, maximumLength: 100, maximumCopies: 8)
            != BandFetch(copies: [[6]], token: replaced, settled: true)
        {
            found.append("a replacement over the current token left copies")
        }
        return found
    }

    /// A write naming a token where nothing is there any more is refused, and leaves nothing; a provider that cannot
    /// tell takes it.
    public static func expectsWhatIsThere(
        _ transport: any BandTransport, staleWrites: StaleWrites
    ) async throws -> [String] {
        let other = BandLocation(vaultID: vault, device: deviceB, index: 0).name
        let token = try await transport.put(other, contents: [1], expecting: nil).token
        do {
            _ = try await transport.put(name, contents: [2], expecting: token)
            if staleWrites == .refused { return ["a write expecting a band was taken where there is none"] }
        } catch BandTransportError.changedSinceLastRead(name) where staleWrites == .refused {
        }
        let copies = try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)?.copies
        return copies == (staleWrites == .refused ? nil : [[2]])
            ? [] : ["a write expecting a band where there is none left \(String(describing: copies))"]
    }

    /// Of two replacements over one token at once, one is taken and the other refused; a provider that keeps both holds
    /// both as copies. Neither loses a write that was taken.
    public static func oneOfTwoReplacementsWins(
        _ transport: any BandTransport, staleWrites: StaleWrites
    ) async throws -> [String] {
        let token = try await transport.put(name, contents: [0], expecting: nil).token
        @Sendable func replaces(_ byte: UInt8) async -> Result<UInt8, any Error> {
            do {
                _ = try await transport.put(name, contents: [byte], expecting: token)
                return .success(byte)
            } catch {
                return .failure(error)
            }
        }
        async let first = replaces(1)
        async let second = replaces(2)
        let outcomes = await [first, second]
        var found: [String] = []
        let taken = outcomes.compactMap { try? $0.get() }
        if taken.count != (staleWrites == .refused ? 1 : 2) {
            found.append("\(taken.count) of two replacements at once were taken")
        }
        for case .failure(let error) in outcomes where error as? BandTransportError != .changedSinceLastRead(name) {
            found.append("the replacement that lost threw \(error), not changedSinceLastRead")
        }
        let copies = try await transport.fetch(name, maximumLength: 100, maximumCopies: 4)?.copies ?? []
        if Set(copies) != Set(taken.map { [$0] }) { found.append("the band is not what was taken: \(copies)") }
        return found
    }

    /// A copy of exactly the limit is returned; one over it, or past the count, is counted.
    public static func bounds(_ transport: any BandTransport) async throws -> [String] {
        let contents = [UInt8](repeating: 7, count: 101)
        _ = try await transport.put(name, contents: contents, expecting: nil)
        guard try await transport.fetch(name, maximumLength: 101, maximumCopies: 1)?.copies == [contents] else {
            return ["a band of the limit was not returned whole"]
        }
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
}
