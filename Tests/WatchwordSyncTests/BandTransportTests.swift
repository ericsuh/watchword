import Foundation
import Testing
import WatchwordTestSupport

@testable import WatchwordSync

/// The band transport port and its in-memory implementations against the contract (docs/adr/0011-state-based-sync.md,
/// "Transports"), as `SyncTransportContract` is run against every log transport.
@Suite("Band transport contract")
struct BandTransportContractTests {
    @Test("the in-memory transport refuses a write over a stale token, as CloudKit does")
    func refusing() async throws {
        let found = try await BandTransportContract.violations(staleWrites: .refused) {
            InMemoryBandTransport(conflictBehaviour: .refuse)
        }
        #expect(found.isEmpty, "\(found)")
    }

    @Test("the in-memory transport keeps a stale write beside what was there, as a file provider does")
    func keepingBoth() async throws {
        let found = try await BandTransportContract.violations(staleWrites: .keptAsCopies) {
            InMemoryBandTransport(conflictBehaviour: .keepBoth)
        }
        #expect(found.isEmpty, "\(found)")
    }

    @Test("the hostile wrapper with no fault turned on keeps the contract and counts what it is asked")
    func hostileWrapper() async throws {
        let found = try await BandTransportContract.violations(staleWrites: .refused) {
            HostileBandTransport(base: InMemoryBandTransport())
        }
        #expect(found.isEmpty, "\(found)")
        let hostile = HostileBandTransport(base: InMemoryBandTransport())
        _ = try await hostile.put(BandTransportContract.name, contents: [1], expecting: nil)
        _ = try await hostile.list(prefix: "vault/")
        _ = try await hostile.fetch(BandTransportContract.name, maximumLength: 10, maximumCopies: 1)
        let counts = await hostile.counts
        #expect(counts.puts == 1 && counts.lists == 1 && counts.listedEntries == 1 && counts.fetches == 1)
    }

    /// A contract that finds nothing in any transport would pass them all.
    @Test("each obligation finds the transport that breaks it", arguments: BrokenBandTransport.Fault.allCases)
    func broken(_ fault: BrokenBandTransport.Fault) async throws {
        let found = try await BandTransportContract.findings(staleWrites: .refused) { BrokenBandTransport(fault) }
        #expect(found.contains { $0.hasPrefix(fault.finding) }, "\(found)")
    }

    @Test("dropped, withheld, duplicated, reordered and stale listings are what the wrapper serves")
    func hostileFaults() async throws {
        let base = InMemoryBandTransport()
        let names = (0..<8).map {
            BandLocation(vaultID: BandTransportContract.vault, device: BandTransportContract.deviceA, index: $0).name
        }
        for name in names { _ = try await base.put(name, contents: [1], expecting: nil) }
        let hostile = HostileBandTransport(base: base, seed: 7, duplicatesAndReorders: true)
        await hostile.drop([names[0]])
        await hostile.withhold([names[1]])
        let listing = try await hostile.list(prefix: "vault/")
        #expect(!listing.map(\.name).contains(names[0]))
        #expect(Set(listing.map(\.name)) == Set(names.dropFirst()))
        #expect(try await hostile.fetch(names[1], maximumLength: 10, maximumCopies: 1) == nil)
        try await hostile.freezeListing(prefix: "vault/")
        let stale = await base.list(prefix: "vault/").first { $0.name == names[2] }!.token
        _ = try await base.put(names[2], contents: [2], expecting: stale)
        #expect(try await hostile.list(prefix: "vault/").contains { $0.name == names[2] && $0.token == stale })
        await hostile.heal()
        #expect(try await hostile.list(prefix: "vault/").count >= names.count)
    }
}

/// The in-memory transport with one obligation broken.
struct BrokenBandTransport: BandTransport {
    enum Fault: CaseIterable {
        case ignoresPrefixes, ignoresTokens, ignoresLimits, refusesTheLimit, takesTokensOfNothing, saysBothReplaced

        /// What the contract says of a transport with this fault.
        var finding: String {
            switch self {
            case .ignoresPrefixes: "listing by prefix gave"
            case .ignoresTokens: "a write over a stale token was taken"
            case .ignoresLimits: "a band over the limit was not counted"
            case .refusesTheLimit: "a band of the limit was not returned whole"
            case .takesTokensOfNothing: "a write expecting a band was taken where there is none"
            case .saysBothReplaced: "2 of two replacements at once were taken"
            }
        }
    }

    private let base: InMemoryBandTransport
    private let fault: Fault

    init(_ fault: Fault) {
        base = InMemoryBandTransport(conflictBehaviour: fault == .ignoresTokens ? .keepBoth : .refuse)
        self.fault = fault
    }

    func list(prefix: String) async throws -> [BandListingEntry] {
        await base.list(prefix: fault == .ignoresPrefixes ? "" : prefix)
    }

    func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
        let limit =
            switch fault {
            case .ignoresLimits: Int.max
            case .refusesTheLimit: maximumLength - 1
            default: maximumLength
            }
        return await base.fetch(name, maximumLength: limit, maximumCopies: maximumCopies)
    }

    func put(_ name: String, contents: [UInt8], expecting token: BandChangeToken?) async throws -> BandWrite {
        let isThere = await base.list(prefix: name).contains { $0.name == name }
        do {
            return try await base.put(
                name, contents: contents, expecting: fault == .takesTokensOfNothing && !isThere ? nil : token)
        } catch BandTransportError.changedSinceLastRead where fault == .saysBothReplaced {
            return BandWrite(token: BandChangeToken([]), settled: true)
        }
    }
}
