import Foundation
import Testing
import WatchwordCommonServices
import WatchwordSync
import WatchwordTestSupport

/// One contract, every transport (docs/02-architecture.md §7): immutable objects in a flat namespace, and every copy of
/// one handed over. The checks are `SyncTransportContract`'s, which `WatchwordAppleServicesTests` also runs against the
/// coordinated iCloud Drive transport and the CloudKit transport.
@Suite("Sync transport contract")
struct SyncTransportContractTests {
    @Test("the in-memory transport keeps it")
    func inMemory() async throws {
        let found = try await SyncTransportContract.violations(
            heldCopies: .planted { transport, name, bytes in await transport.plantCopy(name, contents: bytes) }
        ) {
            InMemorySyncTransport()
        }
        #expect(found == [])
    }

    @Test("the directory transport keeps it, a provider's renamed duplicates being the copies")
    func directory() async throws {
        var next = 2
        let found = try await SyncTransportContract.violations(
            heldCopies: .planted { transport, name, bytes in
                try Data(bytes).write(to: try ConflictCopyTransportTests.duplicate(name, next, in: transport))
                next += 1
            }
        ) {
            FileSyncTransport(root: TransportFixtures.temporaryRoot())
        }
        #expect(found == [])
    }

    @Test("the simulated server keeps it when nothing is delayed or listed twice")
    func simulated() async throws {
        let found = try await SyncTransportContract.violations(
            heldCopies: .planted { transport, name, bytes in await transport.server.plantCopy(name, contents: bytes) }
        ) {
            await SimulatedServer(seed: 1, maximumVisibilityDelay: 0, duplicateListings: false)
                .transport(for: SyncFixtures.deviceA)
        }
        #expect(found == [])
    }

    /// A contract that finds nothing in any transport would pass them all.
    @Test("each obligation finds the transport that breaks it", arguments: BrokenTransport.Fault.allCases)
    func broken(_ fault: BrokenTransport.Fault) async throws {
        let found = try await SyncTransportContract.findings(
            plantingWith: { transport, name, bytes in await transport.base.plantCopy(name, contents: bytes) },
            { BrokenTransport(fault) })
        #expect(found.contains { $0.hasPrefix(fault.finding) }, "\(found)")
    }

    /// What a store that keeps one object a name makes of `heldCopies`, as CloudKit's is declared: each part that needs
    /// a second copy is found missing, and none of them ends the obligation early.
    @Test("over a store that keeps only the last object saved, the copies are found missing one by one")
    func lastObjectAlone() async throws {
        let transport = InMemorySyncTransport()
        let found = try await SyncTransportContract.heldCopies(transport) { name, bytes in
            await transport.delete(name)
            try await transport.create(name, contents: bytes)
        }
        let started = [
            "copies counted as [:]", "copies fetched as", "count bound gave", "fetch of the current copy threw",
        ]
        #expect(found.count == started.count && zip(found, started).allSatisfy { $0.hasPrefix($1) }, "\(found)")
    }
}

/// The in-memory transport with one obligation broken.
struct BrokenTransport: SyncTransport {
    enum Fault: CaseIterable {
        case ignoresPrefixes, overwrites, ignoresLimits, refusesTheLimit, keepsDeleted, deletesEverything
        case saysBothCreated, emptiesWhenStartedAgain, inventsCopies, hidesCopies

        /// What the contract says of a transport with this fault.
        var finding: String {
            switch self {
            case .ignoresPrefixes: "listing by prefix gave"
            case .overwrites: "an object was overwritten"
            case .ignoresLimits: "an object over the limit was returned"
            case .refusesTheLimit: "an object of the limit was not returned whole"
            case .keepsDeleted: "a deleted object is still listed"
            case .deletesEverything: "deleting an object took another"
            case .saysBothCreated: "2 of two creates at once were taken"
            case .emptiesWhenStartedAgain: "starting the store again lost an object it held"
            case .inventsCopies: "a missing object has copies"
            case .hidesCopies: "copies counted as [:]"
            }
        }
    }

    let base = InMemorySyncTransport()
    let fault: Fault

    init(_ fault: Fault) {
        self.fault = fault
    }

    func list(prefix: String) async throws -> [String] {
        await base.list(prefix: fault == .ignoresPrefixes ? "" : prefix)
    }

    func fetch(_ name: String, maximumLength: Int) async throws -> [UInt8]? {
        let limit =
            switch fault {
            case .ignoresLimits: Int.max
            case .refusesTheLimit: maximumLength - 1
            default: maximumLength
            }
        return try await base.fetch(name, maximumLength: limit)
    }

    func create(_ name: String, contents: [UInt8]) async throws {
        if fault == .overwrites { await base.delete(name) }
        do {
            try await base.create(name, contents: contents)
        } catch SyncTransportError.objectExists where fault == .saysBothCreated {
        }
    }

    func delete(_ name: String) async throws {
        if fault == .deletesEverything { await empty() }
        if fault != .keepsDeleted { await base.delete(name) }
    }

    func startStoreAgain() async throws {
        if fault == .emptiesWhenStartedAgain { await empty() }
    }

    private func empty() async {
        for name in await base.list(prefix: "") { await base.delete(name) }
    }

    func listWithCopies(prefix: String) async throws -> SyncListing {
        var listing = try await base.listWithCopies(prefix: prefix)
        if fault == .hidesCopies { listing.copied = [:] }
        return listing
    }

    func fetchCopies(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> SyncObjectCopies {
        let held = try await base.fetchCopies(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
        return fault == .inventsCopies && held == SyncObjectCopies() ? SyncObjectCopies(copies: [[0]]) : held
    }
}
