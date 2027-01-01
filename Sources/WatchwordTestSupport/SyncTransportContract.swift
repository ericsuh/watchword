import Foundation
import WatchwordSync

/// The `SyncTransport` contract (docs/02-architecture.md §7), as checks any test target can run against any transport:
/// immutable objects in a flat namespace, listed by prefix, fetched within a limit, created once, deleted by name.
/// `WatchwordSyncTests` runs it against the portable transports; `WatchwordAppleServicesTests` against the coordinated
/// iCloud Drive transport and `CloudKitTransport` over its fake database. Each check returns what it found wrong, so a
/// suite asserts the list is empty. `mise-tasks/test/contract-runs.txt` lists every transport and where it runs.
public enum SyncTransportContract {
    package static let port = "SyncTransport"
    public static let vault = UUID(uuidString: "0A0A0A0A-0000-4000-8000-00000000000A")!
    public static let otherVault = UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!
    public static let deviceA = UUID(uuidString: "D0000000-0000-4000-8000-0000000000A0")!
    public static let deviceB = UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!

    public static var name: String { SyncObjectLocation.segment(vaultID: vault, author: deviceA, sequence: 1).name }
    public static var prefix: String { SyncObjectLocation.vaultPrefix(vault) }

    /// How a run answers `heldCopies`, which needs a second copy of a name to exist.
    package enum HeldCopies<Transport: SyncTransport> {
        /// The obligation is run, with a way to put a copy beside an object of the transport.
        case planted(with: (Transport, String, [UInt8]) async throws -> Void)
        /// It is not run here: the run declares why.
        case declared(ContractDeclaration.Kind)
    }

    /// The run of the contract over one transport: every check, each on a fresh one from `make`, with the lines that
    /// say it ran and what it declares.
    package static func violations<Transport: SyncTransport>(
        heldCopies: HeldCopies<Transport>, _ make: () async throws -> Transport
    ) async throws -> [String] {
        try ContractRun.began(port, by: Transport.self)
        switch heldCopies {
        case .planted(let plant):
            return try await findings(plantingWith: plant, make)
        case .declared(let kind):
            try ContractDeclaration(
                port: port, implementation: Transport.self, obligation: "heldCopies", kind: kind
            ).write()
            return try await findings(plantingWith: nil, make)
        }
    }

    /// `violations` without the lines, for a test of the contract itself and for a run that may be skipped, which can
    /// stand for no entry of `contract-runs.txt`. `heldCopies` is left out without `plant`.
    package static func findings<Transport: SyncTransport>(
        plantingWith plant: ((Transport, String, [UInt8]) async throws -> Void)?,
        _ make: () async throws -> Transport
    ) async throws -> [String] {
        var found: [String] = []
        found += try await roundTrip(try await make())
        found += try await immutable(try await make())
        found += try await sizeLimit(try await make())
        found += try await deletion(try await make())
        found += try await oneOfTwoCreatesWins(try await make())
        found += try await startingAgainKeepsWhatIsThere(try await make())
        found += try await singleCopies(try await make())
        if let plant {
            let transport = try await make()
            found += try await Self.heldCopies(transport) { try await plant(transport, $0, $1) }
        }
        return found
    }

    /// Every transport, whether or not it can hold several copies of a name: an object with one copy is listed with
    /// no copies beside it and fetched as that one copy, and bounds are counted, never thrown.
    public static func singleCopies(_ transport: any SyncTransport) async throws -> [String] {
        var found: [String] = []
        let missing = try await transport.fetchCopies(name, maximumLength: 100, maximumCopies: 4)
        if missing != SyncObjectCopies() { found.append("a missing object has copies: \(missing)") }
        try await transport.create(name, contents: [1, 2, 3])
        let listing = try await transport.listWithCopies(prefix: prefix)
        if Set(listing.names) != [name] { found.append("listWithCopies named \(listing.names)") }
        if !listing.copied.isEmpty { found.append("one object listed with copies: \(listing.copied)") }
        if try await transport.fetchCopies(name, maximumLength: 100, maximumCopies: 4)
            != SyncObjectCopies(copies: [[1, 2, 3]])
        {
            found.append("fetchCopies of one object did not give its bytes once")
        }
        if try await transport.fetchCopies(name, maximumLength: 2, maximumCopies: 4) != SyncObjectCopies(omitted: 1) {
            found.append("a copy over the limit was not counted as omitted")
        }
        return found
    }

    /// A transport that can hold several copies of a name, given a way to put one beside an object (`plant`, which
    /// stands for the provider or for A1): every copy is listed in the count and handed over, the current one first;
    /// the bounds hold per copy; a plain `fetch` still reads the current object; and `delete` removes them all.
    public static func heldCopies(
        _ transport: any SyncTransport, plant: (String, [UInt8]) async throws -> Void
    ) async throws -> [String] {
        var found: [String] = []
        try await transport.create(name, contents: [1])
        try await plant(name, [2, 2])
        try await plant(name, Array(repeating: 3, count: 101))
        let other = SyncObjectLocation.segment(vaultID: vault, author: deviceA, sequence: 2).name
        try await transport.create(other, contents: [9])
        let listing = try await transport.listWithCopies(prefix: prefix)
        if Set(listing.names) != [name, other] { found.append("names with copies listed as \(listing.names)") }
        if listing.copied != [name: 3] { found.append("copies counted as \(listing.copied)") }
        if Set(try await transport.list(prefix: prefix)) != [name, other] { found.append("list changed by copies") }
        let copies = try await transport.fetchCopies(name, maximumLength: 100, maximumCopies: 8)
        if copies != SyncObjectCopies(copies: [[1], [2, 2]], omitted: 1) {
            found.append("copies fetched as \(copies)")
        }
        let bounded = try await transport.fetchCopies(name, maximumLength: 100, maximumCopies: 1)
        if bounded != SyncObjectCopies(copies: [[1]], omitted: 2) { found.append("count bound gave \(bounded)") }
        do {
            let current = try await transport.fetch(name, maximumLength: 100)
            if current != [1] { found.append("fetch is not the current copy") }
        } catch {
            found.append("fetch of the current copy threw \(error)")
        }
        do {
            try await transport.create(name, contents: [7])
            found.append("an object with copies was overwritten")
        } catch SyncTransportError.objectExists {
        } catch {
            found.append("a create over copies threw \(error)")
        }
        try await transport.delete(name)
        let after = try await transport.listWithCopies(prefix: prefix)
        if Set(after.names) != [other] || !after.copied.isEmpty { found.append("copies outlived their object") }
        if try await transport.fetchCopies(name, maximumLength: 100, maximumCopies: 8) != SyncObjectCopies() {
            found.append("copies fetched after deletion")
        }
        return found
    }

    public static func roundTrip(_ transport: any SyncTransport) async throws -> [String] {
        var found: [String] = []
        if try await !transport.list(prefix: prefix).isEmpty { found.append("a new transport lists objects") }
        if try await transport.fetch(name, maximumLength: 100) != nil { found.append("a missing object fetched") }
        try await transport.create(name, contents: [1, 2, 3])
        let other = SyncObjectLocation.snapshot(vaultID: otherVault, author: deviceB, lamport: 9)
        try await transport.create(other.name, contents: [4])
        let account = AccountObjectLocation.vaultDeletion(accountID: vault, vaultID: otherVault, author: deviceB)
        try await transport.create(account.name, contents: [5])
        let listed = try await transport.list(prefix: prefix)
        if listed != [name] { found.append("listing by prefix gave \(listed)") }
        if try await transport.list(prefix: "vault/").count != 2 { found.append("listing vault/ did not give both") }
        if try await transport.list(prefix: "account/") != [account.name] { found.append("account objects not listed") }
        if try await transport.fetch(name, maximumLength: 100) != [1, 2, 3] {
            found.append("bytes did not round-trip")
        }
        if try await transport.fetch(account.name, maximumLength: 100) != [5] { found.append("account object lost") }
        return found
    }

    public static func immutable(_ transport: any SyncTransport) async throws -> [String] {
        var found: [String] = []
        try await transport.create(name, contents: [1])
        do {
            try await transport.create(name, contents: [2])
            found.append("an object was overwritten")
        } catch SyncTransportError.objectExists(let existing) {
            if existing != name { found.append("objectExists named \(existing)") }
        } catch {
            found.append("a second create threw \(error), not objectExists")
        }
        if try await transport.fetch(name, maximumLength: 100) != [1] { found.append("the first object changed") }
        return found
    }

    /// Of two creates of one name at once, one is taken and its bytes are the object; the other is told `objectExists`.
    /// Two of a person's devices never write one name, but one device's app and extension, or a retry, can. Which order
    /// two creates run in is chance, so a transport that looks and then writes can pass one pair; it is asked of
    /// several, the first of them in an empty store.
    public static func oneOfTwoCreatesWins(_ transport: any SyncTransport) async throws -> [String] {
        for sequence: UInt64 in 1...16 {
            let name = SyncObjectLocation.segment(vaultID: vault, author: deviceA, sequence: sequence).name
            let found = try await createsAtOnce(name, in: transport)
            if !found.isEmpty { return found }
        }
        return []
    }

    private static func createsAtOnce(_ name: String, in transport: any SyncTransport) async throws -> [String] {
        @Sendable func creates(_ byte: UInt8) async -> Result<UInt8, any Error> {
            do {
                try await transport.create(name, contents: [byte])
                return .success(byte)
            } catch {
                return .failure(error)
            }
        }
        async let first = creates(1)
        async let second = creates(2)
        let outcomes = await [first, second]
        var found: [String] = []
        let taken = outcomes.compactMap { try? $0.get() }
        if taken.count != 1 { found.append("\(taken.count) of two creates at once were taken") }
        for case .failure(let error) in outcomes where error as? SyncTransportError != .objectExists(name) {
            found.append("the create that lost threw \(error), not objectExists")
        }
        if let held = try await transport.fetch(name, maximumLength: 100), taken.map({ [$0] }).contains(held) {
        } else {
            found.append("the object is not the one whose create was taken")
        }
        return found
    }

    /// `startStoreAgain` makes a store that is gone; over one that is there it takes nothing away (§7.10: another
    /// device may have answered the same question first).
    public static func startingAgainKeepsWhatIsThere(_ transport: any SyncTransport) async throws -> [String] {
        try await transport.create(name, contents: [1])
        try await transport.startStoreAgain()
        return try await transport.fetch(name, maximumLength: 100) == [1]
            ? [] : ["starting the store again lost an object it held"]
    }

    /// An object of exactly the limit is returned, and a longer one refused by name.
    public static func sizeLimit(_ transport: any SyncTransport) async throws -> [String] {
        let contents = [UInt8](repeating: 7, count: 101)
        try await transport.create(name, contents: contents)
        var found: [String] = []
        do {
            if try await transport.fetch(name, maximumLength: 101) != contents {
                found.append("an object of the limit was not returned whole")
            }
        } catch {
            found.append("an object of the limit was not returned whole: \(error)")
        }
        do {
            _ = try await transport.fetch(name, maximumLength: 100)
            found.append("an object over the limit was returned")
        } catch SyncTransportError.objectTooLarge(let refused) where refused == name {
        } catch {
            found.append("an object over the limit threw \(error), not objectTooLarge")
        }
        return found
    }

    /// Deleting takes the object named, once or twice, and no other.
    public static func deletion(_ transport: any SyncTransport) async throws -> [String] {
        let other = SyncObjectLocation.segment(vaultID: vault, author: deviceA, sequence: 2).name
        try await transport.create(other, contents: [2])
        try await transport.create(name, contents: [1])
        try await transport.delete(name)
        try await transport.delete(name)
        var found: [String] = []
        let listed = try await transport.list(prefix: prefix)
        if listed.contains(name) { found.append("a deleted object is still listed") }
        if try await transport.fetch(name, maximumLength: 100) != nil { found.append("a deleted object fetched") }
        let kept = try await transport.fetch(other, maximumLength: 100)
        if !listed.contains(other) || kept != [2] {
            found.append("deleting an object took another")
        }
        return found
    }
}
