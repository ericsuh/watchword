import Foundation
import WatchwordSharing

/// The `VerifiedContactStore` contract (docs/02-architecture.md §8.4; ADR 0012, D2): a pin comes back byte for byte under
/// its account, whichever of the storage's handles asks, until it is replaced or removed. Each check returns what it found
/// wrong. `mise-tasks/test/contract-runs.txt` lists every implementation and where it runs.
package enum VerifiedContactStoreContract {
    package static let port = "VerifiedContactStore"

    /// One empty storage and two handles on it: for a database, two connections to its file.
    package struct Subject<Store: VerifiedContactStore> {
        package let store: Store
        package let second: any VerifiedContactStore
        package let files: CreatedFiles

        package init(store: Store, second: any VerifiedContactStore, files: CreatedFiles) {
            self.store = store
            self.second = second
            self.files = files
        }
    }

    package typealias Factory<Store: VerifiedContactStore> = () async throws -> Subject<Store>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Store: VerifiedContactStore>(_ make: Factory<Store>) async throws -> [String] {
        try ContractRun.began(port, by: Store.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Store: VerifiedContactStore>(_ make: Factory<Store>) async throws -> [String] {
        var found: [String] = []
        found += try await keepsPinsAsGiven(try await make())
        found += try await removesOnlyThePinGiven(try await make())
        found += try await asksBeforeCreating(try await make())
        return found
    }

    /// An account never pinned has none. A pin reads back as given under its own account, and is replaced whole: it is
    /// signed over its bytes, so with one changed the contact is unverified again.
    package static func keepsPinsAsGiven<Store: VerifiedContactStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        if try await subject.store.pin(for: accounts[0]) != nil { found.append("a new store has a pin") }
        for round in OpaqueBytes.rounds {
            for (index, account) in accounts.dropLast().enumerated() {
                try await subject.store.savePin(round(UInt8(index)), for: account)
            }
            for handle in [subject.store, subject.second] as [any VerifiedContactStore] {
                for (index, account) in accounts.dropLast().enumerated()
                where try await handle.pin(for: account) != round(UInt8(index)) {
                    found.append("a pin does not read back as it was saved")
                }
                if try await handle.pin(for: accounts[2]) != nil { found.append("a pin was found for another account") }
            }
        }
        return found
    }

    /// Removing takes one account's pin, whether or not it has one, and no other.
    package static func removesOnlyThePinGiven<Store: VerifiedContactStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        try await subject.store.removePin(for: accounts[0])
        for account in accounts { try await subject.store.savePin([1], for: account) }
        for _ in 0..<2 { try await subject.store.removePin(for: accounts[1]) }
        for handle in [subject.store, subject.second] as [any VerifiedContactStore] {
            if try await handle.pin(for: accounts[1]) != nil { found.append("a removed pin is still there") }
            for other in [accounts[0], accounts[2]] where try await handle.pin(for: other) != [1] {
                found.append("removing a pin took another")
            }
        }
        return found
    }

    /// Every file and directory was named to the file-attribute policy before it existed (ADR 0012, D1).
    package static func asksBeforeCreating<Store: VerifiedContactStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        try await subject.store.savePin([1], for: accounts[0])
        return try subject.files.violations()
    }

    /// The last two differ in one bit.
    private static let accounts = [
        UUID(uuidString: "0A000000-0000-4000-8000-000000000001")!,
        UUID(uuidString: "F0000000-0000-4000-8000-000000000002")!,
        UUID(uuidString: "F0000000-0000-4000-8000-000000000003")!,
    ]
}
