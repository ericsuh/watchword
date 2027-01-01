import Foundation
import WatchwordKit

/// The `DeviceLocalStore` contract (docs/02-architecture.md §13.8; ADR 0012, D2): a record comes back byte for byte under
/// its name, whichever of the storage's handles asks, until it is replaced or deleted, and `deleteAll` leaves none. Each
/// check returns what it found wrong. `mise-tasks/test/contract-runs.txt` lists every implementation and where it runs.
package enum DeviceLocalStoreContract {
    package static let port = "DeviceLocalStore"

    /// One storage nothing was ever written to, and two handles on it.
    package struct Subject<Store: DeviceLocalStore> {
        package let store: Store
        package let second: any DeviceLocalStore
        package let files: CreatedFiles

        package init(store: Store, second: any DeviceLocalStore, files: CreatedFiles) {
            self.store = store
            self.second = second
            self.files = files
        }
    }

    package typealias Factory<Store: DeviceLocalStore> = () async throws -> Subject<Store>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Store: DeviceLocalStore>(_ make: Factory<Store>) async throws -> [String] {
        try ContractRun.began(port, by: Store.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Store: DeviceLocalStore>(_ make: Factory<Store>) async throws -> [String] {
        var found: [String] = []
        found += try await keepsRecordsAsGiven(try await make())
        found += try await deletesOnlyTheRecordsGiven(try await make())
        found += try await deletesEverything(try await make())
        found += try await asksBeforeCreating(try await make())
        return found
    }

    /// A name nothing was written under has no record. A record reads back as given, under its own name, and is
    /// replaced whole: it is sealed, so with one byte changed or left over it is none.
    package static func keepsRecordsAsGiven<Store: DeviceLocalStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        if try await subject.store.read(names[0]) != nil { found.append("a new store has a record") }
        for round in OpaqueBytes.rounds {
            for (index, name) in names.dropLast().enumerated() {
                try await subject.store.write(round(UInt8(index)), as: name)
            }
            for handle in [subject.store, subject.second] as [any DeviceLocalStore] {
                for (index, name) in names.dropLast().enumerated()
                where try await handle.read(name) != round(UInt8(index)) {
                    found.append("a record does not read back as it was written")
                }
                if try await handle.read(names[2]) != nil { found.append("a record was found under another name") }
            }
        }
        return found
    }

    /// Deleting takes the records named and no other. A name with no record is no error, nor is no name, nor a store
    /// nothing was written to.
    package static func deletesOnlyTheRecordsGiven<Store: DeviceLocalStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        try await subject.store.delete([names[0]])
        for name in names { try await subject.store.write([1], as: name) }
        try await subject.store.delete([])
        try await subject.store.delete([absent, names[0], names[1]])
        try await subject.store.delete([names[1]])
        for handle in [subject.store, subject.second] as [any DeviceLocalStore] {
            for name in names.dropLast() where try await handle.read(name) != nil {
                found.append("a deleted record is still there")
            }
            if try await handle.read(names[2]) != [1] { found.append("deleting took a record it was not given") }
        }
        return found
    }

    /// `deleteAll` takes every record, whichever handle wrote it (the account is being erased, PRD F10.3), and the
    /// store takes records afterwards. With nothing there it does nothing.
    package static func deletesEverything<Store: DeviceLocalStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        try await subject.store.deleteAll()
        for name in names.dropLast() { try await subject.store.write([1], as: name) }
        try await subject.second.write([2], as: names[2])
        try await subject.store.deleteAll()
        for handle in [subject.store, subject.second] as [any DeviceLocalStore] {
            for name in names where try await handle.read(name) != nil { found.append("deleteAll left a record") }
        }
        try await subject.store.deleteAll()
        for handle in [subject.store, subject.second] as [any DeviceLocalStore] {
            try await handle.write([3], as: names[0])
            if try await subject.store.read(names[0]) != [3] { found.append("a store erased takes no record") }
            try await subject.store.delete([names[0]])
        }
        return found
    }

    /// Every file and directory was named to the file-attribute policy before it existed (ADR 0012, D1): a record
    /// written over another, too.
    package static func asksBeforeCreating<Store: DeviceLocalStore>(_ subject: Subject<Store>) async throws -> [String]
    {
        try await subject.store.write([1], as: names[0])
        var found = try await subject.files.violations(replacing: { try await subject.store.write([2], as: names[0]) })
        try await subject.store.write([1], as: names[1])
        found += try subject.files.violations()
        return found
    }

    /// The last two differ in one bit.
    private static let names = [
        UUID(uuidString: "0A000000-0000-4000-8000-000000000001")!,
        UUID(uuidString: "F0000000-0000-4000-8000-000000000002")!,
        UUID(uuidString: "F0000000-0000-4000-8000-000000000003")!,
    ]
    private static let absent = UUID(uuidString: "77000000-0000-4000-8000-000000000004")!
}

/// The contents a contract stores where the port takes opaque bytes: each round replaces the one before it, and `index`
/// tells one entry's from another's.
enum OpaqueBytes {
    static let rounds: [@Sendable (UInt8) -> [UInt8]] = [
        { Array(repeating: $0, count: 70_000) + [$0] },
        { index in (0...255).map { $0 ^ index } },
        { [$0] },
        { _ in [] },
        { [0, $0, 0] },
    ]
}
