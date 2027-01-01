import Foundation
import WatchwordKit

/// The `SharingStateStore` contract (docs/02-architecture.md §8.8, §8.10; ADR 0012, D2): what a device keeps of a shared
/// vault comes back byte for byte under its vault and key, whichever of the storage's handles asks, and nothing else is
/// touched. Each check returns what it found wrong. `mise-tasks/test/contract-runs.txt` lists every implementation and
/// where it runs.
package enum SharingStateStoreContract {
    package static let port = "SharingStateStore"

    /// One empty storage and two handles on it: for a database, two connections to its file.
    package struct Subject<Store: SharingStateStore> {
        package let store: Store
        package let second: any SharingStateStore
        package let files: CreatedFiles

        package init(store: Store, second: any SharingStateStore, files: CreatedFiles) {
            self.store = store
            self.second = second
            self.files = files
        }

        var handles: [any SharingStateStore] { [store, second] }
    }

    package typealias Factory<Store: SharingStateStore> = () async throws -> Subject<Store>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Store: SharingStateStore>(_ make: Factory<Store>) async throws -> [String] {
        try ContractRun.began(port, by: Store.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Store: SharingStateStore>(_ make: Factory<Store>) async throws -> [String] {
        var found: [String] = []
        found += try await keepsValuesAsGiven(try await make())
        found += try await removesOnlyTheEntryGiven(try await make())
        found += try await listsTheVaultsWithALedger(try await make())
        found += try await asksBeforeCreating(try await make())
        return found
    }

    /// An entry never stored is `nil`. One that was reads back as given, under its own vault and key alone, and is
    /// replaced whole. Most are signed over their bytes, so a byte changed loses a ledger or an unfinished rotation.
    package static func keepsValuesAsGiven<Store: SharingStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        for key in SharingStateKey.allCases where try await subject.store.value(key, vaultID: vaults[0]) != nil {
            found.append("a new store has a value")
        }
        for round in OpaqueBytes.rounds {
            var given: [Entry: [UInt8]] = [:]
            for (index, entry) in entries.enumerated() {
                let value = round(UInt8(index))
                given[entry] = value
                try await subject.store.setValue(value, for: entry.key, vaultID: entry.vault)
            }
            found += try await differences(subject, from: given, after: "it was stored")
        }
        return found
    }

    /// `nil` removes one vault's entry of one key and no other, whether or not it is there.
    package static func removesOnlyTheEntryGiven<Store: SharingStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var given: [Entry: [UInt8]] = [:]
        try await subject.store.setValue(nil, for: .plan, vaultID: vaults[0])
        for (index, entry) in entries.enumerated() {
            given[entry] = [UInt8(index)]
            try await subject.store.setValue([UInt8(index)], for: entry.key, vaultID: entry.vault)
        }
        for _ in 0..<2 {
            try await subject.store.setValue(nil, for: .plan, vaultID: vaults[0])
            given[Entry(vault: vaults[0], key: .plan)] = nil
        }
        return try await differences(subject, from: given, after: "one was removed")
    }

    /// The vaults with a ledger, each once, in the order of the IDs' bytes. One with other entries only is not listed,
    /// nor one whose ledger was removed; an empty ledger is one.
    package static func listsTheVaultsWithALedger<Store: SharingStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        if try await !subject.store.sharedVaultIDs().isEmpty { found.append("a new store lists a vault") }
        for vault in vaults.reversed() {
            for key in SharingStateKey.allCases where key != .ledger {
                try await subject.store.setValue([1], for: key, vaultID: vault)
            }
        }
        if try await !subject.second.sharedVaultIDs().isEmpty { found.append("a vault with no ledger is listed") }
        for vault in vaults.reversed() { try await subject.store.setValue([], for: .ledger, vaultID: vault) }
        for handle in subject.handles {
            let listed = try await handle.sharedVaultIDs()
            if Set(listed) != Set(vaults) {
                found.append("the vaults with a ledger are not the ones listed")
            } else if listed != vaults {
                found.append("the vaults are not listed once each in the order of their IDs")
            }
        }
        try await subject.store.setValue(nil, for: .ledger, vaultID: vaults[1])
        for handle in subject.handles where try await handle.sharedVaultIDs().contains(vaults[1]) {
            found.append("a vault whose ledger was removed is listed")
        }
        return found
    }

    /// Every file and directory was named to the file-attribute policy before it existed (ADR 0012, D1).
    package static func asksBeforeCreating<Store: SharingStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        try await subject.store.setValue([1], for: .ledger, vaultID: vaults[0])
        return try subject.files.violations()
    }

    private struct Entry: Hashable {
        let vault: UUID
        let key: SharingStateKey
    }

    /// In the order of their bytes. The last two differ in one bit.
    private static let vaults = [
        UUID(uuidString: "0A000000-0000-4000-8000-000000000001")!,
        UUID(uuidString: "7F000000-0000-4000-8000-000000000002")!,
        UUID(uuidString: "F0000000-0000-4000-8000-000000000002")!,
        UUID(uuidString: "F0000000-0000-4000-8000-000000000003")!,
    ]

    private static let entries = vaults.flatMap { vault in
        SharingStateKey.allCases.map { Entry(vault: vault, key: $0) }
    }

    private static func differences<Store: SharingStateStore>(
        _ subject: Subject<Store>, from given: [Entry: [UInt8]], after what: String
    ) async throws -> [String] {
        var found: [String] = []
        for handle in subject.handles {
            for entry in entries where try await handle.value(entry.key, vaultID: entry.vault) != given[entry] {
                found.append("an entry is not what it should be after \(what)")
            }
        }
        return found
    }
}
