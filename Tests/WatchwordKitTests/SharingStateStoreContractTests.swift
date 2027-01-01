import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordKit
import WatchwordLinuxServices
import WatchwordTestSupport

/// One contract, every `SharingStateStore` (docs/02-architecture.md §8.8, §8.10).
@Suite("Sharing state store contract")
struct SharingStateStoreContractTests {
    @Test("the in-memory store meets the contract")
    func inMemory() async throws {
        let found = try await SharingStateStoreContract.violations {
            let store = InMemorySharingStateStore()
            return .init(store: store, second: store, files: .inMemory)
        }
        #expect(found == [])
    }

    @Test("the database meets the contract, across connections")
    func sqlite() async throws {
        let found = try await SharingStateStoreContract.violations {
            let directory = try AuditedDirectory(
                for: .vault, over: NoFileAttributePolicy(), database: SQLiteSharingStore.databaseName)
            let url = directory.root.appendingPathComponent("Watchword/" + SQLiteSharingStore.databaseName)
            return .init(
                store: try SQLiteSharingStore(url: url, attributes: directory.policy),
                second: try SQLiteSharingStore(url: url, attributes: directory.policy), files: directory.files)
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenSharingStateStore.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenSharingStateStore.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenSharingStateStore.Flaw?) async throws -> [String] {
        try await SharingStateStoreContract.findings {
            let store = BrokenSharingStateStore(flaw: flaw)
            return .init(
                store: store, second: flaw == .keepsToItself ? BrokenSharingStateStore(flaw: flaw) : store,
                files: flaw == .createsUnannounced ? try .unannounced() : .inMemory)
        }
    }
}

/// A store that is right but for one thing.
final class BrokenSharingStateStore: SharingStateStore {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case readsNothingAsEmpty = "a new store has a value"
        case dropsAnEmptyValue = "an entry is not what it should be after it was stored"
        case keepsToItself = "an entry is not what it should be after"
        case removesEveryKey = "an entry is not what it should be after one was removed"
        case removesNothing = "a vault whose ledger was removed is listed"
        case listsEveryVault = "a vault with no ledger is listed"
        case listsNoEmptyLedger = "the vaults with a ledger are not the ones listed"
        case listsBackwards = "the vaults are not listed once each in the order of their IDs"
        case listsTwice = "are not listed once each in the order"
        case createsUnannounced = "file existed before it was announced for vault"
    }

    private let flaw: Flaw?
    private let values = LockedValue<[UUID: [SharingStateKey: [UInt8]]]>([:])

    init(flaw: Flaw?) {
        self.flaw = flaw
    }

    func sharedVaultIDs() async throws -> [UUID] {
        let listed = values.withLock { [flaw] in
            $0.filter { _, entries in
                switch flaw {
                case .listsEveryVault: true
                case .listsNoEmptyLedger: entries[.ledger]?.isEmpty == false
                default: entries[.ledger] != nil
                }
            }.keys.sorted { ($0.uuidString < $1.uuidString) != (flaw == .listsBackwards) }
        }
        return flaw == .listsTwice ? listed + listed : listed
    }

    func value(_ key: SharingStateKey, vaultID: UUID) async throws -> [UInt8]? {
        let value = values.withLock { $0[vaultID]?[key] }
        return flaw == .readsNothingAsEmpty ? value ?? [] : value
    }

    func setValue(_ value: [UInt8]?, for key: SharingStateKey, vaultID: UUID) async throws {
        values.withLock { [flaw] in
            switch (flaw, value) {
            case (.removesNothing, nil): break
            case (.removesEveryKey, nil): $0[vaultID] = nil
            case (.dropsAnEmptyValue, []): $0[vaultID, default: [:]][key] = nil
            default: $0[vaultID, default: [:]][key] = value
            }
        }
    }
}
