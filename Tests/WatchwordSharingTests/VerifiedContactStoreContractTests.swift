import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordSharing
import WatchwordTestSupport

/// One contract, every `VerifiedContactStore` (docs/02-architecture.md §8.4).
@Suite("Verified contact store contract")
struct VerifiedContactStoreContractTests {
    @Test("the in-memory store meets the contract")
    func inMemory() async throws {
        let found = try await VerifiedContactStoreContract.violations {
            let store = InMemoryVerifiedContactStore()
            return .init(store: store, second: store, files: .inMemory)
        }
        #expect(found == [])
    }

    @Test("the database meets the contract, across connections")
    func sqlite() async throws {
        let found = try await VerifiedContactStoreContract.violations {
            let directory = try AuditedDirectory(
                for: .vault, over: NoFileAttributePolicy(), database: SQLiteSharingStore.databaseName)
            let url = directory.root.appendingPathComponent("Watchword/" + SQLiteSharingStore.databaseName)
            return .init(
                store: try SQLiteSharingStore(url: url, attributes: directory.policy),
                second: try SQLiteSharingStore(url: url, attributes: directory.policy), files: directory.files)
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenVerifiedContactStore.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenVerifiedContactStore.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenVerifiedContactStore.Flaw?) async throws -> [String] {
        try await VerifiedContactStoreContract.findings {
            let store = BrokenVerifiedContactStore(flaw: flaw)
            return .init(
                store: store, second: flaw == .keepsToItself ? BrokenVerifiedContactStore(flaw: flaw) : store,
                files: flaw == .createsUnannounced ? try .unannounced() : .inMemory)
        }
    }
}

/// A store that is right but for one thing.
final class BrokenVerifiedContactStore: VerifiedContactStore {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case readsNothingAsEmpty = "a new store has a pin"
        case dropsAnEmptyPin = "a pin does not read back as it was saved"
        case keepsToItself = "does not read back as it was saved"
        case keepsTheFirst = "read back as it was saved"
        case findsTheNearest = "a pin was found for another account"
        case removesNothing = "a removed pin is still there"
        case removesEveryPin = "removing a pin took another"
        case createsUnannounced = "file existed before it was announced for vault"
    }

    private let flaw: Flaw?
    private let pins = LockedValue<[UUID: [UInt8]]>([:])

    init(flaw: Flaw?) {
        self.flaw = flaw
    }

    func pin(for accountID: UUID) async throws -> [UInt8]? {
        let pin = pins.withLock { $0[accountID] }
        switch flaw {
        case .readsNothingAsEmpty: return pin ?? []
        case .findsTheNearest: return pin ?? pins.withLock { $0.values.first }
        default: return pin
        }
    }

    func savePin(_ pin: [UInt8], for accountID: UUID) async throws {
        pins.withLock { [flaw] in
            if flaw == .dropsAnEmptyPin, pin.isEmpty { return $0[accountID] = nil }
            if flaw == .keepsTheFirst, $0[accountID] != nil { return }
            $0[accountID] = pin
        }
    }

    func removePin(for accountID: UUID) async throws {
        pins.withLock { [flaw] in
            switch flaw {
            case .removesNothing: break
            case .removesEveryPin: $0 = [:]
            default: $0[accountID] = nil
            }
        }
    }
}
