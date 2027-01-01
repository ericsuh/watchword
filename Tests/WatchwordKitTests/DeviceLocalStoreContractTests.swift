import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordKit
import WatchwordLinuxServices
import WatchwordTestSupport

/// One contract, every `DeviceLocalStore` (docs/02-architecture.md §13.8).
@Suite("Device-local store contract")
struct DeviceLocalStoreContractTests {
    @Test("the in-memory store meets the contract")
    func inMemory() async throws {
        let found = try await DeviceLocalStoreContract.violations {
            let store = InMemoryDeviceLocalStore()
            return .init(store: store, second: store, files: .inMemory)
        }
        #expect(found == [])
    }

    @Test("the files meet the contract, across two stores on one directory")
    func files() async throws {
        let found = try await DeviceLocalStoreContract.violations {
            let directory = try AuditedDirectory(for: .deviceLocal, over: NoFileAttributePolicy())
            func store() -> FileDeviceLocalStore {
                FileDeviceLocalStore(
                    ancestor: directory.root, components: ["Watchword", "DeviceLocal"], attributes: directory.policy)
            }
            return .init(store: store(), second: store(), files: directory.files)
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenDeviceLocalStore.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenDeviceLocalStore.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenDeviceLocalStore.Flaw?) async throws -> [String] {
        try await DeviceLocalStoreContract.findings {
            let store = BrokenDeviceLocalStore(flaw: flaw)
            return .init(
                store: store, second: flaw == .keepsToItself ? BrokenDeviceLocalStore(flaw: flaw) : store,
                files: try files(of: flaw))
        }
    }
    private func files(of flaw: BrokenDeviceLocalStore.Flaw?) throws -> CreatedFiles {
        switch flaw {
        case .createsUnannounced: try .unannounced()
        case .announcesOnce: try .announcedOnce()
        default: .inMemory
        }
    }
}

/// A store that is right but for one thing.
final class BrokenDeviceLocalStore: DeviceLocalStore {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case readsNothingAsEmpty = "a new store has a record"
        case writesOverTheStart = "a record does not read back as it was written"
        case keepsToItself = "does not read back as it was written"
        case findsTheNearest = "a record was found under another name"
        case deletesTheFirstNamed = "a deleted record is still there"
        case deletesEveryRecord = "deleting took a record it was not given"
        case leavesTheLastWritten = "deleteAll left a record"
        case closesOnceErased = "a store erased takes no record"
        case createsUnannounced = "file existed before it was announced for vault"
        case announcesOnce = "file was written over without being announced again for vault"
    }

    private struct Storage {
        var records: [UUID: [UInt8]] = [:]
        var last: UUID?
        var erased = false
    }

    private let flaw: Flaw?
    private let storage = LockedValue(Storage())

    init(flaw: Flaw?) {
        self.flaw = flaw
    }

    func read(_ name: UUID) async throws -> [UInt8]? {
        storage.withLock { [flaw] in
            switch flaw {
            case .readsNothingAsEmpty: $0.records[name] ?? []
            case .findsTheNearest: $0.records[name] ?? $0.records.values.first
            default: $0.records[name]
            }
        }
    }

    func write(_ bytes: [UInt8], as name: UUID) async throws {
        storage.withLock { [flaw] in
            if flaw == .closesOnceErased, $0.erased { return }
            let longer = flaw == .writesOverTheStart ? $0.records[name]?.dropFirst(bytes.count) ?? [] : []
            $0.records[name] = bytes + longer
            $0.last = name
        }
    }

    func delete(_ names: [UUID]) async throws {
        storage.withLock { [flaw] in
            if flaw == .deletesEveryRecord { $0.records = [:] }
            for name in flaw == .deletesTheFirstNamed ? Array(names.prefix(1)) : names { $0.records[name] = nil }
        }
    }

    func deleteAll() async throws {
        storage.withLock { [flaw] in
            let last = $0.last
            $0.records = flaw == .leavesTheLastWritten ? $0.records.filter { $0.key == last } : [:]
            $0.erased = true
        }
    }
}
