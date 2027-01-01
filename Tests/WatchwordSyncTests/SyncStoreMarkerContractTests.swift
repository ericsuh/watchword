import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordSync
import WatchwordTestSupport

/// One contract, every `SyncStoreMarker` (docs/02-architecture.md §7.2).
@Suite("Sync store marker contract")
struct SyncStoreMarkerContractTests {
    @Test("the in-memory marker meets the contract")
    func inMemory() async throws {
        let found = try await SyncStoreMarkerContract.violations {
            let marker = InMemorySyncStoreMarker()
            return .init(marker: marker, second: marker, files: .inMemory)
        }
        #expect(found == [])
    }

    @Test("the files meet the contract, across two markers on one directory")
    func files() async throws {
        let found = try await SyncStoreMarkerContract.violations {
            let directory = try AuditedDirectory(for: .deviceLocal, over: NoFileAttributePolicy())
            func marker() -> FileSyncStoreMarker {
                FileSyncStoreMarker(
                    ancestor: directory.root, components: ["Watchword", "SyncStores"], attributes: directory.policy)
            }
            return .init(marker: marker(), second: marker(), files: directory.files)
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenSyncStoreMarker.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenSyncStoreMarker.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenSyncStoreMarker.Flaw?) async throws -> [String] {
        try await SyncStoreMarkerContract.findings {
            let store = BrokenSyncStoreMarker(flaw: flaw)
            return .init(
                marker: store, second: flaw == .keepsToItself ? BrokenSyncStoreMarker(flaw: flaw) : store,
                files: flaw == .createsUnannounced ? try .unannounced() : .inMemory)
        }
    }
}

/// A marker that is right but for one thing.
final class BrokenSyncStoreMarker: SyncStoreMarker {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case seesEveryStore = "a new marker has seen a store"
        case keepsToItself = "a store marked is not seen"
        case changesItsMind = "a store marked is not"
        case ignoresCase = "a store not marked is seen"
        case matchesTheBeginning = "not marked is seen"
        case cutsLongNames = "a store not marked is"
        case forgetsOneMark = "a store forgotten is still seen"
        case forgetsEveryStore = "forgetting a store took another"
        case createsUnannounced = "file existed before it was announced for vault"
    }

    private let flaw: Flaw?
    private let marks = LockedValue<[String: Int]>([:])

    init(flaw: Flaw?) {
        self.flaw = flaw
    }

    private func key(_ store: String) -> String {
        switch flaw {
        case .ignoresCase: store.lowercased()
        case .cutsLongNames: String(store.prefix(63))
        default: store
        }
    }

    func hasSeen(_ store: String) async throws -> Bool {
        let name = key(store)
        return marks.withLock { [flaw] in
            switch flaw {
            case .seesEveryStore: true
            case .matchesTheBeginning: $0.keys.contains { $0.hasPrefix(name) }
            default: $0[name] != nil
            }
        }
    }

    func markSeen(_ store: String) async throws {
        let name = key(store)
        marks.withLock { [flaw] in
            // A second mark takes the first back.
            if flaw == .changesItsMind, $0[name] != nil { return $0[name] = nil }
            $0[name, default: 0] += 1
        }
    }

    func forget(_ store: String) async throws {
        let name = key(store)
        marks.withLock { [flaw] in
            switch flaw {
            case .forgetsEveryStore: $0 = [:]
            case .forgetsOneMark: $0[name] = $0[name].flatMap { $0 > 1 ? $0 - 1 : nil }
            default: $0[name] = nil
            }
        }
    }
}
