import Foundation
import WatchwordSync

/// The `SyncStoreMarker` contract (docs/02-architecture.md §7.2; ADR 0012, D2): a remote store is seen from when it was
/// marked until it is forgotten, whichever of the storage's handles asks. One forgotten by itself would be created again
/// after the person deleted it, and one seen by itself would never be created. Each check returns what it found wrong.
/// `mise-tasks/test/contract-runs.txt` lists every implementation and where it runs.
package enum SyncStoreMarkerContract {
    package static let port = "SyncStoreMarker"

    /// One storage nothing was ever marked in, and two handles on it.
    package struct Subject<Marker: SyncStoreMarker> {
        package let marker: Marker
        package let second: any SyncStoreMarker
        package let files: CreatedFiles

        package init(marker: Marker, second: any SyncStoreMarker, files: CreatedFiles) {
            self.marker = marker
            self.second = second
            self.files = files
        }

        var handles: [any SyncStoreMarker] { [marker, second] }
    }

    package typealias Factory<Marker: SyncStoreMarker> = () async throws -> Subject<Marker>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Marker: SyncStoreMarker>(_ make: Factory<Marker>) async throws -> [String] {
        try ContractRun.began(port, by: Marker.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Marker: SyncStoreMarker>(_ make: Factory<Marker>) async throws -> [String] {
        var found: [String] = []
        found += try await remembersTheStoresMarked(try await make())
        found += try await forgetsOnlyTheStoreGiven(try await make())
        found += try await asksBeforeCreating(try await make())
        return found
    }

    /// A store is unseen until it is marked, and seen after, marked once or twice. No other is, however like it.
    package static func remembersTheStoresMarked<Marker: SyncStoreMarker>(
        _ subject: Subject<Marker>
    ) async throws -> [String] {
        var found: [String] = []
        for store in stores where try await subject.marker.hasSeen(store) {
            found.append("a new marker has seen a store")
        }
        for (index, store) in stores.enumerated() {
            for _ in 0...(index % 2) { try await subject.marker.markSeen(store) }
            for handle in subject.handles {
                for (other, name) in stores.enumerated() where try await handle.hasSeen(name) != (other <= index) {
                    found.append(other <= index ? "a store marked is not seen" : "a store not marked is seen")
                }
            }
        }
        return found
    }

    /// Forgetting once is enough, however often it was marked; a store never marked is no error; every other stays.
    package static func forgetsOnlyTheStoreGiven<Marker: SyncStoreMarker>(
        _ subject: Subject<Marker>
    ) async throws -> [String] {
        var found: [String] = []
        try await subject.marker.forget(stores[0])
        for store in stores + stores { try await subject.marker.markSeen(store) }
        for (index, store) in stores.enumerated() {
            try await subject.marker.forget(store)
            for handle in subject.handles {
                for (other, name) in stores.enumerated() where try await handle.hasSeen(name) != (other > index) {
                    found.append(other > index ? "forgetting a store took another" : "a store forgotten is still seen")
                }
            }
        }
        return found
    }

    /// Every file and directory was named to the file-attribute policy before it existed (ADR 0012, D1).
    package static func asksBeforeCreating<Marker: SyncStoreMarker>(
        _ subject: Subject<Marker>
    ) async throws -> [String] {
        for store in stores { try await subject.marker.markSeen(store) }
        return try subject.files.violations()
    }

    /// Names a store may have (the port's documentation), each alike another: by case, by its beginning, by its last
    /// character, and the longest.
    private static let stores = [
        "cloudkit-Watchword", "cloudkit-watchword", "cloudkit-Watchwor", "cloudkit-Watchword2", "2",
        String(repeating: "a", count: 63), String(repeating: "a", count: 64),
    ]
}
