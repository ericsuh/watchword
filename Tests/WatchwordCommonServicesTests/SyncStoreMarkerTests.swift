import Foundation
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordSync
import WatchwordTestSupport

/// The memory of which remote stores this device has seen exist (docs/02-architecture.md §7.2), which keeps a store the
/// person deleted from being recreated: what the core makes of any marker, and the file marker beyond the port's
/// contract (`SyncStoreMarkerContractTests`).
@Suite("Sync store marker")
struct SyncStoreMarkerTests {
    static func directory() -> URL {
        URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("watchword-marker-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("SyncStores", isDirectory: true)
    }

    @Test(
        "the file marker survives a new instance, refuses names outside its alphabet, and is never unsure towards unseen"
    )
    func file() async throws {
        let directory = Self.directory()
        try await FileSyncStoreMarker(directory: directory, attributes: NoFileAttributePolicy()).markSeen(
            "cloudkit-Watchword")
        let again = FileSyncStoreMarker(directory: directory, attributes: NoFileAttributePolicy())
        #expect(try await again.hasSeen("cloudkit-Watchword"))
        for bad in ["", "a/b", "../x", "a b", String(repeating: "a", count: 65)] {
            await #expect(throws: FileSyncStoreMarker.MarkerNameError.invalid(bad)) { try await again.hasSeen(bad) }
        }
        // Something other than an empty marker under the name (A8, or damage): seen, so nothing is recreated.
        try await again.forget("cloudkit-Other")
        let name = try #require(
            try FileManager.default.contentsOfDirectory(atPath: directory.path).first.map {
                directory.appendingPathComponent($0)
            })
        try FileManager.default.removeItem(at: name)
        try FileManager.default.createDirectory(at: name, withIntermediateDirectories: false)
        #expect(try await again.hasSeen("cloudkit-Watchword"))
    }

    /// Only a store that this device can tell it never saw is one that was never created; `nil` there has a sync make
    /// it. Everything else stops the sync and asks the person (§7.10).
    @Test("a store that is missing was reset, unless this device can tell that it never saw it")
    func missingStore() async throws {
        let marker = InMemorySyncStoreMarker()
        #expect(await marker.wasSeen("cloudkit-Watchword") == false)
        #expect(await marker.missing("cloudkit-Watchword", saidReset: false) == nil)
        #expect(await marker.missing("cloudkit-Watchword", saidReset: true) == .storeReset)
        await marker.markSeen("cloudkit-Watchword")
        #expect(await marker.wasSeen("cloudkit-Watchword"))
        #expect(await marker.missing("cloudkit-Watchword", saidReset: false) == .storeReset)
        #expect(await marker.missing("cloudkit-Watchword", saidReset: true) == .storeReset)
        #expect(await marker.missing("cloudkit-Other", saidReset: false) == nil)
        #expect(await UnreadableMarker().wasSeen("cloudkit-Watchword"))
        #expect(await UnreadableMarker().missing("cloudkit-Watchword", saidReset: false) == .storeReset)
    }

    private struct NotThere: Error { var absence: StoreAbsence? }

    /// An operation over a store, which it finds missing until something makes it.
    private actor Store {
        var isThere = false
        var looks = 0

        func make() { isThere = true }

        func look(_ absence: StoreAbsence? = .missing) throws -> Int {
            looks += 1
            guard isThere else { throw NotThere(absence: absence) }
            return looks
        }
    }

    private static func absence(_ error: any Error) -> StoreAbsence? { (error as? NotThere)?.absence }

    /// Two first operations of one device at once: both find no store, one makes it and marks it, and the other then
    /// hears that it was seen. "Missing" came before "seen", so it says nothing of a deletion.
    @Test("a store made between an operation that missed it and the marker's answer is not taken for deleted")
    func madeInBetween() async throws {
        let (store, marker) = (Store(), InMemorySyncStoreMarker())
        let held = HeldSyncStoreMarker(marker) {
            await store.make()
            await marker.markSeen("cloudkit-Watchword")
        }
        let found = try await held.unlessNeverCreated("cloudkit-Watchword", absence: Self.absence) {
            try await store.look()
        }
        #expect(found == 2)
    }

    @Test("a store seen and still missing is a reset after the second look; one said to be reset, after the first")
    func missingAfterSeen() async throws {
        for (said, looks) in [(StoreAbsence.missing, 2), (.reset, 1)] {
            let (store, marker) = (Store(), InMemorySyncStoreMarker())
            await marker.markSeen("cloudkit-Watchword")
            await #expect(throws: SyncTransportError.storeReset) {
                try await marker.unlessNeverCreated("cloudkit-Watchword", absence: Self.absence) {
                    try await store.look(said)
                }
            }
            #expect(await store.looks == looks)
        }
    }

    @Test("a store never seen is looked for once and was never created; any other error is the operation's own")
    func neverCreated() async throws {
        let (store, marker) = (Store(), InMemorySyncStoreMarker())
        let found = try await marker.unlessNeverCreated("cloudkit-Watchword", absence: Self.absence) {
            try await store.look()
        }
        #expect(found == nil)
        await #expect(throws: NotThere.self) {
            try await marker.unlessNeverCreated("cloudkit-Watchword", absence: Self.absence) {
                try await store.look(nil)
            }
        }
        #expect(await store.looks == 2)
    }

    /// Were it unseen, the transport would make again a store that the person deleted (§7.2).
    @Test("a store the file marker could not look for is seen, and forgetting it is no success")
    func couldNotLook() async throws {
        let marker = FileSyncStoreMarker(
            ancestor: try AttributeFixtures.root(), components: [String(repeating: "a", count: 300)],
            attributes: NoFileAttributePolicy())
        #expect(try await marker.hasSeen("cloudkit-Watchword"))
        #expect(await marker.missing("cloudkit-Watchword", saidReset: false) == .storeReset)
        await #expect(throws: CocoaError.self) { try await marker.forget("cloudkit-Watchword") }
    }

    @Test("a marker is kept as the device's own, in the directory given or below a container")
    func purpose() async throws {
        let below = try AuditedDirectory(for: .deviceLocal, over: NoFileAttributePolicy())
        let inside = try AuditedDirectory(for: .deviceLocal, over: NoFileAttributePolicy())
        for marker in [
            FileSyncStoreMarker(
                ancestor: below.root, components: ["Watchword", "SyncStores"], attributes: below.policy),
            FileSyncStoreMarker(directory: inside.root.appendingPathComponent("SyncStores"), attributes: inside.policy),
        ] {
            try await marker.markSeen("cloudkit-Watchword")
        }
        #expect(AttributeFixtures.names(of: below.policy).prefix(2) == ["Watchword-", "SyncStores-"])
        #expect(AttributeFixtures.names(of: inside.policy).first == "SyncStores-")
        #expect(Set((below.policy.announcements + inside.policy.announcements).map(\.purpose)) == ["deviceLocal"])
    }
}

/// A marker whose memory cannot be read.
private struct UnreadableMarker: SyncStoreMarker {
    struct Unreadable: Error {}

    func hasSeen(_ store: String) async throws -> Bool { throw Unreadable() }
    func markSeen(_ store: String) async throws { throw Unreadable() }
    func forget(_ store: String) async throws { throw Unreadable() }
}
