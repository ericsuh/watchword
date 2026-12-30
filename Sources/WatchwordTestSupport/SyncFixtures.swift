import Foundation
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync

/// The vaults, devices and entries the sync suites use, and what a store or a transport is tested with: shared by
/// `WatchwordSyncTests` and `WatchwordCommonServicesTests`.
public enum SyncFixtures {
    public static let vault = UUID(uuidString: "0A0A0A0A-0000-4000-8000-00000000000A")!
    public static let otherVault = UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!
    public static let deviceA = UUID(uuidString: "D0000000-0000-4000-8000-0000000000A0")!
    public static let deviceB = UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!
    public static let deviceC = UUID(uuidString: "D0000000-0000-4000-8000-0000000000C0")!

    public static func entry(_ n: UInt8, version: UInt64 = 1, device: UUID = deviceA, deleted: Bool = false)
        -> SyncEntry
    {
        SyncEntry(
            recordID: UUID(uuid: (n, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n)), kind: .item,
            keyID: deleted
                ? SyncPayload.zeroUUID : UUID(uuid: (0xEE, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1)),
            version: version, device: device, envelope: deleted ? nil : Array(repeating: n, count: Int(n) + 1))
    }

    public static func payload(entries: [SyncEntry] = [entry(1), entry(2), entry(3, deleted: true)]) -> SyncPayload {
        SyncPayload(
            kind: .segment, vaultID: vault, author: deviceA, number: 7, vector: [deviceA: 6, deviceB: 3],
            entries: entries)
    }
}

public enum StateStoreFixtures {
    public static func temporaryURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("watchword-sync-state-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("sync.sqlite")
    }

    public static func record(_ n: UInt8, version: UInt64 = 3) -> StoredRecord {
        StoredRecord(
            recordID: UUID(uuid: (n, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n)), kind: .item,
            vaultID: SyncFixtures.vault, keyID: UUID(uuid: (0xEE, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1)),
            version: version, deviceID: SyncFixtures.deviceA, envelope: Array(repeating: n, count: 40))
    }

    /// A state with something in every field.
    public static func state() -> SyncState {
        var state = SyncState(vaultID: SyncFixtures.vault)
        state.nextSequence = 9
        state.lastPublishedSequence = 8
        state.merged = [SyncFixtures.deviceA: 8, SyncFixtures.deviceB: 3]
        let key = record(1).key
        state.known = [
            key: RecordStamp(version: 4, device: SyncFixtures.deviceB),
            record(2).key: RecordStamp(version: 7, device: SyncFixtures.deviceA, deleted: true),
        ]
        state.erasures = [
            record(2).key: Erasure(
                stamp: RecordStamp(version: 7, device: SyncFixtures.deviceA, deleted: true), summary: [1, 2, 3])
        ]
        state.published = [key: RecordStamp(version: 3, device: SyncFixtures.deviceA)]
        state.acknowledgements = [SyncFixtures.deviceB: [SyncFixtures.deviceA: 6, SyncFixtures.deviceB: 3]]
        state.publishedAcknowledgement = [SyncFixtures.deviceB: 3]
        let snapshot = SyncObjectLocation.snapshot(
            vaultID: SyncFixtures.vault, author: SyncFixtures.deviceB, lamport: 12)
        state.snapshots = [snapshot: [SyncFixtures.deviceA: 5, SyncFixtures.deviceB: 2]]
        state.snapshotCoverage = [SyncFixtures.deviceA: 5, SyncFixtures.deviceB: 2]
        state.stashUnsaved = true
        state.stashGeneration = 4
        state.retryUnfinished = true
        state.quarantineDropped = [SyncFixtures.deviceB]
        state.quarantineCrowded = 17
        state.collectedThrough = 2
        state.restoredUnpublished = [record(4).key: RecordStamp(version: 2, device: SyncFixtures.deviceB)]
        state.authenticator = [0xA1, 0xA2, 0xA3]
        return state
    }
}

public enum StashFixtures {
    public static let record = UUID(uuidString: "5E000000-0000-4000-8000-000000000001")!
    public static let key = UUID(uuidString: "5E000000-0000-4000-8000-0000000000EE")!

    public static func stash() -> SyncStash {
        var stash = SyncStash()
        stash.insert(
            .init(
                entry: UnknownSyncEntry(
                    recordID: record, rawKind: 77, keyID: key, version: 5, device: SyncFixtures.deviceB,
                    envelope: [4, 5, 6]),
                author: SyncFixtures.deviceB))
        stash.insert(
            .init(
                entry: UnknownSyncEntry(
                    recordID: record, rawKind: 10, keyID: SyncPayload.zeroUUID, version: 6,
                    device: SyncFixtures.deviceA,
                    envelope: nil, erasure: [8]),
                author: SyncFixtures.deviceB))
        stash.overflow = [SyncFixtures.deviceC: [12, 99]]
        return stash
    }
}

public enum TransportFixtures {
    public static func temporaryRoot() -> URL {
        URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("watchword-sync-\(UUID().uuidString)", isDirectory: true)
    }

    public static let name = SyncObjectLocation.segment(
        vaultID: SyncFixtures.vault, author: SyncFixtures.deviceA, sequence: 1
    )
    .name
    public static let prefix = SyncObjectLocation.vaultPrefix(SyncFixtures.vault)
}
