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

/// Entries crafted to share one quarantine digest (review findings Z39, Z141), as any writer can craft them.
///
/// `SyncEntry.quarantineDigest` is FNV-1a, which has no key: each step is `h = (h ^ byte) * prime` modulo 2^64. Written
/// as `h ^ byte = h + d`, the last `n` bytes add `Σ d[i] * prime^(n - i)` to what the digest would be if every `d` were
/// zero, so two tails share a digest exactly when the difference of their `d` is in the lattice where that sum is zero.
/// Its short vectors are small enough to be written with bytes, whatever the digest was before them. The five below are
/// from an LLL reduction for `n` = 24, a few seconds' work.
public enum CrowdedDigestFixtures {
    static let vectors: [[Int]] = [
        [-2, -1, 3, -1, -1, -4, 0, 2, 1, -3, 2, -1, 0, 2, -1, 0, -1, 1, -2, 1, 1, 0, -1, -1],
        [-1, 2, -2, -1, -1, -2, -2, 2, 0, -4, 0, -3, -1, 0, -2, 1, 0, 1, -1, 4, -2, -1, -1, 0],
        [1, 1, -3, -3, 0, 1, 0, -3, 3, 2, -1, -1, 2, -3, -3, 1, -1, 2, -1, -2, 0, 0, 0, -2],
        [-1, -1, 1, 0, 0, 1, 2, 0, 0, 2, 1, -1, -2, -1, -1, 0, 0, -6, 0, -3, -4, 2, 1, 0],
        [1, -1, 0, 1, 4, -2, 1, -1, -1, 0, -1, 1, 1, 3, 3, -1, -2, -1, 5, 1, 1, -2, 2, 0],
    ]

    /// `count` different entries with one digest: `base`, a live version, with 24 more bytes at the end of its
    /// envelope. Fewer only if `base` leaves too few tails that bytes can write, so a test checks the count.
    public static func entries(_ base: SyncEntry, count: Int) -> [SyncEntry] {
        var found: [SyncEntry] = []
        // Each combination of the vectors with coefficients -1, 0 and 1.
        for combination in 0..<243 where found.count < count {
            var difference = [Int](repeating: 0, count: 24)
            var rest = combination
            for vector in vectors {
                for (index, value) in vector.enumerated() { difference[index] += (rest % 3 - 1) * value }
                rest /= 3
            }
            var hash = base.quarantineDigest
            var tail: [UInt8] = []
            for step in difference {
                let low = Int(hash & 0xFF)
                guard let wanted = UInt8(exactly: low + step) else { break }
                let byte = UInt8(low) ^ wanted
                tail.append(byte)
                hash = (hash ^ UInt64(byte)) &* 0x0000_0100_0000_01B3
            }
            guard tail.count == difference.count else { continue }
            var entry = base
            entry.envelope = (base.envelope ?? []) + tail
            found.append(entry)
        }
        return found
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
