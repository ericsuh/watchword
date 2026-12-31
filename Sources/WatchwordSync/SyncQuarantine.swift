import Foundation
import WatchwordStore

/// How much one vault's quarantine holds, by the device each kept version names as its writer
/// (`SyncStateStore.quarantineUsage`). The engine holds the quarantine to `SyncConfiguration`'s caps with it, and
/// writes no ordinary snapshot while a trusted device's version is in it (review findings Z26 and Z27).
public struct QuarantineUsage: Sendable, Hashable {
    public struct Share: Sendable, Hashable {
        public var entries = 0
        public var bytes = 0

        public init(entries: Int = 0, bytes: Int = 0) {
            self.entries = entries
            self.bytes = bytes
        }
    }

    public var devices: [UUID: Share] = [:]

    public init(devices: [UUID: Share] = [:]) {
        self.devices = devices
    }

    /// What one device's share is counted as at most: well past every cap, far below `Int.max`.
    package static let maximumCountedBytes = 1 << 40

    /// The sum of what a store holds, from each entry's writing device and stored size, `nil` for a size that is no
    /// integer. The sizes come from a local file (A8). One that no entry can have (that, negative, or past
    /// `maximumCountedBytes`) makes its device's share full, never room, whatever its other entries say, and counting
    /// never fails for one: a full share is past the vault's cap too, so the engine keeps nothing more aside in the
    /// vault, of any device (review findings Z39 and Z297).
    package init(held entries: some Sequence<(device: UUID, size: Int64?)>) {
        for (device, size) in entries {
            let believed = size.flatMap { Int(exactly: $0) }.flatMap { $0 < 0 ? nil : $0 } ?? Self.maximumCountedBytes
            let share = devices[device] ?? Share()
            devices[device] = Share(
                entries: Self.adding(share.entries, 1),
                bytes: min(Self.adding(share.bytes, believed), Self.maximumCountedBytes))
        }
    }

    /// Sums saturate: the counts come from a local file (A8), and a total that would overflow reads as full rather
    /// than trapping (review finding Z39).
    public var entries: Int {
        devices.values.reduce(0) { Self.adding($0, $1.entries) }
    }

    public var bytes: Int {
        devices.values.reduce(0) { Self.adding($0, $1.bytes) }
    }

    public mutating func add(_ entry: SyncEntry) {
        var share = devices[entry.device] ?? Share()
        share.entries = Self.adding(share.entries, 1)
        share.bytes = Self.adding(share.bytes, entry.storedLength)
        devices[entry.device] = share
    }

    static func adding(_ a: Int, _ b: Int) -> Int {
        let (sum, overflow) = a.addingReportingOverflow(b)
        return overflow ? .max : sum
    }
}

/// How an entry comes to be kept in the quarantine, and so whether a store adds it: decided here for every
/// `SyncStateStore`, which asks inside the step that writes (docs/02-architecture.md §7.5).
///
/// An entry is kept once. It is held already where one equal to it in every field is: two that differ in a byte are two.
package enum QuarantineAdmission: Sendable, Hashable {
    /// Refused or held aside by the engine (`SyncStateStore.quarantine`): the log can offer it again.
    case setAside
    /// About to leave the record store by a take-out (`SyncStateStore.quarantineTakenOut`): nothing can offer it again,
    /// so no cap refuses it (review finding Z299).
    case takenOut

    /// The most kept entries one digest may name (review finding Z39), for a store that finds an entry by
    /// `SyncEntry.quarantineDigest`. FNV-1a is not keyed, so a writer can make entries that share one; each lookup then
    /// compares, and reads, every row under it. Sixty-four bits collide by chance with odds that never arise in a
    /// quarantine of thousands, so a digest named more often than this is someone's doing: nothing more is kept under
    /// it, and a lookup reads no more than this many rows beside those a take-out kept. Of those a member can have
    /// crafted only versions that no segment recorded on this device carried, and whoever holds a device of this
    /// account unlocked its own, until it is revoked (docs/02-architecture.md §8.10 says which, and what they cost).
    package static let maximumEntriesPerDigest = 16

    /// Whether the store adds the entry.
    ///
    /// - Parameters:
    ///   - held: Whether it holds the entry.
    ///   - sharingItsDigest: How many of the entries it holds have the entry's digest; asked only where it matters. 0 for
    ///     a store that finds an entry by all of it.
    package func adds(held: Bool, sharingItsDigest: @autoclosure () throws -> Int) rethrows -> Bool {
        guard !held else { return false }
        switch self {
        case .setAside: return try sharingItsDigest() < Self.maximumEntriesPerDigest
        case .takenOut: return true
        }
    }
}

extension SyncEntry {
    /// What keeping the entry costs: its envelope, or a deletion's erasure summary.
    public var storedLength: Int {
        (envelope?.count ?? 0) + erasure.count
    }

    /// A 64-bit FNV-1a digest of every field, for the indexed column a persistent quarantine finds a duplicate by
    /// (review finding Z27). Not cryptography and not trusted: two entries with one digest are told apart by comparing
    /// them, so a collision costs a comparison and nothing else.
    public var quarantineDigest: UInt64 {
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        func mix(_ bytes: some Sequence<UInt8>) {
            for byte in bytes { hash = (hash ^ UInt64(byte)) &* 0x0000_0100_0000_01B3 }
        }
        mix(recordID.byteArray)
        mix([kind.rawValue])
        mix(keyID.byteArray)
        mix((0..<8).map { UInt8(truncatingIfNeeded: version >> (8 * $0)) })
        mix(device.byteArray)
        mix([envelope == nil ? 0 : 1])
        mix(envelope ?? [])
        mix(erasure)
        return hash
    }
}
