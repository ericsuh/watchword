import Foundation
import WatchwordModel
import WatchwordStore

/// A record version's identity for sync: its Lamport version, the device that wrote it, and whether it is a deletion.
/// Ordered by version, then device ID byte by byte (docs/02-architecture.md §7.1); at an identical (version, device) a
/// deletion orders after a live version, so even a device that wrote both resolves the same way everywhere.
public struct RecordStamp: Hashable, Sendable, Comparable {
    public var version: UInt64
    public var device: UUID
    public var deleted: Bool

    public init(version: UInt64, device: UUID, deleted: Bool = false) {
        self.version = version
        self.device = device
        self.deleted = deleted
    }

    public init(_ record: StoredRecord) {
        self.init(version: record.version, device: record.deviceID)
    }

    public static func < (lhs: RecordStamp, rhs: RecordStamp) -> Bool {
        if lhs.version != rhs.version { return lhs.version < rhs.version }
        if lhs.device != rhs.device { return lhs.device.precedes(rhs.device) }
        return !lhs.deleted && rhs.deleted
    }

    public var revision: Revision {
        Revision(version: version, device: device)
    }
}

/// A deletion of a record, and what its author had seen of it (`RecordMerger.erasureSummary`).
public struct Erasure: Sendable, Hashable {
    public var stamp: RecordStamp
    public var summary: [UInt8]

    public init(stamp: RecordStamp, summary: [UInt8]) {
        self.stamp = stamp
        self.summary = summary
    }
}

/// What every sync format says the same way about a record: its bytes on the wire and how large its parts may be.
public enum RecordFormat {
    /// One record envelope; an item is at most 1 MiB of plaintext (`ItemCodec`), so this is generous.
    public static let maximumEntryEnvelopeLength = 2 << 20
    /// An erasure summary is a version vector: one entry per device that ever wrote the record.
    public static let maximumErasureLength = 64 << 10

    static func bytes(_ id: UUID) -> [UInt8] {
        let u = id.uuid
        return [u.0, u.1, u.2, u.3, u.4, u.5, u.6, u.7, u.8, u.9, u.10, u.11, u.12, u.13, u.14, u.15]
    }

    static func littleEndian<T: FixedWidthInteger>(_ value: T) -> [UInt8] {
        (0..<(T.bitWidth / 8)).map { UInt8(truncatingIfNeeded: value >> (8 * $0)) }
    }
}
