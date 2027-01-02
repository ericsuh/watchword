import Foundation

/// What decides whether a payload of one record kind opens on this build, beyond the key: the bytes a band merger of a
/// kind other than an item answers as its `BandRecordMerger.admissionEpoch` (docs/02-architecture.md §7.11).
/// `ItemCodec.Admission` is the item's, which has vocabularies as well. Built from the values the codec enforces, never
/// asserted beside them, so that it moves with every build that may open what this one refused.
struct RecordAdmission: Hashable, Sendable {
    /// Four bytes that name the kind's codec, so that two kinds' admissions never give the same bytes.
    var tag: String
    /// The versions this build reads, not the one it writes.
    var schemaVersions: ClosedRange<UInt64>
    /// The codec's limits, in the codec's own fixed order.
    var limits: [Int]
    /// The codec's decoding rules that none of the above names, as `ItemCodec.decodingRevision` is the item's.
    var decodingRevision: UInt64

    /// Opaque bytes, compared for equality only: the tag, then integers at fixed width, the limits behind their count.
    var epoch: [UInt8] {
        let integers =
            [schemaVersions.lowerBound, schemaVersions.upperBound, decodingRevision, UInt64(limits.count)]
            + limits.map { UInt64(clamping: $0) }
        return Array(tag.utf8)
            + integers.flatMap { value in (0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) } }
    }
}
