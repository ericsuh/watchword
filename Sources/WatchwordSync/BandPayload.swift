import Foundation
import WatchwordEnvelope
import WatchwordStore

public enum BandFormatError: Error, Equatable, Sendable {
    case truncated
    case badMagic
    /// A band or container of a later format: refused alone, and the report says a newer version is needed
    /// (docs/adr/0011-state-based-sync.md, "Kinds a reader does not know").
    case laterFormat(UInt8)
    case unsupportedBandCount(Int)
    /// A record of a critical kind this reader does not carry: the band is refused alone (ADR 0009, ADR 0011), and the
    /// report says a newer version is needed.
    case unsupportedRecordKind(UInt8)
    /// A record of a kind this version knows and that is never a record (a segment, a snapshot, a band, a key wrap):
    /// the band is malformed, and a newer version would not help (review finding 18).
    case notARecordKind(UInt8)
    case unknownFlags(UInt8)
    /// Entries out of order or repeated byte for byte: one canonical encoding per band.
    case notCanonical
    /// A declared count larger than the bytes that remain could hold; refused before allocating (SEC9).
    case countTooLarge
    case entryTooLarge(Int)
    case erasureTooLarge(Int)
    case signatureTooLong(Int)
    case trailingBytes
    /// A record with neither a version nor an erasure, a version 0, or an index outside the count.
    case malformedEntry
}

/// One record's joined state in a band (docs/adr/0011-state-based-sync.md, "Band contents and integrity",
/// "Deletions"): its live version as the sealed record envelope the merger already understands, the join of every
/// erasure of it this device knows, or both (a version kept after a deletion beside the deletion). A tombstone is an
/// entry with an erasure and no version.
public struct BandRecord: Sendable, Hashable {
    public var key: RecordKey
    /// The live version: key, version, writing device and envelope, as the store holds it. `nil` for a tombstone.
    public var row: StoredRecord?
    /// The join of every erasure of the record (`RecordMerger.joinErasureSummaries`), stamped with the latest.
    public var erasure: Erasure?

    public init(key: RecordKey, row: StoredRecord?, erasure: Erasure?) {
        self.key = key
        self.row = row
        self.erasure = erasure
    }
}

/// A record of an ignorable kind a reader does not carry (ADR 0009), kept byte for byte as its band encoded it (review
/// finding N5), as the log engine's `SyncStash` keeps one: the reader can neither open nor merge it, but carries it on
/// in its own bands where no other device would (the hand-on), and a reader that carries the kind reads it as any other
/// record.
public struct OpaqueBandRecord: Sendable, Hashable {
    public var recordID: UUID
    public var rawKind: UInt8
    /// The entry after its kind, exactly as encoded: the flags, then the live version and the erasure.
    public var entry: [UInt8]
    /// The higher of its live version and its erasure's stamp: what U5's ceiling bounds, and what tells a carrier's
    /// later entry from an earlier one.
    public var version: UInt64

    public init(recordID: UUID, rawKind: UInt8, entry: [UInt8], version: UInt64) {
        self.recordID = recordID
        self.rawKind = rawKind
        self.entry = entry
        self.version = version
    }

    /// What the entry takes in a band and in the stash: its record ID, its kind and the entry itself.
    public var storedLength: Int {
        16 + 1 + entry.count
    }

    /// The order a band holds its entries in: by record ID, then kind, then the entry's bytes (several entries of one
    /// record and kind are kept side by side where the writer could not join them, review finding NEW-6).
    static func precedes(_ a: (UUID, UInt8, [UInt8]), _ b: (UUID, UInt8, [UInt8])) -> Bool {
        if a.0 != b.0 { return a.0.precedes(b.0) }
        if a.1 != b.1 { return a.1 < b.1 }
        return a.2.lexicographicallyPrecedes(b.2)
    }
}

extension OpaqueBandRecord {
    /// A record of a kind this device carries, as a band encodes it: how the stash keeps a version this device could
    /// not join (review finding R6-1), the same bytes a reader that passes the kind over keeps.
    public init(_ record: BandRecord) {
        self.init(
            recordID: record.key.recordID, rawKind: record.key.kind.rawValue, entry: BandPayload.entry(record),
            version: max(record.row?.version ?? 0, record.erasure?.stamp.version ?? 0))
    }
}

/// The plaintext of a band (ADR 0011, decision 1). It travels sealed under the vault key in an envelope of kind
/// `.syncBand`, inside a `BandObject`. Prototype phase 1.
///
/// Binary, little-endian, one canonical encoding, in the manner of `SyncPayload` (the envelope's context is canonical
/// CBOR, but `CanonicalCBOR` deliberately has no decoder: what is authenticated is compared, and what must be parsed is
/// parsed by a bounded reader like this one):
///
/// ```
/// magic "WWBD"  formatVersion u8 = 1
/// vaultID 16  device 16  index u16  bandCount u16  counter u64
/// counters: bandCount × u64      (this device's counter for each of its bands, as uploaded when this one was
///                                 written, this one's own included; 0 where none was)
/// recordCount u32, then per record (strictly ascending by record ID, then kind, then the
/// entry's bytes after the kind):
///   recordID 16  kind u8  flags u8 (bit 0: a live version, bit 1: an erasure; at least one)
///   live:     keyID 16  version u64  device 16  envelopeLength u32  envelope
///   erasure:  version u64  device 16  summaryLength u32  summary
/// (nothing after the last)
/// ```
///
/// The counters table is what tells a frozen band (ADR 0011, "Withholding"): a reader holding a later band of a device
/// knows the least counter each other band of it must have. Records of an ignorable kind this reader does not carry
/// are passed over unread and kept byte for byte (`passedOverRecords`, review finding N5); a critical one refuses the
/// band. One record and kind may have several entries, each different, side by side: a writer that does not carry the
/// kind cannot join the versions it carries on, so it writes each (review finding NEW-6), and a reader that carries the
/// kind joins them all. The payload is parsed only after the signature and the AEAD have passed, but a member can pass
/// both, so it is treated as hostile: counts are checked against the bytes that remain before anything is allocated,
/// lengths are capped, and order is canonical.
public struct BandPayload: Sendable, Hashable {
    static let magic: [UInt8] = Array("WWBD".utf8)
    static let minimumRecordLength = 16 + 1 + 1 + 8 + 16 + 4
    /// The kinds a vault's sync carries as records (`SyncEngine`'s merger table): a band may hold only these. Any other
    /// kind this version knows is never a record, so a band naming one is malformed (`notARecordKind`).
    public static let recordKinds: Set<EnvelopeKind> = [.item, .vaultMetadata, .scanStatus]

    public var vaultID: UUID
    public var device: UUID
    public var index: Int
    public var bandCount: Int
    public var counter: UInt64
    /// This device's counter for every band of it, by index; 0 where it had uploaded none.
    public var counters: [UInt64]
    public var records: [BandRecord]
    /// Records of an ignorable kind this reader does not carry, passed over unread and kept as encoded (ADR 0009,
    /// review finding N5); a writer puts them back in order among `records`.
    public var passedOverRecords: [OpaqueBandRecord]

    public init(
        vaultID: UUID, device: UUID, index: Int, bandCount: Int, counter: UInt64, counters: [UInt64],
        records: [BandRecord], passedOverRecords: [OpaqueBandRecord] = []
    ) {
        self.vaultID = vaultID
        self.device = device
        self.index = index
        self.bandCount = bandCount
        self.counter = counter
        self.counters = counters
        self.records = records
        self.passedOverRecords = passedOverRecords
    }

    /// How many records were passed over unread.
    public var passedOver: Int {
        passedOverRecords.count
    }

    /// Whether the payload says it is the band `location` names. The set is not in it: the context binds it.
    public func isNamed(_ location: BandLocation) -> Bool {
        vaultID == location.vaultID && device == location.device && index == location.index
    }

    static func order(_ a: RecordKey, _ b: RecordKey) -> Bool {
        if a.recordID != b.recordID { return a.recordID.precedes(b.recordID) }
        return a.kind.rawValue < b.kind.rawValue
    }

    /// The band's one canonical encoding: entries in `precedes` order, each distinct entry once. Two entries for one
    /// record and kind are two versions this writer could not join, both carried on (review finding NEW-6), so nothing
    /// here can fail; an identical entry given twice is written once.
    public func encoded() -> [UInt8] {
        var out = Self.magic + [BandFormat.version]
        out += RecordFormat.bytes(vaultID) + RecordFormat.bytes(device)
        out += RecordFormat.littleEndian(UInt16(index)) + RecordFormat.littleEndian(UInt16(bandCount))
        out += RecordFormat.littleEndian(counter)
        for value in counters { out += RecordFormat.littleEndian(value) }
        var entries = records.map { record -> (UUID, UInt8, [UInt8]) in
            (record.key.recordID, record.key.kind.rawValue, Self.entry(record))
        }
        entries += passedOverRecords.map { ($0.recordID, $0.rawKind, $0.entry) }
        entries.sort { OpaqueBandRecord.precedes($0, $1) }
        entries = entries.enumerated().filter { offset, entry in
            offset == 0 || entries[offset - 1] != entry
        }.map(\.element)
        out += RecordFormat.littleEndian(UInt32(entries.count))
        for (recordID, rawKind, entry) in entries {
            out += RecordFormat.bytes(recordID)
            out.append(rawKind)
            out += entry
        }
        return out
    }

    /// `encoded` with zero bytes after it, up to the next whole `paddingUnit` or up to `room`, the most this band's
    /// plaintext may be, where that is less (ADR 0011, "Costs and risks"): what the store sees of a band's size moves
    /// only in those steps. Never shortened: a band over `room` is the caller's to refuse, before.
    static func padded(_ encoded: [UInt8], room: Int) -> [UInt8] {
        encoded + [UInt8](repeating: 0, count: max(min(paddedLength(encoded.count), room) - encoded.count, 0))
    }

    /// The bands' lengths are whole multiples of this, but for one that would pass the limit.
    public static let paddingUnit = 16 << 10

    /// `length` up to the next whole `paddingUnit`.
    static func paddedLength(_ length: Int) -> Int {
        let (units, rest) = length.quotientAndRemainder(dividingBy: paddingUnit)
        return rest == 0 ? length : (units + 1) * paddingUnit
    }

    /// The length of a band's encoding before its entries: magic, format, vault, device, index, count, counter, the
    /// counters table and the entry count. Every field is fixed-width, so it depends on the band count alone.
    static func headerLength(bandCount: Int) -> Int {
        4 + 1 + 16 + 16 + 2 + 2 + 8 + 8 * bandCount + 4
    }

    /// What a record ID, kind and flags take in a band's encoding, before the live version and the erasure.
    static let entryPrefixLength = 16 + 1 + 1

    /// The length of `encoded()` for a band holding `records` and nothing passed over, without encoding it (review
    /// finding R8-2): the header, then each record's entry. The one measure of a band's length, used by the engine's
    /// store-only decision and pinned against `encoded()` by `BandFormatTests` (review finding R9-4: the engine used
    /// to sum the lengths itself, a second copy no test pinned). Exact for records of distinct keys, which `encoded()`
    /// never deduplicates; a record's row and erasure are one entry, so a caller groups them into one `BandRecord`.
    static func measuredLength(of records: some Sequence<BandRecord>, bandCount: Int) -> Int {
        records.reduce(headerLength(bandCount: bandCount)) { $0 + entryLength(of: $1) }
    }

    /// What one record's entry takes in a band's encoding: its record ID, kind and flags, then the live version and the
    /// erasure, each where it has one.
    static func entryLength(of record: BandRecord) -> Int {
        entryPrefixLength + (record.row.map(encodedLength(of:)) ?? 0) + (record.erasure.map(encodedLength(of:)) ?? 0)
    }

    /// What a live version takes in an entry (`entry(_:)`): key ID, version, device, the envelope's length and the
    /// envelope.
    static func encodedLength(of row: StoredRecord) -> Int {
        16 + 8 + 16 + 4 + row.envelope.count
    }

    /// What an erasure takes in an entry (`entry(_:)`): stamp version, device, the summary's length and the summary.
    static func encodedLength(of erasure: Erasure) -> Int {
        8 + 16 + 4 + erasure.summary.count
    }

    /// One record's entry after its kind: the flags, then the live version and the erasure.
    static func entry(_ record: BandRecord) -> [UInt8] {
        var out: [UInt8] = [(record.row == nil ? 0 : 1) | (record.erasure == nil ? 0 : 2)]
        if let row = record.row {
            out += RecordFormat.bytes(row.keyID) + RecordFormat.littleEndian(row.version)
            out += RecordFormat.bytes(row.deviceID)
            out += RecordFormat.littleEndian(UInt32(row.envelope.count)) + row.envelope
        }
        if let erasure = record.erasure {
            out += RecordFormat.littleEndian(erasure.stamp.version) + RecordFormat.bytes(erasure.stamp.device)
            out += RecordFormat.littleEndian(UInt32(erasure.summary.count)) + erasure.summary
        }
        return out
    }

    /// Parses a band. `allowedKinds` are the record kinds this reader carries; rows take `vaultID` from the band. What
    /// follows the last entry is padding: zero bytes, and no more of them than reach the next whole `paddingUnit`
    /// (`padded`), so that nothing can be carried in a band that no reader looks at.
    public static func parse(_ bytes: [UInt8], allowedKinds: Set<EnvelopeKind>) throws -> BandPayload {
        var reader = ByteReader(bytes)
        do {
            guard try reader.read(4) == magic else { throw BandFormatError.badMagic }
            let version = try reader.byte()
            guard version == BandFormat.version else { throw BandFormatError.laterFormat(version) }
            let vaultID = try reader.uuid()
            let device = try reader.uuid()
            let index = Int(try reader.uint16())
            let bandCount = Int(try reader.uint16())
            guard BandFormat.bandCounts.contains(bandCount) else {
                throw BandFormatError.unsupportedBandCount(bandCount)
            }
            guard index < bandCount else { throw BandFormatError.malformedEntry }
            let counter = try reader.uint64()
            guard bandCount <= reader.remaining / 8 else { throw BandFormatError.countTooLarge }
            var counters: [UInt64] = []
            for _ in 0..<bandCount { counters.append(try reader.uint64()) }
            let count = Int(try reader.uint32())
            guard count <= reader.remaining / minimumRecordLength else { throw BandFormatError.countTooLarge }
            var records: [BandRecord] = []
            var passedOver: [OpaqueBandRecord] = []
            var previous: (UUID, UInt8, [UInt8])?
            for _ in 0..<count {
                let recordID = try reader.uuid()
                let rawKind = try reader.byte()
                let known = EnvelopeKind(rawValue: rawKind)
                if let known, !recordKinds.contains(known) { throw BandFormatError.notARecordKind(rawKind) }
                let kind = known.flatMap { allowedKinds.contains($0) ? $0 : nil }
                guard kind != nil || EnvelopeKind.criticality(ofRawValue: rawKind) == .ignorable else {
                    throw BandFormatError.unsupportedRecordKind(rawKind)
                }
                let entryStart = bytes.count - reader.remaining
                let (row, erasure, highest) = try readEntry(
                    &reader, recordID: recordID, kind: kind ?? .item, vaultID: vaultID)
                let entry = Array(bytes[entryStart..<(bytes.count - reader.remaining)])
                if let previous, !OpaqueBandRecord.precedes(previous, (recordID, rawKind, entry)) {
                    throw BandFormatError.notCanonical
                }
                previous = (recordID, rawKind, entry)
                if let kind {
                    records.append(
                        BandRecord(key: RecordKey(recordID: recordID, kind: kind), row: row, erasure: erasure))
                } else {
                    passedOver.append(
                        OpaqueBandRecord(recordID: recordID, rawKind: rawKind, entry: entry, version: highest))
                }
            }
            let length = bytes.count - reader.remaining
            guard bytes.count <= paddedLength(length), bytes[length...].allSatisfy({ $0 == 0 }) else {
                throw BandFormatError.trailingBytes
            }
            return BandPayload(
                vaultID: vaultID, device: device, index: index, bandCount: bandCount, counter: counter,
                counters: counters, records: records, passedOverRecords: passedOver)
        } catch SyncFormatError.truncated {
            throw BandFormatError.truncated
        }
    }
}

extension BandPayload {
    /// One entry after its kind (the flags, then the live version and the erasure), with the higher of its version and
    /// its erasure's stamp. Rows are given `kind` and `vaultID`; a caller that passes the entry over ignores them.
    static func readEntry(
        _ reader: inout ByteReader, recordID: UUID, kind: EnvelopeKind, vaultID: UUID
    ) throws -> (row: StoredRecord?, erasure: Erasure?, highest: UInt64) {
        let flags = try reader.byte()
        guard flags & ~3 == 0 else { throw BandFormatError.unknownFlags(flags) }
        guard flags != 0 else { throw BandFormatError.malformedEntry }
        var row: StoredRecord?
        var erasure: Erasure?
        var highest: UInt64 = 0
        if flags & 1 != 0 {
            let keyID = try reader.uuid()
            let recordVersion = try reader.uint64()
            let writer = try reader.uuid()
            let length = Int(try reader.uint32())
            guard length <= RecordFormat.maximumEntryEnvelopeLength else { throw BandFormatError.entryTooLarge(length) }
            guard length > 0, recordVersion > 0 else { throw BandFormatError.malformedEntry }
            let envelope = try reader.read(length)
            highest = recordVersion
            row = StoredRecord(
                recordID: recordID, kind: kind, vaultID: vaultID, keyID: keyID, version: recordVersion,
                deviceID: writer, envelope: envelope)
        }
        if flags & 2 != 0 {
            let stampVersion = try reader.uint64()
            let stampDevice = try reader.uuid()
            let length = Int(try reader.uint32())
            guard length <= RecordFormat.maximumErasureLength else { throw BandFormatError.erasureTooLarge(length) }
            guard stampVersion > 0 else { throw BandFormatError.malformedEntry }
            let summary = try reader.read(length)
            highest = max(highest, stampVersion)
            erasure = Erasure(
                stamp: RecordStamp(version: stampVersion, device: stampDevice, deleted: true), summary: summary)
        }
        return (row, erasure, highest)
    }

    /// A passed-over record read as a record of `kind`, once this device carries that kind (review finding NEW-2): the
    /// same bytes a band carrying the kind would have given it.
    public static func record(_ kept: OpaqueBandRecord, kind: EnvelopeKind, vaultID: UUID) throws -> BandRecord {
        guard kind.rawValue == kept.rawKind else { throw BandFormatError.malformedEntry }
        var reader = ByteReader(kept.entry)
        do {
            let (row, erasure, _) = try readEntry(&reader, recordID: kept.recordID, kind: kind, vaultID: vaultID)
            guard reader.remaining == 0 else { throw BandFormatError.trailingBytes }
            return BandRecord(key: RecordKey(recordID: kept.recordID, kind: kind), row: row, erasure: erasure)
        } catch SyncFormatError.truncated {
            throw BandFormatError.truncated
        }
    }
}

/// A sealed band and its author's signature: what a band transport stores.
///
/// ```
/// magic "WWBO"  formatVersion u8 = 1  bandCount u16  counter u64  signatureLength u16  signature  envelope (the rest)
/// ```
///
/// The band's name is fixed and its counter moves, so unlike a segment the counter cannot come from the name: it comes
/// from here, with the band count and the format, which the reader needs before decryption to build the context it
/// expects. None of the three is believed: the envelope's authenticated context binds all of them, so a container
/// that lies fails the comparison of contexts before anything is decrypted, and the signature covers that envelope with
/// the name.
///
/// **What never changes.** Every later format keeps this frame, the signature's message (`signedMessage`), the
/// envelope's header and the context word with the later format's own version and count (`BandLocation.contextWord`).
/// That is what lets this version tell a band of a later format from a damaged one without reading it: `parse` judges
/// neither format nor count, and only a band whose signature verifies and whose context is this name's with the
/// frame's format, count and counter is *later* (docs/02-architecture.md §7.11, rule 6: kept, reported, never written
/// over). A format or count byte changed on the store is not signed for, so it is damage.
public struct BandObject: Sendable, Hashable {
    static let magic: [UInt8] = Array("WWBO".utf8)
    public static let maximumSignatureLength = 512
    /// What the container adds besides the signature and the envelope: magic, format, count, counter and the
    /// signature's length.
    public static let containerLength = 4 + 1 + 2 + 8 + 2

    public var format: UInt8
    public var bandCount: Int
    public var counter: UInt64
    public var signature: [UInt8]
    public var envelope: [UInt8]

    public init(
        format: UInt8 = BandFormat.version, bandCount: Int, counter: UInt64, signature: [UInt8], envelope: [UInt8]
    ) {
        self.format = format
        self.bandCount = bandCount
        self.counter = counter
        self.signature = signature
        self.envelope = envelope
    }

    /// The container's bytes. The signature must be at most `maximumSignatureLength`, as the band engine checks before
    /// it builds one (`BandSyncEngine.sealed`); `parse` refuses a longer one.
    public func serialized() -> [UInt8] {
        Self.magic + [format] + RecordFormat.littleEndian(UInt16(truncatingIfNeeded: bandCount))
            + RecordFormat.littleEndian(counter) + RecordFormat.littleEndian(UInt16(signature.count)) + signature
            + envelope
    }

    /// Reads the frame, whatever format and count it names ("What never changes"): a caller judges both after the
    /// signature and the context.
    public static func parse(_ bytes: [UInt8]) throws -> BandObject {
        var reader = ByteReader(bytes)
        do {
            guard try reader.read(4) == magic else { throw BandFormatError.badMagic }
            let format = try reader.byte()
            let bandCount = Int(try reader.uint16())
            let counter = try reader.uint64()
            let length = Int(try reader.uint16())
            guard length <= maximumSignatureLength else { throw BandFormatError.signatureTooLong(length) }
            let signature = try reader.read(length)
            return BandObject(
                format: format, bandCount: bandCount, counter: counter, signature: signature,
                envelope: try reader.read(reader.remaining))
        } catch SyncFormatError.truncated {
            throw BandFormatError.truncated
        }
    }

    /// What a band signature covers: `name ‖ 0x00 ‖ envelope`, as segments' (docs/02-architecture.md §7.5); phase 2
    /// signs it under a domain of its own (`SignatureDomain`), which the fakes stand in for.
    public static func signedMessage(name: String, envelope: [UInt8]) -> [UInt8] {
        Array(name.utf8) + [0] + envelope
    }
}
