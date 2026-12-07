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
    /// Records or counters out of order or repeated: one canonical encoding per band.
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
/// in its own bands where no other device would (the hand-on, a clean-up), and a reader that carries the kind reads it
/// as any other record.
public struct OpaqueBandRecord: Sendable, Hashable {
    public var recordID: UUID
    public var rawKind: UInt8
    /// The entry after its kind, exactly as encoded: the flags, then the live version and the erasure.
    public var entry: [UInt8]
    /// The higher of its live version and its erasure's stamp: what U5's ceiling bounds, and what tells a carrier's later
    /// entry from an earlier one.
    public var version: UInt64

    public init(recordID: UUID, rawKind: UInt8, entry: [UInt8], version: UInt64) {
        self.recordID = recordID
        self.rawKind = rawKind
        self.entry = entry
        self.version = version
    }

    /// The order a band holds its entries in: by record ID, then kind.
    static func precedes(_ a: (UUID, UInt8), _ b: (UUID, UInt8)) -> Bool {
        a.0 == b.0 ? a.1 < b.1 : a.0.precedes(b.0)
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
/// recordCount u32, then per record (strictly ascending by record ID, then kind):
///   recordID 16  kind u8  flags u8 (bit 0: a live version, bit 1: an erasure; at least one)
///   live:     keyID 16  version u64  device 16  envelopeLength u32  envelope
///   erasure:  version u64  device 16  summaryLength u32  summary
/// (nothing after the last)
/// ```
///
/// The counters table is what tells a frozen band (ADR 0011, "Withholding"): a reader holding a later band of a device
/// knows the least counter each other band of it must have. Records of an ignorable kind this reader does not carry
/// are passed over unread and kept byte for byte (`passedOverRecords`, review finding N5); a critical one refuses the
/// band. The payload is parsed only after the signature and the AEAD have passed, but a member can pass both, so it is
/// treated as hostile: counts are checked against the bytes that remain before anything is allocated, lengths are
/// capped, and order is canonical.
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

    public var location: BandLocation {
        BandLocation(vaultID: vaultID, device: device, index: index)
    }

    static func order(_ a: RecordKey, _ b: RecordKey) -> Bool {
        if a.recordID != b.recordID { return a.recordID.precedes(b.recordID) }
        return a.kind.rawValue < b.kind.rawValue
    }

    /// The band's one canonical encoding. Throws `notCanonical`, writing nothing, if two entries name the same record
    /// and kind (review finding NEW-2): every reader, the writer included, refuses such a band whole, so a writer that
    /// would make one is stopped here, before anything is sealed or uploaded.
    public func encoded() throws -> [UInt8] {
        var out = Self.magic + [BandFormat.version]
        out += SyncPayload.bytes(vaultID) + SyncPayload.bytes(device)
        out += SyncPayload.littleEndian(UInt16(index)) + SyncPayload.littleEndian(UInt16(bandCount))
        out += SyncPayload.littleEndian(counter)
        for value in counters { out += SyncPayload.littleEndian(value) }
        var entries = records.map { record -> (UUID, UInt8, [UInt8]) in
            (record.key.recordID, record.key.kind.rawValue, Self.entry(record))
        }
        entries += passedOverRecords.map { ($0.recordID, $0.rawKind, $0.entry) }
        entries.sort { OpaqueBandRecord.precedes(($0.0, $0.1), ($1.0, $1.1)) }
        for (earlier, later) in zip(entries, entries.dropFirst()) where earlier.0 == later.0 && earlier.1 == later.1 {
            throw BandFormatError.notCanonical
        }
        out += SyncPayload.littleEndian(UInt32(entries.count))
        for (recordID, rawKind, entry) in entries {
            out += SyncPayload.bytes(recordID)
            out.append(rawKind)
            out += entry
        }
        return out
    }

    /// One record's entry after its kind: the flags, then the live version and the erasure.
    static func entry(_ record: BandRecord) -> [UInt8] {
        var out: [UInt8] = [(record.row == nil ? 0 : 1) | (record.erasure == nil ? 0 : 2)]
        if let row = record.row {
            out += SyncPayload.bytes(row.keyID) + SyncPayload.littleEndian(row.version)
            out += SyncPayload.bytes(row.deviceID)
            out += SyncPayload.littleEndian(UInt32(row.envelope.count)) + row.envelope
        }
        if let erasure = record.erasure {
            out += SyncPayload.littleEndian(erasure.stamp.version) + SyncPayload.bytes(erasure.stamp.device)
            out += SyncPayload.littleEndian(UInt32(erasure.summary.count)) + erasure.summary
        }
        return out
    }

    /// Parses a band. `allowedKinds` are the record kinds this reader carries; rows take `vaultID` from the band.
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
            var previous: (UUID, UInt8)?
            for _ in 0..<count {
                let recordID = try reader.uuid()
                let rawKind = try reader.byte()
                if let previous, !(previous.0 == recordID ? previous.1 < rawKind : previous.0.precedes(recordID)) {
                    throw BandFormatError.notCanonical
                }
                previous = (recordID, rawKind)
                let known = EnvelopeKind(rawValue: rawKind)
                if let known, !recordKinds.contains(known) { throw BandFormatError.notARecordKind(rawKind) }
                let kind = known.flatMap { allowedKinds.contains($0) ? $0 : nil }
                guard kind != nil || EnvelopeKind.criticality(ofRawValue: rawKind) == .ignorable else {
                    throw BandFormatError.unsupportedRecordKind(rawKind)
                }
                let entryStart = bytes.count - reader.remaining
                let (row, erasure, highest) = try readEntry(
                    &reader, recordID: recordID, kind: kind ?? .item, vaultID: vaultID)
                if let kind {
                    records.append(
                        BandRecord(key: RecordKey(recordID: recordID, kind: kind), row: row, erasure: erasure))
                } else {
                    passedOver.append(
                        OpaqueBandRecord(
                            recordID: recordID, rawKind: rawKind,
                            entry: Array(bytes[entryStart..<(bytes.count - reader.remaining)]), version: highest))
                }
            }
            guard reader.remaining == 0 else { throw BandFormatError.trailingBytes }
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
            guard length <= SyncPayload.maximumEntryEnvelopeLength else { throw BandFormatError.entryTooLarge(length) }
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
            guard length <= SyncPayload.maximumErasureLength else { throw BandFormatError.erasureTooLarge(length) }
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
    static func record(_ kept: OpaqueBandRecord, kind: EnvelopeKind, vaultID: UUID) throws -> BandRecord {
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

/// A retirement record's plaintext (ADR 0011, "Cleaning up a retired ID"): written by the cleaning device in place of
/// a retired device ID's bands, before deleting them, sealed under the vault key in an envelope of kind
/// `.syncRetirement`.
///
/// ```
/// magic "WWBR"  formatVersion u8 = 1
/// vaultID 16  retired 16  cleaner 16  bandCount u16
/// counters: bandCount × u64   (the highest counter the cleaner accepted from each band of the retired ID; 0: none)
/// revocationLength u16  revocation   (the registry entry that revoked it: opaque here, phase 2 fills and checks it)
/// ```
public struct RetirementPayload: Sendable, Hashable {
    static let magic: [UInt8] = Array("WWBR".utf8)
    static let maximumRevocationLength = 4096

    public var vaultID: UUID
    public var retired: UUID
    public var cleaner: UUID
    public var bandCount: Int
    public var counters: [UInt64]
    /// The registry entry that revoked the retired ID, as the account's registry names it. Opaque in phase 1: the
    /// fakes have no registry, and a reader acts on the record only once its own keyring reports the ID retired
    /// (`BandKeyring.retiredAuthors`), whatever this says.
    public var revocation: [UInt8]

    public init(
        vaultID: UUID, retired: UUID, cleaner: UUID, bandCount: Int, counters: [UInt64], revocation: [UInt8] = []
    ) {
        self.vaultID = vaultID
        self.retired = retired
        self.cleaner = cleaner
        self.bandCount = bandCount
        self.counters = counters
        self.revocation = revocation
    }

    public var location: RetirementLocation {
        RetirementLocation(vaultID: vaultID, retired: retired, cleaner: cleaner)
    }

    public func encoded() -> [UInt8] {
        var out = Self.magic + [BandFormat.version]
        out += SyncPayload.bytes(vaultID) + SyncPayload.bytes(retired) + SyncPayload.bytes(cleaner)
        out += SyncPayload.littleEndian(UInt16(bandCount))
        for value in counters { out += SyncPayload.littleEndian(value) }
        out += SyncPayload.littleEndian(UInt16(revocation.count)) + revocation
        return out
    }

    public static func parse(_ bytes: [UInt8]) throws -> RetirementPayload {
        var reader = ByteReader(bytes)
        do {
            guard try reader.read(4) == magic else { throw BandFormatError.badMagic }
            let version = try reader.byte()
            guard version == BandFormat.version else { throw BandFormatError.laterFormat(version) }
            let vaultID = try reader.uuid()
            let retired = try reader.uuid()
            let cleaner = try reader.uuid()
            let bandCount = Int(try reader.uint16())
            guard BandFormat.bandCounts.contains(bandCount) else {
                throw BandFormatError.unsupportedBandCount(bandCount)
            }
            guard bandCount <= reader.remaining / 8 else { throw BandFormatError.countTooLarge }
            var counters: [UInt64] = []
            for _ in 0..<bandCount { counters.append(try reader.uint64()) }
            let length = Int(try reader.uint16())
            guard length <= maximumRevocationLength else { throw BandFormatError.entryTooLarge(length) }
            let revocation = try reader.read(length)
            guard reader.remaining == 0 else { throw BandFormatError.trailingBytes }
            return RetirementPayload(
                vaultID: vaultID, retired: retired, cleaner: cleaner, bandCount: bandCount, counters: counters,
                revocation: revocation)
        } catch SyncFormatError.truncated {
            throw BandFormatError.truncated
        }
    }
}

/// A sealed band or retirement record and its author's signature: what a band transport stores.
///
/// ```
/// magic "WWBO"  formatVersion u8 = 1  bandCount u16  counter u64  signatureLength u16  signature  envelope (the rest)
/// ```
///
/// The band's name is fixed and its counter moves, so unlike a segment the counter cannot come from the name: it comes
/// from here, with the band count and the format, which the reader needs before decryption to build the context it
/// expects. None of the three is believed: the envelope's authenticated context binds all of them, so a container
/// that lies fails `Envelope.parse`'s byte-for-byte comparison before anything is decrypted, and the signature covers
/// that envelope with the name. A later format is refused here alone, before anything else is read
/// (`requiresNewerVersion`). A retirement record carries its band count and counter 0, and a reader refuses any other
/// counter, so that the record has one encoding.
public struct BandObject: Sendable, Hashable {
    static let magic: [UInt8] = Array("WWBO".utf8)
    public static let maximumSignatureLength = 512

    public var bandCount: Int
    public var counter: UInt64
    public var signature: [UInt8]
    public var envelope: [UInt8]

    public init(bandCount: Int, counter: UInt64, signature: [UInt8], envelope: [UInt8]) {
        self.bandCount = bandCount
        self.counter = counter
        self.signature = signature
        self.envelope = envelope
    }

    public func serialized() -> [UInt8] {
        Self.magic + [BandFormat.version] + SyncPayload.littleEndian(UInt16(bandCount))
            + SyncPayload.littleEndian(counter) + SyncPayload.littleEndian(UInt16(signature.count)) + signature
            + envelope
    }

    public static func parse(_ bytes: [UInt8]) throws -> BandObject {
        var reader = ByteReader(bytes)
        do {
            guard try reader.read(4) == magic else { throw BandFormatError.badMagic }
            let version = try reader.byte()
            guard version == BandFormat.version else { throw BandFormatError.laterFormat(version) }
            let bandCount = Int(try reader.uint16())
            guard BandFormat.bandCounts.contains(bandCount) else {
                throw BandFormatError.unsupportedBandCount(bandCount)
            }
            let counter = try reader.uint64()
            let length = Int(try reader.uint16())
            guard length <= maximumSignatureLength else { throw BandFormatError.signatureTooLong(length) }
            let signature = try reader.read(length)
            return BandObject(
                bandCount: bandCount, counter: counter, signature: signature,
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
