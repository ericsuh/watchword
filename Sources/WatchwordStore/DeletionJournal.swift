import Foundation
import WatchwordEnvelope

/// A row of the deletion journal as the store keeps it: a deletion made here and not yet in a file of this device that
/// was written (docs/02-architecture.md §6.1, rule 2). The store reads nothing in `bytes` (`JournalledDeletion`).
///
/// Nothing in production writes one yet. The session's deletions do from change 5 of ADR 0011 on, when it changes to
/// the band engine; until then they go through `DeletionRecordingStore`.
public struct DeletionJournalRow: Sendable, Hashable {
    /// The deleted record's place and the deletion's stamp. One record can have several rows: deleted, brought back by
    /// another device's edit, and deleted again.
    public struct Key: Sendable, Hashable {
        public var vaultID: UUID
        /// The record's `EnvelopeKind` by number, so that a row of a kind this version does not know can be named.
        public var kind: UInt8
        public var recordID: UUID
        public var version: UInt64
        /// The device that made the deletion.
        public var deviceID: UUID

        public init(vaultID: UUID, kind: UInt8, recordID: UUID, version: UInt64, deviceID: UUID) {
            self.vaultID = vaultID
            self.kind = kind
            self.recordID = recordID
            self.version = version
            self.deviceID = deviceID
        }
    }

    public var key: Key
    public var bytes: [UInt8]

    public init(key: Key, bytes: [UInt8]) {
        self.key = key
        self.bytes = bytes
    }
}

/// What a journal row says, signed by the account (`SignatureDomain.deletionJournal`) before the commit that deletes
/// the record:
///
///     WWBJ ‖ format 1 ‖ vault 16 ‖ kind 1 ‖ record 16 ‖ version 8 ‖ device 16
///         ‖ summary length 4 ‖ erasure summary ‖ flags 1 ‖ (vault 16 ‖ record 16)? ‖ head 32? ‖ signature 64
///
/// Numbers are big-endian. Flag 1: the copy a move waits for follows; flag 2: the membership head does. What is before
/// the summary's length, and the signature at the end, stay as they are in every later format.
public struct JournalledDeletion: Sendable, Hashable {
    /// The copy whose upload a move's deletion waits for (PRD F2.2, F7.6).
    public struct Copy: Sendable, Hashable {
        public var vaultID: UUID
        public var recordID: UUID

        public init(vaultID: UUID, recordID: UUID) {
            self.vaultID = vaultID
            self.recordID = recordID
        }
    }

    public static let magic = Array("WWBJ".utf8)
    public static let format: UInt8 = 1
    /// Well above the largest summary a tombstone may carry (`SyncPayload.maximumErasureLength`), and well below the
    /// largest value SQLite takes here.
    public static let maximumSummaryLength = 16 << 20
    public static let membershipHeadLength = 32
    /// The longest row any format may have, for good (as `GivenUpDevices.maximumLength`): twice this format's largest
    /// summary, and still a value SQLite takes. This format's own length is its summary's, which is looked at after the
    /// signature.
    package static let maximumLength = 32 << 20

    public var vaultID: UUID
    public var kind: EnvelopeKind
    public var recordID: UUID
    /// The deletion's stamp: above the version it deleted, by the device that made it.
    public var version: UInt64
    public var deviceID: UUID
    /// What the deletion's author had seen, which is all it erases (docs/10-sync-correctness.md §5), as the merger of
    /// the record's kind encodes it.
    public var erasureSummary: [UInt8]
    public var after: Copy?
    /// In a shared vault, the head of the membership chain the deletion was made under (§8).
    public var membershipHead: [UInt8]?

    public init(
        vaultID: UUID, kind: EnvelopeKind, recordID: UUID, version: UInt64, deviceID: UUID, erasureSummary: [UInt8],
        after: Copy? = nil, membershipHead: [UInt8]? = nil
    ) {
        self.vaultID = vaultID
        self.kind = kind
        self.recordID = recordID
        self.version = version
        self.deviceID = deviceID
        self.erasureSummary = erasureSummary
        self.after = after
        self.membershipHead = membershipHead
    }

    public enum EncodingError: Error, Equatable, Sendable {
        case summaryTooLong(Int)
        case membershipHeadLength(Int)
    }

    public var key: DeletionJournalRow.Key {
        DeletionJournalRow.Key(
            vaultID: vaultID, kind: kind.rawValue, recordID: recordID, version: version, deviceID: deviceID)
    }

    /// The bytes the account signs: everything but the signature.
    public func signedBytes() throws(EncodingError) -> [UInt8] {
        guard erasureSummary.count <= Self.maximumSummaryLength else {
            throw .summaryTooLong(erasureSummary.count)
        }
        if let membershipHead, membershipHead.count != Self.membershipHeadLength {
            throw .membershipHeadLength(membershipHead.count)
        }
        var bytes = Self.magic + [Self.format] + Self.place(key)
        bytes += RowBytes.number(UInt32(erasureSummary.count))
        bytes += erasureSummary
        bytes.append((after == nil ? 0 : 1) | (membershipHead == nil ? 0 : 2))
        if let after { bytes += RowBytes.uuid(after.vaultID) + RowBytes.uuid(after.recordID) }
        if let membershipHead { bytes += membershipHead }
        return bytes
    }

    /// What `row` is, `isSigned` answering whether the account signed a message. Signed and not exactly this format's
    /// one encoding, or about a kind of record this version does not know, is `held`.
    public static func read(
        _ row: DeletionJournalRow, isSigned: (_ message: [UInt8], _ signature: [UInt8]) -> Bool
    ) -> SignedRow<JournalledDeletion> {
        guard
            let (format, body) = SignedRowLayout.checked(
                row.bytes, magic: magic, place: place(row.key), maximumLength: maximumLength, isSigned: isSigned)
        else { return .notSigned }
        guard format == Self.format, let deletion = parse(body, key: row.key) else { return .held }
        return .verified(deletion)
    }

    private static func parse(_ body: ArraySlice<UInt8>, key: DeletionJournalRow.Key) -> JournalledDeletion? {
        var reader = RowReader(body)
        guard let kind = EnvelopeKind(rawValue: key.kind), let length = reader.uint32(),
            length <= maximumSummaryLength, let summary = reader.bytes(Int(length)), let flags = reader.byte(),
            flags <= 3
        else { return nil }
        var deletion = JournalledDeletion(
            vaultID: key.vaultID, kind: kind, recordID: key.recordID, version: key.version, deviceID: key.deviceID,
            erasureSummary: summary)
        if flags & 1 != 0 {
            guard let vaultID = reader.uuid(), let recordID = reader.uuid() else { return nil }
            deletion.after = Copy(vaultID: vaultID, recordID: recordID)
        }
        if flags & 2 != 0 {
            guard let head = reader.bytes(membershipHeadLength) else { return nil }
            deletion.membershipHead = head
        }
        return reader.isAtEnd ? deletion : nil
    }

    private static func place(_ key: DeletionJournalRow.Key) -> [UInt8] {
        RowBytes.uuid(key.vaultID) + [key.kind] + RowBytes.uuid(key.recordID) + RowBytes.number(key.version)
            + RowBytes.uuid(key.deviceID)
    }
}
