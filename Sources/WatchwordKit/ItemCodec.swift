import Foundation
import SecureMemory
import WatchwordModel

public enum ItemCodecError: Error, Equatable, Sendable {
    case payloadTooLarge(Int)
    case malformedPayload
}

/// The plaintext payload of an `.item` envelope (docs/02-architecture.md §5).
///
/// JSON rather than the canonical CBOR the envelope's authenticated data uses, deliberately: the payload is never
/// signed or compared, only decrypted and decoded, so it needs no canonical form; and decoding it needs a parser for
/// strings, nested arrays and maps, which `CBORValue` intentionally lacks (attacker-supplied CBOR never reaches a
/// parser of ours). Foundation's `JSONDecoder` is that parser.
///
/// The payload only reaches the decoder after AEAD authentication, but authentication proves only that someone holding
/// the vault key wrote it — from milestone 4 that includes every member of a shared vault (A4), so the decoder still
/// treats it as hostile input: a size cap before decoding, and identity checks against the storage location after.
public enum ItemCodec {
    /// Bound into each record's authenticated data as `schemaVersion`; a record relabelled with another fails closed.
    public static let schemaVersion: UInt64 = 1
    /// Items are kilobytes; a passkey with a large blob and long notes stays well under this (SEC9).
    public static let maximumPayloadLength = 1 << 20
    /// The longest item envelope `RecordCipher.open` is given (`VaultSession.openItem`): the payload and the envelope's
    /// header, context and tag. One constant, so that the cap enforced and the cap in `admission` cannot differ.
    public static let maximumEnvelopeLength = maximumPayloadLength + 4096
    /// The decoding rules that no value of `Admission` names: which keys an item, a field and a scope must hold, and
    /// the checks of the custom decoders (`Item`, `ItemHistoryEntry`, `VersionVector`, ...). Raise it with any change
    /// that lets this codec decode a payload an earlier build refused, so that `admission` moves (review of PR #24,
    /// finding M1). `ItemCodecTests.requiredKeysArePinnedToTheDecodingRevision` pins the required keys to it; nothing
    /// can pin a loosened check, which is this constant's author's to raise.
    public static let decodingRevision: UInt64 = 1

    /// What decides whether an item payload opens on this build, beyond the key (the keyring's): a band merger's
    /// admission (`ItemSealer.admissionEpoch`, `BandRecordMerger.admissionEpoch`). A band engine remembers a band
    /// refused for a version that did not open only under the epoch it was refused under, so the epoch must move
    /// whenever a later build may open what this one refused: a larger limit, a new field kind, a loosened rule. It is
    /// derived from the values the codec enforces, never asserted beside them (review of PR #24, finding M1: a constant
    /// resting on "every such change moves `schemaVersion`" left a version unread after an honest upgrade, and lost it
    /// at its carrier's revocation). An epoch that moves when nothing widened costs one re-read of the bands remembered
    /// refused; one that does not move when admission widened can cost a version.
    public struct Admission: Hashable, Sendable {
        public var schemaVersion: UInt64
        public var maximumPayloadLength: Int
        public var maximumEnvelopeLength: Int
        /// The raw values of the field kinds this build decodes, a set (the epoch reads them sorted, without repeats):
        /// any other refuses the whole item.
        public var fieldKinds: [String]
        public var decodingRevision: UInt64

        public init(
            schemaVersion: UInt64, maximumPayloadLength: Int, maximumEnvelopeLength: Int, fieldKinds: [String],
            decodingRevision: UInt64
        ) {
            self.schemaVersion = schemaVersion
            self.maximumPayloadLength = maximumPayloadLength
            self.maximumEnvelopeLength = maximumEnvelopeLength
            self.fieldKinds = fieldKinds.sorted()
            self.decodingRevision = decodingRevision
        }

        /// Opaque bytes, compared for equality only: a tag, the integers at fixed width and each kind prefixed by its
        /// length, so that no two admissions give the same bytes.
        public var epoch: [UInt8] {
            let kinds = Set(fieldKinds).sorted()
            var bytes = Array("WWIA".utf8)
            for value in [
                schemaVersion, UInt64(clamping: maximumPayloadLength), UInt64(clamping: maximumEnvelopeLength),
                decodingRevision, UInt64(kinds.count),
            ] {
                bytes += Self.littleEndian(value)
            }
            for kind in kinds {
                let utf8 = Array(kind.utf8)
                bytes += Self.littleEndian(UInt64(utf8.count)) + utf8
            }
            return bytes
        }

        private static func littleEndian(_ value: UInt64) -> [UInt8] {
            (0..<8).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
        }
    }

    /// This build's admission: the values `decode` and `VaultSession.openItem` enforce.
    public static var admission: Admission {
        Admission(
            schemaVersion: schemaVersion, maximumPayloadLength: maximumPayloadLength,
            maximumEnvelopeLength: maximumEnvelopeLength, fieldKinds: FieldKind.allCases.map(\.rawValue),
            decodingRevision: decodingRevision)
    }

    /// The payload in protected storage; the encoder's own buffer is wiped. Zeroise it once sealed.
    public static func encode(_ item: Item) throws -> SecureBytes {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .secondsSince1970
        var data = try encoder.encode(item)
        defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
        guard data.count <= maximumPayloadLength else { throw ItemCodecError.payloadTooLarge(data.count) }
        return SecureBytes(wiping: &data)
    }

    /// Decodes a payload. The `Data` copy the decoder needs is wiped afterwards; the decoded `String`s cannot be
    /// (PRD SEC4).
    public static func decode(_ bytes: some Collection<UInt8>) throws -> Item {
        guard bytes.count <= maximumPayloadLength else { throw ItemCodecError.payloadTooLarge(bytes.count) }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        var data = Data(bytes)
        defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
        do {
            return try decoder.decode(Item.self, from: data)
        } catch {
            throw ItemCodecError.malformedPayload
        }
    }
}
