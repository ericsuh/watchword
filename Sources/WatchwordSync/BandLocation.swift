import Foundation
import WatchwordEnvelope

/// The band format's fixed numbers (docs/adr/0011-state-based-sync.md, decision 1). Prototype phase 1.
public enum BandFormat {
    /// The band format's version. A band of a later version is refused alone (`requiresNewerVersion`).
    public static let version: UInt8 = 1
    /// The band count the ADR recommends for format 1. The prototype carries the count in every band's context and
    /// payload, so that the measurements at 16 and 64 run the same code; a released format fixes it (open question 2).
    public static let defaultBandCount = 32
    /// The band counts the prototype accepts: powers of two, so that a record's byte modulo the count has no bias.
    public static let bandCounts: Set<Int> = [1, 2, 4, 8, 16, 32, 64, 128, 256]
    /// The most one band object may be (SEC9): a full envelope (`Envelope.maximumLength`), the longest signature a
    /// container holds (`BandObject.maximumSignatureLength`) and the container (`BandObject.containerLength`). Every
    /// device of a vault must use the same value: a writer never writes a band above it (`ownBandsTooLarge`), and a
    /// reader reads nothing above its own (review finding R8-4: a copy over it is refused unread, `overLengthLimit`,
    /// held by its token and read again once the token or the reader's refusal epoch moves, which includes the limit).
    /// So it is part of the format: a change to it, or to any of its three terms, is a version skew, and a reader whose
    /// limit is lower than a writer's cannot read that writer's largest bands until it upgrades. A released format
    /// bumps `version` with it (ADR 0011, open question 2).
    public static let maximumBandLength =
        Envelope.maximumLength + BandObject.maximumSignatureLength + BandObject.containerLength

    /// The band of a device that holds `recordID` in `vaultID`: the last byte of the record ID, mixed with the vault
    /// ID's so that two vaults' bands do not line up, modulo the band count (docs/02-architecture.md §7.11, rule 2: a
    /// record is always in the same band of a device). It needs no key and never changes: not with the vault key, nor
    /// with the device, so no write of this band can take a record out of another. Every ID a record has is random
    /// (version 4, or derived by a digest), so the bands fill evenly. What the fixed index lets a former member see is
    /// in the ADR, "Costs and risks".
    public static func band(of recordID: UUID, vaultID: UUID, bandCount: Int) -> Int {
        precondition(bandCounts.contains(bandCount), "a band count must be a power of two up to 256")
        return Int(recordID.uuid.15 ^ vaultID.uuid.15) & (bandCount - 1)
    }
}

/// The two sets of bands a device keeps for a vault (docs/02-architecture.md §7.11; ADR 0011, "Two sets"): what people
/// write, and what the devices write for each other. Each has its own names, its own band count, its own engine and its
/// own state, so a month of breach checks never rewrites a band that holds an item. The set is in the band's name,
/// which its author signs, and in its authenticated context (`BandLocation.contextWord`), so a band of one set is
/// refused under a name of the other.
public enum BandSet: Hashable, Sendable, CaseIterable {
    /// Items and the vault's description.
    case items
    /// The items' synced scan results (§13.9).
    case scanStatus

    /// The set of a record kind; `nil` for one this version knows no set for.
    public init?(of kind: EnvelopeKind) {
        switch kind {
        case .item, .vaultMetadata: self = .items
        case .scanStatus: self = .scanStatus
        default: return nil
        }
    }

    /// The word of the set in a band's name.
    public var word: String {
        switch self {
        case .items: "band"
        case .scanStatus: "scan"
        }
    }

    /// The record kinds whose records are in the set.
    public var kinds: Set<EnvelopeKind> {
        switch self {
        case .items: [.item, .vaultMetadata]
        case .scanStatus: [.scanStatus]
        }
    }

    /// How many bands a device has of the set. Part of the format: every device of a vault uses the same.
    public var bandCount: Int {
        switch self {
        case .items: BandFormat.defaultBandCount
        case .scanStatus: 4
        }
    }

    /// The set's bit in the context word (`BandLocation.contextWord`).
    var contextBit: UInt64 {
        switch self {
        case .items: 0
        case .scanStatus: 1
        }
    }
}

/// Where a band lives on a band transport, and so what it must be (ADR 0011, decision 1, "Bands"):
/// `vault/<vaultID>/<set>/<deviceID>/<index, two digits>`, with `band` or `scan` for the set (`BandSet.word`), written
/// only by the device it names.
///
/// The prototype allows up to 256 bands, so an index above 99 takes three digits; a released format with N = 32 never
/// does. Names come from a store that may be hostile (A1), so parsing is exact: anything that does not re-encode to the
/// same string is not a band.
public struct BandLocation: Hashable, Sendable {
    public let vaultID: UUID
    /// The device that writes the band, and whose signature it must carry.
    public let device: UUID
    public let index: Int
    public let set: BandSet

    public init(vaultID: UUID, device: UUID, index: Int, set: BandSet = .items) {
        precondition((0..<256).contains(index), "a band index is below 256")
        self.vaultID = vaultID
        self.device = device
        self.index = index
        self.set = set
    }

    /// The prefix under which every band of a vault's set lives.
    public static func prefix(_ vaultID: UUID, set: BandSet = .items) -> String {
        SyncObjectLocation.vaultPrefix(vaultID) + set.word + "/"
    }

    /// The prefix under which every band of one device's set lives.
    public static func prefix(_ vaultID: UUID, device: UUID, set: BandSet = .items) -> String {
        prefix(vaultID, set: set) + device.uuidString + "/"
    }

    public var name: String {
        Self.prefix(vaultID, device: device, set: set) + (index < 10 ? "0" : "") + String(index)
    }

    /// Parses a name exactly; `nil` for anything that is not the canonical name of a band.
    public init?(name: String) {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 5, parts[0] == "vault",
            let set = BandSet.allCases.first(where: { $0.word == parts[2] }),
            let vaultID = SyncObjectLocation.uuid(parts[1]),
            let device = SyncObjectLocation.uuid(parts[3]),
            (2...3).contains(parts[4].utf8.count), parts[4].utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
            let index = Int(parts[4]), index < 256
        else { return nil }
        self.init(vaultID: vaultID, device: device, index: index, set: set)
        guard self.name == name else { return nil }
    }

    /// The `schemaVersion` a band's envelope context carries: the format version, the band count, the set and the band
    /// index, so that a band moved to another index or set, or presented under another format or count, fails before
    /// decryption. `EnvelopeContext` has six fields and the band needs nine bound (vault, device, set, index, count,
    /// format, key, counter, kind), so four of them share this one: `format << 32 | count << 16 | set << 15 | index`,
    /// with a count of at most 256 and an index below it. The format and the count are those the band's own frame
    /// gives: a later format's band has the same word with its own (`BandObject`, "What never changes").
    public static func contextWord(
        format: UInt8 = BandFormat.version, bandCount: Int, index: Int, set: BandSet = .items
    ) -> UInt64 {
        UInt64(format) << 32 | UInt64(UInt16(truncatingIfNeeded: bandCount)) << 16 | set.contextBit << 15
            | UInt64(index)
    }

    /// The authenticated context a band at this location must carry: the device as record ID, the counter as record
    /// version, under the vault key `keyID` (ADR 0011, "Band contents and integrity").
    public func envelopeContext(
        keyID: UUID, format: UInt8 = BandFormat.version, bandCount: Int, counter: UInt64
    ) -> EnvelopeContext {
        EnvelopeContext(
            recordID: device, vaultID: vaultID,
            schemaVersion: Self.contextWord(format: format, bandCount: bandCount, index: index, set: set),
            kind: .syncBand, keyID: keyID, recordVersion: counter)
    }
}
