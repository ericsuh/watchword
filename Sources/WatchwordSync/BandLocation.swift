import Foundation
import WatchwordEnvelope

/// The band format's fixed numbers (docs/adr/0011-state-based-sync.md, decision 1). Prototype phase 1.
public enum BandFormat {
    /// The band format's version. A band of a later version is refused alone (`requiresNewerVersion`).
    public static let version: UInt8 = 1
    /// The band count the ADR recommends for format 1. The prototype carries the count in every band's context and
    /// payload, so that the measurements at 16 and 64 run the same code; a released format fixes it (open question 2).
    public static let defaultBandCount = 32
    /// The band counts the prototype accepts: powers of two, so that `digest mod N` has no bias.
    public static let bandCounts: Set<Int> = [1, 2, 4, 8, 16, 32, 64, 128, 256]
    /// The `schemaVersion` of a retirement record's envelope context.
    public static let retirementSchemaVersion: UInt64 = 1

    /// A record's band: its keyed digest (the first 8 bytes of `HMAC-SHA256(K_band, recordID)`, big-endian, which only
    /// the keyring can compute) modulo the band count, a power of two.
    public static func band(ofDigest digest: UInt64, bandCount: Int) -> Int {
        precondition(bandCounts.contains(bandCount), "a band count must be a power of two up to 256")
        return Int(digest & UInt64(bandCount - 1))
    }
}

/// Where a band lives on a band transport, and so what it must be (ADR 0011, decision 1, "Bands"):
/// `vault/<vaultID>/band/<deviceID>/<index, two digits>`, written only by the device it names.
///
/// The prototype allows up to 256 bands, so an index above 99 takes three digits; a released format with N = 32 never
/// does. Names come from a store that may be hostile (A1), so parsing is exact: anything that does not re-encode to the
/// same string is not a band.
public struct BandLocation: Hashable, Sendable {
    public let vaultID: UUID
    /// The device that writes the band, and whose signature it must carry.
    public let device: UUID
    public let index: Int

    public init(vaultID: UUID, device: UUID, index: Int) {
        precondition((0..<256).contains(index), "a band index is below 256")
        self.vaultID = vaultID
        self.device = device
        self.index = index
    }

    /// The prefix under which every band of a vault lives.
    public static func prefix(_ vaultID: UUID) -> String {
        SyncObjectLocation.vaultPrefix(vaultID) + "band/"
    }

    /// The prefix under which every band of one device lives.
    public static func prefix(_ vaultID: UUID, device: UUID) -> String {
        prefix(vaultID) + device.uuidString + "/"
    }

    public var name: String {
        Self.prefix(vaultID, device: device) + (index < 10 ? "0" : "") + String(index)
    }

    /// Parses a name exactly; `nil` for anything that is not the canonical name of a band.
    public init?(name: String) {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 5, parts[0] == "vault", parts[2] == "band",
            let vaultID = SyncObjectLocation.uuid(parts[1]),
            let device = SyncObjectLocation.uuid(parts[3]),
            (2...3).contains(parts[4].utf8.count), parts[4].utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
            let index = Int(parts[4]), index < 256
        else { return nil }
        self.init(vaultID: vaultID, device: device, index: index)
        guard self.name == name else { return nil }
    }

    /// The `schemaVersion` a band's envelope context carries: the format version, the band count and the band index,
    /// so that a band moved to another index, or presented under another format or count, fails before decryption.
    /// `EnvelopeContext` has six fields and the band needs eight bound (vault, device, index, count, format, key,
    /// counter, kind), so three of them share this one: `format << 32 | count << 16 | index`. Phase 2 decides whether
    /// the context grows a field instead (a format change to `EnvelopeContext`'s map).
    public static func schemaVersion(bandCount: Int, index: Int) -> UInt64 {
        UInt64(BandFormat.version) << 32 | UInt64(bandCount) << 16 | UInt64(index)
    }

    /// The authenticated context a band at this location must carry: the device as record ID, the counter as record
    /// version, under the vault key `keyID` (ADR 0011, "Band contents and integrity").
    public func envelopeContext(keyID: UUID, bandCount: Int, counter: UInt64) -> EnvelopeContext {
        EnvelopeContext(
            recordID: device, vaultID: vaultID, schemaVersion: Self.schemaVersion(bandCount: bandCount, index: index),
            kind: .syncBand, keyID: keyID, recordVersion: counter)
    }
}

/// Where a retirement record lives (ADR 0011, "Cleaning up a retired ID"):
/// `vault/<vaultID>/retired/<retired deviceID>/<cleaning deviceID>`, written once by the cleaning device. Two
/// administrators cleaning up at once write two records under two names; either suffices.
public struct RetirementLocation: Hashable, Sendable {
    public let vaultID: UUID
    public let retired: UUID
    /// The device that cleaned up, and whose signature the record must carry.
    public let cleaner: UUID

    public init(vaultID: UUID, retired: UUID, cleaner: UUID) {
        self.vaultID = vaultID
        self.retired = retired
        self.cleaner = cleaner
    }

    public static func prefix(_ vaultID: UUID) -> String {
        SyncObjectLocation.vaultPrefix(vaultID) + "retired/"
    }

    public var name: String {
        Self.prefix(vaultID) + retired.uuidString + "/" + cleaner.uuidString
    }

    public init?(name: String) {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 5, parts[0] == "vault", parts[2] == "retired",
            let vaultID = SyncObjectLocation.uuid(parts[1]), let retired = SyncObjectLocation.uuid(parts[3]),
            let cleaner = SyncObjectLocation.uuid(parts[4])
        else { return nil }
        self.init(vaultID: vaultID, retired: retired, cleaner: cleaner)
        guard self.name == name else { return nil }
    }

    /// The retired device as record ID; the record version is unused (0). The cleaner is bound by the signature over
    /// the name and by the payload, which must name it.
    public func envelopeContext(keyID: UUID) -> EnvelopeContext {
        EnvelopeContext(
            recordID: retired, vaultID: vaultID, schemaVersion: BandFormat.retirementSchemaVersion,
            kind: .syncRetirement, keyID: keyID, recordVersion: 0)
    }
}
