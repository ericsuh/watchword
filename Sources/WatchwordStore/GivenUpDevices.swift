import Foundation

/// The device IDs this installation wrote under before the one it has (docs/02-architecture.md §6.1, rule 3), signed by
/// the account (`SignatureDomain.givenUpDevices`) in the commit that gave the last of them up:
///
///     WWGU ‖ format 1 ‖ account 16 ‖ present ID 16 ‖ count 1 ‖ IDs 16 each, oldest first ‖ signature 64
///
/// An installation may rename what it wrote itself and nothing else, and no other row says which IDs were its own: a
/// state row or a registry entry names any device of the account as readily. What is before the count, and the
/// signature at the end, stay as they are in every later format.
///
/// The takeover that reads it comes with the band engine (ADR 0011, change 2's second half). Registration writes it
/// now, because what was given up before that cannot be told afterwards.
public struct GivenUpDevices: Sendable, Hashable {
    public static let magic = Array("WWGU".utf8)
    public static let format: UInt8 = 1
    /// Past this the oldest goes, and what is still written under it keeps that name.
    public static let maximumCount = 32
    /// The longest row any format may have, for good: every version looks for the signature of a row up to here, so a
    /// later version's is held by this one and never taken for no row. This format's own length follows from its count,
    /// after the signature.
    package static let maximumLength = 64 << 10

    public let accountID: UUID
    /// The ID the installation has now, which the record is signed for.
    public let presentID: UUID
    /// Oldest first, each once, never `presentID`, 1 to `maximumCount` of them.
    public let deviceIDs: [UUID]

    /// The record for an installation that is now `presentID` and was `givenUp` until now, after what `earlier`, its
    /// record as `givenUp`, names. `nil` where no ID was given up: `givenUp` is `presentID`.
    public init?(givingUp givenUp: UUID, for presentID: UUID, accountID: UUID, after earlier: GivenUpDevices?) {
        guard givenUp != presentID else { return nil }
        let before = (earlier?.deviceIDs ?? []).filter { $0 != givenUp && $0 != presentID }
        self.accountID = accountID
        self.presentID = presentID
        deviceIDs = Array((before + [givenUp]).suffix(Self.maximumCount))
    }

    private init(accountID: UUID, presentID: UUID, deviceIDs: [UUID]) {
        self.accountID = accountID
        self.presentID = presentID
        self.deviceIDs = deviceIDs
    }

    /// The bytes the account signs: everything but the signature.
    public func signedBytes() -> [UInt8] {
        Self.magic + [Self.format] + Self.place(accountID: accountID, presentID: presentID)
            + [UInt8(deviceIDs.count)] + deviceIDs.flatMap(RowBytes.uuid)
    }

    /// What the stored `bytes` are to the account and the device ID the store names, `isSigned` answering whether the
    /// account signed a message. Signed and not exactly this format's one encoding is `held`.
    public static func read(
        _ bytes: [UInt8], accountID: UUID, presentID: UUID,
        isSigned: (_ message: [UInt8], _ signature: [UInt8]) -> Bool
    ) -> SignedRow<GivenUpDevices> {
        guard
            let (format, body) = SignedRowLayout.checked(
                bytes, magic: magic, place: place(accountID: accountID, presentID: presentID),
                maximumLength: maximumLength, isSigned: isSigned)
        else { return .notSigned }
        guard format == Self.format, let ids = parse(body), !ids.contains(presentID) else { return .held }
        return .verified(GivenUpDevices(accountID: accountID, presentID: presentID, deviceIDs: ids))
    }

    private static func parse(_ body: ArraySlice<UInt8>) -> [UUID]? {
        var reader = RowReader(body)
        guard let count = reader.byte(), count >= 1, count <= maximumCount else { return nil }
        var ids: [UUID] = []
        for _ in 0..<count {
            guard let id = reader.uuid(), !ids.contains(id) else { return nil }
            ids.append(id)
        }
        return reader.isAtEnd ? ids : nil
    }

    private static func place(accountID: UUID, presentID: UUID) -> [UInt8] {
        RowBytes.uuid(accountID) + RowBytes.uuid(presentID)
    }
}
