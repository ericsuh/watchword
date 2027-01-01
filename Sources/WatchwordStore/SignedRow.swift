import Foundation

/// What a stored row that only this account's signature makes valid turned out to be (docs/02-architecture.md §6.1,
/// rule 1). The three are kept apart because each asks for something else, and none of them is "empty": whoever can
/// edit the file (A8) can make any row unsigned, and none that is signed.
public enum SignedRow<Contents: Sendable>: Sendable {
    /// Signed by this account for the place it was found in, and read.
    case verified(Contents)
    /// Signed by this account for the place it was found in, and not to be read by this version: a later version wrote
    /// it. It is kept as it is and reported. Nothing may replace it or go on as though it were not there.
    case held
    /// Anything else: damaged, planted, moved from another place, or another device's. It acts as no row does.
    case notSigned
}

extension SignedRow: Equatable where Contents: Equatable {}

/// The bytes every signed row of the record store has in common, in every version: its magic, a format byte and the
/// place it is signed for first, the signature last. So any version can check a row before it knows the format.
enum SignedRowLayout {
    static let signatureLength = 64

    /// The bytes between the prefix and the signature of `row`, with its format, if `isSigned` says that the account
    /// signed it and it is signed for this place. The signature is asked before the format is looked at: a damaged
    /// format byte is a row nobody signed, and only a signed one can hold anything up.
    ///
    /// - Parameters:
    ///   - place: What follows the format byte: the place the row was found in, as its columns say.
    ///   - maximumLength: The longest any format of this row may be. Not this format's longest: the length is looked at
    ///     before the signature, so a later version's longer row would be one nobody signed, and be replaced.
    static func checked(
        _ row: [UInt8], magic: [UInt8], place: [UInt8], maximumLength: Int,
        isSigned: (_ message: [UInt8], _ signature: [UInt8]) -> Bool
    ) -> (format: UInt8, body: ArraySlice<UInt8>)? {
        let prefixLength = magic.count + 1 + place.count
        guard row.count <= maximumLength, row.count >= prefixLength + signatureLength,
            row.prefix(magic.count).elementsEqual(magic),
            row[(magic.count + 1)..<prefixLength].elementsEqual(place)
        else { return nil }
        let end = row.count - signatureLength
        guard isSigned(Array(row[..<end]), Array(row[end...])) else { return nil }
        return (row[magic.count], row[prefixLength..<end])
    }
}

/// Reads the fields of a signed row in order. Each read names how many bytes it takes and answers `nil` where there are
/// fewer, so a length is compared with what is there before anything is copied.
struct RowReader {
    private var rest: ArraySlice<UInt8>

    init(_ bytes: ArraySlice<UInt8>) {
        rest = bytes
    }

    var isAtEnd: Bool { rest.isEmpty }

    mutating func bytes(_ count: Int) -> [UInt8]? {
        guard count >= 0, count <= rest.count else { return nil }
        defer { rest = rest.dropFirst(count) }
        return Array(rest.prefix(count))
    }

    mutating func byte() -> UInt8? {
        rest.popFirst()
    }

    mutating func uint32() -> UInt32? {
        bytes(4)?.reduce(0) { $0 << 8 | UInt32($1) }
    }

    mutating func uuid() -> UUID? {
        guard let b = bytes(16) else { return nil }
        return UUID(
            uuid: (
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
            ))
    }
}

/// The fixed-width encodings the signed rows use: big-endian numbers, raw UUIDs.
enum RowBytes {
    static func uuid(_ id: UUID) -> [UInt8] {
        let u = id.uuid
        return [
            u.0, u.1, u.2, u.3, u.4, u.5, u.6, u.7, u.8, u.9, u.10, u.11, u.12, u.13, u.14, u.15,
        ]
    }

    static func number<N: FixedWidthInteger>(_ value: N) -> [UInt8] {
        stride(from: N.bitWidth - 8, through: 0, by: -8).map { UInt8(truncatingIfNeeded: value >> N($0)) }
    }
}
