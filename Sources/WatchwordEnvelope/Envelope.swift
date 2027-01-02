import Foundation

/// A complete record: header plus AEAD ciphertext with its tag appended (docs/02-architecture.md §5).
///
/// This module does no cryptography; it owns the format and every check that can be made before decryption.
/// `WatchwordCrypto.RecordCipher` seals and opens envelopes, using `authenticatedData` as the AEAD's associated data.
public struct Envelope: Sendable, Hashable {
    /// AES-GCM tag length in bytes.
    public static let tagLength = 16

    /// Upper bound on a serialized envelope. Item records are kilobytes and log segments batch many items, so 64 MiB
    /// is generous; its job is to bound what a hostile sync store can make one parse allocate (SEC9).
    public static let maximumLength = 64 << 20

    public let header: EnvelopeHeader
    /// Ciphertext followed by the 16-byte tag.
    public let ciphertext: [UInt8]

    public init(header: EnvelopeHeader, ciphertext: [UInt8]) throws {
        guard ciphertext.count >= Envelope.tagLength else { throw EnvelopeError.ciphertextTooShort(ciphertext.count) }
        let length = EnvelopeHeader.fixedPrefixLength + header.aad.count + ciphertext.count
        guard length <= Envelope.maximumLength else { throw EnvelopeError.tooLarge(length) }
        self.header = header
        self.ciphertext = ciphertext
    }

    /// The bytes the AEAD authenticates: the entire serialized header, not only the context. A byte flipped anywhere
    /// before the ciphertext then fails decryption, including in a field no parser check happens to cover.
    public var authenticatedData: [UInt8] {
        header.serialized()
    }

    public func serialized() -> [UInt8] {
        header.serialized() + ciphertext
    }

    /// Parses an envelope and checks it against the context the caller derived from the storage location.
    ///
    /// Order: size, magic, version, kind (in `EnvelopeHeader.parse`), key ID, full authenticated-data comparison,
    /// ciphertext length. Every one of these fails before any decryption is attempted.
    ///
    /// `maximumLength` defaults to the global cap; callers that know their record kind is small pass a tighter one,
    /// so a hostile store cannot make a 113-byte keyset cost tens of megabytes to reject (SEC9).
    public static func parse(
        _ bytes: [UInt8],
        expecting context: EnvelopeContext,
        maximumLength: Int = Envelope.maximumLength
    ) throws -> Envelope {
        let limit = min(maximumLength, Envelope.maximumLength)
        guard bytes.count <= limit else { throw EnvelopeError.tooLarge(bytes.count) }
        let (header, payloadOffset) = try EnvelopeHeader.parse(bytes, expecting: context.kind)
        guard header.keyID == context.keyID else {
            throw EnvelopeError.keyMismatch(expected: context.keyID, actual: header.keyID)
        }
        guard header.aad == context.canonicalAAD() else { throw EnvelopeError.contextMismatch }
        return try Envelope(header: header, ciphertext: Array(bytes[payloadOffset...]))
    }

    /// `parse(_:expecting:maximumLength:)` for a record that may have been written at any of the schema versions
    /// `schemas`: `context` in everything but its schema version, which is read from the envelope and held to the
    /// range. The same checks in the same order; the context returned is the one the envelope was compared with.
    ///
    /// A record that matches in everything else and names a version above the range is `laterSchemaVersion`, which a
    /// caller tells the person apart from damage ("update the app"). One below the range, or different anywhere else
    /// too, is `contextMismatch`. The version is the writer's claim until the envelope is opened, or until what
    /// carried it (a signed segment) has been verified.
    public static func parse(
        _ bytes: [UInt8],
        expecting context: EnvelopeContext,
        schemas: ClosedRange<UInt64>,
        maximumLength: Int = Envelope.maximumLength
    ) throws -> (envelope: Envelope, context: EnvelopeContext) {
        guard bytes.count <= min(maximumLength, Envelope.maximumLength) else {
            throw EnvelopeError.tooLarge(bytes.count)
        }
        let (header, _) = try EnvelopeHeader.parse(bytes, expecting: context.kind)
        // Bytes that are no context's encoding at any version keep the caller's, and fail the comparison below.
        var context = context
        if let claimed = context.schemaVersion(claimedBy: header.aad) { context.schemaVersion = claimed }
        let envelope = try parse(bytes, expecting: context, maximumLength: maximumLength)
        guard context.schemaVersion >= schemas.lowerBound else { throw EnvelopeError.contextMismatch }
        guard context.schemaVersion <= schemas.upperBound else {
            throw EnvelopeError.laterSchemaVersion(context.schemaVersion)
        }
        return (envelope, context)
    }
}
