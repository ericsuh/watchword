import Foundation
import Testing

@testable import WatchwordEnvelope

/// `Envelope.parse(_:expecting:schemas:maximumLength:)`: a record of a later schema version told apart from a damaged
/// one, byte for byte (docs/02-architecture.md §7.5, "Records of a later schema version").
@Suite("Envelope schema versions")
struct EnvelopeSchemaTests {
    static let context = EnvelopeContext(
        recordID: UUID(), vaultID: UUID(), schemaVersion: 3, kind: .item, keyID: UUID(), recordVersion: 41)

    static func envelope(
        aad: [UInt8], keyID: UUID = context.keyID, kind: EnvelopeKind = .item, ciphertext: Int = 20
    ) throws -> [UInt8] {
        let header = try EnvelopeHeader(kind: kind, keyID: keyID, nonce: [UInt8](repeating: 7, count: 12), aad: aad)
        return header.serialized() + [UInt8](repeating: 9, count: ciphertext)
    }

    static func at(_ version: UInt64, _ change: (inout EnvelopeContext) -> Void = { _ in }) -> EnvelopeContext {
        var context = Self.context
        context.schemaVersion = version
        change(&context)
        return context
    }

    /// Every length of integer the canonical encoding has, at both of its ends.
    static let versions: [UInt64] = [
        0, 1, 23, 24, 255, 256, 65_535, 65_536, UInt64(UInt32.max), UInt64(UInt32.max) + 1, .max,
    ]

    @Test("a version inside the range is read, and the context it was written at is returned", arguments: versions)
    func inRange(_ version: UInt64) throws {
        let bytes = try Self.envelope(aad: Self.at(version).canonicalAAD())
        for range in [version...version, 0...version, version...UInt64.max] {
            let read = try Envelope.parse(bytes, expecting: Self.context, schemas: range)
            #expect(read.context == Self.at(version))
            #expect(read.envelope.serialized() == bytes)
        }
    }

    @Test("a version above the range is a later one, and one below it a mismatch", arguments: versions)
    func outOfRange(_ version: UInt64) throws {
        let bytes = try Self.envelope(aad: Self.at(version).canonicalAAD())
        if version > 0 {
            #expect(throws: EnvelopeError.laterSchemaVersion(version)) {
                try Envelope.parse(bytes, expecting: Self.context, schemas: 0...(version - 1))
            }
        }
        if version < .max {
            #expect(throws: EnvelopeError.contextMismatch) {
                try Envelope.parse(bytes, expecting: Self.context, schemas: (version + 1)...UInt64.max)
            }
        }
    }

    @Test("a later version with any other difference is a mismatch, not a later version")
    func laterAndDifferent() throws {
        let others = [
            Self.at(9) { $0.recordID = UUID() }, Self.at(9) { $0.vaultID = UUID() },
            Self.at(9) { $0.kind = .vaultMetadata }, Self.at(9) { $0.recordVersion += 1 },
            Self.at(9) { $0.keyID = UUID() },
        ]
        for other in others {
            let bytes = try Self.envelope(aad: other.canonicalAAD())
            #expect(throws: EnvelopeError.contextMismatch) {
                try Envelope.parse(bytes, expecting: Self.context, schemas: 1...3)
            }
        }
        let aad = Self.at(9).canonicalAAD()
        let otherKey = UUID()
        #expect(throws: EnvelopeError.keyMismatch(expected: Self.context.keyID, actual: otherKey)) {
            try Envelope.parse(try Self.envelope(aad: aad, keyID: otherKey), expecting: Self.context, schemas: 1...3)
        }
        #expect(throws: EnvelopeError.kindMismatch(expected: .item, actual: .scanStatus)) {
            try Envelope.parse(try Self.envelope(aad: aad, kind: .scanStatus), expecting: Self.context, schemas: 1...3)
        }
        #expect(throws: EnvelopeError.ciphertextTooShort(15)) {
            try Envelope.parse(try Self.envelope(aad: aad, ciphertext: 15), expecting: Self.context, schemas: 1...3)
        }
        let bytes = try Self.envelope(aad: aad)
        #expect(throws: EnvelopeError.tooLarge(bytes.count)) {
            try Envelope.parse(bytes, expecting: Self.context, schemas: 1...3, maximumLength: bytes.count - 1)
        }
    }

    /// The claim is one integer in its one canonical form: any truncation, a trailing byte, a flip of any byte, and a
    /// longer encoding of the same number are bytes no context gives.
    @Test("bytes that are no context's canonical encoding claim no version")
    func notCanonical() throws {
        let later = Self.at(300).canonicalAAD()
        #expect(Self.context.schemaVersion(claimedBy: later) == 300)
        for length in 0..<later.count { #expect(Self.context.schemaVersion(claimedBy: Array(later[..<length])) == nil) }
        #expect(Self.context.schemaVersion(claimedBy: later + [0]) == nil)
        let claim = 38..<41
        #expect(Array(later[claim]) == [0x19, 0x01, 0x2C], "where the claim is")
        for index in later.indices where !claim.contains(index) {
            var flipped = later
            flipped[index] ^= 1
            #expect(Self.context.schemaVersion(claimedBy: flipped) == nil, "flip at \(index)")
        }
        // Nine in one byte is canonical; in a byte of its own, in two or in eight it is not, nor is another type.
        let nine = Self.at(9).canonicalAAD()
        for encoding in [[0x18, 9], [0x19, 0, 9], [0x1B, 0, 0, 0, 0, 0, 0, 0, 9], [0x1C, 9], [0x29], [0x1F]]
            as [[UInt8]]
        {
            let aad = Array(nine[..<38]) + encoding + Array(nine[39...])
            #expect(Self.context.schemaVersion(claimedBy: aad) == nil, "\(encoding)")
        }
    }
}
