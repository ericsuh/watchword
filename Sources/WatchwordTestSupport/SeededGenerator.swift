import Foundation

/// SplitMix64: deterministic generator for tests only. Never used in production code.
public struct SeededGenerator: RandomNumberGenerator, Sendable {
    private var state: UInt64

    public init(seed: UInt64) {
        state = seed
    }

    public mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// A broken generator that cycles through a fixed list of words: the fault the record sealer's nonce guard exists to
/// catch (docs/04-test-plan.md §6.1).
public struct RepeatingGenerator: RandomNumberGenerator, Sendable {
    private let words: [UInt64]
    private var index = 0

    public init(words: [UInt64]) {
        precondition(!words.isEmpty)
        self.words = words
    }

    public mutating func next() -> UInt64 {
        defer { index = (index + 1) % words.count }
        return words[index]
    }
}

extension UUID {
    /// A version-4 UUID from `generator`: the same bytes as the internal `UUID.random(using:)` of `WatchwordKit`, under
    /// a name neither Foundation nor any module of ours declares, so that any test target can call it whatever it
    /// imports. Newer Foundation has a public `UUID.random(using:)` of its own: a test that called that name where none
    /// of our helpers was visible compiled on Linux, failed as internal on Xcode 16.4, and failed on Xcode 27 for an
    /// availability floor above the package's deployment target.
    public static func seeded(using generator: inout some RandomNumberGenerator) -> UUID {
        var bytes = (0..<2).flatMap { _ in
            let word = generator.next()
            return (0..<8).map { UInt8(truncatingIfNeeded: word >> (8 * $0)) }
        }
        bytes[6] = (bytes[6] & 0x0F) | 0x40
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        return UUID(
            uuid: (
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
                bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
            ))
    }
}
