import Crypto
import Foundation
import Testing
import WatchwordTestSupport

@testable import SecureMemory

extension PrimitiveConformance {
    @Suite("Secure bytes")
    struct SecureBytesTests {
        @Test("holds exactly the bytes it was given")
        func copying() {
            let bytes = SecureBytes(copying: [1, 2, 3, 4, 5])
            #expect(bytes.count == 5)
            #expect(Array(bytes) == [1, 2, 3, 4, 5])
            #expect(bytes[4] == 5)
        }

        @Test("zeroise wipes the whole allocation and marks the buffer zeroised")
        func zeroiseWipes() {
            let bytes = SecureBytes(copying: [UInt8](repeating: 0xA5, count: 64))
            #expect(!bytes.storageIsAllZero())
            bytes.zeroise()
            #expect(bytes.isZeroised)
            #expect(bytes.storageIsAllZero())
            bytes.zeroise()
            #expect(bytes.storageIsAllZero(), "zeroise is idempotent")
        }

        /// The shape of review §Z, Z83: `init(wiping:)` reaches the caller's buffer only while the caller's array is its
        /// only reference. The export used to wipe a copy-on-write duplicate and free the original unwiped; the session
        /// now moves the array out of its result before wiping it.
        @Test("wiping reaches a buffer only through its sole reference")
        func wipingNeedsTheOnlyReference() {
            let original: [UInt8] = [7, 7, 7, 7]
            let kept = original
            var shared = original
            _ = SecureBytes(wiping: &shared)
            #expect(shared == [0, 0, 0, 0] && kept == [7, 7, 7, 7], "the other reference keeps the plaintext")

            struct Holder { var bytes: [UInt8] }
            var holder = Holder(bytes: [9, 9, 9])
            var moved = holder.bytes
            holder.bytes = []
            let secure = SecureBytes(wiping: &moved)
            #expect(moved == [0, 0, 0] && Array(secure) == [9, 9, 9] && holder.bytes.isEmpty)
        }

        @Test("deinit wipes storage before the memory is released")
        func deinitWipes() {
            let probe = ZeroisationProbe()
            do {
                let bytes = SecureBytes(copying: [UInt8](repeating: 0xFF, count: 32), zeroisationProbe: probe)
                #expect(!bytes.storageIsAllZero())
                #expect(probe.observedAllZeroAtRelease == nil)
            }
            #expect(probe.observedAllZeroAtRelease == true)
        }

        @Test(
            "storage is page-aligned and a whole number of pages, so mlock never shares a page",
            arguments: [0, 1, 32, SecureBytes.pageSize, SecureBytes.pageSize + 1])
        func pageIsolation(_ count: Int) {
            let bytes = SecureBytes(count: count)
            #expect(bytes.storageIsPageIsolated)
            #expect(bytes.count == count)
        }

        @Test("init(wiping:) clears the caller's array")
        func wipingArray() {
            var source: [UInt8] = [9, 8, 7, 6]
            let bytes = SecureBytes(wiping: &source)
            #expect(source == [0, 0, 0, 0])
            #expect(Array(bytes) == [9, 8, 7, 6])
        }

        @Test("init(wiping:) clears the caller's Data")
        func wipingData() {
            var source = Data([9, 8, 7, 6])
            let bytes = SecureBytes(wiping: &source)
            #expect(source == Data([0, 0, 0, 0]))
            #expect(Array(bytes) == [9, 8, 7, 6])
        }

        /// The buffer an API wrote into is a reference: the zeros are there for whoever kept it.
        @Test("init(wiping:) clears the caller's NSMutableData, whoever else holds it")
        func wipingMutableData() {
            let source = NSMutableData(data: Data([9, 8, 7, 6]))
            let kept = source
            let bytes = SecureBytes(wiping: source)
            #expect(Data(referencing: kept) == Data([0, 0, 0, 0]))
            #expect(Array(bytes) == [9, 8, 7, 6])
            #expect(SecureBytes(wiping: NSMutableData()).isEmpty)
        }

        @Test("a copy, extracted or concatenated, is its own: wiping what it came from leaves it")
        func copiesAreTheirOwn() {
            let source = SecureBytes(copying: [1, 2, 3])
            let extracted = source.extracting(1..<3)
            let joined = SecureBytes.concatenating([source, source])
            source.zeroise()
            #expect(Array(extracted) == [2, 3])
            #expect(Array(joined) == [1, 2, 3, 1, 2, 3])
        }

        @Test("random bytes come from the injected generator, little-endian per word")
        func randomUsesInjectedGenerator() {
            var reference = SeededGenerator(seed: 42)
            let first = reference.next()
            let second = reference.next()
            let expected =
                (0..<8).map { UInt8(truncatingIfNeeded: first >> (8 * $0)) }
                + (0..<4).map { UInt8(truncatingIfNeeded: second >> (8 * $0)) }

            var generator = SeededGenerator(seed: 42)
            #expect(Array(SecureBytes(randomCount: 12, using: &generator)) == expected)

            var other = SeededGenerator(seed: 43)
            #expect(Array(SecureBytes(randomCount: 12, using: &other)) != expected)
        }

        @Test("concatenating and extracting preserve contents")
        func concatenateAndExtract() {
            let joined = SecureBytes.concatenating([
                SecureBytes(copying: [1, 2]), SecureBytes(count: 0), SecureBytes(copying: [3, 4, 5]),
            ])
            #expect(Array(joined) == [1, 2, 3, 4, 5])
            #expect(Array(joined.extracting(1..<4)) == [2, 3, 4])
            #expect(joined.extracting(2..<2).isEmpty)
        }

        @Test("constant-time equality compares contents, including the last byte")
        func constantTimeEquality() {
            let a = SecureBytes(copying: [1, 2, 3, 4])
            #expect(a.constantTimeEquals(a))
            #expect(a.constantTimeEquals(SecureBytes(copying: [1, 2, 3, 4])))
            #expect(!a.constantTimeEquals(SecureBytes(copying: [1, 2, 3, 5])))
            #expect(!a.constantTimeEquals(SecureBytes(copying: [1, 2, 3])))
        }

        @Test("printing, interpolation and dump never show the contents")
        func redacted() {
            let bytes = SecureBytes(copying: [0xDE, 0xAD, 0xBE, 0xEF])
            var dumped = ""
            dump(bytes, to: &dumped)
            for text in [bytes.description, bytes.debugDescription, "\(bytes)", String(reflecting: bytes), dumped] {
                for leak in ["dead", "beef", "222", "173", "190", "239"] {
                    #expect(!text.lowercased().contains(leak), "contents leaked into: \(text)")
                }
            }
            #expect(bytes.description == "SecureBytes(4 bytes, redacted)")
        }
    }

    @Suite("Secure bytes: misuse traps and copy-out")
    struct SecureBytesMisuseTests {
        @Test("unprotectedCopy is the named way out")
        func unprotectedCopy() {
            #expect(SecureBytes(copying: [7, 8, 9]).unprotectedCopy() == [7, 8, 9])
        }

        /// Every way to read the bytes.
        enum Reading: String, CaseIterable, Codable, Sendable {
            case subscripting, copyingOut, extracting, concatenating, comparingWithItself, comparing, comparedWith
            case asContiguousBytes, asContiguousStorage, asMutableData, asSymmetricKey

            func read(_ bytes: SecureBytes) {
                let other = SecureBytes(copying: [1, 2, 3])
                switch self {
                case .subscripting: _ = bytes[0]
                case .copyingOut: _ = bytes.unprotectedCopy()
                case .extracting: _ = bytes.extracting(0..<1)
                case .concatenating: _ = SecureBytes.concatenating([bytes])
                case .comparingWithItself: _ = bytes.constantTimeEquals(bytes)
                case .comparing: _ = bytes.constantTimeEquals(other)
                case .comparedWith: _ = other.constantTimeEquals(bytes)
                case .asContiguousBytes: bytes.withUnsafeBytes { _ in }
                case .asContiguousStorage: _ = bytes.withContiguousStorageIfAvailable { _ in }
                case .asMutableData: bytes.withMutableDataCopy { _ in }
                case .asSymmetricKey: _ = bytes.symmetricKey
                }
            }
        }

        /// An all-zero key is the worst key there is. The same reading before it is wiped is the control: what traps is the
        /// zeroisation.
        @Test("reading after zeroise traps rather than returning zeros, by whichever way", arguments: Reading.allCases)
        func readAfterZeroiseTraps(_ reading: Reading) async {
            reading.read(SecureBytes(copying: [1, 2, 3]))
            await #expect(processExitsWith: .failure) { [reading] in
                let bytes = SecureBytes(copying: [1, 2, 3])
                bytes.zeroise()
                reading.read(bytes)
            }
        }

        @Test(
            "reading outside the bytes traps, inside the page as beyond it", arguments: [-1, 3, SecureBytes.pageSize])
        func readOutsideTraps(_ index: Int) async {
            await #expect(processExitsWith: .failure) { [index] in
                _ = SecureBytes(copying: [1, 2, 3])[index]
            }
            await #expect(processExitsWith: .failure) { [index] in
                _ = SecureBytes(copying: [1, 2, 3]).extracting(min(index, 0)..<max(index + 1, 0))
            }
        }

        /// Review finding R7: the lock is recursive, so a same-thread zeroise inside a read must trap, not wipe.
        @Test("zeroising during a read on the same thread traps")
        func zeroiseDuringReadTraps() async {
            await #expect(processExitsWith: .failure) {
                let bytes = SecureBytes(copying: [1, 2, 3])
                bytes.withUnsafeBytes { _ in bytes.zeroise() }
            }
        }
    }

    @Suite("Secure bytes: CryptoKit bridging")
    struct SecureBytesCryptoKitTests {
        @Test("SymmetricKey round-trips through SecureBytes")
        func symmetricKeyRoundTrip() {
            let key = SymmetricKey(data: Array(0..<32) as [UInt8])
            let secure = SecureBytes(copying: key)
            #expect(Array(secure) == Array(0..<32))
            #expect(secure.symmetricKey == key)
        }
    }

    /// What a platform may refuse, so that nothing is promised: whether the pages are locked is reported and decides nothing.
    /// Linux's exclusion from core dumps is asked for and reported by nothing, so no test sees it.
    @Suite("Secure bytes: best effort")
    struct SecureBytesBestEffortTests {
        /// 16 MiB, twice Linux's usual memory-lock limit: where that holds, both answers are seen.
        @Test("whether or not its pages were locked, a buffer holds its bytes and is wiped")
        func pageLocking() {
            let buffers = (0..<64).map { SecureBytes(copying: [UInt8](repeating: UInt8($0) + 1, count: 256 << 10)) }
            for (index, bytes) in buffers.enumerated() {
                let what = "locked: \(bytes.isPageLocked)"
                #expect(bytes.unprotectedCopy() == [UInt8](repeating: UInt8(index) + 1, count: 256 << 10), "\(what)")
                bytes.zeroise()
                #expect(bytes.storageIsAllZero(), "\(what)")
            }
        }
    }
}
