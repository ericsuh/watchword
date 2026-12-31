import Foundation
import Testing
import WatchwordCrypto

@testable import WatchwordPresentation

/// The bound on the file an import or a restore reads (PRD F8.1; adversary A7), whatever the file's provider says.
@Suite("Reading an import file")
struct ImportFileTests {
    struct Failed: Error {}

    /// A file of `length` bytes that hands over at most `atOnce` of them at a time, and counts what it handed over.
    struct Source {
        let bytes: [UInt8]
        let atOnce: Int
        private(set) var handedOver = 0
        private(set) var asked: [Int] = []

        init(_ length: Int, atOnce: Int = .max) {
            bytes = (0..<length).map { UInt8(truncatingIfNeeded: $0 &* 7) }
            self.atOnce = atOnce
        }

        mutating func next(_ count: Int) -> Data? {
            asked.append(count)
            let end = min(bytes.count, handedOver + min(count, atOnce))
            guard end > handedOver else { return nil }
            defer { handedOver = end }
            return Data(bytes[handedOver..<end])
        }

        mutating func read(stated: Int?) throws -> [UInt8] {
            try ImportFile.read(statedLength: stated, maximumLength: 100, chunkLength: 30) { next($0) }
        }
    }

    @Test("a file within the limit is read whole, however little of it comes at a time", arguments: [1, 7, 30, .max])
    func whole(atOnce: Int) throws {
        for length in [0, 1, 29, 30, 31, 99, 100] {
            for stated in [nil, 0, length, 100] {
                var source = Source(length, atOnce: atOnce)
                #expect(try source.read(stated: stated) == source.bytes)
            }
        }
    }

    @Test("a file over the limit is refused, after the limit and one byte at most, whatever it says of its size")
    func tooLarge() {
        for length in [101, 102, 130, 1000] {
            for atOnce in [1, 7, 30, .max] {
                for stated in [nil, 0, 100] {
                    var source = Source(length, atOnce: atOnce)
                    #expect(throws: ImportFile.TooLarge()) { try source.read(stated: stated) }
                    #expect(source.handedOver == 101)
                    #expect(source.asked.allSatisfy { (1...30).contains($0) })
                }
            }
        }
    }

    @Test("a file that says it is over the limit is not read at all")
    func saysTooLarge() throws {
        var source = Source(10)
        #expect(throws: ImportFile.TooLarge()) { try source.read(stated: 101) }
        #expect(source.asked.isEmpty)
    }

    @Test("a read that fails part-way hands over nothing")
    func failed() {
        var reads = 0
        #expect(throws: Failed.self) {
            try ImportFile.read(statedLength: nil) { _ in
                reads += 1
                if reads == 2 { throw Failed() }
                return Data([1])
            }
        }
    }

    /// An archive this app wrote is as large as an archive may be, and must be restorable.
    @Test("the limit is the largest archive's, and each refusal is worded")
    func limit() {
        #expect(ImportFile.maximumLength == AccountArchive.maximumLength)
        #expect(ImportFile.message(for: ImportFile.TooLarge()).contains("too large"))
        #expect(ImportFile.message(for: Failed()) == "The file could not be opened.")
    }
}
