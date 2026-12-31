import Foundation
import WatchwordCrypto

/// Reading the file the person chose to import or restore (PRD F8.1, F8.5), which is hostile (adversary A7): whatever
/// is said of its size, at most `maximumLength` bytes and one more are read, and a file that has that one is refused.
/// The parsers bound the rest themselves.
public enum ImportFile {
    /// The largest file read: an archive's bound, which every other format is well below.
    public static let maximumLength = AccountArchive.maximumLength

    public struct TooLarge: Error, Hashable, Sendable {
        public init() {}
    }

    static let chunkLength = 1 << 20

    /// The whole file. `next` returns its next bytes, at most as many as it is asked for and possibly fewer, and `nil`
    /// or none at its end. `statedLength` is what the file's provider says it holds, `nil` where it does not say: a
    /// file that says it is too large is refused without being read, and nothing else is believed of it.
    public static func read(statedLength: Int?, next: (_ count: Int) throws -> Data?) throws -> [UInt8] {
        try read(statedLength: statedLength, maximumLength: maximumLength, chunkLength: chunkLength, next: next)
    }

    static func read(
        statedLength: Int?, maximumLength: Int, chunkLength: Int, next: (_ count: Int) throws -> Data?
    ) throws -> [UInt8] {
        if let statedLength, statedLength > maximumLength { throw TooLarge() }
        var bytes: [UInt8] = []
        while bytes.count <= maximumLength {
            guard let chunk = try next(min(chunkLength, maximumLength + 1 - bytes.count)), !chunk.isEmpty else {
                return bytes
            }
            bytes.append(contentsOf: chunk)
        }
        throw TooLarge()
    }

    /// What the screen says of a file that was not read.
    public static func message(for error: any Error) -> String {
        error is TooLarge
            ? "That file is too large to be an export or a backup." : "The file could not be opened."
    }
}
