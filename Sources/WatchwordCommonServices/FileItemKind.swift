import Foundation

/// What is at a path. **Only the file system's word that nothing is there is `missing`**; whatever else kept it from
/// looking is thrown (docs/02-architecture.md §7.3, §13.8). It is told in one look: a second, to see what a failed first
/// one meant, sees what another writer made in between.
public enum FileItemKind: Sendable {
    case missing, file, directory, other

    /// A file's attributes, as `FileManager.attributesOfItem` gives them or throws.
    typealias Look = @Sendable (_ path: String) throws -> [FileAttributeKey: Any]

    /// Without following a symbolic link in the last component (`attributesOfItem` does not traverse one).
    public init(at url: URL) throws {
        try self.init(at: url, look: Self.fileSystem)
    }

    /// As `init(at:)`, over `look`.
    init(at url: URL, look: Look) throws {
        let attributes: [FileAttributeKey: Any]
        do {
            attributes = try look(url.path)
        } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
            self = .missing
            return
        }
        switch attributes[.type] as? FileAttributeType {
        case .typeRegular?: self = .file
        case .typeDirectory?: self = .directory
        default: self = .other
        }
    }

    static let fileSystem: Look = { try FileManager.default.attributesOfItem(atPath: $0) }
}
