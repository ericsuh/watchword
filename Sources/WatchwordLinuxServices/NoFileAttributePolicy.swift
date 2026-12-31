import Foundation
import WatchwordCommonServices

/// The `FileAttributePolicy` of a platform with no data-protection classes and no backup flag: it asks for nothing and
/// sets nothing. For tests only, as this module is: no app can link it (ADR 0012, D1).
public struct NoFileAttributePolicy: FileAttributePolicy {
    public init() {}

    public func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions {
        FileCreationOptions(writing: [], directoryAttributes: [:])
    }

    public func apply(to url: URL, purpose: FilePurpose) throws {}
}
