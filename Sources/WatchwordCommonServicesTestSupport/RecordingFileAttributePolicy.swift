import Foundation
import SecureMemory
import WatchwordCommonServices
import WatchwordTestSupport

/// A `FileAttributePolicy` that writes down each call, with what was at the path before it, and leaves the answer to the
/// policy it was given: the `FileCreationAudit` of a common service.
public final class RecordingFileAttributePolicy: FileAttributePolicy, FileCreationAudit {
    private let base: any FileAttributePolicy
    private let recorded = LockedValue<[FileAnnouncement]>([])

    public init(over base: any FileAttributePolicy) {
        self.base = base
    }

    public var announcements: [FileAnnouncement] { recorded.withLock { $0 } }

    public func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions {
        record(url, purpose)
        return base.creationOptions(for: url, purpose: purpose)
    }

    public func apply(to url: URL, purpose: FilePurpose) throws {
        record(url, purpose)
        try base.apply(to: url, purpose: purpose)
    }

    private func record(_ url: URL, _ purpose: FilePurpose) {
        let announcement = FileAnnouncement(of: url, purpose: purpose.rawValue)
        recorded.withLock { $0.append(announcement) }
    }
}
