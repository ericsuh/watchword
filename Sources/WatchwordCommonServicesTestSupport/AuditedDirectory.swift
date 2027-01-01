import Foundation
import WatchwordCommonServices
import WatchwordTestSupport

/// An empty directory for one subject of a contract, the policy to give the service that creates its files there, and
/// what the contract's `asksBeforeCreating` asks of the two.
package struct AuditedDirectory {
    package let root: URL
    package let policy: RecordingFileAttributePolicy
    package let files: CreatedFiles

    /// - Parameter database: The name of the SQLite database the service creates there, if it does.
    package init(
        for purpose: FilePurpose, over base: any FileAttributePolicy, database: String? = nil
    ) throws {
        root = try CreatedFiles.newDirectory()
        policy = RecordingFileAttributePolicy(over: base)
        files = .under(root, audit: policy, purpose: purpose.rawValue, database: database)
    }
}
