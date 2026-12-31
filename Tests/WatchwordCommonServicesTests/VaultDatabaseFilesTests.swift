import Foundation
import Testing
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices

@testable import WatchwordCommonServices

@Suite("Vault database files")
struct VaultDatabaseFilesTests {
    /// Setting an attribute on a missing file throws on Apple platforms, and then the vault would not open: SQLite keeps
    /// `-wal` and `-shm` only while a connection needs them.
    @Test("only the database files that are there are given the class")
    func missingFilesAreLeftOut() throws {
        let url = try AttributeFixtures.root().appendingPathComponent("Watchword.sqlite", isDirectory: false)
        try Data().write(to: url)
        try Data().write(to: URL(fileURLWithPath: url.path + "-shm"))
        let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        try VaultDatabaseFiles.protectExistingFiles(of: url, attributes: policy)
        #expect(AttributeFixtures.names(of: policy) == ["Watchword.sqlite+", "Watchword.sqlite-shm+"])
    }
}
