import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordPresentation
import WatchwordTestSupport

/// Someone who can write the temporary directory, against the files the app stages there for the system's file mover (a
/// plaintext export, the Emergency Kit with the Secret Key; docs/02-architecture.md §14.1).
///
/// Threat model: **A8, local malware running as the user**, or, in an unsandboxed build (`app:test macos`, CI), any
/// other program, since the temporary directory is then the user's. They can plant files, links and directories at
/// every path the app will use, and are here given more than they have: the name of the next sub-folder, which is a
/// UUID. They must not make the app write a secret where they choose, or into something they can already read. What
/// they can read of the app's own files as the same user is beyond this. Every implementation of the port runs these,
/// over a factory of this target's own (`mise-tasks/test/contract-runs.txt`; the test-hook tripwire refuses
/// `writeExclusively` in Sources/).
@Suite("Adversarial: staging files", .tags(.adversarial))
struct AdversarialStagingFilesTests {
    static func files(
        in directory: URL, names: @escaping @Sendable () -> UUID
    ) -> StagingFilesContract.Subject<FileStagingFiles> {
        let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        let files = FileStagingFiles(temporaryDirectory: directory, attributes: policy, names: names)
        return .init(files: files, write: files.writeExclusively(_:to:purpose:), audit: policy)
    }

    /// A8 creates the file first, open to everyone or held open by a process of theirs: an export written into it would
    /// have their permissions and their reader.
    @Test("a file planted at the staged name is not written")
    func plantedFile() throws {
        let found = try StagingFilesContract.refusesExistingFile(Self.files(in:names:))
        #expect(found == [])
    }

    /// A8 puts a link at the staged name, to a synced folder, say, or to a file of the person's that would be
    /// overwritten.
    @Test("a link planted at the staged name is neither followed nor replaced")
    func plantedLink() throws {
        let found = try StagingFilesContract.refusesLinkAtName(Self.files(in:names:))
        #expect(found == [])
    }

    /// A8 plants the sub-folder itself, as a directory they hold open or as a link to one: created with its
    /// intermediates it would be taken as it is.
    @Test("a directory or a link planted at the sub-folder's path is not used")
    func plantedSubfolder() throws {
        let found = try StagingFilesContract.createsFolderExclusively(Self.files(in:names:))
        #expect(found == [])
    }

    /// A8 makes the write fail (a full disk, a name the file system refuses): a part of the export left behind would
    /// stay until a sweep, with no screen that knows of it.
    @Test("a write that fails leaves nothing of the file or its sub-folder")
    func failedWrite() throws {
        let found = try StagingFilesContract.leavesNothingOnFailure(Self.files(in:names:))
        #expect(found == [])
    }

    /// Z129: A8 makes `Watchword Staging` a link to a directory of their choosing, and the next export is written
    /// through it; or a file, and no export ever succeeds again.
    @Test("a link or a file planted at the staging folder's path is replaced, not written through")
    func plantedFolder() throws {
        let found = try StagingFilesContract.replacesNonDirectoryFolder(Self.files(in:names:))
        #expect(found == [])
    }
}
