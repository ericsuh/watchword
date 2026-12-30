import Foundation
import SecureMemory
import WatchwordPresentation

/// `StagingFiles` over the file system (docs/02-architecture.md §14.1): `<temporary directory>/Watchword Staging/`, and
/// in it a sub-folder per file, each named by a UUID.
///
/// - **The attributes are the policy's**, asked before anything is created: `stagingFolder` for the folder and each
///   sub-folder, whose exclusion from backup is set before there is anything in them, and the file's own purpose for
///   the file. The file has its class from its creation and is never passed to `apply`, which would have nothing to
///   add. A policy that fails makes `stage` throw.
/// - **No path is trusted** (review finding Z129; A8, or anyone who can write the user's temporary directory in an
///   unsandboxed build). What is at the folder's path and is no real directory, a link above all, is removed and the
///   folder made again. The sub-folder and the file are created, never opened. The temporary directory itself is the
///   system's. A swap between a check and the write after it is not excluded.
/// - **What is staged is wiped as far as the code owns it**: the one copy a write is made from is zeroed in the object
///   itself. What the system keeps of a written file is beyond reach.
package struct FileStagingFiles: StagingFiles {
    private let temporaryDirectory: URL
    private let attributes: any FileAttributePolicy
    private let names: @Sendable () -> UUID

    /// The folder everything is staged in.
    package var folder: URL {
        temporaryDirectory.appendingPathComponent(StagingLayout.folderName, isDirectory: true)
    }

    /// - Parameter names: A new name for each sub-folder.
    package init(
        temporaryDirectory: URL, attributes: any FileAttributePolicy, names: @escaping @Sendable () -> UUID
    ) {
        self.temporaryDirectory = temporaryDirectory
        self.attributes = attributes
        self.names = names
    }

    package func stage(_ contents: SecureBytes, purpose: StagingPurpose, named filename: String) throws -> URL {
        try prepareFolder()
        let own = folder.appendingPathComponent(names().uuidString, isDirectory: true)
        try createDirectory(at: own)
        do {
            try attributes.apply(to: own, purpose: .stagingFolder)
            let file = own.appendingPathComponent(StagingLayout.safeName(filename), isDirectory: false)
            try writeExclusively(contents, to: file, purpose: purpose)
            return file
        } catch {
            try? FileManager.default.removeItem(at: own)
            throw error
        }
    }

    /// Creates `url` with the attributes of `purpose` and writes `contents` to it. It throws if anything is there, a
    /// link included, and nothing is written through it. Never `.atomic`, whose temporary file would replace what is
    /// there. `stage` is the only caller; the tests call it because a planted name cannot be reached through `stage`.
    package func writeExclusively(_ contents: SecureBytes, to url: URL, purpose: StagingPurpose) throws {
        let options = attributes.creationOptions(for: url, purpose: Self.filePurpose(purpose)).writing
        try contents.withMutableDataCopy { try $0.write(to: url, options: options.union(.withoutOverwriting)) }
    }

    package func remove(_ file: URL) {
        let own = file.deletingLastPathComponent().standardizedFileURL
        guard own.deletingLastPathComponent().standardizedFileURL.path == folder.standardizedFileURL.path else {
            return
        }
        try? FileManager.default.removeItem(at: own)
    }

    package func sweep() {
        let manager = FileManager.default
        try? manager.removeItem(at: folder)
        let names = (try? manager.contentsOfDirectory(atPath: temporaryDirectory.path)) ?? []
        for name in names where StagingLayout.isEarlierExport(name) {
            let earlier = temporaryDirectory.appendingPathComponent(name, isDirectory: true)
            if holdsOneFile(earlier) { try? manager.removeItem(at: earlier) }
        }
    }

    /// The staged files, for tests: everything in the sub-folders.
    package func stagedFiles() -> [URL] {
        let manager = FileManager.default
        return ((try? manager.contentsOfDirectory(atPath: folder.path)) ?? []).flatMap { name -> [URL] in
            let own = folder.appendingPathComponent(name, isDirectory: true)
            let files = (try? manager.contentsOfDirectory(atPath: own.path)) ?? []
            return files.map { own.appendingPathComponent($0, isDirectory: false) }
        }
    }

    /// Makes `folder` a real directory with its attributes: whatever else is at the path, read without following a
    /// link, goes.
    private func prepareFolder() throws {
        // The system's own directory (or a test's), trusted as it is; made if it is missing.
        try attributes.createDirectories(to: temporaryDirectory, purpose: .stagingFolder)
        if type(of: folder) != .typeDirectory {
            if type(of: folder) != nil { try FileManager.default.removeItem(at: folder) }
            try createDirectory(at: folder)
        }
        // Each time: another build may have made it, or something changed it.
        try attributes.apply(to: folder, purpose: .stagingFolder)
    }

    /// Creates a directory where nothing is. Not with its intermediates: that succeeds over a link to a directory
    /// someone else chose.
    private func createDirectory(at url: URL) throws {
        let options = attributes.creationOptions(for: url, purpose: .stagingFolder)
        try FileManager.default.createDirectory(
            at: url, withIntermediateDirectories: false, attributes: options.directoryAttributes)
    }

    /// The earlier builds' folders held the export and nothing else (Z129).
    private func holdsOneFile(_ directory: URL) -> Bool {
        guard type(of: directory) == .typeDirectory,
            let contents = try? FileManager.default.contentsOfDirectory(atPath: directory.path), contents.count == 1
        else { return false }
        return type(of: directory.appendingPathComponent(contents[0], isDirectory: false)) == .typeRegular
    }

    /// The type of what is at `url` itself, a link not followed; `nil` if nothing is.
    private func type(of url: URL) -> FileAttributeType? {
        (try? FileManager.default.attributesOfItem(atPath: url.path))?[.type] as? FileAttributeType
    }

    private static func filePurpose(_ purpose: StagingPurpose) -> FilePurpose {
        switch purpose {
        case .export: .export
        case .emergencyKit: .emergencyKit
        }
    }
}
