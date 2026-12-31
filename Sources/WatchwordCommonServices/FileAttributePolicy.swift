import Foundation

/// What a common service creates a file or directory for. A service asks its `FileAttributePolicy` by purpose, never for
/// a protection class (docs/02-architecture.md §6; ADR 0012, D1).
public enum FilePurpose: String, CaseIterable, Sendable {
    /// The databases of envelopes and what syncs them, and the directory they are in.
    case vault
    /// This device's own sealed records and markers, which no backup may hold (§13.8).
    case deviceLocal
    /// An exported file on its way to where the person puts it.
    case export
    /// The Emergency Kit on its way there.
    case emergencyKit
    /// The folder those two wait in, and the sub-folder of each.
    case stagingFolder
}

/// What to create a file or directory with, from a `FileAttributePolicy`. The caller adds what is its own to decide:
/// `.atomic` or `.withoutOverwriting`, and POSIX permissions.
public struct FileCreationOptions {
    /// For a file: its protection class, and nothing else.
    public var writing: Data.WritingOptions
    /// For a directory: its protection class, and nothing else.
    public var directoryAttributes: [FileAttributeKey: Any]

    public init(writing: Data.WritingOptions, directoryAttributes: [FileAttributeKey: Any]) {
        self.writing = writing
        self.directoryAttributes = directoryAttributes
    }
}

/// The platform's file attributes: the data-protection class, and exclusion from backup. A port of the services, not of
/// the core, which never calls it (ADR 0012, D1). `FileAttributePolicyContract` says what an implementation owes.
///
/// **A service asks before it creates.** It calls `creationOptions` for each file and directory it is about to create,
/// creates it with what comes back, and calls `apply` once it exists (but for a staged file, whose folder carries the
/// backup flag). A file another library creates (SQLite's) cannot be asked for by itself: its directory is, before the
/// library starts, and it inherits the class. So nothing exists without its class, not even for a moment. Every service
/// that keeps files on this device takes its policy as a required argument: a default would let one be built that
/// protects nothing. `FileSyncTransport` takes none: its directory is the shared log, whose objects are sealed and
/// signed, and other devices write there too.
public protocol FileAttributePolicy: Sendable {
    /// Announces `url`, about to be created for `purpose`, and returns what to create it with.
    func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions
    /// Sets on `url`, which exists, what only an existing item carries (exclusion from backup), and its purpose's
    /// protection class where the service did not create it (a directory, an earlier build's file).
    func apply(to url: URL, purpose: FilePurpose) throws
}

extension FileAttributePolicy {
    /// Creates `url` and whatever is missing above it, one directory at a time from the top, each asked for first and
    /// created with what came back. What is there already is left alone.
    func createDirectories(to url: URL, purpose: FilePurpose) throws {
        var missing: [URL] = []
        var directory = url.absoluteURL
        while !Self.isDirectory(directory), directory.path != "/" {
            missing.append(directory)
            directory.deleteLastPathComponent()
        }
        for directory in missing.reversed() {
            let options = creationOptions(for: directory, purpose: purpose)
            // `true`, so that one another service created in the meantime is no error.
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true, attributes: options.directoryAttributes)
        }
    }

    /// Whether a directory is there, through a link too. By its attributes: `fileExists(atPath:isDirectory:)` takes a
    /// pointer, which only `SecureMemory` may (ADR 0001).
    private static func isDirectory(_ url: URL) -> Bool {
        let attributes = try? FileManager.default.attributesOfItem(atPath: url.resolvingSymlinksInPath().path)
        return attributes?[.type] as? FileAttributeType == .typeDirectory
    }
}
