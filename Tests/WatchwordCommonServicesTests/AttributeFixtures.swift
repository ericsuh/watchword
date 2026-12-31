import Foundation
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordTestSupport

/// A policy a test writes: what each answers, and what `apply` does.
struct ScriptedFileAttributePolicy: FileAttributePolicy {
    var options: @Sendable (FilePurpose) -> FileCreationOptions = { _ in
        FileCreationOptions(writing: [], directoryAttributes: [:])
    }
    var applying: @Sendable (URL, FilePurpose) throws -> Void = { _, _ in }

    func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions { options(purpose) }
    func apply(to url: URL, purpose: FilePurpose) throws { try applying(url, purpose) }

    struct Refused: Error {}

    /// Directories nobody asks for by default (mode 0711): one that has it was created with what the policy answered.
    static let marking = ScriptedFileAttributePolicy(options: { _ in
        FileCreationOptions(writing: [], directoryAttributes: [.posixPermissions: NSNumber(value: 0o711)])
    })
}

enum AttributeFixtures {
    /// An empty directory for a service to create its own below.
    static func root() throws -> URL {
        let root = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("watchword-asking-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    static func mode(of url: URL) throws -> Int? {
        (try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber)?.intValue
    }

    /// What was named, by its last component, and whether it was there: `Watchword+` was, `Watchword-` was not.
    static func names(of policy: RecordingFileAttributePolicy) -> [String] {
        policy.announcements.map { ($0.path as NSString).lastPathComponent + ($0.wasThere ? "+" : "-") }
    }

    /// "Asks before creating" for a SQLite store (ADR 0012, D1), which owes four things: every directory it creates is
    /// asked for first and created with the answer; the directory has the vault's attributes before the connection
    /// opens, whoever created it; the database files that are there afterwards get them too; and where the directory, or
    /// one of the database's files, cannot be protected, no store is returned.
    static func checkDatabase<Store>(
        named name: String, sourceLocation: SourceLocation = #_sourceLocation,
        open: (URL, any FileAttributePolicy) throws -> Store
    ) throws {
        // Nothing is there: SQLite's files stand under the announcement of the directory it creates them in.
        let fresh = try root()
        let directory = fresh.appendingPathComponent("Library/Watchword", isDirectory: true)
        let url = directory.appendingPathComponent(name, isDirectory: false)
        let creating = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        let store = try open(url, creating)  // Held open: closing the last connection removes `-wal` and `-shm`.
        let files = ["", "-wal", "-shm"].map { name + $0 }
        #expect(
            Set(try FileManager.default.contentsOfDirectory(atPath: directory.path)) == Set(files),
            "an open database has all three", sourceLocation: sourceLocation)
        #expect(
            try creating.violations(under: fresh, purpose: "vault", database: name) == [],
            sourceLocation: sourceLocation)
        #expect(
            names(of: creating) == ["Library-", "Watchword-", "Watchword+"] + files.map { $0 + "+" },
            sourceLocation: sourceLocation)
        withExtendedLifetime(store) {}

        // The directory is there: it is given its attributes before the database is created in it.
        let present = try root()
        let applying = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        let second = try open(present.appendingPathComponent(name, isDirectory: false), applying)
        #expect(
            try applying.violations(under: present, purpose: "vault", database: name) == [],
            sourceLocation: sourceLocation)
        #expect(applying.announcements.first?.contents == [], sourceLocation: sourceLocation)
        withExtendedLifetime(second) {}

        // The answer is what the directories are created with.
        let marked = try root()
        _ = try open(
            marked.appendingPathComponent("Library/Watchword/\(name)", isDirectory: false),
            ScriptedFileAttributePolicy.marking)
        for created in ["Library", "Library/Watchword"] {
            #expect(
                try mode(of: marked.appendingPathComponent(created)) == 0o711, "\(created)",
                sourceLocation: sourceLocation)
        }

        // A directory that cannot be protected.
        let refused = try root()
        let refusing = ScriptedFileAttributePolicy(applying: { _, _ in throw ScriptedFileAttributePolicy.Refused() })
        #expect(throws: ScriptedFileAttributePolicy.Refused.self, sourceLocation: sourceLocation) {
            _ = try open(refused.appendingPathComponent(name, isDirectory: false), refusing)
        }
        #expect(
            try FileManager.default.contentsOfDirectory(atPath: refused.path) == [], sourceLocation: sourceLocation)

        // A file of the database that cannot be, each of the three in turn.
        for file in files {
            let refusingFile = ScriptedFileAttributePolicy(applying: { url, _ in
                if url.lastPathComponent == file { throw ScriptedFileAttributePolicy.Refused() }
            })
            #expect(throws: ScriptedFileAttributePolicy.Refused.self, "\(file)", sourceLocation: sourceLocation) {
                _ = try open(try root().appendingPathComponent(name, isDirectory: false), refusingFile)
            }
        }
    }
}
