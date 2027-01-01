import Foundation

/// One time a service named a file or directory to its file-attribute policy, with what was at the path then.
public struct FileAnnouncement: Sendable, Hashable {
    /// The path as `FileCreationAudit` compares it.
    public let path: String
    /// The purpose's raw name: this module can name no service module's type (ADR 0012, D1).
    public let purpose: String
    public let wasThere: Bool
    /// What was in it, if it was a directory.
    public let contents: Set<String>

    /// Reads what is at `url` now, so make it before the policy answers.
    public init(of url: URL, purpose: String) {
        path = Self.comparable(url.path)
        self.purpose = purpose
        // Not `fileExists`, which follows a link.
        wasThere = (try? FileManager.default.attributesOfItem(atPath: url.path)) != nil
        contents = Set((try? FileManager.default.contentsOfDirectory(atPath: url.path)) ?? [])
    }

    /// macOS spells its temporary directory `/var/…` and `/private/var/…`, and a service may use either.
    static func comparable(_ path: String) -> String {
        path.hasPrefix("/private/var/") ? String(path.dropFirst("/private".count)) : path
    }

    static func isDirectory(_ path: String) throws -> Bool {
        try FileManager.default.attributesOfItem(atPath: path)[.type] as? FileAttributeType == .typeDirectory
    }
}

/// What a service told its file-attribute policy, for "asks before creating" (ADR 0012, D1): **every file and directory a
/// service creates was named to its policy, for the service's purpose, before it existed.** A file created without
/// asking exists for a moment, or for good, without its protection class. A service that creates no file has an empty
/// audit, and nothing to find. **What was created is read from a listing made afterwards**, so a file made and removed
/// or renamed before it (a temporary one) is not seen: a service that makes such files is held to them by a test that
/// names them.
public protocol FileCreationAudit: Sendable {
    /// In order.
    var announcements: [FileAnnouncement] { get }
}

extension FileCreationAudit {
    /// What breaks the rule under `root`, where everything but `existing` (paths below it) was created by the service.
    ///
    /// - Parameter directories: The purpose of each directory, where it is another than the files'.
    /// - Parameter database: The name of a SQLite database. SQLite creates it, `-wal`, `-shm` and `-journal` itself, so
    ///   each may stand under its directory's announcement, made while the directory did not hold it yet. By these names
    ///   only.
    public func violations(
        under root: URL, purpose: String, directories: String? = nil, existing: Set<String> = [],
        database: String? = nil
    ) throws -> [String] {
        let everything = try FileManager.default.subpathsOfDirectory(atPath: root.path)
        let created = Set(everything).subtracting(existing).sorted()
        var found: [String] = []
        if created.isEmpty { found.append("nothing was created under \(root.path)") }
        for name in created {
            let path = FileAnnouncement.comparable(root.appendingPathComponent(name).path)
            let expected = try FileAnnouncement.isDirectory(path) ? directories ?? purpose : purpose
            let own = announcements.filter { $0.path == path && $0.purpose == expected }
            if own.contains(where: { !$0.wasThere }) { continue }
            let file = (path as NSString).lastPathComponent
            let directory = (path as NSString).deletingLastPathComponent
            if let database, ["", "-wal", "-shm", "-journal"].contains(where: { file == database + $0 }),
                announcements.contains(where: {
                    $0.path == directory && $0.purpose == purpose && !$0.contents.contains(file)
                })
            {
                continue
            }
            found.append("\(name) existed before it was announced for \(expected)")
        }
        for other in announcements where other.purpose != purpose && other.purpose != directories {
            found.append("\(other.path) was announced for \(other.purpose), not \(purpose)")
        }
        return found
    }
}

/// Where the storage of a contract's subject keeps its files, for the contract's `asksBeforeCreating`. A run always says
/// which: there is no default.
package enum CreatedFiles: Sendable {
    /// In memory: it creates none.
    case inMemory
    /// Everything under the directory was created by the service, for the purpose. `database` is as in
    /// `FileCreationAudit.violations`.
    case under(URL, audit: any FileCreationAudit, purpose: String, database: String?)

    /// A file that was never announced, for a test that a contract asks.
    package static func unannounced() throws -> CreatedFiles {
        struct Silent: FileCreationAudit {
            var announcements: [FileAnnouncement] { [] }
        }
        let root = try newDirectory()
        try Data([1]).write(to: root.appendingPathComponent("file"))
        return .under(root, audit: Silent(), purpose: "vault", database: nil)
    }

    /// An empty directory for a service to create its files under.
    package static func newDirectory() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("watchword-created-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    /// Files announced once, before they were created, and never again.
    package static func announcedOnce() throws -> CreatedFiles {
        struct Single: FileCreationAudit {
            let announcements: [FileAnnouncement]
        }
        let root = try newDirectory()
        let file = root.appendingPathComponent("file")
        let announcement = FileAnnouncement(of: file, purpose: "vault")
        try Data([1]).write(to: file)
        return .under(root, audit: Single(announcements: [announcement]), purpose: "vault", database: nil)
    }

    /// What `write` wrote over without announcing it again, where it writes over every file there is: a file written
    /// over is a new one, with attributes of its own. A database's files are not written over.
    func violations(replacing write: () async throws -> Void) async throws -> [String] {
        guard case .under(let root, let audit, let purpose, nil) = self else {
            try await write()
            return []
        }
        let before = audit.announcements.count
        try await write()
        let announced = Set(audit.announcements.dropFirst(before).filter { $0.purpose == purpose }.map(\.path))
        return try FileManager.default.subpathsOfDirectory(atPath: root.path).sorted().filter { name in
            let path = root.appendingPathComponent(name).path
            return try !FileAnnouncement.isDirectory(path) && !announced.contains(FileAnnouncement.comparable(path))
        }.map { "\($0) was written over without being announced again for \(purpose)" }
    }

    /// What was created without being announced first. Ask once the service has written.
    func violations() throws -> [String] {
        switch self {
        case .inMemory: []
        case .under(let root, let audit, let purpose, let database):
            try audit.violations(under: root, purpose: purpose, database: database)
        }
    }
}
