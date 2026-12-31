import Foundation

/// Where a SQLite store's files go and what protects them: the one way each of the three stores opens its path
/// (docs/02-architecture.md §6).
enum VaultDatabaseFiles {
    /// Gives the database's directory the vault's protection class, creating it if it is missing, and returns the path
    /// to open. Called before the connection opens: SQLite creates the database, `-wal`, `-shm` and `-journal` itself,
    /// and each takes the class of the directory it is created in.
    ///
    /// `SQLITE_OPEN_NOFOLLOW` refuses a symlink anywhere in the path, and system paths contain some
    /// (`/var` → `/private/var`). The directory is resolved here; the database file itself must still not be a link,
    /// which is the case the flag exists for.
    static func prepareDirectory(of url: URL, attributes: any FileAttributePolicy) throws -> URL {
        try attributes.createDirectories(to: url.deletingLastPathComponent(), purpose: .vault)
        let url = try resolvingDirectory(of: url)
        try attributes.apply(to: url.deletingLastPathComponent(), purpose: .vault)
        return url
    }

    /// Sets the class on the database files that exist: one an earlier build created may have been made in a directory
    /// that had none. Called once the database is open.
    static func protectExistingFiles(of url: URL, attributes: any FileAttributePolicy) throws {
        for suffix in ["", "-wal", "-shm"] {
            let file = URL(fileURLWithPath: url.path + suffix, isDirectory: false)
            guard FileManager.default.fileExists(atPath: file.path) else { continue }
            try attributes.apply(to: file, purpose: .vault)
        }
    }

    /// `url` with its directory's links resolved, and not its own.
    static func resolvingDirectory(of url: URL) throws -> URL {
        URL(
            fileURLWithPath: try SQLiteRecordStore.resolvingSymlinks(url.deletingLastPathComponent().path),
            isDirectory: true
        ).appendingPathComponent(url.lastPathComponent, isDirectory: false)
    }
}
