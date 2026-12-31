import Foundation
import SecureMemory

/// What a file is staged for. An implementation creates it with that purpose's attributes; the core names the purpose
/// and never a protection class (docs/02-architecture.md §6; ADR 0012, D1).
public enum StagingPurpose: String, CaseIterable, Sendable {
    /// A plaintext export or the encrypted archive (PRD F8.4, F8.5).
    case export
    /// The Emergency Kit PDF, with the Secret Key in it (F5.1).
    case emergencyKit
}

/// The one place the app writes a file of its own for the system's file mover to take: a plaintext export, the
/// encrypted archive, the Emergency Kit PDF (docs/02-architecture.md §14.1). `StagingFilesContract` says what an
/// implementation owes.
///
/// One fixed folder in the temporary directory, in no backup, with one sub-folder per staged file. Every removal that
/// depends on the process being alive (the mover's completion, a cancel, the screen closing, a lock) removes that
/// file's sub-folder; and the whole folder is swept whatever any model remembers, at launch before any UI, at every
/// lock and unlock, and at termination. So a copy left by a process that died while the mover was up (a crash, a force
/// quit, a jetsam kill, a power loss) is gone at the next launch at the latest (review §Z, Z80). What a dead process
/// leaves until then is the file as it was created: with its purpose's protection class on iOS, none asked for on
/// macOS.
public protocol StagingFiles: Sendable {
    /// Writes `contents` into a sub-folder of its own as `filename`, and returns the file. The sub-folder and the file
    /// are created, never opened: whatever is at either path makes this throw, and nothing is written through it. If it
    /// throws, no file or sub-folder it made is left.
    ///
    /// `contents` is read once and no reference is kept: wiping it is the caller's, when it needs it no more.
    func stage(_ contents: SecureBytes, purpose: StagingPurpose, named filename: String) throws -> URL
    /// Removes one staged file with its sub-folder. A URL not staged here is left alone.
    func remove(_ file: URL)
    /// Removes everything staged, and the folders an earlier build staged in. Safe to call at any time; a file the
    /// mover is still presenting goes with the rest (every caller drops that file at the same moment).
    func sweep()
}

/// The names of what is staged: the pure half of a `StagingFiles` (ADR 0012, D1). What is on disk is the
/// implementation's to check.
package enum StagingLayout {
    /// The folder's name in the temporary directory.
    package static let folderName = "Watchword Staging"
    /// What the folders began with that an export was staged in before this one existed, directly in the temporary
    /// directory.
    private static let earlierPrefix = "Export-"

    /// A file name with no path separator in it, so a name can never place the file outside its sub-folder.
    package static func safeName(_ filename: String) -> String {
        let cleaned = filename.replacingOccurrences(of: "/", with: "-").replacingOccurrences(of: "\\", with: "-")
        return cleaned.isEmpty || cleaned == "." || cleaned == ".." ? "Watchword file" : cleaned
    }

    /// Whether a folder's name is one an earlier build gave: exactly `Export-` and a UUID (review finding Z129). In an
    /// unsandboxed build the temporary directory is the user's, and another program's `Export-…` is not ours to remove.
    package static func isEarlierExport(_ name: String) -> Bool {
        name.hasPrefix(earlierPrefix) && UUID(uuidString: String(name.dropFirst(earlierPrefix.count))) != nil
    }
}

/// A screen asked for its file to be staged and holds none. The screen says that nothing was saved, as for any other
/// failure to stage.
public struct NothingToStage: Error, Equatable {
    public init() {}
}

/// Sweeps the staged files on every lock of the session, whether or not any screen model that staged one is still alive
/// (Z80). The app holds one for as long as it runs, registered with its `LockSignal`, and calls `launched()` from its
/// start, `sweep()` at every unlock and at termination.
///
/// The launch sweep is made once per process (review finding Z99): the app's start runs once per window, and a second
/// window opened while the first one's save sheet is up must not delete the file that sheet is presenting. A lock
/// still sweeps, and so loses a save whose sheet is up when it lands (architecture §14.1).
@MainActor
public final class StagingSweeper: LockSensitive {
    private let staging: any StagingFiles
    private var hasLaunched = false

    public init(staging: any StagingFiles, locks: LockSignal?) {
        self.staging = staging
        locks?.register(self)
    }

    public func sweep() {
        staging.sweep()
    }

    /// The launch sweep: the first call sweeps, every later one (another window's start) does nothing.
    public func launched() {
        guard !hasLaunched else { return }
        hasLaunched = true
        staging.sweep()
    }

    public func dropOnLock() {
        staging.sweep()
    }
}
