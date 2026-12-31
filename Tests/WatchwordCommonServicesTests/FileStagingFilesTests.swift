import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordPresentation
import WatchwordTestSupport

/// The files staged for the system's file mover (docs/02-architecture.md §14.1), and what they ask the file-attribute
/// policy (§6). "Adversarial: staging files" runs the contract's obligations about planted paths as well.
@Suite("Staged files")
struct FileStagingFilesTests {
    @Test("the contract holds")
    func contract() throws {
        let found = try StagingFilesContract.violations { directory, names in
            let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
            let files = FileStagingFiles(temporaryDirectory: directory, attributes: policy, names: names)
            return .init(files: files, write: files.writeExclusively(_:to:purpose:), audit: policy)
        }
        #expect(found == [])
    }

    @Test("an implementation that breaks one obligation is found by it", arguments: BrokenStagingFiles.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenStagingFiles.Flaw) throws {
        let sound = try findings(of: nil)
        #expect(sound == [])
        let found = try findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenStagingFiles.Flaw?) throws -> [String] {
        try StagingFilesContract.findings { directory, names in
            let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
            let files = BrokenStagingFiles(flaw: flaw, directory: directory, policy: policy, names: names)
            return .init(files: files, write: files.write(_:to:purpose:), audit: policy)
        }
    }

    /// What was asked, in order, and what was there when it was: the folder and the sub-folder are out of backups while
    /// they are empty, and the file is asked for before it exists and never again.
    @Test(
        "the folder and each sub-folder have their attributes before anything is in them, and the file from the start")
    func order() throws {
        let root = try AttributeFixtures.root()
        defer { try? FileManager.default.removeItem(at: root) }
        let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        let names = [UUID(), UUID()]
        let next = LockedValue(names)
        let files = FileStagingFiles(
            temporaryDirectory: root.appendingPathComponent("tmp", isDirectory: true), attributes: policy,
            names: { next.withLock { $0.removeFirst() } })
        _ = try files.stage(SecureBytes(copying: [1]), purpose: .export, named: "Export.csv")
        _ = try files.stage(SecureBytes(copying: [1]), purpose: .emergencyKit, named: "Kit.pdf")
        let (first, second) = (names[0].uuidString, names[1].uuidString)
        #expect(
            AttributeFixtures.names(of: policy) == [
                "tmp-", "Watchword Staging-", "Watchword Staging+", first + "-", first + "+", "Export.csv-",
                "Watchword Staging+", second + "-", second + "+", "Kit.pdf-",
            ])
        #expect(
            policy.announcements.map(\.purpose)
                == Array(repeating: "stagingFolder", count: 5) + ["export"]
                + Array(repeating: "stagingFolder", count: 3) + ["emergencyKit"])
        for announcement in policy.announcements where !announcement.path.hasSuffix("Staging") {
            #expect(announcement.contents.isEmpty, "\(announcement.path) already held something")
        }
    }

    @Test("the directories are created with what the policy answers")
    func directoryAttributes() throws {
        let root = try AttributeFixtures.root()
        defer { try? FileManager.default.removeItem(at: root) }
        let files = FileStagingFiles(
            temporaryDirectory: root, attributes: ScriptedFileAttributePolicy.marking, names: { UUID() })
        let file = try files.stage(SecureBytes(copying: [1]), purpose: .export, named: "Export.csv")
        #expect(try AttributeFixtures.mode(of: files.folder) == 0o711)
        #expect(try AttributeFixtures.mode(of: file.deletingLastPathComponent()) == 0o711)
    }

    /// The error reaches the screen, which says that nothing was saved: a file that backups would take is not staged.
    @Test("a folder, or a sub-folder, whose attributes cannot be set stages nothing", arguments: [true, false])
    func attributesRefused(folder: Bool) throws {
        let root = try AttributeFixtures.root()
        defer { try? FileManager.default.removeItem(at: root) }
        let policy = ScriptedFileAttributePolicy(applying: { url, _ in
            if (url.lastPathComponent == StagingLayout.folderName) == folder {
                throw ScriptedFileAttributePolicy.Refused()
            }
        })
        let files = FileStagingFiles(temporaryDirectory: root, attributes: policy, names: { UUID() })
        #expect(throws: ScriptedFileAttributePolicy.Refused.self) {
            _ = try files.stage(SecureBytes(copying: [1]), purpose: .export, named: "Export.csv")
        }
        #expect(try FileManager.default.contentsOfDirectory(atPath: files.folder.path) == [])
    }
}

/// A staging implementation that is right but for one thing.
struct BrokenStagingFiles: StagingFiles {
    /// Each with a finding only that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case overwrites = "changed the file at the name"
        case replacesLinks = "replaced the link at the name"
        case followsLinks = "changed what the link leads to"
        case opensDirectories = "staged in a directory that was there"
        case leavesFailures = "a failed write left something, or took more"
        case trustsTheFolder = "wrote through the folder's link"
        case addsAByte = "Export.csv holds other bytes"
        case trustsTheName = "staged ../../Kit.pdf at "
        case wipesTheCallers = "wiped the caller's bytes"
        case keepsTheBytes = "kept the bytes"
        case removesAnyParent = "`remove` took what it was not given"
        case removesNothing = "`remove` left the file"
        case sweepsNothing = "`sweep` left the folder"
        case sweepsNoEarlierBuild = "`sweep` left an earlier build's folder"
        case sweepsEveryExport = "`sweep` took Export-reports, which is not its own"
        case asksLate = "file existed before it was announced for export"
        case asksForAnotherPurpose = "file was announced for export, not emergencyKit"
    }

    /// None: it meets the contract.
    let flaw: Flaw?
    let directory: URL
    let policy: RecordingFileAttributePolicy
    let names: @Sendable () -> UUID
    private let kept = LockedValue<[SecureBytes]>([])

    init(flaw: Flaw?, directory: URL, policy: RecordingFileAttributePolicy, names: @escaping @Sendable () -> UUID) {
        self.flaw = flaw
        self.directory = directory
        self.policy = policy
        self.names = names
    }

    private var folder: URL { directory.appendingPathComponent(StagingLayout.folderName, isDirectory: true) }
    private var sound: FileStagingFiles {
        FileStagingFiles(temporaryDirectory: directory, attributes: policy, names: names)
    }

    func stage(_ contents: SecureBytes, purpose: StagingPurpose, named filename: String) throws -> URL {
        let manager = FileManager.default
        if flaw != .trustsTheFolder,
            (try? manager.attributesOfItem(atPath: folder.path))?[.type] as? FileAttributeType != .typeDirectory
        {
            try? manager.removeItem(at: folder)
        }
        let own = folder.appendingPathComponent(names().uuidString, isDirectory: true)
        for each in [directory, folder, own] { _ = policy.creationOptions(for: each, purpose: .stagingFolder) }
        try manager.createDirectory(at: folder, withIntermediateDirectories: true)
        try manager.createDirectory(at: own, withIntermediateDirectories: flaw == .opensDirectories)
        let file = own.appendingPathComponent(
            flaw == .trustsTheName ? filename : StagingLayout.safeName(filename), isDirectory: false)
        if flaw == .keepsTheBytes { kept.withLock { $0.append(contents) } }
        do {
            try write(contents, to: file, purpose: purpose)
        } catch {
            if flaw != .leavesFailures { try? manager.removeItem(at: own) }
            throw error
        }
        if flaw == .wipesTheCallers { contents.zeroise() }
        return file
    }

    func write(_ contents: SecureBytes, to url: URL, purpose: StagingPurpose) throws {
        let manager = FileManager.default
        let isLink =
            (try? manager.attributesOfItem(atPath: url.path))?[.type] as? FileAttributeType == .typeSymbolicLink
        if isLink ? flaw == .replacesLinks : flaw == .overwrites { try? manager.removeItem(at: url) }
        let target = isLink && flaw == .followsLinks ? url.resolvingSymlinksInPath() : url
        if target != url { try? manager.removeItem(at: target) }
        let asked = flaw == .asksForAnotherPurpose ? FilePurpose.export : FilePurpose(rawValue: purpose.rawValue)!
        if flaw != .asksLate { _ = policy.creationOptions(for: url, purpose: asked) }
        try Data(contents.unprotectedCopy() + (flaw == .addsAByte ? [0] : []))
            .write(to: target, options: .withoutOverwriting)
        if flaw == .asksLate { _ = policy.creationOptions(for: url, purpose: asked) }
    }

    func remove(_ file: URL) {
        switch flaw {
        case .removesAnyParent: try? FileManager.default.removeItem(at: file)
        case .removesNothing: break
        default: sound.remove(file)
        }
    }

    func sweep() {
        let manager = FileManager.default
        switch flaw {
        case .sweepsNothing: break
        case .sweepsNoEarlierBuild: try? manager.removeItem(at: folder)
        case .sweepsEveryExport:
            for name in (try? manager.contentsOfDirectory(atPath: directory.path)) ?? [] where name.hasPrefix("Export-")
            { try? manager.removeItem(at: directory.appendingPathComponent(name)) }
        default: sound.sweep()
        }
    }
}
