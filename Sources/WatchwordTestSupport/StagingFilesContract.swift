import Foundation
import SecureMemory
import WatchwordPresentation

/// The `StagingFiles` contract (docs/02-architecture.md §14.1; ADR 0012, D1 and D2): a staged file and its sub-folder
/// are created and never opened, a failure leaves nothing, no path below the temporary directory is trusted, and only
/// what was staged is ever removed. Each check returns what it found wrong. The first five are also "Adversarial:
/// staging files". `mise-tasks/test/contract-runs.txt` lists every implementation and where it runs.
package enum StagingFilesContract {
    package static let port = "StagingFiles"

    /// One implementation over a temporary directory, with what the port does not show.
    package struct Subject<Files: StagingFiles> {
        package let files: Files
        /// What `stage` creates the file with. Nothing can be planted at a staged name through `stage`, which has just
        /// created the sub-folder.
        package let write: (SecureBytes, URL, StagingPurpose) throws -> Void
        package let audit: any FileCreationAudit

        package init(
            files: Files, write: @escaping (SecureBytes, URL, StagingPurpose) throws -> Void,
            audit: any FileCreationAudit
        ) {
            self.files = files
            self.write = write
            self.audit = audit
        }
    }

    /// Makes one over a temporary directory, which names its sub-folders in turn from the second argument.
    package typealias Factory<Files: StagingFiles> = (URL, @escaping @Sendable () -> UUID) -> Subject<Files>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try ContractRun.began(port, by: Files.self)
        return try findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        var found: [String] = []
        found += try refusesExistingFile(make)
        found += try refusesLinkAtName(make)
        found += try createsFolderExclusively(make)
        found += try leavesNothingOnFailure(make)
        found += try replacesNonDirectoryFolder(make)
        found += try writesExactBytes(make)
        found += try keepsNoReference(make)
        found += try removesOnlyItsOwn(make)
        found += try asksBeforeCreating(make)
        return found
    }

    /// A file at the name makes the write throw, and is unchanged.
    package static func refusesExistingFile<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try withRoot(make) { place, subject in
            try StagingPurpose.allCases.flatMap { purpose -> [String] in
                let file = place.root.appendingPathComponent("planted.\(purpose)", isDirectory: false)
                try planted.write(to: file)
                var found: [String] = []
                if (try? subject.write(contents(), file, purpose)) != nil { found.append("wrote over a file") }
                if try Data(contentsOf: file) != planted { found.append("changed the file at the name") }
                return found
            }
        }
    }

    /// A link at the name makes the write throw; it is still that link, and nothing is written through it, whether or
    /// not it leads anywhere.
    package static func refusesLinkAtName<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try withRoot(make) { place, subject in
            let target = place.root.appendingPathComponent("target", isDirectory: false)
            let nothing = place.root.appendingPathComponent("nothing", isDirectory: false)
            try planted.write(to: target)
            return try [target, nothing].flatMap { destination -> [String] in
                let link = place.root.appendingPathComponent("link to \(destination.lastPathComponent)")
                try FileManager.default.createSymbolicLink(at: link, withDestinationURL: destination)
                var found: [String] = []
                if (try? subject.write(contents(), link, .export)) != nil {
                    found.append("wrote at a link to \(destination.lastPathComponent)")
                }
                if try type(of: link) != .typeSymbolicLink { found.append("replaced the link at the name") }
                if try Data(contentsOf: target) != planted { found.append("changed what the link leads to") }
                if (try? type(of: nothing)) != nil { found.append("created what the link leads to") }
                return found
            }
        }
    }

    /// A directory, or a link to one, at the sub-folder's path makes `stage` throw, and nothing is written into either.
    package static func createsFolderExclusively<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try withRoot(make) { place, subject in
            let elsewhere = try place.directory("elsewhere")
            try FileManager.default.createDirectory(at: place.folder, withIntermediateDirectories: false)
            let directory = place.subfolder(0)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            let link = place.subfolder(1)
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: elsewhere)
            var found: [String] = []
            for name in ["directory", "link"]
            where (try? subject.files.stage(contents(), purpose: .export, named: "Export.csv")) != nil {
                found.append("staged in a \(name) that was there")
            }
            if try !names(in: elsewhere).isEmpty { found.append("wrote through the sub-folder's link") }
            if (try? type(of: link)) != .typeSymbolicLink { found.append("replaced the sub-folder's link") }
            if (try? names(in: directory)) != [] { found.append("changed the directory that was there") }
            return found
        }
    }

    /// A write that fails leaves neither the file nor its sub-folder, and what was staged before it is still there. The
    /// name is one byte past what a file system takes, so the sub-folder is created and the file is not, for root too.
    package static func leavesNothingOnFailure<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try withRoot(make) { place, subject in
            _ = try subject.files.stage(contents(), purpose: .export, named: "Export.csv")
            let before = try names(below: place.root)
            var found: [String] = []
            let tooLong = String(repeating: "a", count: 256)
            if (try? subject.files.stage(contents(), purpose: .emergencyKit, named: tooLong)) != nil {
                found.append("staged a file that could not be created")
            }
            if try names(below: place.root) != before { found.append("a failed write left something, or took more") }
            return found
        }
    }

    /// Anything but a real directory at the folder's path is removed and the folder made again, and nothing is written
    /// through a link that was there (review finding Z129).
    package static func replacesNonDirectoryFolder<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try ["file", "link"].flatMap { kind in
            try withRoot(make) { place, subject in
                let elsewhere = try place.directory("elsewhere")
                if kind == "file" {
                    try planted.write(to: place.folder)
                } else {
                    try FileManager.default.createSymbolicLink(at: place.folder, withDestinationURL: elsewhere)
                }
                let file = try? subject.files.stage(contents(), purpose: .export, named: "Export.csv")
                var found: [String] = []
                if file == nil { found.append("did not stage where a \(kind) was") }
                if try !names(in: elsewhere).isEmpty { found.append("wrote through the folder's link") }
                if try type(of: place.folder) != .typeDirectory { found.append("left a \(kind) for its folder") }
                return found
            }
        }
    }

    /// The file holds the bytes and nothing else, under its name, in a sub-folder of its own that the name cannot
    /// leave; and the bytes are the caller's still.
    package static func writesExactBytes<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try withRoot(make) { place, subject in
            let staged: [(name: String, bytes: [UInt8], purpose: StagingPurpose)] = [
                ("Export.csv", bytes, .export), ("empty", [], .export), ("../../Kit.pdf", bytes, .emergencyKit),
            ]
            return try staged.enumerated().flatMap { index, each -> [String] in
                let lent = SecureBytes(copying: each.bytes)
                let file = try subject.files.stage(lent, purpose: each.purpose, named: each.name)
                let expected = place.subfolder(index).appendingPathComponent(StagingLayout.safeName(each.name))
                var found: [String] = []
                if file.path != expected.path { found.append("staged \(each.name) at \(file.path)") }
                if try Data(contentsOf: file) != Data(each.bytes) { found.append("\(each.name) holds other bytes") }
                if lent.isZeroised { found.append("wiped the caller's bytes") }
                return found
            }
        }
    }

    /// Nothing holds the bytes once `stage` has returned, so the caller's wipe is the last of them.
    package static func keepsNoReference<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try withRoot(make) { _, subject in
            weak var kept: SecureBytes?
            func stage() throws {
                let lent = contents()
                kept = lent
                _ = try subject.files.stage(lent, purpose: .export, named: "Export.csv")
            }
            try stage()
            return kept == nil ? [] : ["kept the bytes"]
        }
    }

    /// `remove` takes one staged file with its sub-folder, and `sweep` all of them and the folders an earlier build
    /// staged in: exactly `Export-<UUID>`, a real directory holding one regular file (review finding Z129).
    package static func removesOnlyItsOwn<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try withRoot(make) { place, subject in
            let first = try subject.files.stage(contents(), purpose: .export, named: "first.csv")
            let second = try subject.files.stage(contents(), purpose: .export, named: "second.csv")
            let unrelated = place.root.appendingPathComponent("unrelated.txt", isDirectory: false)
            try planted.write(to: unrelated)
            subject.files.remove(unrelated)
            subject.files.remove(place.folder)
            subject.files.remove(second.appendingPathComponent("below", isDirectory: false))
            var found: [String] = []
            if (try? names(in: place.folder))?.count != 2 { found.append("`remove` took what it was not given") }
            subject.files.remove(first)
            if (try? type(of: first.deletingLastPathComponent())) != nil { found.append("`remove` left the file") }
            if (try? Data(contentsOf: second)) != Data(bytes) { found.append("`remove` took another file") }

            func earlier(_ name: String, holding files: [String]) throws -> URL {
                let directory = try place.directory(name)
                for file in files { try planted.write(to: directory.appendingPathComponent(file)) }
                return directory
            }
            let ours = try earlier("Export-\(UUID().uuidString)", holding: ["old.csv"])
            let linked = try earlier("Export-\(UUID().uuidString)", holding: [])
            try FileManager.default.createSymbolicLink(
                at: linked.appendingPathComponent("link"), withDestinationURL: unrelated)
            let link = place.root.appendingPathComponent("Export-\(UUID().uuidString)", isDirectory: false)
            let others = [
                try earlier("Export-reports", holding: ["q3.pdf"]),
                try earlier("Export-\(UUID().uuidString)", holding: ["a.txt", "b.txt"]),
                try earlier("Export-\(UUID().uuidString)", holding: []), linked, link, unrelated,
                try earlier("led to", holding: ["a.txt"]),
            ]
            try FileManager.default.createSymbolicLink(at: link, withDestinationURL: others[6])
            subject.files.sweep()
            if (try? type(of: place.folder)) != nil { found.append("`sweep` left the folder") }
            if (try? type(of: ours)) != nil { found.append("`sweep` left an earlier build's folder") }
            for other in others where (try? type(of: other)) == nil {
                found.append("`sweep` took \(other.lastPathComponent), which is not its own")
            }
            subject.files.sweep()  // With nothing there.
            return found
        }
    }

    /// Every directory was named to the policy for the staging folder's purpose, and the file for its own, before they
    /// existed (`FileCreationAudit`), the temporary directory included where it was missing.
    package static func asksBeforeCreating<Files: StagingFiles>(_ make: Factory<Files>) throws -> [String] {
        try StagingPurpose.allCases.flatMap { purpose in
            try withRoot { root in
                let subject = make(root.appendingPathComponent("tmp", isDirectory: true), { UUID() })
                _ = try subject.files.stage(contents(), purpose: purpose, named: "file")
                return try subject.audit.violations(
                    under: root, purpose: purpose.rawValue, directories: "stagingFolder")
            }
        }
    }

    private static let bytes = [UInt8](0...255) + [UInt8](repeating: 0, count: 5000) + [0xFF]
    private static let planted = Data("planted".utf8)

    private static func contents() -> SecureBytes { SecureBytes(copying: bytes) }

    /// A temporary directory and the names its sub-folders will have.
    private struct Place {
        let root: URL
        let names: [UUID]

        var folder: URL { root.appendingPathComponent(StagingLayout.folderName, isDirectory: true) }

        /// The path of the sub-folder made `index` calls after the first.
        func subfolder(_ index: Int) -> URL {
            folder.appendingPathComponent(names[index].uuidString, isDirectory: true)
        }

        func directory(_ name: String) throws -> URL {
            let url = root.appendingPathComponent(name, isDirectory: true)
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
            return url
        }
    }

    private static func withRoot<Files: StagingFiles>(
        _ make: Factory<Files>, _ check: (Place, Subject<Files>) throws -> [String]
    ) throws -> [String] {
        try withRoot { root in
            let place = Place(root: root, names: (0..<4).map { _ in UUID() })
            let next = LockedValue(0)
            let names = place.names
            return try check(
                place,
                make(root) {
                    names[
                        next.withLock { index in
                            defer { index += 1 }
                            return index
                        }]
                })
        }
    }

    private static func withRoot(_ check: (URL) throws -> [String]) throws -> [String] {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("watchword-staging-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        return try check(root)
    }

    private static func type(of url: URL) throws -> FileAttributeType? {
        try FileManager.default.attributesOfItem(atPath: url.path)[.type] as? FileAttributeType
    }

    private static func names(in directory: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory.path)
    }

    private static func names(below directory: URL) throws -> [String] {
        try FileManager.default.subpathsOfDirectory(atPath: directory.path).sorted()
    }
}
