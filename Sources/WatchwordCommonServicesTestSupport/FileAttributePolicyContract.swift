import Foundation
import WatchwordCommonServices
import WatchwordTestSupport

/// The `FileAttributePolicy` contract (docs/02-architecture.md §6; ADR 0012, D1 and D2): every purpose has an answer that
/// depends on nothing else, the answer is a protection class and no other option, and what it says of an existing item
/// can be read back from the item. Each check returns what it found wrong.
/// `mise-tasks/test/contract-runs.txt` lists every policy and where it runs.
public enum FileAttributePolicyContract {
    package static let port = "FileAttributePolicy"

    /// How a run answers `classReadsBack`, which needs a platform whose files report the class they were given.
    package enum ClassReadsBack {
        case checked
        /// It is not run here: the run declares why.
        case declared(ContractDeclaration.Kind)
    }

    /// The run of the contract over one policy, with the lines that say it ran and what it declares.
    ///
    /// - Parameter excluded: The purposes whose files the policy keeps out of backups.
    package static func violations<Policy: FileAttributePolicy>(
        of policy: Policy, excluding excluded: Set<FilePurpose>, classReadsBack: ClassReadsBack
    ) throws -> [String] {
        try ContractRun.began(port, by: Policy.self)
        switch classReadsBack {
        case .checked:
            return try findings(of: policy, excluding: excluded, checkingClass: true)
        case .declared(let kind):
            try ContractDeclaration(
                port: port, implementation: Policy.self, obligation: "classReadsBack", kind: kind
            ).write()
            return try findings(of: policy, excluding: excluded, checkingClass: false)
        }
    }

    /// `violations` without the lines, for a test of the contract itself.
    package static func findings(
        of policy: any FileAttributePolicy, excluding excluded: Set<FilePurpose>, checkingClass: Bool
    ) throws -> [String] {
        var found: [String] = []
        found += mappingIsStable(policy)
        found += onlyAProtectionClass(policy)
        found += try exclusionReadsBack(policy, excluding: excluded)
        if checkingClass { found += try classReadsBack(policy) }
        return found
    }

    /// The same options for a purpose each time, whatever the URL.
    public static func mappingIsStable(_ policy: any FileAttributePolicy) -> [String] {
        FilePurpose.allCases.flatMap { purpose in
            let first = Answer(policy.creationOptions(for: URL(fileURLWithPath: "/a/b"), purpose: purpose))
            return ["/a/b", "/a/c.sqlite", "/"].compactMap { path in
                let again = Answer(policy.creationOptions(for: URL(fileURLWithPath: path), purpose: purpose))
                return again == first ? nil : "\(purpose) at \(path) gave \(again), and \(first) before"
            }
        }
    }

    /// A class for a file and the same one for a directory, or neither. Never `.atomic` or `.withoutOverwriting`, which
    /// are the caller's, so that no policy can turn an exclusive creation into an overwrite; and no attribute the
    /// caller sets itself.
    public static func onlyAProtectionClass(_ policy: any FileAttributePolicy) -> [String] {
        FilePurpose.allCases.flatMap { purpose in
            let answer = Answer(policy.creationOptions(for: URL(fileURLWithPath: "/a/b"), purpose: purpose))
            var found: [String] = []
            if !answer.otherAttributes.isEmpty {
                found.append("\(purpose) sets \(answer.otherAttributes) on a directory")
            }
            guard let file = Answer.classes[answer.writing] else {
                return found + ["\(purpose) writes with options that are no protection class: \(answer.writing)"]
            }
            if file != answer.directoryClass {
                let (written, created) = (file ?? noClass, answer.directoryClass ?? noClass)
                found.append("\(purpose) gives a file \(written) and a directory \(created)")
            }
            return found
        }
    }

    /// Exactly the purposes in `excluded` are marked, on files and on directories. "Not marked" is read against an item
    /// beside it that no policy has seen, since what a platform says of a plain one is its own affair.
    public static func exclusionReadsBack(
        _ policy: any FileAttributePolicy, excluding excluded: Set<FilePurpose>
    ) throws -> [String] {
        try withItems(from: policy) { purpose, kind, item, plain in
            func isExcluded(_ url: URL) throws -> Bool {
                let url = URL(fileURLWithPath: url.path)  // A URL remembers what it was asked before.
                return try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup ?? false
            }
            let expected = try excluded.contains(purpose) || isExcluded(plain)
            let actual = try isExcluded(item)
            return actual == expected ? nil : "a \(kind) for \(purpose): excluded from backup is \(actual)"
        }
    }

    /// A file and a directory created with the answer, and then given it again, have its class; without one, what the
    /// platform gives any item.
    public static func classReadsBack(_ policy: any FileAttributePolicy) throws -> [String] {
        try withItems(from: policy) { purpose, kind, item, plain in
            func protection(_ url: URL) throws -> String? {
                (try FileManager.default.attributesOfItem(atPath: url.path)[.protectionKey] as? FileProtectionType)?
                    .rawValue
            }
            let expected =
                try Answer(policy.creationOptions(for: item, purpose: purpose)).directoryClass
                ?? protection(plain)
            let actual = try protection(item)
            let (found, wanted) = (actual ?? noClass, expected ?? noClass)
            return actual == expected ? nil : "a \(kind) for \(purpose) has \(found), not \(wanted)"
        }
    }

    private static let noClass = "no class"

    /// Runs `check` on a file and a directory for each purpose, created and applied as a service does, beside one of the
    /// same kind created with nothing.
    private static func withItems(
        from policy: any FileAttributePolicy, _ check: (FilePurpose, String, URL, URL) throws -> String?
    ) throws -> [String] {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("watchword-attributes-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let plainFile = root.appendingPathComponent("plain", isDirectory: false)
        let plainDirectory = root.appendingPathComponent("plain.d", isDirectory: true)
        try Data([1]).write(to: plainFile)
        try FileManager.default.createDirectory(at: plainDirectory, withIntermediateDirectories: false)
        return try FilePurpose.allCases.flatMap { purpose in
            let file = root.appendingPathComponent(purpose.rawValue, isDirectory: false)
            try Data([1]).write(to: file, options: policy.creationOptions(for: file, purpose: purpose).writing)
            try policy.apply(to: file, purpose: purpose)
            let directory = root.appendingPathComponent(purpose.rawValue + ".d", isDirectory: true)
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: false,
                attributes: policy.creationOptions(for: directory, purpose: purpose).directoryAttributes)
            try policy.apply(to: directory, purpose: purpose)
            return try [
                check(purpose, "file", file, plainFile), check(purpose, "directory", directory, plainDirectory),
            ].compactMap { $0 }
        }
    }

    /// `FileCreationOptions` as values that compare.
    private struct Answer: Equatable, CustomStringConvertible {
        let writing: UInt
        let directoryClass: String?
        let otherAttributes: [String]

        init(_ options: FileCreationOptions) {
            writing = UInt(options.writing.rawValue)
            let protection = options.directoryAttributes[.protectionKey] as? FileProtectionType
            directoryClass = protection?.rawValue
            // A protection key whose value is no class is one of the others.
            otherAttributes = options.directoryAttributes.keys
                .filter { $0 != .protectionKey || protection == nil }.map(\.rawValue).sorted()
        }

        var description: String { "options \(writing), \(directoryClass ?? noClass), \(otherAttributes)" }

        /// The class each option of `Data.WritingOptions` stands for; an option missing here is none.
        static let classes: [UInt: String?] = [
            0: nil,
            UInt(Data.WritingOptions.completeFileProtection.rawValue): FileProtectionType.complete.rawValue,
            UInt(Data.WritingOptions.completeFileProtectionUnlessOpen.rawValue):
                FileProtectionType.completeUnlessOpen.rawValue,
            UInt(Data.WritingOptions.completeFileProtectionUntilFirstUserAuthentication.rawValue):
                FileProtectionType.completeUntilFirstUserAuthentication.rawValue,
        ]
    }
}
