import Foundation
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices

/// The contract of the file-attribute port over the policy that records, and over policies that break each obligation.
/// The platforms' policies run it in their own test targets.
@Suite("File attribute policy")
struct FileAttributePolicyContractTests {
    @Test("the recording policy meets the contract")
    func recordingPolicy() throws {
        let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        let found = try FileAttributePolicyContract.violations(of: policy, excluding: [], classReadsBack: .checked)
        #expect(found == [])
    }

    @Test("the recording policy passes on what its base answers, and what its base refuses")
    func recordingPassesOn() throws {
        let base = ScriptedFileAttributePolicy(
            options: { _ in
                FileCreationOptions(
                    writing: .completeFileProtection, directoryAttributes: [.protectionKey: FileProtectionType.complete]
                )
            }, applying: { _, _ in throw ScriptedFileAttributePolicy.Refused() })
        let policy = RecordingFileAttributePolicy(over: base)
        let url = try AttributeFixtures.root()
        let options = policy.creationOptions(for: url, purpose: .vault)
        #expect(options.writing == .completeFileProtection)
        let protection = options.directoryAttributes[.protectionKey] as? FileProtectionType
        #expect(protection?.rawValue == FileProtectionType.complete.rawValue)
        #expect(throws: ScriptedFileAttributePolicy.Refused.self) { try policy.apply(to: url, purpose: .vault) }
        #expect(policy.announcements.count == 2)
    }

    @Test("an answer that is not the same each time is a finding")
    func unstable() throws {
        let policy = PathDependentPolicy()
        #expect(!FileAttributePolicyContract.mappingIsStable(policy).isEmpty)
        #expect(FileAttributePolicyContract.mappingIsStable(NoFileAttributePolicy()) == [])
    }

    @Test(
        "an option that is no protection class, an attribute that is none, and two different classes are findings",
        arguments: [
            FileCreationOptions(writing: .withoutOverwriting, directoryAttributes: [:]),
            FileCreationOptions(
                writing: [.atomic, .completeFileProtection],
                directoryAttributes: [.protectionKey: FileProtectionType.complete]),
            FileCreationOptions(writing: [], directoryAttributes: [.posixPermissions: NSNumber(value: 0o777)]),
            FileCreationOptions(writing: [], directoryAttributes: [.protectionKey: "complete"]),
            FileCreationOptions(writing: .completeFileProtection, directoryAttributes: [:]),
            FileCreationOptions(writing: [], directoryAttributes: [.protectionKey: FileProtectionType.complete]),
            FileCreationOptions(
                writing: .completeFileProtectionUnlessOpen,
                directoryAttributes: [.protectionKey: FileProtectionType.complete]),
        ].map(Answer.init))
    fileprivate func notAClass(_ answer: Answer) {
        let policy = AnsweringPolicy(answer: answer)
        #expect(FileAttributePolicyContract.onlyAProtectionClass(policy).count == FilePurpose.allCases.count)
    }

    @Test("each class for both a file and a directory is no finding")
    func classes() {
        for (writing, protection) in [
            (Data.WritingOptions.completeFileProtection, FileProtectionType.complete),
            (.completeFileProtectionUnlessOpen, .completeUnlessOpen),
            (.completeFileProtectionUntilFirstUserAuthentication, .completeUntilFirstUserAuthentication),
        ] {
            let options = FileCreationOptions(writing: writing, directoryAttributes: [.protectionKey: protection])
            #expect(FileAttributePolicyContract.onlyAProtectionClass(AnsweringPolicy(answer: Answer(options))) == [])
        }
    }

    @Test("a purpose that should be out of backups and is not is a finding, for a file and for a directory")
    func exclusion() throws {
        let missed = try FileAttributePolicyContract.exclusionReadsBack(
            NoFileAttributePolicy(), excluding: [.deviceLocal])
        #expect(missed.count == 2)
        let none = try FileAttributePolicyContract.exclusionReadsBack(NoFileAttributePolicy(), excluding: [])
        #expect(none == [])
    }
}

/// `FileCreationOptions` holds `Any`, so it is not `Sendable`; the ones here are never changed after they are made.
private struct Answer: Sendable {
    let writing: UInt
    let protection: FileProtectionType?
    let permissions: Int?
    let misnamed: String?

    init(_ options: FileCreationOptions) {
        writing = UInt(options.writing.rawValue)
        protection = options.directoryAttributes[.protectionKey] as? FileProtectionType
        permissions = (options.directoryAttributes[.posixPermissions] as? NSNumber)?.intValue
        misnamed = options.directoryAttributes[.protectionKey] as? String
    }

    var options: FileCreationOptions {
        var attributes: [FileAttributeKey: Any] = [:]
        if let protection { attributes[.protectionKey] = protection }
        if let permissions { attributes[.posixPermissions] = NSNumber(value: permissions) }
        if let misnamed, protection == nil { attributes[.protectionKey] = misnamed }
        return FileCreationOptions(writing: Data.WritingOptions(rawValue: writing), directoryAttributes: attributes)
    }
}

private struct AnsweringPolicy: FileAttributePolicy {
    let answer: Answer
    func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions { answer.options }
    func apply(to url: URL, purpose: FilePurpose) throws {}
}

private struct PathDependentPolicy: FileAttributePolicy {
    func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions {
        FileCreationOptions(
            writing: url.pathExtension == "sqlite" ? [] : .completeFileProtection, directoryAttributes: [:])
    }
    func apply(to url: URL, purpose: FilePurpose) throws {}
}
