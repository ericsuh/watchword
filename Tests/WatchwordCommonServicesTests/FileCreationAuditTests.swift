import Foundation
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordTestSupport

/// The check of "asks before creating" itself, over services that break the rule in each way it is meant to see.
@Suite("File creation audit")
struct FileCreationAuditTests {
    let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())

    private func create(_ url: URL) throws { try Data([1]).write(to: url) }

    @Test("a file asked for before it is created is no finding; one asked for afterwards or never is")
    func order() throws {
        let root = try AttributeFixtures.root()
        let (asked, late, silent) = (
            root.appendingPathComponent("asked"), root.appendingPathComponent("late"),
            root.appendingPathComponent("silent")
        )
        _ = policy.creationOptions(for: asked, purpose: .deviceLocal)
        try create(asked)
        #expect(try policy.violations(under: root, purpose: "deviceLocal") == [])
        try create(late)
        _ = policy.creationOptions(for: late, purpose: .deviceLocal)
        try create(silent)
        #expect(
            try policy.violations(under: root, purpose: "deviceLocal") == [
                "late existed before it was announced for deviceLocal",
                "silent existed before it was announced for deviceLocal",
            ])
        #expect(try policy.violations(under: root, purpose: "deviceLocal", existing: ["late", "silent"]) == [])
    }

    @Test("a file asked for by another purpose is a finding")
    func purpose() throws {
        let root = try AttributeFixtures.root()
        let file = root.appendingPathComponent("file")
        _ = policy.creationOptions(for: file, purpose: .export)
        try create(file)
        #expect(try policy.violations(under: root, purpose: "vault").count == 2)
    }

    @Test("directories may have a purpose of their own, and only directories have it")
    func directories() throws {
        let root = try AttributeFixtures.root()
        let folder = root.appendingPathComponent("folder", isDirectory: true)
        let file = folder.appendingPathComponent("file")
        _ = policy.creationOptions(for: folder, purpose: .stagingFolder)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        _ = policy.creationOptions(for: file, purpose: .export)
        try create(file)
        #expect(try policy.violations(under: root, purpose: "export", directories: "stagingFolder") == [])
        #expect(try policy.violations(under: root, purpose: "export").count == 2)
        #expect(try policy.violations(under: root, purpose: "export", directories: "vault").count == 2)
        let misnamed = root.appendingPathComponent("misnamed")
        _ = policy.creationOptions(for: misnamed, purpose: .stagingFolder)
        try create(misnamed)
        #expect(
            try policy.violations(under: root, purpose: "export", directories: "stagingFolder")
                == ["misnamed existed before it was announced for export"])
    }

    @Test("only SQLite's own names stand under their directory, and only if it was protected before they were there")
    func database() throws {
        let root = try AttributeFixtures.root()
        try policy.apply(to: root, purpose: .vault)
        for name in ["a.sqlite", "a.sqlite-wal", "a.sqlite-shm", "a.sqlite-journal"] {
            try create(root.appendingPathComponent(name))
        }
        #expect(try policy.violations(under: root, purpose: "vault", database: "a.sqlite") == [])
        #expect(try policy.violations(under: root, purpose: "vault").count == 4)
        try create(root.appendingPathComponent("a.sqlite-copy"))
        #expect(try policy.violations(under: root, purpose: "vault", database: "a.sqlite").count == 1)

        let late = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        try late.apply(to: root, purpose: .vault)
        #expect(try late.violations(under: root, purpose: "vault", database: "a.sqlite").count == 5)
    }

    @Test("a service that created nothing has shown nothing")
    func nothing() throws {
        #expect(try policy.violations(under: AttributeFixtures.root(), purpose: "vault").count == 1)
    }
}
