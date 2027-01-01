import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordKit
import WatchwordLinuxServices
import WatchwordTestSupport

/// The file adapter of the `DeviceLocalStore` port (docs/02-architecture.md §13.8), beyond the port's contract
/// (`DeviceLocalStoreContractTests`): what it leaves in its directory and refuses on its path, and what it asks of its `FileAttributePolicy`. The backup flag itself is read
/// back by `AppleFileAttributePolicyTests`.
@Suite("Device-local file store")
struct FileDeviceLocalStoreTests {
    static func temporaryDirectory() -> URL {
        URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("watchword-local-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("DeviceLocal", isDirectory: true)
    }

    /// A name past the file system's limit is one that nobody can look under, whoever runs the test. It is above the
    /// store's directory, then that directory's own.
    @Test(
        "a store that could not look says so: it reads no absence, and reports no deletion",
        arguments: [[unseeable, "DeviceLocal"], ["Watchword", unseeable]])
    func couldNotLook(_ components: [String]) async throws {
        let root = try AttributeFixtures.root()
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent("Watchword"), withIntermediateDirectories: true)
        let store = FileDeviceLocalStore(ancestor: root, components: components, attributes: NoFileAttributePolicy())
        await #expect(throws: CocoaError.self) { try await store.read(UUID()) }
        await #expect(throws: CocoaError.self) { try await store.write([1], as: UUID()) }
        await #expect(throws: CocoaError.self) { try await store.delete([UUID()]) }
        await #expect(throws: CocoaError.self) { try await store.deleteAll() }
    }

    private static let unseeable = String(repeating: "a", count: 300)

    @Test("a file where the ancestor was is refused, not read as a store with nothing in it")
    func ancestorReplaced() async throws {
        let ancestor = try AttributeFixtures.root().appendingPathComponent("Container")
        try Data([1]).write(to: ancestor)
        let store = FileDeviceLocalStore(
            ancestor: ancestor, components: ["DeviceLocal"], attributes: NoFileAttributePolicy())
        await #expect(throws: DeviceLocalFileError.directoryReplaced) { try await store.read(UUID()) }
        try await store.deleteAll()
        #expect(try Data(contentsOf: ancestor) == Data([1]), "nothing of the store's is there to remove")
    }

    @Test("deleteAll removes the directory and everything in it")
    func deleteAll() async throws {
        let directory = Self.temporaryDirectory()
        let store = FileDeviceLocalStore(directory: directory, attributes: NoFileAttributePolicy())
        try await store.write([1], as: UUID())
        try Data([9]).write(to: directory.appendingPathComponent("stray.txt"))
        try await store.deleteAll()
        #expect(!FileManager.default.fileExists(atPath: directory.path))
    }

    @Test("writes are atomic: nothing but the records is left in the directory")
    func atomic() async throws {
        let directory = Self.temporaryDirectory()
        let store = FileDeviceLocalStore(directory: directory, attributes: NoFileAttributePolicy())
        let names = (0..<8).map { _ in UUID() }
        for (index, name) in names.enumerated() {
            try await store.write(Array(repeating: UInt8(index), count: 4096), as: name)
        }
        let entries = Set(try FileManager.default.contentsOfDirectory(atPath: directory.path))
        #expect(entries == Set(names.map { $0.uuidString + ".wwl" }))
    }

    @Test("a record larger than the limit is neither written nor read")
    func limits() async throws {
        let store = FileDeviceLocalStore(
            directory: Self.temporaryDirectory(), attributes: NoFileAttributePolicy(), maximumRecordLength: 16)
        let name = UUID()
        await #expect(throws: DeviceLocalFileError.recordTooLarge(name)) {
            try await store.write(Array(repeating: 1, count: 17), as: name)
        }
        try await store.write(Array(repeating: 1, count: 16), as: name)
        #expect(try await store.read(name)?.count == 16)
    }

    @Test("the directory is owner-only")
    func permissions() async throws {
        let directory = Self.temporaryDirectory()
        try await FileDeviceLocalStore(directory: directory, attributes: NoFileAttributePolicy()).write([1], as: UUID())
        let mode = try FileManager.default.attributesOfItem(atPath: directory.path)[.posixPermissions] as? NSNumber
        #expect(mode?.intValue == 0o700)
    }

    @Test("an existing directory is made owner-only again before a write")
    func permissionsReasserted() async throws {
        let directory = Self.temporaryDirectory()
        let store = FileDeviceLocalStore(directory: directory, attributes: NoFileAttributePolicy())
        try await store.write([1], as: UUID())
        try FileManager.default.setAttributes([.posixPermissions: NSNumber(value: 0o755)], ofItemAtPath: directory.path)
        try await store.write([2], as: UUID())
        let mode = try FileManager.default.attributesOfItem(atPath: directory.path)[.posixPermissions] as? NSNumber
        #expect(mode?.intValue == 0o700)
    }

    @Test("a store below a container creates the whole path, and reads and writes there")
    func belowContainer() async throws {
        let container = Self.temporaryDirectory().deletingLastPathComponent()
        let store = FileDeviceLocalStore(
            ancestor: container, components: ["Library", "Watchword", "DeviceLocal"],
            attributes: NoFileAttributePolicy())
        let name = UUID()
        try await store.write([3], as: name)
        #expect(try await store.read(name) == [3])
        #expect(store.directory.lastPathComponent == "DeviceLocal")
        #expect(FileManager.default.fileExists(atPath: store.fileURL(for: name).path))
    }

    /// Each call to the policy, in order (`-`: not there yet; `+`: there). A directory above the store's own is created
    /// with the answer and never passed to `apply`, which would take the vault's database out of backups; and a record
    /// has its attributes under its temporary name, so it is never without them under its own.
    @Test("each path is named to the policy in order: every directory, the record, its temporary file")
    func namesEachPath() async throws {
        let root = try AttributeFixtures.root()
        let policy = RecordingFileAttributePolicy(over: NoFileAttributePolicy())
        let store = FileDeviceLocalStore(
            ancestor: root.appendingPathComponent("Container", isDirectory: true),
            components: ["Watchword", "DeviceLocal"], attributes: policy)
        let name = UUID()
        let record = name.uuidString + ".wwl"
        try await store.write([1], as: name)
        let names = AttributeFixtures.names(of: policy).map { $0.hasPrefix(".tmp-") ? "temporary\($0.suffix(1))" : $0 }
        #expect(
            names == [
                "Container-", "Watchword-", "DeviceLocal-", "DeviceLocal+", record + "-", "temporary-", "temporary+",
            ])
        try await store.write([2], as: name)
        #expect(
            AttributeFixtures.names(of: policy).dropFirst(names.count).first == "DeviceLocal+",
            "an existing directory is given its attributes again")
    }

    @Test("directories are created with the policy's attributes, the store's own owner-only as well")
    func createdWithTheAnswer() async throws {
        let root = try AttributeFixtures.root()
        let store = FileDeviceLocalStore(
            ancestor: root.appendingPathComponent("Container", isDirectory: true),
            components: ["Watchword", "DeviceLocal"], attributes: ScriptedFileAttributePolicy.marking)
        try await store.write([1], as: UUID())
        #expect(try AttributeFixtures.mode(of: root.appendingPathComponent("Container")) == 0o711)
        #expect(try AttributeFixtures.mode(of: root.appendingPathComponent("Container/Watchword")) == 0o711)
        #expect(try AttributeFixtures.mode(of: store.directory) == 0o700)

        // The store's own mode hides the answer's, so another attribute shows that the answer reached that directory
        // too: a date, read when the directory is next named, before a record written into it changes it.
        let date = Date(timeIntervalSince1970: 1_000_000_000)
        let seen = LockedValue<[Date?]>([])
        let dated = FileDeviceLocalStore(
            directory: root.appendingPathComponent("Dated", isDirectory: true),
            attributes: ScriptedFileAttributePolicy(
                options: { _ in FileCreationOptions(writing: [], directoryAttributes: [.modificationDate: date]) },
                applying: { url, _ in
                    guard url.lastPathComponent == "Dated" else { return }
                    let found = try FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date
                    seen.withLock { $0.append(found) }
                }))
        try await dated.write([1], as: UUID())
        #expect(seen.withLock { $0 } == [date])
    }

    @Test("a record that cannot be given its attributes is not written, and the one before it stays")
    func refusedAttributes() async throws {
        let directory = Self.temporaryDirectory()
        let name = UUID()
        try await FileDeviceLocalStore(directory: directory, attributes: NoFileAttributePolicy()).write([1], as: name)
        let refusing = FileDeviceLocalStore(
            directory: directory,
            attributes: ScriptedFileAttributePolicy(applying: { url, _ in
                if url.lastPathComponent.hasPrefix(".tmp-") { throw ScriptedFileAttributePolicy.Refused() }
            }))
        await #expect(throws: ScriptedFileAttributePolicy.Refused.self) { try await refusing.write([2], as: name) }
        #expect(try await refusing.read(name) == [1])
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == [name.uuidString + ".wwl"])
    }
}
