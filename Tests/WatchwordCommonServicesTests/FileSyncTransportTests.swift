import Foundation
import SecureMemory
import Testing
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordCommonServices

@Suite("File sync transport")
struct FileSyncTransportTests {
    @Test("objects are files with the .wwe extension under the layout of §7.3; temporaries are not listed")
    func layout() async throws {
        let root = TransportFixtures.temporaryRoot()
        let transport = FileSyncTransport(root: root)
        try await transport.create(TransportFixtures.name, contents: [1])
        let path = root.appendingPathComponent(TransportFixtures.name + ".wwe").path
        #expect(FileManager.default.fileExists(atPath: path))
        let directory = root.appendingPathComponent(TransportFixtures.name).deletingLastPathComponent()
        try Data([9]).write(to: directory.appendingPathComponent(".tmp-leftover"))
        try Data([9]).write(to: directory.appendingPathComponent("notes.txt"))
        #expect(try await transport.list(prefix: TransportFixtures.prefix) == [TransportFixtures.name])
    }

    @Test(
        "names outside the layout's alphabet are refused",
        arguments: ["", "../x", "vault/../../etc/passwd", "vault/.hidden", "vault/a b", "vault//x", "vault/x/"])
    func invalidNames(_ name: String) async {
        let transport = FileSyncTransport(root: TransportFixtures.temporaryRoot())
        await #expect(throws: SyncTransportError.invalidName(name)) {
            try await transport.create(name, contents: [1])
        }
    }
}

@Suite("File sync transport: iCloud placeholders")
struct FileSyncTransportPlaceholderTests {
    static func placeholder(for name: String, in root: URL) throws -> URL {
        let url = try FileSyncTransport(root: root).fileURL(for: name)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        return FileSyncTransport.placeholderURL(for: url)
    }

    @Test("a placeholder is listed as its object only when asked, and fetching it finds no file yet")
    func placeholderListed() async throws {
        let root = TransportFixtures.temporaryRoot()
        try Data([1]).write(to: try Self.placeholder(for: TransportFixtures.name, in: root))
        #expect(try await FileSyncTransport(root: root).list(prefix: TransportFixtures.prefix).isEmpty)
        let ubiquitous = FileSyncTransport(root: root, listsUbiquityPlaceholders: true)
        #expect(try await ubiquitous.list(prefix: TransportFixtures.prefix) == [TransportFixtures.name])
        #expect(try await ubiquitous.fetch(TransportFixtures.name, maximumLength: 100) == nil)
    }

    @Test("a placeholder beside its downloaded file is one object")
    func placeholderAndFile() async throws {
        let root = TransportFixtures.temporaryRoot()
        let ubiquitous = FileSyncTransport(root: root, listsUbiquityPlaceholders: true)
        try await ubiquitous.create(TransportFixtures.name, contents: [1])
        try Data([1]).write(to: try Self.placeholder(for: TransportFixtures.name, in: root))
        #expect(try await ubiquitous.list(prefix: TransportFixtures.prefix) == [TransportFixtures.name])
    }

    @Test(
        "placeholder names outside the layout are not objects",
        arguments: [".x y.wwe.icloud", "..wwe.icloud", ".a.wwe.icloud.icloud", "x.wwe.icloud", ".a.wwe", ".a.icloud"])
    func strangePlaceholders(_ entry: String) {
        #expect(FileSyncTransport.placeholderStem(entry) == nil)
    }

    @Test("the placeholder of an object is the dot-file iCloud Drive keeps beside it")
    func placeholderName() {
        #expect(FileSyncTransport.placeholderStem(".7.wwe.icloud") == "7")
        let url = URL(fileURLWithPath: "/r/vault/v/log/d/7.wwe")
        #expect(FileSyncTransport.placeholderURL(for: url).lastPathComponent == ".7.wwe.icloud")
    }
}

/// A path is missing only when the file system says so, in one look (docs/02-architecture.md §7.3).
@Suite("File sync transport: what a look finds")
struct FileSyncTransportLookTests {
    private static let name = TransportFixtures.name
    private static let other = SyncObjectLocation.segment(
        vaultID: SyncFixtures.vault, author: SyncFixtures.deviceB, sequence: 1
    ).name

    /// An operation of `transport`, whose `number`th look to find nothing is followed by another writer's create of
    /// `created` before the operation hears of it. Returns whether it came to that look.
    private func interrupted(
        at number: Int, by created: String, _ operation: (FileSyncTransport) async throws -> Void
    ) async throws -> Bool {
        let root = TransportFixtures.temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let writer = FileSyncTransport(root: root)
        let missed = LockedValue(0)
        let transport = FileSyncTransport(root: root) { path in
            do {
                return try FileItemKind.fileSystem(path)
            } catch {
                let count = missed.withLock { count in
                    count += 1
                    return count
                }
                if count == number { try writer.createNow(created, contents: [2]) }
                throw error
            }
        }
        try await operation(transport)
        return missed.withLock { $0 } >= number
    }

    /// Two first creates at once: nothing is there, not even the folders, and the other create runs whole between one
    /// look and what follows from it.
    @Test("a create that another one overtakes at any look is told that the object exists, and takes another name")
    func overtakenCreate() async throws {
        for number in 1...4 {
            let same = try await interrupted(at: number, by: Self.name) { transport throws in
                #expect(throws: SyncTransportError.objectExists(Self.name), "look \(number)") {
                    try transport.createNow(Self.name, contents: [1])
                }
                #expect(try transport.fetchNow(Self.name, maximumLength: 10) == [2])
            }
            let different = try await interrupted(at: number, by: Self.other) { transport throws in
                try transport.createNow(Self.name, contents: [1])
                #expect(try transport.listNow(prefix: TransportFixtures.prefix) == [Self.name, Self.other].sorted())
            }
            #expect(same && different, "a create looks at each folder")
        }
    }

    @Test("a read, a listing or a deletion that a first create overtakes finds the object or nothing, and no fault")
    func overtakenReads() async throws {
        for number in 1...4 {
            _ = try await interrupted(at: number, by: Self.name) { transport throws in
                let found = try transport.fetchNow(Self.name, maximumLength: 10)
                #expect(found == nil || found == [2])
            }
            _ = try await interrupted(at: number, by: Self.name) { transport throws in
                let copies = try transport.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4)
                #expect(copies == SyncObjectCopies() || copies == SyncObjectCopies(copies: [[2]]))
            }
            _ = try await interrupted(at: number, by: Self.name) { transport throws in
                let listed = try transport.listNow(prefix: TransportFixtures.prefix)
                #expect(listed.isEmpty || listed == [Self.name])
            }
            _ = try await interrupted(at: number, by: Self.name) { try $0.deleteNow(Self.name) }
        }
    }

    /// A directory with `name` (and a renamed copy of it) and `other`, seen by a transport that cannot look at the
    /// paths `isHidden` says.
    private func store(
        hiding isHidden: @escaping @Sendable (String) -> Bool
    ) throws -> (files: FileSyncTransport, blind: FileSyncTransport) {
        let files = FileSyncTransport(root: TransportFixtures.temporaryRoot(), listsUbiquityPlaceholders: true)
        for name in [Self.name, Self.other] { try files.createNow(name, contents: [1]) }
        try Data([2]).write(to: try #require(try files.duplicateURLs(for: Self.name).first))
        let blind = FileSyncTransport(root: files.root, listsUbiquityPlaceholders: true) { path in
            if isHidden(path) { throw CocoaError(.fileReadNoPermission) }
            return try FileItemKind.fileSystem(path)
        }
        return (files, blind)
    }

    /// Its own failure alone: the listing goes on and names it, and nothing takes it for absent.
    @Test("an object that could not be looked at is listed and unreadable, and is neither written nor deleted")
    func unseenFile() async throws {
        let hidden = Self.name + ".wwe"
        let (files, blind) = try store { $0.hasSuffix(hidden) }
        defer { try? FileManager.default.removeItem(at: files.root) }
        let listing = try blind.listingNow(prefix: TransportFixtures.prefix)
        #expect(listing.names == [Self.name, Self.other].sorted() && listing.copied == [Self.name: 2])
        let unreadable = SyncTransportError.objectUnreadable(Self.name)
        #expect(throws: unreadable) { try blind.fetchNow(Self.name, maximumLength: 10) }
        #expect(throws: unreadable) { try blind.createNow(Self.name, contents: [3]) }
        #expect(throws: unreadable) { try blind.deleteNow(Self.name) }
        #expect(
            try blind.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4)
                == SyncObjectCopies(copies: [[2]], unread: 1))
        #expect(try blind.fetchNow(Self.other, maximumLength: 10) == [1])
        #expect(
            try files.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4)
                == SyncObjectCopies(copies: [[1], [2]]), "nothing was replaced or removed")
    }

    /// The name was taken, the file could not be looked at, and it is gone by then. Going on to the move, the create
    /// would put its bytes where it does not know what was.
    @Test("a create that could not look at what has its name writes nothing, even where the name is free by then")
    func unseenThenGone() async throws {
        let files = FileSyncTransport(root: TransportFixtures.temporaryRoot())
        defer { try? FileManager.default.removeItem(at: files.root) }
        try files.createNow(Self.name, contents: [1])
        let path = try files.fileURL(for: Self.name).path
        let blind = FileSyncTransport(root: files.root) { looked in
            guard looked == path else { return try FileItemKind.fileSystem(looked) }
            try FileManager.default.removeItem(atPath: path)
            throw CocoaError(.fileReadNoPermission)
        }
        #expect(throws: SyncTransportError.objectUnreadable(Self.name)) {
            try blind.createNow(Self.name, contents: [3])
        }
        #expect(try files.fetchNow(Self.name, maximumLength: 10) == nil)
    }

    /// Taken for absent, it would be counted nowhere, and its author would collect the name without it (R11).
    @Test("a copy that could not be looked at is listed and unread, and keeps the object from being deleted")
    func unseenCopy() async throws {
        let (files, blind) = try store { $0.hasSuffix(" 2.wwe") }
        defer { try? FileManager.default.removeItem(at: files.root) }
        #expect(try blind.listingNow(prefix: TransportFixtures.prefix).copied == [Self.name: 2])
        #expect(
            try blind.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4)
                == SyncObjectCopies(copies: [[1]], unread: 1))
        #expect(throws: SyncTransportError.objectUnreadable(Self.name)) { try blind.deleteNow(Self.name) }
        #expect(try files.fetchNow(Self.name, maximumLength: 10) == [1], "none went")
    }

    @Test("a placeholder that could not be looked at leaves its copy unread")
    func unseenPlaceholder() async throws {
        let (files, blind) = try store { $0.hasSuffix(" 3.wwe.icloud") }
        defer { try? FileManager.default.removeItem(at: files.root) }
        #expect(
            try blind.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4)
                == SyncObjectCopies(copies: [[1], [2]], unread: 1))
    }

    /// Everything below it would read as absent, which the engine could take for a store that was reset.
    @Test(
        "a folder that could not be looked at is unreadable for an object below it, and ends a listing that walks it",
        arguments: ["/log", "/" + SyncFixtures.vault.uuidString])
    func unseenFolder(_ folder: String) async throws {
        let (files, blind) = try store { $0.hasSuffix(folder) }
        defer { try? FileManager.default.removeItem(at: files.root) }
        #expect(throws: SyncTransportError.unavailable) { try blind.listNow(prefix: TransportFixtures.prefix) }
        let unreadable = SyncTransportError.objectUnreadable(Self.name)
        #expect(throws: unreadable) { try blind.fetchNow(Self.name, maximumLength: 10) }
        #expect(throws: unreadable) { try blind.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4) }
        #expect(throws: unreadable) { try blind.createNow(Self.name, contents: [3]) }
        #expect(throws: unreadable) { try blind.deleteNow(Self.name) }
        #expect(try files.fetchNow(Self.name, maximumLength: 10) == [1])
    }
    /// The look finds a folder, and then its contents cannot be read, or it is gone by then.
    @Test("a folder whose contents cannot be read ends the listing; one that is gone by then holds nothing")
    func unreadableFolder() async throws {
        let (files, _) = try store { _ in false }
        defer { try? FileManager.default.removeItem(at: files.root) }
        let path = files.root.appendingPathComponent("vault/folder").path
        for isGone in [false, true] {
            // A file, which has no contents to list, seen as a folder.
            try Data().write(to: URL(fileURLWithPath: path))
            let transport = FileSyncTransport(root: files.root) { looked in
                guard looked == path else { return try FileItemKind.fileSystem(looked) }
                if isGone { try FileManager.default.removeItem(atPath: path) }
                return [.type: FileAttributeType.typeDirectory]
            }
            if isGone {
                #expect(try transport.listNow(prefix: "vault/") == [Self.name, Self.other].sorted())
            } else {
                #expect(throws: SyncTransportError.unavailable) { try transport.listNow(prefix: "vault/") }
            }
        }
    }
    /// The coordinated transport removes iCloud's conflict versions there.
    @Test("what a wrapper removes with an object goes after every file of the name was looked at, and before any goes")
    func removalsOfAWrapper() async throws {
        struct Refused: Error {}
        let (files, blind) = try store { $0.hasSuffix(" 2.wwe") }
        defer { try? FileManager.default.removeItem(at: files.root) }
        let all = SyncObjectCopies(copies: [[1], [2]])
        func copies() throws -> SyncObjectCopies {
            try files.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4)
        }
        #expect(throws: SyncTransportError.objectUnreadable(Self.name)) {
            try blind.deleteNow(Self.name) { Issue.record("removed before every file was looked at") }
        }
        #expect(throws: Refused.self) { try files.deleteNow(Self.name) { throw Refused() } }
        #expect(try copies() == all)
        var before: SyncObjectCopies?
        try files.deleteNow(Self.name) { before = try copies() }
        #expect(before == all)
        #expect(try copies() == SyncObjectCopies())
    }

    @Test("a deletion that finds no file under the object's name but something else removes nothing")
    func deletionOfAnotherKind() async throws {
        let (files, _) = try store { _ in false }
        defer { try? FileManager.default.removeItem(at: files.root) }
        let url = try files.fileURL(for: Self.name)
        try FileManager.default.removeItem(at: url)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        #expect(throws: SyncTransportError.invalidName(Self.name)) {
            try files.deleteNow(Self.name) { Issue.record("removed what goes with an object that is not one") }
        }
        #expect(
            try files.fetchCopiesNow(Self.name, maximumLength: 10, maximumCopies: 4)
                == SyncObjectCopies(copies: [[2]], omitted: 1))
    }

    /// The layout's longest name has seven components; a name may have one more, and a listing goes as deep.
    @Test("the longest name of the layout and one a component longer are taken and listed; a longer one is refused")
    func nameDepth() async throws {
        let files = FileSyncTransport(root: TransportFixtures.temporaryRoot())
        defer { try? FileManager.default.removeItem(at: files.root) }
        let longest = AccountObjectLocation.vaultKey(
            accountID: SyncFixtures.deviceA, vaultID: SyncFixtures.vault, keyID: SyncFixtures.deviceB,
            author: SyncFixtures.deviceA
        ).name
        let names = [longest, "vault/a/a/a/a/a/a/a"]
        #expect(names.map { $0.split(separator: "/").count } == [7, 8])
        for name in names { try files.createNow(name, contents: [1]) }
        #expect(try files.listNow(prefix: "account/") + files.listNow(prefix: "vault/") == names)
        let tooLong = "vault/a/a/a/a/a/a/a/a"
        #expect(throws: SyncTransportError.invalidName(tooLong)) { try files.createNow(tooLong, contents: [1]) }
        let planted = files.root.appendingPathComponent(tooLong + ".wwe")
        try FileManager.default.createDirectory(
            at: planted.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data([1]).write(to: planted)
        #expect(try files.listNow(prefix: "vault/") == [names[1]])
    }
}
