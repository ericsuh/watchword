import Foundation
import Testing
import WatchwordModel
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// The 30 days after which the purge deletes an item, asking nobody (PRD F1.5), run from the moment the person chose the
/// Trash with everything the item holds in front of them, and never from an earlier date (review finding Z288).
extension AdversarialAccountScreenTests {
    private static let day: TimeInterval = 86_400

    /// Two devices moved one item to the trash, one of them took it out again, and they synced only 35 days later: both
    /// hold it in the trash and out of it, for the person to choose.
    private static func inAndOutOfTheTrash() async throws -> (a: TestVault, b: TestVault, itemID: UUID) {
        let transport = InMemorySyncTransport()
        let a = TestVault(sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await a.createAccount()
        let b = try await a.enrolledDevice(over: transport)
        try await b.session.unlock(password: TestVault.password)
        let personal = try #require(await a.session.personalVaultID)
        let item = try await a.session.save(Item(vaultID: personal, title: "Library", scopes: [], fields: []))
        try await syncBoth(a, b)
        for device in [a, b] { try await device.session.trash(id: item.id) }
        try await a.session.restore(id: item.id)
        await a.clock.advance(by: day * 35)
        try await syncBoth(a, b)
        return (a, b, item.id)
    }

    private static func syncBoth(_ a: TestVault, _ b: TestVault) async throws {
        for session in [a.session, b.session, a.session, b.session] { try await session.sync() }
    }

    private static func choose(trash: Bool, _ device: TestVault, _ id: UUID) async throws {
        let shown = try await device.session.item(id: id)
        let values =
            [ItemMerge.currentValue(of: .trashedAt, in: shown)].compactMap { $0 }
            + (shown.conflicts[.trashedAt] ?? []).map(\.value)
        let value = try #require(values.first { ($0 != .trashedAt(nil)) == trash })
        try await device.session.resolveConflict(
            itemID: id, group: .trashedAt, choosing: value, expecting: ShownItemVersion(shown))
    }

    private static func isHeld(_ device: TestVault, _ id: UUID) async throws -> Bool {
        try await device.session.purgeExpiredTrash()
        return try await device.session.items().items.contains { $0.id == id }
    }

    /// Threat: A1, who holds the transport, chooses when a restore made elsewhere arrives; none is needed. The value
    /// chosen carried the date of the first trash, and the next unlock deleted the item on every device.
    @Test(
        "an item whose place in the Trash is chosen in a conflict is kept for 30 days from that choice, on every device"
    )
    func trashChosenInAConflict() async throws {
        let (a, b, id) = try await Self.inAndOutOfTheTrash()
        #expect(try await a.session.item(id: id).conflicts[.trashedAt]?.isEmpty == false)
        for device in [a, b] { #expect(try await Self.isHeld(device, id), "undecided, it is nobody's to delete") }
        try await Self.choose(trash: true, a, id)
        let chosen = await a.clock.now()
        try await Self.syncBoth(a, b)
        for device in [a, b] {
            let item = try await device.session.item(id: id)
            #expect(item.trashedAt == chosen && item.isTrashedByPerson && !item.hasConflicts)
            #expect(try await Self.isHeld(device, id), "deleted at once")
        }
        await a.clock.advance(by: VaultConfiguration.trashRetention - 1)
        #expect(try await Self.isHeld(b, id))
        await a.clock.advance(by: 1)
        #expect(try await !Self.isHeld(b, id), "the choice is the person's trash like any other")
        try await Self.syncBoth(a, b)
        #expect(try await !Self.isHeld(a, id))
    }

    /// Two answers given at once are two writes, like any two: both devices hold both, neither is purged for, and the
    /// next answer settles them everywhere. Out of the trash is out of it, without a date.
    @Test("two devices that choose at once hold the same, and the next choice settles it", arguments: [true, false])
    func bothChoose(sameAnswer: Bool) async throws {
        let (a, b, id) = try await Self.inAndOutOfTheTrash()
        try await Self.choose(trash: true, a, id)
        await a.clock.advance(by: 3_600)
        try await Self.choose(trash: sameAnswer, b, id)
        try await Self.syncBoth(a, b)
        let (here, there) = (try await a.session.item(id: id), try await b.session.item(id: id))
        #expect(here.trashedAt == there.trashedAt && here.conflicts == there.conflicts)
        #expect(here.revisions == there.revisions && here.clock == there.clock && here.discards == there.discards)
        #expect(here.conflicts[.trashedAt]?.count == 1, "both answers, and nothing of what they settled")
        await a.clock.advance(by: VaultConfiguration.trashRetention * 2)
        for device in [a, b] { #expect(try await Self.isHeld(device, id)) }

        try await Self.choose(trash: sameAnswer, b, id)
        let chosen = await a.clock.now()
        try await Self.syncBoth(a, b)
        for device in [a, b] {
            let item = try await device.session.item(id: id)
            #expect(item.trashedAt == (sameAnswer ? chosen : nil) && !item.hasConflicts)
        }
    }

    /// Whatever else is done to an item whose trash is old and had not seen all of it leaves it nobody's to delete, and
    /// what makes it the person's trash dates it from then.
    @Test("no other change makes an old trash one the purge acts on")
    func otherChangesOfAnOldTrash() async throws {
        let f = try await Unseen.make()
        try await Self.syncBoth(f.a, f.b)
        let session = f.a.session
        await f.a.clock.advance(by: Self.day * 35)
        func shown() async throws -> ShownItemVersion { ShownItemVersion(try await session.item(id: f.itemID)) }

        // An edit made there and not seen by the trash is in it, and a title written on both devices.
        for (device, title) in [(f.a, "Library here"), (f.b, "Library there")] {
            var draft = try await device.session.item(id: f.itemID)
            draft.title = title
            try await device.session.save(draft)
        }
        try await Self.syncBoth(f.a, f.b)
        #expect(try await Self.isHeld(f.a, f.itemID))
        let item = try await session.item(id: f.itemID)
        #expect(item.conflicts[.title]?.count == 1 && item.isTrashed)
        try await session.resolveConflict(
            itemID: f.itemID, group: .title, choosing: .title(item.title), expecting: try await shown())
        #expect(try await Self.isHeld(f.a, f.itemID), "another conflict settled")
        for archived in [true, false] {
            try await session.setArchived(archived, id: f.itemID)
            #expect(try await Self.isHeld(f.a, f.itemID), "archived: \(archived)")
        }
        try await session.trash(id: f.itemID, expecting: try await shown())
        #expect(try await Self.isHeld(f.a, f.itemID), "moved to the trash where it is")

        // Chosen where there is only one value, the Trash is still chosen now.
        let current = try await session.item(id: f.itemID)
        try await session.resolveConflict(
            itemID: f.itemID, group: .trashedAt, choosing: .trashedAt(current.trashedAt), expecting: try await shown())
        #expect(try await session.item(id: f.itemID).isTrashedByPerson)
        #expect(try await Self.isHeld(f.a, f.itemID))
        await f.a.clock.advance(by: VaultConfiguration.trashRetention)
        #expect(try await !Self.isHeld(f.a, f.itemID))
    }
}
