import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordPresentation

/// What is decided on an item's own screen, and where a refusal is said (docs/02-architecture.md §7.6).
@Suite("Item decisions") @MainActor
struct ItemDecisionTests {
    /// A vault with one item in it, and the model over it, counting its reads.
    @MainActor private final class Setting {
        let vault = TestVault()
        let locks: LockSignal
        var item: Item!
        var model: ItemDecisionModel!
        var reads = 0
        var read: Item?
        /// Runs before the item is read again: what can happen between a decision and the end of it.
        var whileReading: (@MainActor () async throws -> Void)?

        init() async throws {
            locks = LockSignal()
            try await vault.createAccount()
            let personal = try #require(await vault.session.personalVaultID)
            item = try await vault.session.save(Item(vaultID: personal, title: "Library", scopes: [], fields: []))
            let session = vault.session
            let id = item.id
            model = ItemDecisionModel(context: ScreenContext(session: session, locks: locks)) { [weak self] in
                self?.reads += 1
                try await self?.whileReading?()
                self?.read = try await session.item(id: id)
            }
        }

        /// The item changes behind the screen.
        func change() async throws {
            var draft = try await vault.session.item(id: item.id)
            draft.notes = "changed"
            try await vault.session.save(draft)
        }
    }

    @Test("a refused decision is said beside the item it was about, which is read again, until the next one")
    func refusal() async throws {
        let s = try await Setting()
        try await s.change()
        let message = ErrorWording.message(for: VaultError.versionConflict(s.item.id))
        try await s.model.trash(s.item)
        #expect(s.model.notice(about: s.item.id) == message)
        #expect(s.model.notice(about: UUID()) == nil, "on another item's screen")
        #expect(s.reads == 1 && s.read?.notes == "changed" && s.read?.isTrashed == false)

        // Archiving is of the item as it is, and what was said of the last decision goes.
        try await s.model.setArchived(true, s.item)
        #expect(s.model.notice(about: s.item.id) == nil)
        #expect(s.reads == 2 && s.read?.archived == true)

        try await s.model.resolveConflict(s.item, group: .title, choosing: .title(s.item.title))
        #expect(s.model.notice(about: s.item.id) == message)
        // Another item was saved, and then this one.
        s.model.left(UUID())
        #expect(s.model.notice(about: s.item.id) == message)
        s.model.left(s.item.id)
        #expect(s.model.notice(about: s.item.id) == nil)

        try await s.model.trash(try #require(s.read))
        #expect(s.model.notice(about: s.item.id) == nil && s.read?.isTrashed == true)
    }

    @Test("a lock takes the refusal with it, and a decision that finds the vault locked says nothing beside an item")
    func locked() async throws {
        let s = try await Setting()
        try await s.change()
        try await s.model.trash(s.item)
        #expect(s.model.notice(about: s.item.id) != nil)
        s.locks.fire()
        #expect(s.model.notice(about: s.item.id) == nil)

        await s.vault.session.lock()
        await #expect(throws: VaultError.locked) { try await s.model.trash(s.item) }
        #expect(s.model.notice(about: s.item.id) == nil)
    }

    /// The signal can be the app's own, or the session's for a vault that is open again by the time the item was read.
    @Test("a refusal that a lock came after is not kept, though the vault be open again", arguments: [false, true])
    func lockAfterTheRefusal(reopened: Bool) async throws {
        let s = try await Setting()
        try await s.change()
        s.whileReading = {
            if reopened {
                await s.vault.session.lock()
                try await s.vault.session.unlock(password: TestVault.password)
            } else {
                s.locks.fire()
            }
        }
        try await s.model.trash(s.item)
        #expect(s.reads == 1)
        #expect(s.model.notice(about: s.item.id) == nil && s.model.notice(awayFrom: nil) == nil)
    }

    @Test("nothing else is decided while a decision is made and its item read again")
    func oneAtATime() async throws {
        let s = try await Setting()
        var other = s.item!
        other.title = "another"
        #expect(s.model.mayDecide(on: s.item))
        s.whileReading = {
            s.whileReading = nil
            #expect(!s.model.mayDecide(on: s.item) && !s.model.mayDecide(on: other))
            try await s.model.trash(s.item)
        }
        try await s.model.setArchived(true, s.item)
        #expect(s.reads == 1 && s.read?.archived == true && s.read?.isTrashed == false)
        #expect(s.model.mayDecide(on: try #require(s.read)))
        // The next is about the item as it is now, so an answer given twice is given once.
        try await s.model.trash(try #require(s.read))
        #expect(s.read?.isTrashed == true)
        #expect(s.model.notice(about: s.item.id) == nil)
    }

    @Test(
        "a refusal that comes after the person left the item is said in the list, by the item's name, until they open it"
    )
    func leftBeforeTheRefusal() async throws {
        let s = try await Setting()
        try await s.change()
        let id = s.item.id
        s.whileReading = { s.model.left(id) }
        try await s.model.trash(s.item)
        let message = ErrorWording.message(for: VaultError.versionConflict(id))
        #expect(s.model.notice(awayFrom: nil) == "About “Library”: \(message)")
        #expect(s.model.notice(awayFrom: UUID()) == "About “Library”: \(message)")

        // Opened, it is said there and not twice; another item being left takes nothing away.
        #expect(s.model.notice(awayFrom: id) == nil && s.model.notice(about: id) == message)
        s.model.left(UUID())
        s.model.left(nil)
        #expect(s.model.notice(about: id) == message)
        s.model.left(id)
        #expect(s.model.notice(about: id) == nil && s.model.notice(awayFrom: nil) == nil)

        try await s.model.trash(s.item)
        #expect(s.model.notice(awayFrom: nil) != nil)
        s.locks.fire()
        #expect(s.model.notice(awayFrom: nil) == nil, "it names the item")
    }

    @Test("an editor whose item changed says that it can save nothing any more; one refused otherwise can try again")
    func outdatedEditor() async throws {
        let s = try await Setting()
        let context = ScreenContext(session: s.vault.session, locks: s.locks)
        let editor = ItemEditorModel(context: context)
        var draft = s.item!
        draft.scopes = [ServiceScope(host: "com")]
        #expect(await editor.save(draft) == nil)
        #expect(!editor.isOutdated && editor.errorMessage != nil)
        draft.scopes = []
        draft.title = "City library"
        try await s.change()
        #expect(await editor.save(draft) == nil)
        #expect(editor.isOutdated && editor.errorMessage == ItemEditorModel.outdatedMessage)
        for part in ["not saved", "cannot save", "Copy", "Cancel", "edit the item again"] {
            #expect(ItemEditorModel.outdatedMessage.contains(part))
        }
        #expect(try await s.vault.session.item(id: s.item.id).title == "Library")
        #expect(await ItemEditorModel(context: context).save(try await s.vault.session.item(id: s.item.id)) != nil)
    }
}
