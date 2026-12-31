import Foundation
import Testing
import WatchwordAutoFill
import WatchwordKit
import WatchwordMatching
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The editor over a real session: what it saves, what it refuses, and what it says and keeps when it can save nothing
/// (docs/02-architecture.md §7.6; docs/04-test-plan.md, F1.2).
@Suite("Screen models: the item editor") @MainActor
struct ItemEditorModelTests {
    @MainActor final class Setting {
        let vault: TestVault
        let locks = LockSignal()
        private(set) var activity = 0
        /// Called at every activity, one of which is a save's first act.
        var whenActive: (() -> Void)?
        var session: VaultSession { vault.session }
        var vaultID: UUID!
        var item: Item!

        init(_ vault: TestVault = TestVault()) async throws {
            self.vault = vault
            try await vault.createAccount()
            vaultID = try #require(await session.personalVaultID)
            item = try await session.save(
                Item(
                    vaultID: vaultID, title: "Library", scopes: [ServiceScope(host: "citylibrary.org")],
                    fields: [
                        Field(kind: .email, label: "Email", value: "pat@example.org"),
                        Field(kind: .password, label: "Password", value: "old password"),
                    ]))
        }

        var context: ScreenContext {
            ScreenContext(session: session, recordActivity: { [weak self] in self?.noteActivity() }, locks: locks)
        }

        private func noteActivity() {
            activity += 1
            whenActive?()
        }

        func editor(_ item: Item? = nil) -> ItemEditorModel {
            ItemEditorModel(context: context, item: item ?? self.item)
        }

        func stored() async throws -> Item { try await session.item(id: item.id) }
    }

    @Test("saving with nothing changed writes nothing and gives the item back; an edit is saved where it was read")
    func saves() async throws {
        let s = try await Setting()
        let untouched = try #require(await s.editor().save())
        #expect(untouched == s.item)
        #expect(try await s.stored() == s.item, "no new version, and no history")

        let editor = s.editor()
        editor.form?[.stored(0)]?.value = "sam@example.org"
        let edited = try #require(await editor.save())
        #expect(edited.fields.map(\.id) == s.item.fields.map(\.id))
        #expect(edited.fields.map(\.value) == ["sam@example.org", "old password"])
        #expect(edited.version == s.item.version + 1 && edited.history.first?.fields == s.item.fields)

        // A new item is written whatever it holds.
        let new = s.editor(Item(vaultID: s.vaultID, title: "", scopes: [], fields: []))
        #expect(!new.maySave)
        new.form?.title = "Bookshop"
        #expect(new.maySave)
        let made = try #require(await new.save())
        #expect(made.title == "Bookshop" && made.version > 0 && made.fields.isEmpty)
    }

    @Test("a row that cannot be saved stops the save, says why once it was tried, and nothing is written")
    func refusals() async throws {
        let s = try await Setting()
        let editor = s.editor()
        let rowAdded = editor.form?.add(.totp)
        let row = try #require(rowAdded)
        editor.form?[row]?.value = "hunter2"
        #expect(!editor.showsRefusals)
        #expect(await editor.save() == nil)
        #expect(editor.showsRefusals && editor.ending == nil)
        #expect(editor.notice == "Nothing was saved yet. Look at “One-time code” again.")
        #expect(try await s.stored() == s.item)
        // The line is about what is wrong now: the next row, then the tags, then nothing.
        let secondAdded = editor.form?.add(.pin)
        let second = try #require(secondAdded)
        editor.form?[second]?.label = String(repeating: "P", count: 200)
        #expect(editor.notice?.contains("“One-time code”") == true)
        editor.form?[row]?.value = "JBSWY3DPEHPK3PXP"
        #expect(editor.notice?.contains("“\(String(repeating: "P", count: 60))…”") == true)
        editor.form?.remove(second)
        editor.form?.newTag = String(repeating: "t", count: ItemEditorForm.maximumNameBytes + 1)
        #expect(editor.notice == "Nothing was saved yet. Look at the tags again.")
        editor.form?.newTag = ""
        #expect(editor.notice == nil)
        #expect(try #require(await editor.save()).fields.count == 3)
        #expect(editor.errorMessage == nil)
    }

    @Test("an item deleted while it was edited is not made again: the editor says so and gives back what was typed")
    func gone() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?[.stored(1)]?.value = "new password"
        let trashed = try await s.stored()
        try await s.session.trash(id: trashed.id, expecting: ShownItemVersion(trashed))
        try await s.session.deletePermanently(id: trashed.id, expecting: ShownItemVersion(try await s.stored()))

        #expect(await editor.save() == nil)
        #expect(editor.ending == .gone && editor.errorMessage == ItemEditorModel.goneMessage && !editor.maySave)
        #expect(editor.notice?.hasPrefix("Not saved: this item was deleted or moved.") == true)
        #expect(editor.form?.typed.map(\.value) == ["new password"])
        await #expect(throws: VaultError.itemNotFound(s.item.id)) { try await s.stored() }
        // It goes on saying so, with the change taken back too: there is no item to close on.
        #expect(await editor.save() == nil && editor.ending == .gone)
        editor.form = ItemEditorForm(trashed)
        #expect(await editor.save() == nil && editor.ending == .gone)
    }

    @Test("a website that blocks the save is named, and so is an item that is full")
    func namedRefusals() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?.websites = "citylibrary.org, com"
        #expect(await editor.save() == nil)
        #expect(editor.errorMessage?.contains("“com”") == true && editor.errorMessage?.contains("too broad") == true)
        #expect(editor.notice == editor.errorMessage)
        editor.form?.websites = "citylibrary.org, https://example.com/login"
        #expect(await editor.save() == nil)
        #expect(editor.errorMessage?.contains("https://example.com/login") == true)
        editor.form?.websites = "citylibrary.org"

        editor.form?.notes = String(repeating: "n", count: ItemCodec.maximumPayloadLength)
        #expect(await editor.save() == nil)
        #expect(
            editor.errorMessage?.contains("full") == true && editor.errorMessage?.contains("Nothing was saved") == true)
        #expect(try await s.stored() == s.item)
        #expect(editor.ending == nil && editor.maySave)
    }

    /// Refused rather than trimmed, so that a host is never made out of something else; and the refusal says what is
    /// wrong to someone who sees nothing wrong.
    @Test(
        "a website with a space in it, or a character that shows nothing, is refused in words that say so",
        arguments: [
            ("example.com\u{200B}", "The website “example.com” has a character in it that cannot be seen"),
            ("example.com\u{2060}", "The website “example.com” has a character in it that cannot be seen"),
            ("\u{FEFF}example.com", "The website “example.com” has a character in it that cannot be seen"),
            ("exam\u{AD}ple.com", "The website “example.com” has a character in it that cannot be seen"),
            ("\u{200B}", "One of the websites has a character in it that cannot be seen"),
            ("exam\u{3000}ple.com\u{200B}", "The website “exam ple.com” has a character in it that cannot be seen"),
            ("example .com", "The website “example .com” has a space in it. Enter the site's own domain"),
            ("example\u{3000}.com", "The website “example .com” has a space in it. Enter the site's own domain"),
            ("exam\u{A0}ple.com", "The website “exam ple.com” has a space in it. Enter the site's own domain"),
            ("example..com", "The website “example..com” is not a website address. Enter the site's own domain"),
        ])
    func hiddenCharacterInWebsite(typed: String, said: String) async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?.websites = "citylibrary.org, " + typed
        #expect(await editor.save() == nil)
        let message = try #require(editor.errorMessage)
        #expect(message.hasPrefix(said), "\(message)")
        #expect(message.contains("type it by hand") == said.contains("cannot be seen"))
        #expect(!message.contains("xn--"))
        #expect(try await s.stored() == s.item)
    }

    /// A host may hold these, so it is not refused; the question shows its ASCII form, which is not what they see. (With
    /// "example.com" saved already it is not asked about: docs/02-architecture.md §15.)
    @Test(
        "a website with a mark that shows nothing and that a host may hold is asked about, in its ASCII form",
        arguments: [("example.com\u{FE0F}", "example.xn--com-r75s"), ("example.com\u{3164}", "example.xn--com-r44b")])
    func unseenButAllowedInWebsite(typed: String, shown: String) async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?.websites = "citylibrary.org, " + typed
        #expect(await editor.save() == nil)
        #expect(editor.prompts.map(\.host.ascii) == [shown] && editor.isAwaitingConfirmation)
        #expect(editor.prompts.first?.title == "Add \(shown) to “\(s.item.title)”?")
        #expect(try await s.stored() == s.item)
    }

    /// The space bar of a Japanese or Chinese input method types U+3000, and typing the website again would bring it
    /// again.
    @Test("spaces of any width, tabs and line breaks around a website are no part of it")
    func spaceAroundWebsites() {
        let scopes = ItemEditorModel.scopes(
            from: "\texample.com\u{3000}\r\n,\u{A0}citylibrary.org\n,\u{3000}\n", keeping: [])
        #expect(scopes.map(\.host) == ["example.com", "citylibrary.org"])
    }

    @Test("every change of the form is activity, and a lock takes the draft with it")
    func activityAndLock() async throws {
        let s = try await Setting()
        let editor = s.editor()
        let before = s.activity
        editor.form?.title = "Library card"
        editor.form?[.stored(1)]?.value = "n"
        editor.form?[.stored(1)]?.value = "ne"
        #expect(s.activity == before + 3)
        s.locks.fire()
        #expect(editor.form == nil && !editor.maySave)
        #expect(await editor.save() == nil)
        editor.form?.title = "Typed late"
        #expect(editor.form == nil && s.activity == before + 3, "a lock is not activity, nor is a change after it")
        #expect(try await s.stored() == s.item)
    }

    /// The vault is open again when the answer comes: the question names the item and holds the whole draft.
    @Test("what a save found is not kept when a lock came between, though the vault be open again")
    func lockDuringSave() async throws {
        let store = LockingStore()
        let s = try await Setting(TestVault(store: store))
        let editor = s.editor()
        editor.form?.websites = "citylibrary.org, cityl1brary.org"
        // The lock lands where the saved sites are read, and only the session's count tells of it.
        await store.arm(atRead: 1, s.session) { true }
        #expect(await editor.save() == nil)
        #expect(!editor.isAwaitingConfirmation && editor.errorMessage == nil && editor.ending == nil)
        try await s.session.unlock(password: TestVault.password)
        editor.acceptHosts()
        #expect(await editor.confirmAndSave() == nil)
        #expect(try await s.stored() == s.item)

        // Nor is a yes that a lock came after: it was for the save the lock stopped.
        #expect(await editor.save() == nil && editor.isAwaitingConfirmation)
        editor.acceptHosts()
        await store.arm(atRead: 1, s.session) { true }
        #expect(await editor.confirmAndSave() == nil)
        try await s.session.unlock(password: TestVault.password)
        #expect(await editor.confirmAndSave() == nil)
        #expect(try await s.stored() == s.item)
    }

    /// A dialog's button runs its action, and the dialog then closes and says so, perhaps before a task the action
    /// started has begun: the yes must not be lost with the question.
    @Test("a yes to a website's question is saved though the question closes first; a no, or a lock, saves nothing")
    func theQuestionClosesFirst() async throws {
        let s = try await Setting()
        let hosts = "citylibrary.org, cityl1brary.org"
        for dismissal in ["before the save", "after it"] {
            let opened = try await s.stored()
            let editor = s.editor(opened)
            editor.form?.websites = hosts
            #expect(await editor.save() == nil && editor.isAwaitingConfirmation)
            editor.acceptHosts()
            if dismissal == "before the save" { editor.cancelConfirmation() }
            let saved = try #require(await editor.confirmAndSave(), "\(dismissal)")
            if dismissal == "after it" { editor.cancelConfirmation() }
            #expect(saved.scopes.map(\.host) == ["citylibrary.org", "cityl1brary.org"])
            #expect(!editor.isAwaitingConfirmation && editor.notice == nil)
            // One yes is one save.
            #expect(await editor.confirmAndSave() == nil)
            var without = saved
            without.scopes = opened.scopes
            try await s.session.save(without)
        }

        let before = try await s.stored()
        let declined = s.editor(before)
        declined.form?.websites = hosts
        #expect(await declined.save() == nil)
        declined.cancelConfirmation()
        declined.acceptHosts()
        #expect(await declined.confirmAndSave() == nil && !declined.isAwaitingConfirmation, "it is not asked again")

        // A yes does not outlive the draft, nor answer for another.
        #expect(await declined.save() == nil)
        declined.acceptHosts()
        #expect(await declined.save() == nil && declined.isAwaitingConfirmation)
        #expect(await declined.confirmAndSave() == nil)
        declined.acceptHosts()
        s.locks.fire()
        #expect(await declined.confirmAndSave() == nil)
        #expect(try await s.stored() == before)
    }

    @Test("Cancel closes at once when nothing would be lost, and asks when something would")
    func closing() async throws {
        let s = try await Setting()
        let editor = s.editor()
        #expect(editor.mayClose() && !editor.holdsChanges && !editor.isAskingToDiscard)
        // A row added and left alone is nothing.
        editor.form?.add(.pin)
        #expect(editor.mayClose() && !editor.holdsChanges)
        editor.form?.notes = "n"
        #expect(editor.holdsChanges && !editor.mayClose() && editor.isAskingToDiscard)
        editor.keepEditing()
        #expect(!editor.isAskingToDiscard && editor.form?.notes == "n")
        editor.form?.notes = ""
        #expect(editor.mayClose())
        // What cannot be saved as it is was typed all the same.
        let addedID = editor.form?.add(.totp)
        let added = try #require(addedID)
        editor.form?[added]?.value = "not a key"
        #expect(editor.holdsChanges && !editor.mayClose())
        s.locks.fire()
        #expect(!editor.isAskingToDiscard && editor.mayClose())

        // A new item with a title typed; and an editor that can save nothing any more, which has said to copy and
        // close.
        let new = s.editor(Item(vaultID: s.vaultID, title: "", scopes: [], fields: []))
        #expect(new.mayClose())
        new.form?.title = "Bank"
        #expect(!new.mayClose())
        let ended = s.editor()
        ended.form?.notes = "typed"
        try await s.session.trash(id: s.item.id, expecting: ShownItemVersion(try await s.stored()))
        #expect(await ended.save() == nil)
        #expect(ended.ending == .trashed && ended.holdsChanges && ended.mayClose())
    }

    /// "What you changed here was not saved" would be untrue then, and Discard would discard nothing.
    /// What was typed meanwhile would be gone without a word: the save has its draft, and the screen closes on it.
    @Test("from Save on nothing can be typed or cancelled, unless it was refused, and a swipe closes nothing typed")
    func closingDuringASave() async throws {
        let s = try await Setting()
        let editor = s.editor()
        #expect(editor.mayEdit && editor.mayCancel && editor.maySwipeAway)
        var closings: [Bool] = []
        var isTyping = false
        s.whenActive = {
            // Typing is activity too, if it is taken.
            guard editor.isWorking, !isTyping else { return }
            isTyping = true
            defer { isTyping = false }
            // From a control that has not heard yet that it is disabled.
            editor.form?.notes = "typed meanwhile"
            editor.form = nil
            editor.remove(.stored(1))
            closings += [
                editor.mayEdit, editor.mayCancel, editor.maySwipeAway, editor.mayClose(), editor.isAskingToDiscard,
                editor.maySave, editor.isAskingToRemove,
            ]
        }
        // Refused, with a question about a website: it can be cancelled again.
        editor.form?.websites = "citylibrary.org, cityl1brary.org"
        #expect(editor.mayCancel && !editor.maySwipeAway)
        #expect(await editor.save() == nil && editor.isAwaitingConfirmation)
        #expect(closings == Array(repeating: false, count: 7) && editor.form?.notes == "")
        #expect(editor.mayEdit && editor.maySave && editor.mayCancel && !editor.mayClose())
        editor.keepEditing()

        // Saved: the screen is closing by itself.
        editor.acceptHosts()
        let saved = await editor.confirmAndSave()
        #expect(saved?.notes == "" && closings.count == 14 && !closings.contains(true))
        #expect(
            !editor.mayEdit && !editor.mayCancel && !editor.maySwipeAway && !editor.mayClose()
                && !editor.isAskingToDiscard)
        // A second press of Save, which a closing screen may take, is no edit of an old draft.
        editor.form?.notes = "typed since"
        #expect(!editor.maySave && editor.form?.notes == "")
        let again = [await editor.save(), await editor.save(try #require(saved))]
        #expect(again == [nil, nil] && editor.ending == nil && editor.notice == nil)
        s.locks.fire()
        #expect(editor.mayCancel && editor.maySwipeAway && editor.mayClose())

        // Nor does a swipe while a new item is saved as it was given, with nothing typed.
        let new = s.editor(Item(vaultID: s.vaultID, title: "Museum", scopes: [], fields: []))
        var maySwipe = [new.maySwipeAway]
        s.whenActive = { if new.isWorking { maySwipe.append(new.maySwipeAway) } }
        #expect(await new.save() != nil && maySwipe == [true, false])

        // With nothing to write the screen closes too, once the vault was read again.
        let untouched = s.editor(try await s.stored())
        #expect(untouched.maySave)
        #expect(await untouched.save() != nil && !untouched.mayEdit && !untouched.mayClose() && !untouched.maySave)
        #expect(await untouched.save() == nil)
        untouched.form?.notes = "typed meanwhile"
        #expect(!untouched.holdsChanges)
    }

    @Test("a field is taken out once the person said so, by its name; an empty new row just goes")
    func removing() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.remove(.stored(1))
        #expect(editor.isAskingToRemove && editor.removal?.title == "Remove “Password”?")
        #expect(editor.removal?.message == "It is removed when you save." && editor.form?.rows.count == 2)
        editor.cancelRemoval()
        #expect(!editor.isAskingToRemove && editor.form?.rows.count == 2)
        // The title stays while the question closes.
        #expect(editor.removal?.title == "Remove “Password”?")
        editor.remove(.stored(1))
        editor.confirmRemoval()
        #expect(!editor.isAskingToRemove && editor.form?.rows.map(\.kind) == [.email])

        // Of two with one name, the question and the line under the form say which, as the rows do.
        let twins = s.editor()
        let codes = try [0, 1].map { _ in
            let added = twins.form?.add(.totp)
            return try #require(added)
        }
        twins.form?[codes[1]]?.value = "not a key"
        #expect(await twins.save() == nil && twins.notice?.contains("“One-time code 2”") == true)
        twins.remove(codes[1])
        #expect(twins.removal?.title == "Remove “One-time code 2”?")

        let emptyAdded = editor.form?.add(.pin)
        editor.remove(try #require(emptyAdded))
        #expect(!editor.isAskingToRemove && editor.form?.rows.count == 1)
        let typedAdded = editor.form?.add(.pin)
        let typed = try #require(typedAdded)
        editor.form?[typed]?.value = "1234"
        editor.remove(typed)
        #expect(editor.isAskingToRemove && editor.removal?.message == "What you typed in it was never saved.")
        s.locks.fire()
        #expect(!editor.isAskingToRemove && editor.removal == nil)
    }

    @Test("a recovery code is marked used on the list that was shown, and on no other")
    func markedCode() async throws {
        let s = try await Setting()
        var draft = s.item!
        draft.fields.append(Field(kind: .recoveryCodes, label: "Codes", value: "a\nb\nc"))
        let shown = try await s.session.save(draft)
        let codes = try #require(shown.fields.last)
        let model = ItemDecisionModel(context: s.context) {}
        try await model.markRecoveryCode(1, of: codes.id, in: shown, used: true)
        let marked = try await s.stored()
        #expect(marked.fields.last?.usedRecoveryCodeIndices == [1] && model.notice(about: shown.id) == nil)

        // The list is edited elsewhere: place 1 is another code's now.
        let editor = s.editor(marked)
        editor.form?[.stored(2)]?.value = "new\na\nb\nc"
        let edited = try #require(await editor.save())
        #expect(edited.fields.last?.usedRecoveryCodeIndices == [2])
        try await model.markRecoveryCode(0, of: codes.id, in: marked, used: true)
        #expect(model.notice(about: shown.id) == ErrorWording.message(for: VaultError.versionConflict(shown.id)))
        #expect(try await s.stored() == edited)
        try await model.markRecoveryCode(2, of: codes.id, in: edited, used: false)
        #expect(try await s.stored().fields.last?.usedRecoveryCodeIndices == [])

        // Changed on two devices, the list is chosen before a code of it is marked: a mark would bury the other list.
        let stored = try await s.stored()
        var inConflict = stored
        let stamp = GroupStamp(revision: Revision(version: 1, device: UUID()), seen: VersionVector([:]))
        inConflict.conflicts = [
            .field(codes.id): [ConflictingValue(stamp: stamp, value: .field(codes))]
        ]
        #expect(ItemDecisionModel.mayMarkCodes(of: codes.id, in: stored))
        #expect(!ItemDecisionModel.mayMarkCodes(of: codes.id, in: inConflict))
        try await model.markRecoveryCode(0, of: codes.id, in: inConflict, used: true)
        #expect(try await s.stored() == stored)
    }

    /// What the editor says beside the passwords is what the extension does.
    @Test("AutoFill fills the first password, and none where that one is empty")
    func whatAutoFillUses() async throws {
        let s = try await Setting()
        let provider = CredentialProviderModel(vault: s.session, clock: FakeClock(AutoFillFixtures.now))
        let site = [ServiceIdentifier("https://citylibrary.org/login", kind: .url)]
        let editor = s.editor()
        let secondAdded = editor.form?.add(.password)
        let second = try #require(secondAdded)
        editor.form?[second]?.value = "second"
        editor.form?.move(second, by: -1)
        #expect(editor.form?.autoFillNote(for: second) == "AutoFill uses this one.")
        let two = try #require(await editor.save())
        let choice = PasswordChoice(itemID: two.id, userName: "pat@example.org")
        guard case .success(let filled) = await provider.password(for: choice, identifiers: site) else {
            Issue.record("nothing filled")
            return
        }
        #expect(filled.password == "second")
        let again = s.editor(two)
        again.form?[.stored(1)]?.value = ""
        #expect(again.form?.autoFillNote(for: .stored(1))?.contains("no password") == true)
        let emptied = await again.save()
        #expect(emptied != nil)
        #expect(await provider.password(for: choice, identifiers: site) == .refused(.nothingToRelease))
    }
}
