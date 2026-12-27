import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The editor after a save that was refused because the item changed (docs/02-architecture.md §15;
/// docs/04-test-plan.md, F1.2, F7.7): which changes are saved, which are asked about, and that none is lost.
@Suite("Screen models: the item editor, going on after a refused save") @MainActor
struct GoingOnTests {
    typealias Setting = ItemEditorModelTests.Setting

    /// The item saved once more by someone else.
    private static func changeElsewhere(_ s: Setting, _ change: (inout Item) -> Void) async throws {
        var other = try await s.stored()
        change(&other)
        try await s.session.save(other)
    }

    /// `change`, for a store that has it happen just before a commit.
    private static func another(
        _ s: Setting, _ change: @escaping @Sendable (inout Item) -> Void
    ) -> @Sendable () async throws -> Void {
        let (session, id) = (s.session, s.item.id)
        return {
            var other = try await session.item(id: id)
            change(&other)
            try await session.save(other)
        }
    }

    @Test("a change where nobody else made one is in the form opened again, and saved when the person presses Save")
    func fits() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?[.stored(1)]?.value = "new password"
        try await Self.changeElsewhere(s) { $0.notes = "theirs" }
        let theirs = try await s.stored()

        #expect(await editor.save() == nil)
        #expect(try await s.stored() == theirs, "nothing is saved before it was looked over")
        let form = try #require(editor.form)
        #expect(form.opened == theirs && form.notes == "theirs" && form.rows[1].value == "new password")
        #expect(form.unappliedDisplays.isEmpty && form.reopenedMessage?.contains("with your changes in it") == true)
        #expect(editor.ending == nil && editor.notice == ItemEditorModel.reopenedLine && editor.maySave)
        #expect(editor.holdsChanges && !editor.mayClose() && !editor.maySwipeAway)
        editor.keepEditing()

        let saved = try #require(await editor.save())
        #expect(saved.notes == "theirs" && saved.fields.map(\.value) == ["pat@example.org", "new password"])
        #expect(saved.version == theirs.version + 1 && editor.notice == nil)
        #expect(saved.history.contains { $0.fields == theirs.fields })
    }

    @Test("where somebody else changed the same, nothing is replaced unasked, and Save asks about what is left")
    func asked() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?[.stored(1)]?.value = "mine"
        editor.form?.title = "Mine"
        try await Self.changeElsewhere(s) { item in
            item.fields[1].value = "theirs"
            item.title = "Theirs"
        }
        #expect(await editor.save() == nil)
        #expect(editor.form?.unappliedDisplays.map(\.name) == ["Title", "Password"])
        #expect(editor.form?.reopenedMessage?.contains("The others are listed below") == true)
        #expect(editor.form?.edits?.isEmpty == true && editor.holdsChanges && !editor.maySwipeAway)

        // Asked, and nothing written meanwhile.
        let theirs = try await s.stored()
        #expect(await editor.save() == nil)
        #expect(editor.isAskingToLeaveOut && editor.leaveOutTitle == "Save without 2 of your changes?")
        #expect(editor.leaveOutButton == "Save Without Them")
        editor.keepEditing()
        #expect(!editor.isAskingToLeaveOut && editor.form?.unappliedDisplays.count == 2)
        #expect(try await s.stored() == theirs)

        let password = try #require(editor.form?.unappliedDisplays.last)
        #expect(editor.apply(.remove, to: password.id) == nil && editor.form?.unappliedDisplays.count == 2)
        #expect(editor.apply(.use, to: password.id) == "Your change to Password is in the form now.")
        #expect(editor.apply(.use, to: password.id) == nil)
        #expect(await editor.save() == nil)
        #expect(editor.leaveOutTitle == "Save without one of your changes?")
        #expect(editor.leaveOutButton == "Save Without It")
        let saved = try #require(await editor.save(leavingOut: true))
        #expect(saved.title == "Theirs" && saved.fields[1].value == "mine" && !editor.isAskingToLeaveOut)
    }

    @Test(
        "another version with nothing to see is saved over without a word, once for each Save, a website's yes with it")
    func nothingToSee() async throws {
        let store = ChangingStore()
        let s = try await Setting(TestVault(store: store))
        let marked = Self.another(s) { $0.fields[1].meta["autofill.lastReport", default: ""] += "1" }
        let editor = s.editor()
        let row = try #require(editor.form?.rows[1].id)
        editor.form?[row]?.value = "new password"
        await store.beforeCommits([marked])
        let saved = try #require(await editor.save())
        #expect(await store.isDone)
        #expect(saved.fields[1].value == "new password" && saved.fields[1].meta["autofill.lastReport"] == "1")
        #expect(saved.version == s.item.version + 2)

        // Twice in one Save: it is not tried for ever, and the person is told.
        let again = s.editor(saved)
        again.form?.notes = "mine"
        await store.beforeCommits([marked, marked])
        #expect(await again.save() == nil)
        #expect(await store.isDone)
        #expect(again.notice == ItemEditorModel.reopenedLine && again.form?.unappliedDisplays.isEmpty == true)
        #expect(again.form?.notes == "mine")
        #expect(try #require(await again.save()).notes == "mine")

        // The yes was about this draft, and it is the same to the person.
        let sited = s.editor(try await s.stored())
        sited.form?.websites = "citylibrary.org, cityl1brary.org"
        #expect(await sited.save() == nil && sited.isAwaitingConfirmation)
        let shown = sited.form?.rows.map(\.id)
        sited.acceptHosts()
        await store.beforeCommits([marked])
        #expect(try #require(await sited.confirmAndSave()).scopes.count == 2)
        #expect(await store.isDone)
        #expect(sited.form?.rows.map(\.id) == shown, "the same form, with what was shown in it")
    }

    @Test("a yes about a website does not outlive a change the person has to look over: it is asked again")
    func theQuestionAgain() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?.websites = "citylibrary.org, cityl1brary.org"
        #expect(await editor.save() == nil && editor.isAwaitingConfirmation)
        try await Self.changeElsewhere(s) { $0.notes = "theirs" }
        editor.acceptHosts()
        #expect(await editor.confirmAndSave() == nil)
        #expect(!editor.isAwaitingConfirmation && editor.form?.websites == "citylibrary.org, cityl1brary.org")
        #expect(await editor.confirmAndSave() == nil && !editor.isAwaitingConfirmation)
        #expect(await editor.save() == nil && editor.isAwaitingConfirmation)
        // And a change while it is asked again.
        try await Self.changeElsewhere(s) { $0.scopes[0].includeSubdomains = false }
        editor.acceptHosts()
        #expect(await editor.confirmAndSave() == nil && !editor.isAwaitingConfirmation)
        let entry = try #require(editor.form?.unappliedDisplays.first)
        #expect(editor.form?.unappliedDisplays.count == 1 && entry.name == "Websites")
        editor.apply(.use, to: entry.id)
        #expect(await editor.save() == nil && editor.isAwaitingConfirmation)
        editor.acceptHosts()
        let saved = try #require(await editor.confirmAndSave())
        #expect(saved.scopes.map(\.host) == ["citylibrary.org", "cityl1brary.org"] && saved.notes == "theirs")
        #expect(!saved.scopes[0].includeSubdomains, "theirs, which the text does not speak of")
    }

    @Test(
        "refused again and again, what was left out stays, once, and what it is shown beside is the item as it is now")
    func refusedAgain() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?[.stored(1)]?.value = "mine"
        try await Self.changeElsewhere(s) { $0.fields[1].value = "theirs" }
        #expect(await editor.save() == nil)
        let first = try #require(editor.form?.unappliedDisplays.first)
        editor.form?.notes = "typed after"
        for (index, value) in ["theirs 2", "theirs 3"].enumerated() {
            try await Self.changeElsewhere(s) { $0.fields[1].value = value }
            #expect(await editor.save(leavingOut: true) == nil)
            let entries = try #require(editor.form?.unappliedDisplays)
            #expect(entries.count == 1 && entries[0].now?.text(revealed: true) == value)
            #expect(entries[0].yours?.text(revealed: true) == "mine" && entries[0].id != first.id)
            #expect(editor.form?.notes == "typed after" && editor.form?.opening == index + 2)
        }
        // Put back as the person had seen it: now it fits.
        try await Self.changeElsewhere(s) { $0.fields[1].value = "old password" }
        #expect(await editor.save(leavingOut: true) == nil)
        #expect(editor.form?.unappliedDisplays.isEmpty == true && editor.form?.rows[1].value == "mine")
        #expect(try #require(await editor.save()).fields[1].value == "mine")
    }

    /// The password goes back to what it was when the item is refused the second time, so either change would fit.
    @Test("of two changes of one part only the newer goes in by itself, and the earlier one stays listed, to copy")
    func newestIsMeant() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?[.stored(1)]?.value = "mine"
        try await Self.changeElsewhere(s) { $0.fields[1].value = "theirs" }
        #expect(await editor.save() == nil)
        editor.form?[.stored(1, opening: 1)]?.value = "final"
        try await Self.changeElsewhere(s) { $0.fields[1].value = "old password" }
        #expect(await editor.save(leavingOut: true) == nil)
        // "final" was typed over "theirs", which the item no longer has: it is asked about, and "mine" is not in.
        #expect(editor.form?.rows[1].value == "old password")
        let entries = try #require(editor.form?.unappliedDisplays)
        #expect(entries.map { $0.yours?.text(revealed: true) } == ["mine", "final"])
        #expect(
            entries.map(\.actions) == [[], [.use]] && entries.map { $0.copies.map(\.text) } == [["mine"], ["final"]])
        #expect(entries.map(\.note) == [ItemEditorForm.changedAgain, nil])
        // Once more, and nobody touched it: still not the earlier one.
        editor.form?.title = "Library card"
        try await Self.changeElsewhere(s) { $0.notes = "theirs" }
        #expect(await editor.save(leavingOut: true) == nil)
        #expect(editor.form?.unappliedDisplays.count == 2 && editor.form?.rows[1].value == "old password")
        let newer = try #require(editor.form?.unappliedDisplays.last)
        editor.apply(.use, to: newer.id)
        #expect(try #require(await editor.save(leavingOut: true)).fields[1].value == "final")
    }

    @Test("what the person said to leave out is not saved by that Save: not repeated, asked about a website, or locked")
    func leftOutStaysOut() async throws {
        let store = ChangingStore()
        let s = try await Setting(TestVault(store: store))
        let marked = Self.another(s) { $0.fields[0].meta["autofill.lastReport", default: ""] += "1" }
        let full = { @Sendable (item: inout Item) in
            while item.fields.count < ItemEditorForm.maximumFields {
                item.fields.append(Field(kind: .text, label: "Theirs", value: "x"))
            }
        }
        let session = s.session
        /// The editor with a PIN the item had no room for, and room since: the person took another field out.
        func editor() async throws -> ItemEditorModel {
            try await Self.changeElsewhere(s) { $0.fields.removeLast($0.fields.count - 2) }
            let editor = s.editor(try await s.stored())
            let added = editor.form?.add(.pin)
            let pin = try #require(added)
            editor.form?[pin]?.value = "1234"
            try await Self.changeElsewhere(s, full)
            #expect(await editor.save() == nil)
            #expect(editor.form?.unappliedDisplays.map(\.note) == [ItemEditorForm.noRoom])
            let last = try #require(editor.form?.rows.last?.id)
            editor.form?.remove(last)
            return editor
        }
        func hasPIN(_ item: Item?) -> Bool? { item?.fields.contains { $0.kind == .pin } }

        let repeated = try await editor()
        await store.beforeCommits([marked])
        #expect(hasPIN(await repeated.save(leavingOut: true)) == false)

        // The repeat is refused in its turn: the item is shown, with the PIN in the form, and nothing is saved.
        let refused = try await editor()
        await store.beforeCommits([marked, Self.another(s) { $0.notes = "theirs" }])
        #expect(await refused.save(leavingOut: true) == nil)
        #expect(refused.form?.rows.contains { $0.kind == .pin } == true && refused.form?.opening == 2)
        #expect(hasPIN(try await s.stored()) == false)

        let asked = try await editor()
        asked.form?.websites = "citylibrary.org, cityl1brary.org"
        #expect(await asked.save(leavingOut: true) == nil && asked.isAwaitingConfirmation)
        asked.acceptHosts()
        await store.beforeCommits([marked])
        let saved = await asked.confirmAndSave()
        #expect(saved?.scopes.count == 2 && hasPIN(saved) == false)

        let locked = try await editor()
        let lock = { @Sendable () async throws -> Void in
            try await marked()
            await session.lock()
            try await session.unlock(password: TestVault.password)
        }
        await store.beforeCommits([lock])
        #expect(await locked.save(leavingOut: true) == nil)
        #expect(hasPIN(try await s.stored()) == false && locked.form?.opening != 2)
        #expect(await store.isDone)
    }

    @Test(
        "a change the item had already is not forgotten: once it is taken out again there, it is in the form or listed")
    func undoneThere() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?.title = "Mine"
        editor.form?.notes = "mine"
        editor.form?.remove(.stored(1))
        try await Self.changeElsewhere(s) { item in
            item.title = "Mine"
            item.notes = "mine"
            item.fields.remove(at: 1)
        }
        #expect(await editor.save() == nil)
        #expect(!editor.holdsChanges && editor.form?.unappliedDisplays.isEmpty == true)
        // The person changes one of them, which is what they mean from now on.
        editor.form?.notes = "newer"
        try await Self.changeElsewhere(s) { item in
            item.title = s.item.title
            item.notes = s.item.notes
            item.fields = s.item.fields
            item.fields[1].value = "theirs"
        }
        #expect(await editor.save() == nil)
        let form = try #require(editor.form)
        #expect(form.title == "Mine" && form.notes == s.item.notes && editor.holdsChanges)
        #expect(form.unappliedDisplays.map(\.actions) == [[.remove], [.use, .addBelow]])
        #expect(form.unappliedDisplays.last?.yours?.text(revealed: true) == "newer")
    }

    @Test("an item in the trash takes nothing: the editor says to restore it first, and gives back what was typed")
    func trashed() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?[.stored(1)]?.value = "mine"
        try await Self.changeElsewhere(s) { $0.fields[1].value = "theirs" }
        #expect(await editor.save() == nil && editor.form?.unapplied.count == 1)
        editor.form?.notes = "typed after"
        try await s.session.trash(id: s.item.id, expecting: ShownItemVersion(try await s.stored()))
        let inTrash = try await s.stored()
        #expect(await editor.save(leavingOut: true) == nil)
        #expect(editor.ending == .trashed && editor.errorMessage == ItemEditorModel.trashedMessage)
        #expect(editor.notice?.contains("in the trash") == true && !editor.maySave)
        // What the item could not take is typed too.
        let typed = try #require(editor.form?.typed)
        #expect(typed.map(\.value) == ["typed after", "mine"] && typed.map(\.isSecret) == [false, true])
        #expect(Set(typed.map(\.id)).count == 2 && typed[1].name == "Password")
        #expect(await editor.save() == nil)
        #expect(try await s.stored() == inTrash)
    }

    @Test("an item that cannot be read again ends the editor as outdated; one that is gone, as gone")
    func unreadable() async throws {
        for isGone in [false, true] {
            let store = ChangingStore()
            let s = try await Setting(TestVault(store: store))
            let editor = s.editor()
            editor.form?.notes = "typed"
            let key = RecordKey(recordID: s.item.id, kind: .item)
            var row = try #require(await store.record(key))
            row.version += 1
            row.envelope[row.envelope.count - 1] ^= 1
            let damaged = row
            let base = store.base
            await store.beforeCommits([
                { try await base.commit(isGone ? StoreChange(deletions: [key]) : StoreChange(upserts: [damaged])) }
            ])
            #expect(await editor.save() == nil)
            #expect(await store.isDone)
            #expect(editor.ending == (isGone ? .gone : .outdated))
            #expect(editor.errorMessage == (isGone ? ItemEditorModel.goneMessage : ItemEditorModel.outdatedMessage))
            #expect(editor.form?.typed.map(\.value) == ["typed"] && !editor.maySave)
        }
    }

    /// The vault is open again when the answer comes: the form opened again would hold the item and what was typed.
    @Test("nothing is opened again across a lock, whenever it lands")
    func lockWhileGoingOn() async throws {
        let store = ChangingStore()
        let s = try await Setting(TestVault(store: store))
        let session = s.session
        for isSeen in [false, true] {
            let editor = s.editor(try await s.stored())
            editor.form?.notes = "typed \(isSeen)"
            let change = Self.another(s) { item in
                if isSeen { item.title += "!" } else { item.fields[0].meta["autofill.lastReport", default: ""] += "1" }
            }
            let isLocked = { @Sendable () async throws -> Void in
                try await change()
                await session.lock()
                try await session.unlock(password: TestVault.password)
            }
            await store.beforeCommits([isLocked])
            #expect(await editor.save() == nil)
            #expect(await store.isDone)
            let stored = try await s.stored()
            #expect(!stored.notes.hasPrefix("typed") && editor.notice == nil && editor.ending == nil)
            #expect(editor.form?.opening != 1)
        }
    }

    /// The save can ask about a website, on a screen that shows one question at a time.
    @Test("a save that leaves something out waits until its question is no longer asked, and its yes is for one save")
    func leavingOutWaits() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?.notes = "mine"
        try await Self.changeElsewhere(s) { $0.notes = "theirs" }
        #expect(await editor.save() == nil)
        editor.form?.websites = "citylibrary.org, cityl1brary.org"
        // Closed with no answer, and answered before or after it closes.
        #expect(await editor.save() == nil && editor.isAskingToLeaveOut)
        editor.keepEditing()
        #expect(!editor.mayLeaveOut)
        for closesFirst in [true, false] {
            #expect(await editor.save() == nil && editor.isAskingToLeaveOut)
            if closesFirst { editor.keepEditing() }
            editor.acceptLeavingOut()
            #expect(editor.mayLeaveOut == closesFirst)
            editor.keepEditing()
            #expect(editor.mayLeaveOut)
            #expect(await editor.save(leavingOut: true) == nil)
            #expect(editor.isAwaitingConfirmation && !editor.isAskingToLeaveOut && !editor.mayLeaveOut)
            if closesFirst { editor.cancelConfirmation() }
        }
        editor.acceptHosts()
        let saved = try #require(await editor.confirmAndSave())
        #expect(saved.notes == "theirs" && saved.scopes.count == 2)

        // A lock takes it back.
        let locked = s.editor(saved)
        locked.acceptLeavingOut()
        s.locks.fire()
        #expect(!locked.mayLeaveOut)
    }

    @Test("what a button of an entry did is said, with its name and never a value")
    func said() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.form?.notes = "one\nmine"
        editor.form?.remove(.stored(1))
        try await Self.changeElsewhere(s) { item in
            item.notes = "theirs"
            item.fields[1].value = "other"
        }
        #expect(await editor.save() == nil)
        let entries = try #require(editor.form?.unappliedDisplays)
        #expect(entries.map(\.name).sorted() == ["Notes", "Password"])
        for entry in entries {
            let action = try #require(entry.actions.last)
            let said = editor.apply(action, to: entry.id)
            #expect(
                said
                    == (action == .remove
                        ? "Password is out of the form now." : "Your lines are below the notes in the form now."))
        }
        #expect(editor.form?.unappliedDisplays.isEmpty == true)
    }

    @Test("a control of the form before writes nothing into the one opened again")
    func lateControl() async throws {
        let s = try await Setting()
        let editor = s.editor()
        editor.change(\.title, to: "Mine", inForm: 0)
        try await Self.changeElsewhere(s) { $0.notes = "theirs" }
        #expect(await editor.save() == nil)
        editor.change(\.notes, to: "typed late", inForm: 0)
        #expect(editor.form?.notes == "theirs" && editor.form?.title == "Mine")
        editor.change(\.notes, to: "typed", inForm: 1)
        #expect(editor.form?.notes == "typed")
        editor.change(\.notes, to: "typed into none", inForm: nil)
        #expect(editor.form?.notes == "typed")
    }

    @Test("a form opened again is another: no row, question or reveal of the one before means anything in it")
    func anotherForm() async throws {
        let s = try await Setting()
        let editor = s.editor()
        let before = try #require(editor.form?.rows.map(\.id))
        editor.form?[before[1]]?.value = "mine"
        // A save stopped by a row, which is then put right, and a question about taking a row out.
        let codeAdded = editor.form?.add(.totp)
        let code = try #require(codeAdded)
        editor.form?[code]?.value = "not a key"
        #expect(await editor.save() == nil && editor.showsRefusals)
        editor.form?.remove(code)
        editor.remove(before[0])
        #expect(editor.isAskingToRemove)
        try await Self.changeElsewhere(s) { $0.fields.swapAt(0, 1) }
        #expect(await editor.save() == nil)
        let after = try #require(editor.form?.rows.map(\.id))
        #expect(Set(before).isDisjoint(with: after) && !editor.showsRefusals)
        editor.confirmRemoval()
        #expect(editor.form?.rows.count == 2, "the row asked about is not one of these")
        editor.form?[before[0]]?.value = "typed late"
        #expect(editor.form?.rows.map(\.value) == ["mine", "pat@example.org"])
        s.locks.fire()
        #expect(editor.form == nil && !editor.isAskingToLeaveOut && editor.notice == nil)
    }

    @Test("two devices: what each changed of an item is kept, and what both changed is asked about")
    func twoDevices() async throws {
        let devices = try await TwoDevices.make()
        let (here, there) = (devices.first.session, devices.second.session)
        let vaultID = try #require(await here.personalVaultID)
        let item = try await here.save(
            Item(
                vaultID: vaultID, title: "Library", scopes: [],
                fields: [
                    Field(kind: .username, label: "Username", value: "pat"),
                    Field(kind: .password, label: "Password", value: "old"),
                ]))
        for session in [here, there] { try await session.sync() }
        let context = ScreenContext(session: here, recordActivity: {}, locks: LockSignal())
        let editor = ItemEditorModel(context: context, item: try await here.item(id: item.id))
        editor.form?[.stored(0)]?.value = "sam"
        editor.form?[.stored(1)]?.value = "mine"
        var other = try await there.item(id: item.id)
        other.fields[1].value = "theirs"
        other.notes = "theirs"
        try await there.save(other)
        for session in [there, here] { try await session.sync() }

        #expect(await editor.save() == nil)
        #expect(editor.form?.unappliedDisplays.map(\.name) == ["Password"])
        editor.apply(.use, to: try #require(editor.form?.unappliedDisplays.first).id)
        #expect(await editor.save() != nil)
        for session in [here, there] { try await session.sync() }
        for session in [here, there] {
            let stored = try await session.item(id: item.id)
            #expect(stored.fields.map(\.value) == ["sam", "mine"] && stored.notes == "theirs")
            #expect(!stored.hasConflicts && stored.history.contains { $0.fields[1].value == "theirs" })
        }
    }
}
