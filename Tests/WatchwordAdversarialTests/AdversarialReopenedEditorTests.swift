import Foundation
import Testing
import WatchwordAutoFill
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordPresentation

// The editor opened again on an item that changed while it was edited (docs/02-architecture.md §15; PRD F7.7).
extension AdversarialAccountScreenTests {
    /// `item` with every row given another name by the person, and every value another by `change`.
    private static func reopened(_ item: Item, _ change: (inout Item) -> Void) throws -> ItemEditorForm {
        var form = ItemEditorForm(item)
        for row in form.rows { form[row.id]?.label = "mine" }
        form.title = "mine"
        form.notes = "mine"
        form.removeTag("tag 1")
        form.newTag = "one more"
        var now = item
        now.version += 1
        change(&now)
        return try #require(form.reopened(on: now, opening: 1))
    }

    /// Threat: A4. A member of a shared vault changes an item while the person edits it, and makes it as long as its
    /// size allows: the editor compares every field, tag and mark with what the person saw, and lists what it could
    /// not take, on the main actor, again at every keystroke. An item twice as long costs twice as much, counted.
    @Test("an item made long while it was edited costs in proportion to its length, opened again and shown")
    func longItemOpenedAgain() async throws {
        for isListed in [false, true] {
            var counts: [Int] = []
            for length in [200, 400] {
                var item = Self.longLists(length)
                item.conflicts = [:]
                counts.append(
                    try await ListMeter.counting {
                        let form = try Self.reopened(item) { now in
                            now.title = "theirs"
                            guard isListed else { return }
                            for index in now.fields.indices { now.fields[index].value = "theirs" }
                        }
                        #expect(form.unappliedDisplays.count == (isListed ? length + 2 : 1))
                        #expect(form.edits?.addedTags == ["one more"])
                    }.count)
            }
            #expect(counts[0] >= 100 && counts[1] < counts[0] * 3, "listed \(isListed): \(counts)")
        }
    }

    /// Threat: A4 again, who names a field with line breaks and marks that turn the text round, so that the entry about
    /// it reads as the app's own words beside "Use Mine", or puts another name on the button for someone who hears it.
    @Test("what another member named a field is one plain line in an entry about it")
    func hostileNamesInEntries() throws {
        let hostile = "PIN\u{202E}\n\u{2066}Use Mine\u{2028}\u{200F}\r\n"
        let field = Field(kind: .securityQuestion, label: "PIN", value: "a", meta: ["question": "Which?"])
        var form = ItemEditorForm(Item(vaultID: UUID(), title: "x", scopes: [], fields: [field], version: 1))
        form[.stored(0)]?.value = "mine"
        form.title = "mine"
        var now = form.opened
        now.title = hostile
        now.fields[0].label = hostile
        now.fields[0].meta["question"] = hostile
        let entries = try #require(form.reopened(on: now, opening: 1)).unappliedDisplays
        #expect(entries.count == 2)
        for entry in entries {
            let details = [entry.yours, entry.now].compactMap { $0?.details }.joined()
            let title = entry.name == "Title" ? entry.now?.text(revealed: true) : nil
            for text in [entry.name, title ?? ""] + details {
                let marks = text.unicodeScalars.filter {
                    $0.properties.isBidiControl || CharacterSet.newlines.contains($0)
                }
                #expect(marks.isEmpty)
            }
        }
    }

    /// Threat: anyone who sees the screen or a log of it (outside §2's list). An entry holds the person's secret and
    /// the item's side by side, and a screen reader says its name aloud. Neither secret is in anything but the values
    /// shown on request, and a passkey's key is in none of it.
    @Test("a secret in an entry is in no name, sentence or description, and a passkey's key is nowhere")
    func secretsInEntries() throws {
        let passkey = try Self.passkey(label: "pat")
        let password = Field(kind: .password, label: "Password", value: "old secret")
        var form = ItemEditorForm(
            Item(vaultID: UUID(), title: "x", scopes: [], fields: [password, passkey], version: 1))
        form[.stored(0)]?.value = "my secret"
        form[.stored(1)]?.label = "mine"
        var now = form.opened
        now.fields[0].value = "their secret"
        now.fields[1].label = "theirs"
        let again = try #require(form.reopened(on: now, opening: 1))
        let entries = again.unappliedDisplays
        #expect(entries.count == 2)
        var said = [again.reopenedMessage ?? "", String(describing: again), String(reflecting: again)]
        var shown: [String] = []
        for entry in entries {
            said += [entry.name, entry.note ?? "", String(describing: entry), String(reflecting: entry)]
            said += (entry.yours?.details ?? []) + (entry.now?.details ?? [])
            said += [entry.yours, entry.now].map { $0?.text(revealed: false) ?? "" }
            shown += [entry.yours, entry.now].map { $0?.text(revealed: true) ?? "" } + entry.copies.map(\.text)
        }
        for change in again.changes { said += ["\(change)", String(reflecting: change), "\(change.part)"] }
        var dumped = ""
        dump(again, to: &dumped)
        dump(entries, to: &dumped)
        for entry in entries {
            #expect(!String(describing: entry).contains(entry.name) && !String(reflecting: entry).contains(entry.name))
            // Each on its own too: a debugger shows a value apart from what holds it.
            for copy in entry.copies {
                said += [String(describing: copy), String(reflecting: copy)]
                dump(copy, to: &dumped)
            }
        }
        for text in said + [dumped] { #expect(!text.contains("secret")) }
        #expect(shown.contains("my secret") && shown.contains("their secret"))
        let key = Data("the private key".utf8).base64EncodedString().prefix(12)
        for text in said + shown + [dumped] + again.typed.map(\.value) { #expect(!text.contains(key)) }
    }

    /// Threat: the one who looks over a shoulder at a screen the person revealed something on (F5.7), helped by A4 or
    /// A1, who decide when the item changes. A row is known by its place, so after another member moved the fields, the
    /// place of the shown PIN held the password, and what the item had in an entry was another secret under the same
    /// name. Nothing shown in one form is shown in the next.
    @Test("a secret shown before the item changed shows no other one after")
    func revealsDoNotCarryOver() throws {
        let fields = [FieldKind.pin, .password].map { Field(kind: $0, label: "", value: "\($0) secret") }
        var form = ItemEditorForm(Item(vaultID: UUID(), title: "x", scopes: [], fields: fields, version: 1))
        form[.stored(1)]?.value = "mine"
        let privacy = ScreenPrivacy()
        var rows = RevealedSecrets<EditorRow.ID>()
        var entries = RevealedSecrets<UnappliedDisplay.ID>()
        for row in form.rows { rows.reveal(row.id, under: privacy) }
        var now = form.opened
        for opening in 1...3 {
            now.fields.swapAt(0, 1)
            now.fields[0].value += "!"
            now.fields[1].value += "!"
            form = try #require(form.reopened(on: now, opening: opening))
            #expect(form.rows.count == 2 && form.unappliedDisplays.count == 1)
            for row in form.rows {
                #expect(!rows.isRevealed(row.id, under: privacy))
                rows.reveal(row.id, under: privacy)
            }
            for entry in form.unappliedDisplays {
                #expect(!entries.isRevealed(entry.id, under: privacy))
                entries.reveal(entry.id, under: privacy)
            }
        }
    }

    /// Threat: none is needed; A1 chooses the moment. The person changes a password in the editor while another device's
    /// and another edit of it here meet in a merge: by the time they save, two values wait for a choice. Put over the
    /// one shown, theirs would settle the matter and put the other where no screen shows it (review finding Z290). The
    /// entry has no button, and nothing pressed changes that; both values are there for the item's own screen.
    @Test("a password that came into conflict while it was edited is not settled by Use Mine")
    func useMineSettlesNothing() async throws {
        let f = try await Unseen.make()
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        try await f.a.session.restore(id: f.itemID)
        for session in [f.a.session, f.b.session] { try await session.sync() }
        let editor = ItemEditorModel(
            context: Self.context(f.a.session), item: try await f.a.session.item(id: f.itemID))
        editor.form?[.stored(0)]?.value = "typed"
        editor.form?.title = "Another title"
        for (session, value) in [(f.a.session, "from the phone"), (f.b.session, "from the Mac")] {
            var draft = try await session.item(id: f.itemID)
            draft.fields[0].value = value
            try await session.save(draft)
        }
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        let current = try await f.a.session.item(id: f.itemID)
        try #require(current.hasConflicts)

        #expect(await editor.save() == nil)
        let entry = try #require(editor.form?.unappliedDisplays.first)
        #expect(
            entry.actions.isEmpty && entry.note == ItemEditorForm.conflictKeepsOutCopy
                && entry.copies.map(\.text) == ["typed"])
        for action in UnappliedDisplay.Action.allCases { editor.apply(action, to: entry.id) }
        let saved = try #require(await editor.save(leavingOut: true))
        #expect(saved.title == "Another title" && saved.conflicts == current.conflicts)
        #expect(saved.fields == current.fields && saved.retainedValues == current.retainedValues)
    }

    /// Threat: A4's vault, where a take-out put another row in the place of the one the editor was opened on, under the
    /// same number (review finding Z285). The draft of the old one saved over it would replace, on every device, what
    /// the person never saw. The editor goes on from the row that is there: what it holds is kept, and the password
    /// both changed is asked about.
    @Test("an editor goes on from the row that took the old one's place, whatever its number, and keeps what it holds")
    func goesOnFromTheRowThatIsThere() async throws {
        let edits = try await TwoEdits.make()
        let editor = ItemEditorModel(context: Self.context(edits.f.a.session), item: edits.own)
        editor.form?.title = "Library card"
        editor.form?[.stored(0)]?.value = "typed"
        try await edits.f.store.replace(with: edits.other)
        #expect(await editor.save() == nil)
        #expect(try await edits.isUntouched())
        #expect(editor.form?.notes == TwoEdits.there && editor.form?.title == "Library card")
        #expect(editor.form?.unappliedDisplays.map(\.now?.revealed) == [TwoEdits.there])
        let saved = try #require(await editor.save(leavingOut: true))
        #expect(saved.title == "Library card" && saved.notes == TwoEdits.there)
        #expect(saved.fields[0].value == TwoEdits.there && saved.version == edits.other.version + 1)
    }
}
