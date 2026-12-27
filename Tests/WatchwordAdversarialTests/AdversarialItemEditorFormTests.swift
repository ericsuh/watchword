import Foundation
import Testing
import WatchwordAutoFill
import WatchwordInterchange
import WatchwordKit
import WatchwordMatching
import WatchwordModel
import WatchwordPresentation
import WatchwordTestSupport

// The full item editor and the screens that show its fields (docs/02-architecture.md §15; PRD F1.2, F5.6, F7.7).
extension AdversarialAccountScreenTests {
    static func passkey(label: String) throws -> Field {
        try Field.passkey(
            PasskeyCredential(
                credentialID: Data(repeating: 7, count: 16), relyingPartyID: "example.com", userHandle: Data([1]),
                userName: label, privateKeyPKCS8: Data("the private key".utf8),
                createdAt: Date(timeIntervalSince1970: 1_700_000_000)))
    }

    /// Threat: anyone who sees the screen or a log of it (outside §2's list), and A4, whose shared item is made so that
    /// the person sends its key on. The item's screen showed and copied a passkey's whole value, private key and all,
    /// as it does a password, and so did the choice between two (review finding Z291). No screen has it now, and what
    /// is typed at its row changes nothing and is given back nowhere.
    @Test("a passkey's key is in nothing a screen shows, copies, describes or gives back")
    func passkeyOnNoScreen() throws {
        let (one, two) = (try Self.passkey(label: "pat"), try Self.passkey(label: "sam"))
        var other = two
        other.id = one.id
        var item = Item(vaultID: UUID(), title: "x", scopes: [], fields: [one], version: 3)
        let stamp = GroupStamp(revision: Revision(version: 2, device: UUID()), seen: VersionVector([:]))
        var form = ItemEditorForm(item)
        form[.stored(0)]?.value = "typed"
        form[.stored(0)]?.label = "Renamed"
        #expect(form.item?.fields[0].value == one.value && form.item?.fields[0].label == "Renamed")
        #expect(form.typed.map(\.value) == ["Renamed"])

        item.conflicts = [.field(one.id): [ConflictingValue(stamp: stamp, value: .field(other))]]
        let display = FieldDisplay(one)
        #expect(display.copied == nil && !display.isSecret)
        var shown = [String(describing: display), String(reflecting: display), String(describing: form)]
        dump(display, to: &shown[0])
        dump(form, to: &shown[1])
        if case .passkey(let passkey) = display.content { shown += [passkey.text] + passkey.lines.map(\.value) }
        for row in form.rows { shown += [row.value, row.label, row.name, row.question] }
        let conflicts = ConflictDisplay.all(in: item)
        #expect(conflicts.count == 1 && conflicts[0].choices.count == 2)
        for choice in conflicts.flatMap(\.choices) {
            shown += [choice.text(revealed: true), choice.text(revealed: false)] + choice.details
            #expect(choice.text(revealed: true).contains(choice.id == 0 ? "pat" : "sam"))
        }
        // And what a file's item would add to one of the person's (F8.2).
        let review = MergeReview(
            existingID: UUID(),
            additions: DuplicateDetector.additions(
                of: Item(vaultID: UUID(), title: "x", scopes: [], fields: [one]),
                to: Item(vaultID: UUID(), title: "x", scopes: [], fields: [])),
            sites: SavedSites(stored: [], ownVaults: []).prepared())
        #expect(review.signInFields.count == 1 && review.signInFields.allSatisfy { !$0.isSecret })
        shown += (review.signInFields + review.otherFieldValues).map(\.value)
        let key = Data("the private key".utf8).base64EncodedString().prefix(12)
        #expect(one.value.contains(key), "the test looks for what the value holds")
        for text in shown { #expect(!text.contains(key) && !text.contains(one.value)) }
    }

    /// Threat: A1, a site or a message whose "setup key" the person pastes, and whoever reads the screen or a log after
    /// them. The text can be a link to something else, a key inside a link that is refused, or longer than any key. It
    /// is refused beside the row by a fixed sentence, stops the save, and is quoted by nothing.
    @Test(
        "a one-time code's text that is refused is never quoted, and is never stored as it was typed",
        arguments: [
            "otpauth://hotp/Mail?secret=JBSWY3DPEHPK3PXP&counter=1", "otpauth://totp/Mail?secret=JBSWY3DPEHPK3PX!",
            "otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ",
            "otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP&algorithm=JBSWY3DPEHPK3PXP",
            "otpauth://JBSWY3DPEHPK3PXP/Mail", "https://evil.example/?secret=JBSWY3DPEHPK3PXP",
            "JBSWY3DPEHPK3PXP\u{202E}", "JBSWY3DPEHPK3PXP1", "\u{FF2A}BSWY3DPEHPK3PXP",
            "JBSWY3DPEHPK3PXP" + String(repeating: "A", count: 100_000),
        ])
    func hostileSetupKey(text: String) async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let personal = try #require(await vault.session.personalVaultID)
        let editor = ItemEditorModel(
            context: Self.context(vault.session), item: Item(vaultID: personal, title: "Mail", scopes: [], fields: []))
        let rowAdded = editor.form?.add(.totp)
        let row = try #require(rowAdded)
        editor.form?[row]?.value = text
        #expect(await editor.save() == nil)
        #expect(try await vault.session.items().items.isEmpty)
        let refusal = try #require(editor.form?[row]?.refusal)
        for said in [refusal.message, String(describing: refusal), editor.errorMessage ?? "", "\(editor.form as Any)"] {
            #expect(!said.contains("JBSWY3DP") && said.utf8.count < 400)
        }
    }

    /// Threat: A4, a member of a shared vault, or A7, a file, that names a field or gives a question or a tag with line
    /// breaks and marks that turn the text round, so that a row reads as another one, or as the app's own words beside
    /// a button. A screen shows a name as one line without them; what is stored stays as it is when nothing is changed.
    @Test("a name with line breaks and bidi marks is one plain line on a screen, and is stored as it was")
    func hostileNames() {
        let hostile = "PIN\u{202E}\n\u{2066}Remove\u{2028}\u{200F}this\r\n"
        let field = Field(kind: .securityQuestion, label: hostile, value: "a\nb", meta: ["question": hostile])
        let item = Item(vaultID: UUID(), title: "x", scopes: [], fields: [field], tags: [hostile], version: 1)
        let form = ItemEditorForm(item)
        let display = FieldDisplay(field)
        let names = [display.name, display.question ?? "", form.rows[0].name, FieldWording.line(hostile)]
        for name in names {
            #expect(name.hasPrefix("PIN") && name.contains("Remove"))
            let marks = name.unicodeScalars.filter {
                $0.properties.isBidiControl || CharacterSet.newlines.contains($0)
            }
            #expect(marks.isEmpty)
        }
        #expect(form.rows[0].isMultiline && form.item == item)
        // One whose name is nothing else is named by its kind.
        #expect(FieldDisplay(Field(kind: .pin, label: "\u{202E}\n", value: "0")).name == FieldWording.name(.pin))
    }

    /// An item of A4's with `count` recovery codes, as many marks on the first, and as many values in conflict.
    static func longLists(_ count: Int) -> Item {
        let codes = Field(
            kind: .recoveryCodes, label: "Codes", value: String(repeating: "a\n", count: count),
            meta: ["used": Array(repeating: "0", count: count).joined(separator: ",")])
        var item = Item(
            vaultID: UUID(), title: "x", scopes: [],
            fields: [codes] + (0..<count).map { _ in Field(kind: .password, label: "", value: "p") },
            tags: Set((0..<count).map { "tag \($0)" }), version: 1)
        func conflicting(_ value: Field, _ version: Int) -> ConflictingValue {
            ConflictingValue(
                stamp: GroupStamp(
                    revision: Revision(version: UInt64(version), device: item.id), seen: VersionVector([:])),
                value: .field(value))
        }
        item.conflicts[.field(codes.id)] = (1...count).map { version in
            var other = codes
            other.value = "a"
            other.meta = ["used": "0", "section": "\(version)"]
            return conflicting(other, version)
        }
        for field in item.fields.dropFirst() {
            var other = field
            other.value = "q"
            item.conflicts[.field(field.id)] = [conflicting(other, 1)]
        }
        return item
    }

    /// `item` with a login for example.com, and every value written at the same time the one it shows: all of them have
    /// to be looked at to say that it is not in conflict.
    static func agreeing(_ item: Item) -> Item {
        var item = item
        item.scopes = [ServiceScope(host: "example.com")]
        item.fields.insert(Field(kind: .username, label: "", value: "pat"), at: 0)
        for field in item.fields {
            item.conflicts[.field(field.id)] = item.conflicts[.field(field.id)]?.map {
                ConflictingValue(stamp: $0.stamp, value: .field(field))
            }
        }
        return item
    }

    /// Threat: A4. A member of a shared vault makes an item whose lists are as long as an item's size allows (1 MiB):
    /// recovery codes and as many marks, tags, fields, and values in conflict. The marks were read against the whole
    /// list again for each of them, by a plaintext export, on the session's actor, where `lock()` waited behind it with
    /// the keys resident, and by the item's screen at every drawing; the editor compared every tag with every other and
    /// looked for each row among them all; whether an item is in conflict, which the list of items asks of each, and a
    /// site's report looked for every field among them all (review finding Z295). An item twice as long costs twice as
    /// much, counted.
    @Test("a list another member made long costs in proportion to its length, shown, edited and exported")
    func longListsAreRead() async throws {
        let (item, longer) = (Self.longLists(200), Self.longLists(400))
        func costs(_ what: String, _ work: (Item) async -> Void) async {
            let count = await ListMeter.counting { await work(item) }.count
            let doubled = await ListMeter.counting { await work(longer) }.count
            #expect(count >= 100 && doubled < count * 3, "\(what): \(count), then \(doubled)")
        }
        await costs("codes and marks") { _ = FieldDisplay($0.fields[0]) }
        await costs("values in conflict") { _ = ConflictDisplay.all(in: $0) }
        await costs("whether it is in conflict") { #expect(!Self.agreeing($0).hasConflicts) }
        await costs("a site's report") {
            let harness = AutoFillHarness(items: [Self.agreeing($0)])
            let report = await harness.model.handle(.unusedPassword(domain: "example.com", userName: "pat"))
            #expect((try? report.value)?.changes.count == 1)
        }
        await costs("Apple's CSV") { _ = PasswordCSV.exportApplePasswords([$0]) }
        await costs("Credential Exchange") {
            _ = CredentialExchange.exportDocument(
                [$0],
                options: CredentialExchange.ExportOptions(
                    exporterRelyingPartyID: "watchword.example", accountID: UUID(), timestamp: Date()))
        }
        await costs("1PUX") {
            _ = try? OnePUX.exportArchive(
                [$0],
                options: OnePUX.ExportOptions(accountID: UUID(), vaultName: "x", vaultID: UUID(), createdAt: Date()))
        }
        await costs("what the editor's rows ask") {
            let form = ItemEditorForm($0)
            for row in form.rows {
                _ = (
                    form[row.id], form.ordinal(of: row.id), form.mayMove(row.id, by: 1), form.autoFillNote(for: row.id)
                )
                _ = row.id == form.loginRow
            }
        }
        await costs("what the editor saves and gives back") {
            var form = ItemEditorForm($0)
            form.removeTag("tag 1")
            form.newTag = "one more"
            #expect(form.edits?.addedTags == ["one more"] && form.typed.count == 1)
        }
    }

    /// Threat: none is needed; A1 chooses the moment. The person deletes an item on one device while an editor with an
    /// older draft of it stands open on another. Saved, the draft made the item again, under its old ID, with the
    /// password the person had deleted (review finding Z289): a deletion the other device had synced was undone for
    /// every device by a screen that said nothing. The save is refused, and the editor says why and gives back what
    /// was typed.
    @Test("an item deleted on another device is not made again by an editor left open on this one")
    func deletedItemStaysDeleted() async throws {
        let f = try await Unseen.make()
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        try await f.a.session.restore(id: f.itemID)
        for session in [f.a.session, f.b.session] { try await session.sync() }
        let editor = ItemEditorModel(
            context: Self.context(f.a.session), item: try await f.a.session.item(id: f.itemID))
        editor.form?.title = "edited here"
        try await f.b.session.trash(id: f.itemID)
        try await f.b.session.deletePermanently(id: f.itemID)
        for session in [f.b.session, f.a.session] { try await session.sync() }
        await #expect(throws: VaultError.itemNotFound(f.itemID)) { try await f.a.session.item(id: f.itemID) }

        #expect(await editor.save() == nil)
        #expect(editor.ending == .gone && editor.form?.typed.map(\.value) == ["edited here"])
        for session in [f.a.session, f.b.session] { try await session.sync() }
        for session in [f.a.session, f.b.session] {
            await #expect(throws: VaultError.itemNotFound(f.itemID)) { try await session.item(id: f.itemID) }
        }
    }

    /// Threat: none is needed; A1 chooses the moment. Two devices change one password at the same time. The editor
    /// showed one of the two and said nothing; changing it, or only the row's name, settled the matter for the value
    /// on screen and put the other where no screen shows it (review finding Z290). The editor leaves such a field as it
    /// is and says so; the choice is on the item's screen, and after it the field is edited like any other.
    @Test("a password changed on two devices is never settled by the editor, whatever else is saved there")
    func conflictIsNotBuried() async throws {
        let f = try await Unseen.make()
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        try await f.a.session.restore(id: f.itemID)
        for session in [f.a.session, f.b.session] { try await session.sync() }
        for (session, value) in [(f.a.session, "from the phone"), (f.b.session, "from the Mac")] {
            var draft = try await session.item(id: f.itemID)
            draft.fields[0].value = value
            try await session.save(draft)
        }
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        let opened = try await f.a.session.item(id: f.itemID)
        let group = ItemGroup.field(opened.fields[0].id)
        try #require(opened.conflicts[group] != nil)

        let editor = ItemEditorModel(context: Self.context(f.a.session), item: opened)
        let row = EditorRow.ID.stored(0)
        #expect(editor.form?[row]?.isInConflict == true)
        editor.form?[row]?.value = "typed over it"
        editor.form?[row]?.label = "renamed"
        editor.form?.remove(row)
        editor.form?.title = "Another title"
        let saved = try #require(await editor.save())
        #expect(saved.title == "Another title" && saved.conflicts == opened.conflicts)
        #expect(saved.fields == opened.fields && saved.retainedValues == opened.retainedValues)

        try await f.a.session.resolveConflict(
            itemID: saved.id, group: group, choosing: .field(saved.fields[0]), expecting: ShownItemVersion(saved))
        let settled = ItemEditorModel(
            context: Self.context(f.a.session), item: try await f.a.session.item(id: f.itemID))
        settled.form?[row]?.value = "typed after"
        #expect(try #require(await settled.save()).fields[0].value == "typed after")
    }
}
