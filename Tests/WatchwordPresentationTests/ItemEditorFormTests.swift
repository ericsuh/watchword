import Foundation
import Testing
import WatchwordKit
import WatchwordMatching
import WatchwordModel
import WatchwordPresentation
import WatchwordTestSupport

/// The editor writes each value back to the field it was read from, and changes nothing else (`ItemEditorForm`;
/// docs/04-test-plan.md, F1.2).
@Suite("Screen models: the item editor's form")
@MainActor
struct ItemEditorFormTests {
    nonisolated static let vaultID = UUID(uuid: (0xE0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1))

    /// Text with what an editor could mangle: empty, spaces at the ends, line breaks, commas, and one letter in its two
    /// spellings, which `==` on strings does not tell apart.
    nonisolated static let texts = [
        "", " ", "pat", "pat@example.org", " pat ", "a,b, c", "line one\nline two", "caf\u{E9}", "cafe\u{301}", "🔑",
    ]
    nonisolated static let hosts = [
        "example.com", "example.com", "www.example.com", "b\u{FC}cher.example", "192.0.2.1", "a b", "one,two", "",
    ]

    /// An item of any shape: any fields, in any order, several of a kind or none, with and without sections, sync
    /// metadata, conflicts and history.
    nonisolated static func item(using generator: inout SeededGenerator) -> Item {
        func text() -> String { texts.randomElement(using: &generator) ?? "" }
        func field() -> Field {
            Field(
                id: uuid(using: &generator), kind: FieldKind.allCases.randomElement(using: &generator) ?? .text,
                label: text(), value: text(), meta: Bool.random(using: &generator) ? ["section": text()] : [:])
        }
        func fields() -> [Field] { (0..<Int.random(in: 0...7, using: &generator)).map { _ in field() } }
        let device = uuid(using: &generator)
        let stamp = GroupStamp(revision: Revision(version: 3, device: device), seen: VersionVector([device: 2]))
        let shown = fields()
        var item = Item(
            id: uuid(using: &generator), vaultID: vaultID, title: text(),
            scopes: (0..<Int.random(in: 0...4, using: &generator)).map { _ in
                ServiceScope(
                    host: hosts.randomElement(using: &generator) ?? "", includeSubdomains: .random(using: &generator),
                    excludedHosts: Bool.random(using: &generator) ? ["login.example.com"] : [])
            }, fields: shown, tags: Bool.random(using: &generator) ? [text()] : [], notes: text(), version: 4)
        item.archived = .random(using: &generator)
        item.excludedFromSuggestions = .random(using: &generator)
        if Bool.random(using: &generator) {
            item.clock = VersionVector([device: 3])
            item.history = [
                ItemHistoryEntry(replacedAt: Date(timeIntervalSince1970: 1), version: 1, fields: fields())
            ]
            item.revisions = [.title: stamp]
            item.conflicts = [.title: [ConflictingValue(stamp: stamp, value: .title(text()))]]
            for field in shown.prefix(2) {
                item.revisions[.field(field.id)] = stamp
                var other = field
                other.value = "concurrent"
                item.conflicts[.field(field.id)] = [ConflictingValue(stamp: stamp, value: .field(other))]
            }
        }
        return item
    }

    nonisolated static func uuid(using generator: inout SeededGenerator) -> UUID {
        let (high, low) = (generator.next(), generator.next())
        func byte(_ word: UInt64, _ index: UInt64) -> UInt8 { UInt8(truncatingIfNeeded: word >> (index * 8)) }
        return UUID(
            uuid: (
                byte(high, 0), byte(high, 1), byte(high, 2), byte(high, 3), byte(high, 4), byte(high, 5),
                byte(high, 6), byte(high, 7), byte(low, 0), byte(low, 1), byte(low, 2), byte(low, 3), byte(low, 4),
                byte(low, 5), byte(low, 6), byte(low, 7)
            ))
    }

    static let runs = TestEnvironment.iterations(standard: 500, long: 20_000)

    @Test("an item opened and saved with nothing changed is the same item, whatever it holds")
    func unchanged() {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED17))
        var (emailsShown, conflicted, severalScopes) = (0, 0, 0)
        for _ in 0..<Self.runs {
            let item = Self.item(using: &generator)
            // `Item`'s equality is of bytes, sync metadata included.
            #expect(ItemEditorForm(item).item == item)
            if item.field(.username) == nil, item.field(.email) != nil { emailsShown += 1 }
            if !item.conflicts.isEmpty { conflicted += 1 }
            if item.scopes.count > 1 { severalScopes += 1 }
        }
        #expect(emailsShown > 0 && conflicted > 0 && severalScopes > 0, "the shapes this is about were drawn")
    }

    @Test("changing one shown value changes that field and nothing else")
    func oneChange() {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED18))
        for _ in 0..<Self.runs {
            let item = Self.item(using: &generator)

            for (kinds, change) in [
                ([FieldKind.username, .email], { $0.login = "changed" }),
                ([FieldKind.password], { $0.password = "changed" }),
            ] as [([FieldKind], (inout ItemEditorForm) -> Void)] {
                var form = ItemEditorForm(item)
                change(&form)
                let saved = form.item
                var expected = item
                // The kinds in order, an empty field standing back for one that says something.
                let places = kinds.flatMap { kind in item.fields.indices.filter { item.fields[$0].kind == kind } }
                let shown = kinds.count > 1 ? places.first { !item.fields[$0].value.isEmpty } : nil
                if let index = shown ?? places.first {
                    expected.fields[index].value = "changed"
                } else {
                    // None to show: one new field, at the end, of the kind the editor's own field stands for.
                    #expect(saved.fields.count == item.fields.count + 1)
                    guard let added = saved.fields.last else { continue }
                    #expect(added.kind == kinds[0] && added.value == "changed" && added.meta.isEmpty)
                    expected.fields.append(added)
                }
                #expect(saved == expected)
            }

            var titled = ItemEditorForm(item)
            titled.title = "changed"
            var expected = item
            expected.title = "changed"
            #expect(titled.item == expected)

            var noted = ItemEditorForm(item)
            noted.notes = "changed"
            expected = item
            expected.notes = "changed"
            #expect(noted.item == expected)

            var hidden = ItemEditorForm(item)
            hidden.excludedFromSuggestions.toggle()
            expected = item
            expected.excludedFromSuggestions.toggle()
            #expect(hidden.item == expected)

            var moved = ItemEditorForm(item)
            moved.websites = "changed.example"
            expected = item
            expected.scopes = ItemEditorModel.scopes(from: "changed.example", keeping: item.scopes)
            #expect(moved.item == expected)
        }
    }

    @Test("a value cleared in the editor is empty in its field; one left empty where there was no field adds none")
    func emptyValues() {
        let email = Field(kind: .email, label: "Email", value: "pat@example.org")
        let item = Item(vaultID: Self.vaultID, title: "Library", scopes: [], fields: [email])
        var form = ItemEditorForm(item)
        #expect(form.login == "pat@example.org" && form.password.isEmpty)
        form.login = ""
        #expect(form.item.fields.map(\.value) == [""] && form.item.fields.map(\.id) == [email.id])
    }

    @Test("an empty user name does not hide the email, which is written back to the email")
    func emptyUsername() {
        let username = Field(kind: .username, label: "Username", value: "")
        let email = Field(kind: .email, label: "Email", value: "pat@example.org")
        var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: [], fields: [username, email]))
        #expect(form.login == "pat@example.org")
        form.login = "sam@example.org"
        #expect(form.item.fields.map(\.value) == ["", "sam@example.org"])
        form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: [], fields: [username]))
        form.login = "pat"
        #expect(form.item.fields.map(\.id) == [username.id] && form.item.fields.map(\.value) == ["pat"])
    }

    /// Adding a website must not narrow the ones already there: an item can hold a host twice, with different reach.
    @Test("a website added beside a host held twice leaves both of its scopes as they were")
    func hostHeldTwice() {
        let held = [
            ServiceScope(host: "example.com", includeSubdomains: false),
            ServiceScope(host: "example.com", includeSubdomains: true, excludedHosts: ["login.example.com"]),
        ]
        var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: held, fields: []))
        #expect(form.websites == "example.com, example.com")
        form.websites += ", other.example"
        #expect(form.item.scopes == held + [ScopePolicy.newScope(forHost: "other.example")])
        form.websites = "other.example"
        #expect(form.item.scopes == [ScopePolicy.newScope(forHost: "other.example")], "a host taken out goes whole")
    }

    /// Taking out one of two equal names is a choice too, and must not leave the wider of the two scopes.
    @Test("a host shown twice and left once keeps the one of its scopes that matches least")
    func hostTakenOutOnce() {
        let exact = ServiceScope(host: "example.com", includeSubdomains: false)
        let wide = ServiceScope(host: "example.com", includeSubdomains: true)
        let excluding = ServiceScope(host: "example.com", includeSubdomains: true, excludedHosts: ["login.example.com"])
        let other = ServiceScope(host: "other.example", includeSubdomains: false)
        let cases: [([ServiceScope], String, [ServiceScope])] = [
            ([exact, wide], "example.com", [exact]),
            ([wide, exact], "example.com", [exact]),
            ([wide, excluding], "Example.com.", [excluding]),
            ([wide, other, exact, excluding], "other.example, example.com, example.com", [other, exact, excluding]),
            ([excluding, wide, exact], "example.com, example.com", [excluding, exact]),
            ([exact, wide], "example.com, example.com, example.com", [exact, wide]),
        ]
        for (held, text, kept) in cases {
            var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: held, fields: []))
            #expect(form.item.scopes == held)
            form.websites = text
            #expect(form.item.scopes == kept)
        }
        #expect(ItemEditorModel.scopes(from: "new.example, new.example", keeping: []).count == 1)
    }

    /// The gap this closes: the email was written again as a new user name, on every save.
    @Test("an email shown as the login is saved as the email, through the vault")
    func emailStaysAnEmail() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let personal = try #require(await vault.session.personalVaultID)
        let stored = try await vault.session.save(
            Item(
                vaultID: personal, title: "Library", scopes: [ServiceScope(host: "citylibrary.org")],
                fields: [
                    Field(kind: .email, label: "Email", value: "pat@example.org"),
                    Field(kind: .password, label: "Password", value: "old password"),
                    Field(kind: .totp, label: "One-time code", value: "JBSWY3DPEHPK3PXP"),
                ]))
        let editor = ItemEditorModel(context: ContextProbe().context(vault.session))
        let untouched = try #require(await editor.save(ItemEditorForm(stored).item))
        #expect(untouched.fields == stored.fields && untouched.scopes == stored.scopes)

        var form = ItemEditorForm(untouched)
        form.login = "sam@example.org"
        let edited = try #require(await editor.save(form.item))
        #expect(edited.fields.map(\.kind) == [.email, .password, .totp])
        #expect(edited.fields.map(\.id) == stored.fields.map(\.id))
        #expect(edited.fields.map(\.value) == ["sam@example.org", "old password", "JBSWY3DPEHPK3PXP"])
        #expect(edited.history.first?.fields == stored.fields)
    }
}
