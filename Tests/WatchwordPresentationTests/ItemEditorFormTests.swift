import Foundation
import Testing
import WatchwordKit
import WatchwordMatching
import WatchwordModel
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The editor writes what the person changed to the place it was read from, and changes nothing else (`ItemEditorForm`;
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
    /// metadata, conflicts and history. Some of what only a hostile or an older writer leaves is in it too: a field ID
    /// held twice, a one-time code that makes none, marks past the end of a list of codes.
    nonisolated static func item(using generator: inout SeededGenerator) -> Item {
        func text() -> String { texts.randomElement(using: &generator) ?? "" }
        func field() -> Field {
            Field(
                id: uuid(using: &generator), kind: FieldKind.allCases.randomElement(using: &generator) ?? .text,
                label: text(), value: text(),
                meta: Bool.random(using: &generator)
                    ? ["section": text(), "used": "1,0,9", "question": text(), "autofill.lastReport": "5"] : [:])
        }
        func fields() -> [Field] { (0..<Int.random(in: 0...7, using: &generator)).map { _ in field() } }
        let device = uuid(using: &generator)
        let stamp = GroupStamp(revision: Revision(version: 3, device: device), seen: VersionVector([device: 2]))
        var shown = fields()
        if shown.count > 1, Bool.random(using: &generator) { shown[0].id = shown[1].id }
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
    func unchanged() throws {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED17))
        var (repeated, conflicted, severalScopes) = (0, 0, 0)
        for _ in 0..<Self.runs {
            let item = Self.item(using: &generator)
            let form = ItemEditorForm(item)
            // `Item`'s equality is of bytes, sync metadata included.
            #expect(form.item == item)
            #expect(try #require(form.edits).isEmpty && form.typed.isEmpty)
            #expect(item.groupsInConflict == Set(ItemMerge.conflicts(of: item).keys), "one answer everywhere")
            if Set(item.fields.map(\.id)).count < item.fields.count { repeated += 1 }
            if form.rows.contains { $0.isInConflict } { conflicted += 1 }
            if item.scopes.count > 1 { severalScopes += 1 }
        }
        #expect(repeated > 0 && conflicted > 0 && severalScopes > 0, "the shapes this is about were drawn")
    }

    /// What a person does to the rows, against the same done to the fields one by one, by hand: values, names and
    /// questions typed, fields taken out, added and moved, in any order. What is typed is read back, in its own field,
    /// and no other field changes; one in conflict, and a passkey's value, are not changed at all.
    @Test("whatever is typed, removed, added and moved, each field is what was made of it, and no other changes")
    func anyEdits() throws {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED18))
        let key = "JBSW Y3DP-EHPK 3PXP jbsw y3dp"
        let uri = try OTPParameters.canonicalURI(from: key)
        var (locked, moved) = (0, 0)
        for _ in 0..<Self.runs {
            let item = Self.item(using: &generator)
            var form = ItemEditorForm(item)
            var expected = item.fields.isEmpty ? [] : zip(form.rows.map(\.id), item.fields).map { ($0, $1) }
            for row in form.rows where row.isNew { form.remove(row.id) }
            #expect(form.rows.count == expected.count)
            for _ in 0..<Int.random(in: 1...6, using: &generator) {
                let text = Self.texts.filter { !$0.isEmpty }.randomElement(using: &generator) ?? "x"
                guard let index = expected.indices.randomElement(using: &generator),
                    Int.random(in: 0..<5, using: &generator) > 0
                else {
                    let kind = ItemEditorForm.addableKinds.randomElement(using: &generator) ?? .text
                    let idAdded = form.add(kind)
                    let id = try #require(idAdded)
                    guard case .added(let field, _) = id else { continue }
                    form[id]?.label = text
                    form[id]?.value = kind == .totp ? key : text
                    form[id]?.question = text
                    expected.append(
                        (
                            id,
                            Field(
                                id: field, kind: kind, label: text, value: kind == .totp ? uri : text,
                                meta: kind == .securityQuestion ? ["question": text] : [:])
                        ))
                    continue
                }
                let (id, field) = expected[index]
                let isLocked = try #require(form[id]).isInConflict
                if isLocked { locked += 1 }
                switch Int.random(in: 0..<5, using: &generator) {
                case 0:
                    form[id]?.label = text
                    if !isLocked { expected[index].1.label = text }
                case 1:
                    form[id]?.value = field.kind == .totp ? key : text
                    guard !isLocked, field.kind != .passkey else { break }
                    if field.kind == .recoveryCodes, case .stored(let place, _) = id {
                        // The marks are those of the list that was opened, whatever was typed on the way.
                        let opened = item.fields[place]
                        expected[index].1.value = opened.value
                        expected[index].1.meta = opened.meta
                        if !sameText(text, opened.value) { expected[index].1.replaceRecoveryCodes(with: text) }
                    } else {
                        expected[index].1.value = field.kind == .totp ? uri : text
                    }
                case 2:
                    form[id]?.question = text
                    if !isLocked, field.kind == .securityQuestion { expected[index].1.meta["question"] = text }
                case 3:
                    form.remove(id)
                    if !isLocked { expected.remove(at: index) }
                default:
                    let step = Bool.random(using: &generator) ? 1 : -1
                    #expect(form.mayMove(id, by: step) == expected.indices.contains(index + step))
                    form.move(id, by: step)
                    guard expected.indices.contains(index + step) else { break }
                    expected.swapAt(index, index + step)
                    moved += 1
                }
            }
            var whole = item
            whole.fields = expected.map(\.1)
            #expect(form.item == whole)
            // And as data: what was changed, on the item it was changed on, is the item to save.
            #expect(try #require(form.edits).applied(to: item) == whole)
        }
        #expect(locked > 0 && moved > 0, "the shapes this is about were drawn")
    }

    @Test("changing the title, the notes, the AutoFill switch or the websites changes that and nothing else")
    func oneChange() {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED19))
        for _ in 0..<Self.runs {
            let item = Self.item(using: &generator)
            var titled = ItemEditorForm(item)
            titled.title = "changed"
            var expected = item
            // One written at the same time elsewhere is shown and left alone, here as in every part of the item.
            if !titled.isInConflict(.title) { expected.title = "changed" }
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

    @Test("parts written at the same time elsewhere are shown and not changed: title, websites, tags, switch, field")
    func conflicts() throws {
        let device = UUID()
        let stamp = GroupStamp(revision: Revision(version: 3, device: device), seen: VersionVector([device: 2]))
        let field = Field(kind: .password, label: "Password", value: "shown")
        var item = Item(
            vaultID: Self.vaultID, title: "Library", scopes: [ServiceScope(host: "example.com")], fields: [field],
            tags: ["home"], version: 4)
        var other = field
        other.meta["autofill.reportedUnused"] = "1"
        let values: [ItemGroup: ItemGroupValue] = [
            .title: .title("Bookshop"), .scopes: .scopes([]), .tags: .tags(["work"]),
            .excludedFromSuggestions: .excludedFromSuggestions(true), .field(field.id): .field(other),
        ]
        item.conflicts = values.mapValues { [ConflictingValue(stamp: stamp, value: $0)] }
        var form = ItemEditorForm(item)
        #expect(values.keys.allSatisfy(form.isInConflict))
        form.title = "changed"
        form.websites = "changed.example"
        form.excludedFromSuggestions = true
        form.newTag = "changed"
        form.addTag()
        form.removeTag("home")
        let row = try #require(form.rows.first)
        #expect(row.isInConflict && !row.mayEditValue && row.copied == nil)
        form[row.id]?.value = "changed"
        form[row.id]?.label = "changed"
        form.remove(row.id)
        #expect(form.rows.count == 1 && form.newTag.isEmpty)
        #expect(form.item == item)

        // A code that makes none is not said to be typed again where nothing can be typed.
        let code = Field(kind: .totp, label: "Code", value: "broken")
        var coded = Item(vaultID: Self.vaultID, title: "Library", scopes: [], fields: [code], version: 4)
        #expect(ItemEditorForm(coded).rows.first?.isUnusable == true)
        coded.conflicts = [.field(code.id): [ConflictingValue(stamp: stamp, value: .field(field))]]
        #expect(ItemEditorForm(coded).rows.first?.isUnusable == false)

        // The same value written twice is no conflict.
        item.conflicts = [.title: [ConflictingValue(stamp: stamp, value: .title("Library"))]]
        #expect(!ItemEditorForm(item).isInConflict(.title))
    }

    @Test("a new item starts with rows for a user name and a password, which add nothing while they are empty")
    func newItem() throws {
        var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: [], fields: []))
        #expect(form.rows.map(\.kind) == [.username, .password] && form.isNewItem && form.needsTitle)
        form.title = "Library"
        #expect(form.item?.fields == [] && !form.needsTitle)
        let password = form.rows[1].id
        form[password]?.value = "secret"
        #expect(form.item?.fields.map(\.kind) == [.password] && form.item?.fields.map(\.label) == ["Password"])
        // An item that has fields shows those, and no others.
        let stored = try #require(form.item)
        #expect(ItemEditorForm(stored).rows.map(\.kind) == [.password])
        // One that came without a title can be saved without; one whose title was cleared cannot.
        var untitled = stored
        untitled.title = ""
        untitled.version = 1
        #expect(!ItemEditorForm(untitled).needsTitle)
        untitled.title = "Library"
        var cleared = ItemEditorForm(untitled)
        cleared.title = ""
        #expect(cleared.needsTitle)
    }

    @Test("emptying a value leaves its field; a new row that says something and holds nothing is refused, not dropped")
    func emptyValues() throws {
        let fields = FieldKind.allCases.filter { $0 != .passkey }.map { Field(kind: $0, label: "x", value: "y") }
        let item = Item(vaultID: Self.vaultID, title: "Library", scopes: [], fields: fields, version: 1)
        var form = ItemEditorForm(item)
        for row in form.rows { form[row.id]?.value = "" }
        #expect(form.item?.fields.map(\.id) == fields.map(\.id))
        #expect(form.item?.fields.allSatisfy { $0.value.isEmpty } == true)

        form = ItemEditorForm(item)
        let rowAdded = form.add(.securityQuestion)
        let row = try #require(rowAdded)
        #expect(form.item == item && form[row]?.refusal == nil)
        form[row]?.question = "First pet?"
        #expect(form[row]?.refusal == .noValue && form.isRefused && form.item == nil && form.edits == nil)
        form[row]?.question = ""
        form[row]?.label = "Pet"
        #expect(form[row]?.refusal == .noValue && form.item == nil)
        form[row]?.label = ""
        #expect(form.item == item)
        form[row]?.value = "Rex"
        #expect(form.item?.fields.last?.value == "Rex")
        // A passkey is made by a site.
        #expect(form.add(.passkey) == nil)
    }

    @Test("a one-time code is stored as the link its key stands for; anything else is refused, and says nothing of it")
    func oneTimeCodes() throws {
        let row = EditorRow.ID.stored(0)
        let unusable = Field(kind: .totp, label: "Code", value: "not a key")
        let item = Item(vaultID: Self.vaultID, title: "Library", scopes: [], fields: [unusable], version: 1)
        var form = ItemEditorForm(item)
        // Kept until it is changed.
        #expect(form[row]?.isUnusable == true && form.item == item)
        form[row]?.value = " jbsw y3dp ehpk 3pxp "
        #expect(form[row]?.isUnusable == false)
        let stored = try #require(form.item?.fields.first)
        #expect(try stored.otpParameters().secret == Base32.decode("JBSWY3DPEHPK3PXP"))
        #expect(stored.value.hasPrefix("otpauth://totp/") && stored.value.contains("period=30"))

        let refused: [(String, EditorRefusal)] = [
            ("hunter2!", .notAKey), (" - ", .notAKey), ("https://example.com", .notAKey),
            ("otpauth://totp/x", .notAKey), ("GEZDGNBV", .keyTooShort),
            ("otpauth://totp/x?secret=GEZDGNBV", .keyTooShort),
            (String(repeating: "A", count: 5000), .keyTooLong), (String(repeating: "A", count: 400), .keyTooLong),
            ("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1", .counterBased),
            ("otpauth://steam/x?secret=JBSWY3DPEHPK3PXP", .unsupportedCode),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12", .unsupportedCode),
        ]
        for (text, refusal) in refused {
            form[row]?.value = text
            #expect(form[row]?.refusal == refusal, "\(text.prefix(40))")
            #expect(form.item == nil)
            #expect(!refusal.message.contains(text) && !refusal.message.isEmpty)
        }
        form[row]?.value = unusable.value
        #expect(form.item == item)
    }

    @Test("a mark goes with its code wherever the list is edited, and never lands on another")
    func recoveryCodeMarks() {
        func edited(_ codes: String, used: [Int], to list: String) -> Set<Int> {
            var field = Field(kind: .recoveryCodes, label: "Codes", value: codes)
            for index in used { field.markRecoveryCode(at: index, used: true) }
            var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "x", scopes: [], fields: [field], version: 1))
            form[.stored(0)]?.value = list
            #expect(form.item?.fields[0].value == list)
            return form.item?.fields[0].usedRecoveryCodeIndices ?? []
        }
        #expect(edited("a\nb\nc", used: [1], to: "new\na\n\nb\nc") == [2], "one put in before it")
        #expect(edited("a\nb\nc", used: [1], to: "b\nc") == [0])
        #expect(edited("a\nb\nc", used: [1], to: "a\nc") == [], "taken out, with its mark")
        #expect(edited("a\nb\nc", used: [0, 2], to: "c\nb\na") == [0, 2])
        #expect(edited("a\nb", used: [0], to: "A\nb") == [], "another code, unused")
        #expect(edited("a\na", used: [1], to: "a\na\na") == [1], "equal ones in order")
        #expect(edited("caf\u{E9}\nb", used: [0], to: "cafe\u{301}\nb") == [], "by bytes")
        #expect(edited("a\r\nb", used: [1], to: "b\nnew\nnewer") == [0], "never on a new one")
    }

    @Test("tags are added trimmed and once, whatever their capitals, and those the item had stay as they are")
    func tags() throws {
        let item = Item(
            vaultID: Self.vaultID, title: "Library", scopes: [], fields: [], tags: [" Home ", "Work"], version: 1)
        var form = ItemEditorForm(item)
        #expect(form.tags == [" Home ", "Work"])
        form.newTag = " \t"
        form.addTag()
        form.newTag = "WORK"
        form.addTag()
        #expect(form.item == item && form.newTag.isEmpty)
        // Typed and not added, it is saved all the same.
        form.newTag = " garden\n"
        #expect(form.item?.tags == [" Home ", "Work", "garden"])
        form.addTag()
        #expect(form.tags == [" Home ", "Work", "garden"])
        form.removeTag("Work")
        #expect(form.item?.tags == [" Home ", "garden"])
        // The same tag in other capitals, once the first is gone.
        form.newTag = "work"
        #expect(form.item?.tags == [" Home ", "garden", "work"])

        form.newTag = String(repeating: "t", count: ItemEditorForm.maximumNameBytes + 1)
        #expect(form.tagRefusal != nil && form.item == nil)
        form.addTag()
        #expect(!form.newTag.isEmpty && form.tags.count == 2, "refused, and not dropped")

        var many = item
        many.tags = Set((0..<ItemEditorForm.maximumTags).map { "tag \($0)" })
        form = ItemEditorForm(many)
        #expect(form.tagRefusal == nil)
        form.newTag = "one more"
        #expect(form.tagRefusal != nil && form.item == nil)
        many.tags.formUnion(["over", "over again"])
        form = ItemEditorForm(many)
        #expect(form.item == many, "more than may be typed, and kept")
        form.newTag = "one more"
        #expect(form.item == nil)
    }

    @Test("what is typed is bounded; what was longer already is kept or shortened, and never cut")
    func bounds() throws {
        let long = String(repeating: "v", count: ItemEditorForm.maximumValueBytes + 10)
        let name = String(repeating: "n", count: ItemEditorForm.maximumNameBytes + 10)
        let field = Field(kind: .securityQuestion, label: name, value: long, meta: ["question": name])
        let item = Item(vaultID: Self.vaultID, title: "Library", scopes: [], fields: [field], version: 1)
        var form = ItemEditorForm(item)
        let row = EditorRow.ID.stored(0)
        #expect(form.item == item)
        form[row]?.value.removeLast()
        form[row]?.label.removeLast()
        form[row]?.question.removeLast()
        #expect(form.item?.fields[0].value.utf8.count == long.utf8.count - 1)
        for (part, refusal) in [
            (\EditorRow.value, EditorRefusal.valueTooLong), (\.label, .labelTooLong), (\.question, .questionTooLong),
        ] {
            var longer = ItemEditorForm(item)
            longer[row]?[keyPath: part] += "x"
            #expect(longer[row]?.refusal == refusal && longer.item == nil)
            var added = ItemEditorForm(item)
            let newAdded = added.add(.securityQuestion)
            let new = try #require(newAdded)
            added[new]?.value = "value"
            let limit = part == \.value ? ItemEditorForm.maximumValueBytes : ItemEditorForm.maximumNameBytes
            added[new]?[keyPath: part] = String(repeating: "é", count: limit / 2)
            #expect(added[new]?.refusal == nil)
            added[new]?[keyPath: part] += "x"
            #expect(added[new]?.refusal == refusal, "in bytes")
        }

        for _ in 0...ItemEditorForm.maximumFields { form.add(.text) }
        #expect(form.rows.count == ItemEditorForm.maximumFields && !form.mayAddField)
        var full = item
        full.fields = (0...ItemEditorForm.maximumFields).map { Field(kind: .text, label: "\($0)", value: "x") }
        form = ItemEditorForm(full)
        #expect(form.item == full && !form.mayAddField)
    }

    @Test("a value with a line break is shown in a control of several lines, and stays in one while it is edited")
    func lineBreaks() throws {
        for breaks in ["\n", "\r", "\r\n", "\u{2028}", "\u{85}"] {
            let field = Field(kind: .password, label: "Password", value: "one\(breaks)two")
            let item = Item(vaultID: Self.vaultID, title: "", scopes: [], fields: [field], version: 1)
            var form = ItemEditorForm(item)
            #expect(form[.stored(0)]?.isMultiline == true)
            form[.stored(0)]?.value = "one"
            #expect(form[.stored(0)]?.isMultiline == true)
        }
        var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: [], fields: []))
        let password = form.rows[1].id
        #expect(form[password]?.isMultiline == false)
        form[password]?.value = "a\nb"
        #expect(form[password]?.isMultiline == true)
        let codesAdded = form.add(.recoveryCodes)
        let codes = try #require(codesAdded)
        #expect(form[codes]?.isMultiline == true)
    }

    @Test("the first password is said to be the one AutoFill uses, and an empty one to fill nothing")
    func firstPassword() throws {
        let fields = ["", "second"].map { Field(kind: .password, label: "Password", value: $0) }
        let item = Item(vaultID: Self.vaultID, title: "x", scopes: [], fields: fields, version: 1)
        var form = ItemEditorForm(item)
        #expect(form.autoFillNote(for: .stored(0))?.contains("no password while this one is empty") == true)
        #expect(form.autoFillNote(for: .stored(1)) == nil)
        form.move(.stored(1), by: -1)
        #expect(form.autoFillNote(for: .stored(1)) == "AutoFill uses this one.")
        #expect(form.autoFillNote(for: .stored(0)) == nil)
        #expect(form.item?.field(.password)?.value == "second")
        form.remove(.stored(0))
        #expect(form.autoFillNote(for: .stored(1)) == nil, "the only one")
        let addedAdded = form.add(.password)
        let added = try #require(addedAdded)
        form.move(added, by: -1)
        #expect(
            form.autoFillNote(for: added) == nil && form.autoFillNote(for: .stored(1)) == nil, "it adds nothing yet")
        form[added]?.value = "new"
        #expect(form.autoFillNote(for: added) == "AutoFill uses this one.")
        form.excludedFromSuggestions = true
        #expect(form.autoFillNote(for: added) == nil, "AutoFill never offers this item")
        form.excludedFromSuggestions = false
        #expect(form.autoFillNote(for: added) != nil)
        for kept in [\Item.archived, \Item.excludedFromSuggestions] {
            var item = item
            item[keyPath: kept] = true
            #expect(ItemEditorForm(item).autoFillNote(for: .stored(0)) == nil)
        }
        var trashed = item
        trashed.trashedAt = Date(timeIntervalSince1970: 0)
        #expect(ItemEditorForm(trashed).autoFillNote(for: .stored(0)) == nil)
    }

    @Test("a row is named by its place among those of its kind; the sign-in name is the first user name, or email")
    func names() {
        let kinds: [FieldKind] = [.email, .username, .password, .username, .password]
        let fields = kinds.map { Field(kind: $0, label: "", value: "") }
        var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: [], fields: fields, version: 1))
        #expect(form.rows.map { form.ordinal(of: $0.id) } == [0, 0, 0, 1, 1])
        #expect(form.loginRow == .stored(1))
        form.remove(.stored(1))
        #expect(form.rows.map { form.ordinal(of: $0.id) } == [0, 0, 0, 1])
        form.remove(.stored(3))
        #expect(form.loginRow == .stored(0))
        #expect(form.rows.map(\.name) == ["Email", "Password", "Password"])
    }

    @Test("someone who hears a row's box alone hears which row it is of, whatever is typed in the name")
    func spokenNames() throws {
        let fields = ["Pet", "Pet"].map { Field(kind: .securityQuestion, label: $0, value: "Rex") }
        var form = ItemEditorForm(Item(vaultID: Self.vaultID, title: "", scopes: [], fields: fields, version: 1))
        #expect(form.spokenName(of: .answer, in: .stored(0)) == "Answer, Security question")
        #expect(form.spokenName(of: .answer, in: .stored(1)) == "Answer, Security question 2")
        #expect(form.spokenName(of: .question, in: .stored(1)) == "Question, Security question 2")
        form[.stored(1)]?.label = "Street"
        #expect(form.spokenName(of: .name, in: .stored(1)) == "Name, Security question 2")
        form.remove(.stored(0))
        #expect(form.spokenName(of: .name, in: .stored(1)) == "Name, Security question")
    }

    @Test("what a machine compares, and every secret, is typed with nothing changed; what people read is not")
    func typedExactly() {
        let exact = FieldKind.allCases.filter { EditorRow(adding: $0, id: UUID()).isTypedExactly }
        #expect(Set(exact) == Set(FieldKind.allCases).subtracting([.date, .text]))
        #expect(FieldKind.allCases.allSatisfy { !$0.isSecret || exact.contains($0) })
    }

    @Test("a question's answer is called one, and only a secret that can be typed has a Copy")
    func controls() throws {
        let passkeyed = Item(
            vaultID: Self.vaultID, title: "Bank", scopes: [],
            fields: [
                Field(kind: .securityQuestion, label: "Pet", value: "Rex", meta: [Field.questionKey: "First pet?"]),
                Field(kind: .username, label: "", value: "pat"), Field(kind: .pin, label: "PIN", value: ""),
                Field(kind: .passkey, label: "Passkey", value: "key"),
            ])
        let rows = ItemEditorForm(passkeyed).rows
        #expect(rows.map(\.valueName) == ["Answer", "Username", "PIN", "Passkey"])
        #expect(rows.map(\.copied) == ["Rex", nil, nil, nil])
    }

    @Test("everything typed or changed can be given back, by name; nothing that was only read, and no passkey")
    func typed() throws {
        let fields = [
            Field(kind: .password, label: "Password", value: "old"), Field(kind: .pin, label: "PIN", value: "0000"),
            Field(kind: .passkey, label: "Passkey", value: "the private key"),
        ]
        let item = Item(
            vaultID: Self.vaultID, title: "Library", scopes: [ServiceScope(host: "example.com")], fields: fields,
            tags: ["home"], notes: "note", version: 1)
        var form = ItemEditorForm(item)
        form[.stored(0)]?.value = "new"
        form[.stored(2)]?.value = "typed at a passkey"
        form.title = "Bookshop"
        form.websites = "example.org"
        form.notes = "another"
        form.newTag = "work"
        let questionAdded = form.add(.securityQuestion)
        let question = try #require(questionAdded)
        form[question]?.question = "First pet?"
        form[question]?.label = "Pet"
        let typed = form.typed
        #expect(
            typed.map(\.value) == ["Bookshop", "example.org", "new", "First pet?", "Pet", "another", "work"])
        #expect(typed.filter(\.isSecret).map(\.value) == ["new"])
        #expect(typed.map(\.name).prefix(3) == ["Title", "Websites", "Password"])
        // Shown, one stays the one that was shown whatever is typed above it.
        let shown = try #require(typed.first { $0.isSecret }).id
        form.title = "Library"
        #expect(form.typed.first { $0.id == shown }?.value == "new")
    }

    /// The question AutoFill lists, and the mark a site's report leaves on a password, are the ones the editor writes.
    @Test("a changed password takes the site's report of the old one with it, and keeps when it last reported")
    func reportedPassword() throws {
        let meta = ["autofill.reportedUnused": "100", "autofill.lastReport": "100", "section": "Main"]
        let field = Field(kind: .password, label: "Password", value: "old", meta: meta)
        let item = Item(vaultID: Self.vaultID, title: "x", scopes: [], fields: [field], version: 1)
        var form = ItemEditorForm(item)
        form[.stored(0)]?.label = "Login password"
        #expect(form.item?.fields[0].meta == meta, "a new name is not a new password")
        form[.stored(0)]?.value = "new"
        #expect(form.item?.fields[0].meta == ["autofill.lastReport": "100", "section": "Main"])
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
        #expect(form.item?.scopes == held + [ScopePolicy.newScope(forHost: "other.example")])
        form.websites = "other.example"
        #expect(form.item?.scopes == [ScopePolicy.newScope(forHost: "other.example")], "a host taken out goes whole")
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
            #expect(form.item?.scopes == held)
            form.websites = text
            #expect(form.item?.scopes == kept)
        }
        #expect(ItemEditorModel.scopes(from: "new.example, new.example", keeping: []).count == 1)
    }
}
