import Foundation
import Testing
import WatchwordAutoFill
import WatchwordMatching
import WatchwordModel
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The form opened again on the item as it is now: a change is in it where nobody else touched that part, and beside it
/// otherwise (`ItemEditorForm.reopened`; docs/02-architecture.md §15; docs/04-test-plan.md, F1.2, F7.7).
@Suite("Screen models: the editor's form opened again on an item that changed")
@MainActor
struct ReopenedFormTests {
    typealias Forms = ItemEditorFormTests

    /// As it is stored, so that what is typed and what is given back can be compared.
    static let key = (try? OTPParameters.canonicalURI(from: "JBSWY3DPEHPK3PXP")) ?? ""

    /// What a person does to a form, a few things at random.
    private static func edit(_ form: inout ItemEditorForm, _ count: Int, using generator: inout SeededGenerator) {
        for _ in 0..<count {
            let text = Forms.texts.randomElement(using: &generator) ?? ""
            let row = form.rows.randomElement(using: &generator)
            switch Int.random(in: 0..<11, using: &generator) {
            case 0: form.title = text
            case 1: form.notes = text
            case 2: form.excludedFromSuggestions.toggle()
            case 3:
                form.websites =
                    ["new.example", form.websites + ", new.example", "example.com", ""].randomElement(
                        using: &generator) ?? ""
            case 4:
                form.newTag = ["home", "work", "Work"].randomElement(using: &generator) ?? ""
                form.addTag()
            case 5: if let tag = form.tags.first { form.removeTag(tag) }
            case 6: if let row { form[row.id]?.label = text }
            case 7: if let row { form[row.id]?.value = row.kind == .totp ? key : text.isEmpty ? "x" : text }
            case 8: if let row { form.remove(row.id) }
            case 9: if let row { form.move(row.id, by: Bool.random(using: &generator) ? 1 : -1) }
            default:
                let kind = ItemEditorForm.addableKinds.randomElement(using: &generator) ?? .text
                guard let id = form.add(kind, id: Forms.uuid(using: &generator)) else { continue }
                form[id]?.value = kind == .totp ? key : "added"
            }
        }
        for row in form.rows where row.refusal != nil { form.remove(row.id) }
    }

    /// The item as another device, or another member, leaves it.
    private static func elsewhere(_ item: Item, _ count: Int, using generator: inout SeededGenerator) -> Item {
        var item = item
        item.version += 1
        for _ in 0..<count {
            let text = Forms.texts.randomElement(using: &generator) ?? ""
            let index = item.fields.indices.randomElement(using: &generator)
            switch Int.random(in: 0..<13, using: &generator) {
            case 0: item.title = text
            case 1: item.notes = text
            case 2: item.excludedFromSuggestions.toggle()
            case 3: item.scopes.append(ServiceScope(host: "new.example", includeSubdomains: false))
            case 4: item.tags.formUnion(["home", "work"].filter { _ in Bool.random(using: &generator) })
            case 5: item.tags = []
            case 6: if let index { item.fields[index].label = text }
            case 7: if let index { item.fields[index].value = item.fields[index].kind == .totp ? key : text }
            case 8: if let index { item.fields.remove(at: index) }
            case 9: item.fields.shuffle(using: &generator)
            case 10: if let index { item.fields[index].meta["used"] = "0" }
            case 11:
                if let index {
                    item.fields[index] = Field(
                        id: item.fields[index].id, kind: .pin, label: "PIN", value: "1")
                }
            default:
                guard let index else { continue }
                let stamp = GroupStamp(
                    revision: Revision(version: 3, device: Forms.vaultID), seen: VersionVector([:]))
                var other = item.fields[index]
                other.value = "at the same time"
                item.conflicts[.field(other.id)] = [ConflictingValue(stamp: stamp, value: .field(other))]
                item.conflicts[.title] = [ConflictingValue(stamp: stamp, value: .title("at the same time"))]
            }
        }
        return item
    }

    nonisolated private static func same(_ a: Field, _ b: Field) -> Bool {
        sameText(a.label, b.label) && sameText(a.value, b.value) && sameText(a.question ?? "", b.question ?? "")
            && a.usedRecoveryCodeIndices == b.usedRecoveryCodeIndices
    }

    /// The rule, written again the slow way: for each change of `edits`, made over `before`, whether it goes into `now`,
    /// is in it already, or is left out. Gives the item to save, and what is left out by place and name.
    private struct Expected {
        var item: Item
        var leftOut: [String] = []
        var done = 0
        var applied = 0

        init(_ edits: ItemEdits, over before: Item, on now: Item) {
            item = now
            let conflicts = Set(ItemMerge.conflicts(of: now).keys)
            func judge(_ name: String, _ group: ItemGroup?, isDone: Bool, fits: Bool, apply: () -> Void) {
                if isDone {
                    done += 1
                } else if fits, group.map(conflicts.contains) != true {
                    applied += 1
                    apply()
                } else {
                    leftOut.append(name)
                }
            }
            if let title = edits.title {
                judge(
                    "title", .title, isDone: sameText(now.title, title), fits: sameText(now.title, before.title)
                ) { item.title = title }
            }
            if let websites = edits.websites {
                let hosts = now.scopes.map(\.host).joined(separator: ", ")
                let scopes = ItemEditorModel.scopes(from: websites.text, keeping: now.scopes)
                judge(
                    "websites", .scopes, isDone: sameText(hosts, websites.text) || scopes == now.scopes,
                    fits: now.scopes == before.scopes
                ) { item.scopes = scopes }
            }
            let (old, new) = (ItemEdits.references(to: before.fields), ItemEdits.references(to: now.fields))
            for (reference, field) in zip(old, before.fields) {
                let current = new.firstIndex(of: reference).map { now.fields[$0] }
                let fits = current.map { same($0, field) } ?? false
                if edits.removedFields.contains(reference) {
                    let isThere = now.fields.contains { $0.id == reference.id && $0.kind != reference.kind }
                    judge(
                        "removed \(reference)", .field(reference.id), isDone: current == nil && !isThere, fits: fits
                    ) { removed.insert(reference) }
                } else if let edit = edits.fields[reference] {
                    let isDone = current.map { current in
                        edit.label.map { sameText($0, current.label) } != false
                            && edit.value.map { sameText($0, current.value) } != false
                            && edit.question.map { sameText($0, current.question ?? "") } != false
                    }
                    judge("edited \(reference)", .field(reference.id), isDone: isDone ?? false, fits: fits) {
                        edited[reference] = edit
                    }
                }
            }
            var fields: [(ItemEdits.Place, Field)] = []
            for (reference, field) in zip(new, now.fields) where !removed.contains(reference) {
                fields.append((.existing(reference), edited[reference].map { ItemEdits.apply($0, to: field) } ?? field))
            }
            for field in edits.addedFields {
                judge("added", nil, isDone: false, fits: true) { fields.append((.added(field.id), field)) }
            }
            if let order = edits.order {
                let here = fields.map(\.0)
                judge(
                    "order", nil, isDone: here.filter(order.contains) == order.filter(here.contains), fits: old == new
                ) {
                    let named = order.compactMap { place in fields.first { $0.0 == place } }
                    fields = named + fields.filter { !order.contains($0.0) }
                }
            }
            item.fields = fields.map(\.1)
            if !edits.addedTags.isEmpty || !edits.removedTags.isEmpty {
                let missing = edits.addedTags.filter { tag in
                    !now.tags.contains { $0.lowercased() == tag.lowercased() }
                }
                let isDone = missing.isEmpty && edits.removedTags.allSatisfy { !now.tags.contains($0) }
                judge("tags", .tags, isDone: isDone, fits: true) {
                    for tag in edits.removedTags { item.tags.remove(tag) }
                    for tag in edits.addedTags
                    where !item.tags.contains(where: { $0.lowercased() == tag.lowercased() }) { item.tags.insert(tag) }
                }
            }
            if let notes = edits.notes {
                judge("notes", nil, isDone: sameText(now.notes, notes), fits: sameText(now.notes, before.notes)) {
                    item.notes = notes
                }
            }
            if let excluded = edits.excludedFromSuggestions {
                judge(
                    "switch", .excludedFromSuggestions, isDone: now.excludedFromSuggestions == excluded, fits: true
                ) { item.excludedFromSuggestions = excluded }
            }
        }

        private var removed = Set<ItemEdits.FieldReference>()
        private var edited: [ItemEdits.FieldReference: ItemEdits.FieldEdit] = [:]
    }

    private static func name(_ change: UnappliedChange) -> String {
        switch change.part {
        case .title: return "title"
        case .websites: return "websites"
        case .field(let reference, _, _): return "edited \(reference)"
        case .removedField(let reference, _): return "removed \(reference)"
        case .addedField: return "added"
        case .order: return "order"
        case .tags: return "tags"
        case .notes: return "notes"
        case .excludedFromSuggestions: return "switch"
        }
    }

    @Test("on the item it was opened on, the form says the same as before and leaves nothing out")
    func onTheSameItem() throws {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED20))
        for _ in 0..<Forms.runs {
            let item = Forms.item(using: &generator)
            var form = ItemEditorForm(item)
            Self.edit(&form, Int.random(in: 0...6, using: &generator), using: &generator)
            #expect(form.reads(as: item))
            let again = try #require(form.reopened(on: item, opening: 1))
            #expect(again.unapplied.isEmpty && again.item == form.item)
            // A mark AutoFill made is another version, and nothing to see.
            var marked = item
            marked.version += 1
            for index in marked.fields.indices { marked.fields[index].meta["autofill.lastReport"] = "9" }
            #expect(form.reads(as: marked))
            let onMarked = try #require(form.reopened(on: marked, opening: 1))
            #expect(onMarked.unapplied.isEmpty && onMarked.item == form.edits?.applied(to: marked))
            // What is typed goes in as if typed here: the same list to give back.
            #expect(again.typed.map(\.value) == form.typed.map(\.value))
        }
    }

    @Test("each change is in the form, in the item already or left out, and everything else is the item's as it is now")
    func eachChangeOnce() throws {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED21))
        var (applied, done) = (0, 0)
        var leftOut = Set<String>()
        for _ in 0..<Forms.runs * 4 {
            let before = Self.distinct(Forms.item(using: &generator))
            var form = ItemEditorForm(before)
            Self.edit(&form, Int.random(in: 0...6, using: &generator), using: &generator)
            let now = Self.elsewhere(before, Int.random(in: 0...5, using: &generator), using: &generator)
            let edits = try #require(form.edits)
            let expected = Expected(edits, over: before, on: now)
            let again = try #require(form.reopened(on: now, opening: 1))
            // `Item`'s equality is of bytes: the version, the clock and all that nobody touched are the current item's.
            #expect(again.item == expected.item)
            #expect(again.unapplied.map(Self.name).sorted() == expected.leftOut.sorted())
            #expect(again.unapplied.map(\.place) == again.unapplied.map(\.place).sorted(), "in the form's own order")
            if edits.isEmpty { #expect(again.item == now && !again.hasChanges) }
            applied += expected.applied
            done += expected.done
            leftOut.formUnion(expected.leftOut.map { $0.split(separator: " ").first.map(String.init) ?? "" })
        }
        #expect(applied > 0 && done > 0)
        #expect(leftOut.isSuperset(of: ["title", "websites", "edited", "removed", "order", "notes"]))
    }

    /// What a screen shows of what was left out, without the numbers that tell one form's entries from another's.
    private static func shown(_ form: ItemEditorForm) -> [String] {
        zip(form.unapplied, form.unappliedDisplays).map { change, entry in
            let values = [entry.yours, entry.now].map { $0?.text(revealed: true) ?? "-" }
            let copies = entry.copies.map { $0.id.rawValue + $0.text }
            return ([name(change), entry.name, entry.note ?? ""] + values + copies + entry.actions.map(\.rawValue))
                .joined(separator: "|")
        }.sorted()
    }

    /// With each field ID once, as a vault reads every item: a change is about the field with its ID.
    private static func distinct(_ item: Item) -> Item {
        var (item, seen) = (item, Set<UUID>())
        item.fields.removeAll { !seen.insert($0.id).inserted }
        return item
    }

    @Test("an item that changes several times ends as had it changed once: in the form, on the list, and in each entry")
    func changedTwice() throws {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED22))
        var (held, listed) = (0, 0)
        for _ in 0..<Forms.runs * 4 {
            let before = Self.distinct(Forms.item(using: &generator))
            var form = ItemEditorForm(before)
            Self.edit(&form, Int.random(in: 1...6, using: &generator), using: &generator)
            var now = before
            var through = form
            for opening in 1...Int.random(in: 2...3, using: &generator) {
                // Now and then it goes back to what it was: what another device wrote was taken out again.
                now =
                    Int.random(in: 0..<4, using: &generator) == 0
                    ? before : Self.elsewhere(now, Int.random(in: 0...3, using: &generator), using: &generator)
                through = try #require(through.reopened(on: now, opening: opening))
                #expect(through.unapplied.allSatisfy { $0.id.opening == opening })
                #expect(Set(through.changes.map(\.id)).count == through.changes.count)
                if through.unapplied.count < through.changes.count { held += 1 }
            }
            let direct = try #require(form.reopened(on: now, opening: 1))
            #expect(through.item == direct.item)
            #expect(Self.shown(through) == Self.shown(direct))
            #expect(through.hasChanges == direct.hasChanges)
            listed += direct.unapplied.count
        }
        #expect(held > 0 && listed > 0)
    }

    /// What the person made of each part of the item, as text, by the names `name` gives: of what they made of one
    /// part, the last is what they mean.
    private static func made(_ edits: ItemEdits) -> [String: [String]] {
        var made: [String: [String]] = [:]
        if let title = edits.title { made["title"] = [title] }
        if let websites = edits.websites { made["websites"] = [websites.text] }
        if let notes = edits.notes { made["notes"] = [notes] }
        if let excluded = edits.excludedFromSuggestions { made["switch"] = ["\(excluded)"] }
        for (reference, edit) in edits.fields {
            made["edited \(reference)"] = [edit.label, edit.value, edit.question].map { $0 ?? "-" }
        }
        return made
    }

    @Test("of what the person made of one part the newest goes in or none, and what they made before stays listed")
    func editedBetween() throws {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xED24))
        var (newer, older, used, ordered, stood) = (0, 0, 0, 0, 0)
        for _ in 0..<Forms.runs * 4 {
            let before = Self.distinct(Forms.item(using: &generator))
            var now = before
            var form = ItemEditorForm(before)
            for opening in 1...4 {
                Self.edit(&form, Int.random(in: 0...3, using: &generator), using: &generator)
                // Over a listed part, or with its button, or not at all: the person then said Save Without Them.
                if let change = form.unapplied.randomElement(using: &generator) {
                    switch (change.part, Int.random(in: 0..<3, using: &generator)) {
                    case (.title, 0): form.title = "newest"
                    case (.notes, 0): form.notes = "newest"
                    case (.field(let reference, _, _), 0):
                        guard let index = form.indices[reference], reference.kind != .totp else { break }
                        form[.stored(index, opening: form.opening)]?.value = "newest"
                    case (_, 1):
                        let action = form.unappliedDisplays.first { $0.id == change.id }?.actions
                            .randomElement(using: &generator)
                        guard let action else { break }
                        form.apply(action, to: change.id)
                        used += 1
                    default: break
                    }
                }
                for row in form.rows where row.refusal != nil { form.remove(row.id) }
                let edits = try #require(form.edits)
                let listed = form.unapplied
                now =
                    Int.random(in: 0..<3, using: &generator) == 0
                    ? before : Self.elsewhere(now, Int.random(in: 0...3, using: &generator), using: &generator)
                let next = try #require(form.reopened(on: now, opening: opening))
                let (last, after) = (Self.made(edits), Self.made(try #require(next.edits)))
                let names = Set(next.unapplied.map(Self.name))
                for (part, mine) in last {
                    // In the form as it was made, or on the list, or the item says it.
                    if let there = after[part] {
                        #expect(zip(mine, there).allSatisfy { $0 == "-" || $1 == "-" || $0 == $1 }, "\(part)")
                        newer += 1
                    } else {
                        let kept = next.changes.last { Self.name($0) == part }
                        #expect(kept.map { $0.isDone || names.contains(part) } == true, "\(part)")
                    }
                }
                for change in listed {
                    let name = Self.name(change)
                    guard last[name] != nil else { continue }
                    let kept = next.changes.first { $0.id.serial == change.id.serial }
                    #expect(kept?.isSuperseded == true && (kept?.isDone == true || names.contains(name)))
                    let entry = next.unappliedDisplays.first { $0.id.serial == change.id.serial }
                    #expect(entry?.actions.isEmpty != false)
                    older += 1
                }
                // The fields added here are in the order their rows had, whichever of them the item took.
                let (added, still) = (edits.addedFields.map(\.id), try #require(next.edits).addedFields.map(\.id))
                #expect(still.filter(Set(added).contains) == added.filter(Set(still).contains))
                if still.count > 1 { ordered += 1 }
                // And over the same fields in the same order, every row stands where the person had it.
                if next.references == form.references {
                    let (had, has) = (form.rows.map(form.name(of:)), next.rows.map(next.name(of:)))
                    #expect(has.filter(Set(had).contains) == had.filter(Set(has).contains))
                    stood += 1
                }
                // One that was superseded never goes in.
                for change in next.changes where change.isSuperseded && !change.isDone {
                    #expect(next.unappliedDisplays.first { $0.id == change.id }?.actions.isEmpty != false)
                }
                #expect(Set(next.changes.map(\.id)).count == next.changes.count)
                form = next
            }
        }
        #expect(newer > 0 && older > 0 && used > 0 && ordered > 0 && stood > 0)
    }

    // MARK: What a person can do with what was left out

    private static func item(_ fields: [Field] = [], _ change: (inout Item) -> Void = { _ in }) -> Item {
        var item = Item(
            vaultID: Forms.vaultID, title: "Library", scopes: [ServiceScope(host: "citylibrary.org")], fields: fields,
            notes: "card 12", version: 4)
        change(&item)
        return item
    }

    /// `item` edited by the person, changed elsewhere, and opened again.
    private static func reopened(
        _ item: Item, mine: (inout ItemEditorForm) -> Void, theirs: (inout Item) -> Void
    ) throws -> ItemEditorForm {
        var form = ItemEditorForm(item)
        mine(&form)
        var now = item
        now.version += 1
        theirs(&now)
        return try #require(form.reopened(on: now, opening: 1))
    }

    private static let first = EditorRow.ID.stored(0, opening: 1)

    @Test("a password changed here and there: both are hidden until shown, and Use Mine puts mine in its row")
    func bothChanged() throws {
        var password = Field(kind: .password, label: "Password", value: "old")
        password.meta["autofill.reportedUnused"] = "1"
        var form = try Self.reopened(Self.item([password])) { form in
            form[.stored(0)]?.value = "mine"
        } theirs: { item in
            item.fields[0].value = "theirs"
            item.fields[0].label = "Code word"
        }
        let entry = try #require(form.unappliedDisplays.first)
        #expect(form.unappliedDisplays.count == 1 && form.rows[0].value == "theirs")
        let (yours, now) = (try #require(entry.yours), try #require(entry.now))
        #expect(entry.hasSecret && [yours, now].allSatisfy { $0.text(revealed: false) == ConflictDisplay.hidden })
        #expect(yours.text(revealed: true) == "mine" && now.text(revealed: true) == "theirs")
        #expect(
            entry.name == "Code word" && entry.copies.map(\.text) == ["mine"] && entry.actions == [.use]
                && entry.note == nil)
        // Not something that is not offered.
        form.apply(.remove, to: entry.id)
        #expect(form.unapplied.count == 1 && form.hasChanges)
        form.apply(.use, to: entry.id)
        form.apply(.use, to: entry.id)
        #expect(form.unapplied.isEmpty)
        let saved = try #require(form.item?.fields.first)
        #expect(saved.value == "mine" && saved.label == "Code word", "what they changed beside it stays")
        #expect(saved.meta["autofill.reportedUnused"] == nil, "said of the password before")
        form.remove(Self.first)
        #expect(form.unapplied.isEmpty, "used is used")
    }

    @Test("recovery codes changed here and there: the marks made there stay with their codes")
    func recoveryCodes() throws {
        let codes = Field(kind: .recoveryCodes, label: "Codes", value: "aaa\nbbb")
        var form = try Self.reopened(Self.item([codes])) { form in
            form[.stored(0)]?.value = "new\naaa\nbbb"
        } theirs: { item in
            item.fields[0].markRecoveryCode(at: 1, used: true)
        }
        let entry = try #require(form.unappliedDisplays.first)
        #expect(entry.yours?.details == ["Marked used: 3"] && entry.now?.details == ["Marked used: 2"])
        form.apply(.use, to: entry.id)
        #expect(form.item?.fields[0].usedRecoveryCodeIndices == [2])
    }

    @Test("a field changed here and removed there comes back as a new one; a passkey does not")
    func removedThere() throws {
        let pin = Field(kind: .pin, label: "PIN", value: "1", meta: ["section": "Card"])
        var form = try Self.reopened(Self.item([pin])) { form in
            form[.stored(0)]?.value = "2"
        } theirs: { item in
            item.fields = []
        }
        let entry = try #require(form.unappliedDisplays.first)
        #expect(entry.now?.text(revealed: true) == "Removed" && entry.actions == [.use])
        let given = UUID()
        form.apply(.use, to: entry.id, newID: { given })
        let back = try #require(form.item?.fields.last)
        #expect(back.id == given && back.value == "2" && back.label == "PIN" && back.meta == pin.meta)
        #expect(form.unapplied.isEmpty)

        // The same ID and another kind is another field: it is not written into.
        var other = try Self.reopened(Self.item([pin])) { form in
            form[.stored(0)]?.value = "2"
        } theirs: { item in
            item.fields[0] = Field(id: pin.id, kind: .text, label: "Room", value: "12")
        }
        let changed = try #require(other.unappliedDisplays.first)
        #expect(changed.now?.text(revealed: false) == "12" && changed.now?.details.contains("Kind: Text") == true)
        other.apply(.use, to: changed.id)
        #expect(other.item?.fields.map(\.value) == ["12", "2"] && other.item?.fields[0].id == pin.id)

        let passkey = try Field.passkey(
            PasskeyCredential(
                credentialID: Data(repeating: 1, count: 16), relyingPartyID: "example.com", userHandle: Data([1]),
                userName: "pat",
                privateKeyPKCS8: Data([2]), createdAt: Date(timeIntervalSince1970: 0)))
        let gone = try Self.reopened(Self.item([passkey])) { form in
            form[.stored(0)]?.label = "Work"
        } theirs: { item in
            item.fields = []
        }
        #expect(gone.unappliedDisplays.first?.actions == [])
        #expect(gone.unappliedDisplays.first?.note == ItemEditorForm.passkeyIsGone)
        #expect(gone.unappliedDisplays.first?.copies.map(\.id) == [.name], "nothing of its key")
    }

    @Test("a field added here whose ID the item now has for another comes in under a new one, which the caller gives")
    func addedUnderAnIDInUse() throws {
        let (taken, given) = (UUID(), UUID())
        var form = ItemEditorForm(Self.item([Field(kind: .text, label: "Room", value: "12")]))
        let added = form.add(.pin, id: taken)
        form[try #require(added)]?.value = "2"
        var now = Self.item([Field(id: taken, kind: .text, label: "Seat", value: "7")])
        now.version += 1
        let again = try #require(form.reopened(on: now, opening: 1, newID: { given }))
        #expect(again.unapplied.isEmpty)
        #expect(again.item?.fields.map(\.id) == [taken, given] && again.item?.fields.map(\.value) == ["7", "2"])
    }

    @Test("a field removed here and changed there stays until Remove It, or until it is removed by hand")
    func removedHere() throws {
        let field = Field(kind: .text, label: "Room", value: "12")
        for (kind, byHand) in [(FieldKind.text, false), (.text, true), (.pin, false)] {
            var form = try Self.reopened(Self.item([field])) { form in
                form.remove(.stored(0))
            } theirs: { item in
                item.fields[0] = Field(id: field.id, kind: kind, label: "Room", value: "14")
            }
            let entry = try #require(form.unappliedDisplays.first)
            #expect(entry.yours?.text(revealed: true) == "Removed" && entry.now?.text(revealed: true) == "14")
            #expect(entry.actions == [.remove] && entry.copies.isEmpty && form.rows.count == 1)
            if byHand { form.remove(Self.first) } else { form.apply(.remove, to: entry.id) }
            #expect(form.unapplied.isEmpty && form.item?.fields.isEmpty == true)
        }
    }

    @Test("notes changed here and there: mine in their place, or only my lines below them")
    func notes() throws {
        func form(_ mine: String) throws -> ItemEditorForm {
            try Self.reopened(Self.item { $0.notes = "one\ntwo" }) { form in
                form.notes = mine
            } theirs: { item in
                item.notes = "one\ntwo\ntheirs"
            }
        }
        var below = try form("zero\none\ntwo\nthree")
        let entry = try #require(below.unappliedDisplays.first)
        #expect(entry.name == "Notes" && entry.actions == [.use, .addBelow] && !entry.hasSecret)
        #expect(entry.note == ItemEditorForm.whatIsAdded)
        #expect(entry.yours?.text(revealed: false) == "zero\none\ntwo\nthree")
        below.apply(.addBelow, to: entry.id)
        #expect(below.item?.notes == "one\ntwo\ntheirs\nzero\nthree" && below.unapplied.isEmpty)

        var whole = try form("zero\none\ntwo\nthree")
        whole.apply(.use, to: try #require(whole.unappliedDisplays.first).id)
        #expect(whole.item?.notes == "zero\none\ntwo\nthree")
        // Only lines taken out, or empty ones put in: nothing to add.
        for mine in ["one", "one\n\ntwo"] {
            #expect(try form(mine).unappliedDisplays.first?.actions == [.use])
        }
        // Into empty notes, without a line before them.
        var emptied = try Self.reopened(Self.item()) {
            $0.notes = "card 12\nrow 3"
        } theirs: {
            $0.notes = ""
        }
        emptied.apply(.addBelow, to: try #require(emptied.unappliedDisplays.first).id)
        #expect(emptied.notes == "row 3")
    }

    @Test("websites: mine replace theirs, and one the item lost comes back with the reach it had, not a wider one")
    func websites() throws {
        let narrow = ServiceScope(host: "example.com", includeSubdomains: false)
        let excluding = ServiceScope(host: "example.org", excludedHosts: ["login.example.org"])
        let held = ServiceScope(host: "citylibrary.org", excludedHosts: ["shop.citylibrary.org"])
        var form = try Self.reopened(Self.item { $0.scopes.append(contentsOf: [narrow, excluding]) }) { form in
            form.websites += ", new.example"
        } theirs: { item in
            item.scopes = [held]
        }
        let entry = try #require(form.unappliedDisplays.first)
        #expect(entry.copies.map(\.text) == ["citylibrary.org, example.com, example.org, new.example"])
        form.apply(.use, to: entry.id)
        let expected = [held, narrow, excluding, ScopePolicy.newScope(forHost: "new.example")]
        #expect(form.item?.scopes == expected)
        // And through another refusal.
        var later = try #require(form.item)
        later.scopes = []
        let again = try #require(form.reopened(on: later, opening: 2))
        #expect(again.unapplied.count == 1 && again.item?.scopes == [])
        var used = again
        used.apply(.use, to: try #require(again.unappliedDisplays.first).id)
        #expect(used.item?.scopes == expected)
    }

    @Test("a website whose reach alone was changed elsewhere is not replaced unasked")
    func websiteReach() throws {
        let form = try Self.reopened(Self.item()) { form in
            form.websites += ", new.example"
        } theirs: { item in
            item.scopes[0].includeSubdomains = false
        }
        #expect(form.unappliedDisplays.map(\.name) == ["Websites"] && form.item?.scopes == form.opened.scopes)
    }

    @Test("a version reads as the one before only where nothing a person could see is different")
    func reads() throws {
        let codes = Field(kind: .recoveryCodes, label: "Codes", value: "a\nb")
        let question = Field(
            kind: .securityQuestion, label: "Question", value: "x", meta: [Field.questionKey: "Which?"])
        let item = Self.item([codes, question]) { $0.tags = ["home"] }
        let form = ItemEditorForm(item)
        let stamp = GroupStamp(revision: Revision(version: 3, device: Forms.vaultID), seen: VersionVector([:]))
        let unseen: [(inout Item) -> Void] = [
            { $0.version += 1 }, { $0.modifiedAt += 1 }, { $0.fields[0].meta["autofill.lastReport"] = "1" },
        ]
        for change in unseen {
            var other = item
            change(&other)
            #expect(form.reads(as: other))
        }
        let seen: [(inout Item) -> Void] = [
            { $0.title += "!" }, { $0.notes += "!" }, { $0.tags = [] }, { $0.archived.toggle() },
            { $0.excludedFromSuggestions.toggle() }, { $0.scopes[0].includeSubdomains.toggle() },
            { $0.fields.swapAt(0, 1) }, { $0.fields.removeLast() }, { $0.fields.append(codes) },
            { $0.fields[0].label += "!" }, { $0.fields[0].value += "!" },
            { $0.fields[0].markRecoveryCode(at: 1, used: true) }, { $0.fields[1].meta[Field.questionKey] = "Who?" },
            { $0.conflicts[.title] = [ConflictingValue(stamp: stamp, value: .title("Other"))] },
        ]
        for (index, change) in seen.enumerated() {
            var other = item
            change(&other)
            #expect(!form.reads(as: other), "change \(index)")
        }
    }

    @Test("what was typed there since is never replaced: the change only gives Copy, and typed alike it is done")
    func changedAgain() throws {
        let field = Field(kind: .text, label: "Room", value: "12")
        var form = try Self.reopened(Self.item([field])) { form in
            form.title = "Mine"
            form[.stored(0)]?.value = "13"
            form.notes = "mine"
            form.websites = "mine.example"
        } theirs: { item in
            item.title = "Theirs"
            item.fields[0].value = "14"
            item.notes = "theirs"
            item.scopes = []
        }
        #expect(form.unappliedDisplays.map(\.name) == ["Title", "Websites", "Room", "Notes"])
        form.title += "!"
        form[Self.first]?.label = "Desk"
        form.notes += "!"
        form.websites = "typed.example"
        for entry in form.unappliedDisplays {
            #expect(entry.actions.isEmpty && entry.note == ItemEditorForm.changedAgain && !entry.copies.isEmpty)
            for action in UnappliedDisplay.Action.allCases { form.apply(action, to: entry.id) }
        }
        #expect(form.title == "Theirs!" && form.unapplied.count == 4)
        // One the person takes out is not brought back by the entry about it.
        form.remove(Self.first)
        #expect(form.unappliedDisplays.map(\.actions) == [[], [], [], []])
        form.title = "Mine"
        form.websites = "mine.example"
        #expect(form.unapplied.count == 2)
        #expect(form.reopenedMessage?.contains("The others are listed below") == true)
        form.notes = "mine"
        #expect(form.unapplied.count == 1 && form.item?.notes == "mine")
    }

    @Test("a part that is in conflict by now takes nothing, whatever it shows, and its entry has no button")
    func inConflict() throws {
        let field = Field(kind: .password, label: "Password", value: "old")
        let stamp = GroupStamp(revision: Revision(version: 3, device: Forms.vaultID), seen: VersionVector([:]))
        for removesField in [false, true] {
            var form = try Self.reopened(Self.item([field])) { form in
                form.title = "Mine"
                form.websites = "mine.example"
                form.newTag = "mine"
                form.excludedFromSuggestions = true
                if removesField { form.remove(.stored(0)) } else { form[.stored(0)]?.value = "mine" }
            } theirs: { item in
                let others: [ItemGroup: ItemGroupValue] = [
                    .title: .title("Other"), .scopes: .scopes([]), .tags: .tags(["other"]),
                    .field(field.id): .field(nil), .excludedFromSuggestions: .excludedFromSuggestions(true),
                ]
                item.conflicts = others.mapValues { [ConflictingValue(stamp: stamp, value: $0)] }
            }
            #expect(form.unapplied.count == 5 && form.item == form.opened)
            for entry in form.unappliedDisplays {
                // The item's screen may not offer the person's own value: it says to copy it where there is one.
                let canCopy = !entry.copies.isEmpty
                #expect(canCopy == !(entry.name == "AutoFill suggestions" || removesField && entry.name == "Password"))
                #expect(
                    entry.note == (canCopy ? ItemEditorForm.conflictKeepsOutCopy : ItemEditorForm.conflictKeepsOut))
                #expect(entry.actions.isEmpty)
                for action in UnappliedDisplay.Action.allCases { form.apply(action, to: entry.id) }
            }
            #expect(form.unapplied.count == 5 && form.item == form.opened)
            // Once it is settled elsewhere, what fits is in.
            var settled = form.opened
            settled.conflicts = [:]
            let after = try #require(form.reopened(on: settled, opening: 2))
            #expect(after.unapplied.isEmpty && after.item?.title == "Mine" && after.item?.tags == ["mine"])
            #expect(after.item?.fields.first?.value == (removesField ? nil : "mine"))
        }
    }

    @Test("a full item says there is no room for a field, and takes it once there is")
    func noRoom() throws {
        let field = Field(kind: .text, label: "Room", value: "12")
        let many = (1..<ItemEditorForm.maximumFields).map { Field(kind: .text, label: "\($0)", value: "v") }
        var form = try Self.reopened(Self.item([field] + many.dropLast())) { form in
            let added = form.add(.pin)
            if let added { form[added]?.value = "1234" }
            form[.stored(0)]?.value = "13"
        } theirs: { item in
            item.fields = Array(many) + [Field(kind: .text, label: "last", value: "v")]
        }
        #expect(form.unappliedDisplays.map(\.note) == [ItemEditorForm.noRoom, ItemEditorForm.noRoom])
        #expect(form.unappliedDisplays.map(\.name) == ["Room", "PIN"])
        let pin = try #require(form.unappliedDisplays.last)
        #expect(pin.now == nil)
        form.remove(Self.first)
        #expect(form.unappliedDisplays.map(\.actions) == [[.use], [.use]])
        form.apply(.use, to: pin.id)
        #expect(form.item?.fields.last?.value == "1234" && form.unappliedDisplays.map(\.actions) == [[]])
    }

    @Test("an order is kept over the same fields, and is said to be lost over others")
    func order() throws {
        let fields = ["a", "b", "c"].map { Field(kind: .text, label: $0, value: $0) }
        let mine = { (form: inout ItemEditorForm) in form.move(.stored(2), by: -2) }
        let kept = try Self.reopened(Self.item(fields), mine: mine) { $0.fields[0].value = "changed" }
        #expect(kept.unapplied.isEmpty && kept.item?.fields.map(\.label) == ["c", "a", "b"])
        let lost = try Self.reopened(Self.item(fields), mine: mine) { $0.fields.swapAt(0, 1) }
        #expect(lost.unappliedDisplays.map(\.note) == [ItemEditorForm.orderIsLost])
        #expect(lost.unappliedDisplays.map(\.name) == ["Field order"] && lost.item == lost.opened)
        #expect(lost.unappliedDisplays.allSatisfy { $0.yours == nil && $0.actions.isEmpty })
        let same = try Self.reopened(Self.item(fields), mine: mine) { $0.fields.insert($0.fields.remove(at: 2), at: 0) }
        #expect(same.unapplied.isEmpty && !same.hasChanges)
    }

    @Test("a field typed in since is not taken out by the entry of its removal, and one typed over is not brought back")
    func removalTypedOver() throws {
        var form = try Self.reopened(Self.item([Field(kind: .text, label: "Room", value: "12")])) { form in
            form.remove(.stored(0))
        } theirs: {
            $0.fields[0].value = "14"
        }
        #expect(form.unappliedDisplays.map(\.actions) == [[.remove]])
        form[Self.first]?.value = "15"
        let entry = try #require(form.unappliedDisplays.first)
        #expect(entry.actions.isEmpty && entry.note == ItemEditorForm.changedAgain && entry.copies.isEmpty)
        form.apply(.remove, to: entry.id)
        #expect(form.rows.map(\.value) == ["15"])
    }

    @Test("an order the person gave is of the fields they moved: one that came where it did by itself is not in it")
    func orderKeptAsGiven() throws {
        let fields = ["a", "b", "c", "d"].map { Field(kind: .text, label: $0, value: "x") }
        var form = ItemEditorForm(Self.item(fields))
        form.remove(.stored(2))
        form.move(.stored(1), by: -1)
        // The field they removed was renamed, so it stays, and comes last: nobody put it there.
        var now = form.opened
        now.fields[2].label = "renamed"
        let next = try #require(form.reopened(on: now, opening: 1))
        #expect(next.rows.map(\.label) == ["b", "a", "d", "renamed"])
        // Without "b" the others are in the order they gave.
        now.fields.remove(at: 1)
        let last = try #require(next.reopened(on: now, opening: 2))
        #expect(last.rows.map(\.label) == ["a", "renamed", "d"])
        #expect(last.unappliedDisplays.map(\.actions) == [[.remove]])
        // One they moved since is where they put it.
        var moved = next
        moved.move(.stored(2, opening: 1), by: -2)
        var same = next.opened
        same.notes = "theirs"
        #expect(try #require(moved.reopened(on: same, opening: 2)).rows.map(\.label) == ["b", "renamed", "a", "d"])
    }

    @Test("fields added here stay in the order the person gave them, however often the item changes")
    func addedFieldsMoved() throws {
        var form = ItemEditorForm(Self.item([Field(kind: .text, label: "a", value: "x")]))
        for name in ["first", "second", "third"] {
            let row = form.add(.password)
            form[try #require(row)]?.value = name
        }
        var now = form.opened
        for (opening, expected) in [["x", "first", "second", "third"], ["x", "second", "third", "first"]].enumerated() {
            now.notes += "\ntheirs"
            form = try #require(form.reopened(on: now, opening: opening + 1))
            #expect(form.rows.map(\.value) == expected && form.unapplied.isEmpty)
            // The first below the two others.
            if opening == 0 { form.move(form.rows[1].id, by: 2) }
        }
        #expect(form.item?.fields.map(\.value) == ["x", "second", "third", "first"])
    }

    @Test("fields added here and moved since are not put back by an order the person gave before that")
    func addedFieldsMovedAfterAnOrder() throws {
        let item = Self.item(["a", "b"].map { Field(kind: .text, label: $0, value: $0) })
        for movesAdded in [false, true] {
            var form = try Self.reopened(item) { form in
                for name in ["first", "second"] {
                    if let row = form.add(.text) { form[row]?.value = name }
                }
                form.move(.stored(1), by: -1)
            } theirs: {
                $0.fields.append(Field(kind: .text, label: "c", value: "c"))
            }
            #expect(form.rows.map(\.value) == ["a", "b", "c", "first", "second"] && form.unapplied.count == 1)
            if movesAdded { form.move(form.rows[4].id, by: -1) }
            // The item's fields are the ones they ordered again.
            let last = try #require(form.reopened(on: item, opening: 2))
            #expect(
                last.rows.map(\.value) == (movesAdded ? ["a", "b", "second", "first"] : ["b", "a", "first", "second"]))
            #expect(last.unappliedDisplays.map(\.note) == (movesAdded ? [ItemEditorForm.changedAgain] : []))
        }
    }

    @Test("an order the item had already is still the person's once they moved the fields added here")
    func orderHeldThenAddedFieldsMoved() throws {
        let item = Self.item(["a", "b"].map { Field(kind: .text, label: $0, value: $0) })
        for movesAdded in [false, true] {
            var form = try Self.reopened(item) { form in
                for name in ["first", "second"] {
                    if let row = form.add(.text) { form[row]?.value = name }
                }
                form.move(.stored(1), by: -1)
            } theirs: {
                $0.fields.reverse()
            }
            #expect(form.rows.map(\.value) == ["b", "a", "first", "second"] && form.unapplied.isEmpty)
            if movesAdded { form.move(form.rows[3].id, by: -1) }
            let last = try #require(form.reopened(on: item, opening: 2))
            #expect(
                last.rows.map(\.value)
                    == (movesAdded ? ["b", "a", "second", "first"] : ["b", "a", "first", "second"]))
            #expect(last.unapplied.isEmpty)
        }
    }

    @Test("a field added here and moved back stays there: what the person undid of an order is not theirs any more")
    func addedFieldMovedBack() throws {
        let item = Self.item(["a", "b"].map { Field(kind: .text, label: $0, value: $0) })
        for ordersTheItems in [false, true] {
            var form = try Self.reopened(item) { form in
                if let row = form.add(.pin) {
                    form[row]?.value = "mine"
                    form.move(row, by: -1)
                }
                if ordersTheItems { form.move(.stored(1), by: -2) }
            } theirs: {
                // Either the notes, or the order the person gave the item's own fields too.
                if ordersTheItems { $0.fields.reverse() } else { $0.notes = "theirs" }
            }
            // The order holds in the item already where it did the same.
            let start = ordersTheItems ? ["b", "a", "mine"] : ["a", "mine", "b"]
            #expect(form.rows.map(\.value) == start && form.unapplied.isEmpty)
            let added = form.rows.first { $0.isNew }
            let row = try #require(added).id
            if !ordersTheItems { form.move(row, by: 1) }
            for opening in 2...3 {
                var now = ordersTheItems ? item : form.opened
                now.notes += "\ntheirs again"
                form = try #require(form.reopened(on: now, opening: opening))
                #expect(form.rows.map(\.value) == (ordersTheItems ? ["b", "a", "mine"] : ["a", "b", "mine"]))
                #expect(form.unapplied.isEmpty)
            }
            // Nor is it said to be lost once the item has another order.
            if !ordersTheItems {
                var now = form.opened
                now.fields.reverse()
                form = try #require(form.reopened(on: now, opening: 4))
                #expect(form.rows.map(\.value) == ["b", "a", "mine"] && form.unapplied.isEmpty)
            }
        }
    }

    @Test(
        "an order given again over a field that became another kind is kept, though the one before names the old field")
    func orderOverAFieldOfAnotherKind() throws {
        let item = Self.item([Field(kind: .text, label: "a", value: "a")])
        var form = try Self.reopened(item) { form in
            if let row = form.add(.text) {
                form[row]?.value = "mine"
                form.move(row, by: -1)
            }
        } theirs: {
            $0.fields[0] = Field(id: $0.fields[0].id, kind: .pin, label: "a", value: "a")
        }
        #expect(form.rows.map(\.value) == ["a", "mine"])
        form.move(form.rows[1].id, by: -1)
        for opening in 2...3 {
            var now = form.opened
            now.notes += "theirs"
            form = try #require(form.reopened(on: now, opening: opening))
            #expect(form.rows.map(\.value) == ["mine", "a"] && form.unapplied.isEmpty)
        }
    }

    @Test("an order the person undid says nothing of a field they had removed, which stays where the item has it")
    func undoneOrderAndARemovedField() throws {
        let item = Self.item(["a", "b", "c"].map { Field(kind: .text, label: $0, value: $0) })
        var form = try Self.reopened(item) { form in
            form.remove(.stored(0))
            if let row = form.add(.text) {
                form[row]?.value = "mine"
                form.move(row, by: -1)
            }
        } theirs: {
            $0.notes = "theirs"
        }
        #expect(form.rows.map(\.value) == ["b", "mine", "c"])
        form.move(form.rows[1].id, by: 1)
        var now = form.opened
        now.fields[0].value = "theirs"
        form = try #require(form.reopened(on: now, opening: 2))
        #expect(form.rows.map(\.value) == ["theirs", "b", "c", "mine"])
        // Only the removal waits for the person: the value it would take away is not the one they saw.
        #expect(form.unapplied.count == 1)
    }

    @Test("a question asked of the person is one of three things typed for a field: each is theirs until changed back")
    func questionThenAnswer() throws {
        var field = Field(kind: .securityQuestion, label: "Bank", value: "Rex")
        field.meta[Field.questionKey] = "First pet?"
        let item = Self.item([field])
        // The item had their question already, and they typed another answer since: one change, of both.
        var form = try Self.reopened(item) {
            $0[.stored(0)]?.question = "First school?"
        } theirs: {
            $0.fields[0].meta[Field.questionKey] = "First school?"
        }
        #expect(form.unapplied.isEmpty && !form.hasChanges)
        form[Self.first]?.value = "Hill Road"
        let both = try #require(form.reopened(on: item, opening: 2))
        #expect(both.unappliedDisplays.map { $0.copies.map(\.text) } == [["Hill Road", "First school?"]])
        // Theirs in the form, and changed back there: only the answer is still theirs.
        form = try Self.reopened(item) { form in
            form[.stored(0)]?.question = "First school?"
            form[.stored(0)]?.value = "Hill Road"
        } theirs: {
            $0.notes = "theirs"
        }
        form[Self.first]?.question = "First pet?"
        var now = form.opened
        now.notes = "theirs again"
        let back = try #require(form.reopened(on: now, opening: 2))
        #expect(back.rows.map(\.question) == ["First pet?"] && back.rows.map(\.value) == ["Hill Road"])
    }

    @Test("two entries of one name keep their numbers when the item changes again")
    func entriesKeepTheirPlace() throws {
        let fields = [Field(kind: .text, label: "Room", value: "1"), Field(kind: .text, label: "Room", value: "2")]
        var form = ItemEditorForm(Self.item(fields))
        form[.stored(0)]?.value = "mine 1"
        form[.stored(1)]?.value = "mine 2"
        // The first is in the form, the second is listed; then both fields are gone.
        var now = form.opened
        now.fields[1].value = "theirs"
        let next = try #require(form.reopened(on: now, opening: 1))
        #expect(next.unapplied.count == 1 && next.rows[0].value == "mine 1")
        now.fields = []
        let last = try #require(next.reopened(on: now, opening: 2))
        #expect(last.unappliedDisplays.map(\.name) == ["Room", "Room 2"])
        #expect(last.unappliedDisplays.map { $0.copies.map(\.text) } == [["mine 1"], ["mine 2"]])
    }

    @Test("what the person changed back is not theirs any more: neither that change nor an earlier one comes again")
    func changedBack() throws {
        let item = Self.item([Field(kind: .text, label: "Room", value: "12")])
        var form = try Self.reopened(item) { form in
            form.title = "Mine"
            form.notes = "mine"
            form[.stored(0)]?.label = "Desk"
            form[.stored(0)]?.value = "13"
        } theirs: {
            $0.title = "Theirs"
        }
        #expect(form.unapplied.count == 1 && form.notes == "mine" && form.rows[0].value == "13")
        // The notes and the value are as they were again, and the title is changed once more.
        form.notes = form.opened.notes
        form[Self.first]?.value = "12"
        form.title = "Final"
        var now = form.opened
        now.tags = ["theirs"]
        var next = try #require(form.reopened(on: now, opening: 2))
        #expect(next.title == "Final" && next.notes == now.notes && next.unapplied.count == 1)
        #expect(next.rows.map(\.label) == ["Desk"] && next.rows.map(\.value) == ["12"])
        // Then the title too, and the item's is what it was when the first change was made.
        next.title = now.title
        now.title = item.title
        let last = try #require(next.reopened(on: now, opening: 3))
        #expect(last.title == item.title && last.unappliedDisplays.map(\.actions) == [[]])
    }

    @Test("a value the item had already, and a name typed since for the same field, are one change")
    func valueThenName() throws {
        let item = Self.item([Field(kind: .text, label: "Room", value: "12")])
        var form = try Self.reopened(item) { form in
            form[.stored(0)]?.value = "13"
        } theirs: {
            $0.fields[0].value = "13"
        }
        #expect(form.unapplied.isEmpty && !form.hasChanges)
        form[Self.first]?.label = "Desk"
        // Without the value again: both are asked about, in one entry.
        let next = try #require(form.reopened(on: item, opening: 2))
        #expect(next.unappliedDisplays.map { $0.copies.map(\.text) } == [["13", "Desk"]])
        #expect(next.unappliedDisplays.map(\.actions) == [[.use]])
    }

    @Test("a tag typed once is given back once, however often the item changed")
    func tagOnce() throws {
        var form = ItemEditorForm(Self.item([]))
        form.newTag = "mine"
        form.addTag()
        var now = form.opened
        now.notes = "theirs"
        let next = try #require(form.reopened(on: now, opening: 1))
        let stamp = GroupStamp(revision: Revision(version: 3, device: Forms.vaultID), seen: VersionVector([:]))
        now.conflicts[.tags] = [ConflictingValue(stamp: stamp, value: .tags(["other"]))]
        let last = try #require(next.reopened(on: now, opening: 2))
        #expect(last.unapplied.flatMap(\.typed).map(\.value) == ["mine"])
    }

    @Test("an added field gives back what was typed in it, by what each is, and no name that is only its kind")
    func copiesOfAdded() throws {
        let full = (0..<ItemEditorForm.maximumFields).map { Field(kind: .text, label: "\($0)", value: "x") }
        let form = try Self.reopened(Self.item([full[0]])) { form in
            for (kind, value) in [(FieldKind.totp, "GEZDGNBVGY3TQOJQ"), (.pin, "1234"), (.securityQuestion, "blue")] {
                guard let id = form.add(kind) else { continue }
                form[id]?.value = value
                if kind == .pin { form[id]?.label = "Door" }
                if kind == .securityQuestion { form[id]?.question = "Colour?" }
            }
        } theirs: {
            $0.fields = full
        }
        let copies = form.unappliedDisplays.map { $0.copies.map(\.id) }
        #expect(copies == [[.key], [.value, .name], [.value, .question]])
    }

    @Test("where there is room for one field more, it is the one added last")
    func roomForOne() throws {
        let fields = (0..<ItemEditorForm.maximumFields).map { Field(kind: .text, label: "\($0)", value: "x") }
        var form = try Self.reopened(Self.item([Field(kind: .text, label: "0", value: "x")])) { form in
            let id = form.add(.pin)
            if let id { form[id]?.value = "first" }
        } theirs: {
            $0.fields = fields
        }
        #expect(form.unappliedDisplays.map(\.note) == [ItemEditorForm.noRoom])
        form.remove(.stored(99, opening: 1))
        let added = form.add(.pin)
        form[try #require(added)]?.value = "last"
        var now = form.opened
        now.notes = "theirs"
        let next = try #require(form.reopened(on: now, opening: 2))
        #expect(next.rows.last?.value == "last" && next.rows.count == ItemEditorForm.maximumFields)
        #expect(next.unappliedDisplays.map { $0.yours?.text(revealed: true) } == ["first"])
    }

    @Test("each tag is on its own: the newest word about one is kept, and the item's having some is not forgotten")
    func tagsAreMerged() throws {
        var form = ItemEditorForm(Self.item { $0.tags = ["old", "stays"] })
        for tag in ["a", "b"] {
            form.newTag = tag
            form.addTag()
        }
        form.removeTag("old")
        // It has one of the two by now, and "old" no more; then the person takes "b" out again.
        var now = form.opened
        now.tags = ["a", "stays"]
        var next = try #require(form.reopened(on: now, opening: 1))
        #expect(Set(next.tags) == ["a", "b", "stays"] && next.unapplied.isEmpty)
        next.removeTag("b")
        now.tags = ["old", "stays", "b"]
        let last = try #require(next.reopened(on: now, opening: 2))
        #expect(Set(last.tags) == ["a", "b", "stays"] && last.unapplied.isEmpty, "b is theirs: nobody saw it here")
    }

    @Test("a field that is gone and had no value left is not offered: there would be nothing to add")
    func nothingToAdd() throws {
        let form = try Self.reopened(Self.item([Field(kind: .text, label: "Room", value: "12")])) { form in
            form[.stored(0)]?.value = ""
        } theirs: {
            $0.fields = []
        }
        let entry = try #require(form.unappliedDisplays.first)
        #expect(entry.actions.isEmpty && entry.note == ItemEditorForm.nothingToAdd && entry.copies.isEmpty)
    }

    @Test("each thing the person typed has a Copy that gives it whole and says what it is")
    func copied() throws {
        let question = Field(
            kind: .securityQuestion, label: "Question", value: "x", meta: [Field.questionKey: "Which?"])
        let fields = [
            Field(kind: .password, label: "Password", value: "old"), Field(kind: .pin, label: "PIN", value: "1"),
            question, Field(kind: .totp, label: "Code", value: "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"),
        ]
        let stamp = GroupStamp(revision: Revision(version: 3, device: Forms.vaultID), seen: VersionVector([:]))
        let form = try Self.reopened(Self.item(fields) { $0.tags = ["home", "old"] }) { form in
            form[.stored(0)]?.label = "Work password"
            form[.stored(1)]?.label = "Door"
            form[.stored(1)]?.value = "2"
            form[.stored(2)]?.question = "Who?"
            form[.stored(3)]?.value = "GEZDGNBVGY3TQOJQ"
            form.removeTag("old")
            for tag in ["b", "a"] {
                form.newTag = tag
                form.addTag()
            }
        } theirs: { item in
            for index in item.fields.indices { item.fields[index].label += "!" }
            item.fields[0].value = "theirs"
            item.conflicts[.tags] = [ConflictingValue(stamp: stamp, value: .tags(["other"]))]
        }
        let entries = form.unappliedDisplays
        #expect(entries.map(\.name) == ["Password!", "PIN!", "Question!", "Code!", "Tags"])
        #expect(entries.map { $0.copies.map(\.id) } == [[.name], [.value, .name], [.question], [.key], [.value]])
        for entry in entries {
            for copy in entry.copies where copy.id == .value {
                #expect(copy.text == entry.yours?.text(revealed: true))
            }
        }
        #expect(entries.last?.copies.map(\.text) == ["a, b, home"])
        // The code is what is shown, and the key is what they typed: the button says so.
        let code = try #require(entries.first { $0.name == "Code!" })
        #expect(code.yours?.oneTimeCode != nil && code.copies.first?.id.rawValue == "Copy My Key")
        #expect(code.copies.first?.text.contains("secret=GEZDGNBVGY3TQOJQ") == true)
    }

    @Test("an entry is called what its row in the form is, whatever else is listed, and one without a row comes after")
    func rowNames() throws {
        let fields = ["1", "2", "3"].map { Field(kind: .password, label: "Password", value: $0) }
        let named = Field(kind: .text, label: "Password 2", value: "x")
        var form = try Self.reopened(Self.item(fields + [named])) { form in
            for place in 0...2 { form[.stored(place)]?.value = "mine" }
        } theirs: { item in
            item.fields[1].value = "theirs"
            item.fields[2].value = "theirs"
            item.fields.remove(at: 0)
        }
        let rows = form.rowNames
        #expect(form.rows.map { rows[$0.id] } == ["Password", "Password 3", "Password 2"])
        #expect(form.unappliedDisplays.map(\.name) == ["Password 4", "Password", "Password 3"])
        form.apply(.use, to: try #require(form.unappliedDisplays.dropFirst().first).id)
        #expect(form.unappliedDisplays.map(\.name) == ["Password 4", "Password 3"], "no name changes with the list")
        form.apply(.use, to: try #require(form.unappliedDisplays.first).id)
        let added = try #require(form.rows.last?.id)
        #expect(form.rowNames[added] == "Password 4" && form.unappliedDisplays.map(\.name) == ["Password 3"])
    }

    @Test("two rows whose names read the same are numbered, whatever their bytes, and no number reads as another name")
    func namesReadAlike() {
        let labels = [
            "PIN", "PI\u{200B}N", "PIN\u{2060} 2", "pin", "PIN\u{A0}", "PIN  2", "PIN\u{A0}\u{200B}", "\u{200B}",
            "\u{2060}",
            "2",
        ]
        let form = ItemEditorForm(Self.item(labels.map { Field(kind: .pin, label: $0, value: "1") }))
        let names = form.rowNames
        #expect(
            form.rows.map { FieldWording.asRead(names[$0.id] ?? "") } == [
                "PIN", "PIN 3", "PIN 2", "pin", "PIN 4", "PIN  2", "PIN 5", "", "3", "2",
            ])
    }

    @Test("an entry with a long value on either side is said to be long, and no other")
    func long() throws {
        let lines = Array(repeating: "line", count: 8).joined(separator: "\n")
        for (mine, theirs) in [("short", lines), (lines, "short"), (String(repeating: "a", count: 401), "short")] {
            let form = try Self.reopened(Self.item(), mine: { $0.notes = mine }, theirs: { $0.notes = theirs })
            #expect(form.unappliedDisplays.map { $0.isLong(revealed: false) } == [true])
        }
        let form = try Self.reopened(Self.item(), mine: { $0.notes = "a\nb" }, theirs: { $0.notes = "c" })
        #expect(form.unappliedDisplays.map { $0.isLong(revealed: true) } == [false])
    }

    @Test("a long secret is said to be long only while it is shown")
    func longSecret() throws {
        let codes = Array(repeating: "code", count: 8).joined(separator: "\n")
        let form = try Self.reopened(Self.item([Field(kind: .password, label: "Password", value: "old")])) { form in
            form[.stored(0)]?.value = codes
        } theirs: { item in
            item.fields[0].value = "theirs"
        }
        #expect(form.unappliedDisplays.map { $0.isLong(revealed: false) } == [false])
        #expect(form.unappliedDisplays.map { $0.isLong(revealed: true) } == [true])
    }

    @Test("two entries of one name are told apart, and two values that read alike say that they differ")
    func names() throws {
        let fields = ["old", "older"].map { Field(kind: .password, label: "Password", value: $0) }
        let form = try Self.reopened(Self.item(fields)) { form in
            form[.stored(0)]?.value = "mine"
            form[.stored(1)]?.value = "mine"
        } theirs: { item in
            item.fields[0].value = "mine "
            item.fields[1].value = "theirs"
        }
        #expect(form.unappliedDisplays.map(\.name) == ["Password", "Password 2"])
        #expect(form.unappliedDisplays.map(\.yours?.details) == [[ConflictDisplay.unsaid], []])
    }

    @Test("an item without fields by now gets the ones added here, and no empty row beside them")
    func emptyRows() throws {
        let form = try Self.reopened(Self.item([])) { form in
            form[form.rows[1].id]?.value = "new password"
        } theirs: { item in
            item.notes = "changed"
        }
        #expect(form.rows.map(\.kind) == [.password] && form.item?.fields.map(\.value) == ["new password"])
        #expect(form.rows.allSatisfy { $0.isNew })
    }
}
