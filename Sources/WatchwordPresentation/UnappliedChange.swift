import Foundation
import WatchwordInterchange
import WatchwordModel
import WatchwordSync

/// One thing the person changed of an item that was itself changed since, with what that place held when they changed
/// it. Kept with the form once it was opened again: listed while the item does not have it, and in the item then only
/// once they say so.
struct UnappliedChange: Identifiable, Sendable, RedactedInLogs {
    /// The change, and what the person saw there before it.
    enum Part: Sendable, RedactedInLogs {
        case title(String, was: String)
        case websites(ItemEdits.Websites, was: [ServiceScope])
        case field(ItemEdits.FieldReference, ItemEdits.FieldEdit, was: Field)
        case removedField(ItemEdits.FieldReference, was: Field)
        case addedField(Field)
        case order([ItemEdits.Place], was: [ItemEdits.FieldReference])
        case tags(added: [String], removed: [String])
        /// `added`: the lines the person added or changed; `nil` where there are none.
        case notes(String, was: String, added: String?)
        case excludedFromSuggestions(Bool)
    }

    /// What a change is about: of what the person made of one part, the newest is what they mean.
    /// A field goes by its ID, whatever kind it became: a vault reads no item that has one ID twice.
    enum Subject: Hashable, Sendable {
        case title, websites, order, tags, notes, excludedFromSuggestions
        case field(UUID)
    }

    /// Its serial number also gives the entries their order, and with it the numbers of those of one name.
    var id: UnappliedDisplay.ID
    var part: Part
    /// The number of the form it was made in.
    let made: Int
    /// The form said it when it was opened, or the person used it: not listed, and judged again on the next version of
    /// the item, which may be without it.
    var isDone = false
    /// The person made another change of the same part later: this one never goes in by itself again.
    var isSuperseded = false
    /// Both values as they are shown. They are the same for as long as the form is, and long texts take time to read.
    var shown: ConflictDisplay?

    var subject: Subject {
        switch part {
        case .title: return .title
        case .websites: return .websites
        case .field(let reference, _, _), .removedField(let reference, _):
            return .field(reference.id)
        case .addedField(let field): return .field(field.id)
        case .order: return .order
        case .tags: return .tags
        case .notes: return .notes
        case .excludedFromSuggestions: return .excludedFromSuggestions
        }
    }

    /// The changes `edits` makes of the item `form` was opened on.
    static func all(of edits: ItemEdits, in form: ItemEditorForm) -> [Part] {
        let opened = form.opened
        var parts: [Part] = []
        if let title = edits.title { parts.append(.title(title, was: opened.title)) }
        if var websites = edits.websites {
            websites.shown = ItemEdits.Websites.adding(websites.shown, to: opened.scopes)
            parts.append(.websites(websites, was: opened.scopes))
        }
        for (reference, field) in zip(form.references, opened.fields) {
            if edits.removedFields.contains(reference) {
                parts.append(.removedField(reference, was: field))
            } else if let edit = edits.fields[reference] {
                parts.append(.field(reference, edit, was: field))
            }
        }
        parts += edits.addedFields.map(Part.addedField)
        // Last of the fields: it places the added ones too.
        if let order = edits.order { parts.append(.order(order, was: form.references)) }
        if !edits.addedTags.isEmpty || !edits.removedTags.isEmpty {
            parts.append(.tags(added: edits.addedTags, removed: edits.removedTags))
        }
        if let notes = edits.notes {
            let added = NoteText.linesAdded(to: opened.notes, in: notes)
            let isBlank = added.allSatisfy { EnteredText.trimmed($0).isEmpty }
            parts.append(.notes(notes, was: opened.notes, added: isBlank ? nil : added.joined(separator: "\n")))
        }
        if let excluded = edits.excludedFromSuggestions { parts.append(.excludedFromSuggestions(excluded)) }
        return parts
    }

    /// Where the part stands on the screen, which is also the order changes go in.
    var place: Int {
        switch part {
        case .title: return 0
        case .websites: return 1
        case .field, .removedField: return 2
        // After what makes room for it, and before the order, which places it too.
        case .addedField: return 3
        case .order: return 4
        case .tags: return 5
        case .notes: return 6
        case .excludedFromSuggestions: return 7
        }
    }

    /// What can hold more than one value at once (`Item.conflicts`); the order and the notes cannot.
    var group: ItemGroup? {
        switch part {
        case .title: return .title
        case .websites: return .scopes
        case .field(let reference, _, _), .removedField(let reference, _): return .field(reference.id)
        case .addedField(let field): return .field(field.id)
        case .tags: return .tags
        case .excludedFromSuggestions: return .excludedFromSuggestions
        case .order, .notes: return nil
        }
    }

    /// What the person typed, for an editor that can save nothing any more to give back.
    var typed: [(name: String, value: String, isSecret: Bool)] {
        switch part {
        case .title(let title, _): return [("Title", title, false)]
        case .websites(let websites, _): return [("Websites", websites.text, false)]
        case .notes(let notes, _, _): return [("Notes", notes, false)]
        case .tags(let added, _): return added.map { ("Tag", $0, false) }
        case .field(_, let edit, let field):
            let name = FieldWording.name(of: ItemEdits.apply(edit, to: field))
            return [
                edit.value.map { (name, $0, field.kind.isSecret) },
                edit.question.map { ("Question of \(name)", $0, false) },
                edit.label.map { ("\(FieldWording.name(field.kind)), name", $0, false) },
            ].compactMap { $0 }
        case .addedField(let field):
            let name = FieldWording.name(of: field)
            return [(name, field.value, field.kind.isSecret), ("Question of \(name)", field.question ?? "", false)]
        case .removedField, .order, .excludedFromSuggestions: return []
        }
    }
}

extension UnappliedChange.Part {
    /// Adds what an earlier change of the same says and this one does not.
    mutating func take(in earlier: Self) {
        switch (self, earlier) {
        case (.field(let reference, var edit, let was), .field(let other, let before, _)) where other == reference:
            edit.label = edit.label ?? before.label
            edit.value = edit.value ?? before.value
            edit.question = edit.question ?? before.question
            self = .field(reference, edit, was: was)
        case (.tags(let added, let removed), .tags(let addedBefore, let removedBefore)):
            let named = Set((added + removed).map { $0.lowercased() })
            self = .tags(
                added: added + addedBefore.filter { !named.contains($0.lowercased()) },
                removed: removed + removedBefore.filter { !named.contains($0.lowercased()) })
        case (.order(let order, let was), .order(let before, _)):
            // Nothing was moved since: then only what they moved is theirs, not where the item's other fields came.
            let named = Set(order)
            let unmoved =
                was.map(ItemEdits.Place.existing).filter(named.contains)
                + order.filter { place in
                    if case .added = place { true } else { false }
                }
            if ItemEdits.arranged(unmoved, by: before, place: { $0 }) == order { self = .order(before, was: was) }
        default: break
        }
    }
}

/// A change the item could not take, as the screen shows it: what the person made of the part, what it holds now, and
/// what they can do about it.
public struct UnappliedDisplay: Identifiable, Sendable, RedactedInLogs {
    public enum Action: String, Sendable, CaseIterable {
        case use = "Use Mine"
        case addBelow = "Add Mine Below"
        case remove = "Remove It"
    }

    /// Something the person typed, and a button that gives it back: whole, and named for what it is where that is not
    /// the value shown as theirs. A one-time code is shown as its code, and what they typed is its key.
    public struct Copy: Sendable, Identifiable, RedactedInLogs {
        public enum Kind: String, Sendable {
            case value = "Copy Mine"
            case key = "Copy My Key"
            case question = "Copy My Question"
            case name = "Copy My Name"
        }
        public let id: Kind
        public let text: String
    }

    /// Another for each form (`ItemEditorForm.opening`): what the item has now may be another secret in the next one,
    /// and a screen that shows it on request was asked for this one.
    public struct ID: Hashable, Sendable {
        let serial: Int
        let opening: Int
    }

    public let id: ID
    /// A field's is the one its row in the form has (`ItemEditorForm.rowNames`), or would have, once it is added.
    public let name: String
    /// What the part would be with Use Mine; `nil` for an order of the fields, which has no words.
    public let yours: ConflictDisplay.Choice?
    /// What the item has now; `nil` for a field it never had.
    public let now: ConflictDisplay.Choice?
    /// Whether anything of either is hidden until the person asks.
    public let hasSecret: Bool
    /// One for each thing they typed here; none for a removal, an order or a switch.
    public let copies: [Copy]
    public let actions: [Action]
    /// Why there is no action, or what one of them does.
    public let note: String?

    /// Whether either value, as it is on the screen, is longer than a few lines: the buttons are below both. A hidden
    /// one is not, however long it is.
    public func isLong(revealed isRevealed: Bool) -> Bool {
        [yours, now].contains { choice in
            guard let text = choice?.text(revealed: isRevealed) else { return false }
            return text.utf8.count > 400 || text.unicodeScalars.lazy.filter { $0 == "\n" }.count > 6
        }
    }
}

// MARK: - Going on after a refused save

extension ItemEditorForm {
    /// The form opened again on `item`, the item as it is now (docs/02-architecture.md §15).
    ///
    /// **The rule: a change made over an item that has changed since reaches it only where nobody else touched that
    /// part, or where the person says so having been shown what it replaces. Of what they made of one part, the newest
    /// is what they mean: an earlier change never goes in by itself over a newer one.** What still fits is in the new
    /// form as if typed there; a change the item already holds is done; everything else is listed beside it
    /// (`unapplied`). Every change is judged against what the person saw when they made it, however often the item
    /// changes again, those that were done too. So what is saved is always a draft made from `item`. `nil` while
    /// something here cannot be saved as it is.
    func reopened(on item: Item, opening: Int, newID: () -> UUID = { UUID() }) -> ItemEditorForm? {
        guard let edits else { return nil }
        var form = ItemEditorForm(item, opening: opening, newID: newID)
        form.nextSerial = nextSerial
        // The two rows an item without fields starts with, where the person's own come instead.
        if !edits.addedFields.isEmpty { form.removeUntouchedRows() }
        let all = everyChange(edits, serial: &form.nextSerial, opening: opening)
        let newest = Dictionary(all.map { ($0.subject, $0.made) }, uniquingKeysWith: max)
        // Newest first, so that where there is room for one field more it is the one added last.
        for var change in all.sorted(by: { ($0.place, -$0.made, $0.id.serial) < ($1.place, -$1.made, $1.id.serial) }) {
            if let latest = newest[change.subject], latest > change.made { change.isSuperseded = true }
            change.isDone = form.holds(change)
            if !change.isDone, form.fits(change), form.mayUse(change) {
                form.use(change, newID: newID)
                change.isDone = true
            }
            change.shown = change.isDone ? nil : form.shown(change)
            form.changes.append(change)
        }
        form.changes.sort { ($0.place, $0.id.serial) < ($1.place, $1.id.serial) }
        return form
    }

    /// All that the person made, for the form opened next: what `edits` says, and what was there before it, as far as
    /// this form still says it or lists it.
    private func everyChange(_ edits: ItemEdits, serial: inout Int, opening: Int) -> [UnappliedChange] {
        var all = UnappliedChange.all(of: edits, in: self).map { part in
            defer { serial += 1 }
            return UnappliedChange(
                id: UnappliedDisplay.ID(serial: serial, opening: opening), part: part, made: self.opening)
        }
        var newest = Dictionary(
            all.enumerated().map { ($0.element.subject, $0.offset) }, uniquingKeysWith: { first, _ in first })
        for change in changes.sorted(by: { ($1.made, $0.id.serial) < ($0.made, $1.id.serial) }) {
            let isListed = !change.isDone && !holds(change)
            // Changed here again, or only still said here: either way it keeps its place on the list.
            if !isListed, let place = newest[change.subject], all[place].made == self.opening,
                all[place].id.serial > change.id.serial
            {
                all[place].id = UnappliedDisplay.ID(serial: change.id.serial, opening: opening)
            }
            guard let part = isListed ? change.part : stillSaid(change) else { continue }
            // Said here still, and changed here too: the two are one. Each tag is on its own, listed or not.
            if let place = newest[change.subject],
                change.subject == .tags || !isListed && all[place].made == self.opening
            {
                all[place].part.take(in: part)
                continue
            }
            if newest[change.subject] == nil { newest[change.subject] = all.count }
            var kept = UnappliedChange(
                id: UnappliedDisplay.ID(serial: change.id.serial, opening: opening), part: part, made: change.made)
            kept.isSuperseded = change.isSuperseded || movesAddedRows(part)
            all.append(kept)
        }
        // Added fields go in by their numbers, so those here share theirs out again in the order of their rows.
        let added = all.indices.filter { all[$0].place == 3 && all[$0].made == self.opening }
        for (index, serial) in zip(added, added.map({ all[$0].id.serial }).sorted()) {
            all[index].id = UnappliedDisplay.ID(serial: serial, opening: opening)
        }
        return all
    }

    /// Whether an order given before would move the fields added here, which stand where the person has them now. Moving
    /// only those is no order of the item's fields (`ItemEdits.order`), but it is the newer word about the order.
    private func movesAddedRows(_ part: UnappliedChange.Part) -> Bool {
        guard case .order(let before, _) = part else { return false }
        let added = rows.filter(\.isNew).map(name(of:))
        return ItemEdits.arranged(added, by: before) { $0 } != added
    }

    /// What of a change that was done this form still says; what it does not, the person has changed since.
    private func stillSaid(_ change: UnappliedChange) -> UnappliedChange.Part? {
        switch change.part {
        case .field(let reference, var edit, let was):
            guard let row = row(at: indices[reference]) else { return nil }
            if let label = edit.label, !sameText(label, row.label) { edit.label = nil }
            if let value = edit.value, !sameText(value, row.value) { edit.value = nil }
            if let question = edit.question, !sameText(question, row.question) { edit.question = nil }
            return edit.isEmpty ? nil : .field(reference, edit, was: was)
        case .tags(let added, let removed):
            let here = Set(tags.map { $0.lowercased() })
            let still = (
                added.filter { here.contains($0.lowercased()) }, Self.tags(removed, notIn: tags)
            )
            return still.0.isEmpty && still.1.isEmpty ? nil : .tags(added: still.0, removed: still.1)
        case .order(let mine, let was):
            if holds(change) { return change.part }
            // The person moved a field since. Of the order before, that of the item's own fields may stand yet; where
            // the added ones go, only their rows say now.
            let own = mine.filter { if case .existing = $0 { true } else { false } }
            let saysNothing = was.map(ItemEdits.Place.existing).filter(Set(own).contains) == own
            return !saysNothing && keepsOrder(own) ? .order(own, was: was) : nil
        default: return holds(change) ? change.part : nil
        }
    }

    /// Whether `item` reads as the one this form was opened on: another version of it, and nothing a person could see.
    func reads(as item: Item) -> Bool {
        sameText(opened.title, item.title) && sameText(opened.notes, item.notes) && opened.scopes == item.scopes
            && opened.excludedFromSuggestions == item.excludedFromSuggestions && opened.archived == item.archived
            && opened.isTrashed == item.isTrashed && ItemGroupValue.tags(opened.tags) == .tags(item.tags)
            && references == ItemEdits.references(to: item.fields)
            && zip(opened.fields, item.fields).allSatisfy(Self.reads)
            && conflicts == Set(ItemMerge.conflicts(of: item).keys)
    }

    /// Whether two fields are the same to a person: what AutoFill noted of a site's report is not shown.
    private static func reads(_ a: Field, as b: Field) -> Bool {
        sameText(a.label, b.label) && sameText(a.value, b.value) && sameText(a.question ?? "", b.question ?? "")
            && a.usedRecoveryCodeIndices == b.usedRecoveryCodeIndices
    }

    /// What the item could not take, without what the form has come to hold since: typed again by hand, it is no
    /// longer left out.
    var unapplied: [UnappliedChange] { changes.filter { !$0.isDone && !holds($0) } }

    // MARK: Judging one change

    /// The row of the field a change is about, and `nil` once the item has it no more. A field that became another
    /// kind under the same ID is still the one to take out, and not one to write into.
    private func index(of reference: ItemEdits.FieldReference) -> Int? {
        indices[reference] ?? indicesByID[reference.id].flatMap { opened.fields[$0].kind == reference.kind ? nil : $0 }
    }

    private func row(at index: Int?) -> EditorRow? {
        index.flatMap { self[.stored($0, opening: opening)] }
    }

    /// Whether the form says already what the change would make it say.
    private func holds(_ change: UnappliedChange) -> Bool {
        switch change.part {
        case .title(let mine, _): return sameText(title, mine)
        case .websites(let mine, _):
            if sameText(websites, mine.text) { return true }
            let edited = ItemEdits.Websites(text: websites, shown: shownScopes)
            let scopes = sameText(websites, openedWebsites) ? opened.scopes : edited.scopes(over: opened.scopes)
            return mine.scopes(over: opened.scopes) == scopes
        case .field(let reference, let edit, _):
            guard let row = row(at: indices[reference]) else { return false }
            return edit.label.map { sameText($0, row.label) } != false
                && edit.value.map { sameText($0, row.value) } != false
                && edit.question.map { sameText($0, row.question) } != false
        case .removedField(let reference, _): return row(at: index(of: reference)) == nil
        case .addedField(let field):
            return indicesByID[field.id].map {
                opened.fields[$0].kind == field.kind && Self.reads(opened.fields[$0], as: field)
            } ?? false
        case .order(let mine, let was):
            // Over the fields it was made of it can go in, so it holds only where that would move no row: it may name
            // one that is gone, and not name one that came. Otherwise what counts is the rows both have.
            return references == was ? !movesRows(mine) : keepsOrder(mine)
        case .tags(let added, let removed):
            return added.allSatisfy(hasTag) && Self.tags(removed, notIn: tags).count == removed.count
        case .notes(let mine, _, _): return sameText(notes, mine)
        case .excludedFromSuggestions(let mine): return excludedFromSuggestions == mine
        }
    }

    /// Whether the rows that `order` names stand in it.
    private func keepsOrder(_ order: [ItemEdits.Place]) -> Bool {
        let here = rows.map(name(of:))
        let (named, present) = (Set(order), Set(here))
        return here.filter(named.contains) == order.filter(present.contains)
    }

    /// Whether putting the rows in `order` would move one.
    private func movesRows(_ order: [ItemEdits.Place]) -> Bool {
        let here = rows.map(name(of:))
        return ItemEdits.arranged(here, by: order) { $0 } != here
    }

    /// Whether the item has there what the person saw when they made the change.
    private func fits(_ change: UnappliedChange) -> Bool {
        switch change.part {
        case .title(_, let was): return sameText(opened.title, was)
        case .websites(_, let was): return opened.scopes == was
        case .field(let reference, _, let was), .removedField(let reference, let was):
            return indices[reference].map { Self.reads(opened.fields[$0], as: was) } ?? false
        case .order(_, let was): return references == was
        case .notes(_, let was, _): return sameText(opened.notes, was)
        case .addedField, .tags, .excludedFromSuggestions: return true
        }
    }

    /// Whether the change can go in now. Never over what the person typed since, and never into a part in conflict,
    /// which only a choice on the item's screen settles.
    private func mayUse(_ change: UnappliedChange) -> Bool { reasonToKeepOut(change) == nil }

    private func reasonToKeepOut(_ change: UnappliedChange) -> String? {
        if let group = change.group, conflicts.contains(group) {
            return copies(of: change).isEmpty ? Self.conflictKeepsOut : Self.conflictKeepsOutCopy
        }
        if change.isSuperseded { return Self.changedAgain }
        let isAsRead: Bool
        switch change.part {
        case .title: isAsRead = sameText(title, opened.title)
        case .websites: isAsRead = sameText(websites, openedWebsites)
        case .notes: isAsRead = sameText(notes, opened.notes)
        case .field(let reference, let edit, let was):
            guard let index = indices[reference] else {
                guard Self.addableKinds.contains(reference.kind) else { return Self.passkeyIsGone }
                if ItemEdits.apply(edit, to: was).value.isEmpty { return Self.nothingToAdd }
                return mayAddField ? nil : Self.noRoom
            }
            isAsRead = row(at: index)?.isAsRead == true
        case .removedField(let reference, _): isAsRead = row(at: index(of: reference))?.isAsRead == true
        case .addedField: return mayAddField ? nil : Self.noRoom
        case .order(_, let was): return references == was ? nil : Self.orderIsLost
        case .tags, .excludedFromSuggestions: return nil
        }
        return isAsRead ? nil : Self.changedAgain
    }

    static let passkeyIsGone = "This passkey was removed. Only its site can make another."
    static let noRoom = "An item can have \(maximumFields) fields. Remove one to add this one."
    static let orderIsLost =
        "The order you gave the fields was not kept: other fields were added, removed or moved meanwhile."
    static let nothingToAdd = "This field was removed, and it had no value to add again."
    static let changedAgain = "You changed or removed this again later. This is the earlier change."
    /// The item's screen offers the person's own value only where another device wrote the same.
    static let conflictKeepsOutCopy =
        "The item already has more than one value here. Copy yours, save or cancel, then choose on the item's screen. "
        + "If yours is not offered there, choose one and then change it."
    static let conflictKeepsOut =
        "The item already has more than one value here. Save or cancel, choose on the item's screen, then make your "
        + "change again there if it is still needed."
    static let whatIsAdded = "Add Mine Below adds only the lines you wrote or changed."

    // MARK: Using one

    private mutating func use(_ change: UnappliedChange, newID: () -> UUID) {
        switch change.part {
        case .title(let mine, _): title = mine
        case .websites(let mine, _):
            shownScopes = mine.shown
            websites = mine.text
        case .field(let reference, let edit, let was):
            guard var row = row(at: indices[reference]) else {
                add(ItemEdits.apply(edit, to: was), asNew: newID())
                return
            }
            if let label = edit.label { row.label = label }
            if let value = edit.value { row.value = value }
            if let question = edit.question { row.question = question }
            self[row.id] = row
        case .removedField(let reference, _):
            if let row = row(at: index(of: reference)) { remove(row.id) }
        case .addedField(let field):
            if indicesByID[field.id] == nil { add(field) } else { add(field, asNew: newID()) }
        case .order(let mine, _): arrange(mine)
        case .tags(let added, let removed):
            tags = Self.tags(tags, notIn: removed)
            for tag in added where !hasTag(tag) { tags.append(tag) }
        case .notes(let mine, _, _): notes = mine
        case .excludedFromSuggestions(let mine): excludedFromSuggestions = mine
        }
    }

    /// A field the item has no more comes back as another one: its ID stays with what became of it.
    private mutating func add(_ field: Field, asNew id: UUID) {
        add(Field(id: id, kind: field.kind, label: field.label, value: field.value, meta: field.meta))
    }

    /// The person chose what to do with an entry. Nothing where that is not offered any more.
    public mutating func apply(
        _ action: UnappliedDisplay.Action, to id: UnappliedDisplay.ID, newID: () -> UUID = { UUID() }
    ) {
        guard let index = changes.firstIndex(where: { $0.id == id && !$0.isDone }),
            actions(for: changes[index]).contains(action)
        else { return }
        let change = changes[index]
        changes[index].isDone = true
        if action == .addBelow, case .notes(_, _, let added?) = change.part {
            notes = notes.isEmpty ? added : notes + "\n" + added
        } else {
            use(change, newID: newID)
        }
    }

    // MARK: What is shown

    private func actions(for change: UnappliedChange) -> [UnappliedDisplay.Action] {
        guard mayUse(change) else { return [] }
        switch change.part {
        case .removedField: return [.remove]
        case .notes(_, _, _?): return [.use, .addBelow]
        default: return [.use]
        }
    }

    /// What the form was opened again for, said at its top; `nil` in the first one.
    public var reopenedMessage: String? {
        guard opening > 0 else { return nil }
        let start = "Nothing was saved yet. This item was changed somewhere else after you opened it here. It is shown "
        return start
            + (unapplied.isEmpty
                ? "as it is now, with your changes in it. Look it over, then press Save."
                : "as it is now, with those of your changes in it that still fit. The others are listed below and "
                    + "are not in it. Look it over, then press Save.")
    }

    public var unappliedDisplays: [UnappliedDisplay] {
        let changes = unapplied
        guard !changes.isEmpty else { return [] }
        var names = FieldNames()
        let rows = rowNames(&names)
        // A field with no row would come after them all.
        let added = names.add(changes.compactMap { change in newField(change).map(FieldWording.name(of:)) })
        var next = added.makeIterator()
        return changes.map { change in
            let name = newField(change) == nil ? rowID(of: change).flatMap { rows[$0] } : next.next()
            return display(change, name: name)
        }
    }

    /// The row a change of a field is about.
    private func rowID(of change: UnappliedChange) -> EditorRow.ID? {
        switch change.part {
        case .field(let reference, _, _), .removedField(let reference, _):
            return index(of: reference).map { .stored($0, opening: opening) }
        default: return nil
        }
    }

    /// The field Use Mine would add as a new one.
    private func newField(_ change: UnappliedChange) -> Field? {
        switch change.part {
        case .addedField(let field): return field
        case .field(let reference, let edit, let was) where indices[reference] == nil:
            return ItemEdits.apply(edit, to: was)
        default: return nil
        }
    }

    private func display(_ change: UnappliedChange, name: String?) -> UnappliedDisplay {
        let shown = change.shown
        let actions = actions(for: change)
        return UnappliedDisplay(
            id: change.id, name: name ?? shown?.name ?? "Field order", yours: shown?.choices.first,
            now: shown.flatMap { $0.choices.count > 1 ? $0.choices[1] : nil }, hasSecret: shown?.hasSecret == true,
            copies: copies(of: change), actions: actions,
            note: reasonToKeepOut(change) ?? (actions.contains(.addBelow) ? Self.whatIsAdded : nil))
    }

    private func copies(of change: UnappliedChange) -> [UnappliedDisplay.Copy] {
        let texts: [(UnappliedDisplay.Copy.Kind, String?)]
        switch change.part {
        case .title(let mine, _): texts = [(.value, mine)]
        case .websites(let mine, _):
            let hosts = mine.scopes(over: opened.scopes).map { HostText.ascii($0.host) }
            texts = [(.value, hosts.joined(separator: ", "))]
        case .tags(let added, let removed):
            texts = [(.value, opened.tags.subtracting(removed).union(added).sorted().joined(separator: ", "))]
        case .notes(let mine, _, _): texts = [(.value, mine)]
        case .field(let reference, let edit, _):
            texts = [
                (reference.kind == .totp ? .key : .value, edit.value), (.question, edit.question), (.name, edit.label),
            ]
        case .addedField(let field):
            let isNamed = !sameText(field.label, FieldWording.name(field.kind))
            texts = [
                (field.kind == .totp ? .key : .value, field.value), (.question, field.question),
                (.name, isNamed ? field.label : nil),
            ]
        case .removedField, .order, .excludedFromSuggestions: texts = []
        }
        return texts.compactMap { kind, text in
            text.flatMap { $0.isEmpty ? nil : UnappliedDisplay.Copy(id: kind, text: $0) }
        }
    }

    /// What the part would be with the change, then what the item has.
    private func shown(_ change: UnappliedChange) -> ConflictDisplay? {
        let values: [ItemGroupValue]
        switch change.part {
        case .title(let mine, _): values = [.title(mine), .title(opened.title)]
        case .websites(let mine, _):
            values = [.scopes(mine.scopes(over: opened.scopes)), .scopes(opened.scopes)]
        case .field(let reference, let edit, let was):
            let now = index(of: reference).map { opened.fields[$0] }
            let base = now?.kind == reference.kind ? now : was
            values = [.field(ItemEdits.apply(edit, to: base ?? was)), .field(now)]
        case .removedField(let reference, _):
            values = [.field(nil), .field(index(of: reference).map { opened.fields[$0] })]
        case .addedField(let field): values = [.field(field)]
        // Its row and its reason say it all.
        case .order: return nil
        case .tags(let added, let removed):
            values = [.tags(opened.tags.subtracting(removed).union(added)), .tags(opened.tags)]
        case .notes(let mine, _, _):
            // Shown as any other text of the item is, under an ID that names nothing.
            values = [mine, opened.notes].map {
                .field(Field(id: opened.id, kind: .text, label: "Notes", value: $0))
            }
        case .excludedFromSuggestions(let mine):
            values = [.excludedFromSuggestions(mine), .excludedFromSuggestions(opened.excludedFromSuggestions)]
        }
        // The notes are no group of their own. The group only names what is shown, and a field's name is its label.
        return ConflictDisplay(group: change.group ?? .field(opened.id), values: values)
    }
}
