import Foundation
import WatchwordInterchange
import WatchwordKit
import WatchwordModel
import WatchwordSync

/// Why something in the editor cannot be saved as it is, beside the row it is about. Fixed sentences, which hold
/// nothing of what was typed: an `OTPAuthError` can carry part of a key.
public enum EditorRefusal: Hashable, Sendable {
    /// A new row with a name or a question, and no value.
    case noValue
    /// Not a code's setup link or key, whatever the reason.
    case notAKey, keyTooLong, keyTooShort, counterBased, unsupportedCode
    case valueTooLong, labelTooLong, questionTooLong

    public var message: String {
        switch self {
        case .noValue: return "Enter a value, or remove this row."
        case .notAKey:
            return "This is not a one-time code's key. Paste the setup link (it begins with otpauth://) or the key the "
                + "site shows, which has only letters and the digits 2 to 7."
        case .keyTooLong: return "This key is too long to be one that makes one-time codes."
        case .keyTooShort: return "This key is too short. Copy all of it from the site."
        case .counterBased:
            return "This key makes codes by counting, not by the clock (HOTP). Watchword makes only codes that change "
                + "with the time."
        case .unsupportedCode: return "This setup link asks for codes of a kind Watchword does not make."
        case .valueTooLong:
            return "This is longer than the \(ItemEditorForm.maximumValueBytes / 1024) KB a value may hold."
        case .labelTooLong: return "This name is too long."
        case .questionTooLong: return "This question is too long."
        }
    }

    init(_ error: any Error) {
        switch error as? OTPAuthError {
        case .tooLong: self = .keyTooLong
        case .secretLength(let count):
            self = count > OTPParameters.secretLengthRange.upperBound ? .keyTooLong : .keyTooShort
        case .unsupportedType(let type) where type == "hotp": self = .counterBased
        case .unsupportedType, .unsupportedAlgorithm, .digitsOutOfRange, .periodOutOfRange, .duplicateParameter:
            self = .unsupportedCode
        case .notAnOTPAuthURI, .missingSecret, .malformedSecret, nil: self = .notAKey
        }
    }
}

/// One field of the item, or one the person is adding, as the editor shows it.
public struct EditorRow: Identifiable, Sendable, RedactedInLogs {
    /// A row's own identity: the place a field was read from, or the ID of the field being added. The place says which
    /// field was edited whatever the item holds: a vault reads no item with one field ID twice (`ItemMerge.canonical`),
    /// but nothing in `Item` rules it out.
    ///
    /// With it goes the form's own number (`ItemEditorForm.opening`): in a form opened again on the item as it is now,
    /// the same place can hold another field, and nothing kept by ID of a row before, such as that its secret is shown,
    /// may be taken for that one's.
    public enum ID: Hashable, Sendable {
        case stored(Int, opening: Int = 0)
        case added(UUID, opening: Int = 0)
    }

    public let id: ID
    /// Chosen once, when the field is added; no control changes it.
    public let kind: FieldKind
    /// Another device wrote another value at the same time, and the person has not chosen: nothing here changes the
    /// field until they have, on the item's own screen. An edit would settle it for the value shown and put the other
    /// where no screen shows it (`Item.retainedValues`).
    public let isInConflict: Bool

    public var label: String {
        didSet { if isInConflict { label = oldValue } }
    }
    /// Empty for a passkey, which is not edited: nothing of its key comes this far.
    public var value: String {
        didSet {
            if !mayEditValue { value = oldValue }
            if value.contains(where: \.isNewline) { isMultiline = true }
        }
    }
    /// The question a security answer is to.
    public var question: String {
        didSet { if isInConflict || kind != .securityQuestion { question = oldValue } }
    }
    /// Whether the value has to be shown in a control of several lines: one that held a line break since the editor
    /// opened. A one-line control would drop the breaks, and a secure one shows none.
    public private(set) var isMultiline: Bool

    /// The field as it was read; for one being added, what its row began with.
    let origin: Field

    init(stored field: Field, at index: Int, isInConflict: Bool, opening: Int = 0) {
        id = .stored(index, opening: opening)
        kind = field.kind
        self.isInConflict = isInConflict
        label = field.label
        value = field.kind == .passkey ? "" : field.value
        question = field.question ?? ""
        isMultiline = Self.isList(field.kind) || field.value.contains(where: \.isNewline)
        origin = field
    }

    /// An empty row for a new field.
    init(adding kind: FieldKind, id: UUID, opening: Int = 0) {
        self.init(adding: Field(id: id, kind: kind, label: FieldWording.name(kind), value: ""), opening: opening)
    }

    /// A row for a new field that is filled in already.
    init(adding field: Field, opening: Int) {
        id = .added(field.id, opening: opening)
        kind = field.kind
        isInConflict = false
        label = field.label
        value = field.value
        question = field.question ?? ""
        isMultiline = Self.isList(field.kind) || field.value.contains(where: \.isNewline)
        origin = field
    }

    private static func isList(_ kind: FieldKind) -> Bool { kind == .recoveryCodes }

    public var isNew: Bool {
        if case .added = id { true } else { false }
    }
    public var mayEditValue: Bool { !isInConflict && kind != .passkey }
    /// Passkeys are listed, and never as their key.
    public var passkey: PasskeyDisplay? {
        guard kind == .passkey, case .passkey(let display) = FieldDisplay(origin).content else { return nil }
        return display
    }

    /// The name the row goes by, in the question that confirms removing it and beside its buttons.
    public var name: String {
        FieldWording.name(of: Field(id: origin.id, kind: kind, label: label, value: ""))
    }

    /// What is said in the value's own control while it is empty. Beside a question, the row's name would not say which
    /// of the two boxes takes the answer, and an answer typed as the question is not hidden.
    public var valueName: String { kind == .securityQuestion ? "Answer" : name }

    /// Whether the value is compared by a machine, or is a secret, so that every character has to be stored as it was
    /// typed: the control then asks the system for no smart punctuation either, which makes two hyphens a dash.
    public var isTypedExactly: Bool {
        switch kind {
        case .username, .email, .phoneNumber, .password, .totp, .passkey, .securityQuestion, .apiKey, .pin,
            .recoveryCodes, .accountNumber, .url, .custom:
            return true
        case .date, .text:
            return false
        }
    }

    /// What a Copy button beside a secret gives. One shown in a control that can be edited can be selected, and the
    /// system's own Copy keeps it for any time and any device (F5.6): this is the way that does not.
    public var copied: String? {
        kind.isSecret && mayEditValue && !value.isEmpty ? value : nil
    }

    /// Whether a one-time code as it was stored makes no code (and is kept until it is changed), where a key can be
    /// typed in its place.
    public var isUnusable: Bool {
        guard kind == .totp, mayEditValue, !origin.value.isEmpty, sameText(value, origin.value) else { return false }
        return OneTimeCodeDisplay(origin).problem != nil
    }

    /// A row added and left as it was: it adds nothing.
    var isUntouched: Bool {
        guard isNew, value.isEmpty, question.isEmpty else { return false }
        return label.isEmpty || sameText(label, FieldWording.name(kind))
    }

    /// Whether nothing was typed here: the row says what it began with.
    var isAsRead: Bool {
        sameText(label, origin.label) && sameText(question, origin.question ?? "")
            && (kind == .passkey || sameText(value, origin.value))
    }

    /// The value as it would be stored, or why it cannot be.
    func storedValue() -> Result<String, EditorRefusalError> {
        if sameText(value, origin.value) { return .success(value) }
        guard ItemEditorForm.isWithin(ItemEditorForm.maximumValueBytes, value, was: origin.value) else {
            return .failure(EditorRefusalError(refusal: .valueTooLong))
        }
        guard kind == .totp, !value.isEmpty else { return .success(value) }
        do {
            return .success(try OTPParameters.canonicalURI(from: value))
        } catch {
            return .failure(EditorRefusalError(refusal: EditorRefusal(error)))
        }
    }

    /// Why the row cannot be saved as it is.
    public var refusal: EditorRefusal? {
        if isInConflict || isUntouched { return nil }
        let limit = ItemEditorForm.maximumNameBytes
        if !ItemEditorForm.isWithin(limit, label, was: origin.label) { return .labelTooLong }
        if !ItemEditorForm.isWithin(limit, question, was: origin.question) { return .questionTooLong }
        if isNew, value.isEmpty { return .noValue }
        guard mayEditValue, case .failure(let error) = storedValue() else { return nil }
        return error.refusal
    }
}

struct EditorRefusalError: Error {
    let refusal: EditorRefusal
}

/// Byte for byte: `==` takes one letter in two spellings for the same.
func sameText(_ a: String, _ b: String) -> Bool {
    ListMeter.note()
    return a.utf8.elementsEqual(b.utf8)
}

/// What the item editor shows of an item, and the item it saves (PRD F1.2).
///
/// **The rule: the editor writes what the person changed, to the place it was read from, over the item they were shown,
/// and nothing else.** Every field is a row that remembers the place it was read from, so an unchanged item is the same
/// item, byte for byte, whatever it holds. What changed is `edits`, and the item to save is that applied to the item
/// opened: there is no other way out.
public struct ItemEditorForm: Sendable, RedactedInLogs {
    /// What may be typed here. A value already longer, from an import or another device, is kept, or shortened, and
    /// never cut.
    public static let maximumValueBytes = 16 * 1024
    public static let maximumNameBytes = 1024
    public static let maximumFields = 100
    public static let maximumTags = 100

    /// The kinds a person can add, in the order they are offered. A passkey is made by a site.
    public static let addableKinds: [FieldKind] = [
        .username, .email, .password, .totp, .recoveryCodes, .securityQuestion, .pin, .phoneNumber, .accountNumber,
        .apiKey, .url, .date, .text, .custom,
    ]

    /// Bound to the item itself: shown and written back as they are.
    public var title: String {
        didSet { if isInConflict(.title) { title = oldValue } }
    }
    public var notes: String
    public var excludedFromSuggestions: Bool {
        didSet { if isInConflict(.excludedFromSuggestions) { excludedFromSuggestions = oldValue } }
    }
    /// The hosts of the item's scopes, separated by commas.
    public var websites: String {
        didSet { if isInConflict(.scopes) { websites = oldValue } }
    }
    public var rows: [EditorRow] {
        ListMeter.note(list.count)
        return list
    }
    private var list: [EditorRow] = []
    /// Where each row stands, kept with the list, so that what one row asks is not a search of them all: a screen asks
    /// for every row at every drawing, and an import or another member can have made very many.
    private var places: [EditorRow.ID: Place] = [:]
    private var passwords: [Int] = []

    private struct Place {
        let index: Int
        let ordinal: Int
    }

    /// The item's tags, those it had as they are stored.
    public internal(set) var tags: [String]
    /// What is typed where a tag is added. It counts as added when the item is saved: typed text is never dropped.
    public var newTag = "" {
        didSet { if isInConflict(.tags) { newTag = oldValue } }
    }

    public var vaultID: UUID { opened.vaultID }
    /// The item is made here: no vault holds it yet.
    public var isNewItem: Bool { opened.version == 0 }

    /// What the person changed before this form was opened on the item as it is now: what it could not take, because
    /// the same part was changed elsewhere, and what it had or took.
    var changes: [UnappliedChange] = []
    var nextSerial = 0
    /// See `ItemEdits.Websites.shown`.
    var shownScopes: [ServiceScope] = []

    let opened: Item
    let openedWebsites: String
    let conflicts: Set<ItemGroup>
    /// Which form of the editor's this is, from 0: another each time it was opened again on the item as it is now
    /// (`reopened`). What a screen keeps of a form it keeps under this number, or under a row's ID, which holds it.
    public let opening: Int
    /// The item's fields, each as an edit names it, and where each stands.
    let references: [ItemEdits.FieldReference]
    let indices: [ItemEdits.FieldReference: Int]
    /// Where the first field of each ID stands, whatever its kind.
    let indicesByID: [UUID: Int]

    /// `item` as the person was shown it. One with no field at all, as a new one is, starts with a row for a user name
    /// and one for a password; left empty, they add nothing.
    public init(_ item: Item, opening: Int = 0, newID: () -> UUID = { UUID() }) {
        self.opening = opening
        references = ItemEdits.references(to: item.fields)
        indices = Dictionary(uniqueKeysWithValues: references.enumerated().map { ($0.element, $0.offset) })
        indicesByID = Dictionary(
            item.fields.enumerated().map { ($0.element.id, $0.offset) }, uniquingKeysWith: { first, _ in first })
        let conflicts = Set(ItemMerge.conflicts(of: item).keys)
        self.conflicts = conflicts
        opened = item
        title = item.title
        notes = item.notes
        excludedFromSuggestions = item.excludedFromSuggestions
        openedWebsites = item.scopes.map(\.host).joined(separator: ", ")
        websites = openedWebsites
        tags = item.tags.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
        list = item.fields.enumerated().map { index, field in
            EditorRow(stored: field, at: index, isInConflict: conflicts.contains(.field(field.id)), opening: opening)
        }
        if list.isEmpty {
            list = [.username, .password].map { EditorRow(adding: $0, id: newID(), opening: opening) }
        }
        place()
    }

    /// After the list was changed. A row's kind never does.
    private mutating func place() {
        var counts: [FieldKind: Int] = [:]
        places = [:]
        passwords = []
        var logins: [FieldKind: EditorRow.ID] = [:]
        for (index, row) in list.enumerated() {
            places[row.id] = Place(index: index, ordinal: counts[row.kind, default: 0])
            counts[row.kind, default: 0] += 1
            if row.kind == .password { passwords.append(index) }
            if logins[row.kind] == nil { logins[row.kind] = row.id }
        }
        loginRow = logins[.username] ?? logins[.email]
    }

    /// Whether `group` (the title, the websites, the tags, the AutoFill switch) holds another value written at the same
    /// time elsewhere: shown, and not changed here until the person chose on the item's screen.
    public func isInConflict(_ group: ItemGroup) -> Bool { conflicts.contains(group) }

    /// What a row, or a part of the item, says when it is in conflict.
    public static let conflictNotice =
        "Changed on more than one device. Save or cancel here first, then choose on the item's screen which one to "
        + "keep."

    // MARK: Rows

    /// What each row is called on the screen, no two alike. Asked for once for all rows: it reads them all.
    public var rowNames: [EditorRow.ID: String] {
        var names = FieldNames()
        return rowNames(&names)
    }

    func rowNames(_ names: inout FieldNames) -> [EditorRow.ID: String] {
        Dictionary(uniqueKeysWithValues: zip(list.map(\.id), names.add(list.map(\.name))))
    }

    public subscript(_ id: EditorRow.ID) -> EditorRow? {
        get { places[id].map { list[$0.index] } }
        set {
            guard let newValue, let index = places[id]?.index, newValue.id == id else { return }
            list[index] = newValue
        }
    }

    /// Adds an empty row of `kind`, at the end. `nil` when the item holds as many fields as it may.
    @discardableResult
    public mutating func add(_ kind: FieldKind, id: UUID = UUID()) -> EditorRow.ID? {
        guard mayAddField, Self.addableKinds.contains(kind) else { return nil }
        let row = EditorRow(adding: kind, id: id, opening: opening)
        list.append(row)
        place()
        return row.id
    }

    /// Adds a row that is filled in already, at the end.
    mutating func add(_ field: Field) {
        guard mayAddField, Self.addableKinds.contains(field.kind) else { return }
        list.append(EditorRow(adding: field, opening: opening))
        place()
    }

    /// Takes out the rows that were added and left as they were.
    mutating func removeUntouchedRows() {
        list.removeAll(where: \.isUntouched)
        place()
    }

    public var mayAddField: Bool { list.count < Self.maximumFields }

    /// Takes the field out: the one act that does. Emptying its value leaves it.
    public mutating func remove(_ id: EditorRow.ID) {
        guard let row = self[id], !row.isInConflict, let index = places[id]?.index else { return }
        list.remove(at: index)
        place()
    }

    public func mayMove(_ id: EditorRow.ID, by step: Int) -> Bool {
        places[id].map { list.indices.contains($0.index + step) } ?? false
    }

    /// Moves the row `step` places down, or up when negative.
    public mutating func move(_ id: EditorRow.ID, by step: Int) {
        guard mayMove(id, by: step), let index = places[id]?.index else { return }
        list.insert(list.remove(at: index), at: index + step)
        place()
    }

    /// The row as an edit names it.
    func name(of row: EditorRow) -> ItemEdits.Place {
        switch row.id {
        case .stored(let index, _): return .existing(references[index])
        case .added(let id, _): return .added(id)
        }
    }

    /// Puts the rows in `order`. One it does not name comes last, where it was among such rows.
    mutating func arrange(_ order: [ItemEdits.Place]) {
        list = ItemEdits.arranged(list, by: order) { name(of: $0) }
        place()
    }

    /// The row's place among those of its kind, from 0, for a name that stays the same while the person types.
    public func ordinal(of id: EditorRow.ID) -> Int {
        places[id]?.ordinal ?? 0
    }

    /// One of a row's boxes, as someone hears it who does not see which row it is in: by the row's kind and its number
    /// among those of that kind, which stay the same while its name is typed.
    public enum Box: String, Sendable {
        case name = "Name"
        case question = "Question"
        case answer = "Answer"
    }

    public func spokenName(of box: Box, in id: EditorRow.ID) -> String {
        guard let row = self[id] else { return box.rawValue }
        let number = ordinal(of: id) + 1
        return "\(box.rawValue), \(FieldWording.name(row.kind))" + (number > 1 ? " \(number)" : "")
    }

    /// The row the sign-in name is in: the first user name, or in an item with none, the first email.
    public private(set) var loginRow: EditorRow.ID?

    /// What AutoFill makes of a password, said beside it where it is not obvious: it fills the first one an item has,
    /// and where that one is empty it fills nothing (`ReleaseGate`). Of an item it never offers, nothing.
    public func autoFillNote(for id: EditorRow.ID) -> String? {
        guard !excludedFromSuggestions, !opened.archived, !opened.isTrashed else { return nil }
        // At most `maximumFields` are untouched, so this ends soon however many there are.
        let inUse = passwords.lazy.filter { [list] in !list[$0].isUntouched }.prefix(2)
        guard let index = inUse.first, index == places[id]?.index else { return nil }
        let first = list[index]
        if first.value.isEmpty, !first.isNew { return "AutoFill fills no password while this one is empty." }
        return inUse.count > 1 ? "AutoFill uses this one." : nil
    }

    // MARK: Tags

    /// Adds what is typed in `newTag`, trimmed as an import trims one. One equal to a tag the item has, whatever its
    /// capitals, adds nothing.
    public mutating func addTag() {
        guard tagRefusal == nil else { return }
        tags = tagsToSave
        newTag = ""
    }

    public mutating func removeTag(_ tag: String) {
        guard !isInConflict(.tags) else { return }
        tags.removeAll { sameText($0, tag) }
    }

    private var tagsToSave: [String] {
        guard let tag = EnteredText.tag(newTag), !hasTag(tag) else { return tags }
        return tags + [tag]
    }

    /// Whether the item has `tag`, whatever its capitals.
    func hasTag(_ tag: String) -> Bool {
        let tag = tag.lowercased()
        ListMeter.note(tags.count)
        return tags.contains { $0.lowercased() == tag }
    }

    /// Why the tags cannot be saved as they are.
    public var tagRefusal: String? {
        if let tag = EnteredText.tag(newTag), tag.utf8.count > Self.maximumNameBytes { return "This tag is too long." }
        guard tagsToSave.count <= max(Self.maximumTags, opened.tags.count) else {
            return "An item can have \(Self.maximumTags) tags. Remove one to add another."
        }
        return nil
    }

    // MARK: What is saved

    /// Typed text may be as long as `limit`; what was stored longer may stay, or get shorter.
    static func isWithin(_ limit: Int, _ text: String, was stored: String?) -> Bool {
        text.utf8.count <= max(limit, stored?.utf8.count ?? 0)
    }

    /// Whether anything here cannot be saved as it is; each row and the tags say why.
    public var isRefused: Bool { tagRefusal != nil || rows.contains { $0.refusal != nil } }

    /// Whether closing the editor now would lose something: what was typed and cannot be saved as it is counts.
    public var hasChanges: Bool { edits?.isEmpty != true || !unapplied.isEmpty }

    /// The first thing that cannot be saved as it is, by name, from the top of the screen.
    var refusedPart: String? {
        if let row = rows.first(where: { $0.refusal != nil }) {
            return FieldWording.quoted(rowNames[row.id] ?? row.name)
        }
        return tagRefusal == nil ? nil : "the tags"
    }

    /// An item the person makes needs a title; one that came without can be saved without.
    public var needsTitle: Bool { title.isEmpty && (isNewItem || !opened.title.isEmpty) }

    /// What the person changed, or `nil` while something here is refused.
    public var edits: ItemEdits? {
        guard !isRefused else { return nil }
        var edits = ItemEdits()
        if !sameText(title, opened.title) { edits.title = title }
        if !sameText(notes, opened.notes) { edits.notes = notes }
        if excludedFromSuggestions != opened.excludedFromSuggestions {
            edits.excludedFromSuggestions = excludedFromSuggestions
        }
        // The text says less than the scopes do (a host held twice, one with a comma in it), so it is read only when it
        // was edited.
        if !sameText(websites, openedWebsites) {
            edits.websites = ItemEdits.Websites(text: websites, shown: shownScopes)
        }
        let tags = tagsToSave
        edits.addedTags = Self.tags(tags, notIn: opened.tags)
        edits.removedTags = Self.tags(opened.tags, notIn: tags)

        var order: [ItemEdits.Place] = []
        var kept = Set<ItemEdits.FieldReference>()
        for row in rows {
            let (place, edit) = (name(of: row), Self.edit(of: row))
            switch place {
            case .existing(let reference):
                kept.insert(reference)
                if !edit.isEmpty { edits.fields[reference] = edit }
            case .added:
                guard !row.isUntouched else { continue }
                edits.addedFields.append(ItemEdits.apply(edit, to: row.origin))
            }
            order.append(place)
        }
        edits.removedFields = Set(references).subtracting(kept)
        let unmoved =
            references.filter(kept.contains).map(ItemEdits.Place.existing)
            + edits.addedFields.map { .added($0.id) }
        if order != unmoved { edits.order = order }
        return edits
    }

    /// By their bytes, and looked up: an item can hold very many.
    static func tags(_ tags: some Collection<String>, notIn others: some Collection<String>) -> [String] {
        ListMeter.note(tags.count + others.count)
        let others = Set(others.map { Array($0.utf8) })
        return tags.filter { !others.contains(Array($0.utf8)) }
    }

    private static func edit(of row: EditorRow) -> ItemEdits.FieldEdit {
        let field = row.origin
        var edit = ItemEdits.FieldEdit()
        if !sameText(row.label, field.label) { edit.label = row.label }
        if !sameText(row.question, field.question ?? "") { edit.question = row.question }
        if row.mayEditValue, case .success(let value) = row.storedValue(), !sameText(value, field.value) {
            edit.value = value
        }
        return edit
    }

    /// The item to save, or `nil` while something here is refused.
    public var item: Item? {
        edits?.applied(to: opened)
    }

    // MARK: What was typed

    /// One thing the person typed or changed, for an editor that can save nothing any more to give back.
    public struct Typed: Sendable, Identifiable, RedactedInLogs {
        /// What it is, not where it stands in the list: what a person had shown must not become another value when
        /// something is typed above it.
        public enum ID: Hashable, Sendable {
            case title, websites, notes
            case value(EditorRow.ID), question(EditorRow.ID), label(EditorRow.ID)
            case tag(String)
            case unapplied(UnappliedDisplay.ID, Int)
        }

        public let id: ID
        public let name: String
        public let value: String
        public let isSecret: Bool
    }

    /// Everything typed or changed here since the item was opened, what the item could not take included: never a
    /// passkey, and nothing that was only read.
    public var typed: [Typed] {
        var typed: [Typed] = []
        func add(_ id: Typed.ID, _ name: String, _ value: String, was stored: String?, isSecret: Bool = false) {
            guard !value.isEmpty, !sameText(value, stored ?? "") else { return }
            typed.append(Typed(id: id, name: name, value: value, isSecret: isSecret))
        }
        add(.title, "Title", title, was: opened.title)
        add(.websites, "Websites", websites, was: openedWebsites)
        for row in rows {
            let kind = FieldWording.name(row.kind)
            let stored = row.isNew ? nil : row.origin
            add(.value(row.id), row.name, row.value, was: stored?.value, isSecret: row.kind.isSecret)
            add(.question(row.id), "Question of \(row.name)", row.question, was: stored?.question)
            add(.label(row.id), "\(kind), name", row.label, was: stored?.label ?? kind)
        }
        add(.notes, "Notes", notes, was: opened.notes)
        for tag in Self.tags(tagsToSave, notIn: opened.tags) {
            add(.tag(tag), "Tag", tag, was: nil)
        }
        for change in unapplied {
            for (index, part) in change.typed.enumerated() {
                add(.unapplied(change.id, index), part.name, part.value, was: nil, isSecret: part.isSecret)
            }
        }
        return typed
    }
}
