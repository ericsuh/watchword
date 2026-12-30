import Foundation
import WatchwordAutoFill
import WatchwordModel

/// The earlier versions of an item, newest first (PRD F1.4; docs/02-architecture.md §15): what `Item.history` holds and
/// nothing else. Conflicting and retained values are no history, and are not here.
///
/// A history can come from another member of a shared vault and be as long as an item's size allows, so it is read once
/// for a screen, as far as `limit`, and costs in proportion to what is read.
public struct ItemHistoryList: Sendable, RedactedInLogs {
    /// How many are listed at first, and how many more each time the person asks.
    public static let step = 50

    public let rows: [Row]
    public let total: Int
    public var hasMore: Bool { rows.count < total }

    public struct Row: Sendable, Identifiable, RedactedInLogs {
        public let id: EarlierVersion.ID
        /// When it was replaced.
        public let title: String
        /// Which fields differ from the version after it, by name and never by value.
        public let changes: String
    }

    /// - Parameter listedAt: How many versions the item had when the person was shown `limit` of them. The versions
    ///   it got since are listed beside those, up to `step`, so that the row a person is on stays in the list when what
    ///   they put back becomes one more.
    public init(_ item: Item, limit: Int = step, listedAt: Int? = nil) {
        total = item.history.count
        let added = min(max(0, total - (listedAt ?? total)), Self.step)
        let entries = item.history.prefix(min(max(0, limit), total) + added)
        let ids = EarlierVersion.ids(of: entries)
        var newer = item.fields
        rows = zip(ids, entries).map { id, entry in
            defer { newer = entry.fields }
            let changes =
                EarlierVersion.isImportedPassword(entry)
                ? Self.imported : Self.changes(from: entry.fields, to: newer)
            return Row(id: id, title: Self.replaced(entry.replacedAt), changes: changes)
        }
    }

    /// The button on the item's screen; `nil` where there is no earlier version.
    public static func button(for item: Item) -> String? {
        switch item.history.count {
        case 0: return nil
        case 1: return "1 Earlier Version"
        case let count: return "\(count) Earlier Versions"
        }
    }

    public static let explanation =
        "An earlier version holds the item's fields as they were. An earlier title, website, tag or note is not kept. "
        + "Earlier versions are kept as long as the item is. Each date is from the device that made the change or, for "
        + "a password that was imported, from the file."
    static let imported = "A password from the file this item was imported from"
    static let nothingVisible = "No name or value changed"

    /// The date is a writer's claim. One a file did not give is stored as the start of 1970, and one that no calendar
    /// shows usefully is not shown.
    static func replaced(_ date: Date) -> String {
        guard (86_400..<253_402_300_800).contains(date.timeIntervalSince1970) else {
            return "Replaced at an unknown time"
        }
        return "Replaced \(date.formatted(date: .abbreviated, time: .shortened))"
    }

    private static func changes(from older: [Field], to newer: [Field]) -> String {
        ListMeter.note(older.count + newer.count)
        // What each newer field is compared by is read once: any number of older ones can have its ID.
        let after = Dictionary(newer.map { ($0.id, FieldText($0)) }, uniquingKeysWith: { first, _ in first })
        let before = Set(older.map(\.id))
        let changed =
            older.filter { field in after[field.id].map { !$0.isSame(as: field) } ?? true }
            + newer.filter { !before.contains($0.id) }
        guard !changed.isEmpty else { return nothingVisible }
        // At most three names, however many changed: a label is as long as its writer made it.
        let names = changed.prefix(3).map { FieldWording.quoted(FieldWording.name(of: $0)) }
        let others = changed.count - names.count
        return "Changed: \(names.joined(separator: ", "))" + (others > 0 ? " and \(others) more" : "")
    }
}

/// What a person sees of a field, to compare others with: not what a site reported, nor where the field stands.
///
/// A hostile item can have any number of fields of one ID, each compared with the one long field that has it now. So a
/// comparison costs what the *other* field holds: texts are compared as far as the shorter one goes, and what has to be
/// read out of this one, its used codes and its passkey, is read once.
private struct FieldText {
    let field: Field
    private let usedCodes: Set<Int>
    private let passkey: PasskeyIdentity?

    init(_ field: Field) {
        self.field = field
        usedCodes = field.usedRecoveryCodeIndices
        passkey = PasskeyIdentity(field)
    }

    /// - Parameter ignoringName: The other's name is the import's, and says nothing.
    func isSame(as other: Field, ignoringName: Bool = false) -> Bool {
        field.kind == other.kind && sameText(field.value, other.value)
            && (ignoringName
                || sameText(field.label, other.label) && sameText(field.question ?? "", other.question ?? ""))
            && (field.kind != .recoveryCodes || usedCodes == other.usedRecoveryCodeIndices)
    }

    /// Whether `other` is this passkey, whatever its site changed beside the key.
    func isSamePasskey(as other: Field) -> Bool {
        passkey.map { $0 == PasskeyIdentity(other) } ?? false
    }
}

/// What makes a passkey the one it is. Not the names or the data a site may change; and not the credential ID alone,
/// under which another member of a shared vault could have put another key.
private struct PasskeyIdentity: Equatable {
    private let credentialID: Data
    private let relyingPartyID: String
    private let userHandle: Data
    private let privateKey: Data

    /// `nil` for another kind of field, and for a passkey that cannot be read.
    init?(_ field: Field) {
        guard field.kind == .passkey else { return nil }
        ListMeter.note(field.value.utf8.count)
        guard let passkey = try? field.passkeyCredential() else { return nil }
        credentialID = passkey.credentialID
        relyingPartyID = passkey.relyingPartyID
        userHandle = passkey.userHandle
        privateKey = passkey.privateKeyPKCS8
    }
}

/// One earlier version, as its screen shows it.
public struct EarlierVersion: Sendable, Identifiable, RedactedInLogs {
    /// Which version, by when it was replaced and its number, and by its place among several alike (undated ones from a
    /// file). It stays the same when the item gets a further version, and holds nothing of what the version held.
    public struct ID: Hashable, Sendable {
        let replacedAt: Date
        let version: UInt64
        let occurrence: Int
    }

    public let id: ID
    public let title: String
    public let fields: [EarlierField]

    static let putBackExplanation =
        "Put Back changes that one field to what it held then, and nothing else. What it holds now stays in the earlier "
        + "versions."
    static let marksExplanation =
        "A recovery code may be shown as used because it is marked used elsewhere in the item."
    public static let missing = "This version is not here any more. Go back to see the item as it is now."
    /// The item was moved to the trash or deleted, here or elsewhere, while its versions were on screen.
    public static let itemGone = "This item is not in the list any more."

    /// `nil` where `item` has no such version.
    public init?(_ id: ID, of item: Item) {
        var occurrence = 0
        let index = item.history.firstIndex { entry in
            guard entry.replacedAt == id.replacedAt, entry.version == id.version else { return false }
            defer { occurrence += 1 }
            return occurrence == id.occurrence
        }
        guard let index else { return nil }
        let entry = item.history[index]
        self.id = id
        title = ItemHistoryList.replaced(entry.replacedAt)
        let place = EarlierField.Place(item)
        let isImported = Self.isImportedPassword(entry)
        let marked = Self.withKnownMarks(entry.fields, of: item)
        fields = marked.enumerated().map { position, field in
            EarlierField(position: position, field: field, isImportedPassword: isImported, version: id, place: place)
        }
    }

    /// What the screen says under the fields; empty where there is nothing to say.
    public func explanation(mayWrite: Bool) -> String {
        let hasCodes = fields.contains { $0.display.kind == .recoveryCodes }
        return [mayWrite ? Self.putBackExplanation : nil, hasCodes ? Self.marksExplanation : nil]
            .compactMap { $0 }.joined(separator: " ")
    }

    static func ids(of entries: some Sequence<ItemHistoryEntry>) -> [ID] {
        var counts: [ID: Int] = [:]
        return entries.map { entry in
            let first = ID(replacedAt: entry.replacedAt, version: entry.version, occurrence: 0)
            defer { counts[first, default: 0] += 1 }
            return ID(replacedAt: entry.replacedAt, version: entry.version, occurrence: counts[first, default: 0])
        }
    }

    /// A past password a file gave (`ImportAssembler`): alone in its entry, of no version of this vault's, and under an
    /// ID that no field ever had. It is an earlier value of the item's password.
    static func isImportedPassword(_ entry: ItemHistoryEntry) -> Bool {
        entry.version == 0 && entry.fields.count == 1 && entry.fields[0].kind == .password
    }

    /// `fields` with the marks of their recovery codes as they are known now (`UsedCodes`).
    private static func withKnownMarks(_ fields: [Field], of item: Item) -> [Field] {
        guard fields.contains(where: { $0.kind == .recoveryCodes }) else { return fields }
        let marks = UsedCodes(of: item).marks
        return fields.map { field in
            guard field.kind == .recoveryCodes else { return field }
            var field = field
            var used = Set<Int>()
            UsedCodes.forEachCode(of: field) { index, code, place in
                if let known = marks[code], place < known.count, known[place] { used.insert(index) }
            }
            if !used.isEmpty || field.meta[Field.usedCodesKey] != nil { field.setUsedRecoveryCodes(used) }
            return field
        }
    }
}

/// Which recovery codes were used, told by their bytes in every list the item has or had (docs/02-architecture.md §15).
///
/// > A mark anywhere in the item counts, but for one taken back in place: the item's list of the same ID holds the code
/// > now, unmarked, and every version since the mark held it too.
///
/// Neighbours in a merged history need not follow from each other: a device that had not heard of a mark adds a later
/// entry without it. So a version that lacks a mark shows nothing by itself. "Since" is by date and by number: a
/// device's clock can be wrong, and a move starts the numbers again. What cannot be told is used.
///
/// Equal codes of one list are taken in order, as in `Field.replaceRecoveryCodes`. Each list is read once in each order,
/// whatever the others hold.
private struct UsedCodes {
    /// For each code, whether the first, the second, ... of its kind in a list is used.
    typealias Marks = [[UInt8]: [Bool]]

    private(set) var marks: Marks = [:]

    init(of item: Item) {
        let latest = Self.lists(in: item.fields)
        for list in latest.values { Self.join(list, to: &marks) }
        for versions in [item.history, item.history.sorted(by: { $0.version > $1.version })] {
            // How many of each code each list held in the item now and in every version read so far.
            var kept = latest.mapValues { $0.mapValues(\.count) }
            for version in versions {
                let lists = Self.lists(in: version.fields)
                for (id, list) in lists { Self.join(list, to: &marks, unless: kept[id] ?? [:]) }
                kept = lists.reduce(into: [:]) { still, list in
                    guard let held = kept[list.key] else { return }
                    still[list.key] = list.value.reduce(into: [:]) { counts, code in
                        if let count = held[code.key] { counts[code.key] = min(count, code.value.count) }
                    }
                }
            }
        }
        for aside in [item.retainedValues] + item.conflicts.values {
            for value in aside {
                if case .field(let field?) = value.value, field.kind == .recoveryCodes {
                    Self.join(Self.marks(of: field), to: &marks)
                }
            }
        }
    }

    static func forEachCode(of field: Field, _ body: (_ index: Int, _ code: [UInt8], _ place: Int) -> Void) {
        var seen: [[UInt8]: Int] = [:]
        for (index, code) in field.recoveryCodes.enumerated() {
            let code = Array(code.utf8)
            let place = seen[code, default: 0]
            seen[code] = place + 1
            body(index, code, place)
        }
    }

    /// One version's lists. Two under one ID, which only a hostile item has, are used where either is.
    private static func lists(in fields: [Field]) -> [UUID: Marks] {
        ListMeter.note(fields.count)
        var lists: [UUID: Marks] = [:]
        for field in fields where field.kind == .recoveryCodes {
            join(marks(of: field), to: &lists[field.id, default: [:]])
        }
        return lists
    }

    private static func marks(of field: Field) -> Marks {
        let used = field.usedRecoveryCodeIndices
        var marks: Marks = [:]
        forEachCode(of: field) { index, code, _ in marks[code, default: []].append(used.contains(index)) }
        return marks
    }

    /// Used where either is, but for the first of each code that `kept` counts: a mark there was taken back.
    private static func join(_ marks: Marks, to all: inout Marks, unless kept: [[UInt8]: Int] = [:]) {
        for (code, marks) in marks {
            let takenBack = kept[code] ?? 0
            for (place, isUsed) in marks.enumerated() {
                if place >= all[code, default: []].count { all[code, default: []].append(false) }
                if isUsed, place >= takenBack { all[code, default: []][place] = true }
            }
        }
    }
}

/// One field of an earlier version: what is shown of it, how it stands to the item now, and the edit that puts it back.
///
/// > Put Back is the edit the person would make by typing this one old field again.
///
/// A field that is still in the item takes the old name, value and question, as an edit gives them (`ItemEdits`), and
/// keeps what else is recorded beside it. One that is gone comes back as it was, under its own ID and in its place.
public struct EarlierField: Sendable, Identifiable, RedactedInLogs {
    public enum Standing: Sendable, Equatable {
        case different
        case removed
        case same
        case empty
        /// Changed on two devices: the person chooses first, as in the editor.
        case inConflict
        /// The passkey is in the item: what differs is the site's, and nothing here could show it.
        case passkeyPresent
        /// Another key under this one's ID, which only a modified client writes.
        case otherPasskey
        case otherKind
        case noRoom
        case inTrash

        public var mayPutBack: Bool { self == .different || self == .removed }

        public var message: String {
            switch self {
            case .different: return "Different now"
            case .removed: return "Not in the item now"
            case .same: return "The same now"
            case .empty: return "Empty then"
            case .inConflict:
                return "This field was changed on two devices. Choose which value to keep on the item's screen first."
            case .passkeyPresent: return "This passkey is in the item now."
            case .otherPasskey: return "Another passkey is in its place now. Take that one out of the item first."
            case .otherKind: return "Another kind of field is in its place now. Take that one out of the item first."
            case .noRoom: return "The item has no room for another field like this."
            case .inTrash: return "The item is in the Trash. Restore it first."
            }
        }
    }

    /// What a reveal of it is kept under: the field itself, so that nothing that takes its place on the screen is shown
    /// for it.
    public struct RevealID: Hashable, Sendable, RedactedInLogs {
        let version: EarlierVersion.ID
        let position: Int
        let field: Field
    }

    /// Its place in the version.
    public let id: Int
    public let display: FieldDisplay
    public let standing: Standing
    public let revealID: RevealID
    private let field: Field
    private let isImportedPassword: Bool

    init(position: Int, field: Field, isImportedPassword: Bool, version: EarlierVersion.ID, place: Place) {
        id = position
        self.field = field
        self.isImportedPassword = isImportedPassword
        display = FieldDisplay(field, isEarlier: true)
        revealID = RevealID(version: version, position: position, field: field)
        standing = place.standing(of: field, isImportedPassword: isImportedPassword)
    }

    /// `item` with this field put back, or `nil` where it may not be. Judged against `item` again: it is what is saved.
    func putBack(into item: Item) -> Item? {
        let place = Place(item)
        guard place.standing(of: field, isImportedPassword: isImportedPassword).mayPutBack else { return nil }
        var item = item
        if let index = place.index(of: field, isImportedPassword: isImportedPassword) {
            item.fields[index] = Self.edited(item.fields[index], to: field, isImportedPassword: isImportedPassword)
        } else {
            item.fields.insert(field, at: place.position(for: field.id))
        }
        return item
    }

    private static func edited(_ current: Field, to field: Field, isImportedPassword: Bool) -> Field {
        var edit = ItemEdits.FieldEdit()
        if !sameText(current.value, field.value) { edit.value = field.value }
        // A name the import gave is no earlier name of the field's.
        if !isImportedPassword {
            edit.label = field.label
            if field.kind == .securityQuestion { edit.question = field.question ?? "" }
        }
        var edited = ItemEdits.apply(edit, to: current)
        if field.kind == .recoveryCodes, field.meta[Field.usedCodesKey] != nil {
            edited.setUsedRecoveryCodes(field.usedRecoveryCodeIndices)
        }
        return edited
    }

    /// The item now, read once for all the fields of a version.
    struct Place {
        private let item: Item
        private let indices: [UUID: Int]
        /// What each field is compared by, read once: any number of the version's can have the ID of one.
        private let texts: [FieldText]
        private let inConflict: Set<UUID>
        private let passkeys: Int
        /// The one password of the item, if it has just one.
        private let onlyPassword: Int?

        init(_ item: Item) {
            ListMeter.note(item.fields.count)
            self.item = item
            indices = Dictionary(
                item.fields.enumerated().map { ($0.element.id, $0.offset) }, uniquingKeysWith: { first, _ in first })
            texts = item.fields.map(FieldText.init)
            inConflict = ItemDecisionModel.fieldsInConflict(of: item)
            passkeys = item.fields.count { $0.kind == .passkey }
            let passwords = item.fields.indices.filter { item.fields[$0].kind == .password }
            onlyPassword = passwords.count == 1 ? passwords[0] : nil
        }

        func index(of field: Field, isImportedPassword: Bool) -> Int? {
            indices[field.id] ?? (isImportedPassword ? onlyPassword : nil)
        }

        func standing(of field: Field, isImportedPassword: Bool) -> Standing {
            if item.isTrashed { return .inTrash }
            let index = index(of: field, isImportedPassword: isImportedPassword)
            if inConflict.contains(index.map { item.fields[$0].id } ?? field.id) { return .inConflict }
            guard let index else {
                if field.value.isEmpty { return .empty }
                let isFull =
                    item.fields.count >= ItemEditorForm.maximumFields
                    || field.kind == .passkey && passkeys >= CredentialProviderModel.maximumPasskeysPerItem
                return isFull ? .noRoom : .removed
            }
            let current = texts[index]
            guard current.field.kind == field.kind else { return .otherKind }
            if current.isSame(as: field, ignoringName: isImportedPassword) { return .same }
            if field.kind == .passkey { return current.isSamePasskey(as: field) ? .passkeyPresent : .otherPasskey }
            return field.value.isEmpty ? .empty : .different
        }

        /// Where a field that is gone stood: the item's order still lists it (`Item.fieldOrder`). Last where it does
        /// not.
        func position(for id: UUID) -> Int {
            let order = item.fieldOrder ?? []
            ListMeter.note(order.count)
            guard let own = order.firstIndex(of: id) else { return item.fields.count }
            let after = Set(order[own...])
            return item.fields.firstIndex { after.contains($0.id) } ?? item.fields.count
        }
    }
}
