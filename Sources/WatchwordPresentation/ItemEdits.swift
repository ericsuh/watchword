import Foundation
import WatchwordAutoFill
import WatchwordModel

/// What a person changed of an item, as data: each part they changed and what they made of it, and nothing they left
/// alone. Applied to the item it was read from, it gives the item to save (`ItemEditorForm.item`).
///
/// A field is named by its ID and kind and, where an item holds two of both (a hostile one can), by which of them.
public struct ItemEdits: Sendable, RedactedInLogs {
    public struct FieldReference: Hashable, Sendable {
        public let id: UUID
        public let kind: FieldKind
        /// Which of the item's fields with this ID and kind, from 0.
        public let occurrence: Int
    }

    /// What was changed of one field; `nil` for a part left as it was.
    public struct FieldEdit: Sendable, RedactedInLogs {
        public var label: String?
        public var value: String?
        public var question: String?

        public var isEmpty: Bool { label == nil && value == nil && question == nil }
    }

    /// A field's place in a new order: one the item has, or one of `added`.
    public enum Place: Hashable, Sendable {
        case existing(FieldReference)
        case added(UUID)
    }

    /// The Websites text as it was typed. What it stands for depends on the scopes the item has.
    public struct Websites: Sendable, RedactedInLogs {
        public var text: String
        /// The scopes the person was shown before for hosts the item may have lost since. Named again, such a host
        /// comes back with the reach it had, and not with the wider one of a new host.
        var shown: [ServiceScope] = []

        func scopes(over current: [ServiceScope]) -> [ServiceScope] {
            ItemEditorModel.scopes(from: text, keeping: Self.adding(shown, to: current))
        }

        /// `scopes`, and those of `others` for hosts it does not have.
        static func adding(_ others: [ServiceScope], to scopes: [ServiceScope]) -> [ServiceScope] {
            let hosts = Set(scopes.map(\.host))
            return scopes + others.filter { !hosts.contains($0.host) }
        }
    }

    public var title: String?
    public var notes: String?
    public var excludedFromSuggestions: Bool?
    public var websites: Websites?
    public var addedTags: [String] = []
    public var removedTags: [String] = []
    public var fields: [FieldReference: FieldEdit] = [:]
    public var removedFields: Set<FieldReference> = []
    public var addedFields: [Field] = []
    /// The order the person gave the fields; `nil` where they moved none, and added ones come last.
    public var order: [Place]?

    public init() {}

    public var isEmpty: Bool {
        title == nil && notes == nil && excludedFromSuggestions == nil && websites == nil && addedTags.isEmpty
            && removedTags.isEmpty && fields.isEmpty && removedFields.isEmpty && addedFields.isEmpty && order == nil
    }

    /// The fields of `item`, each as an edit names it.
    static func references(to fields: [Field]) -> [FieldReference] {
        var counts: [FieldReference: Int] = [:]
        return fields.map { field in
            let first = FieldReference(id: field.id, kind: field.kind, occurrence: 0)
            let occurrence = counts[first, default: 0]
            counts[first] = occurrence + 1
            return FieldReference(id: field.id, kind: field.kind, occurrence: occurrence)
        }
    }

    public func applied(to item: Item) -> Item {
        var item = item
        if let title { item.title = title }
        if let notes { item.notes = notes }
        if let excludedFromSuggestions { item.excludedFromSuggestions = excludedFromSuggestions }
        if let websites { item.scopes = websites.scopes(over: item.scopes) }
        for tag in removedTags { item.tags.remove(tag) }
        for tag in addedTags { item.tags.insert(tag) }

        var placed: [(place: Place, field: Field)] = []
        for (reference, field) in zip(Self.references(to: item.fields), item.fields)
        where !removedFields.contains(reference) {
            placed.append((.existing(reference), fields[reference].map { Self.apply($0, to: field) } ?? field))
        }
        placed += addedFields.map { (.added($0.id), $0) }
        if let order { placed = Self.arranged(placed, by: order) { $0.place } }
        item.fields = placed.map(\.field)
        return item
    }

    /// `elements` in `order`. One it does not name comes last, where it was among such.
    static func arranged<Element>(
        _ elements: [Element], by order: [Place], place: (Element) -> Place
    ) -> [Element] {
        let rank = Dictionary(order.enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: min)
        return elements.enumerated().map { (rank[place($0.element)] ?? order.count, $0.offset, $0.element) }
            .sorted { ($0.0, $0.1) < ($1.0, $1.1) }.map(\.2)
    }

    static func apply(_ edit: FieldEdit, to field: Field) -> Field {
        var field = field
        if let label = edit.label { field.label = label }
        if let question = edit.question { field.meta[Field.questionKey] = question.isEmpty ? nil : question }
        guard let value = edit.value else { return field }
        switch field.kind {
        case .recoveryCodes:
            field.replaceRecoveryCodes(with: value)
        case .password:
            field.value = value
            // What the site said was of the old password; its memory of when a site last reported stays (F6.7).
            field.clearReportFlags()
        default:
            field.value = value
        }
        return field
    }
}
