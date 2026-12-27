import Foundation
import WatchwordModel
import WatchwordSync

/// Values written on different devices at the same time, as the item's screen shows them for the person to choose
/// between (PRD F7.6, F7.7). The value the item shows is choice 0.
public struct ConflictDisplay: Sendable, Identifiable, RedactedInLogs {
    public struct Choice: Sendable, Identifiable, RedactedInLogs {
        public let id: Int
        public let value: ItemGroupValue
        /// The value in words, or `nil` while it is a secret and must be asked for (`revealed`).
        let open: String?
        let revealed: String
        /// For a one-time code: shown as its code, never as its key.
        public let oneTimeCode: OneTimeCodeDisplay?
        /// What tells this choice from the others beside its value: its label, its question, which codes are used.
        /// Choosing one discards the others, so two choices never read the same without saying so.
        public fileprivate(set) var details: [String] = []

        public func text(revealed isRevealed: Bool) -> String {
            open ?? (isRevealed ? revealed : ConflictDisplay.hidden)
        }

        /// Whether bullets stand for the value.
        public func isHidden(revealed isRevealed: Bool) -> Bool { open == nil && !isRevealed }

        /// What a person who asked for everything shown has read. Two choices with the same are not told apart.
        var reading: Reading {
            Reading(
                text: FieldWording.asRead(revealed), details: details.map(FieldWording.asRead),
                codes: oneTimeCode?.source)
        }
    }

    struct Reading: Hashable, RedactedInLogs {
        let text: String
        let details: [String]
        let codes: OneTimeCodeDisplay.Source?

        static func == (a: Reading, b: Reading) -> Bool {
            ListMeter.note()
            return a.text == b.text && a.details == b.details && a.codes == b.codes
        }
    }

    public let group: ItemGroup
    public let name: String
    public let choices: [Choice]
    public var id: ItemGroup { group }

    public static let hidden = "••••••••"
    static let unsaid = "Not the same as another choice here, in something this screen does not show."

    /// Whether any of it is hidden until the person asks: a secret, or a one-time code's code.
    public var hasSecret: Bool {
        choices.contains { $0.open == nil || $0.oneTimeCode.map { $0.problem == nil } == true }
    }

    /// Every conflict of `item`, in a fixed order.
    public static func all(in item: Item) -> [ConflictDisplay] {
        let conflicts = ItemMerge.conflicts(of: item)
        guard !conflicts.isEmpty else { return [] }
        let shown = item.values(of: conflicts.keys)
        return conflicts.sorted { $0.key < $1.key }.map { group, values in
            let choices = [shown[group]].compactMap { $0 } + values.map(\.value)
            return ConflictDisplay(group: group, values: choices)
        }
    }

    init(group: ItemGroup, values: [ItemGroupValue]) {
        self.group = group
        let fields = values.map { value -> Field? in if case .field(let field) = value { field } else { nil } }
        name = Self.name(of: group, fields: fields.compactMap { $0 })
        var choices = values.enumerated().map { Self.choice($0.offset, $0.element) }
        let details = Self.details(of: values, fields: fields)
        for index in choices.indices { choices[index].details = details[index] }
        // Whatever is still alike says that it is not the same: the person must not choose thinking it makes no
        // difference.
        let readings = choices.map(\.reading)
        let alike = Dictionary(readings.map { ($0, 1) }, uniquingKeysWith: +)
        for index in choices.indices where (alike[readings[index]] ?? 0) > 1 {
            choices[index].details.append(Self.unsaid)
        }
        self.choices = choices
    }

    private static func name(of group: ItemGroup, fields: [Field]) -> String {
        if group.fieldID != nil { return fields.first.map(FieldWording.name(of:)) ?? "Field" }
        switch group {
        case .title: return "Title"
        case .scopes: return "Websites"
        case .tags: return "Tags"
        case .archived: return "Archive"
        case .trashedAt: return "Trash"
        case .keptAfterDeletion: return "Kept after deletion"
        case .excludedFromSuggestions: return "AutoFill suggestions"
        case .fieldOrder: return "Field order"
        default: return group.rawValue
        }
    }

    private static func choice(_ index: Int, _ value: ItemGroupValue) -> Choice {
        func open(_ text: String) -> Choice {
            Choice(id: index, value: value, open: text, revealed: text, oneTimeCode: nil)
        }
        switch value {
        case .title(let title): return open(title.isEmpty ? "Untitled" : FieldWording.line(title))
        case .scopes(let scopes):
            return open(scopes.isEmpty ? "No websites" : scopes.map { HostText.ascii($0.host) }.joined(separator: ", "))
        case .tags(let tags):
            return open(tags.isEmpty ? "No tags" : tags.sorted().map(FieldWording.line).joined(separator: ", "))
        case .archived(let archived): return open(archived ? "Archived" : "Not archived")
        case .trashedAt(let date): return open(TrashChoice.describe(date))
        case .keptAfterDeletion(let kept): return open(kept ? "Kept after a deletion elsewhere" : "Not kept")
        case .excludedFromSuggestions(let excluded): return open(excluded ? "Hidden from suggestions" : "Suggested")
        case .fieldOrder: return open("A different field order")
        case .field(nil): return open("Removed")
        case .field(let field?):
            switch FieldDisplay(field).content {
            case .text(let text): return open(text.isEmpty ? "Empty" : text)
            case .passkey(let passkey): return open(passkey.text)
            case .secret(let secret):
                return Choice(
                    id: index, value: value, open: secret.isEmpty ? "Empty" : nil, revealed: secret, oneTimeCode: nil)
            case .recoveryCodes(let codes):
                return Choice(
                    id: index, value: value, open: codes.isEmpty ? "No codes" : nil,
                    revealed: codes.map(\.code).joined(separator: "\n"), oneTimeCode: nil)
            case .oneTimeCode(let code):
                let text = code.problem ?? code.account ?? "A code for no named account"
                return Choice(id: index, value: value, open: text, revealed: text, oneTimeCode: code)
            }
        }
    }

    /// For each value, what it says beside its value wherever the values differ in it.
    private static func details(of values: [ItemGroupValue], fields: [Field?]) -> [[String]] {
        var details = [[String]](repeating: [], count: values.count)
        func compare(_ describe: (Field) -> String) {
            let said = fields.map { $0.map(describe) }
            guard Set(said.compactMap { $0.map { Array($0.utf8) } }).count > 1 else { return }
            for (index, text) in said.enumerated() where text != nil { details[index].append(text ?? "") }
        }
        compare { "Kind: \(FieldWording.name($0.kind))" }
        compare { "Label: \(FieldWording.name(of: $0))" }
        compare { field in
            guard field.kind == .securityQuestion else { return "" }
            let question = EnteredText.trimmed(FieldWording.line(field.question ?? ""))
            return question.isEmpty ? "No question" : "Question: \(question)"
        }
        compare { field in
            guard field.kind == .recoveryCodes else { return "" }
            let used = field.usedRecoveryCodeIndices.sorted().map { String($0 + 1) }
            return used.isEmpty ? "None marked used" : "Marked used: \(used.joined(separator: ", "))"
        }
        if reachesDiffer(in: values) {
            for case (let index, .scopes(let scopes)) in values.enumerated() {
                details[index] = scopes.map { "\(HostText.ascii($0.host)) \(HostText.reach(of: $0))" }
            }
        }
        return details.map { $0.filter { !$0.isEmpty } }
    }

    /// Whether a website in two of the lists reaches further in one of them, wherever it stands: the names alone would
    /// not say so, and AutoFill fills by the reach.
    private static func reachesDiffer(in values: [ItemGroupValue]) -> Bool {
        var known: [String: [String]] = [:]
        for case .scopes(let scopes) in values {
            for (host, held) in Dictionary(grouping: scopes, by: \.host) {
                let reaches = held.map(HostText.reach(of:)).sorted()
                if let other = known.updateValue(reaches, forKey: host), other != reaches { return true }
            }
        }
        return false
    }
}
