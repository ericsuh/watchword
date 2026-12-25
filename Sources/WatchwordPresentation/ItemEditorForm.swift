import Foundation
import WatchwordModel

/// What the item editor shows of an item, and the item it saves (PRD F1.2).
///
/// The rule: each value shown goes back to where it was read from, and nothing else in the item changes. The form
/// remembers which field the login and the password came from, by position, so an email shown as the login is written
/// back to the email field, and an item opened and saved with nothing changed is the same item, byte for byte.
public struct ItemEditorForm: Sendable {
    /// Bound to the item itself: shown and written back as they are.
    public var title: String
    public var notes: String
    public var excludedFromSuggestions: Bool
    /// The hosts of the item's scopes, separated by commas.
    public var websites: String
    /// The first user name that holds something, or else the first such email: an empty user name field does not hide
    /// the email the person signs in with. Where neither kind holds anything, the first field of either.
    public var login: String
    /// The first password.
    public var password: String

    public var vaultID: UUID { opened.vaultID }

    private let opened: Item
    private let openedWebsites: String
    private let loginField: Int?
    private let passwordField: Int?

    public init(_ item: Item) {
        opened = item
        title = item.title
        notes = item.notes
        excludedFromSuggestions = item.excludedFromSuggestions
        openedWebsites = item.scopes.map(\.host).joined(separator: ", ")
        websites = openedWebsites
        let logins = [FieldKind.username, .email].flatMap { kind in
            item.fields.indices.filter { item.fields[$0].kind == kind }
        }
        loginField = logins.first { !item.fields[$0].value.isEmpty } ?? logins.first
        passwordField = item.fields.firstIndex { $0.kind == .password }
        login = loginField.map { item.fields[$0].value } ?? ""
        password = passwordField.map { item.fields[$0].value } ?? ""
    }

    /// The item to save. A login or password typed where the item had none to show becomes a new field; one left empty
    /// there adds nothing.
    public var item: Item {
        var item = opened
        item.title = title
        item.notes = notes
        item.excludedFromSuggestions = excludedFromSuggestions
        // The text says less than the scopes do (a host held twice, one with a comma in it), so it is read only when it
        // was edited.
        if websites != openedWebsites {
            item.scopes = ItemEditorModel.scopes(from: websites, keeping: item.scopes)
        }
        Self.write(login, to: loginField, orNew: .username, label: "Username", in: &item)
        Self.write(password, to: passwordField, orNew: .password, label: "Password", in: &item)
        return item
    }

    private static func write(
        _ value: String, to field: Int?, orNew kind: FieldKind, label: String, in item: inout Item
    ) {
        if let field {
            item.fields[field].value = value
        } else if !value.isEmpty {
            item.fields.append(Field(kind: kind, label: label, value: value))
        }
    }
}
