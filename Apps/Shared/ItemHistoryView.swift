import SwiftUI
import WatchwordModel
import WatchwordPresentation

/// An item's earlier versions, newest first (PRD F1.4; docs/02-architecture.md §15). What is listed, said and put back
/// is `ItemHistoryList`'s, `EarlierVersion`'s and `ItemDecisionModel`'s; these views draw it, over the item as it is now.
struct ItemHistoryView: View {
    @Environment(AppModel.self) private var model
    let itemID: UUID
    @State private var limit = ItemHistoryList.step
    /// How many versions there were when `limit` of them were listed: what is put back from a row adds one, and must not
    /// push that row, whose screen is open, out of the list.
    @State private var listedAt: Int?

    var body: some View {
        Form {
            if let item = model.item(itemID) {
                let list = ItemHistoryList(item, limit: limit, listedAt: listedAt)
                Section {
                    ForEach(Array(list.rows.enumerated()), id: \.element.id) { index, row in
                        NavigationLink {
                            EarlierVersionView(itemID: itemID, versionID: row.id)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(row.title)
                                Text(verbatim: row.changes).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .accessibilityIdentifier(AccessibilityID.History.row(index))
                    }
                    if list.hasMore {
                        Button("Show More") {
                            model.recordActivity()
                            limit = list.rows.count + ItemHistoryList.step
                            listedAt = list.total
                        }
                        .accessibilityIdentifier(AccessibilityID.History.more)
                    }
                } footer: {
                    Text(ItemHistoryList.explanation)
                }
            } else {
                Text(EarlierVersion.itemGone).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Earlier Versions")
        .onAppear { if listedAt == nil { listedAt = model.item(itemID)?.history.count } }
        .closesSheet()
    }
}

/// One earlier version, by its name: what it held is read from the item as it is now.
struct EarlierVersionView: View {
    @Environment(AppModel.self) private var model
    let itemID: UUID
    let versionID: EarlierVersion.ID

    var body: some View {
        Form {
            if let item = model.item(itemID) {
                if let version = EarlierVersion(versionID, of: item) {
                    EarlierVersionSections(item: item, version: version)
                } else {
                    Text(EarlierVersion.missing).foregroundStyle(.secondary)
                }
            } else {
                Text(EarlierVersion.itemGone).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Earlier Version")
        .closesSheet()
    }
}

private struct EarlierVersionSections: View {
    @Environment(AppModel.self) private var model
    let item: Item
    let version: EarlierVersion
    /// Goes with this screen, and is hidden again as on the item's own (`ScreenPrivacy`, F5.7).
    @State private var revealed = RevealedSecrets<SecretPart>()
    /// The field whose Put Back was pressed last: what is said of it is said there, where the person is, and at the top
    /// once that field is not here as it was.
    @State private var asked: EarlierField.RevealID?

    var body: some View {
        let notice = model.decisions?.notice(about: item.id)
        let readOnly = model.readOnlyReason(item.vaultID)
        if let readOnly {
            Section { Banner(text: readOnly, systemImage: "lock") }
        }
        if let notice, !version.fields.contains(where: { $0.revealID == asked }) {
            Section { ErrorText(message: notice) }
        }
        Section {
            ForEach(version.fields) { field in
                VStack(alignment: .leading, spacing: 8) {
                    FieldRows(
                        display: field.display, owner: .earlier(field.revealID),
                        identifiers: FieldIdentifiers(copy: AccessibilityID.History.copy(field.id)) {
                            AccessibilityID.History.control($0, field.id)
                        },
                        marking: nil, revealed: $revealed)
                    FieldControls {
                        Text(field.standing.message).font(.caption).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .accessibilityIdentifier(AccessibilityID.History.standing(field.id))
                        if field.standing.mayPutBack, readOnly == nil { putBack(field) }
                    }
                    if let notice, asked == field.revealID { ErrorText(message: notice) }
                }
            }
        } header: {
            Text(version.title)
        } footer: {
            Text(version.explanation(mayWrite: readOnly == nil))
        }
    }

    /// Of the item this was drawn from: one that changed since is left as it is, and shown again.
    private func putBack(_ field: EarlierField) -> some View {
        Button("Put Back") {
            asked = field.revealID
            Task { await model.decide { try await $0.putBack(field, in: item) } }
        }
        .buttonStyle(.borderless)
        .disabled(!model.mayDecide(on: item))
        .accessibilityLabel("Put Back \(field.display.name)")
        .accessibilityIdentifier(AccessibilityID.History.putBack(field.id))
    }
}
