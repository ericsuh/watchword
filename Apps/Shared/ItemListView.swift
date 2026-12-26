import SwiftUI
import WatchwordModel
import WatchwordPresentation

struct ItemListView: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Item.ID?
    @State private var editing: Item?
    @State private var showingSettings = false
    @State private var search = ""

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            List(selection: $selection) {
                if model.vaults.count > 1 {
                    // Which vault the list shows (PRD F2.3: one vault or every vault).
                    Picker("Vault", selection: $model.vaultFilter) {
                        Text("All Vaults").tag(UUID?.none)
                        ForEach(model.vaults) { vault in
                            // By ownership and role as well as name: a shared vault can be named anything.
                            Text(vault.label).tag(Optional(vault.id))
                        }
                    }
                    .accessibilityIdentifier("items.vaultFilter")
                }
                if model.unreadableCount > 0 {
                    Label(
                        "\(model.unreadableCount) item(s) could not be read and were left untouched.",
                        systemImage: "exclamationmark.triangle"
                    )
                    .foregroundStyle(.orange)
                }
                // For a person who left the item before the answer to what they decided there came.
                if let notice = model.decisions?.notice(awayFrom: selection) { ErrorText(message: notice) }
                ForEach(filtered) { item in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(item.title.isEmpty ? "Untitled" : item.title)
                            if let host = item.scopes.first?.host {
                                Text(host).font(.caption).foregroundStyle(.secondary)
                            }
                            if item.archived {
                                Label("Archived", systemImage: "archivebox").font(.caption2).foregroundStyle(.secondary)
                            }
                            if model.vaultFilter == nil, model.vaults.count > 1, let vault = model.vault(item.vaultID) {
                                Text(vault.label).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                        if item.hasConflicts {
                            Spacer()
                            Image(systemName: "arrow.triangle.branch")
                                .foregroundStyle(.orange)
                                .accessibilityLabel("Changed on more than one device")
                        }
                    }
                    .tag(item.id)
                    .accessibilityIdentifier("items.row.\(item.title)")
                }
            }
            .searchable(text: $search)
            .navigationTitle("Watchword")
            .navigationSplitViewColumnWidth(min: 220, ideal: 260)
            .toolbar {
                ToolbarItem {
                    Button {
                        if let vaultID = model.newItemVaultID {
                            editing = Item(vaultID: vaultID, title: "", scopes: [], fields: [])
                        }
                    } label: {
                        Label("New item", systemImage: "plus")
                    }
                    .accessibilityIdentifier("items.add")
                }
                #if os(iOS)
                    vaultItems
                #endif
            }
        } detail: {
            Group {
                if let item = model.items.first(where: { $0.id == selection }) {
                    ItemDetailView(item: item, onEdit: { editing = item })
                } else {
                    // A decision refused because the item is gone has no other screen to say so on.
                    ContentUnavailableView(
                        "No item selected", systemImage: "key",
                        description: selection.flatMap { model.decisions?.notice(about: $0) }.map { Text($0) }
                    )
                    .accessibilityIdentifier("detail.empty")
                }
            }
            #if os(macOS)
                // The sidebar's share of a macOS toolbar is only as wide as the sidebar, so anything past the first
                // item there lands in the overflow menu. Settings and Lock go on the detail side, which has room.
                .toolbar { vaultItems }
            #endif
        }
        .onChange(of: selection) { left, _ in
            model.recordActivity()
            model.decisions?.left(left)
        }
        .onChange(of: search) { model.recordActivity() }
        .onChange(of: model.vaultFilter) { model.recordActivity() }
        .onChange(of: editing) { model.recordActivity() }
        .sheet(item: $editing) { item in
            if let context = model.screenContext { ItemEditView(item: item, context: context) }
        }
        .sheet(isPresented: $showingSettings) {
            SettingsView()
        }
    }

    @ToolbarContentBuilder private var vaultItems: some ToolbarContent {
        ToolbarItem {
            Button {
                showingSettings = true
            } label: {
                Label("Settings", systemImage: "gearshape")
            }
            .accessibilityIdentifier("items.settings")
        }
        ToolbarItem {
            Button {
                Task { await model.lock() }
            } label: {
                Label("Lock", systemImage: "lock")
            }
            .keyboardShortcut("l", modifiers: [.command, .control])
            .accessibilityIdentifier("items.lock")
        }
    }

    /// Search over title, hosts, usernames, tags and notes (PRD F2.3); secrets are not searched.
    private var filtered: [Item] {
        let query = search.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return model.listedItems }
        return model.listedItems.filter { item in
            let haystack = [item.title, item.notes] + item.scopes.map(\.host) + item.loginNames + Array(item.tags)
            return haystack.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }
}
