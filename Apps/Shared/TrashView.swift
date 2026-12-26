import SwiftUI
import WatchwordPresentation

/// The trash (PRD F1.5): what is in it, what becomes of each item, Restore, and Delete Permanently, which asks first.
/// Everything said and offered is `TrashModel`'s; no value of an item is shown.
struct TrashView: View {
    @Environment(AppModel.self) private var app
    @State private var model: TrashModel
    @State private var deleting: TrashRow?

    init(context: ScreenContext) {
        _model = State(initialValue: TrashModel(context: context))
    }

    var body: some View {
        Group {
            if model.isEmpty {
                ContentUnavailableView(
                    "The Trash is empty", systemImage: "trash", description: Text(TrashModel.explanation)
                )
                .accessibilityIdentifier(AccessibilityID.Trash.empty)
            } else {
                Form {
                    // Above the rows, where it shows however long the list is.
                    ErrorText(message: model.errorMessage)
                    Section {
                        Text(TrashModel.explanation).foregroundStyle(.secondary)
                        if let notice = model.unreadableNotice {
                            Text(notice).accessibilityIdentifier(AccessibilityID.Trash.unreadable)
                        }
                    }
                    ForEach(model.rows) { row in
                        Section { item(row) }
                    }
                }
                .formStyle(.grouped)
                .accessibilityIdentifier(AccessibilityID.Trash.list)
            }
        }
        .navigationTitle("Trash")
        .closesSheet()
        .overlay { if model.isWorking { ProgressView() } }
        .task { await model.load() }
        .confirmationDialog(
            "Delete “\(deleting?.title ?? "")” permanently?", isPresented: deletingBinding, titleVisibility: .visible
        ) {
            Button("Delete Permanently", role: .destructive) {
                if let row = deleting { Task { await model.deletePermanently(row) } }
            }
            .accessibilityIdentifier(AccessibilityID.Trash.deleteConfirm)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(TrashModel.deletionWarning)
        }
        // A restored item is in the list again.
        .onDisappear { Task { try? await app.reload() } }
    }

    private var deletingBinding: Binding<Bool> {
        Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } })
    }

    private func item(_ row: TrashRow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(row.title).font(.headline).accessibilityIdentifier(AccessibilityID.Trash.row(row.title))
            Text(
                "\(row.vaultLabel) · Moved to the Trash \(row.trashedAt.formatted(date: .abbreviated, time: .omitted))"
            )
            .font(.caption).foregroundStyle(.secondary)
            Text(row.explanation).font(.footnote).accessibilityIdentifier(AccessibilityID.Trash.fate(row.title))
            HStack(spacing: 16) {
                Button("Restore") { Task { await model.restore(row) } }
                    .disabled(!row.mayRestore || model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.Trash.restore(row.title))
                Button("Delete Permanently…", role: .destructive) { deleting = row }
                    .disabled(!row.mayDelete || model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.Trash.delete(row.title))
            }
            .buttonStyle(.borderless)
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .contain)
    }
}
