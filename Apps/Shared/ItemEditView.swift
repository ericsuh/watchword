import SwiftUI
import WatchwordGenerator
import WatchwordModel
import WatchwordPresentation

/// Create or edit an item. Scopes are checked by the vault when saving (PRD F11.2); an over-broad host is refused
/// there, not here, so no UI path can skip the check. A host that resembles a saved site is refused there too until
/// the person confirms it by name (PRD F11.7): the question, which names the site and the item, comes from
/// `ItemEditorModel`. What is shown, and which field each value goes back to, is `ItemEditorForm`'s.
struct ItemEditView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var editor: ItemEditorModel?
    @State private var form: ItemEditorForm

    init(item: Item) {
        _form = State(initialValue: ItemEditorForm(item))
    }

    var body: some View {
        NavigationStack {
            Form {
                if let vault = model.vault(form.vaultID) {
                    // Where the item goes, by ownership and role, not by name alone: a member who may write can call
                    // a shared vault "Personal" (review of the account screens, finding 4).
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Saving to \(vault.name)")
                            Text(vault.isShared ? "\(vault.badge). Everyone in this vault can see it." : vault.badge)
                                .font(.caption).foregroundStyle(vault.isShared ? Color.orange : Color.secondary)
                        }
                    } icon: {
                        Image(systemName: vault.isShared ? "person.2.fill" : "lock.fill")
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("edit.vault")
                }
                TextField("Title", text: $form.title).accessibilityIdentifier("edit.title")
                TextField("Websites (comma-separated)", text: $form.websites)
                    .autocorrectionDisabled()
                    #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                    #endif
                    .accessibilityIdentifier("edit.host")
                TextField("Username or email", text: $form.login)
                    .autocorrectionDisabled()
                    #if os(iOS)
                        .textInputAutocapitalization(.never)
                    #endif
                    .accessibilityIdentifier("edit.username")
                HStack {
                    SecureField("Password", text: $form.password).accessibilityIdentifier("edit.password")
                    Button("Generate") {
                        var generator = PasswordGenerator()
                        form.password = (try? generator.generate(RandomPasswordPolicy())) ?? form.password
                    }
                    .accessibilityIdentifier("edit.generate")
                }
                // Notes are where people put recovery phrases: no autocorrection or capitalisation, so the
                // keyboard neither learns nor rewrites them (review §Z, Z97).
                TextField("Notes", text: $form.notes, axis: .vertical)
                    .autocorrectionDisabled()
                    #if os(iOS)
                        .textInputAutocapitalization(.never)
                    #endif
                Toggle("Hide from AutoFill suggestions", isOn: $form.excludedFromSuggestions)
                ErrorText(message: model.errorMessage)
            }
            .formStyle(.grouped)
            .navigationTitle(form.title.isEmpty ? "New item" : form.title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { Task { await save(confirmed: false) } }
                        .disabled(form.title.isEmpty || model.isWorking)
                        .accessibilityIdentifier("edit.save")
                }
            }
            // One question per look-alike host, each naming the site as it resolves and this item. Nothing has been
            // written when it appears, and "Cancel" leaves it so.
            .confirmationDialog(
                editor?.prompts.first?.title ?? "", isPresented: confirming, titleVisibility: .visible
            ) {
                Button("Add Anyway", role: .destructive) { Task { await save(confirmed: true) } }
                    .accessibilityIdentifier("edit.host.confirm")
                Button("Cancel", role: .cancel) { editor?.cancelConfirmation() }
                    .accessibilityIdentifier("edit.host.cancel")
            } message: {
                Text((editor?.prompts ?? []).map(\.message).joined(separator: "\n\n"))
            }
        }
        #if os(macOS)
            .frame(minWidth: 460, minHeight: 420)
        #endif
    }

    private var confirming: Binding<Bool> {
        Binding(
            get: { editor?.isAwaitingConfirmation ?? false },
            set: { if !$0 { editor?.cancelConfirmation() } })
    }

    private func save(confirmed: Bool) async {
        guard let context = model.screenContext else { return }
        let editor = editor ?? ItemEditorModel(context: context)
        self.editor = editor
        if await model.save(form.item, with: editor, confirmed: confirmed) { dismiss() }
    }
}
