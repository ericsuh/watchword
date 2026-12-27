import SwiftUI
import WatchwordModel
import WatchwordPresentation

/// Create or edit an item (PRD F1.2). Scopes are checked by the vault when saving (PRD F11.2); an over-broad host is
/// refused there, not here, so no UI path can skip the check. A host that resembles a saved site is refused there too
/// until the person confirms it by name (PRD F11.7): the question, which names the site and the item, comes from
/// `ItemEditorModel`. What is shown, where each value goes back to and what cannot be saved is `ItemEditorForm`'s.
struct ItemEditView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var editor: ItemEditorModel

    init(item: Item, context: ScreenContext) {
        _editor = State(initialValue: ItemEditorModel(context: context, item: item))
    }

    var body: some View {
        NavigationStack {
            Form {
                // Nothing once the vault locked: the draft went with the keys.
                if let form = editor.form { sections(form) }
            }
            // Opened again on another version, it is another form: nothing shown, named or in focus stays, and it
            // starts at its top, where it says why.
            .id(editor.form?.opening)
            .disabled(!editor.mayEdit)
            .modifier(FieldRemovalDialog(editor: editor))
            .formStyle(.grouped)
            .safeAreaInset(edge: .bottom) { EditorNotice(text: editor.notice) }
            .modifier(DiscardQuestion(editor: editor) { dismiss() })
            .modifier(LeaveOutQuestion(editor: editor) { Task { await save(leavingOut: true) } })
            .navigationTitle(title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { if editor.mayClose() { dismiss() } }
                        .disabled(!editor.mayCancel)
                        .accessibilityIdentifier(AccessibilityID.Edit.cancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { Task { await save() } }
                        .disabled(!editor.maySave || model.isWorking)
                        .accessibilityIdentifier("edit.save")
                }
            }
            // One question per look-alike host, each naming the site as it resolves and this item. Nothing has been
            // written when it appears, and "Cancel" leaves it so.
            .confirmationDialog(
                editor.prompts.first?.title ?? "", isPresented: confirming, titleVisibility: .visible
            ) {
                Button("Add Anyway", role: .destructive) {
                    // Taken here: the dialog may close, and say so, before the task runs.
                    editor.acceptHosts()
                    Task { await save(confirmed: true) }
                }
                .accessibilityIdentifier("edit.host.confirm")
                Button("Cancel", role: .cancel) { editor.cancelConfirmation() }
                    .accessibilityIdentifier("edit.host.cancel")
            } message: {
                Text(editor.prompts.map(\.message).joined(separator: "\n\n"))
            }
        }
        .interactiveDismissDisabled(!editor.maySwipeAway)
        #if os(macOS)
            .frame(minWidth: 460, minHeight: 480)
        #endif
    }

    private var title: String {
        guard let form = editor.form, form.title.isEmpty else { return editor.form?.title ?? "" }
        return form.isNewItem ? "New item" : "Untitled"
    }

    @ViewBuilder private func sections(_ form: ItemEditorForm) -> some View {
        if let ending = editor.ending {
            EndedEditorSection(ending: ending, typed: form.typed)
        } else if let message = form.reopenedMessage {
            ReopenedEditorSection(editor: editor, message: message, changes: form.unappliedDisplays)
        }
        Section {
            EditorVaultLabel(vaultID: form.vaultID)
            EditorTitleField(editor: editor, form: form)
            EditorWebsitesField(editor: editor, form: form)
        }
        EditorFieldsSection(editor: editor, form: form)
        EditorTagsSection(editor: editor, form: form)
        EditorNotesSection(editor: editor, form: form)
    }

    private var confirming: Binding<Bool> {
        let editor = editor
        return Binding(get: { editor.isAwaitingConfirmation }, set: { if !$0 { editor.cancelConfirmation() } })
    }

    private func save(confirmed: Bool = false, leavingOut: Bool = false) async {
        if await model.save(with: editor, confirmed: confirmed, leavingOut: leavingOut) {
            dismiss()
        } else if !editor.isAskingToLeaveOut, let notice = editor.notice {
            // The line under the form, to someone who does not see it: the focus stays on Save, and nothing else would
            // say that it did nothing.
            announce(notice)
        }
    }
}

/// Said before anything else that is to be read, such as Save being offered again.
@MainActor
private func announce(_ notice: String) {
    var said = AttributedString(notice)
    said.accessibilitySpeechAnnouncementPriority = .high
    AccessibilityNotification.Announcement(said).post()
}

extension ItemEditorModel {
    /// A part of the form, for a control. The form is gone after a lock, and a control still on its way out then reads
    /// `fallback` and writes nothing. Nor does one of a form that was opened again since (`change`).
    func binding<Value: Sendable>(
        _ part: WritableKeyPath<ItemEditorForm, Value> & Sendable, or fallback: Value
    ) -> Binding<Value> {
        let opening = form?.opening
        return Binding(
            get: { self.form?[keyPath: part] ?? fallback }, set: { self.change(part, to: $0, inForm: opening) })
    }

    /// A text of one row.
    func binding(_ row: EditorRow.ID, _ part: WritableKeyPath<EditorRow, String> & Sendable) -> Binding<String> {
        Binding(get: { self.form?[row]?[keyPath: part] ?? "" }, set: { self.form?[row]?[keyPath: part] = $0 })
    }
}

extension View {
    /// For what is typed into a vault: the keyboard neither learns it nor corrects it (review §Z, Z97).
    /// - Parameter exactly: Every character is stored as typed (`EditorRow.isTypedExactly`). On iOS the keyboard for an
    ///   email address is one that Apple documents as having no smart dashes, quotes or spaces, which are no part of
    ///   autocorrection and have no SwiftUI setting (docs/02-architecture.md §15).
    func typedAsIs(exactly: Bool = false) -> some View {
        autocorrectionDisabled()
            #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(exactly ? .emailAddress : .default)
            #endif
            .withoutWritingTools()
    }

    /// Writing Tools take the text to a model, and put another in its place. Only where the system has them.
    @ViewBuilder func withoutWritingTools() -> some View {
        if #available(iOS 18, macOS 15, *) { writingToolsBehavior(.disabled) } else { self }
    }
}

/// Why nothing was saved, below the form and not in it: the row it names, and what the form says at its top, can be out
/// of sight when Save is pressed.
private struct EditorNotice: View {
    let text: String?

    var body: some View {
        if let text {
            Text(text)
                .font(.callout).foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(.bar)
                .accessibilityIdentifier(AccessibilityID.Edit.notice)
        }
    }
}

/// Asked before what was typed is dropped. An alert, which always shows both buttons.
private struct DiscardQuestion: ViewModifier {
    let editor: ItemEditorModel
    let close: () -> Void

    func body(content: Content) -> some View {
        content.alert("Discard your changes?", isPresented: isPresented) {
            Button("Discard Changes", role: .destructive) { close() }
            Button("Keep Editing", role: .cancel) {}
        } message: {
            Text("What you changed here was not saved.")
        }
    }

    private var isPresented: Binding<Bool> {
        let editor = editor
        return Binding(get: { editor.isAskingToDiscard }, set: { if !$0 { editor.keepEditing() } })
    }
}

/// Asked before the item is saved without what it could not take. The save starts once this is no longer asked, which
/// SwiftUI says by its binding, set when a button is pressed
/// (https://developer.apple.com/documentation/swiftui/view/alert(_:ispresented:actions:message:)): the save can ask
/// about a website, and the two are never asked at once. Whether this one has left the screen by then is not
/// documented; the UI test of a refused edit answers both in turn.
private struct LeaveOutQuestion: ViewModifier {
    let editor: ItemEditorModel
    let save: () -> Void

    func body(content: Content) -> some View {
        content.alert(editor.leaveOutTitle, isPresented: isPresented) {
            Button(editor.leaveOutButton, role: .destructive) { editor.acceptLeavingOut() }
            Button("Keep Editing", role: .cancel) {}
        } message: {
            Text(ItemEditorModel.leaveOutMessage)
        }
        .onChange(of: editor.mayLeaveOut) { _, mayLeaveOut in
            if mayLeaveOut { save() }
        }
    }

    private var isPresented: Binding<Bool> {
        let editor = editor
        return Binding(get: { editor.isAskingToLeaveOut }, set: { if !$0 { editor.keepEditing() } })
    }
}

/// Where the item goes, by ownership and role, not by name alone: a member who may write can call a shared vault
/// "Personal" (review of the account screens, finding 4).
private struct EditorVaultLabel: View {
    @Environment(AppModel.self) private var model
    let vaultID: UUID

    var body: some View {
        if let vault = model.vault(vaultID) {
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
    }
}

/// Said of a part of the item that was changed on two devices: the editor shows it and leaves it alone.
struct ConflictNotice: View {
    let identifier: String

    var body: some View {
        Label(ItemEditorForm.conflictNotice, systemImage: "arrow.triangle.branch")
            .font(.footnote).foregroundStyle(.orange)
            .accessibilityIdentifier(identifier)
    }
}

private struct EditorTitleField: View {
    let editor: ItemEditorModel
    let form: ItemEditorForm

    var body: some View {
        // A title is a name for people: the keyboard may help with it.
        TextField("Title", text: editor.binding(\.title, or: ""))
            .withoutWritingTools()
            .disabled(form.isInConflict(.title))
            .accessibilityIdentifier("edit.title")
        if form.isInConflict(.title) { ConflictNotice(identifier: AccessibilityID.Edit.conflict("title")) }
    }
}

private struct EditorWebsitesField: View {
    let editor: ItemEditorModel
    let form: ItemEditorForm

    var body: some View {
        TextField("Websites (comma-separated)", text: editor.binding(\.websites, or: ""))
            .typedAsIs(exactly: true)
            .disabled(form.isInConflict(.scopes))
            .accessibilityIdentifier("edit.host")
        if form.isInConflict(.scopes) { ConflictNotice(identifier: AccessibilityID.Edit.conflict("websites")) }
    }
}

private struct EditorTagsSection: View {
    let editor: ItemEditorModel
    let form: ItemEditorForm

    var body: some View {
        Section("Tags") {
            ForEach(form.tags, id: \.self) { tag in
                HStack {
                    Text(FieldWording.line(tag))
                    Spacer()
                    Button("Remove") { editor.form?.removeTag(tag) }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Remove tag \(FieldWording.line(tag))")
                        .disabled(form.isInConflict(.tags))
                        .accessibilityIdentifier(AccessibilityID.Edit.removeTag(tag))
                }
            }
            if form.isInConflict(.tags) {
                ConflictNotice(identifier: AccessibilityID.Edit.conflict("tags"))
            } else {
                newTag
            }
            if let refusal = form.tagRefusal { Text(refusal).font(.footnote).foregroundStyle(.red) }
        }
    }

    private var newTag: some View {
        HStack {
            TextField("New tag", text: editor.binding(\.newTag, or: ""))
                .typedAsIs()
                .onSubmit { editor.form?.addTag() }
                .accessibilityIdentifier(AccessibilityID.Edit.newTag)
            Button("Add") { editor.form?.addTag() }
                .buttonStyle(.borderless)
                .accessibilityLabel("Add tag")
                .disabled(form.newTag.isEmpty)
                .accessibilityIdentifier(AccessibilityID.Edit.addTag)
        }
    }
}

private struct EditorNotesSection: View {
    let editor: ItemEditorModel
    let form: ItemEditorForm

    var body: some View {
        Section {
            // Notes are where people put recovery phrases.
            TextField("Notes", text: editor.binding(\.notes, or: ""), axis: .vertical)
                .typedAsIs()
                .accessibilityIdentifier(AccessibilityID.Edit.notes)
            Toggle("Hide from AutoFill suggestions", isOn: editor.binding(\.excludedFromSuggestions, or: false))
                .disabled(form.isInConflict(.excludedFromSuggestions))
            if form.isInConflict(.excludedFromSuggestions) {
                ConflictNotice(identifier: AccessibilityID.Edit.conflict("suggestions"))
            }
        }
    }
}

/// The item was changed elsewhere, and the form shows it as it is now: it says so first, and lists what the person
/// changed that it could not take, beside what the item has there. What each says and offers is `UnappliedDisplay`'s.
private struct ReopenedEditorSection: View {
    @Environment(AppModel.self) private var model
    let editor: ItemEditorModel
    let message: String
    let changes: [UnappliedDisplay]
    @State private var revealed = RevealedSecrets<UnappliedDisplay.ID>()
    /// The long ones shown whole.
    @State private var whole: Set<UnappliedDisplay.ID> = []

    var body: some View {
        Section {
            Banner(text: message, systemImage: "arrow.triangle.branch")
                .accessibilityIdentifier(AccessibilityID.Edit.reopened)
            ForEach(Array(changes.enumerated()), id: \.element.id) { row($0.element, number: $0.offset) }
        }
    }

    private func row(_ change: UnappliedDisplay, number: Int) -> some View {
        let isShown = revealed.isRevealed(change.id, under: model.privacy)
        let isLong = change.isLong(revealed: isShown)
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(verbatim: change.name).font(.headline)
                Spacer()
                if change.hasSecret {
                    Button(isShown ? "Hide" : "Show") {
                        model.recordActivity()
                        revealed.toggle(change.id, under: model.privacy)
                    }
                    .buttonStyle(.borderless)
                    .disabled(!model.privacy.mayReveal)
                    .accessibilityLabel("\(isShown ? "Hide" : "Show") what is hidden, \(change.name)")
                    .accessibilityIdentifier(AccessibilityID.Edit.unapplied("show", number))
                }
            }
            Group {
                value("Yours", change.yours, isShown: isShown, AccessibilityID.Edit.unapplied("yours", number))
                value("In the item now", change.now, isShown: isShown, AccessibilityID.Edit.unapplied("now", number))
            }
            .lineLimit(isLong && !whole.contains(change.id) ? 6 : nil)
            if isLong {
                let isWhole = whole.contains(change.id)
                Button(isWhole ? "Less" : "More") {
                    if isWhole { whole.remove(change.id) } else { whole.insert(change.id) }
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("\(isWhole ? "Less" : "More") of \(change.name)")
                .accessibilityIdentifier(AccessibilityID.Edit.unapplied("more", number))
            }
            if let note = change.note { Text(note).font(.footnote).foregroundStyle(.secondary) }
            FieldControls(isStacked: change.actions.count + change.copies.count > 3) {
                ForEach(change.actions, id: \.self) { action in
                    Button(action.rawValue) {
                        if let done = editor.apply(action, to: change.id) { announce(done) }
                    }
                    .accessibilityLabel("\(action.rawValue), \(change.name)")
                    .accessibilityIdentifier(AccessibilityID.Edit.unapplied("\(action)", number))
                }
                ForEach(change.copies) { copy in
                    Button(copy.id.rawValue) {
                        model.recordActivity()
                        Clipboard.copy(copy.text)
                    }
                    .accessibilityLabel("\(copy.id.rawValue), \(change.name)")
                    .accessibilityIdentifier(AccessibilityID.Edit.unapplied("copy.\(copy.id)", number))
                }
            }
            .buttonStyle(.borderless)
        }
    }

    @ViewBuilder private func value(
        _ whose: String, _ choice: ConflictDisplay.Choice?, isShown: Bool, _ identifier: String
    ) -> some View {
        if let choice {
            VStack(alignment: .leading, spacing: 2) {
                Text(whose).font(.caption).foregroundStyle(.secondary)
                ChoiceText(choice: choice, isShown: isShown, identifier: identifier)
            }
        }
    }
}

/// Nothing here can be saved any more: it says so first, and gives back everything typed here, which nobody else may
/// have once this closes, secrets hidden until asked for.
private struct EndedEditorSection: View {
    @Environment(AppModel.self) private var model
    let ending: ItemEditorModel.Ending
    let typed: [ItemEditorForm.Typed]
    @State private var revealed = RevealedSecrets<ItemEditorForm.Typed.ID>()

    var body: some View {
        let numbers = numbers
        Section {
            Banner(text: ending.message).accessibilityIdentifier(AccessibilityID.Edit.outdated)
            ForEach(typed) { row($0, number: numbers[$0.id] ?? 0) }
        }
    }

    /// The first secret has the plain identifiers, and the others are numbered after it.
    private var numbers: [ItemEditorForm.Typed.ID: Int] {
        let ordered = typed.filter(\.isSecret) + typed.filter { !$0.isSecret }
        return Dictionary(ordered.enumerated().map { ($0.element.id, $0.offset) }, uniquingKeysWith: min)
    }

    private func row(_ value: ItemEditorForm.Typed, number: Int) -> some View {
        let shown = !value.isSecret || revealed.isRevealed(value.id, under: model.privacy)
        return FieldControls {
            VStack(alignment: .leading) {
                Text("\(value.name), as typed here").font(.caption).foregroundStyle(.secondary)
                // Not selectable: a system Copy would bypass the expiring, local-only clipboard (F5.6).
                if shown {
                    Text(verbatim: value.value).textSelection(.disabled)
                } else {
                    Text(ConflictDisplay.hidden).accessibilityLabel("Hidden")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if value.isSecret {
                Button(shown ? "Hide" : "Show") {
                    model.recordActivity()
                    revealed.toggle(value.id, under: model.privacy)
                }
                .buttonStyle(.borderless)
                .disabled(!model.privacy.mayReveal)
                .accessibilityLabel("\(shown ? "Hide" : "Show") \(value.name)")
                .accessibilityIdentifier(AccessibilityID.Edit.showTyped(number))
            }
            Button("Copy") {
                model.recordActivity()
                Clipboard.copy(value.value)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Copy \(value.name)")
            .accessibilityIdentifier(AccessibilityID.Edit.copyTyped(number))
        }
    }
}
