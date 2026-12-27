import SwiftUI
import WatchwordGenerator
import WatchwordModel
import WatchwordPresentation

/// The item's fields, one row each, and the control that adds one (PRD F1.2). Every rule is `ItemEditorForm`'s.
struct EditorFieldsSection: View {
    @Environment(AppModel.self) private var model
    let editor: ItemEditorModel
    let form: ItemEditorForm
    /// Hidden again whenever the app resigns active or the screen is captured (`ScreenPrivacy`, F5.7, Z95).
    @State private var revealed = RevealedSecrets<EditorRow.ID>()
    /// The rows whose name is being edited: one just added, and one the person chose to rename.
    @State private var naming: Set<EditorRow.ID> = []
    @FocusState private var focus: EditorBox?
    /// The box that takes the focus once it is there.
    @State private var wanted: EditorBox?

    var body: some View {
        let names = form.rowNames
        Section("Fields") {
            ForEach(form.rows) { row in
                EditorRowView(
                    editor: editor, form: form, row: row, called: names[row.id] ?? row.name, revealed: $revealed,
                    naming: $naming, focus: $focus,
                    wanted: $wanted)
            }
            if form.mayAddField {
                addMenu
            } else {
                Text("An item can have \(ItemEditorForm.maximumFields) fields. Remove one to add another.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private var addMenu: some View {
        Menu {
            ForEach(ItemEditorForm.addableKinds, id: \.self) { kind in
                Button(FieldWording.name(kind)) { add(kind) }
                    .accessibilityIdentifier(AccessibilityID.Edit.add(kind.rawValue))
            }
        } label: {
            MenuLabel(title: "Add Field", fillsRow: true)
        }
        .menuTargetKeepsRowHeight(12)
        .accessibilityIdentifier(AccessibilityID.Edit.addField)
    }

    private func add(_ kind: FieldKind) {
        guard let id = editor.form?.add(kind) else { return }
        naming.insert(id)
        // Empty, and asked for just now: a list is typed where it can be seen.
        if editor.form?[id]?.isMultiline == true { revealed.reveal(id, under: model.privacy) }
        wanted = editor.form?[id]?.kind == .securityQuestion ? .question(id) : .value(id)
    }
}

/// A box of a row that can take the focus: the one the person is about to type in, after they added a field or chose to
/// rename one.
private enum EditorBox: Hashable {
    case name(EditorRow.ID)
    case question(EditorRow.ID)
    case value(EditorRow.ID)
}

private struct TakesFocus: ViewModifier {
    let box: EditorBox
    let focus: FocusState<EditorBox?>.Binding
    @Binding var wanted: EditorBox?

    func body(content: Content) -> some View {
        content
            .focused(focus, equals: box)
            // Asked for by the box itself: before it is on the screen the focus has nowhere to go.
            .onChange(of: wanted, initial: true) {
                guard wanted == box else { return }
                wanted = nil
                focus.wrappedValue = box
            }
    }
}

/// The question before a field is taken out, by its name (`ItemEditorModel.remove`). On the form and not on the row: a
/// row scrolled away takes its dialog with it.
struct FieldRemovalDialog: ViewModifier {
    let editor: ItemEditorModel

    func body(content: Content) -> some View {
        content.confirmationDialog(
            editor.removal?.title ?? "", isPresented: isPresented, titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) { editor.confirmRemoval() }
                .accessibilityIdentifier(AccessibilityID.Edit.confirmRemoval)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(editor.removal?.message ?? "")
        }
    }

    private var isPresented: Binding<Bool> {
        let editor = editor
        return Binding(get: { editor.isAskingToRemove }, set: { if !$0 { editor.cancelRemoval() } })
    }
}

/// One field: its name, its value in the control its kind needs, what there is to say of it, and why it cannot be
/// saved once a save was tried.
private struct EditorRowView: View {
    let editor: ItemEditorModel
    let form: ItemEditorForm
    let row: EditorRow
    /// Its name, and a number where another row has the same (`ItemEditorForm.rowNames`).
    let called: String
    @Binding var revealed: RevealedSecrets<EditorRow.ID>
    @Binding var naming: Set<EditorRow.ID>
    let focus: FocusState<EditorBox?>.Binding
    @Binding var wanted: EditorBox?

    private var suffix: String { "\(row.kind.rawValue).\(form.ordinal(of: row.id))" }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                name
                Spacer()
                EditorRowMenu(
                    editor: editor, form: form, row: row, called: called, suffix: suffix, naming: $naming,
                    wanted: $wanted)
            }
            if row.kind == .securityQuestion, !row.isInConflict {
                // A prompt, since a form on macOS shows no label in a field, and these are two boxes.
                TextField(
                    form.spokenName(of: .question, in: row.id), text: editor.binding(row.id, \.question),
                    prompt: Text("Question, as the site asks it")
                )
                .labelsHidden()
                .typedAsIs()
                .modifier(TakesFocus(box: .question(row.id), focus: focus, wanted: $wanted))
                .accessibilityIdentifier(AccessibilityID.Edit.question(suffix))
            }
            if row.isInConflict {
                ConflictNotice(identifier: AccessibilityID.Edit.conflict(suffix))
            } else if let passkey = row.passkey {
                Text(verbatim: passkey.text).font(.callout).foregroundStyle(.secondary)
            } else {
                EditorValueField(
                    editor: editor, form: form, row: row, called: called, suffix: suffix, revealed: $revealed,
                    focus: focus,
                    wanted: $wanted)
            }
            EditorRowNotes(editor: editor, form: form, row: row, suffix: suffix)
        }
    }

    @ViewBuilder private var name: some View {
        if naming.contains(row.id), !row.isInConflict {
            TextField(
                form.spokenName(of: .name, in: row.id), text: editor.binding(row.id, \.label), prompt: Text("Name")
            )
            .labelsHidden()
            .typedAsIs()
            .font(.caption)
            .modifier(TakesFocus(box: .name(row.id), focus: focus, wanted: $wanted))
            .accessibilityIdentifier(AccessibilityID.Edit.label(suffix))
        } else {
            Text(verbatim: called).font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// What opens a menu. On iOS only the label takes the tap, not the row it is in: a finger needs 44 points of it, and a
/// menu alone in its row takes the whole width, as any other row does. On macOS it is a pop-up button of the text's
/// size.
private struct MenuLabel: View {
    let title: String
    let fillsRow: Bool

    var body: some View {
        #if os(iOS)
            Text(title)
                .frame(
                    minWidth: 44, maxWidth: fillsRow ? .infinity : nil, minHeight: 44,
                    alignment: fillsRow ? .leading : .trailing
                )
                .contentShape(Rectangle())
        #else
            Text(title)
        #endif
    }
}

extension View {
    /// Lets a `MenuLabel` reach `points` into the space above and below it, so that the row is little higher for it.
    fileprivate func menuTargetKeepsRowHeight(_ points: CGFloat) -> some View {
        #if os(iOS)
            padding(.vertical, -points)
        #else
            self
        #endif
    }
}

/// What can be done with the row as a whole.
private struct EditorRowMenu: View {
    let editor: ItemEditorModel
    let form: ItemEditorForm
    let row: EditorRow
    let called: String
    let suffix: String
    @Binding var naming: Set<EditorRow.ID>
    @Binding var wanted: EditorBox?

    var body: some View {
        Menu {
            if !row.isInConflict {
                Button("Rename") {
                    naming.insert(row.id)
                    wanted = .name(row.id)
                }
                .accessibilityIdentifier(AccessibilityID.Edit.rename(suffix))
            }
            Button("Move Up") { editor.form?.move(row.id, by: -1) }
                .disabled(!form.mayMove(row.id, by: -1))
                .accessibilityIdentifier(AccessibilityID.Edit.moveUp(suffix))
            Button("Move Down") { editor.form?.move(row.id, by: 1) }
                .disabled(!form.mayMove(row.id, by: 1))
                .accessibilityIdentifier(AccessibilityID.Edit.moveDown(suffix))
            if !row.isInConflict {
                Button("Remove…", role: .destructive) { editor.remove(row.id) }
                    .accessibilityIdentifier(AccessibilityID.Edit.remove(suffix))
            }
        } label: {
            MenuLabel(title: "More", fillsRow: false)
        }
        .menuTargetKeepsRowHeight(10)
        .fixedSize()
        .font(.caption)
        .accessibilityLabel("More for \(called)")
        .accessibilityIdentifier(AccessibilityID.Edit.more(suffix))
    }
}

/// The value: a secret in a secure field until it is shown, and one with line breaks in a control of several lines, and
/// there only while it is shown, since no secure control has more than one.
private struct EditorValueField: View {
    @Environment(AppModel.self) private var model
    let editor: ItemEditorModel
    let form: ItemEditorForm
    let row: EditorRow
    let called: String
    let suffix: String
    @Binding var revealed: RevealedSecrets<EditorRow.ID>
    let focus: FocusState<EditorBox?>.Binding
    @Binding var wanted: EditorBox?

    private var isShown: Bool { !row.kind.isSecret || revealed.isRevealed(row.id, under: model.privacy) }

    /// The first user name and the first password keep the names they have always had.
    private var identifier: String {
        if row.id == form.loginRow { return "edit.username" }
        return row.kind == .password && form.ordinal(of: row.id) == 0
            ? "edit.password" : AccessibilityID.Edit.value(suffix)
    }

    var body: some View {
        control.modifier(TakesFocus(box: .value(row.id), focus: focus, wanted: $wanted))
        // Below the value, which would have little room beside them.
        if row.kind.isSecret {
            SecretRowButtons(
                editor: editor, form: form, row: row, called: called, suffix: suffix, isShown: isShown
            ) { toggle() }
        }
    }

    private func toggle() {
        model.recordActivity()
        revealed.toggle(row.id, under: model.privacy)
    }

    private var prompt: Text { Text(verbatim: row.valueName) }

    private var spokenName: String {
        row.kind == .securityQuestion ? form.spokenName(of: .answer, in: row.id) : called
    }

    @ViewBuilder private var control: some View {
        let text = editor.binding(row.id, \.value)
        if row.isMultiline {
            if isShown {
                SeveralLinesField(
                    name: spokenName, text: text, isExact: row.isTypedExactly, identifier: identifier)
            } else {
                Text("Press Show to see or edit it.").font(.callout).foregroundStyle(.secondary)
            }
        } else if isShown {
            TextField(spokenName, text: text, prompt: prompt)
                .labelsHidden()
                .typedAsIs(exactly: row.isTypedExactly)
                .accessibilityIdentifier(identifier)
        } else {
            // Its own keyboard changes nothing that is typed.
            SecureField(spokenName, text: text, prompt: prompt)
                .labelsHidden()
                .typedAsIs()
                .accessibilityIdentifier(identifier)
        }
    }
}

/// Generate, Show and Copy, each saying what of to someone who hears it alone.
private struct SecretRowButtons: View {
    @Environment(AppModel.self) private var model
    let editor: ItemEditorModel
    let form: ItemEditorForm
    let row: EditorRow
    let called: String
    let suffix: String
    let isShown: Bool
    let toggle: () -> Void

    var body: some View {
        FieldControls {
            if row.kind == .password {
                Button("Generate") { generate() }
                    .accessibilityLabel("Generate \(called)")
                    .accessibilityIdentifier(
                        form.ordinal(of: row.id) == 0 ? "edit.generate" : AccessibilityID.Edit.generate(suffix))
            }
            Button(isShown ? "Hide" : "Show", action: toggle)
                .disabled(!model.privacy.mayReveal)
                .accessibilityLabel("\(isShown ? "Hide" : "Show") \(called)")
                .accessibilityIdentifier(AccessibilityID.Edit.show(suffix))
            // The system's own Copy in a field that is shown has no expiry and leaves the device (F5.6).
            Button("Copy") {
                model.recordActivity()
                if let secret = row.copied { Clipboard.copy(secret) }
            }
            .disabled(row.copied == nil)
            .accessibilityLabel("Copy \(called)")
            .accessibilityIdentifier(AccessibilityID.Edit.copy(suffix))
        }
        .buttonStyle(.borderless)
    }

    private func generate() {
        var generator = PasswordGenerator()
        if let password = try? generator.generate(RandomPasswordPolicy()) {
            editor.form?[row.id]?.value = password
        }
    }
}

/// What is said under a row.
private struct EditorRowNotes: View {
    let editor: ItemEditorModel
    let form: ItemEditorForm
    let row: EditorRow
    let suffix: String

    var body: some View {
        if editor.showsRefusals, let refusal = row.refusal {
            Text(refusal.message).font(.footnote).foregroundStyle(.red)
                .accessibilityIdentifier(AccessibilityID.Edit.refusal(suffix))
        }
        if let said = form.autoFillNote(for: row.id) { note(said) }
        if row.isUnusable { note("What is saved here makes no code. Enter the key again to replace it.") }
        if row.kind == .totp, !row.isInConflict { note(Self.keyHint) }
        if row.kind == .recoveryCodes, !row.isInConflict { note("One code on each line.") }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.footnote).foregroundStyle(.secondary)
    }

    /// Leaving the app locks it on iOS (`AutoLockPolicy`), and a lock drops what is typed here (PRD F5.5).
    private static var keyHint: String {
        #if os(iOS)
            "The setup link or key the site shows. Copy it before you start: leaving Watchword locks it, and closes "
                + "this."
        #else
            "The setup link or key the site shows."
        #endif
    }
}
