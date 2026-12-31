import SwiftUI
import WatchwordPresentation

/// Changing the account password from Settings (PRD F10.1): the current password, the new one twice, how hard it is to
/// guess, what the change does, and then that it is done. What is typed, checked and said is `ChangePasswordModel`'s,
/// which the app keeps: a change that has begun goes on whatever becomes of this sheet.
struct ChangePasswordView: View {
    @Environment(AppModel.self) private var app
    @Environment(\.screenCloser) private var closer
    let model: ChangePasswordModel
    /// Cleared when Change is pressed: on iOS the keyboard would otherwise stay up over the outcome.
    @FocusState private var focus: Entry?

    private enum Entry: Hashable { case current, new, confirmation }

    var body: some View {
        Form {
            if let done = model.done { outcome(done) } else if model.isAsking { question } else { fields }
        }
        .formStyle(.grouped)
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("Change Account Password")
        .toolbar {
            if model.done != nil {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        model.acknowledge()
                        closer?.close()
                    }
                    .accessibilityIdentifier(AccessibilityID.ChangePassword.done)
                }
            } else {
                ToolbarItem(placement: .cancellationAction) {
                    // A change under way cannot be called back, and its answer comes here.
                    Button("Cancel") { closer?.close() }
                        .disabled(model.isWorking)
                        .accessibilityIdentifier(AccessibilityID.ChangePassword.cancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if model.isAsking {
                        Button(ChangePasswordModel.Question.goOn) { Task { await model.changeAnyway() } }
                            .accessibilityIdentifier(AccessibilityID.ChangePassword.changeAnyway)
                    } else {
                        Button("Change") {
                            focus = nil
                            Task { await model.change() }
                        }
                        .disabled(model.form.problem != nil || model.isWorking)
                        .accessibilityIdentifier(AccessibilityID.ChangePassword.confirm)
                    }
                }
            }
        }
        .overlay { if model.isWorking { ProgressView() } }
        .onDisappear {
            model.close()
            // The sync that follows a change may have changed the items.
            Task { try? await app.reload() }
        }
    }

    @ViewBuilder private var fields: some View {
        @Bindable var model = model
        // First, clear of the keyboard: where the last try was refused, the fields are empty again.
        if let message = model.errorMessage {
            Section {
                Text(message).foregroundStyle(.red).accessibilityIdentifier(AccessibilityID.ChangePassword.error)
            }
        }
        Section {
            SecureField("Current account password", text: $model.form.current)
                .focused($focus, equals: .current)
                .accessibilityIdentifier(AccessibilityID.ChangePassword.current)
            SecureField("New account password", text: $model.form.new)
                .focused($focus, equals: .new)
                .accessibilityIdentifier(AccessibilityID.ChangePassword.new)
            SecureField("Confirm new password", text: $model.form.confirmation)
                .focused($focus, equals: .confirmation)
                .accessibilityIdentifier(AccessibilityID.ChangePassword.confirmation)
        }
        .disabled(model.isWorking)
        if let strength = model.strength {
            Section("Strength") {
                VStack(alignment: .leading, spacing: 4) {
                    Label(
                        strength.label, systemImage: strength.isStrong ? "checkmark.shield" : "exclamationmark.shield"
                    )
                    .foregroundStyle(strength.isStrong ? .green : .orange)
                    Text(strength.explanation).font(.footnote).foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier(AccessibilityID.ChangePassword.strength)
            }
        }
        if let problem = model.form.problem, !model.form.current.isEmpty {
            Section {
                Text(problem).font(.footnote).foregroundStyle(.secondary)
                    .accessibilityIdentifier(AccessibilityID.ChangePassword.problem)
            }
        }
        Section("What this does") {
            ForEach(model.whatHappens, id: \.self) { Text($0).font(.footnote) }
        }
    }

    private var question: some View {
        Section {
            Text(ChangePasswordModel.Question.title).font(.headline)
                .accessibilityIdentifier(AccessibilityID.ChangePassword.question)
            ForEach(ChangePasswordModel.Question.paragraphs, id: \.self) { Text($0) }
        }
    }

    private func outcome(_ done: ChangePasswordModel.Done) -> some View {
        Section {
            Label(ChangePasswordModel.Done.title, systemImage: "checkmark.circle.fill")
                .font(.headline)
                .foregroundStyle(.green)
                .accessibilityIdentifier(AccessibilityID.ChangePassword.outcome)
            ForEach(done.paragraphs, id: \.self) { Text($0) }
        }
    }
}
