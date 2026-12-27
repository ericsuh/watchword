import SwiftUI
import WatchwordModel
import WatchwordPresentation

/// Values written on different devices at the same time, kept side by side until the person chooses (PRD F7.6). The
/// value the item shows is choice 0; each conflicting value follows. Choosing one discards the others (F7.7), so each
/// choice is an explicit button, and secrets stay hidden until shown. What each says, and what tells two apart, is
/// `ConflictDisplay`'s.
struct ConflictSection: View {
    @Environment(AppModel.self) private var model
    let item: Item
    /// Hidden again whenever the app resigns active or the screen is captured (`ScreenPrivacy`, F5.7, Z95).
    @State private var revealed = RevealedSecrets<ItemGroup>()

    var body: some View {
        let conflicts = ConflictDisplay.all(in: item)
        if !conflicts.isEmpty {
            Section {
                ForEach(conflicts) { conflict($0) }
            } header: {
                Label("Changed on more than one device", systemImage: "arrow.triangle.branch")
                    .accessibilityIdentifier("detail.conflicts")
            } footer: {
                Text("Choose the version to keep. The others are discarded.")
            }
        }
    }

    private func conflict(_ conflict: ConflictDisplay) -> some View {
        let isShown = revealed.isRevealed(conflict.group, under: model.privacy)
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(verbatim: conflict.name).font(.headline)
                Spacer()
                if conflict.hasSecret {
                    Button(isShown ? "Hide" : "Show") {
                        model.recordActivity()
                        revealed.toggle(conflict.group, under: model.privacy)
                    }
                    .buttonStyle(.borderless)
                    .disabled(!model.privacy.mayReveal)
                    .accessibilityLabel("\(isShown ? "Hide" : "Show") \(conflict.name)")
                }
            }
            ForEach(conflict.choices) {
                ConflictChoiceRow(item: item, conflict: conflict, choice: $0, isShown: isShown)
            }
            if conflict.group == .trashedAt {
                Text(TrashChoice.explanation(at: Date())).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}

/// One of several values of the same part, and what tells it from the others.
struct ChoiceText: View {
    let choice: ConflictDisplay.Choice
    let isShown: Bool
    let identifier: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            if choice.isHidden(revealed: isShown) {
                Text(ConflictDisplay.hidden).accessibilityLabel("Hidden")
                    .accessibilityIdentifier("\(identifier).value")
            } else {
                Text(verbatim: choice.text(revealed: isShown))
                    .textSelection(.disabled)
                    .accessibilityIdentifier("\(identifier).value")
            }
            if let code = choice.oneTimeCode, code.problem == nil {
                LiveCodeText(code: code, isShown: isShown, identifier: "\(identifier).code")
            }
            ForEach(Array(choice.details.enumerated()), id: \.offset) { _, detail in
                Text(verbatim: detail).font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct ConflictChoiceRow: View {
    @Environment(AppModel.self) private var model
    let item: Item
    let conflict: ConflictDisplay
    let choice: ConflictDisplay.Choice
    let isShown: Bool

    var body: some View {
        let identifier = "conflict.\(conflict.name).\(choice.id)"
        FieldControls {
            ChoiceText(choice: choice, isShown: isShown, identifier: identifier)
            Button(choice.id == 0 ? "Keep shown" : "Keep this") {
                Task {
                    await model.decide {
                        try await $0.resolveConflict(item, group: conflict.group, choosing: choice.value)
                    }
                }
            }
            .buttonStyle(.borderless)
            .disabled(
                model.isWorking || !model.mayDecide(on: item) || model.readOnlyReason(item.vaultID) != nil
            )
            .accessibilityLabel("\(choice.id == 0 ? "Keep shown" : "Keep this"), \(conflict.name)")
            .accessibilityIdentifier(identifier)
        }
    }
}
