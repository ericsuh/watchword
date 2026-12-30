import SwiftUI
import WatchwordModel
import WatchwordPresentation

/// Whose field a hidden part is of: the item's as it is now, or an earlier version's.
enum SecretOwner: Hashable {
    case field(UUID)
    case earlier(EarlierField.RevealID)
}

/// A part of a field that is hidden until the person asks for it.
enum SecretPart: Hashable {
    case value(SecretOwner)
    /// The key a one-time code is made from: shown by a control of its own, never with the code.
    case setupKey(SecretOwner)
}

/// The identifiers of one field's controls: its Copy, and every other by the name it has on the item's screen
/// (`AccessibilityID.Detail`). The item's screen is still under that of an earlier version, so the two never share one.
struct FieldIdentifiers {
    let copy: String
    let control: (String) -> String
}

/// What marks a recovery code used: only on the item's own screen.
struct CodeMarking {
    let item: Item
    /// The person may not write here, or has first to choose between two lists (`ItemDecisionModel.mayMarkCodes`).
    let isReadOnly: Bool
}

struct ItemFieldsSection: View {
    let item: Item
    let isReadOnly: Bool
    @Binding var revealed: RevealedSecrets<SecretPart>

    var body: some View {
        let inConflict = ItemDecisionModel.fieldsInConflict(of: item)
        let ofKind = FieldDisplay.places(item.fields.map(\.kind))
        let named = FieldDisplay.places(item.fields.map(\.label))
        Section("Fields") {
            ForEach(Array(item.fields.enumerated()), id: \.element.id) { index, field in
                ItemFieldView(
                    item: item, field: field, isReadOnly: isReadOnly, isInConflict: inConflict.contains(field.id),
                    ofKind: ofKind[index], named: named[index], revealed: $revealed)
            }
        }
    }
}

/// One field on the item's screen, by its kind (`FieldDisplay`; PRD F1.2, F5.6, F5.7).
struct ItemFieldView: View {
    let item: Item
    let field: Field
    let isReadOnly: Bool
    let isInConflict: Bool
    /// The field's place among those of its kind, and among those with its label (`FieldDisplay.places`), for
    /// identifiers that no two controls share.
    let ofKind: Int
    let named: Int
    @Binding var revealed: RevealedSecrets<SecretPart>

    var body: some View {
        FieldRows(
            display: FieldDisplay(field), owner: .field(field.id),
            identifiers: FieldIdentifiers(copy: AccessibilityID.numbered("detail.copy.\(field.label)", named)) {
                AccessibilityID.numbered($0, ofKind)
            },
            marking: CodeMarking(item: item, isReadOnly: isReadOnly || isInConflict), revealed: $revealed)
    }
}

/// What is shown of a field, and its controls: the same for the item as it is now and for an earlier version.
struct FieldRows: View {
    let display: FieldDisplay
    let owner: SecretOwner
    let identifiers: FieldIdentifiers
    /// `nil` where a recovery code cannot be marked.
    let marking: CodeMarking?
    @Binding var revealed: RevealedSecrets<SecretPart>

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: display.name).font(.caption).foregroundStyle(.secondary)
            if let question = display.question { Text(verbatim: question).textSelection(.enabled) }
            switch display.content {
            case .text(let text):
                PlainValueRow(name: display.name, text: text, copied: display.copied, identifier: identifiers.copy)
            case .secret(let secret):
                SecretValueRow(
                    part: .value(owner), name: display.name, secret: secret, copied: display.copied,
                    identifier: identifiers.copy, revealed: $revealed)
            case .recoveryCodes(let codes):
                RecoveryCodeRows(
                    fieldID: display.id, owner: owner, name: display.name, codes: codes, identifiers: identifiers,
                    marking: marking, revealed: $revealed)
            case .oneTimeCode(let code):
                OneTimeCodeRows(
                    owner: owner, name: display.name, code: code, identifiers: identifiers, revealed: $revealed)
            case .passkey(let passkey):
                Text(verbatim: passkey.text).textSelection(.enabled)
            }
        }
    }
}

/// Copies through `Clipboard` and nothing else: a system Copy would bypass its expiry and leave the device (F5.6).
private struct CopyButton: View {
    @Environment(AppModel.self) private var model
    var title = "Copy"
    /// What it copies, for someone who hears the button alone.
    let name: String
    let identifier: String
    /// Asked for at the tap.
    let value: () -> String?

    var body: some View {
        Button(title) {
            model.recordActivity()
            if let value = value() { Clipboard.copy(value) }
        }
        .buttonStyle(.borderless)
        .accessibilityLabel("\(title) \(name)")
        .accessibilityIdentifier(identifier)
    }
}

/// A line of controls, one under another where the text is so large that beside each other they would leave the first
/// no room, or where there are too many for a phone's width (`isStacked`). One layout that changes, so that nothing in
/// it is made anew.
struct FieldControls<Content: View>: View {
    @Environment(\.dynamicTypeSize) private var size
    var isStacked = false
    @ViewBuilder let content: () -> Content

    var body: some View {
        let layout =
            isStacked || size.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 12))
        layout { content() }
    }
}

private struct RevealButton: View {
    @Environment(AppModel.self) private var model
    let part: SecretPart
    let name: String
    var show = "Show"
    var hide = "Hide"
    let identifier: String
    @Binding var revealed: RevealedSecrets<SecretPart>

    var body: some View {
        let title = revealed.isRevealed(part, under: model.privacy) ? hide : show
        Button(title) {
            model.recordActivity()
            revealed.toggle(part, under: model.privacy)
        }
        .buttonStyle(.borderless)
        .disabled(!model.privacy.mayReveal)
        .accessibilityLabel("\(title) \(name)")
        .accessibilityIdentifier(identifier)
    }
}

/// A secret, or what stands for one while it is hidden. Secrets are not selectable (F5.6).
private struct SecretText: View {
    let text: String
    let isShown: Bool

    var body: some View {
        if isShown {
            Text(verbatim: text).font(.system(.body, design: .monospaced)).textSelection(.disabled)
        } else {
            Text(ConflictDisplay.hidden).accessibilityLabel("Hidden")
        }
    }
}

private struct PlainValueRow: View {
    let name: String
    let text: String
    let copied: String?
    let identifier: String

    var body: some View {
        FieldControls {
            Text(verbatim: text).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            if let copied { CopyButton(name: name, identifier: identifier) { copied } }
        }
    }
}

private struct SecretValueRow: View {
    @Environment(AppModel.self) private var model
    let part: SecretPart
    let name: String
    let secret: String
    let copied: String?
    let identifier: String
    @Binding var revealed: RevealedSecrets<SecretPart>

    var body: some View {
        FieldControls {
            if let copied {
                SecretText(text: secret, isShown: revealed.isRevealed(part, under: model.privacy))
                    .frame(maxWidth: .infinity, alignment: .leading)
                RevealButton(part: part, name: name, identifier: identifier + ".show", revealed: $revealed)
                CopyButton(name: name, identifier: identifier) { copied }
            } else {
                Text("Empty").foregroundStyle(.secondary)
            }
        }
    }
}

/// Recovery codes, each copied and marked by itself (scenario S2).
private struct RecoveryCodeRows: View {
    @Environment(AppModel.self) private var model
    let fieldID: UUID
    let owner: SecretOwner
    let name: String
    let codes: [FieldDisplay.RecoveryCode]
    let identifiers: FieldIdentifiers
    let marking: CodeMarking?
    @Binding var revealed: RevealedSecrets<SecretPart>

    var body: some View {
        // Asked once for all the codes: it is looked up by the whole list where the list is an earlier version's.
        let isShown = revealed.isRevealed(.value(owner), under: model.privacy)
        let mayMark = marking.map { !$0.isReadOnly && model.mayDecide(on: $0.item) } ?? false
        HStack {
            Text("\(codes.count { !$0.isUsed }) of \(codes.count) not used").foregroundStyle(.secondary)
                .accessibilityIdentifier(identifiers.control(AccessibilityID.Detail.unusedCodes))
            Spacer()
            RevealButton(
                part: .value(owner), name: name, identifier: identifiers.control(AccessibilityID.Detail.showCodes),
                revealed: $revealed)
        }
        ForEach(codes) { row($0, isShown: isShown, mayMark: mayMark) }
    }

    private func row(_ code: FieldDisplay.RecoveryCode, isShown: Bool, mayMark: Bool) -> some View {
        // By its number too: hidden, the codes look alike.
        let number = "Code \(code.id + 1)"
        return FieldControls {
            VStack(alignment: .leading, spacing: 2) {
                Text(code.isUsed ? "\(number), used" : number).font(.caption).foregroundStyle(.secondary)
                SecretText(text: code.code, isShown: isShown)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            CopyButton(name: number, identifier: identifiers.control(AccessibilityID.Detail.copyCode(code.id))) {
                code.code
            }
            if let item = marking?.item {
                Button(code.isUsed ? "Mark Unused" : "Mark Used") {
                    Task {
                        await model.decide {
                            try await $0.markRecoveryCode(code.id, of: fieldID, in: item, used: !code.isUsed)
                        }
                    }
                }
                .buttonStyle(.borderless)
                .disabled(!mayMark)
                .accessibilityLabel("\(code.isUsed ? "Mark Unused" : "Mark Used"), \(number)")
                .accessibilityIdentifier(identifiers.control(AccessibilityID.Detail.markCode(code.id)))
            }
        }
    }
}

/// A one-time code: the code of now while it is shown, and its key only by the control that names it (PRD F6.3).
private struct OneTimeCodeRows: View {
    @Environment(AppModel.self) private var model
    let owner: SecretOwner
    let name: String
    let code: OneTimeCodeDisplay
    let identifiers: FieldIdentifiers
    @Binding var revealed: RevealedSecrets<SecretPart>

    var body: some View {
        if let problem = code.problem {
            Text(problem).font(.callout).foregroundStyle(.orange)
        } else {
            if let account = code.account { Text(verbatim: account).foregroundStyle(.secondary) }
            FieldControls {
                LiveCodeText(
                    code: code, isShown: revealed.isRevealed(.value(owner), under: model.privacy),
                    identifier: identifiers.control(AccessibilityID.Detail.oneTimeCode)
                )
                .frame(maxWidth: .infinity, alignment: .leading)
                RevealButton(
                    part: .value(owner), name: name,
                    identifier: identifiers.control(AccessibilityID.Detail.showOneTimeCode),
                    revealed: $revealed)
                // The code valid at the tap, not the one last drawn.
                CopyButton(name: name, identifier: identifiers.copy) { code.code(at: Date())?.code }
            }
        }
        if !code.setupKey.isEmpty { setupKey }
    }

    private var setupKey: some View {
        let isShown = revealed.isRevealed(.setupKey(owner), under: model.privacy)
        return VStack(alignment: .leading, spacing: 4) {
            if isShown { SecretText(text: code.setupKey, isShown: true) }
            HStack {
                RevealButton(
                    part: .setupKey(owner), name: "of \(name)", show: "Show Key", hide: "Hide Key",
                    identifier: identifiers.control(AccessibilityID.Detail.showSetupKey), revealed: $revealed)
                if isShown {
                    CopyButton(
                        title: "Copy Key", name: "of \(name)",
                        identifier: identifiers.control(AccessibilityID.Detail.copySetupKey)
                    ) { code.setupKey }
                }
            }
        }
    }
}

/// The code valid now, changing with the time while it is on screen; nothing is computed while it is hidden.
struct LiveCodeText: View {
    let code: OneTimeCodeDisplay
    let isShown: Bool
    let identifier: String

    var body: some View {
        if isShown {
            TimelineView(.periodic(from: OneTimeCodeDisplay.wholeSecond(of: Date()), by: 1)) { context in
                if let now = code.code(at: context.date) {
                    VStack(alignment: .leading) {
                        Text(verbatim: OneTimeCodeDisplay.grouped(now))
                            .font(.system(.title3, design: .monospaced)).textSelection(.disabled)
                            .accessibilityIdentifier(identifier)
                        Text(OneTimeCodeDisplay.remaining(now)).font(.caption).foregroundStyle(.secondary)
                    }
                } else {
                    Text(OneTimeCodeDisplay.clockProblem).font(.callout).foregroundStyle(.orange)
                }
            }
        } else {
            Text(ConflictDisplay.hidden).accessibilityLabel("Hidden")
        }
    }
}
