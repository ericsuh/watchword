import SwiftUI
import WatchwordAutoFill
import WatchwordPresentation

/// The AutoFill extension's one screen (docs/02-architecture.md §9.3), laid out from `AutoFillRequestModel`, which
/// decides everything on it. The app compiles it too, for the UI tests.
///
/// The button at the top is the only way out but a login of the list: a warning or a refusal has no other.
struct AutoFillRequestView: View {
    let model: AutoFillRequestModel

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Watchword").font(.headline)
                Spacer()
                Button(closeTitle, role: .cancel) { model.cancel() }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier(AccessibilityID.AutoFill.close)
            }
            .padding()
            Divider()
            content.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var closeTitle: String {
        switch model.screen {
        case .message: return "Close"
        case .lookAlike: return "Go Back"
        case .blank, .opening, .unlock, .list: return "Cancel"
        }
    }

    @ViewBuilder private var content: some View {
        switch model.screen {
        case .blank: Color.clear
        case .opening: ProgressView()
        case .unlock(let unlock): AutoFillUnlockView(model: model, unlock: unlock)
        case .list(let list): AutoFillListView(model: model, list: list)
        case .lookAlike(let warning): AutoFillLookAlikeView(warning: warning)
        case .message(let message): AutoFillMessageView(message: message)
        }
    }
}

private struct AutoFillUnlockView: View {
    let model: AutoFillRequestModel
    let unlock: AutoFillUnlockScreen
    @State private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.fill").font(.system(size: 36)).foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text("Unlock to fill").font(.title2.bold())
            if let message = unlock.message {
                Text(message).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    .accessibilityIdentifier(AccessibilityID.AutoFill.unlockMessage)
            }
            SecureField("Account password", text: $password)
                .focused($focused)
                .onSubmit(submit)
                .textFieldStyle(.roundedBorder)
                .accessibilityIdentifier(AccessibilityID.AutoFill.password)
            Button("Unlock", action: submit)
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || model.isWorking)
                .accessibilityIdentifier(AccessibilityID.AutoFill.unlock)
            if unlock.offersBiometrics {
                Button("Use biometrics") { Task { await model.unlockWithBiometrics() } }
                    .disabled(model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.AutoFill.biometrics)
            }
            if model.isWorking { ProgressView() }
        }
        .frame(maxWidth: 360)
        .padding()
        // With biometrics offered, the system's prompt comes first and the keyboard would only be in its way.
        .onAppear { focused = !unlock.offersBiometrics }
    }

    private func submit() {
        // Return works while the button is off; what was typed for the next attempt stays.
        guard !model.isWorking else { return }
        let entered = password
        password = ""
        Task { await model.unlock(password: entered) }
    }
}

private struct AutoFillListView: View {
    @Bindable var model: AutoFillRequestModel
    let list: AutoFillListScreen

    var body: some View {
        List {
            Section {
                if let message = list.message {
                    Text(message).font(.footnote).foregroundStyle(.secondary)
                        .accessibilityIdentifier(AccessibilityID.AutoFill.listMessage)
                }
                if list.offersSearch {
                    TextField("Search these logins", text: $model.searchText)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier(AccessibilityID.AutoFill.search)
                }
                ForEach(model.visibleEntries) { entry in
                    Button {
                        Task { await model.choose(entry.id) }
                    } label: {
                        AutoFillEntryRow(entry: entry)
                    }
                    .buttonStyle(.borderless)
                    .foregroundStyle(.primary)
                    .disabled(model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.AutoFill.row(entry.title))
                }
            } header: {
                Text(list.host).textCase(nil).accessibilityIdentifier(AccessibilityID.AutoFill.host)
            }
        }
    }
}

private struct AutoFillEntryRow: View {
    let entry: AutoFillEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(entry.title)
            if !entry.userName.isEmpty { Text(entry.userName).font(.subheadline) }
            Text(entry.host).font(.footnote).foregroundStyle(.secondary)
            if let vault = entry.sharedVault {
                Label(vault, systemImage: "person.2").font(.footnote).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
    }
}

/// The page's address and the saved one it resembles, as text (docs/05-anti-phishing.md §3).
private struct AutoFillLookAlikeView: View {
    let warning: AutoFillLookAlikeScreen

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 36)).foregroundStyle(.orange)
                    .accessibilityHidden(true)
                Text("This may not be the site you think").font(.title2.bold()).multilineTextAlignment(.center)
                VStack(spacing: 4) {
                    Text("You are on").font(.footnote).foregroundStyle(.secondary)
                    Text(warning.host).font(.body.monospaced())
                        .accessibilityIdentifier(AccessibilityID.AutoFill.lookAlikeHost)
                }
                if !warning.resembles.isEmpty {
                    VStack(spacing: 4) {
                        Text("You saved a login for").font(.footnote).foregroundStyle(.secondary)
                        ForEach(warning.resembles, id: \.self) { host in
                            Text(host).font(.body.monospaced())
                                .accessibilityIdentifier(AccessibilityID.AutoFill.lookAlikeSaved)
                        }
                    }
                }
                Text(warning.explanation).multilineTextAlignment(.center)
                Text("Nothing was filled.").foregroundStyle(.secondary)
            }
            .frame(maxWidth: 420)
            .padding()
        }
    }
}

private struct AutoFillMessageView: View {
    let message: AutoFillMessage

    var body: some View {
        ScrollView {
            VStack(spacing: 12) {
                Text(message.title).font(.title2.bold()).multilineTextAlignment(.center)
                Text(message.text).multilineTextAlignment(.center)
                    .accessibilityIdentifier(AccessibilityID.AutoFill.message)
            }
            .frame(maxWidth: 420)
            .padding()
        }
    }
}
