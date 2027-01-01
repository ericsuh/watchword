import SwiftUI
import WatchwordPresentation

/// The locked app: the account password, biometrics where they are allowed, and the Secret Key from the Emergency Kit
/// on a device that has none. What is typed, what is asked for and what is said are `UnlockModel`'s.
struct UnlockView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let unlocking = model.unlocking { UnlockFields(unlocking: unlocking) }
    }
}

private struct UnlockFields: View {
    @Environment(AppModel.self) private var model
    @Bindable var unlocking: UnlockModel
    @FocusState private var focus: Entry?
    /// The box that takes the focus once it is there.
    @State private var wanted: Entry?

    private enum Entry: Hashable { case password, secretKey }

    var body: some View {
        // Centred, and scrolled where a phone's screen above the keyboard is too short for all of it.
        GeometryReader { screen in
            ScrollView {
                fields.frame(maxWidth: .infinity, minHeight: screen.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .onAppear { focus = .password }
        .onChange(of: unlocking.needsSecretKey) { _, needed in
            if needed { wanted = .secretKey }
        }
        // The model is the app's, one for every window: the vault is locked or open for all of them, and what is typed
        // is in one place for everything that drops it. So a window that closes also drops what another was given.
        .onDisappear { unlocking.close() }
    }

    private var fields: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text("Watchword is locked").font(.title2.bold())
            if let notice = model.passwordChange?.unlockNotice {
                // The password was being changed here when the vault locked: which one opens it now.
                Text(notice)
                    .font(.callout)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
                    .accessibilityIdentifier(AccessibilityID.Unlock.passwordChangedHere)
            }
            if unlocking.offersThisDevicesPassword {
                // Above the field, clear of the keyboard. For the person who did not make the change
                // (docs/02-architecture.md §7.8): the password this device still has opens it, so they can remove the
                // device that changed it and choose their own.
                VStack(spacing: 8) {
                    Text(
                        "Your account password was changed on another device: enter the new one. If you did not "
                            + "change it, type the password this device knows and choose Unlock with This Device’s "
                            + "Password, then remove the device that changed it in Settings, Devices, choosing a new "
                            + "password as you do."
                    )
                    .font(.footnote)
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier(AccessibilityID.Unlock.passwordChanged)
                    Button("Unlock with This Device’s Password") {
                        Task { await model.unlock(ignoringPasswordChange: true) }
                    }
                    .disabled(!unlocking.canUnlock)
                    .accessibilityIdentifier(AccessibilityID.Unlock.ignoreChange)
                }
                .frame(maxWidth: 420)
            }
            if unlocking.needsSecretKey {
                VStack(spacing: 8) {
                    Text(UnlockModel.secretKeyReason)
                        .accessibilityIdentifier(AccessibilityID.Unlock.secretKeyReason)
                    HStack {
                        // Always this field, whose text no other keyboard than the system's is given
                        // (docs/02-architecture.md §10): shown, the key stands below it.
                        SecureField("Secret Key", text: $unlocking.secretKey)
                            .modifier(TakesFocus(box: .secretKey, focus: $focus, wanted: $wanted))
                            .onSubmit(unlock)
                            .textFieldStyle(.roundedBorder)
                            .accessibilityIdentifier(AccessibilityID.Unlock.secretKey)
                        Button(unlocking.showsSecretKey ? "Hide" : "Show") {
                            unlocking.toggleSecretKey()
                        }
                        .buttonStyle(.borderless)
                        .disabled(!unlocking.mayShowSecretKey)
                        .accessibilityLabel(unlocking.showsSecretKey ? "Hide Secret Key" : "Show Secret Key")
                        .accessibilityIdentifier(AccessibilityID.Unlock.showSecretKey)
                    }
                    .frame(maxWidth: 360)
                    if let shown = unlocking.shownSecretKey {
                        // Read, and never selected or copied from here: a clipboard is one more place it would stay.
                        Text(shown)
                            .font(.system(.body, design: .monospaced))
                            .foregroundStyle(.primary)
                            .textSelection(.disabled)
                            .accessibilityIdentifier(AccessibilityID.Unlock.shownSecretKey)
                    }
                    Text(UnlockModel.secretKeyInstructions)
                }
                .font(.footnote)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 420)
            }
            SecureField("Account password", text: $unlocking.password)
                .textContentType(.password)
                .focused($focus, equals: .password)
                .onSubmit(unlock)
                .frame(maxWidth: 360)
                .textFieldStyle(.roundedBorder)
                .accessibilityIdentifier("unlock.password")
            Button("Unlock", action: unlock)
                .keyboardShortcut(.defaultAction)
                .disabled(!unlocking.canUnlock)
                .accessibilityIdentifier("unlock.submit")
            if model.quickUnlockAllowed {
                Button("Use biometrics") { Task { await model.quickUnlock() } }
                    .disabled(model.isWorking || unlocking.isWorking)
                    .accessibilityIdentifier("unlock.quick")
            }
            ErrorText(message: model.errorMessage)
            if model.isWorking { ProgressView() }
        }
        .padding()
    }

    private func unlock() {
        Task { await model.unlock() }
    }
}
