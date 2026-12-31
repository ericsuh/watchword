import SwiftUI
import WatchwordKit
import WatchwordPresentation

/// Settings, and the way to every screen about the account rather than one item: vaults and sharing, devices, the
/// trash, the quarantine, the security report, the account password, import, export and restore.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var showingKit = false
    @State private var askingPassword = false
    @State private var password = ""
    @State private var screen: AccountScreen?

    /// The screens about the account rather than one item, each opened in a sheet of its own.
    enum AccountScreen: String, Identifiable {
        case vaults, devices, trash, quarantine, hygiene, password, importItems, export, restore
        #if DEBUG
            case autoFill
        #endif
        var id: String { rawValue }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Quick unlock") {
                    Toggle(
                        "Unlock with biometrics",
                        isOn: Binding(
                            get: { model.quickUnlockEnabled },
                            set: { enabled in
                                if enabled {
                                    askingPassword = true
                                } else {
                                    Task { await model.disableQuickUnlock() }
                                }
                            })
                    )
                    .accessibilityIdentifier("settings.quickUnlock")
                    Text(
                        "Your account password is still required every 14 days, after an update, after three failed "
                            + "attempts, and whenever biometric settings change."
                    )
                    .font(.footnote).foregroundStyle(.secondary)
                }
                Section("Sync") {
                    if model.isSyncConfigured {
                        Button("Sync Now") { Task { await model.syncNow() } }
                            .disabled(model.isWorking)
                            .accessibilityIdentifier("settings.syncNow")
                            .accessibilityValue(model.uiTestSyncValue)
                        if let status = model.syncStatus {
                            Text(status).font(.footnote).foregroundStyle(.secondary)
                                .accessibilityIdentifier("settings.syncStatus")
                        }
                        ForEach(model.lastSync?.notices ?? []) { notice in
                            SyncNoticeText(notice: notice) { await model.perform($0) }
                                .accessibilityIdentifier(AccessibilityID.Settings.syncNotice)
                        }
                    } else {
                        Text("Sync between your devices is not available in this version yet.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                // Near the top, where the UI tests find it without scrolling.
                #if DEBUG
                    if model.uiTestPeer != nil {
                        UITestSection()
                        Section("UI test: AutoFill") {
                            screenButton("Fill a password (UI test)", .autoFill, AccessibilityID.Debug.autoFill)
                        }
                    }
                #endif
                if model.screenContext != nil {
                    Section("Your account") {
                        screenButton("Vaults", .vaults, AccessibilityID.Settings.vaults)
                        screenButton("Devices", .devices, AccessibilityID.Settings.devices)
                        screenButton("Trash", .trash, AccessibilityID.Settings.trash)
                        screenButton("Held-Aside Changes", .quarantine, AccessibilityID.Settings.quarantine)
                        screenButton("Security Report", .hygiene, AccessibilityID.Settings.hygiene)
                        screenButton("Change Account Password", .password, AccessibilityID.Settings.changePassword)
                    }
                    Section("Import and export") {
                        screenButton("Import from Another App", .importItems, AccessibilityID.Settings.importItems)
                        screenButton("Export and Back Up", .export, AccessibilityID.Settings.export)
                        screenButton("Restore from a Backup", .restore, AccessibilityID.Settings.restore)
                    }
                }
                Section {
                    // The kit's own screen asks for the account password before it shows anything (Z86).
                    Button("Show Emergency Kit…") { showingKit = true }
                        .accessibilityIdentifier("settings.emergencyKit")
                } header: {
                    Text("Emergency Kit")
                } footer: {
                    Text("Your account password is asked for first.")
                }
                ErrorText(message: model.errorMessage)
            }
            .formStyle(.grouped)
            .navigationTitle("Settings")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("settings.done")
                        #if DEBUG
                            .modifier(UITestStatusOnDone())
                        #endif
                }
            }
            .alert("Enter your account password", isPresented: $askingPassword) {
                SecureField("Account password", text: $password)
                Button("Turn On") {
                    let entered = password
                    password = ""
                    Task { await model.enableQuickUnlock(password: entered) }
                }
                Button("Cancel", role: .cancel) { password = "" }
            } message: {
                Text("Quick unlock starts a new 14-day period before your password is asked for again.")
            }
            .sheet(isPresented: $showingKit) {
                if let context = model.screenContext {
                    EmergencyKitView(context: context, privacy: model.privacy, kit: nil)
                }
            }
            .sheet(item: $screen) { screen in
                if let context = model.screenContext {
                    ScreenSheet(close: { self.screen = nil }) { destination(screen, context: context) }
                }
            }
        }
        #if os(macOS)
            .frame(minWidth: 560, minHeight: 520)
        #endif
    }

    private func screenButton(_ title: String, _ target: AccountScreen, _ identifier: String) -> some View {
        Button {
            screen = target
        } label: {
            HStack {
                Text(title)
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.tertiary).accessibilityHidden(true)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .foregroundStyle(.primary)
        .accessibilityIdentifier(identifier)
    }

    @ViewBuilder private func destination(_ screen: AccountScreen, context: ScreenContext) -> some View {
        switch screen {
        case .vaults: VaultsView(context: context)
        case .devices: DevicesView(context: context)
        case .trash: TrashView(context: context)
        case .quarantine: QuarantineView(context: context)
        case .hygiene: HygieneReportView(context: context, breachChecksAvailable: model.breachChecksAvailable)
        case .password: if let change = model.passwordChange { ChangePasswordView(model: change) }
        case .importItems: ImportView(context: context, restoring: false)
        case .export: ExportView(context: context)
        case .restore: ImportView(context: context, restoring: true)
        #if DEBUG
            case .autoFill: if let ports = model.uiTestAutoFill { UITestAutoFillView(ports: ports) }
        #endif
        }
    }
}

/// One thing about the last sync to act on; "update the app" stands out. A notice with actions
/// (`SyncNotice.actions`, one per vault it applies to) offers each where `perform` is given, and asks first, saying
/// what it means.
struct SyncNoticeText: View {
    let notice: SyncNotice
    var perform: ((SyncNoticeAction) async -> Void)?

    var body: some View {
        if notice == .updateRequired {
            Label(notice.text, systemImage: "arrow.down.app")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.orange)
        } else {
            Text(notice.text).font(.footnote).foregroundStyle(.secondary)
        }
        if let perform {
            ForEach(notice.actions, id: \.self) { action in
                SyncNoticeActionButton(action: action, perform: perform)
            }
        }
    }
}

/// One action of a sync notice, behind a confirmation that says what it means (`SyncNoticeAction.confirmation`).
struct SyncNoticeActionButton: View {
    @Environment(AppModel.self) private var model
    @State private var confirming = false
    let action: SyncNoticeAction
    let perform: (SyncNoticeAction) async -> Void

    var body: some View {
        Button(action.title, role: .destructive) { confirming = true }
            .disabled(model.isWorking)
            .accessibilityIdentifier(AccessibilityID.Settings.syncNoticeAction(action.vaultID))
            .confirmationDialog(action.title, isPresented: $confirming, titleVisibility: .visible) {
                Button(action.title, role: .destructive) { Task { await perform(action) } }
            } message: {
                Text(action.confirmation)
            }
    }
}

#if DEBUG
    /// The section that drives the rest of the UI-test household (`UITestPeer`). A `--uitest` launch only; a release
    /// build has none. Each hook button's accessibility value is the number of hook runs started so far, and the
    /// status line's is where the last run has got to (`AccessibilityID.Debug.HookReport`), so that a test follows its
    /// own run from the tap to the outcome (docs/04-test-plan.md §5).
    struct UITestSection: View {
        @Environment(AppModel.self) private var model

        var body: some View {
            Section("UI test: another device") {
                Button("Rename items on the other device") { Task { await model.renameOnOtherDevice() } }
                    .disabled(model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.Debug.peerRename)
                    .accessibilityValue("\(model.uiTestHookRuns)")
                Button("Add the other device") { Task { await model.joinOtherDevice() } }
                    .disabled(model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.Debug.peerJoin)
                    .accessibilityValue("\(model.uiTestHookRuns)")
                Button("Change the password on the other device") {
                    Task { await model.changePasswordOnOtherDevice() }
                }
                .disabled(model.isWorking)
                .accessibilityIdentifier(AccessibilityID.Debug.peerPassword)
                .accessibilityValue("\(model.uiTestHookRuns)")
                Button("Make an implausible edit on the other device") {
                    Task { await model.makeImplausibleEditOnOtherDevice() }
                }
                .disabled(model.isWorking)
                .accessibilityIdentifier(AccessibilityID.Debug.peerImplausible)
                .accessibilityValue("\(model.uiTestHookRuns)")
                Button("The other person accepts the invitation") {
                    Task { await model.householdAcceptsInvitation() }
                }
                .disabled(model.isWorking || model.uiTestInvitation == nil)
                .accessibilityIdentifier(AccessibilityID.Debug.householdAccept)
                .accessibilityValue("\(model.uiTestHookRuns)")
                Button("Forget this device's Keychain") { Task { await model.uiTestForgetKeychain() } }
                    .disabled(model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.Debug.forgetKeychain)
                    .accessibilityValue("\(model.uiTestHookRuns)")
                Button("Change every item before the next decision or save") {
                    Task { await model.uiTestChangeItemsBehindNextAnswer() }
                }
                .disabled(model.isWorking)
                .accessibilityIdentifier(AccessibilityID.Debug.changeBehind)
                .accessibilityValue("\(model.uiTestHookRuns)")
                UITestHookStatus()
            }
        }
    }

    /// The button of a UI-test hook on a screen other than Settings (the sharing screens' "(UI test)" buttons, which
    /// act for the other person or stand in for the camera): its accessibility value is the number of hook runs started
    /// so far (docs/04-test-plan.md §5). `action` is one of `AppModel`'s hooks, which reports its run through
    /// `runHook`; the screen's form carries the status line (`UITestHookStatusSection`).
    struct UITestHookButton: View {
        @Environment(AppModel.self) private var app
        let title: String
        let hook: String
        let action: @MainActor () async -> Void

        init(_ title: String, hook: String, action: @escaping @MainActor () async -> Void) {
            self.title = title
            self.hook = hook
            self.action = action
        }

        var body: some View {
            Button(title) { Task { await action() } }
                .accessibilityIdentifier(hook)
                .accessibilityValue("\(app.uiTestHookRuns)")
        }
    }

    /// What the last UI-test hook did, in words (with why the household member's screen stopped looking, once it has:
    /// `AppModel.uiTestStatusLine`), with its run's report as the accessibility value
    /// (`AccessibilityID.Debug.peerStatus`, `HookReport`); nothing until a hook has run in this launch. "UI test:"
    /// first, so that a screenshot of a screen the line is on says what it is (docs/04-test-plan.md §5.1).
    struct UITestHookStatus: View {
        @Environment(AppModel.self) private var app

        var body: some View {
            if let status = app.uiTestStatusLine {
                Text(verbatim: "UI test: \(status)").font(.footnote).foregroundStyle(.secondary)
                    .accessibilityIdentifier(AccessibilityID.Debug.peerStatus)
                    .accessibilityValue(app.uiTestHookReport?.value ?? "")
            }
        }
    }

    /// The status line on a Done button, as its accessibility value (`AccessibilityID.Debug.DoneStatus`), the same
    /// words and report as `UITestHookStatus` shows: a failing step reads it from there, without scrolling the form or
    /// closing the sheet (docs/04-test-plan.md §5). Nothing drawn, so the screen looks as it does without it.
    struct UITestStatusOnDone: ViewModifier {
        @Environment(AppModel.self) private var app

        func body(content: Content) -> some View {
            content.accessibilityValue(
                app.uiTestStatusLine.map {
                    AccessibilityID.Debug.DoneStatus(report: app.uiTestHookReport?.value ?? "", line: "UI test: \($0)")
                        .value
                } ?? "")
        }
    }

    /// The status line as a section of its own, for a screen whose steps hold hooks: placed after the steps, outside
    /// them, so it stays on the screen when a hook's run moves the screen to a step that has no hook of its own (their
    /// invitation arriving, a scan read) and the run's end can still be read there.
    struct UITestHookStatusSection: View {
        @Environment(AppModel.self) private var app

        var body: some View {
            if app.uiTestPeer != nil, app.uiTestPeerStatus != nil {
                Section { UITestHookStatus() }
            }
        }
    }
#endif
