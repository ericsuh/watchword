import SwiftUI
import WatchwordPresentation
import WatchwordSharing

/// Every vault this account can open, creating one, and accepting an invitation to someone else's (PRD F2.1, F4.2).
struct VaultsView: View {
    @Environment(AppModel.self) private var app
    @State private var model: VaultsModel
    @State private var creating = false
    private let context: ScreenContext

    init(context: ScreenContext) {
        self.context = context
        _model = State(initialValue: VaultsModel(context: context))
    }

    var body: some View {
        List {
            Section {
                ForEach(model.rows) { row in
                    NavigationLink {
                        VaultDetailView(vaultID: row.id, vaults: model, context: context)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Image(systemName: row.isShared ? "person.2.fill" : "lock.fill")
                                    .foregroundStyle(.secondary)
                                    .accessibilityHidden(true)
                                Text(row.name)
                                if row.sharing?.requiresNewerVersion == true {
                                    Image(systemName: "arrow.down.app").foregroundStyle(.orange)
                                        .accessibilityLabel("Update Watchword to change this vault")
                                }
                            }
                            Text(row.badge).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                            Text(row.detail).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityIdentifier(AccessibilityID.Vaults.row(row.name))
                }
            } footer: {
                Text("Each vault has its own key. Items can be moved between vaults; a vault you create can be shared.")
            }
            if model.sharingAvailable {
                Section {
                    if let fingerprint = model.fingerprint {
                        NavigationLink("Your Full Vault Sharing Code") { OwnFingerprintView(fingerprint: fingerprint) }
                            .accessibilityIdentifier(AccessibilityID.Vault.ownSafetyNumber)
                    }
                    NavigationLink("Accept an Invitation") { AcceptInvitationView(context: context) }
                        .accessibilityIdentifier(AccessibilityID.Vaults.accept)
                } footer: {
                    Text(
                        "Someone inviting you shows a vault sharing code; type it here, on your own device, while you "
                            + "are with them.")
                }
            }
            ErrorText(message: model.errorMessage)
        }
        .accessibilityIdentifier(AccessibilityID.Vaults.list)
        .navigationTitle("Vaults")
        .closesSheet()
        .toolbar {
            ToolbarItem {
                Button {
                    creating = true
                } label: {
                    Label("New Vault", systemImage: "plus")
                }
                .accessibilityIdentifier(AccessibilityID.Vaults.add)
            }
        }
        .sheet(isPresented: $creating) {
            VaultNameSheet(
                title: "New Vault", action: "Create", fieldID: AccessibilityID.Vaults.newName,
                saveID: AccessibilityID.Vaults.create, close: { creating = false }
            ) { name in
                let created = await model.create(name: name) != nil
                try? await app.reloadVaults()
                return created
            }
        }
        .task { await model.load() }
        // What was opened from here can sync, or take a vault's items off this device: the list behind is read again.
        .onDisappear { Task { try? await app.reload() } }
    }
}

/// One vault: its name, and who it is shared with and how (PRD F2.1, F4.1–F4.5). Everything offered here is
/// checked again by the session; a read-only vault, including one gone on in a later format, offers no change at all.
struct VaultDetailView: View {
    let vaultID: UUID
    let vaults: VaultsModel
    let context: ScreenContext

    var body: some View {
        MadeOnce {
            SharedVaultModel(vaultID: vaultID, context: context)
        } content: {
            VaultDetailForm(vaults: vaults, model: $0, context: context)
        }
    }
}

private struct VaultDetailForm: View {
    @Environment(AppModel.self) private var app
    let vaults: VaultsModel
    let model: SharedVaultModel
    let context: ScreenContext
    @State private var renaming = false
    @State private var confirmingShare = false
    @State private var confirmingLeave = false
    @State private var confirmingRemoveCopies = false
    @State private var removing: MemberRow?
    @State private var checking: MemberRow?

    private var row: VaultRow? { vaults.row(model.vaultID) }

    var body: some View {
        Form {
            Section {
                Text(row?.name ?? "Vault").font(.title2.bold()).accessibilityIdentifier(AccessibilityID.Vault.name)
                if let createdAt = row?.createdAt {
                    Text("Created \(createdAt.formatted(date: .abbreviated, time: .omitted))")
                        .foregroundStyle(.secondary)
                }
                if row?.isPersonal == true {
                    Text("Your Personal vault is never shared.").foregroundStyle(.secondary)
                }
                // Only a shared vault's owner or an administrator renames it; the session decides and words it
                // (`VaultRow.renameRefusal`, `VaultSharing.renameRefusal`), and a read-only vault says why in its
                // banner below.
                if (row?.renameRefusal ?? model.sharing?.renameRefusal) == nil {
                    Button("Rename…") { renaming = true }
                        .accessibilityIdentifier(AccessibilityID.Vault.rename)
                } else if model.sharing?.readOnlyReason == nil, let refusal = model.sharing?.renameRefusal {
                    Text(refusal).foregroundStyle(.secondary)
                        .accessibilityIdentifier(AccessibilityID.Vault.renameRefused)
                }
            }
            if let reason = row?.readOnlyReason ?? model.sharing?.readOnlyReason {
                Section {
                    Banner(
                        text: reason,
                        systemImage: model.requiresNewerVersion ? "arrow.down.app" : "lock"
                    )
                    .accessibilityIdentifier(AccessibilityID.Vault.readOnly)
                }
            }
            if row?.isPersonal == false {
                sharingSections
            }
            if let notice = model.notice {
                Section {
                    Text(notice).accessibilityIdentifier(AccessibilityID.Vault.notice)
                }
            }
            ErrorText(message: model.errorMessage ?? vaults.errorMessage)
        }
        .formStyle(.grouped)
        .navigationTitle(row?.name ?? "Vault")
        .closesSheet()
        .overlay { if model.isWorking { ProgressView() } }
        .task { await model.load() }
        // Done closes the whole sheet from here, and the vaults' list under it had disappeared already.
        .onDisappear { Task { try? await app.reload() } }
        .sheet(isPresented: $renaming) {
            VaultNameSheet(
                title: "Rename Vault", action: "Save", initial: row?.name ?? "",
                fieldID: AccessibilityID.Vault.renameField, saveID: AccessibilityID.Vault.renameSave,
                close: { renaming = false }
            ) { name in
                let renamed = await vaults.rename(model.vaultID, to: name)
                try? await app.reloadVaults()
                return renamed
            }
        }
        .confirmationDialog("Share this vault?", isPresented: $confirmingShare, titleVisibility: .visible) {
            Button("Share") { Task { await model.share() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(
                "You become its owner. Nobody else can see it until you invite them, and you check a vault sharing "
                    + "code with each person when you do.")
        }
        // The screen alone, with no modifier of its own: a closure made here would make what is pushed a new value at
        // every redraw (docs/02-architecture.md §15).
        .navigationDestination(item: $checking) { member in
            MemberVerificationView(vaultID: model.vaultID, memberID: member.id, context: context)
        }
        // Back from checking a member: the list says who is verified.
        .onChange(of: checking) { _, member in
            if member == nil { Task { await model.load() } }
        }
        .confirmationDialog("Leave this vault?", isPresented: $confirmingLeave, titleVisibility: .visible) {
            Button("Leave", role: .destructive) { Task { await model.leave() } }
                .accessibilityIdentifier(AccessibilityID.Vault.leaveConfirm)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(SharedVaultModel.leaveExplanation)
        }
        .confirmationDialog(
            "Remove this vault's items from this device?", isPresented: $confirmingRemoveCopies,
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) { Task { await model.removeFromThisDevice() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(model.removeCopiesMessage)
        }
        .confirmationDialog(
            "Remove \(removing?.name ?? "this member")?", isPresented: removingBinding, titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let member = removing { Task { await model.remove(member) } }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(SharedVaultModel.removalExplanation)
        }
    }

    private var removingBinding: Binding<Bool> {
        Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })
    }

    @ViewBuilder private var sharingSections: some View {
        if !model.sharingAvailable {
            Section("Sharing") {
                Text("Sharing vaults is not available in this version yet.").foregroundStyle(.secondary)
            }
        } else if model.awaitingOwnerCheck || model.needsSetUp {
            Section("Sharing") {
                if let reason = model.unavailability {
                    Banner(text: ErrorWording.unavailable(reason), systemImage: "exclamationmark.triangle")
                        .accessibilityIdentifier(AccessibilityID.Vault.awaitingOwnerCheck)
                } else {
                    Text(SharedVaultModel.setUpNotice).foregroundStyle(.secondary)
                }
                if model.maySetUpAgain {
                    Button("Set Up on This Device") { Task { await model.setUpAgain() } }
                        .disabled(model.isWorking)
                        .accessibilityIdentifier(AccessibilityID.Vault.setUpAgain)
                }
                if let code = model.setUpCode {
                    Text("Invitation to accept on this device:").font(.caption).foregroundStyle(.secondary)
                    Text(code).font(.caption.monospaced()).textSelection(.enabled)
                }
            }
        } else if !model.isShared {
            Section("Sharing") {
                Text("Only you can open this vault.").foregroundStyle(.secondary)
                Button("Share This Vault…") { confirmingShare = true }
                    .disabled(model.isWorking)
                    .accessibilityIdentifier(AccessibilityID.Vault.share)
            }
        } else {
            Section("Members") {
                ForEach(model.members) { member in
                    memberRow(member)
                }
                if model.mayInvite {
                    NavigationLink("Invite Someone") { InviteView(vaultID: model.vaultID, context: context) }
                        .accessibilityIdentifier(AccessibilityID.Vault.invite)
                }
            }
            if !model.pending.isEmpty {
                Section("Pending rotation") {
                    ForEach(Array(model.pending.enumerated()), id: \.offset) { index, line in
                        Text(line).accessibilityIdentifier(AccessibilityID.Vault.pending(index))
                    }
                }
            }
            if let heldAside = model.sharing?.heldAside, heldAside > 0 {
                Section {
                    NavigationLink("\(heldAside) change(s) held aside") { QuarantineView(context: context) }
                        .accessibilityIdentifier(AccessibilityID.Vault.heldAside)
                } footer: {
                    Text("Changes that do not count in this vault are kept for you to review, never applied.")
                }
            }
            Section {
                if model.mayRotate {
                    Button("Replace the Vault's Key") { Task { await model.rotate() } }
                        .disabled(model.isWorking)
                        .accessibilityIdentifier(AccessibilityID.Vault.rotate)
                }
                if model.mayLeave {
                    Button("Leave This Vault…", role: .destructive) { confirmingLeave = true }
                        .accessibilityIdentifier(AccessibilityID.Vault.leave)
                }
            }
            if model.membershipEnded {
                Section {
                    Button("Remove This Vault's Items From This Device…", role: .destructive) {
                        confirmingRemoveCopies = true
                    }
                    .disabled(model.isWorking)
                } footer: {
                    Text(VaultSharing.endedDetail + " " + model.removeCopiesMessage)
                }
            }
        }
    }

    private func memberRow(_ member: MemberRow) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(member.name)
                Text(member.roleName).font(.caption).foregroundStyle(.secondary)
                    .accessibilityIdentifier(AccessibilityID.Vault.memberRole(member.name))
                if let trust = member.trustText {
                    Label(
                        trust,
                        systemImage: member.trust == .keysChanged ? "exclamationmark.octagon" : "questionmark.circle"
                    )
                    .font(.caption)
                    .foregroundStyle(member.trust == .keysChanged ? Color.red : Color.orange)
                }
                // A member this device has not checked itself, or whose keys changed: check them in person.
                if member.trust == .unverified || member.trust == .keysChanged {
                    Button("Check Vault Sharing Code…") { checking = member }
                        .font(.caption)
                        .accessibilityIdentifier(AccessibilityID.Vault.memberCheck(member.name))
                }
            }
            Spacer()
            let roles = model.roles(assignableTo: member)
            if !roles.isEmpty || model.mayRemove(member) {
                Menu("Change") {
                    ForEach(roles, id: \.self) { role in
                        Button("Make \(MemberRow.name(of: role))") {
                            Task { await model.changeRole(of: member, to: role) }
                        }
                    }
                    if model.mayRemove(member) {
                        Button("Remove…", role: .destructive) { removing = member }
                    }
                }
                .fixedSize()
                .disabled(model.isWorking)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(AccessibilityID.Vault.member(member.name))
    }
}
