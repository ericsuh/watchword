import Foundation
import WatchwordCrypto
import WatchwordKit
import WatchwordSync

/// Something about the last sync the person should know or act on, beyond its one-line summary (PRD F7;
/// docs/02-architecture.md §7.8, ADR 0009).
public enum SyncNotice: Hashable, Sendable, Identifiable {
    /// A stream stopped at something this version cannot read: nothing past it is merged until the app is updated
    /// (`SyncReport.requiresNewerVersion`, or a shared vault gone on in a later format).
    case updateRequired
    /// The account password was changed on another device and has not been entered here.
    case awaitingNewPassword
    case deviceRevoked
    case deviceNotRegistered
    case registryUnavailable
    /// A restore onto other hardware has not finished moving this device's sync records to its new identity
    /// (`AccountSyncReport.deviceMigrationIncomplete`, review of round 11, Z185): it receives changes and sends none,
    /// in any vault, until the move is made. Each sync and each unlock tries it again (Z181), and the text says that
    /// and no more (review of round 20, Z243): not that it finishes by itself, which a failure that lasts (a sharing
    /// store that cannot read a chain row the move needs, `restoredChainUnreadable`; a registry that cannot be
    /// evaluated, `registryUnavailable`) makes untrue, and where it lasts another notice says why; nor any step of the
    /// person's. A move that waits for sharing (`moveAwaitsSharing`, Z229) is tried and waits, in a process without
    /// sharing; the app configures sharing before its unlock.
    case deviceMigrationIncomplete
    /// What a restore left can be told here only from a record of this device's earlier identities that the sharing
    /// store could not read (`AccountSyncReport.restoredChainUnreadable`, review of round 20, Z240): deletions wait,
    /// and so does everything else if it is still moving its sync records over, for as long as the store fails. The
    /// text says only that a restore's leftovers cannot be ruled out (review of round 21, Z250): a device never
    /// restored whose shared vault's state is lost or damaged asks for the record too, and "before it was restored"
    /// was untrue there.
    case restoredChainUnreadable
    /// Unlocked, this sync downloaded and applied and sent nothing, because this device could not read its own key
    /// from the Keychain (`AccountSyncReport.ownDeviceKeyWait`, `.unreadable`; review of round 23, Z264): the Keychain
    /// can be closed while the device itself is locked. Read again at each sync.
    case deviceKeyUnreadable
    /// Unlocked, this sync downloaded and applied and sent nothing, because this device has still to register under a
    /// key of its own (`AccountSyncReport.ownDeviceKeyWait`, `.registering`; Z264), as a store restored onto other
    /// hardware does before its registration as a new device, which each sync and each unlock make.
    case deviceRegistering
    /// As `deviceRegistering`, but only an update of the app lets it register (`.requiresNewerVersion`,
    /// docs/02-architecture.md §6.1): a newer version wrote what the registration would have to replace.
    case deviceRegistrationNeedsUpdate
    /// This device was due to write a snapshot and held it back because these devices' objects carried entries it
    /// cannot read (`SyncReport.snapshotWithheldBy`): the devices to update.
    case snapshotWithheld(by: [String])
    /// This device was due to write a snapshot and held it back because it holds versions aside, or could not keep
    /// one for want of room (`SyncReport.snapshotWithheldForQuarantine`, review findings Z26, Z37): until the person
    /// has looked at them, it does not let the sync storage be tidied past them.
    case snapshotWithheldForReview
    /// Versions kept aside for the person to look at (`quarantined` and `heldAside`).
    case keptAside(Int)
    /// The sync storage was reset, or no longer holds what this device does, and the person has not said whether to
    /// upload it again (`AccountSyncReport.storeNeedsReupload`; docs/02-architecture.md §7.10). The one notice with a
    /// question behind it: `DevicesModel.askToUploadAgain`.
    case storageNeedsUpload
    /// Shared vaults that this device cannot upload again after a reset (`ReuploadRefusal.sharedVault`).
    case sharedVaultsNotUploaded(Int)
    /// Vaults the person asked to upload again that do not fit in one upload (`ReuploadRefusal.tooLarge`).
    case vaultsTooLargeToUpload(Int)
    /// This device's deletions are not going out, because an item it moved, made or changed has reached nobody else:
    /// it is in a shared vault this account may not write to now, or one not set up here, or was held aside
    /// (`AccountSyncReport.deletionsHeldBack`). "Changed" since the review of round 25 (Z278): an edit made over a
    /// write that stops counting is held aside as this device's own, and holds the deletions back like a move's copy.
    case deletionsHeldBack
    /// This device's deletions, in every vault, are not going out because these items of a shared vault hold an edit
    /// that has reached nobody else, made under an earlier identity of this device or by a device that is not counted
    /// in shared vaults (`AccountSyncReport.copiesNobodyReceived`, review finding Z171). By vault name and title.
    case copiesReachedNobody([UnreceivedCopy])
    /// This device's deletions, in every vault, are not going out because these items of a shared vault hold changes
    /// made on this device before it was restored that it has not sent yet, for want of the vault's key here
    /// (`AccountSyncReport.restoredWorkWaiting`, review of round 12, M1). By vault name and title, with a choice to
    /// stop waiting for each vault that will not open here (`AccountSyncReport.restoredWorkMayStopWaiting`, review of
    /// round 14, L2).
    case restoredWorkWaiting([UnreceivedCopy], stopWaiting: [SyncNoticeAction])
    /// These items of a shared vault hold changes made on this device before it was restored, in a vault this account
    /// is no longer a member of or that was deleted: they stay on this device only, and hold nothing back
    /// (`AccountSyncReport.restoredWorkKeptHere`, review of round 13, M3). By vault name and title.
    case restoredWorkKeptHere([UnreceivedCopy])
    /// Nothing made on this device in these vaults is going out, new edits included, and nothing from others there is
    /// applied, until a restore's carry of what this device held there before it was restored has finished
    /// (`AccountSyncReport.publishingHeldForCarry`, review of round 14, L4). By vault name, sorted, and how many more
    /// whose names could not be read.
    case publishingHeldForCarry([String], unnamed: Int)
    /// This device could not finish checking a shared vault's changes against who may write there now (its take-out of
    /// what no longer counts failed on local storage, a lock came during it, the sharing state could not be saved, or
    /// what it was checking against changed meanwhile; `AccountSyncReport`'s `takeOutUnfinished`, review of round 24,
    /// Z268; Z279): deletions made on this device wait until it has. `changesWait` where every such vault published
    /// nothing of this device's in the sync (`takeOutUnfinishedSentNothing`, Z270): its changes there wait too.
    /// Otherwise a first pass that was not owed may have sent some before the replay's take-out failed, and the notice
    /// says only that changes it makes there may wait (review of round 25, Z273; review of round 26, Z279). Not
    /// `deletionsHeldBack`, which says something moved has not reached the other devices, untrue here. Tried again at
    /// each sync.
    case takeOutUnfinished(changesWait: Bool)

    /// What the person can do about it from the notice itself: none, or one choice per vault it applies to.
    public var actions: [SyncNoticeAction] {
        if case .restoredWorkWaiting(_, let stopWaiting) = self { return stopWaiting }
        return []
    }

    public var id: String {
        switch self {
        case .updateRequired: return "updateRequired"
        case .awaitingNewPassword: return "awaitingNewPassword"
        case .deviceRevoked: return "deviceRevoked"
        case .deviceNotRegistered: return "deviceNotRegistered"
        case .registryUnavailable: return "registryUnavailable"
        case .deviceMigrationIncomplete: return "deviceMigrationIncomplete"
        case .restoredChainUnreadable: return "restoredChainUnreadable"
        case .deviceKeyUnreadable: return "deviceKeyUnreadable"
        case .deviceRegistering: return "deviceRegistering"
        case .deviceRegistrationNeedsUpdate: return "deviceRegistrationNeedsUpdate"
        case .snapshotWithheld: return "snapshotWithheld"
        case .snapshotWithheldForReview: return "snapshotWithheldForReview"
        case .keptAside: return "keptAside"
        case .storageNeedsUpload: return "storageNeedsUpload"
        case .sharedVaultsNotUploaded: return "sharedVaultsNotUploaded"
        case .vaultsTooLargeToUpload: return "vaultsTooLargeToUpload"
        case .deletionsHeldBack: return "deletionsHeldBack"
        case .copiesReachedNobody: return "copiesReachedNobody"
        case .restoredWorkWaiting: return "restoredWorkWaiting"
        case .restoredWorkKeptHere: return "restoredWorkKeptHere"
        case .publishingHeldForCarry: return "publishingHeldForCarry"
        case .takeOutUnfinished: return "takeOutUnfinished"
        }
    }

    public var text: String {
        switch self {
        case .updateRequired:
            return "Update Watchword: some changes were made by a newer version and wait, unread, until you do. "
                + "Nothing has been lost."
        case .awaitingNewPassword:
            return "Your account password was changed on another device. Lock Watchword and unlock it with the new "
                + "password to go on syncing. If you did not change it, see Devices."
        case .deviceRevoked:
            return "This device was removed from your account. It no longer sends or receives changes."
        case .deviceNotRegistered:
            return "This device is not registered with your account yet. It receives changes, and sends none until "
                + "it is."
        case .registryUnavailable:
            return "This device cannot check your other devices yet. Nothing they sent has been trusted."
        case .deviceMigrationIncomplete:
            return "This device is still moving its sync records over from before it was restored. It receives "
                + "changes and sends none until that is done, and tries again at each sync and each unlock. Nothing "
                + "has been lost."
        case .restoredChainUnreadable:
            return "This device could not read part of its sharing records, and without it cannot rule out that "
                + "changes from before a restore of this device are still to be sent. Until it can, deletions made on "
                + "this device wait, and so does everything else it sends if it is still moving its sync records "
                + "over. It tries again at each sync. Nothing has been lost."
        case .deviceKeyUnreadable:
            // "Until it can", not "changes were downloaded": a sync that stopped at a reset store (§7.10), said in
            // the headline beside this, downloaded nothing (merged with this branch's reset wording; PR #23 words it
            // alike, found merging round 24 into PR #22, Z271).
            return "This device could not read its own key from the Keychain, which can happen while the device is "
                + "locked. Until it can, changes are downloaded, and none are applied or sent. It tries again at each "
                + "sync. Nothing has been lost."
        case .deviceRegistering:
            return "This device is still registering with your account, for example after being restored onto new "
                + "hardware. Until it has, changes are downloaded, and none are applied or sent. It tries again at "
                + "each sync and each unlock. Nothing has been lost."
        case .deviceRegistrationNeedsUpdate:
            return "Update Watchword: its files on this device were changed by a newer version of the app, and "
                + "without that version this device cannot register with your account. Until you update, changes are "
                + "downloaded, and none are applied or sent. Nothing has been lost."
        case .snapshotWithheld(let names):
            return "Older devices need updating before this one can tidy the shared storage: "
                + names.joined(separator: ", ") + "."
        case .snapshotWithheldForReview:
            return "This device is not tidying the sync storage while changes are held aside for you, so that none "
                + "of them is lost. Review them under Held-Aside Changes."
        case .keptAside(let count):
            return "\(count) change(s) were held aside for you to review. See Held-Aside Changes."
        case .storageNeedsUpload:
            return "Your sync storage was emptied or reset, and no longer holds everything this device does. "
                + "Nothing on this device has been lost, and nothing has been uploaded again. Until you decide, "
                + "changes made here may not reach your other devices. Open Devices to decide."
        case .sharedVaultsNotUploaded(let count):
            return "\(count) shared vault(s) cannot be uploaded again from this device after the reset. They stay "
                + "on this device, readable and unchanged, and do not sync."
        case .vaultsTooLargeToUpload(let count):
            return "\(count) vault(s) are too large to upload again in one piece. They stay on this device, "
                + "unchanged."
        case .deletionsHeldBack:
            return "Deletions made on this device are waiting. Something it moved, added or changed has not reached "
                + "your other devices: it is in a shared vault this device cannot write to now, or was held aside. "
                + "They go out once it has, or once you discard it under Held-Aside Changes."
        case .copiesReachedNobody(let copies):
            let shown = copies.prefix(3).map(\.phrase)
            let more = copies.count > shown.count ? " and \(copies.count - shown.count) more" : ""
            let one = copies.count == 1
            return "Deletions made on this device are waiting, in every vault, because "
                + shown.joined(separator: ", ") + more + (one ? " has" : " have") + " reached nobody else: "
                + (one ? "it holds" : "they hold") + " changes from a setup of your devices that shared vaults do "
                + "not count, such as this device before it was restored. Move " + (one ? "it" : "each") + " out of "
                + "the shared vault from this device, or delete " + (one ? "it" : "each") + ", and the deletions go "
                + "out."
        case .restoredWorkWaiting(let copies, let stopWaiting):
            let shown = copies.prefix(3).map(\.phrase)
            let more = copies.count > shown.count ? " and \(copies.count - shown.count) more" : ""
            let one = copies.count == 1
            let waiting =
                "Deletions made on this device are waiting, in every vault, because "
                + shown.joined(separator: ", ") + more + (one ? " holds" : " hold") + " changes made on this device "
                + "before it was restored, which it sends first. They go out after " + (one ? "it" : "them") + "."
            guard !stopWaiting.isEmpty else { return waiting + " This device tries again at each sync." }
            return waiting + " A shared vault that will not open on this device holds some of them: you can choose "
                + "to stop waiting for it, and what was made there before the restore stays on this device only."
        case .restoredWorkKeptHere(let copies):
            let shown = copies.prefix(3).map(\.phrase)
            let more = copies.count > shown.count ? " and \(copies.count - shown.count) more" : ""
            let one = copies.count == 1
            return shown.joined(separator: ", ") + more + (one ? " holds" : " hold") + " changes made on this "
                + "device before it was restored, in a shared vault you are no longer a member of or that was "
                + "deleted. " + (one ? "They stay" : "Those changes stay") + " on this device only, and deletions "
                + "made here are not waiting for them."
        case .publishingHeldForCarry(let names, let unnamed):
            let vaults =
                names.map { "“\($0)”" }
                + (unnamed == 0 ? [] : [unnamed == 1 ? "a shared vault" : "\(unnamed) shared vaults"])
            let one = vaults.count == 1 && unnamed <= 1
            return "Changes made on this device in " + Self.list(vaults) + " are waiting, and changes from others "
                + (one ? "there" : "in " + (vaults.count == 2 ? "them" : "those vaults")) + " are not shown yet: "
                + "before they go out, this device has to finish carrying over the changes it made "
                + (one ? "there" : "in each") + " before it was restored. It tries again at each sync. Nothing has "
                + "been lost."
        case .takeOutUnfinished(let changesWait):
            // "May wait" where this sync sent some of them: the next sync's take-out may finish first (Z273).
            return "This device could not finish checking a shared vault's changes. Until it has, deletions made on "
                + "this device wait, and "
                + (changesWait ? "so do its changes in that vault" : "changes it makes in that vault may wait too")
                + ". It tries again at each sync. Nothing has been lost."
        }
    }
}

extension SyncNotice {
    /// “A”, “A and B”, “A, B and C”.
    static func list(_ names: [String]) -> String {
        guard let last = names.last else { return "" }
        guard names.count > 1 else { return last }
        return names.dropLast().joined(separator: ", ") + " and " + last
    }
}

/// Something the person can do from a notice (`SyncNotice.action`), with what it means, for the button and the
/// confirmation that asks before it is done.
public enum SyncNoticeAction: Hashable, Sendable {
    /// Stop waiting to send what a restore left in one shared vault, `vault` its name where it could be read
    /// (`VaultSession.stopWaitingForRestoredWork(in:)`, review of round 13, M3): the person's choice, offered only for
    /// a vault that will not open on this device (review of round 14, L2).
    case stopWaitingForRestoredWork(vaultID: UUID, vault: String?)

    /// The vault the action applies to: one action per vault, and the screen names each by it (its accessibility
    /// identifier, review of round 15, Z215).
    public var vaultID: UUID {
        switch self {
        case .stopWaitingForRestoredWork(let vaultID, _): return vaultID
        }
    }

    public var title: String {
        switch self {
        case .stopWaitingForRestoredWork(_, let vault):
            return "Stop Waiting for " + (vault.map { "“\($0)”" } ?? "This Vault")
        }
    }

    /// What the confirmation says before the action is taken.
    public var confirmation: String {
        switch self {
        case .stopWaitingForRestoredWork(_, let vault):
            let name = vault.map { "“\($0)”" } ?? "this shared vault"
            return "The changes this device made in " + name + " before it was restored stay on this device only: "
                + "they are not sent to the vault's other members, now or later, even if the vault opens here again. "
                + "Neither are changes you make to those items on this device afterwards. Deletions made on this "
                + "device then go out."
        }
    }
}

/// The question a person is asked before anything is uploaded again after the sync storage was reset
/// (docs/02-architecture.md §7.10; owner decision, 2026-11-17: re-upload, "but ask the user first"). It says that the
/// data is gone from the storage and may have been deleted on purpose, exactly what this device would upload, that
/// uploading undoes a deletion made elsewhere, and what cannot be uploaded. Words only: the session decides what is
/// uploaded, and checks that this is still the plan the person saw.
public struct ReuploadQuestion: Hashable, Sendable {
    /// The plan the wording describes, handed back to the session with a yes.
    public let plan: ReuploadPlan
    public let title: String
    /// What happened, and that it may have been deliberate.
    public let explanation: String
    /// What this device would upload.
    public let upload: String
    /// What a yes undoes.
    public let warning: String
    /// What cannot be uploaded, or `nil`.
    public let notUploaded: String?
    public let confirmLabel: String
    public let declineLabel: String

    public init(_ plan: ReuploadPlan) {
        self.plan = plan
        title = "Upload your vaults again?"
        explanation =
            "Your sync storage no longer holds your Watchword data: it was emptied or reset. That can happen when "
            + "the data is deleted in the storage's settings, on this device or another, and it may have been done "
            + "on purpose. Everything is still on this device."
        let live = plan.vaults.filter { !$0.isDeleted }
        let items = live.reduce(0) { $0 + $1.itemCount }
        var upload =
            "If you continue, this device uploads everything it holds: \(Self.count(items, "item")) in "
            + "\(Self.count(live.count, "vault")), encrypted as before, with the encrypted keys and the list of "
            + "devices your other devices need to read them."
        let deleted = plan.vaults.count - live.count
        if deleted > 0 {
            upload +=
                " It also uploads the record of \(Self.count(deleted, "deleted vault")), so that "
                + (deleted == 1 ? "it stays" : "they stay") + " deleted everywhere."
        }
        self.upload = upload
        warning =
            "Uploading puts the data back in the sync storage. If you, or someone using another of your devices, "
            + "deleted it there deliberately, this undoes that deletion. Your other devices keep what they hold "
            + "and will each ask the same question if they have something to add."
        if plan.sharedVaults.isEmpty {
            notUploaded = nil
        } else {
            notUploaded =
                "\(Self.count(plan.sharedVaults.count, "shared vault")) cannot be uploaded again from one member's "
                + "device. " + (plan.sharedVaults.count == 1 ? "It stays" : "They stay")
                + " on this device, readable and unchanged, and will not sync."
        }
        confirmLabel = "Upload Again"
        declineLabel = "Not Now"
    }

    /// The whole question as paragraphs, in the order a screen shows them.
    public var paragraphs: [String] {
        [explanation, upload, warning] + (notUploaded.map { [$0] } ?? [])
    }

    static func count(_ number: Int, _ noun: String) -> String {
        "\(number) \(noun)\(number == 1 ? "" : "s")"
    }
}

/// An item of a shared vault that has reached nobody else (`SyncNotice.copiesReachedNobody`): its vault's name and
/// its title, which the vault list and the item list show anyway; nothing secret.
public struct UnreceivedCopy: Hashable, Sendable, Comparable {
    /// `nil` where the name is empty or could not be read.
    public let vault: String?
    public let title: String?

    public init(vault: String?, title: String?) {
        self.vault = vault.flatMap { $0.isEmpty ? nil : $0 }
        self.title = title.flatMap { $0.isEmpty ? nil : $0 }
    }

    /// “Bank” in “Household”, or the fallbacks.
    var phrase: String {
        (title.map { "“\($0)”" } ?? "an item") + " in " + (vault.map { "“\($0)”" } ?? "a shared vault")
    }

    public static func < (lhs: UnreceivedCopy, rhs: UnreceivedCopy) -> Bool {
        (lhs.vault ?? "", lhs.title ?? "") < (rhs.vault ?? "", rhs.title ?? "")
    }
}

/// What the last sync did, for Settings and the Devices screen.
public struct SyncSummary: Hashable, Sendable {
    /// One line: what was received and sent, or why nothing was.
    public let headline: String
    public let notices: [SyncNotice]
    /// The vaults `SyncNotice.restoredWorkWaiting` offers to stop waiting for (its actions, `perform(_:using:)`).
    public let restoredWorkVaults: [UUID]

    public var updateRequired: Bool { notices.contains(.updateRequired) }

    /// `names` gives device names by ID (`VaultSession.devices()`); a device it lacks is another account's, in a
    /// shared vault. `vaultNames` and `itemTitles` name the copies of `AccountSyncReport.copiesNobodyReceived`
    /// (`loading(_:deviceNames:from:)` reads them from the session); one they lack is worded "a shared vault" or
    /// "an item".
    public init(
        _ report: AccountSyncReport, deviceNames names: [UUID: String] = [:], vaultNames: [UUID: String] = [:],
        itemTitles: [UUID: String] = [:]
    ) {
        let combined = report.combined
        headline = SyncSummary.describe(
            combined, ownDeviceKeyWait: report.ownDeviceKeyWait, movePending: report.movePendingWhileUnlocked)
        var notices: [SyncNotice] = []
        if combined.requiresNewerVersion || report.sharing.values.contains(where: \.requiresNewerVersion) {
            notices.append(.updateRequired)
        }
        if report.awaitingNewPassword { notices.append(.awaitingNewPassword) }
        switch report.deviceStanding {
        case .revoked: notices.append(.deviceRevoked)
        case .unknown: notices.append(.deviceNotRegistered)
        case .active, nil: break
        }
        if report.registryUnavailable { notices.append(.registryUnavailable) }
        if report.deviceMigrationIncomplete { notices.append(.deviceMigrationIncomplete) }
        if !report.restoredChainUnreadable.isEmpty { notices.append(.restoredChainUnreadable) }
        switch report.ownDeviceKeyWait {
        case .unreadable: notices.append(.deviceKeyUnreadable)
        case .registering: notices.append(.deviceRegistering)
        case .requiresNewerVersion: notices.append(.deviceRegistrationNeedsUpdate)
        case nil: break
        }
        if !combined.snapshotWithheldBy.isEmpty {
            let named = combined.snapshotWithheldBy.map { id in
                names[id].flatMap { $0.isEmpty ? nil : $0 } ?? "a device of another member (\(shortIdentifier(id)))"
            }
            notices.append(.snapshotWithheld(by: named.sorted()))
        }
        if combined.snapshotWithheldForQuarantine { notices.append(.snapshotWithheldForReview) }
        let kept = combined.quarantined.count + combined.heldAside.count + combined.collided.count
        if kept > 0 { notices.append(.keptAside(kept)) }
        if report.storeNeedsReupload { notices.append(.storageNeedsUpload) }
        let refusals = report.reuploadRefusals.values
        let shared = refusals.filter { $0 == .sharedVault }.count
        if shared > 0 { notices.append(.sharedVaultsNotUploaded(shared)) }
        let tooLarge = refusals.filter { $0 == .tooLarge }.count
        if tooLarge > 0 { notices.append(.vaultsTooLargeToUpload(tooLarge)) }
        var copies: [UnreceivedCopy] = []
        for (vaultID, items) in report.copiesNobodyReceived {
            for itemID in items { copies.append(UnreceivedCopy(vault: vaultNames[vaultID], title: itemTitles[itemID])) }
        }
        if !copies.isEmpty { notices.append(.copiesReachedNobody(copies.sorted())) }
        var waiting: [UnreceivedCopy] = []
        for (vaultID, items) in report.restoredWorkWaiting {
            for itemID in items {
                waiting.append(UnreceivedCopy(vault: vaultNames[vaultID], title: itemTitles[itemID]))
            }
        }
        // Stop Waiting, per vault, only where the vault will not open here (review of round 14, L2).
        let stoppable = report.restoredWorkWaiting.filter {
            !$0.value.isEmpty && report.restoredWorkMayStopWaiting.contains($0.key)
        }.keys.map { (id: $0, name: vaultNames[$0].flatMap { $0.isEmpty ? nil : $0 }) }.sorted {
            ($0.name ?? "", $0.id.uuidString) < ($1.name ?? "", $1.id.uuidString)
        }
        restoredWorkVaults = stoppable.map(\.id)
        if !waiting.isEmpty {
            notices.append(
                .restoredWorkWaiting(
                    waiting.sorted(),
                    stopWaiting: stoppable.map { .stopWaitingForRestoredWork(vaultID: $0.id, vault: $0.name) }))
        }
        var keptHere: [UnreceivedCopy] = []
        for (vaultID, items) in report.restoredWorkKeptHere {
            for itemID in items {
                keptHere.append(UnreceivedCopy(vault: vaultNames[vaultID], title: itemTitles[itemID]))
            }
        }
        if !keptHere.isEmpty { notices.append(.restoredWorkKeptHere(keptHere.sorted())) }
        if !report.publishingHeldForCarry.isEmpty {
            let held = report.publishingHeldForCarry.map { vaultNames[$0].flatMap { $0.isEmpty ? nil : $0 } }
            let named = held.compactMap { $0 }
            notices.append(.publishingHeldForCarry(named.sorted(), unnamed: held.count - named.count))
        }
        if !report.takeOutUnfinished.isEmpty {
            // Its changes wait only where every such vault sent nothing of this device's in the sync (Z273).
            notices.append(
                .takeOutUnfinished(
                    changesWait: report.takeOutUnfinished.isSubset(of: report.takeOutUnfinishedSentNothing)))
        }
        let explained = Set(report.copiesNobodyReceived.keys).union(report.restoredWorkWaiting.keys)
            .union(report.restoredChainUnreadable)
        if !report.deletionsHeldBack.subtracting(explained).isEmpty {
            notices.append(.deletionsHeldBack)
        }
        self.notices = notices
    }

    /// Whether the person should be asked about uploading again (`SyncNotice.storageNeedsUpload`).
    public var storageNeedsUpload: Bool { notices.contains(.storageNeedsUpload) }

    /// The summary with the names `init` needs read from `session`: the vaults' names, and the titles of the items in
    /// `AccountSyncReport.copiesNobodyReceived`, `restoredWorkWaiting` and `restoredWorkKeptHere`. A name that cannot
    /// be read (the session locked, the item gone) is left to `init`'s fallback.
    public static func loading(
        _ report: AccountSyncReport, deviceNames names: [UUID: String] = [:], from session: VaultSession
    )
        async -> SyncSummary
    {
        let named =
            report.copiesNobodyReceived.values.flatMap { $0 } + report.restoredWorkWaiting.values.flatMap { $0 }
            + report.restoredWorkKeptHere.values.flatMap { $0 }
        guard !named.isEmpty || !report.publishingHeldForCarry.isEmpty else {
            return SyncSummary(report, deviceNames: names)
        }
        let vaults = (try? await session.vaults(includingDeleted: true)) ?? []
        var titles: [UUID: String] = [:]
        for itemID in named {
            titles[itemID] = try? await session.item(id: itemID).title
        }
        return SyncSummary(
            report, deviceNames: names,
            vaultNames: Dictionary(vaults.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first }),
            itemTitles: titles)
    }

    /// Does what a notice's action says (`SyncNotice.actions`), once the person has confirmed it
    /// (`SyncNoticeAction.confirmation`): for `stopWaitingForRestoredWork`, in the one vault it names. The caller syncs
    /// again afterwards, so that the deletions go out and the notice is gone.
    public func perform(_ action: SyncNoticeAction, using session: VaultSession) async throws {
        switch action {
        case .stopWaitingForRestoredWork(let vaultID, _):
            try await session.stopWaitingForRestoredWork(in: vaultID)
        }
    }

    /// The one line about a sync's outcome. The words "received" and "sent" are what the UI tests wait for.
    /// `ownDeviceKeyWait` is the account's (`AccountSyncReport.ownDeviceKeyWait`): where it says why an unlocked sync
    /// only downloaded, the line says that, not "when you unlock" (review of round 23, Z264); so does `movePending`
    /// (`AccountSyncReport.movePendingWhileUnlocked`, an unlocked sync held back by an incomplete move, Z271), before
    /// the key's wait, which a move pending leaves `nil`. A store that was reset is said first (§7.10), whatever else
    /// held the sync back, a move pending included: such a sync downloaded nothing, and "changes were downloaded"
    /// would be untrue (merged so at round 25).
    public static func describe(
        _ report: SyncReport, ownDeviceKeyWait: OwnDeviceKeyWait? = nil, movePending: Bool = false
    ) -> String {
        if report.transportFailure == .storeReset {
            return "Sync storage was emptied or reset. Nothing was sent, and nothing was uploaded again."
        }
        if report.transportUnavailable { return "Sync storage could not be reached. Nothing was sent." }
        if !report.rejected.isEmpty, report.rejected.allSatisfy({ $0.reason == .keyring(.trustedKeyUnavailable) }) {
            return "Changes will be downloaded and checked after you unlock."
        }
        if report.deferredUntilUnlock && !report.awaitingNewPassword && !report.deviceRevoked {
            if movePending {
                return "Changes were downloaded and will be applied once this device has finished moving its sync "
                    + "records."
            }
            switch ownDeviceKeyWait {
            case .unreadable:
                return "Changes were downloaded and will be applied once this device can read its own key."
            case .registering:
                return "Changes were downloaded and will be applied once this device has finished registering."
            case .requiresNewerVersion:
                return "Changes were downloaded and will be applied once you have updated Watchword."
            case nil:
                return "Changes were downloaded and will be applied when you unlock."
            }
        }
        var parts: [String] = []
        if report.applied > 0 { parts.append("\(report.applied) change(s) received") }
        if report.pushedEntries > 0 { parts.append("\(report.pushedEntries) change(s) sent") }
        if !report.rejected.isEmpty {
            parts.append("\(report.rejected.count) object(s) failed verification and were ignored")
        }
        if !report.quarantined.isEmpty {
            parts.append("\(report.quarantined.count) implausible change(s) held for review")
        }
        if !report.heldAside.isEmpty {
            parts.append("\(report.heldAside.count) change(s) in a shared vault held aside")
        }
        if !report.collided.isEmpty {
            parts.append("\(report.collided.count) change(s) held for review, named like a record of another vault")
        }
        if report.quarantineFull > 0 {
            parts.append("\(report.quarantineFull) more could not be kept for review: the held-aside list is full")
        }
        // This device's own stream (review findings Z21, Z24): its changes are not going out. Worded without the two
        // words the UI tests wait for.
        if report.ownStreamExhausted {
            parts.append("this device's own changes cannot go out in one of its vaults")
        } else if report.ownStreamUnverified != nil {
            parts.append("this device's own changes are held back until its place in the sync storage is clear")
        } else if report.ownStreamConflict != nil {
            // Its next place is taken (review finding Z137): a crash after publishing, a restored copy of this device,
            // or an object someone else put there. Nothing is lost, and deletions wait with the rest.
            parts.append(
                "this device found its place in the sync storage already taken; some of its own changes, and its "
                    + "deletions, wait for the next sync")
        }
        if report.ownStreamSteppedOver != nil {
            // Another account wrote in this device's place in a shared vault (review finding Z146): what this device
            // publishes there may count for nobody else. Nothing here is lost.
            parts.append(
                "another member's device wrote in this device's place in a shared vault, so its changes there may "
                    + "not reach the others")
        }
        if report.awaitingNewPassword { parts.append("waiting for the new account password") }
        return parts.isEmpty ? "Up to date." : sentence(parts)
    }

    static func sentence(_ parts: [String]) -> String {
        let joined = parts.joined(separator: "; ")
        return joined.prefix(1).uppercased() + joined.dropFirst() + "."
    }
}
