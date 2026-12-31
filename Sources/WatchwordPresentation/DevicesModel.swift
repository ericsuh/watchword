import Foundation
import Observation
import WatchwordCrypto
import WatchwordKit

/// One device of the account, for the Devices screen (PRD F10.2; docs/02-architecture.md §7.8).
///
/// A device's name is whatever was typed where it enrolled, by whoever enrolled it, so it is shown as text and never
/// trusted to say anything else (review of the account screens, finding 8): which device is this one comes from its
/// ID (`isThisDevice`), shown apart from the name, and the name is cleaned of control and formatting characters (bidi
/// overrides among them) and of any "(this device)" it claims.
public struct DeviceRow: Hashable, Sendable, Identifiable {
    public let id: UUID
    /// The cleaned name, never marked as this device: `isThisDevice` says that.
    public let name: String
    public let addedAt: Date?
    public let isThisDevice: Bool
    public let isRevoked: Bool
    /// "Added by “Pat's iPhone”", "Removed by this device", or `nil`.
    public let detail: String?

    public var mayRevoke: Bool { !isThisDevice && !isRevoked }

    /// The longest name shown; the session keeps at most 64 characters anyway.
    public static let maximumNameLength = 64

    init(_ device: DeviceInfo, references: [UUID: String]) {
        id = device.id
        name = Self.displayName(device)
        addedAt = device.addedAt
        isThisDevice = device.isThisDevice
        isRevoked = device.isRevoked
        if let revokedBy = device.revokedBy {
            detail = "Removed by \(references[revokedBy] ?? "another device")"
        } else if let addedBy = device.addedBy {
            detail = "Added by \(references[addedBy] ?? "another device")"
        } else {
            detail = nil
        }
    }

    /// The device's cleaned name, or "Device 1A2B3C4D" for one with none.
    public static func displayName(_ device: DeviceInfo) -> String {
        let name = clean(device.name)
        return name.isEmpty ? "Device \(shortIdentifier(device.id))" : name
    }

    /// How a sentence names the device: "this device", from its ID, or the cleaned name in quotation marks.
    public static func reference(_ device: DeviceInfo) -> String {
        device.isThisDevice ? "this device" : "“\(displayName(device))”"
    }

    /// `raw` without control, formatting or separator characters, with runs of white space made one space, without
    /// any "(this device)" or quotation marks it holds, and at most `maximumNameLength` characters.
    public static func clean(_ raw: String) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in raw.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
                scalars.append(" ")
            default:
                scalars.append(scalar)
            }
        }
        var text = String(scalars).replacingOccurrences(of: "“", with: "").replacingOccurrences(of: "”", with: "")
        while let range = text.range(of: "(this device)", options: [.caseInsensitive]) {
            text.removeSubrange(range)
        }
        let words = text.split(whereSeparator: { $0.isWhitespace })
        return String(words.joined(separator: " ").prefix(maximumNameLength))
    }
}

/// What the person chooses when removing a device (docs/02-architecture.md §7.8): change the account password in the
/// same step, which is the default and the only safe choice if the device may have been unlocked by someone else, or
/// keep it, which needs both of the facts that make that safe confirmed.
public struct RevocationForm: Hashable, Sendable {
    public var changesPassword = true
    public var currentPassword = ""
    public var newPassword = ""
    public var confirmation = ""
    /// "The device was locked when it left my hands."
    public var deviceWasLocked = false
    /// "Nobody who may have it knows the account password."
    public var passwordUnknownToHolder = false

    public init() {}

    /// Why the form cannot be sent yet, or `nil`.
    public var problem: String? {
        if currentPassword.isEmpty { return "Enter your current account password." }
        if changesPassword {
            return NewPasswordCheck.problem(newPassword, confirmation: confirmation, current: currentPassword)
        } else if !(deviceWasLocked && passwordUnknownToHolder) {
            return "Keeping the password is safe only if both statements are true. Otherwise, change it."
        }
        return nil
    }

    public var choice: RevocationPasswordChoice? {
        guard problem == nil else { return nil }
        return changesPassword
            ? .change(current: currentPassword, new: newPassword) : .keepPassword(current: currentPassword)
    }
}

/// The question before a device is removed whose changes wait here for a newer version of Watchword, unread
/// (`VaultError.changesAwaitUpdate`; docs/02-architecture.md §7.8). Only the session's refusal makes one. The first
/// answers for the vaults that refusal named, which the message names too; a second for every vault, and says so.
public struct RevocationQuestion: Hashable, Sendable, Identifiable {
    public let device: DeviceRow
    let changes: ChangesAwaitingUpdate
    /// The form as it was sent, passwords included, so that the answer needs them typed only once. The model drops it
    /// with the question, at a lock too.
    let form: RevocationForm
    /// The account password was changed on another device and not entered here: until it is, a sync merges nothing, so
    /// an update alone would keep none of those changes.
    let awaitsNewPassword: Bool
    /// The vaults' names, as far as they can be read.
    let vaultNames: [UUID: String]
    /// The session's `lockCount` when it was made: a yes given across a lock is none.
    let sessionLocks: UInt64

    public var id: UUID { device.id }
    public var title: String { "Some changes made on “\(device.name)” have not been read" }
    public var message: String {
        var text = changes.isFollowUp ? "This has changed since you answered. " : ""
        if !changes.vaults.isEmpty {
            text += "Changes made on that device in \(places(changes.vaults)) are waiting for an update of Watchword. "
        }
        if !changes.uncheckedVaults.isEmpty {
            text +=
                "Watchword could not check whether changes made on that device in "
                + "\(places(changes.uncheckedVaults)) are waiting for an update. "
        }
        let first = awaitsNewPassword ? "enter the password that was set on your other device, " : ""
        let lost =
            changes.isFollowUp
            ? "every change from it that waits, in any vault, is lost here, unless another of your devices has read it."
            : "they are lost here, with anything else it sends before it is removed, unless another of your devices "
                + "has read them."
        return text
            + "To keep them, cancel, \(first)update Watchword and sync, then remove the device. If you remove it now, "
            + lost + " If the device was lost or stolen, remove it now."
    }
    public let confirmLabel = "Remove Now"
    public let declineLabel = "Cancel"

    /// Three names at most, cleaned as a device's is: whoever holds the device can have named a vault.
    private func places(_ vaults: Set<UUID>) -> String {
        let names = vaults.compactMap { vaultNames[$0].map(DeviceRow.clean) }.filter { !$0.isEmpty }.sorted().prefix(3)
        let others = vaults.count - names.count
        let rest: [String] =
            switch (others, names.isEmpty) {
            case (0, _): []
            case (1, true): ["a vault"]
            case (_, true): ["\(others) vaults"]
            case (1, false): ["one other vault"]
            case (_, false): ["\(others) other vaults"]
            }
        return SyncNotice.list(names.map { "“\($0)”" } + rest)
    }
}

/// A password change made on another device that this one does not follow, as the Devices screen lists it for the
/// person to choose (review findings Z1, Z8): who made it, and what following it would do here.
public struct PasswordChangeRow: Hashable, Sendable, Identifiable {
    public let id: UUID
    /// The device that made the change, as a sentence names it.
    public let deviceName: String
    public let summary: String
    /// `false` for a change that would remove this device, or that the registry cannot follow at all.
    public let mayFollow: Bool

    static let unknownDevice = "a device this one does not know"

    init(_ change: PendingPasswordChange, names: [UUID: String]) {
        id = change.device
        // Only for a device this one knows: what is listed here under the ID of one it does not is another device's.
        let known = change.isKnownHere ? names[change.device] : nil
        let given = DeviceRow.clean(change.deviceName)
        let name =
            known ?? (given.isEmpty ? Self.unknownDevice : "\(Self.unknownDevice), which calls itself “\(given)”")
        deviceName = name
        let revoked = change.revokedDevices.filter { $0 != change.device }
            .map { names[$0] ?? Self.unknownDevice }
        var text = "The account password was changed on \(name)"
        text += change.isFork ? ", at the same time as the change this device follows." : "."
        if !change.isKnownHere {
            // Anyone who knew a password of the account can have set it up, and named it after one of the person's own.
            text += given.isEmpty ? "" : " Whoever set that device up chose its name."
        } else if !change.registeredBeforeFollowed {
            text += " That device was added after the password this device has was set."
        }
        if !change.isDescribed {
            text += " Select it to see what following it would do."
        } else if change.revokesThisDevice {
            text += " That change removes this device from your account, so it cannot be followed here."
        } else if !change.canBeFollowed {
            text += " It cannot be followed."
        } else if !revoked.isEmpty {
            text += " Following it removes \(revoked.joined(separator: ", ")) from your account."
        }
        summary = text
        // Not yet worked out: the session refuses a change that removes this device or cannot be followed anyway.
        mayFollow = !change.isDescribed || (change.canBeFollowed && !change.revokesThisDevice)
    }
}

/// The account's devices, removing one, and the state of sync on this device (PRD F7, F10.2).
@MainActor
@Observable
public final class DevicesModel: LockSensitive {
    public private(set) var rows: [DeviceRow] = []
    public private(set) var standing: DeviceStanding?
    /// The password was changed on another device and has not been entered here (`isAwaitingNewPassword`).
    public private(set) var awaitingNewPassword = false
    /// The password changes this device does not follow, one per device that made any: more than one means the
    /// account's devices disagree, and the person says which change is theirs by the device they made it on.
    public private(set) var passwordChanges: [PasswordChangeRow] = []
    public private(set) var sync: SyncSummary?
    public private(set) var isSyncConfigured: Bool
    public private(set) var isWorking = false
    public var errorMessage: String?
    public private(set) var notice: String?
    /// The removal being filled in, passwords included: here rather than in the view, so a lock clears it whatever is
    /// on screen (finding 6).
    public var revocation = RevocationForm()
    /// What the person is to know before they remove a device with a new password while another device's change waits
    /// here: a device set up with that other password will never ask for the new one (docs/02-architecture.md §7.8).
    /// `nil` where none waits, or the password is kept.
    public var revocationWarning: String? {
        awaitingNewPassword && revocation.changesPassword ? Self.leavesDevicesOut : nil
    }
    static let leavesDevicesOut =
        "Your account password was also changed on another device. A device set up with that other password will stop "
        + "syncing with this one. Before you go on, export what is only on it."
    /// The question before removing a device whose changes wait for an update, while it is on screen.
    public private(set) var revocationQuestion: RevocationQuestion?
    /// What the person last said yes to losing, until the device is gone, the sheet is closed or the vault locks: a
    /// removal that then fails for something else (a wrong password, say) does not ask them the same again. The session
    /// takes it for the vaults it named and that device alone.
    private var acceptedLoss: AcceptedLoss?

    /// A yes, and the session's `lockCount` when its question was made: past a lock it is none, whether or not anything
    /// has told this model of the lock yet (Z188).
    private struct AcceptedLoss {
        let changes: ChangesAwaitingUpdate
        let sessionLocks: UInt64
    }
    /// The question about uploading again after the sync storage was reset, while it is on screen
    /// (docs/02-architecture.md §7.10). Set only by `askToUploadAgain`, which a person's tap calls.
    public private(set) var reuploadQuestion: ReuploadQuestion?
    /// The last sync says the storage was reset and the person has not uploaded again: the screen offers the question
    /// (`askToUploadAgain`). Still true after "Not Now"; declining decides nothing for good.
    public var storageNeedsUpload: Bool { sync?.storageNeedsUpload ?? false }

    private let context: ScreenContext
    /// How many locks this model has been told of: a sync notes it first, and stores nothing it made across one.
    private var lockGeneration = 0

    public init(context: ScreenContext) {
        self.context = context
        isSyncConfigured = context.session.isSyncConfigured
        context.locks?.register(self)
    }

    public func dropOnLock() {
        lockGeneration &+= 1
        endRevocation()
        // A question answered after a lock would be answered unread.
        reuploadQuestion = nil
        // The last sync's summary names items and vaults by title (Z171): it does not outlast the keys (Z176).
        sync = nil
    }

    /// How sentences name each device, by ID, for wording reports that name devices.
    public var names: [UUID: String] {
        Dictionary(
            rows.map { ($0.id, $0.isThisDevice ? "this device" : "“\($0.name)”") },
            uniquingKeysWith: { first, _ in first })
    }

    public func load() async {
        await perform { try await reload() }
    }

    public func syncNow() async {
        guard isSyncConfigured else { return }
        // The summary is stored after the sync's awaits, and a lock that landed during them has cleared it already
        // (Z176): one made across a lock is dropped, not stored on a locked screen (review of round 10, Z183).
        // The session's own count too, which moves in `lock()` itself, before this model is told (review of round 11,
        // Z188); read again after the awaits, so that a lock after that read reaches `dropOnLock` after the store.
        let sessionLocks = await context.session.lockCount
        let generation = lockGeneration
        await perform {
            let report = try await context.session.syncAll()
            try await readingAgain { try await reload() }
            let summary = await SyncSummary.loading(report, deviceNames: names, from: context.session)
            let unlocked = await context.session.lockCount == sessionLocks
            guard unlocked, generation == lockGeneration else { return }
            sync = summary
        }
    }

    // MARK: - After the sync storage was reset (docs/02-architecture.md §7.10)

    /// Prepares the question: what this device would upload, read from the device alone. Nothing is uploaded and the
    /// storage is not asked anything.
    public func askToUploadAgain() async {
        guard isSyncConfigured else { return }
        await perform {
            reuploadQuestion = ReuploadQuestion(try await context.session.reuploadPlan())
        }
    }

    /// "Not Now": the question goes away and nothing else happens. The notice stays, and the person can be asked
    /// again whenever they choose.
    public func declineUpload() {
        context.recordActivity()
        reuploadQuestion = nil
    }

    /// "Upload Again": the person's yes to `question`, which is the one they were shown, and the only caller of
    /// `VaultSession.reuploadAfterStoreReset`. A question can only be made from what this device holds
    /// (`askToUploadAgain`), and the session checks that it still holds exactly that: if something changed since,
    /// nothing is uploaded and the question is made again from what it holds now, for the person to read before they
    /// answer. Returns whether the upload was made.
    @discardableResult
    public func confirmUpload(_ question: ReuploadQuestion) async -> Bool {
        var done = false
        reuploadQuestion = nil
        // As `syncNow`: the summary names copies by title (Z171), is read from the session, and is dropped if a lock
        // landed during the awaits, whether or not this model has been told of it (Z176, Z183, Z188).
        let sessionLocks = await context.session.lockCount
        let generation = lockGeneration
        await perform {
            do {
                let report = try await context.session.reuploadAfterStoreReset(confirming: question.plan)
                try await readingAgain { try await reload() }
                let summary = await SyncSummary.loading(report, deviceNames: names, from: context.session)
                let unlocked = await context.session.lockCount == sessionLocks
                guard unlocked, generation == lockGeneration else { return }
                sync = summary
                if Self.uploadFinished(report, uploading: question.plan) {
                    notice = "This device uploaded what it holds. Your other devices will pick it up when they sync."
                    done = true
                }
            } catch VaultError.reuploadNotConfirmed {
                reuploadQuestion = ReuploadQuestion(try await context.session.reuploadPlan())
                throw VaultError.reuploadNotConfirmed
            }
        }
        return done
    }

    /// Whether `report`, the sync of an upload of `plan`, uploaded everything the plan named: nothing is still asked
    /// for, the transport did not stop, and every vault the plan uploads ran. A vault left locked or waiting for a new
    /// password uploaded nothing, and the question is not pending for it only because no engine could look (review
    /// finding SR21). Only the plan's vaults, the account's own unshared ones (those the session marks before it
    /// starts the store again), are asked: a shared vault waiting for a key it has not been granted yet is reported as
    /// waiting for an unlock too, is never uploaded from one member's device, and must not keep a complete upload from
    /// being told as one (review finding SR28).
    public static func uploadFinished(_ report: AccountSyncReport, uploading plan: ReuploadPlan) -> Bool {
        let uploaded = Set(plan.vaults.map(\.id))
        let ran = !report.vaults.contains { vaultID, vault in
            uploaded.contains(vaultID) && (vault.deferredUntilUnlock || vault.awaitingNewPassword)
        }
        return !report.storeNeedsReupload && report.transportFailure == nil && ran
    }

    /// Removes a device. Both choices take the current password; the session refuses this device and unknown ones.
    /// Where changes the device made wait for an update, nothing is removed and `revocationQuestion` asks first.
    public func revoke(_ device: DeviceRow, with form: RevocationForm) async -> Bool {
        let accepted = acceptedLoss
        let isCurrent = await context.session.lockCount == accepted?.sessionLocks
        return await revoke(device, with: form, losing: isCurrent ? accepted?.changes : nil)
    }

    /// The sheet was closed, or the vault locked: what was typed goes, and what was asked and answered with it.
    public func endRevocation() {
        revocation = RevocationForm()
        revocationQuestion = nil
        acceptedLoss = nil
    }

    /// "Remove Now": the person's yes to `question`. Said to the first, it is for the vaults named, and changes that
    /// wait in another by now are asked about; said to the second, it is for all. One a lock overtook is dropped, told
    /// of here or not (Z188): the next opening must not find a yes nobody gave in it.
    public func confirmRevocation(_ question: RevocationQuestion) async -> Bool {
        revocationQuestion = nil
        let generation = lockGeneration
        guard await context.session.lockCount == question.sessionLocks, generation == lockGeneration else {
            return false
        }
        acceptedLoss = AcceptedLoss(changes: question.changes, sessionLocks: question.sessionLocks)
        return await revoke(question.device, with: question.form, losing: question.changes)
    }

    /// "Cancel": nothing is removed, and the passwords typed are dropped.
    public func declineRevocation() {
        context.recordActivity()
        revocationQuestion = nil
    }

    private func revoke(_ device: DeviceRow, with form: RevocationForm, losing changes: ChangesAwaitingUpdate?) async
        -> Bool
    {
        guard let choice = form.choice else {
            errorMessage = form.problem
            return false
        }
        var done = false
        // As `syncNow`: the question holds the passwords typed and names vaults, so it is dropped if a lock landed
        // during the awaits, whether or not anything has told this model of it yet (Z188).
        let generation = lockGeneration
        let sessionLocks = await context.session.lockCount
        await perform {
            do {
                try await context.session.revokeDevice(device.id, password: choice, losing: changes)
            } catch VaultError.changesAwaitUpdate(let waiting) {
                // Read now: the sync that brought more may have brought a password change too, which the form warns of.
                let awaits = (try? await context.session.isAwaitingNewPassword()) ?? awaitingNewPassword
                let vaults = (try? await context.session.vaults(includingDeleted: true)) ?? []
                let unlocked = await context.session.lockCount == sessionLocks
                guard unlocked, generation == lockGeneration else { return }
                awaitingNewPassword = awaits
                revocationQuestion = RevocationQuestion(
                    device: device, changes: waiting, form: form, awaitsNewPassword: awaits,
                    vaultNames: Dictionary(vaults.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first }),
                    sessionLocks: sessionLocks)
                return
            }
            acceptedLoss = nil
            // Other devices learn of it at their next sync; this one tells them now where it can.
            if isSyncConfigured { _ = try? await context.session.syncAll() }
            try await readingAgain { try await reload() }
            notice =
                form.changesPassword
                ? "“\(device.name)” was removed and your account password changed. Use the new password from now on."
                : "“\(device.name)” was removed."
            done = true
        }
        return done
    }

    /// Follows the password change made on the device the person names, with the password this device follows now
    /// and that change's password: for someone who unlocked with the password this device still had
    /// (`ignoringPasswordChange`), and for bringing this device over to a change made at the same time as the one it
    /// follows. Both passwords are asked for every time, as for removing a device (Z14).
    public func follow(_ change: PasswordChangeRow, current: String, password: String) async -> Bool {
        var done = false
        await perform {
            try await context.session.followPasswordChange(by: change.id, current: current, password: password)
            if isSyncConfigured { _ = try? await context.session.syncAll() }
            try await readingAgain { try await reload() }
            notice = "This device now uses the password set on \(change.deviceName)."
            done = true
        }
        return done
    }

    /// Works out what following `change` would do, for a row the list did not describe (Z13).
    public func describe(_ change: PasswordChangeRow) async {
        await perform {
            let described = try await context.session.describePasswordChange(by: change.id)
            let row = PasswordChangeRow(described, names: names)
            passwordChanges = passwordChanges.map { $0.id == row.id ? row : $0 }
        }
    }

    private func reload() async throws {
        let session = context.session
        let devices = try await session.devices()
        let references = Dictionary(
            devices.map { ($0.id, DeviceRow.reference($0)) }, uniquingKeysWith: { first, _ in first })
        rows = devices.map { DeviceRow($0, references: references) }
        standing = try? await session.deviceStanding()
        awaitingNewPassword = (try? await session.isAwaitingNewPassword()) ?? false
        passwordChanges = ((try? await session.pendingPasswordChanges()) ?? []).map {
            PasswordChangeRow($0, names: names)
        }
    }

    private func perform(_ body: () async throws -> Void) async {
        isWorking = true
        defer { isWorking = false }
        notice = nil
        errorMessage = await ScreenOperation(context: context).run(body)
    }
}
