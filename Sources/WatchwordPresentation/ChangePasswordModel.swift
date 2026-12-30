import Foundation
import Observation
import WatchwordCrypto
import WatchwordHygiene
import WatchwordKit

/// What a form that sets a new account password asks of it before it can be sent: Change Account Password, and
/// removing a device with a change (`RevocationForm`).
enum NewPasswordCheck {
    static let sameAsCurrent = "Choose a new password different from the current one."

    /// Why `new` cannot be sent yet, or `nil`. The session asks for the length and the difference again
    /// (`VaultSession.rotateCredentials`), and reads two passwords as one by the same rule.
    static func problem(_ new: String, confirmation: String, current: String) -> String? {
        if new.count < VaultConfiguration.minimumPasswordLength {
            return "Use at least \(VaultConfiguration.minimumPasswordLength) characters for the new password."
        }
        if new != confirmation { return "The new passwords do not match." }
        if VaultSession.isSamePassword(new, current) { return sameAsCurrent }
        return nil
    }
}

/// How hard a typed account password is to guess, in the words the screen shows (`StrengthEstimator`). Advice: the
/// session asks for a length and nothing more.
public struct PasswordStrength: Hashable, Sendable {
    /// "Very weak" to "Very strong".
    public let label: String
    /// Why, in one sentence that never quotes the password.
    public let explanation: String
    /// Whether it would hold against someone who has a copy of the encrypted vault.
    public let isStrong: Bool

    init(_ assessment: StrengthAssessment) {
        label =
            switch assessment.score {
            case .veryWeak: "Very weak"
            case .weak: "Weak"
            case .fair: "Fair"
            case .strong: "Strong"
            case .veryStrong: "Very strong"
            }
        explanation = assessment.explanation
        isStrong = assessment.score >= .strong
    }
}

/// Changing the account password from Settings (PRD F10.1; docs/02-architecture.md §7.8, "Changing the password from
/// Settings").
///
/// The rule: whatever happens to the change, the screen or the app, the person is told which password opens Watchword,
/// and that is the one that does. The session keeps the first half (an error means it was not changed, a return that it
/// was); this keeps the second. So there is one of these for the whole app and not one for each sheet: a change goes on
/// when its sheet has gone, and its answer waits here until the person has read it, on the sheet if it is opened again
/// or on the unlock screen if a lock came (`unlockNotice`).
///
/// What is typed goes when it is handed over, when the sheet goes and at every lock; it is kept past the first only
/// while the person is asked whether to go on past another change (`Question`). Typing counts as activity, so the
/// vault does not lock under a person who is choosing a password.
@MainActor
@Observable
public final class ChangePasswordModel: LockSensitive {
    /// What the person types. Nothing of it prints.
    public struct Form: Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        public var current = ""
        public var new = ""
        public var confirmation = ""

        public init() {}

        /// Why the form cannot be sent yet, or `nil`.
        public var problem: String? {
            if current.isEmpty { return "Enter your current account password." }
            return NewPasswordCheck.problem(new, confirmation: confirmation, current: current)
        }

        public var description: String { "ChangePasswordModel.Form(redacted)" }
        public var debugDescription: String { description }
        public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
    }

    /// What the person is asked before a change passes over one made by a device that does not count here
    /// (`VaultError.passwordChangesPassedOver`): it may be their own, and only they can say so (docs/02 §7.8). The
    /// sheet's Cancel is one answer and `changeAnyway()` the other.
    public enum Question {
        public static let title = "Did you change your password on another device?"
        public static let goOn = "Change Anyway"
        /// Each a paragraph of its own.
        public static let paragraphs = [
            "A device you removed, or one this device does not know, changed your account password. Nothing has been "
                + "changed here yet.",
            "If that was you, choose Cancel, lock Watchword and unlock it with that password. If you go on instead, "
                + "devices you set up with that password stop syncing with this one, and what is only on them stays "
                + "there.",
            "If it was not you, choose Change Anyway.",
        ]
    }

    /// A change that was made, and what the person has still to know about it.
    public struct Done: Hashable, Sendable {
        enum Sending: Hashable, Sendable { case notSynced, sending, sent, unconfirmed }
        enum QuickUnlock: Hashable, Sendable {
            case unused, stillOn
            /// It is still set up, for the credentials from before; the next unlock with the password sets it up again.
            case waitsForPassword
            case turnedOff
        }

        var sending: Sending
        var quickUnlock: QuickUnlock = .unused

        public static let title = "Your account password is changed"

        /// Each a paragraph of its own.
        public var paragraphs: [String] {
            var all = ["Use the new password from now on. The old one no longer opens Watchword on this device."]
            let others = [
                "Your other devices should ask for the new password after their next sync. Until then they open with "
                    + "the old one.",
                "If one still does not take the new password, export what is on that device before you set it up "
                    + "again: what is only there would be lost. If it is in the list in Settings, Devices, remove it "
                    + "there too.",
            ]
            switch sending {
            case .notSynced: break
            case .sending: all.append("Saving the change to your sync storage…")
            case .sent: all += ["The change was saved to your sync storage."] + others
            case .unconfirmed:
                all +=
                    [
                        "Watchword could not confirm that the change was saved to your sync storage. Choose Sync Now "
                            + "in Settings."
                    ] + others
            }
            switch quickUnlock {
            case .unused: break
            case .stillOn: all.append("Biometric unlock is still on.")
            case .waitsForPassword:
                all.append("Biometric unlock works again once you have unlocked Watchword with the new password.")
            case .turnedOff: all.append("Biometric unlock is off now. You can turn it on again in Settings.")
            }
            all.append(
                "Your Emergency Kit still works: the Secret Key on it has not changed. If you wrote your old password "
                    + "on it, replace that with the new one.")
            return all
        }
    }

    public var form: Form {
        get { held }
        set {
            // A field on its way out can write back what it held after that was handed over.
            guard !isWorking else { return }
            held = newValue
            strength = Self.strength(of: newValue.new, now: now())
            context.recordActivity()
        }
    }
    private var held = Form()
    /// Of the new password as typed so far; `nil` with none.
    public private(set) var strength: PasswordStrength?
    /// The change is being made. It cannot be called back, so the sheet offers no way to cancel it.
    public private(set) var isWorking = false
    public private(set) var errorMessage: String?
    /// The change waits for the person's answer to `Question`.
    public var isAsking: Bool { asked != nil }
    /// What was typed for the change that waits, and the changes it would pass over.
    private var asked: (form: Form, changes: Set<ObjectDigest>)?
    /// The changes the person said to go on past, while this sheet is open: a mistyped password does not ask again.
    private var passedOver: Set<ObjectDigest> = []
    /// The change was made and the person has not said they read so.
    public private(set) var done: Done?

    private let context: ScreenContext
    private let now: @MainActor () -> Date
    /// How often what was typed has been dropped by the sheet's end or a lock: what a call under way submitted is not
    /// kept for `Question` after that.
    private var drops = 0
    /// Told of a change once it is made: what the app shows of quick unlock may have changed with it.
    private let changed: @MainActor () async -> Void
    /// The change ended without being made while the vault was locked; what the unlock screen says of it.
    private var refusedWhileLocked: String?
    /// How many changes were made, so that the sync of one says nothing about a later one.
    private var changesMade = 0

    public init(
        context: ScreenContext, changed: @escaping @MainActor () async -> Void = {},
        now: @escaping @MainActor () -> Date = { Date() }
    ) {
        self.context = context
        self.now = now
        self.changed = changed
        context.locks?.register(self)
    }

    // MARK: - Wording

    /// Before the change: what it does and what it does not.
    public var whatHappens: [String] {
        var all = [
            "The new password replaces the old one for your whole account. Nobody can reset it for you, so choose one "
                + "you will remember.",
            "Your Emergency Kit keeps working, and a backup you exported still opens with its own passphrase.",
            "This does not shut out someone who has already opened your vault: they may have kept what was in it, and "
                + "the keys to it. If that may have happened, change the passwords saved in your vault too.",
        ]
        if context.session.isSyncConfigured {
            all[0] += " Your other devices should ask for it after their own next sync."
            all[2] +=
                " If they may have one of your devices, or have added one of their own, remove it in Settings, Devices."
        }
        all.append(
            "If Watchword closes before it says that the password is changed, try the new password first, then the "
                + "old one.")
        return all
    }

    /// On the unlock screen, over a vault that locked while the change was being made or before its answer was read:
    /// which password opens it.
    public var unlockNotice: String? {
        if done != nil { return Self.changedNotice }
        return isWorking ? Self.workingNotice : refusedWhileLocked
    }

    static let changedNotice = "Your account password was changed. Unlock Watchword with the new one."
    static let workingNotice =
        "Watchword locked while your account password was being changed. This screen says in a moment which password "
        + "to use."
    static let lockedBefore =
        "Watchword locked before your account password was changed, so it is still the one you had."
    static let notSaved =
        "Watchword could not save the change, so your account password should still be the one you had. If that one "
        + "does not open Watchword, try the new one."

    /// What this screen says of a refusal, and what to do about it there. A wrong password and a damaged account record
    /// are one error, and one sentence that is true of both.
    struct Refusal: Hashable {
        /// True wherever it is read: the unlock screen says this alone, over a vault that has locked since.
        let fact: String
        var advice: String?

        var onTheSheet: String { advice.map { fact + " " + $0 } ?? fact }
    }

    /// What this screen has to add to `ErrorWording`.
    static func refusal(_ error: any Error, syncs: Bool) -> Refusal {
        switch error {
        case CryptoError.authenticationFailed:
            return Refusal(
                fact: "The current account password you typed was not accepted, so your account password was not "
                    + "changed.",
                advice: "Check it and try again.")
        case VaultError.locked:
            return Refusal(fact: lockedBefore)
        case VaultError.passwordChangedOnAnotherDevice:
            return Refusal(
                fact: "Your account password was already changed on another device, so it was not changed here.",
                advice: "Lock Watchword and unlock it with that new password."
                    + (syncs ? " If it is not accepted, choose Sync Now in Settings and try again." : "")
                    + " If you did not make that change, remove the device that did in Settings, Devices, and choose a "
                    + "new password as you do.")
        case VaultError.passwordChangesPassedOver:
            // On the sheet this is `Question`; the unlock screen has only the fact.
            return Refusal(
                fact:
                    "A device you removed, or one this device does not know, changed your account password, so it was "
                    + "not changed here.",
                advice: "If that was you, lock Watchword and unlock it with that password. If not, try again.")
        case VaultError.deviceRevoked:
            return Refusal(
                fact: "This device has been removed from your account, so your account password cannot be changed "
                    + "here.")
        case VaultError.deviceRegistryUnavailable:
            return Refusal(
                fact: "This device could not check the list of your account’s devices, so your account password was "
                    + "not changed.",
                advice: syncs
                    ? "Choose Sync Now in Settings, then try again." : "Lock Watchword, unlock it and try again.")
        case VaultError.passwordTooShort, VaultError.passwordUnchanged, VaultError.secretKeyMissing:
            return Refusal(fact: ErrorWording.message(for: error))
        default:
            return Refusal(fact: notSaved)
        }
    }

    // MARK: - The change

    /// Changes the password to what is typed. A second tap while one is under way does nothing, and nor does one over an
    /// answer not read yet.
    public func change() async {
        guard !isWorking, done == nil, asked == nil else { return }
        if let problem = held.problem {
            errorMessage = problem
            return
        }
        await change(to: held)
    }

    /// The person's answer to `Question` that the other change was not theirs: goes on past the changes they were asked
    /// about, and no other.
    public func changeAnyway() async {
        guard !isWorking, let asked else { return }
        passedOver.formUnion(asked.changes)
        await change(to: asked.form)
    }

    private func change(to submitted: Form) async {
        asked = nil
        forget()
        errorMessage = nil
        refusedWhileLocked = nil
        isWorking = true
        context.recordActivity()
        let session = context.session
        let dropped = drops
        let locks = await session.lockStanding.locks
        let usedQuickUnlock = (try? await session.status().quickUnlock) != nil
        do {
            try await session.changePassword(
                current: submitted.current, new: submitted.new, passingOver: passedOver)
        } catch {
            if case VaultError.locked = error { await context.foundLocked() }
            let standing = await session.lockStanding
            let isOpen = standing.isOpen
            if isOpen, standing.locks == locks, dropped == drops,
                case VaultError.passwordChangesPassedOver(let changes) = error
            {
                asked = (submitted, changes)
                isWorking = false
                context.recordActivity()
                return
            }
            let refusal = Self.refusal(error, syncs: session.isSyncConfigured)
            if isOpen { errorMessage = refusal.onTheSheet } else { refusedWhileLocked = refusal.fact }
            isWorking = false
            return
        }
        passedOver = []
        // Said at once: what follows only adds to it, and may take as long as a sync does.
        done = Done(sending: session.isSyncConfigured ? .sending : .notSynced)
        isWorking = false
        changesMade += 1
        let made = changesMade
        if usedQuickUnlock {
            // Nothing is said of a status that cannot be read.
            let status = try? await session.status()
            guard made == changesMade else { return }
            if let status { done?.quickUnlock = Self.quickUnlock(after: status.quickUnlock) }
        }
        await changed()
        if session.isSyncConfigured {
            // The other devices learn of it at their next sync; this one tells them now where it can.
            let report = try? await session.syncAll()
            guard made == changesMade else { return }
            done?.sending = report?.account.headerPublished == true ? .sent : .unconfirmed
        }
    }

    /// What to say of quick unlock, which was set up before the change, from what the session decides about it now.
    static func quickUnlock(after decision: UnlockDecision?) -> Done.QuickUnlock {
        switch decision {
        case .allowed: .stillOn
        case .requirePassword(.credentialsChanged): .waitsForPassword
        case .requirePassword, nil: .turnedOff
        }
    }

    // MARK: - What goes, and when

    /// The person has read that the password is changed.
    public func acknowledge() {
        context.recordActivity()
        done = nil
    }

    /// The sheet goes, whatever closed it: what was typed goes with it, and a refusal that was on it. An answer that
    /// nobody has read stays.
    public func close() {
        forget()
        dropQuestion()
        errorMessage = nil
    }

    /// The person opened the vault. With the password, they know which one it takes; without it, a change they have not
    /// read of is still to be told.
    public func vaultOpened(withPassword: Bool) {
        refusedWhileLocked = nil
        if withPassword { done = nil }
    }

    public func dropOnLock() {
        // Nothing was changed while the question stood; the unlock screen says why.
        if isAsking {
            refusedWhileLocked =
                Self.refusal(
                    VaultError.passwordChangesPassedOver([]), syncs: context.session.isSyncConfigured
                ).fact
        }
        forget()
        dropQuestion()
    }

    private func dropQuestion() {
        asked = nil
        passedOver = []
        drops += 1
    }

    private func forget() {
        held = Form()
        strength = nil
    }

    private static func strength(of password: String, now: Date) -> PasswordStrength? {
        password.isEmpty ? nil : PasswordStrength(StrengthEstimator(now: now).assess(password))
    }
}
