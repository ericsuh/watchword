import Foundation
import Observation
import WatchwordCrypto
import WatchwordKit
import WatchwordModel

/// The unlock screen: the account password and, on a device whose Keychain has no Secret Key, the key from the
/// Emergency Kit (PRD F5.1, F5.2; docs/02-architecture.md §10). Keychain items never leave a device and go when its
/// passcode is turned off (ADR 0004), so a device restored from a backup holds the vault and not the key.
///
/// The rules: such a device can always be opened from here with the password and the kit; what is typed is dropped once
/// the vault is open, at every lock, when the screen goes, when the device's screen locks or the system sleeps, and
/// once the idle timeout has passed since it was last typed or tried; and the screen says no more about a refusal than
/// the session did. The session cannot tell a wrong password from a wrong Secret Key, so neither does this.
///
/// Leaving the app drops nothing by itself: a person leaves it to fetch the setup code. Leaving it while an unlock runs
/// locks the session (`VaultSession.handle`), and that lock drops it.
@MainActor
@Observable
public final class UnlockModel: LockSensitive {
    public var password = "" { didSet { lastTyped = now() } }
    /// The Secret Key as the kit prints it, or the kit's setup code.
    public var secretKey = "" { didSet { lastTyped = now() } }
    /// The last unlock found no Secret Key on this device, so the screen asks for it. Known only once a password is
    /// tried: the session answers before it derives anything, and the password is kept for the next try.
    public private(set) var needsSecretKey = false
    public private(set) var isWorking = false
    public private(set) var errorMessage: String?

    private let context: ScreenContext
    private let privacy: ScreenPrivacy
    private let now: @MainActor () -> Date
    @ObservationIgnored private var lastTyped: Date
    private var revealed = RevealedSecrets<RevealedField>()
    private enum RevealedField { case secretKey }

    /// Beside the Secret Key's field: why it is asked for.
    public static let secretKeyReason =
        "This device does not have your Secret Key. That happens after it is restored from a backup, or after its "
        + "passcode is turned off."
    /// Under it: what to type, and what comes after.
    public static let secretKeyInstructions =
        "Type the Secret Key from your Emergency Kit, or paste the kit's setup code. It is saved on this device once "
        + "it opens your vault. If you copied the code to paste it, copy something else afterwards: Watchword does not "
        + "clear it from the clipboard. Biometric unlock stays off until you turn it on again in Settings."
    static let secretKeyWanted = "Enter the Secret Key from your Emergency Kit, then unlock again."
    static let notTogether =
        "That password and Secret Key do not open this vault together. Check both. If this device was restored from a "
        + "backup, use the account password you had when the backup was made."
    static let notSaved =
        "Your password and Secret Key are right, but this device could not save the Secret Key, so Watchword stayed "
        + "locked. Watchword needs a passcode set on this device. Check that it has one, then try again."

    public init(
        context: ScreenContext, privacy: ScreenPrivacy, now: @escaping @MainActor () -> Date = { Date() }
    ) {
        self.context = context
        self.privacy = privacy
        self.now = now
        lastTyped = now()
        context.locks?.register(self)
    }

    /// The last unlock was refused because the account password was changed on another device (PRD F10.1): the screen
    /// offers the way out for a person who did not make that change (docs/02-architecture.md §7.8), with the Secret Key
    /// they typed where this device has none.
    public private(set) var offersThisDevicesPassword = false

    public var canUnlock: Bool { !password.isEmpty && !isWorking }

    /// Unlocks with what is typed. `true` once that has opened the vault; otherwise `errorMessage` says why not, and
    /// the screen has what the next try needs. With `ignoringPasswordChange`, the password this device still has opens
    /// it, for the person who did not change it elsewhere (§7.8).
    ///
    /// Throws `VaultError.alreadyUnlocked` where the vault was open: the session may not have looked at what was typed,
    /// so it is dropped and is no answer (`AppScreenModel.open`). Throws `VaultStillOpening` while an unlock is under
    /// way, which may never end if the store or the Keychain does not answer it; and nothing else.
    public func unlock(ignoringPasswordChange: Bool = false) async throws -> Bool {
        guard !password.isEmpty else { return false }
        guard !isWorking else { throw VaultStillOpening() }
        isWorking = true
        defer { isWorking = false }
        errorMessage = nil
        context.recordActivity()
        lastTyped = now()
        // A pasted key can end in a line break. An empty field is no key: this device's own is used if it has one.
        let key = needsSecretKey ? EnteredText.trimmedOfAnySpace(secretKey) : ""
        do {
            if key.isEmpty {
                try await context.session.unlock(password: password, ignoringPasswordChange: ignoringPasswordChange)
            } else {
                try await context.session.unlock(
                    password: password, secretKey: key, ignoringPasswordChange: ignoringPasswordChange)
            }
            forget()
            needsSecretKey = false
            offersThisDevicesPassword = false
            return true
        } catch VaultError.alreadyUnlocked {
            forget()
            throw VaultError.alreadyUnlocked
        } catch {
            refused(error, withKey: !key.isEmpty)
            return false
        }
    }

    /// Whether the typed Secret Key is on screen: off until the person asks, and again after every concealment
    /// (`ScreenPrivacy`), as for a revealed password (PRD F5.7).
    public var showsSecretKey: Bool { revealed.isRevealed(.secretKey, under: privacy) }
    /// The typed Secret Key while it may be read, for a text beside the field: the key is thirty characters off a piece
    /// of paper. Never for a field of its own: a person's own keyboard may type into any but a secure one, and it is
    /// software somebody else wrote (docs/02-architecture.md §10).
    public var shownSecretKey: String? { showsSecretKey && !secretKey.isEmpty ? secretKey : nil }
    /// Whether it may be shown at all now: not while the screen is captured.
    public var mayShowSecretKey: Bool { privacy.mayReveal }

    public func toggleSecretKey() {
        revealed.toggle(.secretKey, under: privacy)
    }

    /// What the app hears of time and of the device, whether or not the vault is open: typed text does not wait in a
    /// locked app for whoever picks the device up. The session's own rule decides (`AutoLockPolicy`, with the
    /// account's idle timeout), except that sleep and a locking screen always count, and that leaving the app never
    /// does by itself.
    public func handle(_ event: AutoLockEvent) {
        let settings = AutoLockSettings(
            idleTimeout: context.session.autoLockSettings.idleTimeout, backgroundGracePeriod: .infinity,
            lockOnSleep: true)
        let reason = AutoLockPolicy.decide(
            event: event, now: now(), lastActivity: lastTyped, backgroundedAt: nil, settings: settings)
        if reason != nil { forget() }
    }

    /// The screen goes: what was typed goes with it.
    public func close() {
        forget()
    }

    /// Every lock, one that overtakes an unlock included.
    public func dropOnLock() {
        forget()
    }

    private func forget() {
        password = ""
        secretKey = ""
        revealed.hideAll()
    }

    private func refused(_ error: any Error, withKey: Bool) {
        switch error {
        case VaultError.secretKeyMissing,
            is SecretKeyError where !withKey:
            // Missing, or not a key at all. The password was not tried, so it stays.
            needsSecretKey = true
            errorMessage = Self.secretKeyWanted
        case is SecretKeyError, VaultError.secretKeyForAnotherAccount:
            errorMessage = ErrorWording.message(for: error)
        case CryptoError.authenticationFailed where withKey:
            password = ""
            errorMessage = Self.notTogether
        case is KeychainError where withKey:
            // What the Keychain can fail such an unlock with is a save, made once the two have opened the vault.
            password = ""
            errorMessage = Self.notSaved
        case VaultError.locked, VaultError.lockedDuringUnlock:
            forget()
            // The key is saved before the session looks for a lock, so this device may have it by now. The next try
            // finds out.
            if withKey { needsSecretKey = false }
            errorMessage = ErrorWording.message(for: error)
        default:
            if case VaultError.passwordChangedOnAnotherDevice = error { offersThisDevicesPassword = true }
            password = ""
            errorMessage = ErrorWording.message(for: error)
        }
    }
}
