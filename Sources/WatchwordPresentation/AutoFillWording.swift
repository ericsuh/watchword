import WatchwordAutoFill
import WatchwordCrypto
import WatchwordKit
import WatchwordMatching
import WatchwordStore

/// What the AutoFill extension says (docs/02-architecture.md §9.3). The app's sentences (`ErrorWording`) name screens
/// the extension does not have, and offer the new password after a change elsewhere, which it refuses too.
///
/// No sentence after a refusal says how to fill anyway (F11.4, F11.7).
enum AutoFillWording {
    static let biometricPrompt = "Unlock Watchword to fill a password"
    static let lockedWhileListing = "Watchword locked after a while without an answer."

    // MARK: Unlocking

    /// The sentence on the unlock screen after an unlock that failed and can be tried again, empty when there is nothing
    /// to say, or `nil` when only the app can put it right.
    static func retry(after error: any Error, byBiometrics: Bool) -> String? {
        switch error {
        case CryptoError.authenticationFailed:
            return byBiometrics
                ? "Biometrics did not unlock Watchword. Enter your account password." : "Incorrect password."
        case KeychainError.userCancelled, is CancellationError:
            return ""
        case VaultError.biometricAuthenticationFailed:
            return "Not recognised. Try again or enter your account password."
        case AutoFillRefusal.quickUnlockChanged:
            return "Quick unlock was just set up again in Watchword. Try again or enter your account password."
        case VaultError.quickUnlockRefused(let reason):
            switch reason {
            case .enrolmentChanged:
                return "Biometric settings changed. Enter your account password here, and turn quick unlock on again "
                    + "in Watchword."
            case .appUpdated:
                return "Watchword was updated. Enter your account password."
            case .biometryUnavailable:
                return "Biometric unlock is not available now. Enter your account password."
            case .tooManyFailedAttempts:
                return "Too many biometric attempts did not unlock Watchword. Enter your account password."
            case .notEnabled, .credentialsChanged, .passwordUnlockNeeded, .clockMovedBackwards,
                .passwordIntervalExpired:
                return "Enter your account password."
            }
        default:
            // A Keychain that failed the prompt for a reason of its own leaves the password to try.
            return byBiometrics && error is KeychainError
                ? "Biometric unlock did not work. Enter your account password." : nil
        }
    }

    static let openFirst = AutoFillMessage(
        title: "Open Watchword first",
        text: "Watchword on this device has no vault it can read here yet. Open Watchword, then try again.",
        closing: .userCanceled)

    /// After an update the database keeps its old form until the app, which alone writes it, has opened it.
    static let openOnce = AutoFillMessage(
        title: "Open Watchword first",
        text: "Watchword was updated. Open Watchword once to bring your vault up to date, then try again.",
        closing: .userCanceled)

    /// There is no vault to open, or none this version can read. Version 0 is a database the app has only begun.
    static func noVault(_ error: any Error) -> AutoFillMessage {
        guard case RecordStoreError.unsupportedSchemaVersion(let version) = error, version != 0 else {
            return openFirst
        }
        return openOnce
    }

    static func openWatchword(_ error: any Error) -> AutoFillMessage {
        if case RecordStoreError.unsupportedSchemaVersion = error { return noVault(error) }
        let text: String
        switch error {
        case VaultError.passwordChangedOnAnotherDevice:
            text = "Your account password was changed on another device. Open Watchword and unlock it there first."
        case VaultError.secretKeyMissing:
            text = "This device does not have your Secret Key. Open Watchword to enter it."
        default:
            text = "Something needs your attention in Watchword before it can fill passwords. Nothing was filled."
        }
        return AutoFillMessage(title: "Open Watchword to continue", text: text, closing: .userCanceled)
    }

    // MARK: Refusals

    static func nothingSaved(for hosts: [String], unreadable: Int) -> AutoFillMessage {
        AutoFillMessage(
            title: "Nothing to fill",
            text: "Watchword has no login to fill for \(hosts.first.map(HostText.ascii) ?? "this site"). Archived "
                + "logins, and those you left out of AutoFill, are only in Watchword."
                + (unreadable > 0 ? " Some of what is saved could not be read, so a login may be missing." : ""),
            closing: .userCanceled)
    }

    /// Why there is no list.
    static func noList(_ refusal: ProviderRefusal) -> AutoFillMessage {
        AutoFillMessage(title: "Nothing was filled", text: text(refusal), closing: .userCanceled)
    }

    /// Why a tapped suggestion was not filled.
    static func suggestion(_ refusal: ProviderRefusal) -> AutoFillMessage {
        switch refusal {
        case .unknownRecord, .duplicateRecord, .itemNotInUse:
            return AutoFillMessage(
                title: "Nothing was filled", text: text(refusal), closing: .credentialIdentityNotFound)
        default:
            return AutoFillMessage(title: "Nothing was filled", text: text(refusal), closing: .failed)
        }
    }

    /// A suggestion that is out of date, or that another account now shares the site with. The system does not say which
    /// page a suggestion was tapped on, so there is no list to offer here (F6.6, F11.5).
    static let suggestionNeedsPage = AutoFillMessage(
        title: "Choose from the list instead",
        text: "This suggestion is out of date, or another of your logins is for part of the same site. Suggestions do "
            + "not say which page you are on. Open the list of passwords from the keyboard or the password field, and "
            + "choose Watchword there.",
        closing: .userCanceled)

    static func text(_ refusal: ProviderRefusal) -> String {
        switch refusal {
        case .noServiceIdentifier:
            return "This app or page did not say what it is, so Watchword cannot tell which login is meant for it."
        case .gate(.insecurePage(let host)):
            return "This page of \(HostText.ascii(host.value)) was not loaded over a secure connection (https). Others "
                + "on the network could read a password filled here."
        case .invalidRequest("serviceIdentifiers"):
            return "This app names more sites than Watchword checks at once, so it cannot tell which login is meant "
                + "for it. Open Watchword to find yours."
        case .gate(.unusableIdentifier):
            return "The address of this page could not be read, so Watchword cannot tell which login is meant for it."
        case .gate(.noMatchingItem), .gate(.itemNotScopedToHost), .gate(.resemblesSavedSite):
            return "That login is not for this site."
        case .unknownRecord, .duplicateRecord, .itemNotInUse:
            return "That login is no longer available."
        case .nothingToRelease:
            return "That login has no password."
        default:
            return "Watchword could not read that login. Open Watchword to check it."
        }
    }

    // MARK: Look-alikes

    static func lookAlike(_ warning: LookAlikeWarning) -> AutoFillLookAlikeScreen {
        let host = HostText.ascii(warning.host)
        let resembles = Array(Set(warning.impersonating.map(HostText.ascii))).sorted().prefix(3)
        return AutoFillLookAlikeScreen(
            host: host, resembles: Array(resembles),
            explanation: resembles.isEmpty
                ? "This address uses characters from other alphabets, so what you see may not be where it goes."
                : reason(warning.signals, host: host))
    }

    /// The strongest reason a host is taken for an imitation: one sentence, whatever the order of the set.
    private static func reason(_ signals: Set<PhishingSignal>, host: String) -> String {
        var isNearMiss = false
        var isOutOfPosition = false
        for signal in signals {
            switch signal {
            case .confusableWithSavedScope:
                return "Some of its characters only look like those of the address you saved."
            case .nearMiss: isNearMiss = true
            case .savedNameOutOfPosition: isOutOfPosition = true
            case .mixedScript, .punycode: break
            }
        }
        if isNearMiss { return "It is spelled almost like the address you saved." }
        if isOutOfPosition {
            let site = HostText.registrableDomain(of: host)
            return "It has the name of the site you saved in it, but the site is \(site)."
        }
        return "It is a different address."
    }
}
