import Foundation
import SecureMemory

/// Settings for quick-unlock expiry (PRD F5.4).
public struct QuickUnlockSettings: Sendable, Hashable, Codable {
    /// The password is required again this long after it was last entered. Default 14 days.
    public var passwordInterval: TimeInterval
    /// Consecutive failed biometric attempts that disable quick unlock until the password is entered. Default 3.
    public var maximumFailedAttempts: Int

    public init(passwordInterval: TimeInterval = 14 * 24 * 60 * 60, maximumFailedAttempts: Int = 3) {
        self.passwordInterval = passwordInterval
        self.maximumFailedAttempts = maximumFailedAttempts
    }

    public static let standard = QuickUnlockSettings()
}

/// What quick unlock was enrolled against, kept in the Keychain beside the Local Unlock Key (docs/02-architecture.md
/// §6). Everything here is a policy input or ciphertext; the Local Unlock Key itself is a separate, biometry-bound item.
public struct QuickUnlockState: Sendable, Hashable, Codable {
    public var enrolledAt: Date
    public var lastPasswordUnlockAt: Date
    public var failedAttempts: Int
    /// The app version that enrolled; an update requires the password again.
    public var appVersion: String
    /// `AccountRecord.credentialGeneration` at enrolment; a password or Secret Key change requires the password again.
    public var credentialGeneration: UInt64
    /// `BiometricEnrolment.name` at enrolment.
    public var biometricDomainState: Data
    /// Key ID of the Local Unlock Key.
    public var unlockKeyID: UUID
    /// Key ID of the Account Unlock Key that `wrappedAccountUnlockKey` contains.
    public var accountUnlockKeyID: UUID
    /// AUK sealed under the Local Unlock Key (an `.accountHeader` envelope).
    public var wrappedAccountUnlockKey: Data

    public init(
        enrolledAt: Date,
        lastPasswordUnlockAt: Date,
        failedAttempts: Int,
        appVersion: String,
        credentialGeneration: UInt64,
        biometricDomainState: Data,
        unlockKeyID: UUID,
        accountUnlockKeyID: UUID,
        wrappedAccountUnlockKey: Data
    ) {
        self.enrolledAt = enrolledAt
        self.lastPasswordUnlockAt = lastPasswordUnlockAt
        self.failedAttempts = failedAttempts
        self.appVersion = appVersion
        self.credentialGeneration = credentialGeneration
        self.biometricDomainState = biometricDomainState
        self.unlockKeyID = unlockKeyID
        self.accountUnlockKeyID = accountUnlockKeyID
        self.wrappedAccountUnlockKey = wrappedAccountUnlockKey
    }

    /// The state as its Keychain item holds it; `nil` if the bytes are none. Not secret (the AUK in it is sealed under
    /// the Local Unlock Key). One copy, straight from protected storage, wiped once decoded (review §Z, Z98).
    init?(stored bytes: SecureBytes) {
        var data = Data(bytes)
        defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
        guard let state = try? JSONDecoder().decode(QuickUnlockState.self, from: data) else { return nil }
        self = state
    }

    /// The bytes `init(stored:)` reads: the same for the same state.
    func encoded() throws -> [UInt8] {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return Array(try encoder.encode(self))
    }
}

/// Why quick unlock is refused and the password is required (PRD F5.3, F5.4).
public enum QuickUnlockRefusal: Error, Sendable, Hashable {
    case notEnabled
    case biometryUnavailable
    case enrolmentChanged
    case credentialsChanged
    /// The open vault holds a key that is no longer the account's, so quick unlock cannot be turned on with it: the next
    /// unlock with the password brings the right one. Never an answer to a locked vault.
    case passwordUnlockNeeded
    case appUpdated
    /// The clock reads earlier than the last password unlock. The interval cannot be measured, so it is treated as
    /// expired rather than as zero.
    case clockMovedBackwards
    case passwordIntervalExpired
    case tooManyFailedAttempts
}

public enum UnlockDecision: Sendable, Hashable {
    case allowed
    case requirePassword(QuickUnlockRefusal)
}

/// The quick-unlock policy as a pure function (docs/02-architecture.md §10), so every expiry reason of F5.4 is a table
/// test rather than a device experiment. The AutoFill extension evaluates the same function, in its own role.
///
/// In the extension's role an enrolment that differs is not a refusal here. The domain state the app recorded cannot be
/// compared there: Apple says it "is different in different processes, so you can't compare the value from one app to
/// the value from another app" (developer.apple.com/documentation/localauthentication/lacontext/
/// evaluatedpolicydomainstate). A face or finger of a changed enrolment is still refused, by the Keychain, which no
/// longer releases to it a key stored under `biometryCurrentSet` (F5.3). On a Mac a paired companion device, such as an
/// Apple Watch, is a second way to that key, which the enrolment does not govern: there it may still release the key to
/// the extension until the app has compared (docs/02-architecture.md §10).
///
/// Passing this policy is necessary but never sufficient: the Keychain must still release the Local Unlock Key, and that
/// key must still open the wrapped AUK, which must still open the keyset.
public enum UnlockPolicy {
    public static func evaluate(
        now: Date,
        state: QuickUnlockState?,
        currentAppVersion: String,
        currentCredentialGeneration: UInt64,
        enrolment: BiometricEnrolment,
        settings: QuickUnlockSettings,
        role: SessionRole = .app
    ) -> UnlockDecision {
        guard let state else { return .requirePassword(.notEnabled) }
        guard let enrolled = enrolment.name else { return .requirePassword(.biometryUnavailable) }
        // Compared as bytes; the domain state is an opaque OS value, not a secret. A recorded one that is empty
        // equals no enrolment, since `name` is never empty.
        guard role == .autoFillExtension || enrolled == state.biometricDomainState else {
            return .requirePassword(.enrolmentChanged)
        }
        guard state.credentialGeneration == currentCredentialGeneration else {
            return .requirePassword(.credentialsChanged)
        }
        guard state.appVersion == currentAppVersion else { return .requirePassword(.appUpdated) }
        let elapsed = now.timeIntervalSince(state.lastPasswordUnlockAt)
        guard elapsed >= 0 else { return .requirePassword(.clockMovedBackwards) }
        guard elapsed < settings.passwordInterval else { return .requirePassword(.passwordIntervalExpired) }
        guard state.failedAttempts < settings.maximumFailedAttempts else {
            return .requirePassword(.tooManyFailedAttempts)
        }
        return .allowed
    }
}
