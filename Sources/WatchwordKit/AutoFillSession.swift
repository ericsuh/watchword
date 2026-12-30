import Foundation
import SecureMemory
import WatchwordAutoFill
import WatchwordCrypto
import WatchwordStore

/// Which process a session runs in (docs/02-architecture.md §10). The app and the AutoFill extension share the
/// database and the Keychain, and only the app keeps them.
public enum SessionRole: Sendable, Hashable {
    case app
    /// Answers one request and changes nothing it shares with the app but the count of failed biometric attempts: no
    /// row, no registry anchor, no key, no enrolment. A refused quick unlock is only refused; the app, which meets the
    /// same facts, destroys the key.
    case autoFillExtension
}

/// All the extension may ask of the vault besides `CredentialVault`: whether it is open, and to open and close it.
/// Its screens are given this and the provider model, never the session (docs/02-architecture.md §10).
public protocol AutoFillUnlocking: Sendable {
    func status() async throws -> VaultStatus
    func unlock(password: String) async throws
    func quickUnlock(prompt: String) async throws
    /// Locks if the auto-lock policy says `event` ends the session, and says why (F5.5).
    func handle(_ event: AutoLockEvent) async -> LockReason?
    func lock() async
}

/// What the extension is given in place of a session.
public typealias AutoFillVault = AutoFillUnlocking & CredentialVault

extension VaultSession: AutoFillUnlocking {
    /// The vault one request of the AutoFill extension is answered from: a locked session in the extension's role,
    /// behind the ports that refuse what the role should not do (docs/02-architecture.md §10). The role and the ports
    /// are put together here and nowhere else in `Sources/`, and what comes back has no member that saves settings,
    /// syncs or exports. Without sharing's state, a vault other than Personal is shared or withheld (§9.2).
    ///
    /// - Parameters:
    ///   - appVersion: The app's own version string: quick unlock is refused for any other (F5.4).
    ///   - autoLock: The app's own, for its device (`AutoLockSettings.default(for:)`).
    public static func autoFillVault(
        store: any RecordStore, keychain: any KeychainStore, biometrics: any BiometricGate,
        clock: any WallClock = SystemWallClock(), appVersion: String, autoLock: AutoLockSettings
    ) -> any AutoFillVault {
        VaultSession(
            store: ReadOnlyRecordStore(store), keychain: AutoFillKeychain(keychain), biometrics: biometrics,
            clock: clock,
            configuration: VaultConfiguration(appVersion: appVersion, autoLock: autoLock, role: .autoFillExtension),
            deviceKeys: RefusingDeviceKeyStore())
    }
}

/// A write, or a read of a key the extension has no use for, that its ports refused. Nothing was changed.
public enum AutoFillRefusal: Error, Sendable, Hashable {
    case keychainWrite
    case keychainRead
    case deviceKey
    /// The app enrolled quick unlock again while the extension was about to count an attempt under the old enrolment.
    /// No prompt was shown, and trying again reads the new one.
    case quickUnlockChanged
}

/// The Keychain as the extension's session is given it (docs/02-architecture.md §10). The session's role skips every
/// write; this refuses one it missed.
///
/// The one write let through replaces the quick-unlock state with one that differs in its count of failed attempts and
/// in nothing else, compared with the state stored at that moment: the count must rise before a prompt is shown (F5.4),
/// and a state read before the app enrolled again must not replace the new one. It never adds a state, which would turn
/// quick unlock on again after the app turned it off. The Keychain has no compare-and-swap, so what the app writes
/// between the comparison and the replacement is overwritten (§10).
public struct AutoFillKeychain: KeychainStore {
    private let base: any KeychainStore

    public init(_ base: any KeychainStore) {
        self.base = base
    }

    public func store(_ value: SecureBytes, for item: KeychainItem) async throws {
        throw AutoFillRefusal.keychainWrite
    }

    public func replace(_ value: SecureBytes, for item: KeychainItem) async throws -> Bool {
        guard case .quickUnlockState = item, let new = QuickUnlockState(stored: value) else {
            throw AutoFillRefusal.keychainWrite
        }
        guard let stored = try await base.read(item, prompt: "") else { return false }
        defer { stored.zeroise() }
        guard var current = QuickUnlockState(stored: stored) else { throw AutoFillRefusal.keychainWrite }
        current.failedAttempts = new.failedAttempts
        guard current == new else { throw AutoFillRefusal.quickUnlockChanged }
        return try await base.replace(value, for: item)
    }

    public func read(_ item: KeychainItem, prompt: String) async throws -> SecureBytes? {
        switch item {
        case .deviceSigningKey, .deviceLocalSecret: throw AutoFillRefusal.keychainRead
        case .secretKey, .quickUnlockKey, .quickUnlockState, .accountSigningKey, .deviceRegistryAnchor:
            return try await base.read(item, prompt: prompt)
        }
    }

    public func delete(_ item: KeychainItem) async throws { throw AutoFillRefusal.keychainWrite }
}

/// The extension signs nothing, so it is given no device key and can make or destroy none.
public struct RefusingDeviceKeyStore: DeviceKeyStore {
    public init() {}

    public func createDevice(accountID: UUID) async throws -> DeviceIdentity { throw AutoFillRefusal.deviceKey }

    public func create(accountID: UUID, deviceID: UUID) async throws -> DevicePublicKey {
        throw AutoFillRefusal.deviceKey
    }

    public func publicKey(accountID: UUID, deviceID: UUID) async throws -> DevicePublicKey? {
        throw AutoFillRefusal.deviceKey
    }

    public func sign(_ prepared: [UInt8], accountID: UUID, deviceID: UUID) async throws -> [UInt8] {
        throw AutoFillRefusal.deviceKey
    }

    public func delete(accountID: UUID) async throws { throw AutoFillRefusal.deviceKey }

    public func delete(accountID: UUID, deviceID: UUID) async throws { throw AutoFillRefusal.deviceKey }
}
