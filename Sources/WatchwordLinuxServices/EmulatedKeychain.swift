import SecureMemory
import WatchwordKit

/// One device, as far as the Keychain and biometrics see it (ADR 0012, D4): its passcode, whether it is locked, the
/// biometric enrolment, the person in front of it, and the items it holds. A test changes each in this one place, and
/// every handle on the device, `EmulatedKeychain` or `EmulatedBiometricGate`, answers by it. For tests only, as this
/// module is: no app can link it.
///
/// It does to the items what `SystemKeychainStore` asks of the real Keychain (docs/02-architecture.md §6): all are
/// `WhenPasscodeSetThisDeviceOnly`, and the Local Unlock Key is bound to the enrolment it was stored under
/// (`biometryCurrentSet`). `KeychainStoreContract` has what the core relies on of it. What neither Apple's
/// documentation nor the adapter shows is left out of the contract, and is either a choice of the device
/// (`InvalidatedKey`) or marked "Assumed" below, where it is done.
public final class EmulatedDevice: Sendable {
    /// What becomes of the Local Unlock Key when its enrolment changes. Apple says that the item is "invalidated"
    /// (developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset) and no more; a
    /// developer saw `errSecItemNotFound` before iOS 15 and `errSecAuthFailed` since
    /// (developer.apple.com/forums/thread/690546, which is not Apple's word). Either way nobody is given it again.
    public enum InvalidatedKey: Sendable, Hashable, CaseIterable {
        /// The item is not there any more.
        case gone
        /// The item stays until somebody deletes it, and every read fails like one of a person not recognised.
        case keptAndRefused
    }

    /// What the person does when the biometric prompt goes up.
    public enum Person: Sendable, Hashable {
        case isRecognised
        case isNotRecognised
        case cancels
    }

    private struct Held {
        var bytes: [UInt8]
        /// The domain state of the enrolment a biometry-bound item was stored under.
        var boundTo: [UInt8]?
        var isInvalidated = false
    }

    private struct State {
        var items: [KeychainItem: Held] = [:]
        var hasPasscode = true
        var isLocked = false
        var enrolment: BiometricEnrolment
        var person = Person.isRecognised
    }

    /// What `SystemKeychainStore` answers for a replacement of the Local Unlock Key.
    private static let errSecParam: Int32 = -50

    public let invalidatedKey: InvalidatedKey
    private let state: LockedValue<State>

    /// - Parameter invalidatedKey: By default the key is kept, so that a test which finds it gone has shown that
    ///   somebody deleted it. A test of what follows a changed enrolment runs over both.
    public init(
        enrolment: BiometricEnrolment = .enrolled(domainState: [0x01, 0x02, 0x03]),
        invalidatedKey: InvalidatedKey = .keptAndRefused
    ) {
        self.invalidatedKey = invalidatedKey
        state = LockedValue(State(enrolment: enrolment))
    }

    // MARK: What happens to the device

    public var enrolment: BiometricEnrolment { state.withLock { $0.enrolment } }

    /// Changes who is enrolled. Another domain state is another enrolment, and invalidates what was bound to the one
    /// before. Assumed: putting that one back revives nothing, and `.unavailable` (locked out, or turned off for the
    /// app) changes nobody's enrolment, so the items stay good and are refused meanwhile. Nothing in the core rests on
    /// the first: a key that came back would go to the very enrolment it was stored under.
    public func setEnrolment(_ enrolment: BiometricEnrolment) {
        state.withLock {
            $0.enrolment = enrolment
            guard case .enrolled(let domainState) = enrolment else { return }
            invalidate(in: &$0) { $0.boundTo != domainState }
        }
    }

    private func invalidate(in state: inout State, where isMeant: (Held) -> Bool) {
        for (item, held) in state.items where Self.needsBiometrics(item) && isMeant(held) {
            switch invalidatedKey {
            case .gone: state.items[item] = nil
            case .keptAndRefused: state.items[item]?.isInvalidated = true
            }
        }
    }

    public func setLocked(_ isLocked: Bool) {
        state.withLock { $0.isLocked = isLocked }
    }

    /// Turns the passcode off or on again. Off, every item goes and nothing can be stored: `WhenPasscodeSet` is a class
    /// a device without a passcode does not have
    /// (developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly).
    public func setPasscode(_ isSet: Bool) {
        state.withLock {
            $0.hasPasscode = isSet
            if !isSet { $0.items = [:] }
        }
    }

    public func setPerson(_ person: Person) {
        state.withLock { $0.person = person }
    }

    /// Another device a backup of this one is restored onto. No item goes with it: every kind is `ThisDeviceOnly`.
    public func restoredElsewhere() -> EmulatedDevice {
        EmulatedDevice(enrolment: enrolment, invalidatedKey: invalidatedKey)
    }

    // MARK: Around the Keychain, for a test's controls

    /// Every item held, byte for byte, whatever state the device is in.
    public var contents: [KeychainItem: [UInt8]] { state.withLock { $0.items.mapValues(\.bytes) } }

    /// Puts bytes under `item` as if it had been stored now, past every refusal.
    public func plant(_ bytes: [UInt8], for item: KeychainItem) {
        state.withLock { $0.items[item] = Self.held(bytes, for: item, in: $0) }
    }

    /// Invalidates every Local Unlock Key, with an enrolment that reads as it did.
    public func invalidateUnlockKeys() {
        state.withLock { invalidate(in: &$0) { _ in true } }
    }

    // MARK: The Keychain

    /// The Local Unlock Key that was there is gone whatever comes of this, as `SystemKeychainStore` deletes it before
    /// it adds one. Assumed: a locked device refuses a write as it does a read, the Local Unlock Key cannot be stored
    /// where no biometrics are available, and the errors of that and of a store without a passcode.
    fileprivate func store(_ bytes: [UInt8], for item: KeychainItem) throws {
        try state.withLock {
            if Self.needsBiometrics(item) { $0.items[item] = nil }
            guard $0.hasPasscode else { throw KeychainError.unexpectedStatus(-1) }
            guard !$0.isLocked else { throw KeychainError.interactionNotAllowed }
            let held = Self.held(bytes, for: item, in: $0)
            if Self.needsBiometrics(item), held.boundTo == nil { throw KeychainError.biometryUnavailable }
            $0.items[item] = held
        }
    }

    /// Assumed: on a locked device an item that is there is refused, and one that is not is still answered for.
    fileprivate func replace(_ bytes: [UInt8], for item: KeychainItem) throws -> Bool {
        guard !Self.needsBiometrics(item) else { throw KeychainError.unexpectedStatus(Self.errSecParam) }
        return try state.withLock {
            guard $0.items[item] != nil else { return false }
            guard !$0.isLocked else { throw KeychainError.interactionNotAllowed }
            $0.items[item]?.bytes = bytes
            return true
        }
    }

    /// Assumed: an item that is not there is `nil` on a locked device too; while biometrics are unavailable the answer
    /// is `biometryUnavailable`, before anything about the key; and an invalidated key is refused whatever the person
    /// does.
    ///
    /// - Parameter person: What the person does if a prompt goes up; by default what `setPerson` said.
    fileprivate func read(_ item: KeychainItem, person: Person?) throws -> [UInt8]? {
        try state.withLock {
            guard let held = $0.items[item] else { return nil }
            guard !$0.isLocked else { throw KeychainError.interactionNotAllowed }
            guard Self.needsBiometrics(item) else { return held.bytes }
            guard case .enrolled = $0.enrolment else { throw KeychainError.biometryUnavailable }
            guard !held.isInvalidated else { throw KeychainError.authenticationFailed }
            switch person ?? $0.person {
            case .isRecognised: return held.bytes
            case .isNotRecognised: throw KeychainError.authenticationFailed
            case .cancels: throw KeychainError.userCancelled
            }
        }
    }

    /// Assumed: a delete succeeds on a locked device, though a write does not.
    fileprivate func delete(_ item: KeychainItem) {
        state.withLock { $0.items[item] = nil }
    }

    private static func needsBiometrics(_ item: KeychainItem) -> Bool {
        if case .quickUnlockKey = item { return true }
        return false
    }

    private static func held(_ bytes: [UInt8], for item: KeychainItem, in state: State) -> Held {
        guard needsBiometrics(item), case .enrolled(let domainState) = state.enrolment else {
            return Held(bytes: bytes, boundTo: nil)
        }
        return Held(bytes: bytes, boundTo: domainState)
    }
}

/// The Keychain of an `EmulatedDevice`, as one process has it. Two on one device are the app and the extension.
public struct EmulatedKeychain: KeychainStore {
    public let device: EmulatedDevice

    public init(on device: EmulatedDevice) {
        self.device = device
    }

    public func store(_ value: SecureBytes, for item: KeychainItem) throws {
        try device.store(value.unprotectedCopy(), for: item)
    }

    public func replace(_ value: SecureBytes, for item: KeychainItem) throws -> Bool {
        try device.replace(value.unprotectedCopy(), for: item)
    }

    public func read(_ item: KeychainItem, prompt: String) throws -> SecureBytes? {
        try read(item, person: nil)
    }

    /// A read at whose prompt, if one goes up, the person does this and not what the device was told of them.
    public func read(_ item: KeychainItem, person: EmulatedDevice.Person?) throws -> SecureBytes? {
        try device.read(item, person: person).map { SecureBytes(copying: $0) }
    }

    public func delete(_ item: KeychainItem) {
        device.delete(item)
    }
}

/// The biometric gate of an `EmulatedDevice`.
public struct EmulatedBiometricGate: BiometricGate {
    public let device: EmulatedDevice

    public init(on device: EmulatedDevice) {
        self.device = device
    }

    public func enrolment() -> BiometricEnrolment {
        device.enrolment
    }
}
