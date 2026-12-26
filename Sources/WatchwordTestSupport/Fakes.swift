import Foundation
import SecureMemory
import WatchwordCrypto
import WatchwordKit

/// A wall clock tests move by hand, so time-based policy (F5.4 expiry, F5.5 auto-lock, F1.5 retention) is tested
/// without sleeping (CLAUDE.md, "Tests").
public actor FakeClock: WallClock {
    private var current: Date

    public init(_ start: Date = Date(timeIntervalSince1970: 1_800_000_000)) {
        current = start
    }

    public func now() -> Date {
        current
    }

    public func advance(by interval: TimeInterval) {
        current = current.addingTimeInterval(interval)
    }

    public func set(_ date: Date) {
        current = date
    }
}

/// A biometric gate whose enrolment the test controls (docs/04-test-plan.md §2).
public actor FakeBiometricGate: BiometricGate {
    private var state: BiometricEnrolment
    private var enrolmentHook: (@Sendable () async -> Void)?

    public init(_ state: BiometricEnrolment = .enrolled(domainState: [0x01, 0x02, 0x03])) {
        self.state = state
    }

    public func enrolment() async -> BiometricEnrolment {
        if let enrolmentHook {
            self.enrolmentHook = nil
            await enrolmentHook()
        }
        return state
    }

    /// Runs `hook` once, inside the next question and before its answer: what the other process did meanwhile.
    public func onNextEnrolment(_ hook: @escaping @Sendable () async -> Void) {
        enrolmentHook = hook
    }

    public func set(_ state: BiometricEnrolment) {
        self.state = state
    }
}

/// A Keychain that simulates what the real one does to the quick-unlock item (docs/04-test-plan.md §2): scripted
/// biometric outcomes, invalidation on enrolment change, and a way to make it release the wrong bytes.
public actor FakeKeychain: KeychainStore {
    /// What the next biometric prompt (a read of `.quickUnlockKey`) does.
    public enum BiometricOutcome: Sendable {
        case succeed
        case fail
        case cancel
        /// The OS released something, but not the stored key: models a Keychain that has been tampered with or a
        /// buggy adapter. Unlock must still fail.
        case releaseBytes([UInt8])
        /// The item is gone, as after `biometryCurrentSet` invalidation.
        case invalidated
        /// The prompt never ends: the app is killed while it is up. The read returns nothing to its caller, ever;
        /// it ends only when the task that made it is cancelled.
        case neverReturns
    }

    /// One call that changes the Keychain, made or not.
    public enum Change: Sendable, Hashable {
        case store(KeychainItem)
        case replace(KeychainItem)
        case delete(KeychainItem)
    }

    private var items: [KeychainItem: [UInt8]] = [:]
    /// Every `store`, `replace` and `delete` since `forgetChanges()`, in order: what a session that may change nothing is
    /// checked against, since storing equal bytes again leaves no other trace.
    public private(set) var changes: [Change] = []
    private var outcomes: [BiometricOutcome] = []
    public private(set) var biometricPrompts = 0
    public private(set) var prompts: [String] = []
    private var readHook: (@Sendable (KeychainItem) async -> Void)?
    private var releaseHook: (@Sendable () async -> Void)?
    private var storeHook: (@Sendable (KeychainItem) async -> Void)?
    private var refusedWhileLocked: Set<KeychainItem> = []
    private var refusedStores: Set<KeychainItem> = []
    private var hasNoPasscode = false
    private var heldPrompts: [AsyncStream<Void>.Continuation] = []
    private var heldWaiters: [CheckedContinuation<Void, Never>] = []
    /// Prompts that went up and never ended (`BiometricOutcome.neverReturns`), counted from the start.
    public var promptsHeld: Int { heldPrompts.count }

    public init() {}

    public func store(_ value: SecureBytes, for item: KeychainItem) async throws {
        if let storeHook { await storeHook(item) }
        if hasNoPasscode || refusedStores.contains(item) { throw KeychainError.unexpectedStatus(-1) }
        changes.append(.store(item))
        items[item] = value.unprotectedCopy()
    }

    public func replace(_ value: SecureBytes, for item: KeychainItem) async throws -> Bool {
        if let storeHook { await storeHook(item) }
        if refusedStores.contains(item) { throw KeychainError.unexpectedStatus(-1) }
        changes.append(.replace(item))
        guard items[item] != nil else { return false }
        items[item] = value.unprotectedCopy()
        return true
    }

    public func read(_ item: KeychainItem, prompt: String) async throws -> SecureBytes? {
        if let readHook { await readHook(item) }
        if refusedWhileLocked.contains(item) { throw KeychainError.interactionNotAllowed }
        guard case .quickUnlockKey = item else {
            return items[item].map { SecureBytes(copying: $0) }
        }
        biometricPrompts += 1
        prompts.append(prompt)
        let outcome = outcomes.isEmpty ? .succeed : outcomes.removeFirst()
        switch outcome {
        case .succeed:
            let released = items[item].map { SecureBytes(copying: $0) }
            if let releaseHook {
                self.releaseHook = nil
                await releaseHook()
            }
            return released
        case .fail: throw KeychainError.authenticationFailed
        case .cancel: throw KeychainError.userCancelled
        case .releaseBytes(let bytes): return SecureBytes(copying: bytes)
        case .invalidated:
            items[item] = nil
            return nil
        case .neverReturns:
            let (stream, continuation) = AsyncStream<Void>.makeStream()
            heldPrompts.append(continuation)
            for waiter in heldWaiters { waiter.resume() }
            heldWaiters = []
            for await _ in stream {}
            throw CancellationError()
        }
    }

    public func delete(_ item: KeychainItem) {
        changes.append(.delete(item))
        items[item] = nil
    }

    // MARK: Scripting

    public func script(_ outcomes: BiometricOutcome...) {
        self.outcomes.append(contentsOf: outcomes)
    }

    /// Runs `hook` at the start of every read, before the item is looked up: where a test lands a `lock()`, or a
    /// write to the store, in the middle of an operation that is waiting on the Keychain. `nil` removes it.
    public func onRead(_ hook: (@Sendable (KeychainItem) async -> Void)?) {
        readHook = hook
    }

    /// Runs `hook` once, after the next successful prompt has released the key and before its caller has it: what the
    /// other process did while the prompt was up.
    public func onNextRelease(_ hook: @escaping @Sendable () async -> Void) {
        releaseHook = hook
    }

    public func forgetChanges() {
        changes = []
    }

    /// Every item held, byte for byte.
    public var snapshot: [KeychainItem: [UInt8]] { items }

    /// Makes every read of `items` throw `KeychainError.interactionNotAllowed`, as the real Keychain does whenever the
    /// device is locked for an item of a `WhenUnlocked` or `WhenPasscodeSet` accessibility class: the registry anchor
    /// and the account signing key's copy are `WhenPasscodeSetThisDeviceOnly` (`SystemKeychainStore`), so a background
    /// sync meets this every night the device is locked, not only before the first unlock after boot, which is the
    /// `AfterFirstUnlock` classes' (merge gate r1 on PR #25, finding 5). An empty set reads them again, as unlocking
    /// the device does. Stores are unaffected.
    public func refuseWhileLocked(_ items: Set<KeychainItem>) {
        refusedWhileLocked = items
    }

    /// Makes every store and replace of `items` throw, until told otherwise. The status is this fake's own.
    public func refuseStores(of items: Set<KeychainItem>) {
        refusedStores = items
    }

    /// Turns the device's passcode off or on again. Off, every item goes and nothing can be stored: the items are
    /// `WhenPasscodeSetThisDeviceOnly`, a class a device without a passcode does not have
    /// (developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly). The status is
    /// this fake's own; nothing may depend on which it is.
    public func setPasscode(_ isSet: Bool) {
        hasNoPasscode = !isSet
        if !isSet { items = [:] }
    }

    /// As `onRead`, at the start of every `store` and `replace`, before the item is written or looked for.
    public func onStore(_ hook: (@Sendable (KeychainItem) async -> Void)?) {
        storeHook = hook
    }

    /// Returns once `count` prompts have gone up that will never end.
    public func waitUntilPromptsHeld(_ count: Int) async {
        while heldPrompts.count < count {
            await withCheckedContinuation { heldWaiters.append($0) }
        }
    }

    /// Drops every biometry-bound item, as the OS does when the enrolled set changes.
    public func invalidateBiometricItems() {
        for key in items.keys {
            if case .quickUnlockKey = key { items[key] = nil }
        }
    }

    public func contains(_ item: KeychainItem) -> Bool {
        items[item] != nil
    }

    public func raw(_ item: KeychainItem) -> [UInt8]? {
        items[item]
    }

    public func overwrite(_ item: KeychainItem, with bytes: [UInt8]) {
        items[item] = bytes
    }

    public var isEmpty: Bool {
        items.isEmpty
    }
}

/// A `DeviceKeyStore` in memory: a software Ed25519 key per account, as `KeychainDeviceKeyStore` keeps, with handles
/// for what a test needs to do to it (docs/02-architecture.md §7.8).
public actor FakeDeviceKeyStore: DeviceKeyStore {
    private var held: [UUID: (deviceID: UUID, key: SoftwareDeviceKey)] = [:]
    private var generator: SeededGenerator
    public private(set) var signatures = 0
    /// How many keys have been made, by either `create`: with `isEmpty` and `publicKey`, whether a failure left one
    /// behind (review of round 11, Z189).
    public private(set) var created = 0

    public init(seed: UInt64 = 1) {
        generator = SeededGenerator(seed: seed)
    }

    public func createDevice(accountID: UUID) throws -> DeviceIdentity {
        let key = SoftwareDeviceKey.generate(using: &generator)
        let publicKey = try key.publicKey()
        let deviceID = DeviceIdentifier.derive(accountID: accountID, key: publicKey)
        held[accountID] = (deviceID, key)
        created += 1
        return DeviceIdentity(id: deviceID, key: publicKey)
    }

    public func create(accountID: UUID, deviceID: UUID) throws -> DevicePublicKey {
        let key = SoftwareDeviceKey.generate(using: &generator)
        held[accountID] = (deviceID, key)
        created += 1
        return try key.publicKey()
    }

    public func publicKey(accountID: UUID, deviceID: UUID) async throws -> DevicePublicKey? {
        if let hook = lookupHook, hook.deviceID == deviceID {
            lookupHook = nil
            await hook.run()
        }
        guard let entry = held[accountID], entry.deviceID == deviceID else { return nil }
        return try entry.key.publicKey()
    }

    private var lookupHook: (deviceID: UUID, run: @Sendable () async -> Void)?

    /// Runs `hook` inside the next lookup of `deviceID`'s key, before it answers: what a caller that read the account
    /// and then asks for its key meets when something else runs while it waits (review of round 13, L-b).
    public func onNextLookup(of deviceID: UUID, _ hook: @escaping @Sendable () async -> Void) {
        lookupHook = (deviceID, hook)
    }

    public func sign(_ prepared: [UInt8], accountID: UUID, deviceID: UUID) throws -> [UInt8] {
        guard let entry = held[accountID], entry.deviceID == deviceID else { throw DeviceKeyError.keyMissing }
        signatures += 1
        return try entry.key.sign(prepared: prepared)
    }

    public func delete(accountID: UUID) {
        held[accountID] = nil
    }

    public func delete(accountID: UUID, deviceID: UUID) {
        if held[accountID]?.deviceID == deviceID { held[accountID] = nil }
    }

    // MARK: - Test seams

    /// Loses the key, as a store restored onto other hardware does (Keychain items never leave a device).
    public func forget(accountID: UUID) {
        held[accountID] = nil
    }

    /// The key itself: what someone who extracted it from the device holds.
    public func extracted(accountID: UUID) -> SoftwareDeviceKey? {
        held[accountID]?.key
    }

    public func isEmpty() -> Bool {
        held.isEmpty
    }
}
