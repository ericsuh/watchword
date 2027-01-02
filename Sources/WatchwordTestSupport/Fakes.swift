import Foundation
import SecureMemory
import WatchwordCrypto
import WatchwordKit
import WatchwordLinuxServices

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

/// A test's controls over the biometric gate of a `FakeKeychain`'s device (docs/04-test-plan.md §2).
public actor FakeBiometricGate: BiometricGate {
    /// The device this is the gate of.
    public nonisolated var device: EmulatedDevice { gate.device }
    private nonisolated let gate: EmulatedBiometricGate
    private nonisolated let seenAs: BiometricEnrolment?
    private var enrolmentHook: (@Sendable () async -> Void)?

    /// - Parameter seenAs: What this gate answers whatever the device's enrolment is: the domain state of another
    ///   process, where the same enrolment has another (docs/02-architecture.md §10).
    public init(on keychain: FakeKeychain, seenAs: BiometricEnrolment? = nil) {
        gate = EmulatedBiometricGate(on: keychain.device)
        self.seenAs = seenAs
    }

    public func enrolment() async -> BiometricEnrolment {
        if let enrolmentHook {
            self.enrolmentHook = nil
            await enrolmentHook()
        }
        return seenAs ?? gate.enrolment()
    }

    /// Runs `hook` once, inside the next question and before its answer: what the other process did meanwhile.
    public func onNextEnrolment(_ hook: @escaping @Sendable () async -> Void) {
        enrolmentHook = hook
    }

    /// Changes the device's enrolment, and with it what its Keychain holds (`EmulatedDevice.setEnrolment`).
    public func set(_ enrolment: BiometricEnrolment) {
        device.setEnrolment(enrolment)
    }
}

/// A test's controls over the Keychain of an `EmulatedDevice` (docs/04-test-plan.md §2): what it did, steps landed in
/// the middle of a call, and failures no device state gives. It keeps no item and decides nothing of its own: what the
/// Keychain does is the emulation's.
public actor FakeKeychain: KeychainStore {
    /// What the next biometric prompt (a read of `.quickUnlockKey`) does.
    public enum BiometricOutcome: Sendable {
        case succeed
        case fail
        case cancel
        /// The OS released something, but not the stored key: models a Keychain that has been tampered with or a
        /// buggy adapter. Unlock must still fail.
        case releaseBytes([UInt8])
        /// The OS has invalidated the item, unseen by the policy's inputs (`EmulatedDevice.InvalidatedKey`).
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

    /// The device this is the Keychain of.
    public nonisolated let device: EmulatedDevice
    private nonisolated let keychain: EmulatedKeychain
    /// Every `store`, `replace` and `delete` since `forgetChanges()`, in order: what a session that may change nothing is
    /// checked against, since storing equal bytes again leaves no other trace. What the device took away by itself is
    /// not among them.
    public private(set) var changes: [Change] = []
    private var outcomes: [BiometricOutcome] = []
    public private(set) var biometricPrompts = 0
    public private(set) var prompts: [String] = []
    private var readHook: (@Sendable (KeychainItem) async -> Void)?
    private var releaseHook: (@Sendable () async -> Void)?
    private var storeHook: (@Sendable (KeychainItem) async -> Void)?
    private var deleteHook: (@Sendable (KeychainItem) async -> Void)?
    private var refusedWhileLocked: Set<KeychainItem> = []
    private var refusedStores: Set<KeychainItem> = []
    private var heldPrompts: [AsyncStream<Void>.Continuation] = []
    private var heldWaiters: [CheckedContinuation<Void, Never>] = []
    /// Prompts that went up and never ended (`BiometricOutcome.neverReturns`), counted from the start.
    public var promptsHeld: Int { heldPrompts.count }

    public init(on device: EmulatedDevice = EmulatedDevice()) {
        self.device = device
        keychain = EmulatedKeychain(on: device)
    }

    public func store(_ value: SecureBytes, for item: KeychainItem) async throws {
        if let storeHook { await storeHook(item) }
        if refusedStores.contains(item) {
            // What was there is gone all the same, as where the device refuses (`EmulatedDevice`).
            if case .quickUnlockKey = item { keychain.delete(item) }
            throw KeychainError.unexpectedStatus(-1)
        }
        try keychain.store(value, for: item)
        changes.append(.store(item))
    }

    public func replace(_ value: SecureBytes, for item: KeychainItem) async throws -> Bool {
        if let storeHook { await storeHook(item) }
        if refusedStores.contains(item) { throw KeychainError.unexpectedStatus(-1) }
        changes.append(.replace(item))
        return try keychain.replace(value, for: item)
    }

    public func read(_ item: KeychainItem, prompt: String) async throws -> SecureBytes? {
        if let readHook { await readHook(item) }
        if refusedWhileLocked.contains(item) { throw KeychainError.interactionNotAllowed }
        guard case .quickUnlockKey = item else { return try keychain.read(item, prompt: prompt) }
        biometricPrompts += 1
        prompts.append(prompt)
        guard !outcomes.isEmpty else { return try await released(item, person: nil) }
        switch outcomes.removeFirst() {
        case .succeed: return try await released(item, person: .isRecognised)
        case .fail: return try await released(item, person: .isNotRecognised)
        case .cancel: return try await released(item, person: .cancels)
        case .releaseBytes(let bytes): return SecureBytes(copying: bytes)
        case .invalidated:
            device.invalidateUnlockKeys()
            return try keychain.read(item, person: .isRecognised)
        case .neverReturns:
            let (stream, continuation) = AsyncStream<Void>.makeStream()
            heldPrompts.append(continuation)
            for waiter in heldWaiters { waiter.resume() }
            heldWaiters = []
            for await _ in stream {}
            throw CancellationError()
        }
    }

    private func released(_ item: KeychainItem, person: EmulatedDevice.Person?) async throws -> SecureBytes? {
        let released = try keychain.read(item, person: person)
        if let releaseHook {
            self.releaseHook = nil
            await releaseHook()
        }
        return released
    }

    public func delete(_ item: KeychainItem) async {
        if let deleteHook { await deleteHook(item) }
        changes.append(.delete(item))
        keychain.delete(item)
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

    /// Whether `item` was deleted through this Keychain since `forgetChanges()`: that a session destroyed it, which
    /// `contains` does not show where the device may have taken it away itself.
    public func hasDeleted(_ item: KeychainItem) -> Bool {
        changes.contains(.delete(item))
    }

    /// Every item held, byte for byte.
    public var snapshot: [KeychainItem: [UInt8]] { device.contents }

    /// Makes every read of `items`, and of no other, throw `KeychainError.interactionNotAllowed`. A device that is
    /// locked refuses them all (`EmulatedDevice.setLocked`), as a background sync meets every night: they are
    /// `WhenPasscodeSetThisDeviceOnly` (`SystemKeychainStore`; merge gate r1 on PR #25, finding 5). This is for a test
    /// that asks what one unreadable item costs. An empty set reads them again. Stores are unaffected.
    public func refuseWhileLocked(_ items: Set<KeychainItem>) {
        refusedWhileLocked = items
    }

    /// Makes every store and replace of `items` throw, until told otherwise. The status is this fake's own.
    public func refuseStores(of items: Set<KeychainItem>) {
        refusedStores = items
    }

    /// Turns the device's passcode off, which takes every item, or on again (`EmulatedDevice.setPasscode`).
    public func setPasscode(_ isSet: Bool) {
        device.setPasscode(isSet)
    }

    /// As `onRead`, at the start of every `store` and `replace`, before the item is written or looked for.
    public func onStore(_ hook: (@Sendable (KeychainItem) async -> Void)?) {
        storeHook = hook
    }

    /// As `onRead`, at the start of every `delete`, before the item goes.
    public func onDelete(_ hook: (@Sendable (KeychainItem) async -> Void)?) {
        deleteHook = hook
    }

    /// Returns once `count` prompts have gone up that will never end.
    public func waitUntilPromptsHeld(_ count: Int) async {
        while heldPrompts.count < count {
            await withCheckedContinuation { heldWaiters.append($0) }
        }
    }

    /// Invalidates every biometry-bound item while the gate still answers as before: what the OS did is not in the
    /// policy's inputs yet. A change of enrolment that is seen everywhere is `FakeBiometricGate.set`.
    public func invalidateBiometricItems() {
        device.invalidateUnlockKeys()
    }

    public func contains(_ item: KeychainItem) -> Bool {
        raw(item) != nil
    }

    public func raw(_ item: KeychainItem) -> [UInt8]? {
        device.contents[item]
    }

    public func overwrite(_ item: KeychainItem, with bytes: [UInt8]) {
        device.plant(bytes, for: item)
    }

    public var isEmpty: Bool {
        device.contents.isEmpty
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
