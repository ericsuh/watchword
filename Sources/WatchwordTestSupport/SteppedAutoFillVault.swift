import Foundation
import WatchwordAutoFill
import WatchwordCrypto
import WatchwordKit
import WatchwordModel

/// The vault behind one AutoFill request, which can be stopped at any one of its calls while a test does something
/// else (docs/02-architecture.md §9.3). It starts locked, and is weaker than `VaultSession` on purpose: an unlock held
/// while a lock lands still opens it, and its reads come back although it was locked meanwhile, so whatever then goes
/// wrong is the request model's to prevent.
public actor SteppedAutoFillVault: AutoFillUnlocking, CredentialVault {
    public enum Call: Hashable, Sendable, CaseIterable {
        case status, unlock, snapshot, confirm, handle, lock
    }

    /// Before the call has done anything, or after, on its way back.
    public enum Side: Hashable, Sendable, CaseIterable { case before, after }

    public struct Hold: Hashable, Sendable {
        public var call: Call
        /// Which of these calls, from one.
        public var number: Int
        public var side: Side

        public init(_ call: Call, _ number: Int = 1, _ side: Side = .before) {
            self.call = call
            self.number = number
            self.side = side
        }
    }

    public static let password = "the account password"

    public nonisolated let items: FakeCredentialVault
    private var quickUnlockDecision: UnlockDecision?
    private var state = VaultState.locked
    private var unlockErrors: [any Error] = []
    private var isIdle = false
    private let hold: Hold?
    private var held: CheckedContinuation<Void, Never>?
    private var isOver = false
    private var watchers: [CheckedContinuation<Void, Never>] = []
    /// Every call, in order.
    public private(set) var calls: [Call] = []
    public private(set) var prompts = 0
    /// How many times the held call was reached: one or none.
    public private(set) var holds = 0

    public init(
        items: [Item] = [], sharedVaults: [UUID: String] = [:], quickUnlock: UnlockDecision? = nil,
        state: VaultState = .locked, hold: Hold? = nil
    ) {
        self.items = FakeCredentialVault(
            vaultID: AutoFillFixtures.vaultID, items: items, sharedVaults: sharedVaults)
        quickUnlockDecision = quickUnlock
        self.state = state
        self.hold = hold
    }

    public var isUnlocked: Bool { state == .unlocked }

    // MARK: Scripting

    /// The next unlocks fail with these, in order, whatever is typed.
    public func failUnlocks(with errors: any Error...) { unlockErrors = errors }

    /// What `status` says of quick unlock from now on.
    public func decideQuickUnlock(_ decision: UnlockDecision?) { quickUnlockDecision = decision }

    /// From now on `handle` finds the vault idle for too long.
    public func goIdle() { isIdle = true }

    /// Returns once the held call has been reached, or `finish()` says it never will be. Whether it was.
    public func untilHeld() async -> Bool {
        while holds == 0, !isOver {
            await withCheckedContinuation { watchers.append($0) }
        }
        return holds > 0
    }

    public func finish() {
        isOver = true
        wakeWatchers()
    }

    public func release() {
        held?.resume()
        held = nil
    }

    private func wakeWatchers() {
        for watcher in watchers { watcher.resume() }
        watchers = []
    }

    private func pass(_ call: Call, _ side: Side) async {
        if side == .before { calls.append(call) }
        guard let hold, hold.call == call, hold.side == side, holds == 0,
            calls.count(where: { $0 == call }) == hold.number
        else { return }
        holds += 1
        await withCheckedContinuation {
            held = $0
            wakeWatchers()
        }
    }

    // MARK: AutoFillUnlocking

    public func status() async throws -> VaultStatus {
        await pass(.status, .before)
        let status = VaultStatus(
            state: state, accountID: state == .noAccount ? nil : AutoFillFixtures.id(9), emergencyKitConfirmed: true,
            quickUnlock: quickUnlockDecision)
        await pass(.status, .after)
        return status
    }

    public func unlock(password: String) async throws {
        try await open(refusing: password == Self.password ? nil : CryptoError.authenticationFailed)
    }

    public func quickUnlock(prompt: String) async throws {
        prompts += 1
        try await open(refusing: nil)
    }

    private func open(refusing error: (any Error)?) async throws {
        await pass(.unlock, .before)
        if !unlockErrors.isEmpty { throw unlockErrors.removeFirst() }
        if let error { throw error }
        state = .unlocked
        await pass(.unlock, .after)
    }

    public func handle(_ event: AutoLockEvent) async -> LockReason? {
        await pass(.handle, .before)
        let locks = isIdle && state == .unlocked
        if locks { state = .locked }
        await pass(.handle, .after)
        return locks ? .idleTimeout : nil
    }

    public func lock() async {
        await pass(.lock, .before)
        if state == .unlocked { state = .locked }
        await pass(.lock, .after)
    }

    // MARK: CredentialVault

    private func requireUnlocked() throws {
        guard state == .unlocked else { throw CredentialVaultError.locked }
    }

    public func credentialSnapshot() async throws -> CredentialSnapshot {
        await pass(.snapshot, .before)
        try requireUnlocked()
        let snapshot = try await items.credentialSnapshot()
        await pass(.snapshot, .after)
        return snapshot
    }

    public func confirmUnlocked() async throws {
        await pass(.confirm, .before)
        try requireUnlocked()
        await pass(.confirm, .after)
    }

    public func isBackedUp() async throws -> Bool { false }

    /// The extension writes nothing: a save is a mistake the test should hear of.
    public func saveCredentialItem(_ item: Item, replacingVersion: UInt64?, confirmingHosts: Set<String>) async throws
        -> Item
    {
        throw CredentialVaultError.failed("the AutoFill extension saved an item")
    }
}
