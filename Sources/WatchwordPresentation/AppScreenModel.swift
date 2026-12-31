import Foundation
import Observation
import WatchwordKit
import WatchwordModel

/// Which of its screens the app shows, and what it keeps of the vault to show it: the Emergency Kit still to be saved,
/// the items, the vaults, and which one is Personal.
///
/// The rules (docs/02-architecture.md §15):
/// - All of it is read together and stored in one place (`place(_:)`), and only if no lock came since the call that
///   opened or read the vault began (review finding Z188). So no kit is shown over a locked vault, and whichever way
///   the vault was opened, what the list needs is there.
/// - Once no call of this model's is under way, the unlock screen stands over a locked vault only (`settle()`; review
///   finding Z281). Over an open one the session looks at nothing that is typed, so `alreadyUnlocked` is never taken
///   as an answer to it: from the unlock screen, only the call that opened the vault shows it (`open(_:)`).
@MainActor
@Observable
public final class AppScreenModel {
    public enum Phase: Equatable, Sendable {
        case loading
        /// The app has no session, for this reason; the app's own to say.
        case unavailable(String)
        case onboarding
        case emergencyKit(EmergencyKit)
        case locked
        case unlocked
    }

    public private(set) var phase: Phase = .loading { didSet { phasesSet &+= 1 } }
    /// The items outside the trash.
    public private(set) var items: [Item] = []
    public private(set) var unreadableCount = 0
    /// The account's vaults, with each shared vault's standing, for the list's filter and for read-only vaults.
    public private(set) var vaults: [VaultRow] = []
    /// The vault the item list shows; `nil` for every vault.
    public var vaultFilter: UUID?
    private var personalVaultID: UUID?

    private let session: VaultSession
    private let locks: LockSignal
    /// How often the phase was set, so that a call can tell that another one set it meanwhile.
    @ObservationIgnored private var phasesSet = 0
    /// The calls under way that may yet bring the vault onto the screen.
    @ObservationIgnored private var calls = 0

    public init(session: VaultSession, locks: LockSignal) {
        self.session = session
        self.locks = locks
    }

    /// Where a new item goes: the vault the list shows, if this account may write to it, else Personal.
    public var newItemVaultID: UUID? {
        if let vaultFilter, vaults.first(where: { $0.id == vaultFilter })?.readOnlyReason == nil { return vaultFilter }
        return personalVaultID
    }

    private var isShown: Bool {
        switch phase {
        case .emergencyKit, .unlocked: true
        case .loading, .unavailable, .onboarding, .locked: false
        }
    }

    /// For each window as it opens. An answer the session gave before another call went on is not shown after it.
    ///
    /// An open vault is read where the app has decided nothing yet, or shows it already. Behind the unlock screen it is
    /// the business of the call that opened it, however long that takes, and the first screen's of the one that is
    /// making the account: a new window is no way past either. Where there is no such call, this one ends by locking it.
    ///
    /// Where the session cannot say whether there is an account, neither may the app: not the first screen of a new
    /// one, nor an unlock. Any later failure is of reading a vault that exists, and ends at the unlock screen.
    public func start() async throws {
        try await underWay {
            let before = phasesSet
            let state: VaultState
            do { state = try await session.state() } catch {
                if phase == .loading { phase = .unavailable(Self.unreadable) }
                throw error
            }
            switch state {
            case .noAccount: if phasesSet == before { phase = .onboarding }
            case .locked: if phasesSet == before { showUnlockScreen() }
            case .unlocked:
                guard phase != .locked, phase != .onboarding else { return }
                defer { if !isShown { phase = .locked } }
                try await enter()
            }
        }
    }

    static let unreadable =
        "Watchword could not read its vault database. Nothing was changed. Quit Watchword and open it again."

    /// Creates the account and shows its Emergency Kit. The two passwords typed are the same or nothing is asked of the
    /// session (`PasswordsDoNotMatch`): nobody could open an account whose password was mistyped. If a lock came
    /// meanwhile the account is made and locked: this throws `AccountMadeAndLocked` with the unlock screen on, and the
    /// first unlock shows the kit.
    public func createAccount(password: String, confirmation: String) async throws {
        guard password == confirmation else { throw PasswordsDoNotMatch() }
        try await underWay {
            do {
                try await place {
                    let kit = try await session.createAccount(password: password)
                    return Contents(screen: .emergencyKit(kit), personalVaultID: await session.personalVaultID)
                }
            } catch VaultError.locked, VaultError.lockedDuringUnlock, VaultError.alreadyUnlocked {}
            if phase == .onboarding { phase = .locked }
        }
        if phase == .locked { throw AccountMadeAndLocked() }
    }

    /// Opens the vault and shows it. `opening` returns once the session has opened, `false` where it was refused and
    /// has said so itself, and otherwise throws what the session threw.
    ///
    /// Only the call that opened the vault shows it. One that finds it open has had nothing it was given looked at, so
    /// it shows nothing: the call that opened it does, or has. Where that one is still reading, this says so
    /// (`VaultStillOpening`). Where there is none, the vault is locked by now, and this says that (`lockedDuringUnlock`),
    /// for the person to unlock it again.
    public func open(_ opening: @MainActor () async throws -> Bool) async throws {
        var foundOpen = false
        try await underWay {
            do {
                guard try await opening() else { return }
            } catch VaultError.alreadyUnlocked {
                foundOpen = true
                return
            }
            try await enter()
        }
        guard foundOpen, !isShown else { return }
        if calls == 0 { throw VaultError.lockedDuringUnlock } else { throw VaultStillOpening() }
    }

    /// The vault, unless the Emergency Kit was never confirmed, in which case the kit again (F5.1). The session shows
    /// that kit without the password only to keys opened with it (Z86): after a quick unlock the vault opens and the
    /// kit is in Settings, behind the password.
    private func enter() async throws {
        try await place {
            if try await !session.status().emergencyKitConfirmed {
                do {
                    return Contents(
                        screen: .emergencyKit(try await session.unconfirmedEmergencyKit()),
                        personalVaultID: await session.personalVaultID)
                } catch VaultError.accountPasswordRequired {}
            }
            return try await list()
        }
    }

    /// Reads the list again, where the vault is on screen. Stores nothing read across a lock, whoever calls and
    /// whatever they do with the error. It never brings the vault onto the screen, so `settle` need not wait for it.
    public func reload() async throws {
        guard isShown else { return }
        try await place { try await list() }
    }

    /// The vaults and each shared vault's standing (PRD F2.1, F4.5), under the same rule: their names are decrypted too.
    public func reloadVaults() async throws {
        guard isShown,
            let rows = try await locks.unlessLocked(session, { try await VaultRow.load(from: session) })
        else { return }
        showVaults(rows)
    }

    /// The vault locked: drops everything decrypted, and goes to the unlock screen from any that showed it or the
    /// Secret Key. One that is still starting, or making the account, goes on to find out for itself.
    ///
    /// The app can hear of a lock late, once the vault is open again. The task returned locks that vault, unless a call
    /// under way will show it: the unlock screen is on by then.
    @discardableResult
    public func locked() -> Task<Void, Never> {
        if isShown { showUnlockScreen() } else { drop() }
        return Task { await settle() }
    }

    private func showUnlockScreen() {
        drop()
        phase = .locked
    }

    private func drop() {
        items = []
        vaults = []
        unreadableCount = 0
    }

    /// Runs a call that may show the vault, and settles after it, however it ends.
    private func underWay(_ call: @MainActor () async throws -> Void) async throws {
        calls += 1
        let result: Result<Void, any Error>
        do { result = .success(try await call()) } catch { result = .failure(error) }
        calls -= 1
        await settle()
        try result.get()
    }

    /// Locks a vault that is open with nothing of it shown and no call under way that will show it. The last call to
    /// end does this for all of them, so one that failed takes nothing from another that is still reading.
    ///
    /// It looks again once the session has answered, because another call can have begun meanwhile. No call can begin
    /// and also show the vault in that time, nor between the second look and the lock: what it asks the session comes
    /// after this question, and after this lock, which is asked for in the same turn as the look.
    private func settle() async {
        guard calls == 0, !isShown else { return }
        guard await session.lockStanding.isOpen, calls == 0 else { return }
        await session.lock()
    }

    private struct Contents: Sendable {
        enum Screen: Sendable { case emergencyKit(EmergencyKit), list(VaultListing) }
        let screen: Screen
        let personalVaultID: UUID?
    }

    private func list() async throws -> Contents {
        let listing = try await VaultListing.read(from: session)
        return Contents(screen: .list(listing), personalVaultID: await session.personalVaultID)
    }

    /// The one place that stores any of it. `read` may open the vault itself: a lock counts from before it.
    private func place(_ read: @MainActor () async throws -> Contents) async throws {
        let contents: Contents
        do {
            guard let found = try await locks.unlessLocked(session, read) else { return }
            contents = found
        } catch VaultError.locked {
            // An old read can end like this over a vault that was opened again since, and that is the business of the
            // call that opened it.
            guard await !session.lockStanding.isOpen else { return }
            locked()
            throw VaultError.locked
        }
        // No suspension from here on.
        personalVaultID = contents.personalVaultID
        switch contents.screen {
        case .emergencyKit(let kit): phase = .emergencyKit(kit)
        case .list(let listing):
            items = listing.items
            unreadableCount = listing.unreadableCount
            showVaults(listing.vaults)
            phase = .unlocked
        }
    }

    private func showVaults(_ rows: [VaultRow]) {
        vaults = rows
        if let vaultFilter, !vaults.contains(where: { $0.id == vaultFilter }) { self.vaultFilter = nil }
    }
}

/// The vault is open and another call is still reading it, so there is nothing to show yet and nothing to unlock.
public struct VaultStillOpening: Error, Equatable {
    public init() {}
}

/// The two passwords typed for a new account differ: no account was made.
public struct PasswordsDoNotMatch: Error, Equatable {}

/// The account was created, and Watchword locked before its Emergency Kit could be shown.
public struct AccountMadeAndLocked: Error, Equatable {}
