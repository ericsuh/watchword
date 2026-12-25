import Foundation
import Observation
import WatchwordAutoFill
import WatchwordKit
import WatchwordMatching

/// The AutoFill extension's screen: one request at a time, from the system's question to the one answer
/// (docs/02-architecture.md §9.3). It decides nothing about which login may be filled: every credential comes from
/// `CredentialProviderModel`, for the page the system named.
///
/// A request opens a vault of its own, and carries it, its reply and its place in one `Run`. Ending the request takes
/// `current` away first, so whatever was still under way finds itself out of date: it answers nothing, and locks the
/// vault it may have just opened. The answer is given once the vault is locked, whatever it is; only Cancel during an
/// unlock answers first.
@MainActor
@Observable
public final class AutoFillRequestModel {
    public typealias Reply = @MainActor (AutoFillReply) -> Void

    public private(set) var screen: AutoFillScreen = .blank
    /// An unlock or a choice is under way: the screen takes no other.
    public private(set) var isWorking = false
    /// Narrows the listed logins. It reaches nothing the gate did not list.
    public var searchText = ""

    /// One request. A class, so that "is this still the request?" is a question of identity.
    private final class Run {
        let request: AutoFillRequest
        /// Taken by whoever answers.
        var reply: Reply?
        var vault: (any AutoFillVault)?
        /// The system's prompt has been shown by itself once; after that only the button shows it.
        var hasPrompted = false
        /// Moved whenever what was asked of the open vault no longer counts: a list shown or left, an idle lock.
        var step = 0
        var idleCheck: Task<Void, Never>?

        init(_ request: AutoFillRequest, reply: @escaping Reply) {
            self.request = request
            self.reply = reply
        }
    }

    @ObservationIgnored private var current: Run?
    /// A request that was ended, until its vault is locked and it is answered.
    @ObservationIgnored private var leaving: Run?
    @ObservationIgnored private var isOnScreen = false
    @ObservationIgnored private let openVault: @Sendable () async throws -> any AutoFillVault
    @ObservationIgnored private let sleep: @Sendable (Duration) async throws -> Void

    static let idleCheckInterval = Duration.seconds(15)

    /// - Parameters:
    ///   - openVault: A new, locked vault, for one request. Throws when there is none to read.
    ///   - sleep: The wait between two checks of the idle timeout.
    public init(
        openVault: @escaping @Sendable () async throws -> any AutoFillVault,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    ) {
        self.openVault = openVault
        self.sleep = sleep
    }

    // MARK: - The system's side

    /// Answers where no interface may be shown. A password always needs the person, who has the vault to unlock
    /// (docs/02-architecture.md §10), so nothing is opened to find out more. It replaces a request still open, as
    /// `begin` does.
    @discardableResult
    public func answerWithoutInterface(to request: AutoFillRequest, reply: @escaping Reply) -> Task<Void, Never> {
        let code: AutoFillCancellation
        switch request {
        case .identity: code = .userInteractionRequired
        case .list, .unsupported: code = .failed
        }
        return answer(.cancel(code), replacing: dropOpenRequests(), with: reply)
    }

    /// Starts on `request`, which `reply` answers once. A request still open is dropped without an answer: the system
    /// has one context for both, and would take an answer to the first for the second's.
    @discardableResult
    public func begin(_ request: AutoFillRequest, reply: @escaping Reply) -> Task<Void, Never> {
        let previous = dropOpenRequests()
        if case .unsupported = request { return answer(.cancel(.failed), replacing: previous, with: reply) }
        let run = Run(request, reply: reply)
        current = run
        screen = .opening
        return Task {
            await previous?.vault?.lock()
            await open(run)
        }
    }

    /// Takes every request not yet answered out of the running, without an answer. The one whose vault may be open.
    private func dropOpenRequests() -> Run? {
        let previous = takeCurrent()
        previous?.reply = nil
        leaving?.reply = nil
        leaving = nil
        return previous
    }

    /// Answers a request that opens nothing.
    private func answer(
        _ answer: AutoFillReply, replacing previous: Run?, with reply: @escaping Reply
    ) -> Task<Void, Never> {
        let run = Run(.unsupported, reply: reply)
        run.vault = previous?.vault
        return end(run, with: answer)
    }

    /// Locks the vault of a request taken out of the running, then answers. A request that begins during the lock drops
    /// the answer.
    private func end(_ run: Run, with answer: AutoFillReply) -> Task<Void, Never> {
        leaving = run
        return Task {
            await run.vault?.lock()
            if leaving === run { leaving = nil }
            let reply = run.reply
            run.reply = nil
            reply?(answer)
        }
    }

    /// The view is on screen, so the system's prompt has somewhere to appear.
    @discardableResult
    public func appeared() -> Task<Void, Never> {
        isOnScreen = true
        return Task { await promptOnce() }
    }

    /// The view is gone, its host went to the background, or the device is locking: the vault is locked, then the
    /// request ends.
    @discardableResult
    public func hostWentAway() -> Task<Void, Never> {
        isOnScreen = false
        guard let run = takeCurrent() else { return Task {} }
        return end(run, with: .cancel(.userCanceled))
    }

    // MARK: - The person's side

    /// Cancel, Go Back and Close. The vault is locked first, unless it is busy with a password: that takes a while, and
    /// the lock waits for it. Then the answer comes first, and the keys it derives are dropped, by the session, which
    /// finds that it was locked meanwhile, or by the lock `unlock` makes for a request that ended.
    @discardableResult
    public func cancel() -> Task<Void, Never> {
        var code = AutoFillCancellation.userCanceled
        if case .message(let message) = screen { code = message.closing }
        var isUnlocking = false
        if case .unlock = screen { isUnlocking = isWorking }
        guard let run = takeCurrent() else { return Task {} }
        guard isUnlocking else { return end(run, with: .cancel(code)) }
        let reply = run.reply
        run.reply = nil
        reply?(.cancel(code))
        return Task { await run.vault?.lock() }
    }

    public func unlock(password: String) async {
        guard !password.isEmpty else { return }
        await unlock(byBiometrics: false) { try await $0.unlock(password: password) }
    }

    public func unlockWithBiometrics() async {
        await unlock(byBiometrics: true) { try await $0.quickUnlock(prompt: AutoFillWording.biometricPrompt) }
    }

    /// The listed logins that hold every word of the search in their title, user name or address.
    public var visibleEntries: [AutoFillEntry] {
        guard case .list(let list) = screen else { return [] }
        let words = list.offersSearch ? ItemSearch.tokens(searchText) : []
        return list.entries.filter { entry in
            let texts = [entry.title, entry.userName, entry.host].map(ItemSearch.normalize)
            return words.allSatisfy { word in texts.contains { $0.contains(word) } }
        }
    }

    /// Fills the login chosen from the list, if the gate still releases it for the page this list is for.
    public func choose(_ choice: PasswordChoice) async {
        guard let run = current, let vault = run.vault, !isWorking, case .list(let listed) = screen,
            listed.entries.contains(where: { $0.id == choice }), case .list(let identifiers) = run.request
        else { return }
        isWorking = true
        let step = run.step
        // The idle check may have slept with the device.
        _ = await vault.handle(.tick)
        guard current === run, run.step == step else { return }
        let outcome = await CredentialProviderModel(vault: vault).password(for: choice, identifiers: identifiers)
        guard current === run, run.step == step else { return }
        leaveList(run)
        isWorking = false
        screen = .opening
        switch outcome {
        case .success(let credential): await fill(credential, run, vault)
        case .vaultLocked: await askToUnlock(run, vault, saying: AutoFillWording.lockedWhileListing)
        case .refused(let refusal):
            await list(identifiers, run, vault, saying: AutoFillWording.text(refusal))
        }
    }

    // MARK: - Opening and unlocking

    private func open(_ run: Run) async {
        guard current === run else { return }
        do {
            let vault = try await openVault()
            guard current === run else { return }
            run.vault = vault
            await askToUnlock(run, vault, saying: nil)
        } catch {
            guard current === run else { return }
            screen = .message(AutoFillWording.noVault(error))
        }
    }

    /// Shows the unlock screen for a locked vault, and the system's prompt with it the first time. After a biometric
    /// attempt that was the last one allowed, or that turned quick unlock off, why the button is gone says more than
    /// `message`.
    private func askToUnlock(
        _ run: Run, _ vault: any AutoFillVault, saying message: String?, afterBiometrics: Bool = false
    ) async {
        let status: VaultStatus
        do {
            status = try await vault.status()
        } catch {
            await show(.message(AutoFillWording.openWatchword(error)), run, vault)
            return
        }
        guard current === run else { return }
        guard status.state != .noAccount else {
            screen = .message(AutoFillWording.openFirst)
            return
        }
        var words = message
        if words == nil || afterBiometrics, case .requirePassword(let reason) = status.quickUnlock {
            words = AutoFillWording.retry(after: VaultError.quickUnlockRefused(reason), byBiometrics: true)
        }
        screen = .unlock(
            AutoFillUnlockScreen(
                message: words.flatMap { $0.isEmpty ? nil : $0 }, offersBiometrics: status.quickUnlock == .allowed))
        await promptOnce()
    }

    private func promptOnce() async {
        guard isOnScreen, let run = current, !run.hasPrompted, case .unlock(let unlock) = screen else { return }
        guard unlock.offersBiometrics else { return }
        await unlockWithBiometrics()
    }

    private func unlock(byBiometrics: Bool, _ body: (any AutoFillVault) async throws -> Void) async {
        guard let run = current, let vault = run.vault, !isWorking, case .unlock = screen else { return }
        isWorking = true
        run.hasPrompted = true
        do {
            try await body(vault)
        } catch {
            guard current === run else {
                await vault.lock()
                return
            }
            isWorking = false
            if let message = AutoFillWording.retry(after: error, byBiometrics: byBiometrics) {
                await askToUnlock(run, vault, saying: message, afterBiometrics: byBiometrics)
            } else {
                await show(.message(AutoFillWording.openWatchword(error)), run, vault)
            }
            return
        }
        guard current === run else {
            // The lock that ended the request can have reached the vault before this unlock did.
            await vault.lock()
            return
        }
        isWorking = false
        screen = .opening
        switch run.request {
        case .list(let identifiers): await list(identifiers, run, vault, saying: nil)
        case .identity(let identity): await answer(identity, run, vault)
        case .unsupported: break
        }
    }

    // MARK: - The open vault

    private func list(
        _ identifiers: [ServiceIdentifier], _ run: Run, _ vault: any AutoFillVault, saying message: String?
    ) async {
        let outcome = await CredentialProviderModel(vault: vault).credentialList(for: identifiers)
        guard current === run else { return }
        switch outcome {
        case .vaultLocked: await askToUnlock(run, vault, saying: AutoFillWording.lockedWhileListing)
        case .warning(let warning): await show(.lookAlike(AutoFillWording.lookAlike(warning)), run, vault)
        case .refused(let refusal): await show(.message(AutoFillWording.noList(refusal)), run, vault)
        case .list(let list) where list.passwords.isEmpty:
            await show(
                .message(AutoFillWording.nothingSaved(for: list.hosts, unreadable: list.unreadableItems)), run, vault)
        case .list(let list):
            screen = .list(
                AutoFillListScreen(
                    host: list.hosts.first.map(HostText.ascii) ?? "", entries: list.passwords.map(AutoFillEntry.init),
                    message: message))
            checkIdle(run, vault)
        }
    }

    /// A suggestion names no page, so whatever is not filled from it ends here, without a list.
    private func answer(_ identity: PasswordIdentityRequest, _ run: Run, _ vault: any AutoFillVault) async {
        let outcome = await CredentialProviderModel(vault: vault).passwordWithoutInteraction(for: identity)
        guard current === run else { return }
        switch outcome {
        case .success(let credential): await fill(credential, run, vault)
        case .requiresInteraction(.vaultLocked):
            await askToUnlock(run, vault, saying: AutoFillWording.lockedWhileListing)
        case .requiresInteraction: await show(.message(AutoFillWording.suggestionNeedsPage), run, vault)
        case .refused(let refusal): await show(.message(AutoFillWording.suggestion(refusal)), run, vault)
        }
    }

    /// Locks, then hands the login over. A request that ended during the lock drops it.
    private func fill(_ credential: PasswordCredential, _ run: Run, _ vault: any AutoFillVault) async {
        await vault.lock()
        guard current === run else { return }
        _ = takeCurrent()
        let reply = run.reply
        run.reply = nil
        reply?(.credential(credential))
    }

    /// A screen with nothing left to choose: the keys go before it is shown.
    private func show(_ next: AutoFillScreen, _ run: Run, _ vault: any AutoFillVault) async {
        await vault.lock()
        guard current === run else { return }
        screen = next
    }

    /// While a list is up, asks the vault whether it has been idle too long (F5.5).
    private func checkIdle(_ run: Run, _ vault: any AutoFillVault) {
        leaveList(run)
        let step = run.step
        let sleep = sleep
        run.idleCheck = Task { [weak self] in
            while (try? await sleep(Self.idleCheckInterval)) != nil {
                let locked = await vault.handle(.tick) != nil
                guard let self, self.current === run, run.step == step else { return }
                guard locked else { continue }
                // Not `leaveList`, which would cancel the task this is.
                run.step += 1
                run.idleCheck = nil
                self.isWorking = false
                self.screen = .opening
                await self.askToUnlock(run, vault, saying: AutoFillWording.lockedWhileListing)
                return
            }
        }
    }

    /// The check under way, for a test to wait for.
    var idleCheck: Task<Void, Never>? { current?.idleCheck }

    private func leaveList(_ run: Run) {
        run.step += 1
        run.idleCheck?.cancel()
        run.idleCheck = nil
    }

    /// Ends the request for everything still under way, and clears the screen.
    private func takeCurrent() -> Run? {
        guard let run = current else { return nil }
        current = nil
        leaveList(run)
        screen = .blank
        isWorking = false
        searchText = ""
        return run
    }
}
