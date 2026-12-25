import Foundation
import Observation
import WatchwordCrypto
import WatchwordKit
import WatchwordModel
import WatchwordPresentation
import WatchwordSharing
import WatchwordStore
import WatchwordSync

/// UI state over a `VaultSession`. Holds decrypted items only while unlocked and drops them on every lock. The screens
/// added after milestone 2 keep their state in `WatchwordPresentation`'s models, which get the session through
/// `screenContext`; what lives here is what more than one screen needs: the phase, the items, the vaults and the last
/// sync.
@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        case loading
        case unavailable(String)
        case onboarding
        case emergencyKit(EmergencyKit)
        case locked
        case unlocked
    }

    private(set) var phase: Phase = .loading
    private(set) var items: [Item] = []
    private(set) var unreadableCount = 0
    private(set) var quickUnlockEnabled = false
    private(set) var quickUnlockAllowed = false
    /// The account's vaults, with each shared vault's standing, for the list's filter and for read-only vaults.
    private(set) var vaults: [VaultRow] = []
    /// The vault the item list shows; `nil` for every vault.
    var vaultFilter: UUID?
    /// What the last sync did, for Settings.
    private(set) var lastSync: SyncSummary?
    /// The last unlock was refused because the account password was changed on another device (PRD F10.1). The unlock
    /// screen then offers the way out for a person who did not make that change (docs/02-architecture.md §7.8).
    private(set) var passwordChangedElsewhere = false
    /// Runs the breach scan between an unlock and the next lock (docs/02-architecture.md §13.8); `nil` where the
    /// session has no hygiene settings.
    let breachChecks: BreachCheckDriver?
    /// Whether this launch checks passwords against Pwned Passwords.
    var breachChecksAvailable: Bool { breachChecks != nil }
    var errorMessage: String?
    var isWorking = false

    let session: VaultSession?
    /// Every lock of the session, for the screen models to drop what they hold (`LockSensitive`), whether or not
    /// their views are still on screen.
    let lockSignal: LockSignal
    /// When revealed secrets are hidden again (F5.7, Z95): the platform reports, the views compare.
    let privacy = ScreenPrivacy()
    /// The staging folder, swept on every lock through the signal, and by this model at launch, at every unlock and
    /// at termination (Z80).
    let staging: StagingSweeper
    #if DEBUG
        private(set) var uiTestPeer: UITestPeer?
        /// What the last UI-test hook did, in words, for the status line under the hooks (`AccessibilityID.Debug`).
        private(set) var uiTestPeerStatus: String?
        /// The number of UI-test hook runs started in this launch: every hook button's accessibility value, so that a
        /// test knows which run its tap begins.
        private(set) var uiTestHookRuns = 0
        /// Where the last hook run has got to: the status line's accessibility value
        /// (`AccessibilityID.Debug.HookReport`).
        private(set) var uiTestHookReport: AccessibilityID.Debug.HookReport?
        /// The number of syncs `syncNow()` has finished in this launch, whatever their outcome: Settings' Sync Now
        /// button's accessibility value in a `--uitest` launch, so that a test reads it before its tap and knows its
        /// own sync has finished, its status line set, when it rises (`uiTestSyncValue`; docs/04-test-plan.md §5).
        private(set) var uiTestSyncsFinished = 0
        /// Why the household member's screen stopped looking for this device's answer (`UITestPeer.memberStartsSession`'s
        /// polling, which runs in no hook), once it has: kept for the rest of the launch, on the status line
        /// (`uiTestStatusLine`), so that a test waiting for the step their reveal brings reads it when it times out.
        private(set) var uiTestMemberStopped: String?
        private var uiTestSharing: SharingSettings?
        /// What `UITestAutoFillView` opens the extension's vault over.
        private(set) var uiTestAutoFill: UITestAutoFill?
        /// The last invitation the app issued, for the hook that has the other person accept it.
        var uiTestInvitation: Invitation?
        /// The last archive the app exported, for the restore screen's UI-test source.
        var uiTestArchive: [UInt8]?
    #endif

    init(environment: AppEnvironment) {
        lockSignal = LockSignal()
        staging = StagingSweeper(locks: lockSignal)
        switch environment {
        case .ready(let session):
            self.session = session
            breachChecks = BreachCheckDriver(session: session, locks: lockSignal)
        #if DEBUG
            case .uiTest(let session, let peer, let sharing, let autoFill):
                self.session = session
                uiTestPeer = peer
                uiTestSharing = sharing
                uiTestAutoFill = autoFill
                breachChecks = BreachCheckDriver(session: session, locks: lockSignal)
        #endif
        case .unavailable(let message):
            session = nil
            breachChecks = nil
            phase = .unavailable(message)
        }
        // Every lock of the session clears the last sync's summary, not only the app's own lock paths (review of
        // round 11, Z188).
        lockSignal.register(self)
    }

    var personalVaultID: UUID?
    private var monitoring = false

    /// What the screen models are given: the session, activity for auto-lock, and a way to report a lock.
    var screenContext: ScreenContext? {
        guard let session else { return nil }
        return ScreenContext(
            session: session, recordActivity: { [weak self] in self?.recordActivity() },
            didLock: { [weak self] in self?.didLock(.requested) }, locks: lockSignal)
    }

    var syncStatus: String? { lastSync?.headline }

    /// Settings' Sync Now button's accessibility value: in a `--uitest` launch of a Debug build the number of syncs
    /// finished (`uiTestSyncsFinished`), so a UI test follows its own sync to its end as `runHook` follows a hook;
    /// otherwise empty, so VoiceOver reads the button as before (docs/04-test-plan.md §5).
    var uiTestSyncValue: String {
        #if DEBUG
            return uiTestPeer != nil ? "\(uiTestSyncsFinished)" : ""
        #else
            return ""
        #endif
    }

    func start() async {
        // Before anything is shown (AppEnvironment.make has swept once already, before the session was built). Once
        // per process: `start()` runs for every window, and a second window must not delete the file another
        // window's mover is presenting (Z99).
        staging.launched()
        guard let session else { return }
        await lockSignal.watch(session)
        #if DEBUG
            if let uiTestSharing { await session.configureSharing(uiTestSharing) }
        #endif
        startMonitoring()
        do {
            let status = try await session.status()
            personalVaultID = await session.personalVaultID
            quickUnlockEnabled = status.quickUnlock != nil
            quickUnlockAllowed = status.quickUnlock == .allowed
            switch status.state {
            case .noAccount: phase = .onboarding
            case .locked: phase = .locked
            // Already unlocked (another window's start): no unlock happened, so no unlock sweep (Z99).
            case .unlocked: try await enterVault(sweeping: false)
            }
        } catch {
            show(error)
        }
    }

    /// Auto-lock checks and sleep/screen-lock observers live here, with the session, rather than in a view: on macOS
    /// the app outlives its window, and a view-owned timer would stop while the vault stayed unlocked (F5.5).
    private func startMonitoring() {
        guard !monitoring else { return }
        monitoring = true
        Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(15))
                guard let self else { return }
                await self.handle(.tick)
            }
        }
        Task { [weak self] in
            for await _ in PlatformLifecycle.sleepNotifications.map({ _ in () }).values {
                guard let self else { return }
                await self.handle(.systemSleep)
            }
        }
        PlatformLifecycle.installPrivacyShield(privacy) { [weak self] in self?.prepareForTermination() }
    }

    /// The app is about to end (macOS `applicationWillTerminate`, iOS `willTerminateNotification`): what every screen
    /// model drops on a lock goes now, synchronously, since a lock of the session would finish after the process, and
    /// the staging folder is swept (Z80).
    func prepareForTermination() {
        lockSignal.fire()
        privacy.locked()
        staging.sweep()
        Clipboard.clearIfOurs()
    }

    /// After an unlock: the vault, unless the Emergency Kit was never confirmed, in which case the kit again (F5.1).
    /// The session shows that kit without the password only to keys opened with it (Z86): after a quick unlock the
    /// vault opens and the kit is in Settings, behind the password. Every unlock sweeps the staging folder (Z80); a
    /// window opened on a session already unlocked does not (Z99).
    private func enterVault(sweeping: Bool = true) async throws {
        guard let session else { return }
        if sweeping { staging.sweep() }
        if try await !session.status().emergencyKitConfirmed {
            do {
                phase = .emergencyKit(try await session.unconfirmedEmergencyKit())
                return
            } catch VaultError.accountPasswordRequired {}
        }
        try await reload()
    }

    // MARK: Account

    func createAccount(password: String, confirmation: String) async {
        guard let session else { return }
        guard password == confirmation else {
            errorMessage = "The passwords do not match."
            return
        }
        await perform {
            let kit = try await session.createAccount(password: password)
            self.personalVaultID = await session.personalVaultID
            self.phase = .emergencyKit(kit)
        }
    }

    func confirmEmergencyKitSaved() async {
        guard let session else { return }
        await perform {
            try await session.confirmEmergencyKitSaved()
            try await self.reload()
        }
    }

    func unlock(password: String) async {
        await unlock(password: password, ignoringPasswordChange: false)
    }

    /// For the person who did not change the password elsewhere: unlocks with the password this device still has, so
    /// they can remove the device that changed it and choose a password of their own (§7.8).
    func unlockIgnoringPasswordChange(password: String) async {
        await unlock(password: password, ignoringPasswordChange: true)
    }

    private func unlock(password: String, ignoringPasswordChange: Bool) async {
        guard let session else { return }
        await perform {
            do {
                try await session.unlock(password: password, ignoringPasswordChange: ignoringPasswordChange)
            } catch VaultError.passwordChangedOnAnotherDevice {
                self.passwordChangedElsewhere = true
                throw VaultError.passwordChangedOnAnotherDevice
            }
            self.passwordChangedElsewhere = false
            try await self.enterVault()
        }
    }

    func quickUnlock() async {
        guard let session else { return }
        await perform {
            try await session.quickUnlock(prompt: "Unlock your Watchword vault")
            try await self.enterVault()
        }
        await refreshStatus()
    }

    /// Turning quick unlock on needs the account password (it restarts the F5.4 password interval).
    func enableQuickUnlock(password: String) async {
        guard let session else { return }
        await perform { try await session.enableQuickUnlock(password: password) }
        await refreshStatus()
    }

    func disableQuickUnlock() async {
        guard let session else { return }
        await perform { try await session.disableQuickUnlock() }
        await refreshStatus()
    }

    func lock() async {
        await session?.lock()
        didLock(.requested)
    }

    /// Drops everything decrypted and shows the unlock screen, from any phase that showed vault contents or the
    /// Secret Key. The clipboard is cleared on every lock except backgrounding, which on iOS is how a person switches
    /// to the app they are pasting into; the copy still expires after 60 s (F5.6).
    private func didLock(_ reason: LockReason) {
        lockSignal.fire()
        privacy.locked()
        items = []
        vaults = []
        unreadableCount = 0
        // The last sync's summary names items and vaults by title (Z171): it does not outlast the keys (Z176).
        lastSync = nil
        switch phase {
        case .unlocked, .emergencyKit: phase = .locked
        default: break
        }
        if reason != .backgrounded {
            Clipboard.clearIfOurs()
        }
        #if DEBUG
            uiTestArchive = nil
        #endif
        Task { await refreshStatus() }
    }

    private func refreshStatus() async {
        guard let session, let status = try? await session.status() else { return }
        quickUnlockEnabled = status.quickUnlock != nil
        quickUnlockAllowed = status.quickUnlock == .allowed
    }

    // MARK: Auto-lock (F5.5)

    /// Activity is recorded on navigation and actions (selection, search, reveal, copy, edit, save) rather than on
    /// every touch: a root-level tap gesture would swallow `Button` taps inside SwiftUI lists on iOS.
    func recordActivity() {
        guard let session else { return }
        Task {
            if let reason = await session.recordActivity() { didLock(reason) }
        }
    }

    func handle(_ event: AutoLockEvent) async {
        guard let session else { return }
        if let reason = await session.handle(event) {
            didLock(reason)
        }
    }

    // MARK: Items and vaults

    func reload() async throws {
        guard let session else { return }
        let listing = try await session.items()
        items = listing.items.filter { !$0.isTrashed }
        unreadableCount = listing.unreadable.count
        try await reloadVaults()
        phase = .unlocked
        // The vault is on screen now: after an unlock, once the items could be read and the Emergency Kit, if it was
        // still to be saved, is confirmed; and after the app's own saves, syncs and imports (PRD F9.2). A change made
        // elsewhere, on a devices or vaults screen, is found within the driver's hour.
        if let breachChecks { breachChecks.vaultOpened(lockCount: await session.lockCount) }
    }

    /// The vaults and each shared vault's standing (PRD F2.1, F4.5).
    func reloadVaults() async throws {
        guard let session else { return }
        vaults = try await VaultRow.load(from: session)
        if let vaultFilter, !vaults.contains(where: { $0.id == vaultFilter }) { self.vaultFilter = nil }
    }

    /// The items the list shows: the chosen vault's, or every vault's.
    var listedItems: [Item] {
        guard let vaultFilter else { return items }
        return items.filter { $0.vaultID == vaultFilter }
    }

    func vault(_ id: UUID) -> VaultRow? {
        vaults.first { $0.id == id }
    }

    /// Why `vaultID` cannot be written to by this account now, or `nil` (PRD F4.5; §8.9). The session refuses such a
    /// write whatever the screen offers; this is what the screen says instead of offering it.
    func readOnlyReason(_ vaultID: UUID) -> String? {
        vault(vaultID)?.readOnlyReason
    }

    /// Where a new item goes: the vault the list shows, if this account may write to it, else Personal.
    var newItemVaultID: UUID? {
        if let vaultFilter, readOnlyReason(vaultFilter) == nil { return vaultFilter }
        return personalVaultID
    }

    /// Saves through the editor's model, which turns the session's refusal of a look-alike host into the questions
    /// the editor shows (PRD F11.7; `ItemEditorModel`). `false` when nothing was written: an error is in
    /// `errorMessage`, or `editor.prompts` is waiting for the person.
    func save(_ item: Item, with editor: ItemEditorModel, confirmed: Bool = false) async -> Bool {
        isWorking = true
        defer { isWorking = false }
        let stored = confirmed ? await editor.confirmAndSave() : await editor.save(item)
        errorMessage = editor.errorMessage
        guard stored != nil else { return false }
        await perform { try await self.reload() }
        return true
    }

    func trash(_ item: Item) async {
        guard let session else { return }
        await perform {
            try await session.trash(id: item.id)
            try await self.reload()
        }
    }

    /// PRD F1.5. An archived item stays in the list, marked, and out of AutoFill and the security report.
    func setArchived(_ archived: Bool, _ item: Item) async {
        guard let session else { return }
        await perform {
            try await session.setArchived(archived, id: item.id)
            try await self.reload()
        }
    }

    // MARK: Sync (PRD F7)

    var isSyncConfigured: Bool {
        session?.isSyncConfigured ?? false
    }

    func syncNow() async {
        #if DEBUG
            // Last, after the summary (or the error) is stored and the items reloaded: a rise means this sync is over.
            defer { uiTestSyncsFinished += 1 }
        #endif
        guard let session, session.isSyncConfigured else { return }
        lastSync = nil
        // `didLock` clears the summary (Z176), and a lock that lands during the awaits below has done so already: a
        // summary made across a lock is dropped, never stored after it (review of round 10, Z183).
        // With the session's own count, which moves in `lock()` itself (review of round 11, Z188).
        let mark = await lockSignal.mark(session)
        await perform {
            let report = try await session.syncAll()
            let devices = (try? await session.devices()) ?? []
            let names = Dictionary(
                devices.map { ($0.id, DeviceRow.reference($0)) }, uniquingKeysWith: { first, _ in first })
            let summary = await SyncSummary.loading(report, deviceNames: names, from: session)
            guard await self.lockSignal.unchanged(since: mark, in: session) else { return }
            self.lastSync = summary
            if self.phase == .unlocked { try await self.reload() }
        }
    }

    /// A sync notice's action (`SyncNotice.actions`), once the person has confirmed it, then a sync so that its effect
    /// shows (review of round 13, M3).
    func perform(_ action: SyncNoticeAction) async {
        guard let session, let summary = lastSync else { return }
        await perform { try await summary.perform(action, using: session) }
        await syncNow()
    }

    /// The person's choice between conflicting values (PRD F7.6); the values not chosen are discarded.
    func resolveConflict(_ item: Item, group: ItemGroup, choosing value: ItemGroupValue) async {
        guard let session else { return }
        await perform {
            try await session.resolveConflict(itemID: item.id, group: group, choosing: value)
            try await self.reload()
        }
    }

    #if DEBUG
        // MARK: UI-test hooks (Debug builds launched with --uitest only)

        /// The simulated other device renames every item, as if edited there.
        func renameOnOtherDevice() async {
            await onOtherDevice(AccessibilityID.Debug.peerRename, "Renamed on the other device.") { peer, kit in
                try await peer.renameItems(appending: " elsewhere", kit: kit)
            }
        }

        /// The other device joins the account, so the Devices screen has one to remove.
        func joinOtherDevice() async {
            await onOtherDevice(AccessibilityID.Debug.peerJoin, "The other device joined.") { peer, kit in
                try await peer.join(kit: kit)
            }
        }

        /// The other device changes the account password to `UITestPeer.changedPassword`.
        func changePasswordOnOtherDevice() async {
            let done = "The password was changed on the other device."
            await onOtherDevice(AccessibilityID.Debug.peerPassword, done) { peer, kit in
                try await peer.changePassword(kit: kit)
            }
        }

        /// The other device writes a version this one holds aside.
        func makeImplausibleEditOnOtherDevice() async {
            let done = "The other device made an implausible edit."
            await onOtherDevice(AccessibilityID.Debug.peerImplausible, done) { peer, kit in
                try await peer.makeImplausibleEdit(kit: kit)
            }
        }

        private func onOtherDevice(
            _ hook: String, _ done: String,
            _ body: @escaping @Sendable (UITestPeer, EmergencyKit) async throws -> Void
        ) async {
            await runHook(hook, done: done) { _ in
                let (uiTestPeer, session) = try self.uiTestPeerAndSession()
                let kit = try await self.uiTestKit(session)
                try await body(uiTestPeer, kit)
            }
        }

        /// Runs one UI-test hook, the action of the button whose identifier is `hook`, and reports each phase of it
        /// (docs/04-test-plan.md §5): `started`, from its first statement and before anything is awaited, so a test
        /// can tell a tap that began nothing from a hook still at work; then `succeeded` with `done`, or `failed`
        /// with the error, which `perform` also shows as ever. A hook that cannot run at all fails the same way,
        /// never silently. `body` is given its run's number, counted here and nowhere else.
        private func runHook(_ hook: String, done: String, _ body: @MainActor (_ run: Int) async throws -> Void) async {
            uiTestHookRuns += 1
            let run = uiTestHookRuns
            uiTestPeerStatus = "Started; not finished yet."
            uiTestHookReport = .init(run: run, hook: hook, phase: .started)
            await perform {
                do {
                    try await body(run)
                    self.uiTestHookEnded(run, hook: hook, phase: .succeeded, saying: done)
                } catch {
                    let words = "Failed: \(ErrorWording.message(for: error)) [\(error)]"
                    self.uiTestHookEnded(run, hook: hook, phase: .failed, saying: words)
                    throw error
                }
            }
        }

        /// Writes the end of run `run` to the status line, only if it is still the latest run begun: the line is the
        /// latest run's (docs/04-test-plan.md §5), and an earlier run that ends after a later one began (a sharing
        /// screen's hook buttons stay enabled while a hook works) would otherwise replace the later run's report, and
        /// the test following that run would read it as never started or never finished. Such an earlier run's
        /// failure still reaches the app's error line through `perform`. Every test's `runHook` waits for its run to
        /// end before the next tap, so on a passing run no end is dropped.
        private func uiTestHookEnded(
            _ run: Int, hook: String, phase: AccessibilityID.Debug.HookReport.Phase, saying words: String
        ) {
            guard run == uiTestHookRuns else { return }
            uiTestPeerStatus = words
            uiTestHookReport = .init(run: run, hook: hook, phase: phase)
        }

        /// Why a UI-test hook could not run, or did not get its result onto the screen.
        private enum UITestHookError: Error {
            /// No `UITestPeer` or no session: not a `--uitest` launch with a vault.
            case noPeer
            /// The household's acceptance with no invitation issued as text yet.
            case noInvitation
            /// The scanner stand-in found nothing on the other person's screen to scan.
            case nothingToScan
            /// The screen refused what it was handed: its own error line, after its refresh or the scan.
            case screenRefused(String)
            /// The screen's session stopped (its `.failed` step), with what the screen says.
            case screenStopped(String)
            /// The screen still waited for the other person after looking again this many times (one: one look reads
            /// their answer, `uiTestScreenTakesAnswer`).
            case screenStillWaiting(looks: Int)
            /// The screen did not take the scan: its step was unchanged afterwards (`cameraScanned`'s guard returned).
            case scanNotTaken
        }

        /// The kit for the other device, opened with the password the test launched with, or the one the other device
        /// changed it to (Z86: the kit needs the account password).
        private func uiTestKit(_ session: VaultSession) async throws -> EmergencyKit {
            let launched = ProcessInfo.processInfo.environment[UITestPeer.passwordVariable] ?? ""
            do {
                return try await session.emergencyKit(password: launched)
            } catch CryptoError.authenticationFailed {
                return try await session.emergencyKit(password: UITestPeer.changedPassword)
            }
        }

        /// The other person's account ID, for the invite screen's full code (`AccessibilityID.Invite.uiTestFill`):
        /// `fill` puts it in the field before the run reports `succeeded`.
        func uiTestFillHouseholdAccount(then fill: @MainActor (String) -> Void) async {
            await runHook(AccessibilityID.Invite.uiTestFill, done: "Filled in their account ID.") { _ in
                let (uiTestPeer, session) = try self.uiTestPeerAndSession()
                let accountID = try await uiTestPeer.householdAccountID(publishing: session.publicKeyBundle())
                fill(accountID.uuidString)
            }
        }

        /// The other person accepts the last invitation the app issued as text.
        func householdAcceptsInvitation() async {
            let done = "The other person accepted the invitation."
            await runHook(AccessibilityID.Debug.householdAccept, done: done) { _ in
                let (uiTestPeer, session) = try self.uiTestPeerAndSession()
                guard let invitation = self.uiTestInvitation else { throw UITestHookError.noInvitation }
                try await uiTestPeer.acceptInvitation(invitation, appBundle: session.publicKeyBundle())
            }
        }

        // MARK: The other person at a vault sharing code session (`UITestPeer`)

        // Each is a hook (`runHook`): its button is a `UITestHookButton`, and the screen takes the result inside the
        // run, so that `succeeded` means the screen has it, not only the other person: a code or a number filled in
        // (`then`/`fill`), their answer or invitation looked for until the screen's step moves on
        // (`uiTestScreenTakesAnswer`), a scan the screen took (`uiTestScan`).

        /// They type the vault sharing code the app shows; `screen` then takes their answer.
        func uiTestMemberJoins<Screen: SharingCodeScreen>(number: String, on screen: Screen) async {
            let done = "The household member typed the vault sharing code."
            await runHook(AccessibilityID.Debug.memberJoins, done: done) { _ in
                let (uiTestPeer, session) = try self.uiTestPeerAndSession()
                try await uiTestPeer.memberJoins(number: number, appBundle: session.publicKeyBundle())
                try await self.uiTestScreenTakesAnswer(screen)
            }
        }

        /// The scanner stand-in (`ScanCodeButton`, iOS): `payload` is what the other person's screen shows, handed to
        /// `screen` as the camera would hand it. The run succeeds only if the screen took it: its step moved on, to a
        /// step other than `.failed`, and it shows no error of the scan's (a wrong code with tries left is one; a line
        /// left from before the scan is not). Nothing to scan fails the run too.
        func uiTestScan<Screen: SharingCodeScreen>(
            _ payload: @MainActor () async throws -> String?, into screen: Screen
        ) async {
            await runHook(AccessibilityID.Debug.scanMember, done: "Scanned their screen.") { _ in
                guard let shown = try await payload() else { throw UITestHookError.nothingToScan }
                let before = (step: screen.step, error: screen.errorMessage)
                await screen.cameraScanned(shown)
                if let failure = screen.failureMessage { throw UITestHookError.screenStopped(failure) }
                // The screen writes its error line on every scan it takes; one it did not take (its step guard
                // returned) leaves the line as it was. So only a line that changed, or any line once the step has
                // moved, is the scan's refusal; an earlier line (a typed code's "tries left") is not blamed.
                if let message = screen.errorMessage, message != before.error || screen.step != before.step {
                    throw UITestHookError.screenRefused(message)
                }
                guard screen.step != before.step else { throw UITestHookError.scanNotTaken }
            }
        }

        /// What the other person's screen shows for the app to scan (`UITestPeer.memberScanPayload`).
        func uiTestMemberScanPayload() async throws -> String? {
            let (uiTestPeer, session) = try uiTestPeerAndSession()
            return try await uiTestPeer.memberScanPayload(appBundle: session.publicKeyBundle())
        }

        /// The six digits their screen shows now, handed to `fill` for the screen's field.
        func uiTestMemberCode(then fill: @MainActor (String) -> Void) async {
            let done = "Filled in the confirmation code from their screen."
            await runHook(AccessibilityID.Debug.fillMemberCode, done: done) { _ in
                let (uiTestPeer, _) = try self.uiTestPeerAndSession()
                let code = try await uiTestPeer.memberCode()
                fill(code)
            }
        }

        /// They type the six digits the app's screen shows.
        func uiTestMemberTypes(code: String) async {
            let done = "The household member typed the confirmation code."
            await runHook(AccessibilityID.Debug.memberTypes, done: done) { _ in
                let (uiTestPeer, _) = try self.uiTestPeerAndSession()
                try await uiTestPeer.memberTypes(code: code)
            }
        }

        func uiTestMemberAcceptsSessionInvitation() async {
            let done = "The other person accepted the invitation."
            await runHook(AccessibilityID.Debug.memberAcceptsSession, done: done) { _ in
                let (uiTestPeer, _) = try self.uiTestPeerAndSession()
                try await uiTestPeer.memberAcceptsSessionInvitation()
            }
        }

        /// They share a vault of their own and start a session; `show` puts its number and QR code's payload on the
        /// screen. Their screen then looks for this device's answer outside the run; if it stops without one, the
        /// reason reaches the status line (`uiTestMemberStoppedLooking`).
        func uiTestMemberStartsSession(then show: @MainActor (_ number: String, _ payload: String) -> Void) async {
            let done = "The household member started a vault sharing code session."
            await runHook(AccessibilityID.Debug.memberStarts, done: done) { run in
                let (uiTestPeer, session) = try self.uiTestPeerAndSession()
                let started = try await uiTestPeer.memberStartsSession(appBundle: session.publicKeyBundle()) {
                    [weak self] reason in self?.uiTestMemberStoppedLooking(reason, run: run)
                }
                show(started.number, started.payload)
                // Stopped already, while this run awaited: the run fails itself, as `uiTestMemberStoppedLooking`
                // leaves a run that has not ended to do.
                if let stopped = self.uiTestMemberStopped { throw UITestPeer.Failure.memberStoppedLooking(stopped) }
            }
        }

        /// The household member's screen stopped looking for this device's answer, after the `memberStarts` run `run`
        /// started it: the reason is kept on the status line for the rest of the launch (`uiTestStatusLine`), whatever
        /// runs after; and if `run` is still the last run begun and has ended, its report becomes `failed`. A later
        /// run's report is left alone (it is that run's to end), and so is one not ended yet (its body throws the kept
        /// reason).
        private func uiTestMemberStoppedLooking(_ reason: String, run: Int) {
            uiTestMemberStopped = reason
            guard let report = uiTestHookReport, report.run == run, report.phase != .started else { return }
            uiTestPeerStatus = "Failed after it ended."
            uiTestHookReport = .init(run: run, hook: AccessibilityID.Debug.memberStarts, phase: .failed)
        }

        /// The status line's words (`UITestHookStatus`): what the last hook did, and, once the household member's
        /// screen has stopped looking for this device's answer, why, unless the words say it already (a member hook
        /// failed by it).
        var uiTestStatusLine: String? {
            guard let status = uiTestPeerStatus else { return nil }
            guard let stopped = uiTestMemberStopped, !status.contains(stopped) else { return status }
            return "\(status) The household member's screen stopped looking for this device's answer: \(stopped)."
        }

        /// They invite the app's account inside the session; `screen` then takes the invitation.
        func uiTestMemberInvites<Screen: SharingCodeScreen>(on screen: Screen) async {
            await runHook(AccessibilityID.Debug.memberInvites, done: "The household member sent the invitation.") { _ in
                let (uiTestPeer, _) = try self.uiTestPeerAndSession()
                try await uiTestPeer.memberInvites()
                try await self.uiTestScreenTakesAnswer(screen)
            }
        }

        /// Returns once `screen` has taken what the other person just did (their answer, their invitation): its step
        /// has left waiting. The screen's own timer refresh, if one is running, may have read the board before they
        /// acted, so it is let finish first; then, if the step is still waiting, the screen looks once more. One look
        /// is enough: the other person's step has returned, so what it wrote to the in-memory sharing board is there
        /// (`memberJoins` only writes there; `memberInvites` has also synced, through `UITestPeer.checkPublished`), and
        /// the look reads it; and the look is not skipped, since the screen is idle (its `refresh` guards on
        /// `isWorking`) and nothing is awaited between the idle wait, the check and the call, all on the main actor, so
        /// no timer refresh can start in between. Each screen's `refresh` reads the whole answer in that one call
        /// (`AcceptInvitationModel`'s looks for their code again itself, then for the invitation). So a screen still
        /// waiting after it is a regression, never absorbed by looking again: it fails the run, as do a refresh the
        /// screen refused (its error line) and a session that stopped (`.failed`), each with the reason
        /// (docs/04-test-plan.md §5).
        private func uiTestScreenTakesAnswer<Screen: SharingCodeScreen>(_ screen: Screen) async throws {
            await uiTestUntilIdle(screen)
            if screen.isWaiting {
                await screen.refresh()
                if let message = screen.errorMessage { throw UITestHookError.screenRefused(message) }
                await uiTestUntilIdle(screen)
                if screen.isWaiting { throw UITestHookError.screenStillWaiting(looks: 1) }
            }
            if let failure = screen.failureMessage { throw UITestHookError.screenStopped(failure) }
        }

        /// Returns once `screen` runs none of its steps, woken by each change of `isWorking` (Observation), never by a
        /// timer.
        private func uiTestUntilIdle<Screen: SharingCodeScreen>(_ screen: Screen) async {
            while screen.isWorking {
                await withCheckedContinuation { (changed: CheckedContinuation<Void, Never>) in
                    withObservationTracking {
                        _ = screen.isWorking
                    } onChange: {
                        changed.resume()
                    }
                }
            }
        }

        /// The household and the app's session, or the reason a hook cannot run: not a `--uitest` launch with a vault.
        private func uiTestPeerAndSession() throws -> (UITestPeer, VaultSession) {
            guard let uiTestPeer, let session else { throw UITestHookError.noPeer }
            return (uiTestPeer, session)
        }
    #endif

    /// What the scanner stand-in reads in a `--uitest` launch (the household member's screen); `nil` in every other
    /// build, where only the camera scans.
    func uiTestScanPayload() async throws -> String? {
        #if DEBUG
            return try await uiTestMemberScanPayload()
        #else
            return nil
        #endif
    }

    // MARK: Errors

    private func perform(_ body: @MainActor () async throws -> Void) async {
        recordActivity()
        isWorking = true
        defer { isWorking = false }
        errorMessage = nil
        do {
            try await body()
        } catch {
            show(error)
        }
    }

    private func show(_ error: Error) {
        if case VaultError.locked = error {
            didLock(.requested)
        }
        errorMessage = ErrorWording.message(for: error)
    }
}

extension AppModel: LockSensitive {
    /// The last sync's summary names items and vaults by title (Z171): whatever locked the session, it goes (Z176).
    func dropOnLock() {
        lastSync = nil
    }
}
