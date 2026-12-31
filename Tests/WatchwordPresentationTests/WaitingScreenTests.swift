import Foundation
import Testing
import WatchwordCrypto
import WatchwordKit
import WatchwordSharing
import WatchwordTestSupport

@testable import WatchwordPresentation

/// Looking for the other person's device while a sharing screen waits (`refreshWhileWaiting`). A look that came after
/// the wait was over took a finished step back to waiting (the first Mac run's UI tests).
@Suite("Screen models: waiting for the other device")
@MainActor
struct WaitingScreenTests {
    /// Waits for `looks` looks, or for ever.
    final class Screen: WaitingScreen {
        var isWaiting = true
        private(set) var looks = 0
        private let enough: Int

        init(enough: Int = .max) { self.enough = enough }

        func refresh() async {
            looks += 1
            if looks == enough { isWaiting = false }
        }
    }

    @Test("a screen that waits looks every two seconds until it has its answer")
    func looks() async throws {
        let screen = Screen(enough: 3)
        let sleep = SteppedSleep()
        let waiting = Task { await refreshWhileWaiting(screen) { try await sleep.sleep($0) } }
        for look in 0..<3 {
            #expect(try await sleep.next() == 2)
            #expect(screen.looks == look)
            await sleep.wake()
        }
        await waiting.value
        #expect(screen.looks == 3)
        #expect(await sleep.durations.count == 3)
    }

    @Test("a screen that does not wait never looks")
    func notWaiting() async throws {
        let screen = Screen()
        screen.isWaiting = false
        let sleep = SteppedSleep()
        await refreshWhileWaiting(screen) { try await sleep.sleep($0) }
        #expect(screen.looks == 0)
        #expect(await sleep.durations.isEmpty)
    }

    @Test("a step that ended while the timer slept is not looked at again")
    func movedOn() async throws {
        let screen = Screen()
        let sleep = SteppedSleep()
        let waiting = Task { await refreshWhileWaiting(screen) { try await sleep.sleep($0) } }
        _ = try await sleep.next()
        screen.isWaiting = false
        await sleep.wake()
        await waiting.value
        #expect(screen.looks == 0)
    }

    /// With a sleep that throws at the cancellation, and with one that had run out just before it.
    @Test("a wait that was cancelled looks no more, whether or not its sleep noticed", arguments: [true, false])
    func cancelled(noticing: Bool) async throws {
        // One look too many ends the wait, so that it is the count that says so and not a test that never ends.
        let screen = Screen(enough: 1)
        let sleep = SteppedSleep(noticingCancellation: noticing)
        let waiting = Task { await refreshWhileWaiting(screen) { try await sleep.sleep($0) } }
        _ = try await sleep.next()
        waiting.cancel()
        await sleep.wake()
        await waiting.value
        #expect(screen.looks == 0)
    }

    /// A timer that fails at once would otherwise have the screen look without a pause.
    @Test("a sleep that fails ends the wait, although nobody cancelled it")
    func sleepFails() async {
        struct NoTimer: Error {}
        let screen = Screen(enough: 1)
        await refreshWhileWaiting(screen) { _ in throw NoTimer() }
        #expect(screen.looks == 0)
    }

    /// The invitation is found, and the person goes back to the start while its owner is looked up: the screen stays
    /// where they went.
    @Test("an invitation found after the person moved on is not put on the screen")
    func declinedDuringTheLookUp() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 921)
        let invitee = try await household.account(seed: 922)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        let directory = InterruptedDirectory(base: household.directory)
        await invitee.session.configureSharing(
            SharingSettings(
                state: invitee.state, contacts: invitee.contacts, directory: directory,
                shareAccess: invitee.shareAccess, board: household.board))

        let invitation = InvitationModel(vaultID: vaultID, context: ContextProbe().context(owner.session))
        let accept = AcceptInvitationModel(context: ContextProbe().context(invitee.session))
        await invitation.startSession()
        guard case .showCode(let number, _) = invitation.step else {
            Issue.record("expected the vault sharing code, got \(invitation.step)")
            return
        }
        accept.numberText = number
        await accept.joinWithNumber()
        await invitation.refresh()
        await accept.refresh()
        guard case .showCodeAndType(let inviteeCode, _, _) = accept.step else {
            Issue.record("expected the invitee's code, got \(accept.step)")
            return
        }
        invitation.typedCode = inviteeCode
        await invitation.confirmTheirCode()
        guard case .chooseRole(let ownerCode?, _) = invitation.step else {
            Issue.record("expected the role step, got \(invitation.step)")
            return
        }
        await invitation.invite()
        accept.typedCode = ownerCode
        await accept.confirmTheirCode()
        guard case .awaitingInvitation = accept.step else {
            Issue.record("expected to wait for the invitation, got \(accept.step)")
            return
        }

        await directory.interrupt { await accept.decline() }
        await accept.refresh()
        #expect(await directory.wasInterrupted)
        #expect(accept.step == .enterNumber && accept.errorMessage == nil)
        await accept.confirmJoin()
        #expect(accept.step == .enterNumber)
    }

    /// The person scans the owner of an invitation kept for them, says it is them, and takes it back while the owner is
    /// looked up: they are not asked to join after all.
    @Test("a kept invitation is not offered again to a person who said no while its owner was looked up")
    func declinedWhileTheOwnerIsChecked() async throws {
        let household = SharedVaultHousehold()
        let home = try await household.household(roles: [.administrator], seed: 931)
        let invitee = try await household.account(seed: 939)
        let directory = InterruptedDirectory(base: household.directory)
        await invitee.session.configureSharing(
            SharingSettings(
                state: invitee.state, contacts: invitee.contacts, directory: directory,
                shareAccess: invitee.shareAccess, board: household.board))
        let administrator = home.members[0].session
        let accept = AcceptInvitationModel(context: ContextProbe().context(invitee.session))

        accept.numberText = try #require(try await administrator.startSharingCodeSession().number)
        await accept.joinWithNumber()
        _ = try await administrator.refreshSharingCodeSession()
        await accept.refresh()
        let checked = try await administrator.enterSharingCode(try #require(accept.status?.ownCode))
        accept.typedCode = try #require(checked.ownCode)
        await accept.confirmTheirCode()
        _ = try await administrator.inviteThroughSharingCode(to: home.vaultID, as: .readWrite, checked: checked)
        try await administrator.sync()
        await accept.refresh()
        await accept.checkOwner()
        #expect(accept.checkingOwner == home.owner.accountID)

        let shown = try await home.owner.session.startSharingCodeSession()
        await accept.cameraScanned(try #require(shown.scanPayload))
        _ = try await home.owner.session.refreshSharingCodeSession()
        await accept.refresh()
        guard case .confirmScan = accept.step else {
            Issue.record("expected the scan to name its account, got \(accept.step) \(accept.errorMessage ?? "")")
            return
        }
        await directory.interrupt { await accept.decline() }
        await accept.confirmScannedAccount()
        #expect(await directory.wasInterrupted)
        #expect(accept.step == .enterNumber && accept.errorMessage == nil)
        #expect(accept.checkingOwner == nil)
        await accept.confirmJoin()
        #expect(accept.step == .enterNumber)
    }

    @Test("a pasted invitation is not put on the screen of a person who went back meanwhile")
    func declinedDuringTheRead() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 941)
        let invitee = try await household.account(seed: 942)
        let directory = InterruptedDirectory(base: household.directory)
        await invitee.session.configureSharing(
            SharingSettings(
                state: invitee.state, contacts: invitee.contacts, directory: directory,
                shareAccess: invitee.shareAccess, board: household.board))
        let accept = AcceptInvitationModel(context: ContextProbe().context(invitee.session))
        await accept.useFullCode()
        accept.codeText = SharingCodes.text(for: Invitation(vaultID: UUID(), ownerAccountID: owner.accountID))
        await directory.interrupt { await accept.decline() }
        await accept.read()
        #expect(await directory.wasInterrupted)
        #expect(accept.step == .enterNumber && accept.errorMessage == nil)
    }
}

/// A key directory at whose next look-up something else happens first.
private actor InterruptedDirectory: KeyBundleDirectory {
    private let base: InMemoryKeyBundleDirectory
    private var next: (@Sendable () async -> Void)?
    private(set) var wasInterrupted = false

    init(base: InMemoryKeyBundleDirectory) { self.base = base }

    func interrupt(_ body: @escaping @Sendable () async -> Void) { next = body }

    func publishedBundle(for accountID: UUID) async throws -> [UInt8]? {
        if let next {
            self.next = nil
            await next()
            wasInterrupted = true
        }
        return await base.publishedBundle(for: accountID)
    }
}
