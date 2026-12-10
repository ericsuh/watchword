import XCTest

/// Milestone 2–4 UI tests, run on iOS and macOS (docs/04-test-plan.md §5): a vault is created, renamed, shared, and
/// another person invited to it with a vault sharing code (PRD F2.1, F4.1, F4.2; ADR 0010); the same with a scan in
/// each direction; and this account joining the other person's vault. The other person is `UITestPeer`'s second
/// account, driven from the sharing screens' Debug-only buttons, which stand in for a person reading digits off a
/// screen, typing them, or holding up their phone; it runs in the same process over the shared in-memory transport,
/// directory and board, so the session, the pins, the membership chain and the grant are the real ones.
final class VaultSharingTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        executionTimeAllowance = 600
    }

    /// The members list, once the other person is on it, with the role they were given.
    @MainActor
    private func expectMember(in app: XCUIApplication, vault: String, role: String) {
        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.row(vault), at: .either)
        let member = app.descendants(matching: .any).matching(
            NSPredicate(
                format: "identifier BEGINSWITH %@ AND NOT identifier ENDSWITH %@", "vault.member.Member ", ".role")
        ).firstMatch
        // On a timeout, the status line (read from Settings, since the vault's screen has none) says how the last
        // hook ended.
        app.waitForStep(member, named: "a member of \(vault)", within: 15, statusIn: .settings)
        let shown = app.descendants(matching: .any).matching(
            NSPredicate(format: "identifier BEGINSWITH %@ AND identifier ENDSWITH %@", "vault.member.Member ", ".role")
        ).firstMatch
        XCTAssertEqual(shown.displayedText, role)
        app.closeScreen()
    }

    /// Creates, renames and shares a vault, and opens its invitation screen.
    @MainActor
    private func sharedVault(_ app: XCUIApplication, named name: String) {
        app.openScreen(AccessibilityID.Settings.vaults)
        XCTAssertTrue(app.element(AccessibilityID.Vaults.row("Personal")).appears(within: 10))
        app.tap(AccessibilityID.Vaults.add, at: .outsideForm)
        app.enter("Household", into: AccessibilityID.Vaults.newName, at: .top)
        app.tap(AccessibilityID.Vaults.create, at: .outsideForm)
        app.tap(AccessibilityID.Vaults.row("Household"), at: .either)
        if name != "Household" {
            app.tap(AccessibilityID.Vault.rename, at: .top)
            let field = app.reveal(AccessibilityID.Vault.renameField, at: .top)
            field.click()
            field.clearAndType(name)
            app.tap(AccessibilityID.Vault.renameSave, at: .outsideForm)
            app.waitForText(name, in: AccessibilityID.Vault.name, timeout: 10)
        }
        app.tap(AccessibilityID.Vault.share, at: .either)
        app.confirm("Share")
        XCTAssertTrue(app.element(AccessibilityID.Vault.member("You")).appears(within: 10))
        app.tap(AccessibilityID.Vault.invite, at: .either)
    }

    @MainActor
    func testCreateRenameShareAndInviteWithAVaultSharingCode() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        // The household member checks the owner's signatures against its registry, which the first sync publishes.
        app.openSettings()
        // With nothing to send yet, the first sync's line may say only "Up to date."; every line ends in a full stop.
        app.syncNow(expecting: ".")

        step("vaults: create, rename, share")
        sharedVault(app, named: "Family")

        // The vault sharing code: nothing to choose before both codes are checked.
        step("invite: show the code")
        app.tap(AccessibilityID.Invite.startSession, at: .top)
        XCTAssertTrue(app.element(AccessibilityID.Invite.number).appears(within: 15), app.debugDescription)
        XCTAssertFalse(app.element(AccessibilityID.Invite.send).isPresent, "a role offered before the check")
        app.runHook(AccessibilityID.Debug.memberJoins, at: .below, expecting: "typed the vault sharing code")
        step("invite: type their code, one wrong first")
        app.waitForStep(AccessibilityID.Invite.typedCode, within: 15)
        app.enter("000000", into: AccessibilityID.Invite.typedCode, at: .top)
        app.tap(AccessibilityID.Invite.confirmCode, at: .top)
        app.waitForText("tries left", in: "error", timeout: 10)
        app.runHook(AccessibilityID.Debug.fillMemberCode, at: .below, expecting: "confirmation code from their screen")
        app.tapWhenEnabled(AccessibilityID.Invite.confirmCode, at: .top)
        step("invite: their code matched; they type this one")
        app.waitForStep(AccessibilityID.Invite.ownCode, within: 15)
        app.waitForText("Inviting the account", in: AccessibilityID.Invite.invitee, timeout: 10)
        app.runHook(AccessibilityID.Debug.memberTypes, at: .top, expecting: "typed the confirmation code")
        app.tap(AccessibilityID.Invite.send, at: .top)
        app.waitForStep(AccessibilityID.Invite.sent, within: 15)
        step("the other person joins")
        app.runHook(AccessibilityID.Debug.memberAcceptsSession, at: .top, expecting: "accepted the invitation")
        app.closeScreen()

        expectMember(in: app, vault: "Family", role: "Can edit")
    }

    #if os(iOS)
        /// The scan in each direction (ADR 0010, Scanning): this device reads the other person's screen in place of
        /// typing their code, through the scanner stand-in a `--uitest` launch has in place of the camera, and the other
        /// person types this device's code. iPhone and iPad only: a Mac shows codes and scans none, and has no stand-in.
        @MainActor
        func testInviteByScanningTheirScreen() throws {
            step("launch")
            let app = XCUIApplication.launchedWithAccount()
            app.openSettings()
            app.syncNow(expecting: ".")
            sharedVault(app, named: "Household")

            app.tap(AccessibilityID.Invite.startSession, at: .top)
            XCTAssertTrue(app.element(AccessibilityID.Invite.qr).appears(within: 15), app.debugDescription)
            app.runHook(AccessibilityID.Debug.memberJoins, at: .below, expecting: "typed the vault sharing code")
            step("scan their screen")
            app.waitForStep(AccessibilityID.Debug.scanMember, within: 15)
            app.runHook(AccessibilityID.Debug.scanMember, at: .below, expecting: "Scanned their screen")
            app.waitForStep(AccessibilityID.Invite.ownCode, within: 15)
            app.runHook(AccessibilityID.Debug.memberTypes, at: .top, expecting: "typed the confirmation code")
            app.tap(AccessibilityID.Invite.send, at: .top)
            app.waitForStep(AccessibilityID.Invite.sent, within: 15)
            app.runHook(AccessibilityID.Debug.memberAcceptsSession, at: .top, expecting: "accepted the invitation")
            app.closeScreen()

            expectMember(in: app, vault: "Household", role: "Can edit")
        }
    #endif

    #if os(iOS)
        /// The joiner's scan (ADR 0010, Scans; V18, V34): this device reads the other person's screen, which names
        /// nothing until their device has revealed; the screen then names the account check of the keys it read, which
        /// their screen shows on every step, and pins it only on the person's yes. iPhone and iPad only, as above.
        @MainActor
        func testJoinByScanningTheirScreen() throws {
            step("launch")
            let app = XCUIApplication.launchedWithAccount()
            app.openSettings()
            app.syncNow(expecting: ".")
            app.openScreen(AccessibilityID.Settings.vaults)
            app.tap(AccessibilityID.Vaults.accept, at: .either)

            step("scan their screen")
            XCTAssertTrue(app.element(AccessibilityID.Accept.number).appears(within: 10), app.debugDescription)
            app.runHook(
                AccessibilityID.Debug.memberStarts, at: .below, expecting: "started a vault sharing code session")
            app.waitForStep(AccessibilityID.Debug.scanMember, within: 10)
            app.runHook(AccessibilityID.Debug.scanMember, at: .below, expecting: "Scanned their screen")
            step("the scan names their account check; they type this device's code; say it is theirs")
            app.waitForStep(AccessibilityID.Accept.scannedAccount, within: 20)
            // This device's own account check is the form's last row, under the scan's question and the stand-in's
            // buttons: on an iPhone it is below the fold, and a grouped form on iOS builds rows only as they scroll
            // into view, so it is scrolled to before it is asked about (CI run 44387442462 asked with `exists`).
            // `reveal` waits for it as it scrolls, and a failure there carries the status line too.
            app.reveal(AccessibilityID.Accept.ownAccount, at: .below, mayBeDisabled: true)
            app.runHook(AccessibilityID.Debug.memberTypes, at: .top, expecting: "typed the confirmation code")
            app.tapWhenEnabled(AccessibilityID.Accept.confirmScan, at: .top)
            app.waitForStep(AccessibilityID.Accept.awaitingInvitation, within: 15)
            step("their invitation arrives; join")
            app.runHook(AccessibilityID.Debug.memberInvites, at: .below, expecting: "sent the invitation")
            app.waitForStep(AccessibilityID.Accept.confirmText, within: 20)
            app.tap(AccessibilityID.Accept.join, at: .top)
            app.waitForStep(AccessibilityID.Accept.joined, within: 20)
            app.closeScreen()
        }
    #endif

    /// This account joins a vault the other person shares: their number typed here (or their screen scanned), each
    /// types the other's six digits, and their invitation arrives inside the session.
    @MainActor
    func testJoinAnotherPersonsVaultWithAVaultSharingCode() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.openSettings()
        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.accept, at: .either)

        step("their code, typed")
        XCTAssertTrue(app.element(AccessibilityID.Accept.number).appears(within: 10), app.debugDescription)
        app.runHook(AccessibilityID.Debug.memberStarts, at: .below, expecting: "started a vault sharing code session")
        app.tapWhenEnabled(AccessibilityID.Accept.joinWithNumber, at: .top)
        step("their device reveals; each types the other's code")
        app.waitForStep(AccessibilityID.Accept.ownCode, within: 20)
        app.runHook(AccessibilityID.Debug.memberTypes, at: .below, expecting: "typed the confirmation code")
        app.runHook(AccessibilityID.Debug.fillMemberCode, at: .below, expecting: "confirmation code from their screen")
        app.tapWhenEnabled(AccessibilityID.Accept.confirmCode, at: .top)
        app.waitForStep(AccessibilityID.Accept.awaitingInvitation, within: 15)
        step("their invitation arrives; join")
        app.runHook(AccessibilityID.Debug.memberInvites, at: .below, expecting: "sent the invitation")
        app.waitForStep(AccessibilityID.Accept.confirmText, within: 20)
        app.tap(AccessibilityID.Accept.join, at: .top)
        app.waitForStep(AccessibilityID.Accept.joined, within: 20)
        app.closeScreen()

        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        let joinedRow = AccessibilityID.Vaults.row("Shared by the household member")
        app.waitForStep(app.element(joinedRow), named: joinedRow, target: joinedRow, within: 20, statusIn: .settings)
        app.closeScreen()
    }
}
