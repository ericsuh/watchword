import XCTest

/// Milestone 2–4 UI tests, run on iOS and macOS (docs/04-test-plan.md §5): a vault is created, renamed and shared;
/// another person is invited to one with a vault sharing code (PRD F2.1, F4.1, F4.2; ADR 0010), and with a scan in
/// each direction; and this account joins the other person's vault. The other person is `UITestPeer`'s second
/// account, driven from the sharing screens' Debug-only buttons, which stand in for a person reading digits off a
/// screen, typing them, or holding up their phone; it runs in the same process over the shared in-memory transport,
/// directory and board, so the session, the pins, the membership chain and the grant are the real ones.
final class VaultSharingTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    /// The members list, once the other person is on it, with the role they were given.
    @MainActor
    private func expectMember(in app: XCUIApplication, vault: String, role: String) {
        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.row(vault))
        let member = app.descendants(matching: .any).matching(
            NSPredicate(
                format: "identifier BEGINSWITH %@ AND NOT identifier ENDSWITH %@", "vault.member.Member ", ".role")
        ).firstMatch
        XCTAssertTrue(member.appears(within: 15), app.debugDescription)
        let shown = app.descendants(matching: .any).matching(
            NSPredicate(format: "identifier BEGINSWITH %@ AND identifier ENDSWITH %@", "vault.member.Member ", ".role")
        ).firstMatch
        XCTAssertEqual(shown.displayedText, role)
        app.closeScreen()
    }

    /// Creates the vault "Household" and opens it.
    @MainActor
    private func createdVault(_ app: XCUIApplication) {
        app.openScreen(AccessibilityID.Settings.vaults)
        XCTAssertTrue(app.element(AccessibilityID.Vaults.row("Personal")).appears(within: 10))
        app.tap(AccessibilityID.Vaults.add)
        app.enter("Household", into: AccessibilityID.Vaults.newName)
        app.tap(AccessibilityID.Vaults.create)
        app.tap(AccessibilityID.Vaults.row("Household"))
    }

    /// Shares the open vault: this account is its only member until someone is invited.
    @MainActor
    private func shareOpenVault(_ app: XCUIApplication) {
        app.tap(AccessibilityID.Vault.share)
        app.confirm("Share")
        XCTAssertTrue(app.element(AccessibilityID.Vault.member("You")).appears(within: 10))
    }

    /// Creates and shares the vault "Household", and opens its invitation screen.
    @MainActor
    private func sharedVault(_ app: XCUIApplication) {
        createdVault(app)
        shareOpenVault(app)
        app.tap(AccessibilityID.Vault.invite)
    }

    /// A vault is created, renamed and shared, and keeps its new name through a sync (PRD F2.1, F4.1). The invitation
    /// is `testInviteWithAVaultSharingCode`'s: one test proved both until the two flows together ran into the
    /// execution-time allowance on an iOS leg (docs/04-test-plan.md §5.2).
    @MainActor
    func testCreateRenameAndShareAVault() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.openSettings()

        step("vaults: create, rename")
        createdVault(app)
        app.tap(AccessibilityID.Vault.rename)
        let field = app.reveal(AccessibilityID.Vault.renameField, as: .textField)
        field.click()
        field.clearAndType("Family")
        app.tap(AccessibilityID.Vault.renameSave)
        app.waitForText("Family", in: AccessibilityID.Vault.name, timeout: 10)

        step("vaults: share; the name survives a sync")
        shareOpenVault(app)
        app.closeScreen()
        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.row("Family"))
        app.waitForText("Family", in: AccessibilityID.Vault.name, timeout: 10)
        XCTAssertTrue(app.element(AccessibilityID.Vault.member("You")).appears(within: 10), app.debugDescription)
        app.closeScreen()
    }

    /// Another person is invited to a shared vault with a vault sharing code, one wrong code typed first, and joins
    /// (PRD F4.2; ADR 0010).
    @MainActor
    func testInviteWithAVaultSharingCode() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        // The household member checks the owner's signatures against its registry, which the first sync publishes.
        app.openSettings()
        // With nothing to send yet, the first sync's line may say only "Up to date."; every line ends in a full stop.
        app.syncNow(expecting: ".")

        step("vaults: create, share")
        sharedVault(app)

        // The vault sharing code: nothing to choose before both codes are checked.
        step("invite: show the code")
        app.tap(AccessibilityID.Invite.startSession)
        XCTAssertTrue(app.element(AccessibilityID.Invite.number).appears(within: 15), app.debugDescription)
        XCTAssertFalse(
            app.element(AccessibilityID.Invite.send, as: .button).isPresent, "a role offered before the check")
        app.tap(AccessibilityID.Debug.memberJoins)
        step("invite: type their code, one wrong first")
        XCTAssertTrue(
            app.element(AccessibilityID.Invite.typedCode, as: .textField).appears(within: 15), app.debugDescription)
        app.enter("000000", into: AccessibilityID.Invite.typedCode)
        app.tap(AccessibilityID.Invite.confirmCode)
        app.waitForText("tries left", in: "error", as: .staticText, timeout: 10)
        app.tap(AccessibilityID.Debug.fillMemberCode)
        app.tapWhenEnabled(AccessibilityID.Invite.confirmCode)
        step("invite: their code matched; they type this one")
        XCTAssertTrue(app.element(AccessibilityID.Invite.ownCode).appears(within: 15), app.debugDescription)
        app.waitForText("Inviting the account", in: AccessibilityID.Invite.invitee, timeout: 10)
        app.tap(AccessibilityID.Debug.memberTypes)
        app.tap(AccessibilityID.Invite.send)
        XCTAssertTrue(app.element(AccessibilityID.Invite.sent).appears(within: 15), app.debugDescription)
        step("the other person joins")
        app.runHook(AccessibilityID.Debug.memberAcceptsSession, expecting: "accepted the invitation")
        app.closeScreen()

        expectMember(in: app, vault: "Household", role: "Can edit")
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
            sharedVault(app)

            app.tap(AccessibilityID.Invite.startSession)
            XCTAssertTrue(app.element(AccessibilityID.Invite.qr).appears(within: 15), app.debugDescription)
            app.tap(AccessibilityID.Debug.memberJoins)
            step("scan their screen")
            XCTAssertTrue(
                app.element(AccessibilityID.Debug.scanMember, as: .button).appears(within: 15), app.debugDescription)
            app.tap(AccessibilityID.Debug.scanMember)
            XCTAssertTrue(app.element(AccessibilityID.Invite.ownCode).appears(within: 15), app.debugDescription)
            app.tap(AccessibilityID.Debug.memberTypes)
            app.tap(AccessibilityID.Invite.send)
            XCTAssertTrue(app.element(AccessibilityID.Invite.sent).appears(within: 15), app.debugDescription)
            app.runHook(AccessibilityID.Debug.memberAcceptsSession, expecting: "accepted the invitation")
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
            app.tap(AccessibilityID.Vaults.accept)

            step("scan their screen")
            XCTAssertTrue(
                app.element(AccessibilityID.Accept.number, as: .textField).appears(within: 10), app.debugDescription)
            app.tap(AccessibilityID.Debug.memberStarts)
            XCTAssertTrue(
                app.element(AccessibilityID.Debug.scanMember, as: .button).appears(within: 10), app.debugDescription)
            app.tap(AccessibilityID.Debug.scanMember)
            step("the scan names their account check; they type this device's code; say it is theirs")
            XCTAssertTrue(app.element(AccessibilityID.Accept.scannedAccount).appears(within: 20), app.debugDescription)
            // This device's own account check is the form's last row, under the scan's question and the stand-in's
            // buttons: on an iPhone it is below the fold, and a grouped form on iOS builds rows only as they scroll
            // into view, so it is scrolled to before it is asked about (CI run 44387442462 asked with `exists`).
            let ownAccount = app.reveal(
                AccessibilityID.Accept.ownAccount, as: .staticText, at: .below, mayBeDisabled: true)
            XCTAssertTrue(ownAccount.appears(within: 5), app.debugDescription)
            app.tap(AccessibilityID.Debug.memberTypes)
            app.tapWhenEnabled(AccessibilityID.Accept.confirmScan)
            XCTAssertTrue(
                app.element(AccessibilityID.Accept.awaitingInvitation).appears(within: 15), app.debugDescription)
            step("their invitation arrives; join")
            app.tap(AccessibilityID.Debug.memberInvites)
            XCTAssertTrue(
                app.element(AccessibilityID.Accept.confirmText, as: .staticText).appears(within: 20),
                app.debugDescription)
            app.tap(AccessibilityID.Accept.join)
            XCTAssertTrue(app.element(AccessibilityID.Accept.joined).appears(within: 20), app.debugDescription)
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
        app.tap(AccessibilityID.Vaults.accept)

        step("their code, typed")
        XCTAssertTrue(
            app.element(AccessibilityID.Accept.number, as: .textField).appears(within: 10), app.debugDescription)
        app.tap(AccessibilityID.Debug.memberStarts)
        app.tapWhenEnabled(AccessibilityID.Accept.joinWithNumber)
        step("their device reveals; each types the other's code")
        XCTAssertTrue(app.element(AccessibilityID.Accept.ownCode).appears(within: 20), app.debugDescription)
        app.tap(AccessibilityID.Debug.memberTypes)
        app.tap(AccessibilityID.Debug.fillMemberCode)
        app.tapWhenEnabled(AccessibilityID.Accept.confirmCode)
        XCTAssertTrue(app.element(AccessibilityID.Accept.awaitingInvitation).appears(within: 15), app.debugDescription)
        step("their invitation arrives; join")
        app.tap(AccessibilityID.Debug.memberInvites)
        XCTAssertTrue(
            app.element(AccessibilityID.Accept.confirmText, as: .staticText).appears(within: 20), app.debugDescription)
        app.tap(AccessibilityID.Accept.join)
        XCTAssertTrue(app.element(AccessibilityID.Accept.joined).appears(within: 20), app.debugDescription)
        app.closeScreen()

        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        XCTAssertTrue(
            app.element(AccessibilityID.Vaults.row("Shared by the household member")).appears(within: 20),
            app.debugDescription)
        app.closeScreen()
    }
}
