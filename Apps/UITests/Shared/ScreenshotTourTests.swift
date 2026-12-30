import XCTest

/// The screenshot tour (docs/04-test-plan.md §5): a pass through every flow the app has, on iOS and macOS, that
/// attaches a picture of each major screen for a person to audit. `mise run app:screenshots` runs it and writes the
/// pictures to `Screenshots/<platform>/`; `app:test` runs it too, as more end-to-end tests, so a change that breaks a
/// flow breaks the tour in the ordinary CI job.
///
/// The tour is one test per flow, its parts, each from a launch of its own, in the order the screens are numbered
/// (XCTest runs a class's tests in the order of their names, and each part's two-digit number keeps that order
/// numeric; `app:screenshots` orders the parts by the number in their indexes, whatever order they ran in): the item
/// flows and the lock; the conflict and the quarantine; vaults, sharing and the invitation; the full codes; joining the
/// other person's vault; the security report; import; export, backup and restore; a password changed elsewhere and the
/// device removed for it; the AutoFill extension's screen; and the Trash and a restored device's unlock. One test once
/// went through all but the last two in one launch, and on the iOS legs it took 43 to 79 % of its 1800-second allowance (and the sharing test, the same flows in
/// small, ran past its 600 s): a test that long keeps no margin (docs/04-test-plan.md §5.2). A part sets up what its flow needs itself, as the other UI tests
/// do (an account, an item, a first sync), so that what each one pictures and asserts does not depend on another part
/// having run.
///
/// The app is launched with `--uitest` (in-memory ports, an account this test creates), and the other device and the
/// other person are the in-process `UITestPeer`, as in `SyncConflictTests` and the account-screen tests. Nothing real
/// is ever on screen.
///
/// To add a screen, drive the app to it in its part and add one `Screens.capture` line. Capture right after a tap or a
/// keystroke where there is one, because XCUITest waits for animations to finish around those; after something that
/// only appears (a sheet closing, the result of an unlock), wait for the element that proves the screen is complete.
/// A new part is a test named `testTour<nn>…`, its number in two digits so that XCTest, which runs a class's tests in
/// the order of their names, runs a tenth part after the ninth (`test:scripts` checks the names and numbers), with
/// `parts` raised to match.
final class ScreenshotTourTests: XCTestCase {
    /// How many parts the tour has: each part's index says it is one of these, and `app:screenshots` holds the set
    /// incomplete until every one of them has listed its screens.
    static let parts = 11

    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    override func tearDown() {
        MainActor.assumeIsolated {
            Screens.end()
            Screens.restoreDevice()
        }
        super.tearDown()
    }

    /// Starts part `number`: a launch for the tour with an account the test makes, past the onboarding that part 1
    /// pictures. Each iteration of a part (a retry, a repeat) runs in this one process, so the list of captures is
    /// begun here, the run's own.
    @MainActor
    private func launchedPart(_ number: Int) -> XCUIApplication {
        Screens.begin(part: number, of: Self.parts)
        step("launch")
        let app = XCUIApplication.launchedWithAccount(arguments: Screens.launchArguments)
        Screens.prepareDevice()
        return app
    }

    /// Onboarding, the Emergency Kit, two items, the trash, a lock with a wrong password, and Settings
    /// (PRD F1).
    @MainActor
    func testTour01ItemsAndLock() throws {
        Screens.begin(part: 1, of: Self.parts)
        let password = OnboardingAndUnlockTests.password
        let app = XCUIApplication.underTest(arguments: Screens.launchArguments)
        app.launchEnvironment["WATCHWORD_UITEST_PASSWORD"] = password
        step("launch")
        app.launch()
        Screens.prepareDevice()

        // Onboarding. The field has the focus already; the tap lets the keyboard finish arriving on iOS.
        let newPassword = app.secureTextFields["onboarding.password"]
        XCTAssertTrue(newPassword.appears(within: 10), app.debugDescription)
        newPassword.click()
        Screens.capture("onboarding", in: app, showing: "Creating the account: choosing the account password")
        newPassword.enterText(password)
        let confirmation = app.secureTextFields["onboarding.confirm"]
        confirmation.click()
        confirmation.enterText(password + "\n")

        // The Emergency Kit. The tap on the key does nothing; it waits for the keyboard to have gone.
        let secretKey = app.staticTexts["kit.secretKey"]
        XCTAssertTrue(secretKey.appears(within: 15), app.debugDescription)
        secretKey.click()
        Screens.capture(
            "emergency-kit", in: app, showing: "The Emergency Kit: the test account's Secret Key, before confirming")
        app.confirmEmergencyKit()

        // The vault, empty.
        let add = app.buttons["items.add"]
        XCTAssertTrue(add.appears(within: 10), app.debugDescription)
        XCTAssertTrue(secretKey.disappears(within: 10), "the Emergency Kit is still shown")
        Screens.capture("item-list-empty", in: app, showing: "The vault with no items yet")

        // A new item, with a generated password.
        add.click()
        let title = app.textFields["edit.title"]
        XCTAssertTrue(title.appears(within: 10), app.debugDescription)
        title.click()
        title.enterText("Library")
        app.textFields["edit.host"].click()
        app.textFields["edit.host"].enterText("citylibrary.org")
        app.textFields["edit.username"].click()
        app.textFields["edit.username"].enterText("pat")
        app.tap("edit.generate", at: .either)
        Screens.capture("item-edit", in: app, showing: "A new item, its password filled in by the generator")
        app.addField("One-time code", as: "totp")
        app.enter("JBSWY3DPEHPK3PXP", into: AccessibilityID.Edit.value("totp.0"), as: .secureTextField, at: .below)
        app.addField("Recovery codes", as: "recoveryCodes")
        app.typeLines("harbour-41\nlantern-07", into: AccessibilityID.Edit.value("recoveryCodes.0"))
        Screens.capture("item-edit-fields", in: app, showing: "The same item with a one-time code and recovery codes")
        app.buttons["edit.save"].click()
        XCTAssertTrue(app.itemRow("Library").appears(within: 10), app.debugDescription)
        XCTAssertTrue(title.disappears(within: 10), "the editor is still open")

        // A second item, so the list has more than one row and there is one to move to the trash.
        add.click()
        XCTAssertTrue(title.appears(within: 10), app.debugDescription)
        title.click()
        title.enterText("Garden club")
        app.textFields["edit.host"].click()
        app.textFields["edit.host"].enterText("gardenclub.org")
        app.buttons["edit.save"].click()
        XCTAssertTrue(app.itemRow("Garden club").appears(within: 10), app.debugDescription)
        XCTAssertTrue(title.disappears(within: 10), "the editor is still open")
        Screens.capture("item-list", in: app, showing: "The vault with two items")

        // An item, with its password hidden and then shown.
        app.itemRow("Library").firstMatch.click()
        XCTAssertTrue(app.staticTexts["detail.title"].appears(within: 10), app.debugDescription)
        let show = app.buttons["detail.copy.Password.show"].firstMatch
        XCTAssertTrue(show.appears(within: 10), app.debugDescription)
        Screens.capture("item-detail", in: app, showing: "An item, its password hidden")
        show.click()
        XCTAssertTrue(
            app.buttons.matching(NSPredicate(format: "label == %@", "Hide Password")).firstMatch.appears(within: 10),
            app.debugDescription)
        Screens.capture("item-detail-revealed", in: app, showing: "The same item with its generated password shown")
        app.tap(AccessibilityID.Detail.showOneTimeCode, at: .either)
        app.tapWhenEnabled(AccessibilityID.Detail.markCode(0), at: .below)
        app.waitForText("1 of 2", in: AccessibilityID.Detail.unusedCodes, as: .staticText)
        XCTAssertTrue(app.element(AccessibilityID.Detail.oneTimeCode).appears(within: 10), app.debugDescription)
        Screens.capture("item-detail-codes", in: app, showing: "Its one-time code, and a recovery code marked used")

        // The mark made a version, and the one before it is kept (PRD F1.4).
        app.openEarlierVersion(0)
        Screens.capture("item-history-version", in: app, showing: "The version of the item before that mark")
        app.closeScreen()

        // Moving the other item to the trash asks first (PRD F1.5, F7.7).
        app.backToList()
        app.itemRow("Garden club").firstMatch.click()
        let trash = app.buttons["detail.trash"].firstMatch
        XCTAssertTrue(trash.appears(within: 10), app.debugDescription)
        trash.click()
        let confirmTrash = app.buttons.matching(
            NSPredicate(format: "label == %@ AND identifier != %@", "Move to Trash", "detail.trash")
        ).firstMatch
        XCTAssertTrue(confirmTrash.appears(within: 10), app.debugDescription)
        Screens.capture("trash-confirmation", in: app, showing: "The confirmation before an item moves to the Trash")
        confirmTrash.click()
        XCTAssertTrue(app.element("detail.empty").appears(within: 10))
        XCTAssertTrue(app.itemRow("Garden club").disappears(within: 10), "the trashed item is still listed")

        // Locked, and a wrong password.
        app.backToList()
        let lock = app.buttons["items.lock"].firstMatch
        XCTAssertTrue(lock.appears(within: 10), app.debugDescription)
        lock.click()
        let unlock = app.secureTextFields["unlock.password"]
        XCTAssertTrue(unlock.appears(within: 10), app.debugDescription)
        unlock.click()
        Screens.capture("locked", in: app, showing: "The locked app")
        unlock.enterText("not the password\n")
        XCTAssertTrue(app.staticTexts["error"].appears(within: 15), app.debugDescription)
        Screens.capture("unlock-failed", in: app, showing: "The locked app after a wrong password")
        unlock.click()
        unlock.enterText(password + "\n")
        XCTAssertTrue(app.itemRow("Library").appears(within: 15), app.debugDescription)

        step("settings")
        // Settings. A --uitest launch adds the section that drives the other device; a release build has none.
        app.openSettings()
        Screens.capture("settings", in: app, showing: "Settings, with the UI-test section that drives the other device")

        step("change the account password")
        app.openChangePassword()
        app.enterPasswordChange(current: password, new: "wisteria kettle orbit fathom")
        Screens.capture("change-password", in: app, showing: "Changing the account password, before it is confirmed")

        Screens.attachIndex()
    }

    /// What the other device wrote meanwhile: an item that changed while it was edited here, one renamed on both devices
    /// with both names offered, and a version far above anything seen, held aside and listed (PRD F7.6, F7.7; U5).
    @MainActor
    func testTour02ConflictAndQuarantine() throws {
        let app = launchedPart(2)
        app.startNewItem(title: "Library")
        app.tapWhenEnabled("edit.generate", at: .either)
        app.saveItem("Library")

        step("the conflict")
        // The item is published, renamed on the other device, and renamed here before this device has seen that.
        app.openSettings()
        app.syncNow()
        // The launch's first peer hook also enrols the other device and syncs it twice: 30 s, as SyncConflictTests'
        // first (review of PR #32, round 8).
        app.runPeerHook(AccessibilityID.Debug.peerRename, expecting: "Renamed", finishWithin: 30)
        app.runHook(AccessibilityID.Debug.changeBehind, at: .either, expecting: "Every item changes before")
        app.closeSettings()
        app.itemRow("Library").firstMatch.click()
        let title = app.textFields["edit.title"]
        let edit = app.buttons["detail.edit"].firstMatch
        XCTAssertTrue(edit.appears(within: 10), app.debugDescription)
        edit.click()
        XCTAssertTrue(title.appears(within: 10), app.debugDescription)
        // Before the name is typed: on an iPhone the keyboard then covers the button.
        app.tapWhenEnabled("edit.generate", at: .either)
        app.reveal("edit.title", as: .textField, at: .top).click()
        title.clearAndType("Library here")
        app.buttons["edit.save"].click()
        // Changed meanwhile, its password too: the name is in the form, and the password is asked about (PRD F7.7).
        app.reveal(AccessibilityID.Edit.reopened, at: .top)
        XCTAssertTrue(
            app.buttons[AccessibilityID.Edit.unapplied("use", 0)].firstMatch.appears(within: 10), app.debugDescription)
        Screens.capture("item-edit-reopened", in: app, showing: "An item that changed while it was edited")
        app.tapWhenEnabled(AccessibilityID.Edit.unapplied("use", 0), at: .top)
        app.buttons["edit.save"].click()
        XCTAssertTrue(title.disappears(within: 10), "the editor is still open")

        // Syncing brings the two names together: the list marks the item, and the item offers both (PRD F7.6).
        app.backToList()
        app.openSettings()
        app.syncNow(expecting: "received")
        app.closeSettings()
        let conflicted = app.descendants(matching: .any).matching(
            NSPredicate(format: "identifier BEGINSWITH %@", "items.row.Library")
        ).firstMatch
        XCTAssertTrue(conflicted.appears(within: 10), app.debugDescription)
        Screens.capture("item-list-conflict", in: app, showing: "The list marking an item changed on two devices")
        conflicted.click()
        XCTAssertTrue(
            app.element("detail.conflicts").appears(within: 10),
            app.debugDescription)
        XCTAssertTrue(app.buttons["conflict.Title.1"].firstMatch.appears(within: 10), app.debugDescription)
        Screens.capture("conflict-resolution", in: app, showing: "The item offering both names, one to keep")
        app.buttons["conflict.Title.1"].firstMatch.click()
        XCTAssertTrue(
            app.element("detail.conflicts").disappears(within: 10),
            "the conflict is still shown")

        // Last: whatever the other device writes after it is held aside too.
        step("the quarantine")
        app.backToList()
        app.openSettings()
        app.runPeerHook(AccessibilityID.Debug.peerImplausible, expecting: "implausible edit")
        app.syncNow(expecting: "held for review")
        app.openScreen(AccessibilityID.Settings.quarantine)
        XCTAssertTrue(
            app.element(AccessibilityID.Quarantine.row(0)).appears(within: 15), app.debugDescription)
        Screens.capture("quarantine", in: app, showing: "A change held aside, with its item, vault and device")
        app.tap(AccessibilityID.Quarantine.discard(0), at: .either)
        app.confirm("Discard")
        XCTAssertTrue(app.element(AccessibilityID.Quarantine.empty).appears(within: 15), app.debugDescription)
        app.closeScreen()
        Screens.attachIndex()
    }

    /// Vaults, sharing one and inviting the other person with a vault sharing code, who joins (PRD F2.1, F4.1, F4.2;
    /// ADR 0010).
    @MainActor
    func testTour03VaultsAndInvitation() throws {
        let app = launchedPart(3)
        // The other person checks the owner's signatures against its registry, which the first sync publishes; with
        // nothing to send yet, its line may say only "Up to date.", and every line ends in a full stop.
        app.openSettings()
        app.syncNow(expecting: ".")
        step("vaults, sharing and the invitation")
        app.openScreen(AccessibilityID.Settings.vaults)
        XCTAssertTrue(app.element(AccessibilityID.Vaults.row("Personal")).appears(within: 10))
        Screens.capture("vault-list", in: app, showing: "The vaults: Personal only, before any is created")
        app.tap(AccessibilityID.Vaults.add, at: .outsideForm)
        app.enter("Household", into: AccessibilityID.Vaults.newName, at: .top)
        Screens.capture("vault-new", in: app, showing: "Naming a new vault")
        app.tap(AccessibilityID.Vaults.create, at: .outsideForm)
        app.tap(AccessibilityID.Vaults.row("Household"), as: nil, at: .either)
        XCTAssertTrue(app.element(AccessibilityID.Vault.share, as: .button).appears(within: 10), app.debugDescription)
        Screens.capture("vault-detail", in: app, showing: "A vault of one's own, not shared yet")
        app.tap(AccessibilityID.Vault.share, at: .either)
        app.confirm("Share")
        app.tap(AccessibilityID.Vault.invite, as: nil, at: .either)
        XCTAssertTrue(
            app.element(AccessibilityID.Invite.startSession, as: .button).appears(within: 10), app.debugDescription)
        Screens.capture("invite-start", in: app, showing: "Inviting: what a vault sharing code session asks of both")
        app.tap(AccessibilityID.Invite.startSession, at: .top)
        XCTAssertTrue(app.element(AccessibilityID.Invite.number).appears(within: 15), app.debugDescription)
        app.element(AccessibilityID.Invite.number).click()
        Screens.capture(
            "invite-sharing-code", in: app, showing: "The vault sharing code and its QR code, for them to type or scan")
        app.runHook(AccessibilityID.Debug.memberJoins, at: .below, expecting: "typed the vault sharing code")
        app.waitForStep(AccessibilityID.Invite.typedCode, as: .textField, within: 15)
        app.element(AccessibilityID.Invite.typedCode, as: .textField).click()
        Screens.capture(
            "invite-their-code", in: app, showing: "Their device answered: type the six digits on their screen")
        app.runHook(AccessibilityID.Debug.fillMemberCode, at: .below, expecting: "confirmation code from their screen")
        app.tapWhenEnabled(AccessibilityID.Invite.confirmCode, at: .top)
        app.waitForStep(AccessibilityID.Invite.ownCode, within: 15)
        app.element(AccessibilityID.Invite.ownCode).click()
        Screens.capture(
            "invite-own-code", in: app, showing: "Their code matched: this device's code for them, and the role")
        app.runHook(AccessibilityID.Debug.memberTypes, at: .top, expecting: "typed the confirmation code")
        app.tap(AccessibilityID.Invite.send, at: .top)
        app.waitForStep(AccessibilityID.Invite.sent, within: 15)
        app.element(AccessibilityID.Invite.sent).click()
        Screens.capture("invite-sent", in: app, showing: "The invitation went to their device inside the session")
        app.runHook(AccessibilityID.Debug.memberAcceptsSession, at: .top, expecting: "accepted the invitation")
        // Done closes the whole screen from here; the invitation screen's own Done only goes back a step.
        app.closeScreen()

        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.row("Household"), as: nil, at: .either)
        let member = app.descendants(matching: .any).matching(
            NSPredicate(
                format: "identifier BEGINSWITH %@ AND NOT identifier ENDSWITH %@", "vault.member.Member ", ".role")
        ).firstMatch
        // The member is listed once the app's sync has their acceptance: on a timeout, the status line (read from the
        // Done button, since the vault's screen draws none) says how the last hook ended.
        app.waitForStep(member, named: "a member of Household", within: 15)
        Screens.capture(
            "vault-members", in: app, showing: "The shared vault's members: the owner and the person invited")
        app.closeScreen()
        Screens.attachIndex()
    }

    /// The full codes, the fallback when a session cannot be had: the other person's looked up from an invitation to a
    /// shared vault, and this account's own (PRD F4.2; ADR 0010).
    @MainActor
    func testTour04FullCodes() throws {
        let app = launchedPart(4)
        app.openSettings()
        app.syncNow(expecting: ".")
        step("a shared vault")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.add, at: .outsideForm)
        app.enter("Household", into: AccessibilityID.Vaults.newName, at: .top)
        app.tap(AccessibilityID.Vaults.create, at: .outsideForm)
        app.tap(AccessibilityID.Vaults.row("Household"), as: nil, at: .either)
        app.tap(AccessibilityID.Vault.share, at: .either)
        app.confirm("Share")
        XCTAssertTrue(app.element(AccessibilityID.Vault.member("You")).appears(within: 10), app.debugDescription)
        // The lookup below goes straight to the role only for someone this device has checked, as part 3's session
        // checks the other person: so a session as far as their code matching (that pins them), left unsent.
        step("the other person checked in a session")
        app.tap(AccessibilityID.Vault.invite, as: nil, at: .either)
        app.tap(AccessibilityID.Invite.startSession, at: .top)
        XCTAssertTrue(app.element(AccessibilityID.Invite.number).appears(within: 15), app.debugDescription)
        app.runHook(AccessibilityID.Debug.memberJoins, at: .below, expecting: "typed the vault sharing code")
        app.waitForStep(AccessibilityID.Invite.typedCode, as: .textField, within: 15)
        app.runHook(AccessibilityID.Debug.fillMemberCode, at: .below, expecting: "confirmation code from their screen")
        app.tapWhenEnabled(AccessibilityID.Invite.confirmCode, at: .top)
        app.waitForStep(AccessibilityID.Invite.ownCode, within: 15)
        // What the lookup below relies on, said here rather than left to its setup: the match pinned them, so the
        // session is at the role step (`chooseRole`), inviting the account it checked. If the app ever pins only once
        // both sides have typed, this part fails here, at its setup, not in what it is about (review of PR #33, I3).
        app.waitForText("Inviting the account", in: AccessibilityID.Invite.invitee, timeout: 10)
        XCTAssertTrue(app.element(AccessibilityID.Invite.role).appears(within: 5), app.debugDescription)
        app.closeScreen()
        step("their full code, behind the start screen's secondary action")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.row("Household"), as: nil, at: .either)
        app.tap(AccessibilityID.Vault.invite, as: nil, at: .either)
        app.tap(AccessibilityID.Invite.fullCode, at: .either)
        XCTAssertTrue(app.element(AccessibilityID.Invite.account).appears(within: 10), app.debugDescription)
        app.runHook(AccessibilityID.Invite.uiTestFill, at: .below, expecting: "their account ID")
        app.tapWhenEnabled(AccessibilityID.Invite.lookUp, at: .top)
        // The lookup finds the bundle the hook published.
        app.waitForStep(AccessibilityID.Invite.invitee, within: 15)
        app.closeScreen()
        step("this account's own")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vault.ownSafetyNumber, as: nil, at: .either)
        XCTAssertTrue(app.element(AccessibilityID.Vault.fingerprint).appears(within: 10))
        app.element(AccessibilityID.Vault.fingerprint).click()
        Screens.capture(
            "own-full-code", in: app, showing: "This account's full vault sharing code and QR code, the fallback")
        app.closeScreen()
        Screens.attachIndex()
    }

    /// Joining the other person's vault with a vault sharing code, or with an invitation sent as text (PRD F4.2; ADR
    /// 0010).
    @MainActor
    func testTour05JoiningAnotherPersonsVault() throws {
        let app = launchedPart(5)
        app.openSettings()
        app.syncNow(expecting: ".")
        step("joining the other person's vault")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.accept, as: nil, at: .either)
        XCTAssertTrue(
            app.element(AccessibilityID.Accept.number, as: .textField).appears(within: 10), app.debugDescription)
        app.runHook(AccessibilityID.Debug.memberStarts, at: .below, expecting: "started a vault sharing code session")
        app.element(AccessibilityID.Accept.number, as: .textField).click()
        Screens.capture("accept-number", in: app, showing: "Accepting: their vault sharing code, typed or scanned")
        app.tapWhenEnabled(AccessibilityID.Accept.joinWithNumber, at: .top)
        app.waitForStep(AccessibilityID.Accept.ownCode, within: 20)
        app.element(AccessibilityID.Accept.ownCode).click()
        Screens.capture(
            "accept-codes", in: app, showing: "This device's six digits for them, and a field for theirs")
        app.runHook(AccessibilityID.Debug.memberTypes, at: .below, expecting: "typed the confirmation code")
        app.runHook(AccessibilityID.Debug.fillMemberCode, at: .below, expecting: "confirmation code from their screen")
        app.tapWhenEnabled(AccessibilityID.Accept.confirmCode, at: .top)
        app.waitForStep(AccessibilityID.Accept.awaitingInvitation, within: 15)
        app.runHook(AccessibilityID.Debug.memberInvites, at: .below, expecting: "sent the invitation")
        app.waitForStep(AccessibilityID.Accept.confirmText, as: .staticText, within: 20)
        app.element(AccessibilityID.Accept.confirmText, as: .staticText).click()
        Screens.capture("accept-confirm", in: app, showing: "Their invitation arrived: join only on a yes")
        app.tap(AccessibilityID.Accept.join, at: .top)
        app.waitForStep(AccessibilityID.Accept.joined, within: 20)
        app.closeScreen()
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.accept, as: nil, at: .either)
        app.tap(AccessibilityID.Accept.fullCode, at: .either)
        XCTAssertTrue(app.element(AccessibilityID.Accept.code).appears(within: 10), app.debugDescription)
        app.element(AccessibilityID.Accept.code).click()
        Screens.capture("accept-invitation", in: app, showing: "The fallback: pasting an invitation sent as text")
        app.closeScreen()
        Screens.attachIndex()
    }

    /// Two items sharing a breached password, and the report after a check (PRD F9.1–F9.3).
    @MainActor
    func testTour06SecurityReport() throws {
        let app = launchedPart(6)
        step("the security report")
        app.addLogin(title: "Forum", host: "forum.example", username: "pat", password: "password")
        app.addLogin(title: "Shop", host: "shop.example", username: "pat", password: "password")
        app.openScreen(AccessibilityID.Settings.hygiene)
        app.tap(AccessibilityID.Hygiene.checkNow, at: .either)
        app.waitForText("checked", in: AccessibilityID.Hygiene.status, timeout: 20)
        XCTAssertTrue(app.element(AccessibilityID.Hygiene.section("breached")).appears(within: 10))
        Screens.capture(
            "security-report", in: app, showing: "The security report: a breached password, reused by two items")
        app.closeScreen()
        Screens.attachIndex()
    }

    /// An import with a duplicate of an item the vault holds, and the merge it offers (PRD F8.1–F8.3).
    @MainActor
    func testTour07Import() throws {
        let app = launchedPart(7)
        app.addLogin(title: "Library", host: "citylibrary.org", username: "pat", password: nil)
        step("import")
        app.openScreen(AccessibilityID.Settings.importItems)
        XCTAssertTrue(app.element(AccessibilityID.Import.vault).appears(within: 10))
        Screens.capture("import", in: app, showing: "Importing: the vault and the other app's format")
        app.tap(AccessibilityID.Import.uiTestSample, at: .either)
        XCTAssertTrue(app.element(AccessibilityID.Import.duplicate("Library")).appears(within: 15))
        app.element(AccessibilityID.Import.duplicate("Library")).click()
        Screens.capture("import-review", in: app, showing: "The import's review: a duplicate waiting for a choice")
        app.tap(AccessibilityID.Import.choice("Library") + ".merge", at: .either)
        app.reveal(AccessibilityID.Import.host("www.citylibrary.org"), at: .either)
        let host = app.switches[AccessibilityID.Import.host("www.citylibrary.org")].firstMatch
        XCTAssertTrue(host.appears(within: 15), app.debugDescription)
        Screens.capture(
            "import-merge", in: app,
            showing: "A merge naming the website and sign-in details it would add, none accepted, the password hidden")
        host.toggleOn(in: app)
        app.tapWhenEnabled(AccessibilityID.Import.commit, at: .below)
        app.waitForText("merged", in: AccessibilityID.Import.summary)
        Screens.capture("import-done", in: app, showing: "What the import did")
        app.tap(AccessibilityID.Import.done, at: .top)
        Screens.attachIndex()
    }

    /// A plaintext export's report, a backup, and its restore (PRD F8.4, F8.5).
    @MainActor
    func testTour08ExportBackupAndRestore() throws {
        let app = launchedPart(8)
        app.addLogin(title: "Library", host: "citylibrary.org", username: "pat", password: nil)
        step("export, backup and restore")
        app.openScreen(AccessibilityID.Settings.export)
        XCTAssertTrue(app.element(AccessibilityID.Export.warning).appears(within: 10))
        Screens.capture("export", in: app, showing: "Export and backup, with the standing plaintext warning")
        app.chooseExportKind("applePasswordsCSV", at: .top)
        app.enter(
            OnboardingAndUnlockTests.password, into: AccessibilityID.Export.password, as: .secureTextField, at: .either)
        app.tap(AccessibilityID.Export.run, at: .either)
        app.waitForText("item(s) in the file", in: AccessibilityID.Export.count, as: .staticText)
        app.element(AccessibilityID.Export.count, as: .staticText).click()
        Screens.capture(
            "export-report", in: app, showing: "A plaintext export's report, shown before the file is saved")
        // The backup from a fresh export screen, as `ImportExportTests.testBackUpAndRestore` makes it: on iOS, the
        // archive row tapped on the form a plaintext export's report had left scrolled to its foot was twice not
        // chosen (CI run 44453049227), and the passphrase rows exist only once it is.
        app.closeScreen()
        app.openScreen(AccessibilityID.Settings.export)
        XCTAssertTrue(app.element(AccessibilityID.Export.warning).appears(within: 10))
        app.chooseExportKind("archive", at: .top)
        app.enter(
            OnboardingAndUnlockTests.password, into: AccessibilityID.Export.password, as: .secureTextField, at: .either)
        app.enter("garden shed padlock", into: AccessibilityID.Export.passphrase, as: .secureTextField, at: .either)
        app.enter(
            "garden shed padlock", into: AccessibilityID.Export.passphraseConfirmation, as: .secureTextField,
            at: .either)
        app.tap(AccessibilityID.Export.run, at: .either)
        app.waitForText("item(s) in the file", in: AccessibilityID.Export.count, as: .staticText)
        app.closeScreen()

        app.openScreen(AccessibilityID.Settings.restore)
        app.enter("garden shed padlock", into: AccessibilityID.Import.passphrase, as: .secureTextField, at: .either)
        app.tap(AccessibilityID.Import.uiTestArchive, at: .either)
        XCTAssertTrue(
            app.element(AccessibilityID.Import.archiveDate).appears(within: 20), app.debugDescription)
        app.element(AccessibilityID.Import.archiveDate).click()
        Screens.capture("restore-review", in: app, showing: "Restoring a backup: the date it was made, first")
        app.closeScreen()
        Screens.attachIndex()
    }

    /// The other device changes the password; this one is told, takes the account back with the password it has,
    /// and removes that device with a new password (PRD F10.1, F10.2; docs/02-architecture.md §7.8).
    @MainActor
    func testTour09PasswordChangedAndDevices() throws {
        let app = launchedPart(9)
        let password = OnboardingAndUnlockTests.password
        app.openSettings()
        app.syncNow(expecting: ".")
        step("the password changed elsewhere")
        // The launch's first peer hook, so it also enrols the other device: 30 s, as part 2's.
        app.runPeerHook(AccessibilityID.Debug.peerPassword, expecting: "password was changed", finishWithin: 30)
        app.syncNow(expecting: "new account password")
        app.waitForText("changed on another device", in: AccessibilityID.Settings.syncNotice)
        Screens.capture("sync-password-changed", in: app, showing: "Settings after a password change on another device")
        app.closeSettings()

        app.backToList()
        app.buttons["items.lock"].firstMatch.click()
        let unlock = app.secureTextFields["unlock.password"]
        XCTAssertTrue(unlock.appears(within: 10), app.debugDescription)
        unlock.click()
        unlock.enterText(password + "\n")
        XCTAssertTrue(app.element(AccessibilityID.Unlock.passwordChanged).appears(within: 15))
        unlock.click()
        Screens.capture(
            "unlock-password-changed", in: app, showing: "The old password refused, and the way out if that was not you"
        )
        unlock.enterText(password)
        app.tapWhenEnabled(AccessibilityID.Unlock.ignoreChange, at: .outsideForm)
        XCTAssertTrue(app.buttons["items.add"].appears(within: 15), app.debugDescription)

        app.openScreen(AccessibilityID.Settings.devices)
        let other = UITestNames.otherDevice
        XCTAssertTrue(
            app.element(AccessibilityID.Devices.row(other)).appears(within: 15), app.debugDescription)
        Screens.capture("devices", in: app, showing: "The account's devices, with the other one's password change")
        app.tap(AccessibilityID.Devices.revoke(other), at: .either)
        app.enter(password, into: AccessibilityID.Devices.current, as: .secureTextField, at: .either)
        app.enter(
            DeviceRevocationTests.newPassword, into: AccessibilityID.Devices.new, as: .secureTextField, at: .either)
        app.enter(
            DeviceRevocationTests.newPassword, into: AccessibilityID.Devices.confirmation, as: .secureTextField,
            at: .either)
        Screens.capture("device-revoke", in: app, showing: "Removing a device, changing the password in the same step")
        app.tap(AccessibilityID.Devices.confirm, at: .outsideForm)
        app.waitForText("was removed", in: AccessibilityID.Devices.notice)
        Screens.capture("devices-after-revoke", in: app, showing: "The other device removed")
        app.closeScreen()
        Screens.attachIndex()
    }

    /// The AutoFill extension's screen, in the app: the unlock, the list, and a look-alike page (PRD F6.6, F11.3).
    @MainActor
    func testTour10AutoFill() throws {
        let app = launchedPart(10)
        app.addLogin(title: "Library", host: "citylibrary.org", username: "pat", password: nil)
        step("the AutoFill extension's screen")
        app.openScreen(AccessibilityID.Debug.autoFill)
        app.tap(AccessibilityID.AutoFill.askSaved, at: .either)
        let password = app.secureTextFields[AccessibilityID.AutoFill.password]
        XCTAssertTrue(password.appears(within: 10), app.debugDescription)
        password.click()
        Screens.capture("autofill-unlock", in: app, showing: "The AutoFill extension asking for the account password")
        app.unlockAutoFill()
        let row = app.element(AccessibilityID.AutoFill.row("Library"))
        XCTAssertTrue(row.appears(within: 15), app.debugDescription)
        Screens.capture("autofill-list", in: app, showing: "The logins the page may be filled with, none chosen")
        app.tap(AccessibilityID.AutoFill.close, at: .outsideForm)
        app.tap(AccessibilityID.AutoFill.askLookAlike, at: .either)
        app.unlockAutoFill()
        app.waitForText("city1ibrary.org", in: AccessibilityID.AutoFill.lookAlikeHost, as: .staticText)
        Screens.capture(
            "autofill-look-alike", in: app, showing: "A look-alike page: both addresses, and only the way back")
        app.tap(AccessibilityID.AutoFill.close, at: .outsideForm)
        app.closeScreen()
        Screens.attachIndex()
    }

    /// The Trash with an item in it (PRD F1.5), and the unlock screen of a device restored from a backup, which has no
    /// Secret Key (PRD F5.2).
    @MainActor
    func testTour11TrashAndRestoredDevice() throws {
        let app = launchedPart(11)
        app.addItem(title: "Garden club")
        app.moveToTrash("Garden club")
        step("the trash")
        app.openSettings()
        app.openScreen(AccessibilityID.Settings.trash)
        XCTAssertTrue(app.element(AccessibilityID.Trash.fate("Garden club")).appears(within: 15), app.debugDescription)
        Screens.capture("trash", in: app, showing: "The Trash: the day the item goes, Restore, and Delete Permanently")
        app.closeScreen()
        app.closeSettings()

        step("a device without its Secret Key")
        app.loseKeychainAndLock(password: OnboardingAndUnlockTests.password)
        app.secureTextFields[AccessibilityID.Unlock.secretKey].click()
        Screens.capture(
            "unlock-secret-key", in: app, showing: "A restored device asking for the Secret Key from the Emergency Kit")
        Screens.attachIndex()
    }
}

extension XCUIApplication {
    /// The list row of the item with this title, the first element with its identifier (`element(_:as:)`): on macOS
    /// the identifier lands on each of the row's texts and its icon.
    func itemRow(_ title: String) -> XCUIElement {
        element("items.row.\(title)")
    }

    /// Dismisses Settings and waits until its sheet has gone, so whatever comes next is not pictured or tapped
    /// through a sheet that is still closing.
    func closeSettings(file: StaticString = #filePath, line: UInt = #line) {
        let done = buttons["settings.done"]
        if !waitUntilHittable(done, timeout: 5) {
            attachTree("close Settings", target: "settings.done")
            XCTFail("Settings' Done cannot be clicked", file: file, line: line)
            return
        }
        done.click()
        if !done.disappears(within: 10) {
            attachTree("close Settings", target: "settings.done")
            XCTFail("Settings is still open", file: file, line: line)
        }
    }
}
