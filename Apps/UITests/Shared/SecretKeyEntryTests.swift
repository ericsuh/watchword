import XCTest

/// The unlock screen of a device with no Secret Key, run on iOS and macOS (docs/04-test-plan.md §5; PRD F5.2): a
/// Debug-only hook empties the launch's in-memory Keychain, as a restore onto other hardware leaves the real one, and
/// the key from the Emergency Kit opens the vault.
final class SecretKeyEntryTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    /// PROBE, never for main: whether the Secret Key's box ever lacks the focus.
    @MainActor
    func testProbeSecretKeyTakesFocus() throws {
        let password = OnboardingAndUnlockTests.password
        let app = XCUIApplication.underTest()
        app.launchEnvironment["WATCHWORD_UITEST_PASSWORD"] = password
        app.launch()
        let secretKey = app.createAccount(password: password)
        let end = Date().addingTimeInterval(450)
        while Date() < end {
            app.loseKeychainAndLock(password: password)
            let field = app.secureTextFields[AccessibilityID.Unlock.secretKey]
            print("PROBE \(field.takesFocus(within: 4) ? "took" : "MISSED") secret key")
            field.click()
            field.enterText(secretKey)
            app.tapWhenEnabled("unlock.submit", at: .outsideForm)
            XCTAssertTrue(app.buttons["items.add"].appears(within: 30), app.debugDescription)
        }
    }

    @MainActor
    func testARestoredDeviceTakesTheSecretKeyFromTheKit() throws {
        step("launch")
        let password = OnboardingAndUnlockTests.password
        let app = XCUIApplication.underTest()
        app.launchEnvironment["WATCHWORD_UITEST_PASSWORD"] = password
        app.launch()
        let secretKey = app.createAccount(password: password)
        app.addItem(title: "Library")

        step("the password alone does not open it")
        app.loseKeychainAndLock(password: password)
        XCTAssertFalse(app.buttons["items.add"].isPresent, "unlocked without a Secret Key")
        let field = app.secureTextFields[AccessibilityID.Unlock.secretKey]
        // Without a tap: left in the password's box, the focus would have the key typed after the password, unseen.
        XCTAssertTrue(field.takesFocus(within: 10), "the focus is not in the Secret Key's box: \(app.debugDescription)")

        step("the typed key is hidden until it is asked for")
        field.enterText(secretKey)
        let shown = app.staticTexts[AccessibilityID.Unlock.shownSecretKey]
        XCTAssertFalse(shown.isPresent, "the Secret Key is on screen unasked")
        app.tapWhenEnabled(AccessibilityID.Unlock.showSecretKey, at: .outsideForm)
        XCTAssertTrue(shown.appears(within: 10), app.debugDescription)
        XCTAssertEqual(shown.displayedText, secretKey)
        XCTAssertTrue(field.isPresent, "the key is shown in place of its secure field")
        app.tapWhenEnabled(AccessibilityID.Unlock.showSecretKey, at: .outsideForm)
        XCTAssertTrue(shown.disappears(within: 10) && field.isPresent, app.debugDescription)

        step("the key from the kit opens it")
        app.tapWhenEnabled("unlock.submit", at: .outsideForm)
        XCTAssertTrue(app.itemRow("Library").appears(within: 30), app.debugDescription)

        step("from then on the password is enough")
        app.lockAndUnlock(password: password)
        XCTAssertFalse(field.isPresent, "the Secret Key is asked for again")
    }
}
