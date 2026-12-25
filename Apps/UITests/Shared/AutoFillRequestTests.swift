import XCTest

/// The AutoFill extension's screen, run on iOS and macOS in the app (docs/04-test-plan.md §5): the extension's own view
/// and model over a second, locked vault, in front of a Debug-only stand-in for the system (`UITestAutoFillView`). The
/// real extension needs a signed build and a person (docs/manual-tests/autofill.md).
final class AutoFillRequestTests: XCTestCase {
    private typealias ID = AccessibilityID.AutoFill

    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    private func launched() -> XCUIApplication {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.addLogin(title: "Library", host: "citylibrary.org", username: "pat", password: "library-password")
        app.openScreen(AccessibilityID.Debug.autoFill)
        return app
    }

    @MainActor
    func testFillsAPasswordAfterUnlocking() throws {
        let app = launched()
        step("the saved site")
        app.tap(ID.askSaved, at: .either)
        app.unlockAutoFill(password: "not the password")
        app.waitForText("Incorrect password", in: ID.unlockMessage, as: .staticText)
        XCTAssertFalse(app.element(ID.row("Library")).isPresent, "a login is listed before the vault is open")
        app.unlockAutoFill()
        app.tap(ID.row("Library"), as: nil, at: .either)
        app.waitForText("a password for pat", in: ID.answer, as: .staticText)

        step("again: locked again, and cancelled")
        app.tap(ID.askSaved, at: .either)
        XCTAssertTrue(app.secureTextFields[ID.password].appears(within: 10), app.debugDescription)
        app.tap(ID.close, at: .outsideForm)
        app.waitForText("userCanceled", in: ID.answer, as: .staticText)

        step("a suggestion")
        app.tap(ID.askSuggestion, at: .either)
        app.unlockAutoFill()
        app.waitForText("a password for pat", in: ID.answer, as: .staticText)
        app.closeScreen()
    }

    /// PRD F11.4, F11.7: after a refusal the one thing to press is the way back.
    @MainActor
    func testARefusalOffersNoWayOn() throws {
        let app = launched()
        step("a look-alike")
        app.tap(ID.askLookAlike, at: .either)
        app.unlockAutoFill()
        app.waitForText("city1ibrary.org", in: ID.lookAlikeHost, as: .staticText)
        app.waitForText("citylibrary.org", in: ID.lookAlikeSaved, as: .staticText)
        app.assertOnlyWayIsBack(labelled: "Go Back")

        for (ask, words) in [
            (ID.askInsecure, "secure connection"), (ID.askUnnamed, "did not say what it is"),
            (ID.askStale, "out of date"),
        ] {
            step(ask)
            app.tap(ask, at: .either)
            app.unlockAutoFill()
            app.waitForText(words, in: ID.message, as: .staticText)
            app.assertOnlyWayIsBack(labelled: "Close")
        }
        app.closeScreen()
    }
}

extension XCUIApplication {
    /// Types the account password into the AutoFill screen, Return and all.
    func unlockAutoFill(
        password: String = OnboardingAndUnlockTests.password, file: StaticString = #filePath, line: UInt = #line
    ) {
        let field = secureTextFields[AccessibilityID.AutoFill.password]
        XCTAssertTrue(field.appears(within: 10), debugDescription, file: file, line: line)
        field.click()
        field.enterText(password + "\n")
    }

    /// No login, no field and no button of the AutoFill screen's but the one that closes it, which answers "cancelled".
    func assertOnlyWayIsBack(labelled label: String, file: StaticString = #filePath, line: UInt = #line) {
        let own = NSPredicate(format: "identifier BEGINSWITH %@", "autofill.")
        let ways = buttons.matching(own)
        XCTAssertEqual(ways.count, 1, debugDescription, file: file, line: line)
        XCTAssertEqual(ways.firstMatch.identifier, AccessibilityID.AutoFill.close, file: file, line: line)
        XCTAssertTrue(
            buttons.matching(NSPredicate(format: "label == %@", label)).firstMatch.isPresent, debugDescription,
            file: file, line: line)
        XCTAssertEqual(textFields.matching(own).count, 0, file: file, line: line)
        XCTAssertEqual(secureTextFields.matching(own).count, 0, file: file, line: line)
        XCTAssertEqual(links.count, 0, file: file, line: line)
        tap(AccessibilityID.AutoFill.close, at: .outsideForm, file: file, line: line)
        waitForText("userCanceled", in: AccessibilityID.AutoFill.answer, as: .staticText, file: file, line: line)
    }
}
