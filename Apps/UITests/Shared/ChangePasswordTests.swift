import XCTest

/// Changing the account password from Settings, run on iOS and macOS (docs/04-test-plan.md §5; PRD F10.1): the sheet
/// says it is done, and from then on the unlock screen refuses the old password and takes the new one.
final class ChangePasswordTests: XCTestCase {
    static let newPassword = "a password chosen in Settings"

    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    func testChangedPasswordIsTheOneThatUnlocks() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        let password = OnboardingAndUnlockTests.password

        step("a wrong current password changes nothing")
        app.openChangePassword()
        app.enterPasswordChange(current: "not the password", new: Self.newPassword)
        app.tapWhenEnabled(AccessibilityID.ChangePassword.confirm, at: .outsideForm)
        app.waitForText("was not accepted", in: AccessibilityID.ChangePassword.error, as: .staticText)

        step("change it")
        app.enterPasswordChange(current: password, new: Self.newPassword)
        app.tapWhenEnabled(AccessibilityID.ChangePassword.confirm, at: .outsideForm)
        let done = app.buttons[AccessibilityID.ChangePassword.done].firstMatch
        XCTAssertTrue(done.appears(within: 30), app.debugDescription)
        done.click()
        XCTAssertTrue(done.disappears(within: 10), "the sheet is still open")
        app.closeSettings()

        step("the old password is refused, the new one unlocks")
        app.lockAndEnter(password: password)
        XCTAssertTrue(app.staticTexts["error"].appears(within: 15), app.debugDescription)
        XCTAssertFalse(app.buttons["items.add"].isPresent, "the old password still opens the vault")
        let unlock = app.secureTextFields["unlock.password"]
        unlock.click()
        unlock.enterText(Self.newPassword + "\n")
        XCTAssertTrue(app.buttons["items.add"].appears(within: 15), app.debugDescription)
    }
}

extension XCUIApplication {
    /// Opens Change Account Password from Settings. Not `openScreen`: this sheet closes with its own Cancel and Done.
    func openChangePassword(file: StaticString = #filePath, line: UInt = #line) {
        showSettings(file: file, line: line)
        reveal(
            AccessibilityID.Settings.changePassword, as: .button, at: .below, onShownScreen: true, file: file,
            line: line
        ).click()
        XCTAssertTrue(
            secureTextFields[AccessibilityID.ChangePassword.current].appears(within: 10), debugDescription,
            file: file, line: line)
    }

    /// Fills in the sheet's three fields.
    func enterPasswordChange(current: String, new: String, file: StaticString = #filePath, line: UInt = #line) {
        let fields = [
            (AccessibilityID.ChangePassword.current, current), (AccessibilityID.ChangePassword.new, new),
            (AccessibilityID.ChangePassword.confirmation, new),
        ]
        for (field, text) in fields {
            enter(text, into: field, as: .secureTextField, at: .either, file: file, line: line)
        }
    }
}
