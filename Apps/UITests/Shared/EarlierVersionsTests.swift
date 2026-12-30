import XCTest

/// An item's earlier versions, on iOS and macOS (docs/04-test-plan.md §5; PRD F1.4): a password that was overwritten is
/// seen, shown and put back. What is listed and what may be put back is tested in `WatchwordPresentationTests`.
final class EarlierVersionsTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    func testAnOverwrittenPasswordIsPutBack() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.addLogin(title: "Library", host: "citylibrary.org", username: "pat", password: "first-password")

        step("overwritten")
        app.itemRow("Library").firstMatch.click()
        app.tapWhenEnabled("detail.edit", at: .outsideForm)
        app.tapWhenEnabled(AccessibilityID.Edit.show("password.0"), at: .either)
        // Shown, it is a plain text field, whatever type it had while the login was made.
        let field = app.reveal("edit.password", as: .textField, at: .either)
        field.click()
        field.clearAndType("second-password")
        app.saveItem("Library")

        step("seen and shown")
        app.openEarlierVersion(0)
        // The user name is first, and has not changed; the password is not shown until it is asked for.
        app.waitForText("The same now", in: AccessibilityID.History.standing(0), as: .staticText)
        app.waitForText("Different now", in: AccessibilityID.History.standing(1), as: .staticText)
        XCTAssertFalse(app.staticTexts["first-password"].firstMatch.isPresent, "the old password is shown unasked")
        app.tapWhenEnabled(AccessibilityID.History.show(1), at: .either)
        XCTAssertTrue(app.staticTexts["first-password"].firstMatch.appears(within: 10), app.debugDescription)

        step("put back")
        app.tapWhenEnabled(AccessibilityID.History.putBack(1), at: .either)
        app.waitForText("The same now", in: AccessibilityID.History.standing(1), as: .staticText)
        app.closeScreen()
        app.waitForText("2 Earlier Versions", in: AccessibilityID.Detail.history, as: .button)
        app.tapWhenEnabled("detail.copy.Password.show", at: .either)
        XCTAssertTrue(app.staticTexts["first-password"].firstMatch.appears(within: 10), app.debugDescription)
    }
}

extension XCUIApplication {
    /// From an item's screen, opens the earlier version at `index`, the newest being 0, and waits for its first field.
    func openEarlierVersion(_ index: Int, file: StaticString = #filePath, line: UInt = #line) {
        tap(AccessibilityID.Detail.history, at: .below, file: file, line: line)
        // A link, of whatever type the platform reports (`tap`).
        tap(AccessibilityID.History.row(index), as: nil, at: .either, file: file, line: line)
        let standing = element(AccessibilityID.History.standing(0), as: .staticText)
        XCTAssertTrue(standing.appears(within: 10), debugDescription, file: file, line: line)
    }
}
