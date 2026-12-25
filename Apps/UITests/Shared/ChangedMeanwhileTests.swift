import XCTest

/// An answer about an item that changed since it was shown, run on iOS and macOS (docs/04-test-plan.md §5; PRD F7.7):
/// a decision is refused on the item's own screen, and an edit can no longer be saved but can be copied. The change
/// comes from a hook that saves every item once more just before the next answer (`AccessibilityID.Debug.changeBehind`).
final class ChangedMeanwhileTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    func testARefusedDecisionIsSaidBesideTheItem() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.addItem(title: "Library")
        app.changeItemsBehindTheNextAnswer()

        step("refused")
        app.itemRow("Library").firstMatch.click()
        app.confirmMoveToTrash()
        app.waitForText("changed since it was shown", in: "error", as: .staticText)
        XCTAssertTrue(app.staticTexts["detail.title"].firstMatch.isPresent, app.debugDescription)

        // It was read again, so the same decision is about the item as it is now.
        step("again")
        app.confirmMoveToTrash()
        XCTAssertTrue(app.staticTexts["detail.title"].firstMatch.disappears(within: 10), "the item is still shown")
        app.backToList()
        XCTAssertTrue(app.buttons["items.add"].firstMatch.appears(within: 10), app.debugDescription)
        XCTAssertFalse(app.itemRow("Library").isPresent, "the trashed item is still listed")
    }

    @MainActor
    func testAnOutdatedEditorSavesNothingAndGivesBackWhatWasTyped() throws {
        let typed = "Old-Harbour-92"
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.addItem(title: "Library")
        app.changeItemsBehindTheNextAnswer()

        step("edit")
        app.itemRow("Library").firstMatch.click()
        let edit = app.buttons["detail.edit"].firstMatch
        XCTAssertTrue(edit.appears(within: 10), app.debugDescription)
        edit.click()
        let password = app.secureTextFields["edit.password"]
        XCTAssertTrue(password.appears(within: 10), app.debugDescription)
        password.click()
        password.enterText(typed)
        app.buttons["edit.save"].click()

        step("outdated")
        // The section it is in is the form's first, and on a phone the keyboard had scrolled the form on.
        app.reveal(AccessibilityID.Edit.outdated, at: .top)
        XCTAssertFalse(app.buttons["edit.save"].isEnabled, "an outdated edit can still be saved")
        let shown = app.staticTexts.matching(NSPredicate(format: "label == %@ OR value == %@", typed, typed)).firstMatch
        XCTAssertFalse(shown.isPresent, "the password is shown unasked")
        app.tapWhenEnabled(AccessibilityID.Edit.showPassword, at: .top)
        XCTAssertTrue(shown.appears(within: 10), app.debugDescription)
        app.tapWhenEnabled(AccessibilityID.Edit.copyPassword, at: .top)

        step("cancel")
        app.confirm("Cancel")
        XCTAssertTrue(app.buttons["edit.save"].disappears(within: 10), "the editor is still open")
        XCTAssertTrue(edit.appears(within: 10), app.debugDescription)
    }
}

extension XCUIApplication {
    /// From the list, and back to it.
    fileprivate func changeItemsBehindTheNextAnswer() {
        openSettings()
        runHook(AccessibilityID.Debug.changeBehind, at: .either, expecting: "Every item changes before")
        closeSettings()
    }
}
