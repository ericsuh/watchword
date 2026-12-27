import XCTest

/// An answer about an item that changed since it was shown, run on iOS and macOS (docs/04-test-plan.md §5; PRD F7.7):
/// a decision is refused on the item's own screen, and the editor goes on from the item as it is now. The change comes
/// from a hook that saves every item once more just before the next answer (`AccessibilityID.Debug.changeBehind`).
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
    func testAnEditorGoesOnFromTheItemAsItIsNow() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.startNewItem(title: "Library")
        app.tapWhenEnabled("edit.generate", at: .either)
        app.saveItem("Library")
        app.changeItemsBehindTheNextAnswer()

        step("edit")
        app.itemRow("Library").firstMatch.click()
        let edit = app.buttons["detail.edit"].firstMatch
        XCTAssertTrue(edit.appears(within: 10), app.debugDescription)
        edit.click()
        let title = app.textFields["edit.title"].firstMatch
        XCTAssertTrue(title.appears(within: 10), app.debugDescription)
        // Before the title is typed: on an iPhone the keyboard then covers the button.
        app.tapWhenEnabled("edit.generate", at: .either)
        app.reveal("edit.title", as: .textField, at: .top).click()
        title.clearAndType("Library card")
        app.buttons["edit.save"].click()

        step("opened again")
        app.reveal(AccessibilityID.Edit.reopened, at: .top)
        XCTAssertEqual(
            app.reveal("edit.title", as: .textField, at: .either).value as? String, "Library card",
            "what fits is not in the form")
        let theirs = app.staticTexts.matching(
            NSPredicate(format: "label ENDSWITH %@ OR value ENDSWITH %@", "-theirs", "-theirs")
        ).firstMatch
        XCTAssertFalse(theirs.isPresent, "the password is shown unasked")
        app.tapWhenEnabled(AccessibilityID.Edit.unapplied("show", 0), at: .top)
        XCTAssertTrue(theirs.appears(within: 10), app.debugDescription)

        // One question after the other: about the password left out, then about a website that looks like the other.
        step("saved without it, and with a look-alike website")
        app.enter("citylibrary.org, cityl1brary.org", into: "edit.host", at: .either)
        let save = app.buttons["edit.save"].firstMatch
        save.click()
        app.confirm("Save Without It")
        app.confirm("Add Anyway")
        XCTAssertTrue(save.disappears(within: 10), "the editor is still open after the answers")

        step("saved")
        app.waitForText("Library card", in: "detail.title", as: .staticText)
        app.tapWhenEnabled("detail.copy.Password.show", at: .either)
        XCTAssertTrue(theirs.appears(within: 10), "the other password is not there: \(app.debugDescription)")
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
