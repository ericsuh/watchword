import XCTest

/// The Trash screen, run on iOS and macOS (docs/04-test-plan.md §5; PRD F1.5): an item moved to the trash is listed with
/// the day it goes, comes back with Restore, and is deleted for good only by a confirmed Delete Permanently.
final class TrashTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    func testRestoreFromTheTrashAndDeletePermanently() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        app.addItem(title: "Library")
        app.moveToTrash("Library")

        step("restore")
        app.openSettings()
        app.openScreen(AccessibilityID.Settings.trash)
        app.waitForText("Kept until", in: AccessibilityID.Trash.fate("Library"), as: .staticText)
        app.tapWhenEnabled(AccessibilityID.Trash.restore("Library"), at: .either)
        XCTAssertTrue(app.element(AccessibilityID.Trash.empty).appears(within: 15), app.debugDescription)
        app.closeScreen()
        app.closeSettings()
        XCTAssertTrue(app.itemRow("Library").appears(within: 15), "the restored item is not in the list")

        step("delete permanently")
        app.moveToTrash("Library")
        app.openSettings()
        app.openScreen(AccessibilityID.Settings.trash)
        app.tapWhenEnabled(AccessibilityID.Trash.delete("Library"), at: .either)
        // The button only opens the confirmation; the item goes on its answer.
        XCTAssertFalse(app.element(AccessibilityID.Trash.empty).isPresent, "deleted before the confirmation")
        app.confirm("Delete Permanently")
        XCTAssertTrue(app.element(AccessibilityID.Trash.empty).appears(within: 15), app.debugDescription)
        app.closeScreen()
        app.closeSettings()
        XCTAssertFalse(app.itemRow("Library").isPresent, "the deleted item is listed")
    }
}
