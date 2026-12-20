import XCTest

/// Milestone 3 UI test, run on iOS and macOS (docs/04-test-plan.md §5): the same item renamed on two devices at once
/// shows both names until the person chooses one (PRD F7.6), and the choice settles it (F7.7). The other device is the
/// app's in-process `UITestPeer`, a second `VaultSession` of the same account syncing over the same in-memory
/// transport, so the whole path runs with the production keyring: AES-GCM records and segments, Ed25519 signatures.
final class SyncConflictTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        executionTimeAllowance = 600
    }

    @MainActor
    func testConcurrentRenamesConflictUntilThePersonChooses() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--uitest"]
        app.launchEnvironment["WATCHWORD_UITEST_PASSWORD"] = OnboardingAndUnlockTests.password
        app.launch()
        app.createAccount(password: OnboardingAndUnlockTests.password)

        // An item, published; then the other device renames it.
        app.addItem(title: "Library")
        app.openSettings()
        app.syncNow()
        // The first hook of the run also enrols the other device and syncs it twice: it keeps the 30 s it had before
        // hooks reported their runs (review of PR #32, round 8).
        app.runPeerHook(AccessibilityID.Debug.peerRename, expecting: "Renamed", finishWithin: 30)
        app.closeSettings()

        // Meanwhile it is renamed here too, before this device has seen the other rename.
        let row = app.descendants(matching: .any)["items.row.Library"].firstMatch
        XCTAssertTrue(row.appears(within: 10))
        row.click()
        XCTAssertTrue(app.buttons["detail.edit"].firstMatch.appears(within: 10), app.debugDescription)
        app.buttons["detail.edit"].firstMatch.click()
        let title = app.textFields["edit.title"]
        XCTAssertTrue(title.appears(within: 10))
        title.click()
        title.clearAndType("Library here")
        app.buttons["edit.save"].click()
        XCTAssertTrue(app.staticTexts["detail.title"].appears(within: 10), app.debugDescription)

        // Syncing brings the two renames together: both are kept, one shown, the other offered.
        app.backToList()
        app.openSettings()
        app.syncNow(expecting: "received")
        app.closeSettings()
        let renamed = app.descendants(matching: .any).matching(
            NSPredicate(format: "identifier BEGINSWITH %@", "items.row.Library")
        ).firstMatch
        XCTAssertTrue(renamed.appears(within: 10), app.debugDescription)
        renamed.click()
        let conflicts = app.descendants(matching: .any)["detail.conflicts"].firstMatch
        XCTAssertTrue(conflicts.appears(within: 10), app.debugDescription)
        let shown = app.staticTexts["conflict.Title.0.value"].displayedText
        let other = app.staticTexts["conflict.Title.1.value"].displayedText
        XCTAssertEqual(Set([shown, other]), ["Library here", "Library elsewhere"])
        XCTAssertEqual(app.staticTexts["detail.title"].displayedText, shown)

        // The person keeps the other one: it is shown, and the conflict is gone.
        app.buttons["conflict.Title.1"].click()
        XCTAssertTrue(conflicts.disappears(within: 10), "the conflict is still shown")
        XCTAssertTrue(
            app.staticTexts.matching(identifier: "detail.title").matching(
                NSPredicate(format: "label == %@ OR value == %@", other, other)
            ).firstMatch.appears(within: 10), app.debugDescription)

        // The choice is a new version, published like any edit.
        app.backToList()
        app.openSettings()
        app.syncNow(expecting: "sent")
    }
}

extension XCUIApplication {
    /// Onboarding through to the empty vault, confirming the Emergency Kit.
    func createAccount(password: String) {
        let field = secureTextFields["onboarding.password"]
        XCTAssertTrue(field.appears(within: 10))
        field.click()
        field.enterText(password)
        let confirm = secureTextFields["onboarding.confirm"]
        confirm.click()
        confirm.enterText(password + "\n")
        XCTAssertTrue(staticTexts["kit.secretKey"].appears(within: 30))
        switches["kit.confirmSaved"].toggleOn()
        buttons["kit.continue"].click()
        XCTAssertTrue(buttons["items.add"].appears(within: 10), debugDescription)
    }

    func addItem(title: String) {
        buttons["items.add"].click()
        let field = textFields["edit.title"]
        XCTAssertTrue(field.appears(within: 10))
        field.click()
        field.enterText(title)
        buttons["edit.save"].click()
        XCTAssertTrue(descendants(matching: .any)["items.row.\(title)"].appears(within: 10))
    }

    func openSettings() {
        let settings = buttons["items.settings"].firstMatch
        XCTAssertTrue(settings.appears(within: 10), debugDescription)
        settings.click()
        XCTAssertTrue(buttons["settings.syncNow"].appears(within: 10), debugDescription)
    }

    /// Taps Sync Now and waits for a status that mentions `expecting`.
    /// From anywhere: an account screen is closed and Settings opened first, and Settings scrolled back to the top if
    /// an account row had scrolled it down (its top rows are then out of the hierarchy).
    func syncNow(expecting: String = "sent", file: StaticString = #filePath, line: UInt = #line) {
        showSettings(file: file, line: line)
        reveal("settings.syncNow", at: .top, file: file, line: line).click()
        let status = staticTexts.matching(identifier: "settings.syncStatus").matching(
            NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", expecting, expecting)
        ).firstMatch
        if !status.appears(within: 20) {
            attachTree("sync expecting \(expecting)", target: "settings.syncStatus")
            XCTFail("no sync status containing \(expecting)", file: file, line: line)
        }
    }

    /// On iPhone the list and the detail are one navigation stack, and Settings lives on the list. On iPad and the
    /// Mac both columns are on screen, so there is nothing to do.
    func backToList() {
        #if os(iOS)
            let settings = buttons["items.settings"].firstMatch
            if !(settings.isPresent && settings.canBeHit) {
                navigationBars.buttons.element(boundBy: 0).click()
            }
        #endif
    }
}
