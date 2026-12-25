import XCTest

/// Milestone 3 UI test, run on iOS and macOS (docs/04-test-plan.md §5): the same item renamed on two devices at once
/// shows both names until the person chooses one (PRD F7.6), and the choice settles it (F7.7). The other device is the
/// app's in-process `UITestPeer`, a second `VaultSession` of the same account syncing over the same in-memory
/// transport, so the whole path runs with the production keyring: AES-GCM records and segments, Ed25519 signatures.
final class SyncConflictTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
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
        let row = app.element("items.row.Library")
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
        let conflicts = app.element("detail.conflicts")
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
    @discardableResult
    func createAccount(password: String) -> String {
        let field = secureTextFields["onboarding.password"]
        XCTAssertTrue(field.appears(within: 10))
        field.click()
        field.enterText(password)
        let confirm = secureTextFields["onboarding.confirm"]
        confirm.click()
        confirm.enterText(password + "\n")
        let secretKey = staticTexts["kit.secretKey"]
        XCTAssertTrue(secretKey.appears(within: 30))
        let shown = secretKey.displayedText
        confirmEmergencyKit()
        XCTAssertTrue(buttons["items.add"].appears(within: 10), debugDescription)
        return shown
    }

    func addItem(title: String) {
        buttons["items.add"].click()
        let field = textFields["edit.title"]
        XCTAssertTrue(field.appears(within: 10))
        field.click()
        field.enterText(title)
        buttons["edit.save"].click()
        XCTAssertTrue(element("items.row.\(title)").appears(within: 10))
    }

    func openSettings() {
        let settings = buttons["items.settings"].firstMatch
        XCTAssertTrue(settings.appears(within: 10), debugDescription)
        settings.click()
        XCTAssertTrue(buttons["settings.syncNow"].appears(within: 10), debugDescription)
    }

    /// Taps Sync Now, follows the sync that tap started to its end, and requires its status line to mention
    /// `expecting`. From anywhere: an account screen is closed and Settings opened first, and Settings scrolled back
    /// to the top if an account row had scrolled it down (its top rows are then out of the hierarchy).
    ///
    /// The sync is followed as `runHook` follows a hook (docs/04-test-plan.md §5): the button's value is the number of
    /// syncs the app has finished (`AppModel.uiTestSyncValue`), read before the one tap, and the step goes on only
    /// once it has risen, by which time the app has stored this sync's status line. Matching the line alone could
    /// match the previous sync's, still in the hierarchy right after the tap ("." after a "." sync, "sent" after a
    /// sync that also sent), and return before this sync had run, with the next tap landing while the app was busy
    /// (review of PR #33, M2). Each way it can go wrong fails as itself: the button stayed disabled, it has no count,
    /// the sync did not finish (a hang guard of 20 s, the status wait it replaces), or it finished and says something
    /// else.
    func syncNow(expecting: String = "sent", file: StaticString = #filePath, line: UInt = #line) {
        showSettings(file: file, line: line)
        let button = reveal("settings.syncNow", as: .button, at: .top, onShownScreen: true, file: file, line: line)
        guard waitUntilEnabled(button, timeout: 15) else {
            attachTree("sync expecting \(expecting)", target: "settings.syncNow")
            XCTFail(
                "settings.syncNow stayed disabled: the app is still busy with something else", file: file, line: line)
            return
        }
        guard let finished = syncsFinished(button) else {
            attachTree("sync expecting \(expecting)", target: "settings.syncNow")
            XCTFail("settings.syncNow does not say how many syncs have finished (its value)", file: file, line: line)
            return
        }
        button.click()
        let deadline = Date().addingTimeInterval(20)
        while (syncsFinished(button) ?? finished) <= finished {
            guard Date() < deadline else {
                attachTree("sync expecting \(expecting)", target: "settings.syncStatus")
                XCTFail(
                    "the sync the tap started (after \(finished) finished) had not finished after 20 s",
                    file: file, line: line)
                return
            }
            _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
        }
        // The line was stored before the count rose: this look waits only for the hierarchy to show it.
        let status = staticTexts.matching(identifier: "settings.syncStatus").firstMatch
        var said = "nothing (no status line)"
        if status.appears(within: 5), let snapshot = try? status.snapshot() {
            let value = (snapshot.value as? String) ?? ""
            if snapshot.label.contains(expecting) || value.contains(expecting) { return }
            said = "'\(snapshot.label.isEmpty ? value : snapshot.label)'"
        }
        let error = staticTexts["error"].firstMatch
        let failure = error.isPresent ? "; the error reads '\(error.displayedText)'" : ""
        attachTree("sync expecting \(expecting)", target: "settings.syncStatus")
        XCTFail("the sync finished and its status reads \(said), not \(expecting)\(failure)", file: file, line: line)
    }

    /// The number of syncs the app has finished, from Sync Now's value; nil if it carries none.
    private func syncsFinished(_ button: XCUIElement) -> Int? {
        (button.value as? String).flatMap { Int($0) }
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
