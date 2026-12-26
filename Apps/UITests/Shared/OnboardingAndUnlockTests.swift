import XCTest

/// Milestone 2 UI smoke test, run on iOS and macOS (docs/04-test-plan.md §5): onboarding with the Emergency Kit
/// confirmation, item creation, lock, a wrong password, unlock, and moving the item to the trash, which needs a
/// confirmation (PRD F1.5, F7.7). The app is launched with `--uitest`, which in Debug builds swaps in in-memory ports,
/// so no real Keychain or vault is touched.
final class OnboardingAndUnlockTests: XCTestCase {
    static let password = "correct horse battery staple"

    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    func testOnboardingCreateItemLockAndUnlock() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--uitest"]
        app.launch()

        // Onboarding: a too-short password is refused, then the account is created.
        let password = app.secureTextFields["onboarding.password"]
        XCTAssertTrue(password.appears(within: 10))
        password.click()
        password.enterText("short")
        let confirm = app.secureTextFields["onboarding.confirm"]
        confirm.click()
        confirm.enterText("short\n")
        XCTAssertTrue(app.staticTexts["error"].appears(within: 10))

        password.click()
        password.clearAndType(Self.password)
        confirm.click()
        confirm.clearAndType(Self.password + "\n")

        // Emergency Kit: the Secret Key is shown and Continue needs the confirmation.
        let secretKey = app.staticTexts["kit.secretKey"]
        XCTAssertTrue(secretKey.appears(within: 30))
        let shown = secretKey.displayedText
        XCTAssertTrue(shown.hasPrefix("WW-"), "unexpected Secret Key format: \(shown)")
        let next = app.reveal("kit.continue", as: .button, at: .below, onShownScreen: true, mayBeDisabled: true)
        XCTAssertFalse(next.isEnabled, "Continue is enabled before the kit is confirmed")
        app.confirmEmergencyKit()

        // Create an item.
        XCTAssertTrue(app.buttons["items.add"].appears(within: 10), app.debugDescription)
        app.buttons["items.add"].click()
        let title = app.textFields["edit.title"]
        XCTAssertTrue(title.appears(within: 10))
        title.click()
        title.enterText("Library")
        app.textFields["edit.host"].click()
        app.textFields["edit.host"].enterText("citylibrary.org")
        app.textFields["edit.username"].click()
        app.textFields["edit.username"].enterText("pat")
        app.buttons["edit.generate"].click()
        app.buttons["edit.save"].click()
        XCTAssertTrue(app.element("items.row.Library").appears(within: 10))

        // Lock, fail once, unlock.
        XCTAssertTrue(app.buttons["items.lock"].appears(within: 10), app.debugDescription)
        app.buttons["items.lock"].click()
        let unlock = app.secureTextFields["unlock.password"]
        XCTAssertTrue(unlock.appears(within: 10))
        XCTAssertFalse(app.element("items.row.Library").isPresent, "locked vault still shows items")
        unlock.click()
        unlock.enterText("not the password\n")
        XCTAssertTrue(app.staticTexts["error"].appears(within: 30))
        unlock.click()
        unlock.enterText(Self.password + "\n")
        let row = app.element("items.row.Library")
        XCTAssertTrue(row.appears(within: 30))

        // Archived, the item says so and stays listed, and the same button brings it back (PRD F1.5).
        // On macOS the row's identifier lands on each of its texts (title and host), so click the first of them.
        row.firstMatch.click()
        let archive = app.buttons[AccessibilityID.Detail.archive].firstMatch
        XCTAssertTrue(archive.appears(within: 10), app.debugDescription)
        XCTAssertFalse(app.element(AccessibilityID.Detail.archived).isPresent, "archived before it was asked for")
        archive.click()
        XCTAssertTrue(app.element(AccessibilityID.Detail.archived).appears(within: 10), app.debugDescription)
        archive.click()
        XCTAssertTrue(app.element(AccessibilityID.Detail.archived).disappears(within: 10), "still archived")

        // Move to Trash asks first: the toolbar button only opens the confirmation, and the item stays until the
        // person confirms. The purge 30 days later does not ask again, so this is the explicit action F7.7 needs.
        let trash = app.buttons["detail.trash"].firstMatch
        XCTAssertTrue(trash.appears(within: 10), app.debugDescription)
        trash.click()
        // The dialog's button may or may not carry its identifier; it is the other button with the same label.
        let confirmTrash = app.buttons.matching(
            NSPredicate(format: "label == %@ AND identifier != %@", "Move to Trash", "detail.trash")
        ).firstMatch
        XCTAssertTrue(confirmTrash.appears(within: 10), app.debugDescription)
        XCTAssertFalse(app.element("detail.empty").isPresent, "trashed before the confirmation")
        confirmTrash.click()
        XCTAssertTrue(app.element("detail.empty").appears(within: 10))
        XCTAssertTrue(row.disappears(within: 10), "the trashed item is still listed")
    }
}

extension XCUIElement {
    /// The string a SwiftUI `Text` shows. iOS exposes it as the element's label; macOS leaves the label empty and
    /// exposes it as the value.
    var displayedText: String {
        label.isEmpty ? (value as? String ?? "") : label
    }

    func clearAndType(_ text: String) {
        if let value = value as? String, !value.isEmpty {
            #if os(macOS)
                typeKey("a", modifierFlags: .command)
                typeKey(.delete, modifierFlags: [])
            #else
                enterText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: max(value.count, 20)))
            #endif
        }
        enterText(text)
    }

    /// Turns a SwiftUI `Toggle` on. In an iOS `Form` the switch element spans the whole row and a tap on its centre
    /// does nothing, so the tap goes to the knob at the trailing edge.
    ///
    /// A coordinate tap is not retried by XCUITest the way an element tap is, and one made while the screen is still
    /// settling (the keyboard leaving after onboarding) can land beside the knob: the screenshot tour saw the switch
    /// stay off. So the tap is repeated, up to three times, but only once the switch has stayed off for two seconds,
    /// so a slow first tap is never undone by a second.
    func toggleOn() {
        // iOS reports a switch's value as the string "1"; macOS reports a checkbox's as the number 1.
        let isOn = NSPredicate { element, _ in
            (element as? XCUIElement)?.value.map { "\($0)" } == "1"
        }
        for _ in 0..<3 {
            #if os(macOS)
                click()
            #else
                coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
            #endif
            let turnedOn = XCTNSPredicateExpectation(predicate: isOn, object: self)
            if XCTWaiter().wait(for: [turnedOn], timeout: 2) == .completed { return }
        }
        XCTAssertEqual(value.map { "\($0)" }, "1", "toggle did not turn on")
    }

    #if os(iOS)
        /// A tap, under the name macOS gives a click. A lookup that stalls before the touch is sent fails the test
        /// there, once (docs/04-test-plan.md §5).
        func click() {
            tap()
        }
    #endif
}
