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
        executionTimeAllowance = 600
    }

    @MainActor
    func testOnboardingCreateItemLockAndUnlock() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--uitest"]
        app.launchForUITest()

        // Onboarding: a too-short password is refused, then the account is created.
        let password = app.secureTextFields["onboarding.password"]
        XCTAssertTrue(password.appears(within: 10))
        app.typeText("short", into: "onboarding.password", as: .secureTextField)
        app.typeText("short\n", into: "onboarding.confirm", as: .secureTextField)
        XCTAssertTrue(app.staticTexts["error"].appears(within: 10))

        app.replaceText(in: "onboarding.password", with: Self.password, as: .secureTextField)
        app.replaceText(in: "onboarding.confirm", with: Self.password + "\n", as: .secureTextField)

        // Emergency Kit: the Secret Key is shown and Continue needs the confirmation.
        let secretKey = app.staticTexts["kit.secretKey"]
        XCTAssertTrue(secretKey.appears(within: 30))
        let shown = secretKey.displayedText
        XCTAssertTrue(shown.hasPrefix("WW-"), "unexpected Secret Key format: \(shown)")
        XCTAssertFalse(app.buttons["kit.continue"].isEnabled)
        app.turnOn("kit.confirmSaved")
        app.buttons["kit.continue"].click()

        // Create an item.
        XCTAssertTrue(app.buttons["items.add"].appears(within: 10), app.debugDescription)
        app.buttons["items.add"].click()
        let title = app.textFields["edit.title"]
        XCTAssertTrue(title.appears(within: 10))
        app.typeText("Library", into: "edit.title")
        app.typeText("citylibrary.org", into: "edit.host")
        app.typeText("pat", into: "edit.username")
        app.buttons["edit.generate"].click()
        app.buttons["edit.save"].click()
        XCTAssertTrue(app.element("items.row.Library").appears(within: 10))

        // Lock, fail once, unlock.
        XCTAssertTrue(app.buttons["items.lock"].appears(within: 10), app.debugDescription)
        app.buttons["items.lock"].click()
        let unlock = app.secureTextFields["unlock.password"]
        XCTAssertTrue(unlock.appears(within: 10))
        XCTAssertFalse(app.element("items.row.Library").isPresent, "locked vault still shows items")
        app.typeText("not the password\n", into: "unlock.password", as: .secureTextField)
        XCTAssertTrue(app.staticTexts["error"].appears(within: 30))
        app.typeText(Self.password + "\n", into: "unlock.password", as: .secureTextField)
        let row = app.element("items.row.Library")
        XCTAssertTrue(row.appears(within: 30))

        // Move to Trash asks first: the toolbar button only opens the confirmation, and the item stays until the
        // person confirms. The purge 30 days later does not ask again, so this is the explicit action F7.7 needs.
        // On macOS the row's identifier lands on each of its texts (title and host), so click the first of them.
        row.firstMatch.click()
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

    #if os(iOS)
        /// A tap, under the name macOS gives a click. A lookup that stalls before the touch is sent fails the test
        /// there, once (docs/04-test-plan.md §5).
        func click() {
            tap()
        }
    #endif
}
