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
        let app = XCUIApplication.underTest()
        app.launch()

        // Onboarding: a too-short password is refused, then two that differ, then the account is created.
        let password = app.secureTextFields["onboarding.password"]
        XCTAssertTrue(password.appears(within: 10))
        password.click()
        password.enterText("short")
        let confirm = app.secureTextFields["onboarding.confirm"]
        confirm.click()
        confirm.enterText("short\n")
        XCTAssertTrue(app.staticTexts["error"].appears(within: 10))
        // And two that differ, which the screen says in words of its own.
        confirm.click()
        confirm.clearAndType("shorter\n")
        app.waitForText("do not match", in: "error", as: .staticText)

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
        app.tap("edit.generate", at: .either)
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

    /// Turns a SwiftUI `Toggle` on, with one touch, and waits until it reads on. A switch already on is left alone.
    ///
    /// On iOS the element spans the whole form row and a touch on its centre does nothing: the control is the switch
    /// inside it, at the trailing edge. It is touched once it and the keyboard are at rest, by a press held for
    /// `switchPress`, never a tap: iOS has been seen to drop a tap on a switch (issue #34; docs/04-test-plan.md §5).
    ///
    /// There is no second touch. A touch the app has not acted on yet looks the same as one it dropped, so a second
    /// could turn off what the first is turning on. CI run 51904447451 sent three taps on a slow simulator and the
    /// switch ended off; its log cannot say which of them were dropped and which came late.
    ///
    /// A switch that does not turn on fails the test with the element tree (`attachTree`).
    func toggleOn(in app: XCUIApplication, file: StaticString = #filePath, line: UInt = #line) {
        // iOS reports a switch's value as the string "1"; macOS reports a checkbox's as the number 1.
        let isOn = NSPredicate { element, _ in
            (element as? XCUIElement)?.value.map { "\($0)" } == "1"
        }
        if isOn.evaluate(with: self) { return }
        #if os(macOS)
            click()
        #else
            // The switch inside the row, touched in the half it is on in, clear of its edges. Where a row lists none,
            // the row itself, where the switch is drawn.
            let control = switches.firstMatch
            let hasControl = control.isPresent
            let touched = hasControl ? control : self
            guard touched.comesToRest(in: app) else {
                app.attachTree("turn on \(identifier)", target: identifier)
                XCTFail("\(identifier) or the keyboard was still moving after ten looks", file: file, line: line)
                return
            }
            touched.coordinate(withNormalizedOffset: CGVector(dx: hasControl ? 0.85 : 0.93, dy: 0.5))
                .press(forDuration: Self.switchPress)
        #endif
        let turnedOn = XCTNSPredicateExpectation(predicate: isOn, object: self)
        if XCTWaiter().wait(for: [turnedOn], timeout: 10) == .completed { return }
        // One more look, and no touch: on a slow simulator reading the value has taken 11 s, longer than the wait, so
        // the wait can end on a look that began before the switch turned.
        if isOn.evaluate(with: self) {
            print("UI-test note: \(identifier) read on only after the ten-second wait")
            return
        }
        app.attachTree("turn on \(identifier)", target: identifier)
        XCTFail("\(identifier) did not turn on", file: file, line: line)
    }

    #if os(iOS)
        /// How long `toggleOn` holds a switch. Measured on the Emergency Kit's switch, not derived from a known cause
        /// (issue #34): of first touches, presses of 0.3 s and longer all took (74 of 74), and taps of 0.06 to 0.07 s
        /// missed 9 times in 66.
        private static let switchPress: TimeInterval = 0.3

        /// Whether the element and the keyboard are where they were at the look before, within ten looks. A touch made
        /// while the onboarding's keyboard was leaving has left a switch off (CI runs 43866587923, 44653388266).
        private func comesToRest(in app: XCUIApplication) -> Bool {
            func look() -> [CGRect] {
                let keyboard = app.keyboards.firstMatch
                // A snapshot, which may fail: a keyboard on its way out can go between the two reads.
                let keyboardFrame = keyboard.isPresent ? (try? keyboard.snapshot())?.frame : nil
                return [frameNow] + (keyboardFrame.map { [$0] } ?? [])
            }
            var last = look()
            for _ in 0..<10 {
                let now = look()
                if now == last { return true }
                last = now
            }
            return false
        }
    #endif

    #if os(iOS)
        /// A tap, under the name macOS gives a click. A lookup that stalls before the touch is sent fails the test
        /// there, once (docs/04-test-plan.md §5).
        func click() {
            tap()
        }
    #endif
}
