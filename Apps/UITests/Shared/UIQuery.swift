import XCTest

/// The element types the UI tests have seen their identifiers on, so that a lookup names a type rather than asking for
/// any element (docs/04-test-plan.md §5, "a lookup names the element type it expects").
///
/// Every read of an element is a query the app's accessibility runtime answers. One for `descendants(matching: .any)`
/// costs about three times what a typed one does on a CI simulator (a median of 1.5 s against 0.5 s over 24 passing
/// iOS legs), and a tap on an element found that way makes a second, typed lookup before the touch is sent; such
/// queries were a third of all the time the iOS UI tests spent, and most of the "Timed out while evaluating UI query"
/// stalls on a slow simulator. The helpers whose target is a button by contract (`tap`, `openScreen`, ...) and `enter`
/// name their type outright. Any other lookup by identifier (`XCUIApplication.element(_:)`) uses the type the
/// identifier was first seen with in this test process, learnt from a snapshot the helpers take anyway
/// (`XCUIApplication.details(of:)`), and asks for any element only for an identifier not seen yet. The first sighting
/// wins: an identifier's type does not change while the app runs, and the type is the platform's own (a container is
/// `other` on iOS and `group` on macOS), since the table lives in the test process of one platform.
@MainActor
enum ElementTypes {
    /// The types worth remembering: an element a test looks for by identifier. Containers that hold a whole screen
    /// (windows, sheets, scroll views, tables) and the application itself are never what an identifier names here.
    private static let learnable: Set<XCUIElement.ElementType> = [
        .button, .staticText, .textField, .secureTextField, .textView, .switch, .toggle, .checkBox, .image, .link,
        .cell, .other, .group, .popUpButton, .menuButton, .radioButton, .segmentedControl, .slider, .stepper,
    ]

    private static var seen: [String: XCUIElement.ElementType] = [:]

    /// The type `identifier` was first seen with, or `nil` if it has not been seen in this test process.
    static func type(of identifier: String) -> XCUIElement.ElementType? {
        seen[identifier]
    }

    /// Remembers the type of the element `snapshot` describes, under its identifier, unless one is remembered already.
    static func learn(from snapshot: XCUIElementSnapshot) {
        let identifier = snapshot.identifier
        guard !identifier.isEmpty, seen[identifier] == nil, learnable.contains(snapshot.elementType) else { return }
        seen[identifier] = snapshot.elementType
    }
}

/// Reads of an element under the names the helpers use.
///
/// A read that stalls is reported once, where it happens, and ends the test (every UI-test class sets
/// `continueAfterFailure = false`): XCUITest has already asked three times, 30 s each, before it records "Failed to get
/// matching snapshots: Timed out while evaluating UI query." These reads once went through a wrapper that took that
/// failure as expected and asked twice more (`UIQuery.tolerating`), up to nine 30-second attempts for one read: a test
/// on a stalling simulator ran into its execution-time allowance instead of failing at the step that stalled, and the
/// runner was killed and restarted, losing the report (docs/04-test-plan.md §5).
extension XCUIElement {
    /// `exists`.
    var isPresent: Bool { exists }

    /// `isHittable`; as with `isHittable`, only for an element that is there.
    var canBeHit: Bool { isHittable }

    /// `frame`; as with `frame`, only for an element that is there.
    var frameNow: CGRect { frame }

    /// `waitForExistence(timeout:)`.
    func appears(within timeout: TimeInterval) -> Bool {
        waitForExistence(timeout: timeout)
    }

    /// `waitForNonExistence(timeout:)`.
    func disappears(within timeout: TimeInterval) -> Bool {
        waitForNonExistence(timeout: timeout)
    }

    /// `typeText`, once the field holds keyboard focus (`focusForTyping`).
    func enterText(_ text: String) {
        focusForTyping()
        typeText(text)
    }

    /// Waits for the element to hold keyboard focus, tapping it again if focus does not arrive. A tap made while the
    /// screen is still settling (an editor presenting, the keyboard arriving) can leave focus where it was, and
    /// `typeText` then fails with "Neither element nor any descendant has keyboard focus" (run 44314899872, an iOS
    /// simulator). Each attempt waits up to two seconds for the focus before tapping again, three attempts in all; if
    /// focus never arrives, the keys are sent anyway and `typeText` reports the failure as before.
    func focusForTyping() {
        let focused = NSPredicate(format: "hasKeyboardFocus == true")
        for _ in 0..<3 {
            let arrived = XCTNSPredicateExpectation(predicate: focused, object: self)
            if XCTWaiter().wait(for: [arrived], timeout: 2) == .completed { return }
            click()
        }
    }
}
