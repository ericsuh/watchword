import XCTest
import os

/// The element types the UI tests have seen their identifiers on, so that a lookup names a type rather than asking for
/// any element (docs/04-test-plan.md §5, "a lookup names the element type it expects").
///
/// Every read of an element is a query the app's accessibility runtime answers. One for `descendants(matching: .any)`
/// costs about three times what a typed one does on a CI simulator (a median of 1.5 s against 0.5 s over 24 passing
/// iOS legs), and a tap on an element found that way makes a second, typed lookup before the touch is sent; such
/// queries were a third of all the time the iOS UI tests spent, and most of the "Timed out while evaluating UI query"
/// stalls on a slow simulator. The helpers whose target is a button (`tap`, `openScreen`, ...) and `enter` name their
/// type outright; a `NavigationLink`, whose type no run has shown, is passed to them as `nil`. Any other lookup by
/// identifier (`XCUIApplication.element(_:)`, such a link included) uses the type the identifier was first seen with
/// in this test, learnt from a snapshot the helpers take anyway (`XCUIApplication.details(of:)`), and asks for any
/// element only for an identifier not seen yet. The first sighting wins within a test, and the type is the platform's
/// own (a container is `other` on iOS and `group` on macOS), since the table lives in the test process of one platform.
///
/// What a test learns lasts no longer than the test (docs/04-test-plan.md §5): the table is emptied as each test starts
/// (`ForgetTypesAtEachTest`), so a type seen in one test, on a launch of the app that has ended, decides no lookup of
/// another, and no test's outcome depends on which tests ran before it in the same runner. The cost: the table learns
/// only from the snapshot `details(of:)` takes, which only the iOS branches of the helpers reach, so on iOS every
/// lookup a test makes of an identifier without a type, before its first such snapshot of it in that test or with none
/// at all, is untyped, about a second more than a typed one; on macOS the table never learns, and nothing changes. The
/// observer is registered on first use of the table, not in each class's `setUp`, so a class that forgets to call it
/// cannot keep an earlier test's types: the test running then started with the table empty, and every later one is
/// told.
@MainActor
enum ElementTypes {
    /// The types worth remembering: an element a test looks for by identifier. Containers that hold a whole screen
    /// (windows, sheets, scroll views, tables) and the application itself are never what an identifier names here.
    private static let learnable: Set<XCUIElement.ElementType> = [
        .button, .staticText, .textField, .secureTextField, .textView, .switch, .toggle, .checkBox, .image, .link,
        .cell, .other, .group, .popUpButton, .menuButton, .radioButton, .segmentedControl, .slider, .stepper,
    ]

    /// The table. It is behind a lock of its own, not the main actor, so that `forget()` is safe from whatever thread
    /// XCTest tells its observers on: the lookups run on the main actor, and XCTest does not promise the observer
    /// callbacks are isolated to it. The lock holds only `Sendable` values (identifiers and element types, never an
    /// element or a snapshot), so nothing that is not `Sendable` crosses it, and the strict-concurrency checker can
    /// see that.
    nonisolated private static let seen = OSAllocatedUnfairLock(initialState: [String: XCUIElement.ElementType]())

    /// The observer that empties the table as each test starts, registered with XCTest once, on first use (a static
    /// constant's initialiser runs once, here on the main actor), and kept here so that it lives as long as the
    /// process whatever the observation centre does with its own reference.
    private static let forgetsAtEachTest: ForgetTypesAtEachTest = {
        let observer = ForgetTypesAtEachTest()
        XCTestObservationCenter.shared.addTestObserver(observer)
        return observer
    }()

    /// The type `identifier` was first seen with, or `nil` if it has not been seen in this test.
    static func type(of identifier: String) -> XCUIElement.ElementType? {
        _ = forgetsAtEachTest
        return seen.withLock { $0[identifier] }
    }

    /// Remembers the type of the element `snapshot` describes, under its identifier, unless one is remembered already.
    static func learn(from snapshot: XCUIElementSnapshot) {
        let identifier = snapshot.identifier
        let type = snapshot.elementType
        guard !identifier.isEmpty, learnable.contains(type) else { return }
        _ = forgetsAtEachTest
        seen.withLock { seen in
            if seen[identifier] == nil { seen[identifier] = type }
        }
    }

    /// Forgets every type learnt: called as each test starts, from any isolation.
    nonisolated static func forget() {
        seen.withLock { $0.removeAll() }
    }
}

/// Empties `ElementTypes`' table as each test case starts. Its one callback touches nothing but that table's lock
/// (`ElementTypes.forget()`, `nonisolated`), so it is correct whichever thread or actor XCTest calls it on.
private final class ForgetTypesAtEachTest: NSObject, XCTestObservation {
    func testCaseWillStart(_ testCase: XCTestCase) {
        ElementTypes.forget()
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

    /// `exists`, or else `waitForExistence(timeout:)`.
    ///
    /// The wait evaluates its condition first about a second after it starts, and on the iOS CI legs about 97 % of
    /// these waits succeeded at that first look (285 of 291, 104 of 108 and 113 of 125 in three runs' logs): the
    /// second was spent before an answer the element already had. One read of `exists` (a fraction of a second)
    /// answers those, and the wait is the same wait as before whenever it does not (docs/04-test-plan.md §5.2: query
    /// work is part of a step's cost). The checkpoint is unchanged: the step goes on only once the element is there.
    func appears(within timeout: TimeInterval) -> Bool {
        exists || waitForExistence(timeout: timeout)
    }

    /// `!exists`, or else `waitForNonExistence(timeout:)`, for the reason `appears(within:)` gives.
    func disappears(within timeout: TimeInterval) -> Bool {
        !exists || waitForNonExistence(timeout: timeout)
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
    /// focus never arrives, the keys are sent anyway and `typeText` reports the failure as before. Focus is read once
    /// before each wait, as `appears(within:)` reads `exists`: a field the tap focused (every one, since lookups name
    /// their type) then costs one read rather than the second a predicate wait takes to look first.
    func focusForTyping() {
        let focused = NSPredicate(format: "hasKeyboardFocus == true")
        for _ in 0..<3 {
            if focused.evaluate(with: self) { return }
            let arrived = XCTNSPredicateExpectation(predicate: focused, object: self)
            if XCTWaiter().wait(for: [arrived], timeout: 2) == .completed { return }
            click()
        }
    }

    /// Whether the field gets the keyboard focus by itself: nothing is tapped.
    func takesFocus(within timeout: TimeInterval) -> Bool {
        let focused = XCTNSPredicateExpectation(
            predicate: NSPredicate(format: "hasKeyboardFocus == true"), object: self)
        return XCTWaiter().wait(for: [focused], timeout: timeout) == .completed
    }
}

extension XCTestCase {
    /// Sets the test's execution-time allowance (docs/04-test-plan.md §5.2). A test's typical duration on the slowest
    /// CI leg stays within a third of this; a test that needs more is split into tests that each prove one flow, and
    /// this number is never raised to make room.
    ///
    /// More than `maximumAllowance` is refused here, where it is written: xcodebuild holds every test to app:test's
    /// `-maximum-test-execution-time-allowance` whatever it sets, so a larger number would say the test has a limit it
    /// never had (review of PR #33, M1). So is a number that is not a whole number of
    /// minutes: XCTest rounds `executionTimeAllowance` up to a whole minute, at least one, so asking for 90 s would run
    /// under 120 s while its source says 90 (review of PR #33, round 16, L2). The test then fails in `setUp` and runs
    /// under the default. This is the one place an allowance is set (`test:scripts` checks that nothing else assigns
    /// `executionTimeAllowance`), so every test's allowance is the number its source names.
    func allowance(_ seconds: TimeInterval, file: StaticString = #filePath, line: UInt = #line) {
        guard seconds >= 60, seconds <= Self.maximumAllowance, seconds.truncatingRemainder(dividingBy: 60) == 0 else {
            XCTFail(
                "allowance(\(seconds)) is not a whole number of minutes from 60 to \(Int(Self.maximumAllowance)) s, "
                    + "app:test's ceiling: XCTest rounds up to a minute, and a test that needs more is split, never "
                    + "given more (04-test-plan.md §5.2)", file: file, line: line)
            return
        }
        executionTimeAllowance = seconds
    }

    /// app:test's `-maximum-test-execution-time-allowance` (`mise-tasks/app/test`), the most any test can have.
    static var maximumAllowance: TimeInterval { 600 }
}

extension XCUIApplication {
    /// The app as every UI test launches it. Nothing else makes one (`test:scripts` checks the sources).
    ///
    /// `OS_ACTIVITY_DT_MODE=NO` keeps the app from copying the system log to its standard error, as it otherwise does
    /// when xcodebuild launches it. While a test reads the screen, XCTest logs about every element it visits from
    /// inside the app: five million lines in one screenshot tour. The app then waits for whatever reads its standard
    /// error, and on a loaded CI runner it was found waiting there when a query had timed out (docs/04-test-plan.md §5,
    /// "the app does not copy the system log"). Add to `launchEnvironment` by key; never replace it.
    static func underTest(arguments: [String] = ["--uitest"]) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = arguments
        app.launchEnvironment["OS_ACTIVITY_DT_MODE"] = "NO"
        return app
    }
}
