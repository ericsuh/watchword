import XCTest
import os

/// The element types the UI tests have seen their identifiers on, so that a lookup names a type rather than asking for
/// any element (docs/04-test-plan.md §5, "a lookup names the element type it expects").
///
/// Every read of an element is a query the app's accessibility runtime answers. One for `descendants(matching: .any)`
/// costs about three times what a typed one does on a CI simulator (a median of 1.5 s against 0.5 s over 24 passing
/// iOS legs), and a tap on an element found that way makes a second, typed lookup before the touch is sent; such
/// queries were a third of all the time the iOS UI tests spent, and most of the "Timed out while evaluating UI query"
/// stalls on a slow simulator. The helpers whose target is a button by contract (`tap`, `openScreen`, ...) and `enter`
/// name their type outright. Any other lookup by identifier (`XCUIApplication.element(_:)`) uses the type the
/// identifier was first seen with in this test, learnt from a snapshot the helpers take anyway
/// (`XCUIApplication.details(of:)`), and asks for any element only for an identifier not seen yet. The first sighting
/// wins within a test, and the type is the platform's own (a container is `other` on iOS and `group` on macOS), since
/// the table lives in the test process of one platform.
///
/// What a test learns lasts no longer than the test (docs/04-test-plan.md §5): the table is emptied as each test
/// starts (`ForgetAtEachTest`), so a type seen in one test, on a launch of the app that has ended, decides no
/// lookup of another, and no test's outcome depends on which tests ran before it in the same runner. The cost, on iOS
/// (where only a snapshot teaches the table): every lookup a test makes of an identifier without a type, before its
/// first snapshot of it in this test or with none at all, is untyped, about a second more than a typed one. The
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
    private static let forgetsAtEachTest: ForgetAtEachTest = {
        let observer = ForgetAtEachTest()
        XCTestObservationCenter.shared.addTestObserver(observer)
        return observer
    }()

    /// Registers the observer that empties the per-test state as each test starts, if it is not registered yet.
    static func observeTests() {
        _ = forgetsAtEachTest
    }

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

#if os(macOS)
    /// The sign of a scroll-wheel delta that moves a form towards its end, as `scroll` has found it in this test.
    ///
    /// Learnt from the first scroll of a test that moved its target, and forgotten as each test starts, like the
    /// element types (docs/04-test-plan.md §5): kept from an earlier test, it would save the test a scroll that a test
    /// run alone spends, so a test's scrolls would depend on which tests ran before it. Behind a lock of its own for
    /// the same reason as `ElementTypes`' table: `forget()` is called from whatever thread XCTest tells its observers
    /// on.
    @MainActor
    enum MacScrollSign {
        nonisolated private static let sign = OSAllocatedUnfairLock<CGFloat>(initialState: 1)

        /// The sign to scroll by: 1 until a scroll of this test has shown it to be -1.
        static var current: CGFloat {
            ElementTypes.observeTests()
            return sign.withLock { $0 }
        }

        /// The last scroll moved the form the wrong way: every later scroll of this test goes the other way.
        static func turnRound() {
            ElementTypes.observeTests()
            sign.withLock { $0 = -$0 }
        }

        /// Back to 1: called as each test starts, from any isolation.
        nonisolated static func forget() {
            sign.withLock { $0 = 1 }
        }
    }
#endif

/// Empties the per-test state (`ElementTypes`' table, and on macOS `MacScrollSign`) as each test case starts. Its one
/// callback touches nothing but those locks (each `forget()` is `nonisolated`), so it is correct whichever thread or
/// actor XCTest calls it on.
private final class ForgetAtEachTest: NSObject, XCTestObservation {
    func testCaseWillStart(_ testCase: XCTestCase) {
        ElementTypes.forget()
        #if os(macOS)
            MacScrollSign.forget()
        #endif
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
}

extension XCTestCase {
    /// Sets the test's execution-time allowance and prints it as `ALLOWANCE <seconds> [<test>]`, the line app:test's
    /// duration report reads to measure each run against the allowance it had (`mise-tasks/app/test-durations.py`,
    /// docs/04-test-plan.md §5.2). A test's typical duration on the slowest CI leg stays within a third of this; a
    /// test that needs more is split into tests that each prove one flow, and this number is never raised to make room.
    ///
    /// More than `maximumAllowance` is refused here, where it is written: xcodebuild holds every test to app:test's
    /// `-maximum-test-execution-time-allowance` whatever it sets, so a larger number would only make the report measure
    /// the run against a limit it never had (review of PR #33, M1). The test then fails in `setUp` and runs under the
    /// default. This is the one place an allowance is set (`test:scripts` checks that nothing else assigns
    /// `executionTimeAllowance`), so every test's allowance is printed.
    func allowance(_ seconds: TimeInterval, file: StaticString = #filePath, line: UInt = #line) {
        guard seconds > 0, seconds <= Self.maximumAllowance else {
            XCTFail(
                "allowance(\(seconds)) is outside 0 to \(Int(Self.maximumAllowance)) s, app:test's ceiling: a test "
                    + "that needs more is split, never given more (docs/04-test-plan.md §5.2)", file: file, line: line)
            return
        }
        executionTimeAllowance = seconds
        print("ALLOWANCE \(Int(seconds)) [\(name)]")
    }

    /// app:test's `-maximum-test-execution-time-allowance` (`mise-tasks/app/test`), the most any test can have.
    static var maximumAllowance: TimeInterval { 600 }
}
