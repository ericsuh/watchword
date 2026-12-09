import XCTest

/// An experiment, not for merge: removed in the commit after its runs (docs/04-test-plan.md §5, the fourth rule). The
/// first touch on the onboarding kit switch misses about one time in ten on a CI simulator. Each sample here is one
/// fresh launch and onboarding, and one touch on the switch made as `turnOn` makes it (at rest, 85% of the control's
/// width), in one of four arms taken in turn, so that runner load falls on all of them alike:
///
/// - `first`: the switch where onboarding leaves it, near the window's foot, and the first touch since the kit appeared.
/// - `draggedBack`: one bounded drag (`drag(_:by:)`) moving the switch as far towards the window's middle as the form
///   scrolls, and one back, so that it is touched where `first` touches it, after the form has been dragged and later.
/// - `lateNeutral`: three taps on the Secret Key's text first (touches that change nothing, and take about as long as
///   the drags), then the touch where `first` makes it. Not dragged, but as late.
/// - `raised`: one bounded drag first, then the touch with the switch higher up.
///
/// The first run (at 6aa3048: `first`, one neutral tap, `raised`) missed 1 in 14, 2 in 13 and 0 in 13, and every miss
/// was a touch that reached the switch and changed nothing; `raised` was also the latest touch after the kit appeared.
/// These arms separate the place, a drag of the form before the touch, and the time since the screen appeared.
///
/// A miss does not fail the sample: it is counted, with the app's touch record before and after (now with the
/// recognizers that acted and the switch's control events) and both trees. Run it with `--repeat`; a stalled query
/// still ends the run.
final class KitSwitchFirstTouchExperimentTests: XCTestCase {
    enum Arm: String, CaseIterable {
        case first
        case draggedBack
        case lateNeutral
        case raised
    }

    @MainActor private static var samples = 0

    override func setUp() {
        continueAfterFailure = false
        executionTimeAllowance = 600
    }

    @MainActor
    func testFirstTouchOnTheKitSwitch() {
        let sample = Self.samples
        Self.samples += 1
        let arm = Arm.allCases[sample % Arm.allCases.count]
        let app = XCUIApplication()
        app.launchArguments = ["--uitest"]
        app.launch()
        XCTAssertTrue(app.secureTextFields["onboarding.password"].appears(within: 10))
        app.typeText(OnboardingAndUnlockTests.password, into: "onboarding.password", as: .secureTextField)
        app.typeText(OnboardingAndUnlockTests.password + "\n", into: "onboarding.confirm", as: .secureTextField)
        let secretKey = app.staticTexts["kit.secretKey"]
        XCTAssertTrue(secretKey.appears(within: 30))
        let row = app.reveal("kit.confirmSaved", as: .switch)
        let control = row.switches.firstMatch
        XCTAssertTrue(control.isPresent, "no switch inside the row")
        switch arm {
        case .first:
            break
        case .draggedBack:
            if let frame = app.presentFrame(of: control) {
                app.drag(row, by: frame.midY - app.frame.midY)
                if let raised = app.settledFrame(of: control, identifier: "kit.confirmSaved") {
                    app.drag(row, by: raised.midY - frame.midY)
                }
            }
        case .lateNeutral:
            for _ in 0..<3 { secretKey.tap() }
        case .raised:
            if let frame = app.presentFrame(of: control) {
                app.drag(row, by: frame.midY - app.frame.midY)
            }
        }
        let before = app.touchRecord()
        guard let rest = app.settledFrame(of: control, identifier: "kit.confirmSaved") else { return }
        control.coordinate(withNormalizedOffset: CGVector(dx: 0.85, dy: 0.5)).tap()
        let taken = row.turnsOn(within: 5)
        let after = app.touchRecord()
        print("EXPERIMENT sample \(sample) arm \(arm.rawValue): \(taken ? "TAKEN" : "MISSED") at rest at \(rest)")
        print("EXPERIMENT sample \(sample) record before: \(before)")
        print("EXPERIMENT sample \(sample) record after: \(after)")
        if !taken {
            app.attachSystemTree("experiment sample \(sample)")
            app.attachTree("experiment sample \(sample)", target: "kit.confirmSaved")
        }
    }
}
