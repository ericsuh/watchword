import XCTest

/// An experiment, not for merge: removed in the commit after its runs (docs/04-test-plan.md §5, the fourth rule). The
/// first touch on the onboarding kit switch misses about one time in seven on a CI simulator. In experiment v2 (run
/// 48252090581) every arm missed, the place, a drag and the time since the screen appeared alike; on every hit the
/// switch's own recognizer began only after the tap had lifted, and on every miss no recognizer acted at all. The form
/// delays its content's touches until it knows they are not a scroll, and XCUITest's tap lifts in 60 to 70 ms, so the
/// switch is handed the touch after the lift. Each sample here is one fresh launch and onboarding, and the first touch
/// on the switch, where onboarding leaves it, at 85% of its width, in one of two arms taken in turn:
///
/// - `tap`: a tap, as `turnOn` made it until now.
/// - `held`: a press held for 0.3 s, past the form's delay, so the switch has the touch while the finger is down.
///
/// A miss does not fail the sample: it is counted, with the app's touch record before and after (the recognizers that
/// acted, and when, against the touch's end) and both trees. Run it with `--repeat`; a stalled query still ends the
/// run.
final class KitSwitchFirstTouchExperimentTests: XCTestCase {
    enum Arm: String, CaseIterable {
        case tap
        case held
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
        let before = app.touchRecord()
        guard let rest = app.settledFrame(of: control, identifier: "kit.confirmSaved") else { return }
        let point = control.coordinate(withNormalizedOffset: CGVector(dx: 0.85, dy: 0.5))
        switch arm {
        case .tap: point.tap()
        case .held: point.press(forDuration: 0.3)
        }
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
