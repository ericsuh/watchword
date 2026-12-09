import XCTest

/// An experiment, not for merge: removed in the commit after its runs (docs/04-test-plan.md §5, the fourth rule).
/// Experiment v3 (runs 48265633562, 48265637209) showed that on the onboarding kit switch's first touch a tap (60 to
/// 70 ms) missed 7 times in 24 and a press held 0.3 s none in 23. A person's tap lasts roughly 80 to 150 ms, so v4 asks
/// whether a first touch of that length is dropped too: if it is, the switch may ignore a person's first tap, and the
/// held press would hide an app defect rather than work round a harness artefact. Each sample is one fresh launch and
/// onboarding, with the touch record kept, and the first touch on the switch, where onboarding leaves it, at 85% of
/// its width, in one of three arms taken in turn:
///
/// - `tap`: XCUITest's tap, the control (the run is in the condition where first touches miss only if this misses);
/// - `press0.1`: a press held for 0.1 s;
/// - `press0.15`: a press held for 0.15 s.
///
/// A miss does not fail the sample: it is counted, with the app's touch record before and after (the touch's real
/// start and end, the recognizers that acted, the switch's events) and both trees. Run it with `--repeat`; a stalled
/// query still ends the run.
final class KitSwitchFirstTouchExperimentTests: XCTestCase {
    enum Arm: String, CaseIterable {
        case tap
        case press100ms = "press0.1"
        case press150ms = "press0.15"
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
        app.launchArguments = ["--uitest", XCUIApplication.touchRecordArgument]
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
        case .press100ms: point.press(forDuration: 0.1)
        case .press150ms: point.press(forDuration: 0.15)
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
