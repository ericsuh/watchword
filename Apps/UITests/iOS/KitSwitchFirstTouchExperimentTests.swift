import XCTest

/// An experiment, not for merge: removed in the commit after its runs (docs/04-test-plan.md §5, the fourth rule).
/// Experiment v4 (runs 48349339258, 48349345132) showed that the first touch on the onboarding kit switch is dropped
/// for a tap (0.06 to 0.07 s, 4 in 17) and for a 0.1 s press (0.11 to 0.12 s, 3 in 17), and never for 0.15 s or
/// longer; every miss's record lists `UIScrollViewDelayedTouchesBeganGestureRecognizer`, the form's scroll view delays
/// a content touch by about 150 ms (`delaysContentTouches`), and on every hit the switch's recognizer acted only at or
/// after the lift. v5 asks whether that delay is what drops the touch. Each sample is one fresh launch and onboarding,
/// with the touch record kept, and the first touch on the switch, where onboarding leaves it, at 85% of its width, in
/// one of four arms taken in turn:
///
/// - `tap/delay`, `press0.1/delay`: XCUITest's tap, or a press held 0.1 s, with UIKit's default delay (the controls:
///   the run is in the condition where first touches miss only if these miss);
/// - `tap/nodelay`, `press0.1/nodelay`: the same touches in a launch that turns every scroll view's content-touch
///   delay off (`--uitest-no-content-touch-delay`, which the app's touch record honours).
///
/// The record's start of the touch says whether the switch's scroll view delayed content touches, so each sample shows
/// the condition it met. A miss does not fail the sample: it is counted, with the record before and after and both
/// trees. Run it with `--repeat`; a stalled query still ends the run.
final class KitSwitchFirstTouchExperimentTests: XCTestCase {
    enum Arm: String, CaseIterable {
        case tapWithDelay = "tap/delay"
        case tapWithoutDelay = "tap/nodelay"
        case pressWithDelay = "press0.1/delay"
        case pressWithoutDelay = "press0.1/nodelay"

        var removesDelay: Bool { self == .tapWithoutDelay || self == .pressWithoutDelay }

        var taps: Bool { self == .tapWithDelay || self == .tapWithoutDelay }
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
        if arm.removesDelay { app.launchArguments.append("--uitest-no-content-touch-delay") }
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
        if arm.taps {
            point.tap()
        } else {
            point.press(forDuration: 0.1)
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
