import XCTest

/// An experiment, not for merge: removed in the commit after its runs (docs/04-test-plan.md §5, the fourth rule).
/// Experiment v5 (runs 48393805421, 48393810683) found the first touch on the onboarding kit switch dropped with the
/// form's content-touch delay off too, and in each such miss the switch's own press recognizer had already failed when
/// the lift was handled, where on every hit it had begun. v6 asks whether a miss is a touch whose down the main thread
/// handled only after its lift (a press recognizer that never had a turn of the run loop while the touch was down).
/// Each sample is one fresh launch and onboarding, with the touch record kept (each phase's handling lag, the main
/// thread's stalls), then XCUITest's tap on the switch, where onboarding leaves it, at 85% of its width. The test
/// prints the uptime at the settle's start and end and around the tap, on the clock the app's record uses.
///
/// A miss does not fail the sample: it is counted, with the record before and after and both trees. Run it with
/// `--repeat`; a stalled query still ends the run.
final class KitSwitchFirstTouchExperimentTests: XCTestCase {
    @MainActor private static var samples = 0

    override func setUp() {
        continueAfterFailure = false
        executionTimeAllowance = 600
    }

    @MainActor
    func testFirstTouchOnTheKitSwitch() {
        let sample = Self.samples
        Self.samples += 1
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
        let settleStart = ProcessInfo.processInfo.systemUptime
        guard let rest = app.settledFrame(of: control, identifier: "kit.confirmSaved") else { return }
        let settled = ProcessInfo.processInfo.systemUptime
        let point = control.coordinate(withNormalizedOffset: CGVector(dx: 0.85, dy: 0.5))
        let tapStart = ProcessInfo.processInfo.systemUptime
        point.tap()
        let tapEnd = ProcessInfo.processInfo.systemUptime
        let taken = row.turnsOn(within: 5)
        let after = app.touchRecord()
        let marks = [settleStart, settled, tapStart, tapEnd].map { "\(($0 * 100).rounded() / 100)" }
        print("EXPERIMENT sample \(sample) arm tap: \(taken ? "TAKEN" : "MISSED") at rest at \(rest)")
        print(
            "EXPERIMENT sample \(sample) marks settle \(marks[0]) settled \(marks[1]) tap \(marks[2]) "
                + "tapped \(marks[3])")
        print("EXPERIMENT sample \(sample) record before: \(before)")
        print("EXPERIMENT sample \(sample) record after: \(after)")
        if !taken {
            app.attachSystemTree("experiment sample \(sample)")
            app.attachTree("experiment sample \(sample)", target: "kit.confirmSaved")
        }
    }
}
