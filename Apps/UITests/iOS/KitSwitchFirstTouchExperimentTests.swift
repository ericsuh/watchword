import XCTest

/// An experiment, not for merge: removed in the commit after its runs (docs/04-test-plan.md §5, the fourth rule). The
/// first touch on the onboarding kit switch misses about one time in ten on a CI simulator; every later touch on the
/// same screen took, at any point and for any length of press. Each sample here is one fresh launch and onboarding, and
/// one touch on the switch made as `turnOn` makes it (at rest, 85% of the control's width), in one of three arms taken
/// in turn, so that runner load falls on all three alike:
///
/// - `first`: the switch where onboarding leaves it, near the window's foot, and the first touch since the kit appeared.
/// - `afterNeutralTouch`: one tap on the Secret Key's text first (a touch that changes nothing), then the same touch at
///   the same place. Differs from `first` only in not being the first touch.
/// - `raised`: one bounded drag first (`drag(_:by:)`), moving the switch as far towards the window's middle as the form
///   scrolls, then the touch. Differs from `afterNeutralTouch` only in where the switch is.
///
/// A miss does not fail the sample: it is counted, with the app's touch record before and after and both trees. Run it
/// with `--repeat`; a stalled query still ends the run.
final class KitSwitchFirstTouchExperimentTests: XCTestCase {
    enum Arm: String, CaseIterable {
        case first
        case afterNeutralTouch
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
        case .afterNeutralTouch:
            secretKey.tap()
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
