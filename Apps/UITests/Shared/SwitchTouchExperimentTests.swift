import XCTest

#if os(iOS)
    /// A diagnostic, on an experiment branch only: where on the Emergency Kit's switch, and where on the screen, does a
    /// single touch fail to change it? The onboarding switch missed two of about 36 first touches at the middle of the
    /// control (its knob, while off), with the form at rest and nothing over it, while 97 earlier touches at the
    /// trailing end of the track all took. Each touch here is one coordinate tap on the inner switch, at rest
    /// (`settledFrame`), after which the value is read for four seconds; the touch is counted as taken or missed, and
    /// nothing is retried. Conditions: the form unscrolled (the switch near the window's foot, as in onboarding) or
    /// scrolled to its end (the switch higher up); the touch on the knob, at the middle, or on the track away from the
    /// knob.
    final class SwitchTouchExperimentTests: XCTestCase {
        override func setUp() {
            continueAfterFailure = true
            executionTimeAllowance = 3000
        }

        @MainActor
        func testWhereASwitchTouchMisses() {
            let app = XCUIApplication()
            app.launchArguments = ["--uitest"]
            app.launch()
            XCTAssertTrue(app.secureTextFields["onboarding.password"].appears(within: 10))
            app.typeText(OnboardingAndUnlockTests.password, into: "onboarding.password", as: .secureTextField)
            app.typeText(
                OnboardingAndUnlockTests.password + "\n", into: "onboarding.confirm", as: .secureTextField)
            XCTAssertTrue(app.staticTexts["kit.secretKey"].appears(within: 30))
            let row = app.switches["kit.confirmSaved"].firstMatch
            let knob = row.switches.firstMatch
            XCTAssertTrue(knob.appears(within: 10), app.debugDescription)

            var tally: [String: (taken: Int, missed: Int)] = [:]
            var touches = 0
            // Where the touch goes, as a fraction of the switch's width, for the transition the touch should make.
            // Off: the knob is at the leading end. On: at the trailing end.
            func offset(_ place: String, turningOn: Bool) -> CGFloat {
                switch place {
                case "knob": return turningOn ? 0.3 : 0.7
                case "middle": return 0.5
                default: return turningOn ? 0.85 : 0.15
                }
            }
            for block in 0..<6 {
                let scrolled = block % 2 == 1
                if scrolled { app.swipeUp() } else { app.swipeDown() }
                let position = scrolled ? "scrolled" : "unscrolled"
                for index in 0..<21 {
                    let place = ["knob", "middle", "track"][index % 3]
                    guard let frame = app.settledFrame(of: knob, identifier: "kit.confirmSaved") else { continue }
                    let wasOn = row.isOn
                    let dx = offset(place, turningOn: !wasOn)
                    let started = Date()
                    knob.coordinate(withNormalizedOffset: CGVector(dx: dx, dy: 0.5)).tap()
                    var taken = false
                    let deadline = Date().addingTimeInterval(4)
                    repeat {
                        if row.isOn != wasOn {
                            taken = true
                            break
                        }
                        _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter")], timeout: 0.25)
                    } while Date() < deadline
                    touches += 1
                    let key = "\(position) \(place) \(wasOn ? "off" : "on")"
                    var entry = tally[key] ?? (0, 0)
                    if taken { entry.taken += 1 } else { entry.missed += 1 }
                    tally[key] = entry
                    let elapsed = (Date().timeIntervalSince(started) * 100).rounded() / 100
                    let outcome = taken ? "taken" : "MISSED"
                    print("EXPERIMENT touch \(touches) \(key) dx \(dx) frame \(frame) \(outcome) after \(elapsed) s")
                }
            }
            for key in tally.keys.sorted() {
                print("EXPERIMENT total \(key): taken \(tally[key]!.taken), missed \(tally[key]!.missed)")
            }
        }

        /// A second diagnostic: does a touch held for a while (as a tap synthesised on a loaded simulator can arrive,
        /// its lift late) decide the switch by the half it is lifted in, where a quick tap toggles wherever it lands?
        /// The two at-rest misses were first touches at the middle of the control (the line between its halves), made
        /// while the app and simulator were busiest, just after the account was created; the 251 touches of the first
        /// diagnostic were quick taps on an idle app and all took. Here every touch is one press at rest
        /// (`settledFrame`), for a duration from none (a tap) to 1.5 s, at the middle, in the half the knob moves to,
        /// and in the half it is in, each way; the value is read for four seconds and the touch counted.
        @MainActor
        func testWhetherAHeldTouchDecidesByHalf() {
            let app = XCUIApplication()
            app.launchArguments = ["--uitest"]
            app.launch()
            XCTAssertTrue(app.secureTextFields["onboarding.password"].appears(within: 10))
            app.typeText(OnboardingAndUnlockTests.password, into: "onboarding.password", as: .secureTextField)
            app.typeText(
                OnboardingAndUnlockTests.password + "\n", into: "onboarding.confirm", as: .secureTextField)
            XCTAssertTrue(app.staticTexts["kit.secretKey"].appears(within: 30))
            let row = app.switches["kit.confirmSaved"].firstMatch
            let knob = row.switches.firstMatch
            XCTAssertTrue(knob.appears(within: 10), app.debugDescription)

            var tally: [String: (taken: Int, missed: Int)] = [:]
            var touches = 0
            for round in 0..<3 {
                for duration in [0.0, 0.3, 0.6, 1.0, 1.5] {
                    for place in ["middle", "towards", "away"] {
                        // Twice each: once turning on, once turning off (whichever the switch is at first).
                        for _ in 0..<2 {
                            guard let frame = app.settledFrame(of: knob, identifier: "kit.confirmSaved") else {
                                continue
                            }
                            let wasOn = row.isOn
                            // Off: the knob is at the leading end and moves to the trailing one; on, the reverse.
                            let dx: CGFloat
                            switch place {
                            case "middle": dx = 0.5
                            case "towards": dx = wasOn ? 0.15 : 0.85
                            default: dx = wasOn ? 0.85 : 0.15
                            }
                            let point = knob.coordinate(withNormalizedOffset: CGVector(dx: dx, dy: 0.5))
                            if duration == 0 { point.tap() } else { point.press(forDuration: duration) }
                            var taken = false
                            let deadline = Date().addingTimeInterval(4)
                            repeat {
                                if row.isOn != wasOn {
                                    taken = true
                                    break
                                }
                                _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter")], timeout: 0.25)
                            } while Date() < deadline
                            touches += 1
                            let key = "held \(duration) s at \(place) turning \(wasOn ? "off" : "on")"
                            var entry = tally[key] ?? (0, 0)
                            if taken { entry.taken += 1 } else { entry.missed += 1 }
                            tally[key] = entry
                            let outcome = taken ? "taken" : "MISSED"
                            print("HOLD touch \(touches) round \(round) \(key) dx \(dx) frame \(frame) \(outcome)")
                        }
                    }
                }
            }
            for key in tally.keys.sorted() {
                print("HOLD total \(key): taken \(tally[key]!.taken), missed \(tally[key]!.missed)")
            }
        }
    }
#endif
