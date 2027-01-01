import XCTest

/// A probe, not for main: exports again and again from a fresh launch, as part 8 of the screenshot tour does, and says
/// how long the app took from the tap on Export to the report. In mac-run 53127760393 that took 158 s once.
final class ExportWaitProbe: XCTestCase {
    override func setUp() {
        continueAfterFailure = true
        allowance(600)
    }

    @MainActor func testA() throws { exports() }
    @MainActor func testB() throws { exports() }
    @MainActor func testC() throws { exports() }
    @MainActor func testD() throws { exports() }

    @MainActor
    private func exports() {
        let began = Date()
        var round = 0
        while Date().timeIntervalSince(began) < 240 {
            round += 1
            let app = XCUIApplication.launchedWithAccount()
            app.addLogin(title: "Library", host: "citylibrary.org", username: "pat", password: nil)
            for turn in 1...3 {
                app.openScreen(AccessibilityID.Settings.export)
                XCTAssertTrue(app.element(AccessibilityID.Export.warning).appears(within: 10))
                app.chooseExportKind("applePasswordsCSV", at: .top)
                app.enter(
                    OnboardingAndUnlockTests.password, into: AccessibilityID.Export.password, as: .secureTextField,
                    at: .either)
                let start = Date()
                app.tap(AccessibilityID.Export.run, at: .either)
                app.waitForText("item(s) in the file", in: AccessibilityID.Export.count, as: .staticText)
                let took = (Date().timeIntervalSince(start) * 10).rounded() / 10
                print("PROBE \(name) \(start.ISO8601Format()) round \(round) export \(turn): \(took) s")
                app.closeScreen()
            }
        }
    }
}
