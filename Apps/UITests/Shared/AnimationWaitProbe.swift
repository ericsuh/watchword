import XCTest

/// A probe, not for main: launches the app again and again, and says how long each of the two steps took at which
/// XCTest has waited a minute for the app's animations: the first field of a fresh launch, and an item's trash button.
final class AnimationWaitProbe: XCTestCase {
    override func setUp() {
        continueAfterFailure = true
        allowance(600)
    }

    /// One start that nothing ends: every step between it and its end should take XCTest's whole minute.
    @MainActor func test1LostEnd() throws {
        let app = launched(with: "WATCHWORD_PROBE_LOSE_AN_END")
        let began = Date()
        while Date().timeIntervalSince(began) < 300 {
            let start = Date()
            app.buttons["items.add"].click()
            XCTAssertTrue(app.buttons["edit.cancel"].appears(within: 10))
            app.buttons["edit.cancel"].click()
            print("PROBE lost end, \(Self.tenths(began, start)) s in: open and close took \(Self.tenths(start, Date())) s")
        }
    }

    /// The same steps in an app that animates nothing.
    @MainActor func test2Still() throws {
        let app = launched(with: "WATCHWORD_PROBE_STILL")
        for _ in 1...5 {
            let start = Date()
            app.buttons["items.add"].click()
            XCTAssertTrue(app.buttons["edit.cancel"].appears(within: 10))
            app.buttons["edit.cancel"].click()
            print("PROBE still: open and close took \(Self.tenths(start, Date())) s")
        }
        app.addItem(title: "Library")
        app.moveToTrash("Library")
    }

    @MainActor
    private func launched(with switchName: String) -> XCUIApplication {
        let app = XCUIApplication.underTest()
        app.launchEnvironment["WATCHWORD_UITEST_PASSWORD"] = OnboardingAndUnlockTests.password
        app.launchEnvironment[switchName] = "1"
        app.launch()
        app.createAccount(password: OnboardingAndUnlockTests.password)
        return app
    }

    @MainActor func testA() throws { try launches() }
    @MainActor func testB() throws { try launches() }
    @MainActor func testC() throws { try launches() }
    @MainActor func testD() throws { try launches() }

    @MainActor
    private func launches() throws {
        let began = Date()
        var round = 0
        while Date().timeIntervalSince(began) < 240 {
            round += 1
            let start = Date()
            let app = XCUIApplication.launchedWithAccount()
            let ready = Date()
            app.addItem(title: "Library")
            let added = Date()
            app.moveToTrash("Library")
            let trashed = Date()
            print(
                "PROBE \(name) \(start.ISO8601Format()) round \(round): account \(Self.tenths(start, ready)) s, "
                    + "item \(Self.tenths(ready, added)) s, trash \(Self.tenths(added, trashed)) s")
        }
    }

    private static func tenths(_ from: Date, _ to: Date) -> String {
        "\((to.timeIntervalSince(from) * 10).rounded() / 10)"
    }
}
