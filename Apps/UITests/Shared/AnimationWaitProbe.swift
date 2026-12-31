import XCTest

/// A probe, not for main: launches the app again and again, and says how long each of the two steps took at which
/// XCTest has waited a minute for the app's animations: the first field of a fresh launch, and an item's trash button.
final class AnimationWaitProbe: XCTestCase {
    override func setUp() {
        continueAfterFailure = true
        allowance(600)
    }

    @MainActor func testA() throws { try launches() }
    @MainActor func testB() throws { try launches() }
    @MainActor func testC() throws { try launches() }
    @MainActor func testD() throws { try launches() }
    @MainActor func testE() throws { try launches() }
    @MainActor func testF() throws { try launches() }
    @MainActor func testG() throws { try launches() }
    @MainActor func testH() throws { try launches() }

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
