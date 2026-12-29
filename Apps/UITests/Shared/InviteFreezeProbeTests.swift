import XCTest

/// A probe, not for main: how often the first screen of an invitation takes far longer than its usual second to open,
/// with `app:test`'s sampler taking the app's stacks while nothing happens.
final class InviteFreezeProbeTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        allowance(600)
    }

    @MainActor func testFreshA() throws { try open(times: 1) }
    @MainActor func testFreshB() throws { try open(times: 1) }
    @MainActor func testFreshC() throws { try open(times: 1) }
    @MainActor func testFreshD() throws { try open(times: 1) }
    @MainActor func testFreshE() throws { try open(times: 1) }
    @MainActor func testFreshF() throws { try open(times: 1) }
    @MainActor func testLoopA() throws { try open(times: 40) }
    @MainActor func testLoopB() throws { try open(times: 40) }
    @MainActor func testLoopC() throws { try open(times: 40) }

    /// Part 4 of the tour as far as the invitation, then in and out of it.
    @MainActor
    private func open(times: Int) throws {
        let began = Date()
        let app = XCUIApplication.launchedWithAccount()
        app.openSettings()
        app.syncNow(expecting: ".")
        app.openScreen(AccessibilityID.Settings.vaults)
        app.tap(AccessibilityID.Vaults.add, at: .outsideForm)
        app.enter("Household", into: AccessibilityID.Vaults.newName, at: .top)
        app.tap(AccessibilityID.Vaults.create, at: .outsideForm)
        app.tap(AccessibilityID.Vaults.row("Household"), as: nil, at: .either)
        app.tap(AccessibilityID.Vault.share, at: .either)
        app.confirm("Share")
        XCTAssertTrue(app.element(AccessibilityID.Vault.member("You")).appears(within: 10), app.debugDescription)
        for round in 1...times {
            // Room for one freeze of five minutes within the allowance.
            guard Date().timeIntervalSince(began) < 200 else { break }
            let start = Date()
            app.tap(AccessibilityID.Vault.invite, as: nil, at: .either)
            XCTAssertTrue(app.element(AccessibilityID.Invite.startSession).appears(within: 30), app.debugDescription)
            print("PROBE \(name) round \(round) opened in \(Int(Date().timeIntervalSince(start) * 1000)) ms")
            guard round < times else { break }
            app.navigationBars["Invite Someone"].buttons.firstMatch.tap()
            XCTAssertTrue(app.element(AccessibilityID.Vault.member("You")).appears(within: 30), app.debugDescription)
        }
    }
}
