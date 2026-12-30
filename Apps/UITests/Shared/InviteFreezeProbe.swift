import XCTest

/// A probe, not for main: only the first opening of the invitation screen after a launch, as part 4 of the tour does it.
final class InviteFreezeProbe: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        allowance(600)
    }

    @MainActor
    func testFirstOpening() throws {
        let app = XCUIApplication.launchedWithAccount(arguments: Screens.launchArguments)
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
        app.tap(AccessibilityID.Vault.invite, as: nil, at: .either)
        app.tap(AccessibilityID.Invite.startSession, at: .top)
        XCTAssertTrue(app.element(AccessibilityID.Invite.number).appears(within: 15), app.debugDescription)
    }
}
