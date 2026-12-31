import XCTest

/// Milestone 3 UI tests, run on iOS and macOS (docs/04-test-plan.md §5), each in one launch to keep the iOS job short:
/// a password changed on the other device is announced after a sync and refuses the old password here, with the way out
/// shown (PRD F10.1); the person takes the way out, then removes that device from the Devices screen with a password of
/// their own (F10.2, docs/02-architecture.md §7.8), which is the one that opens the vault afterwards; and the question
/// before a device is removed whose changes wait here for an update. The other device is `UITestPeer`, enrolled over
/// the shared in-memory transport.
final class DeviceRevocationTests: XCTestCase {
    static let newPassword = "a password chosen on revoking"

    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    func testPasswordChangedElsewhereThenRevokeThatDevice() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()
        let password = OnboardingAndUnlockTests.password
        app.openSettings()
        // With nothing to send yet, the first sync's line may say only "Up to date."; every line ends in a full stop.
        app.syncNow(expecting: ".")
        step("the other device joins")
        app.runPeerHook(AccessibilityID.Debug.peerJoin, expecting: "joined")
        step("the password changed elsewhere")
        app.runPeerHook(AccessibilityID.Debug.peerPassword, expecting: "password was changed")
        app.syncNow(expecting: "new account password")
        app.waitForText("changed on another device", in: AccessibilityID.Settings.syncNotice, timeout: 5)
        app.closeSettings()

        // The old password is refused with the way out; this device's password, through that way, opens it.
        step("lock and unlock")
        app.backToList()
        app.buttons["items.lock"].firstMatch.click()
        let unlock = app.secureTextFields["unlock.password"]
        XCTAssertTrue(unlock.appears(within: 10), app.debugDescription)
        unlock.click()
        unlock.enterText(password + "\n")
        XCTAssertTrue(app.element(AccessibilityID.Unlock.passwordChanged).appears(within: 15))
        unlock.click()
        unlock.enterText(password)
        app.tapWhenEnabled(AccessibilityID.Unlock.ignoreChange, at: .outsideForm)
        XCTAssertTrue(app.buttons["items.add"].appears(within: 15), app.debugDescription)

        // The device that changed it is removed, with a new password.
        step("devices: revoke")
        app.openScreen(AccessibilityID.Settings.devices)
        let other = UITestNames.otherDevice
        XCTAssertTrue(
            app.element(AccessibilityID.Devices.row(other)).appears(within: 10), app.debugDescription)
        XCTAssertTrue(app.element(AccessibilityID.Devices.thisDevice).isPresent, "this device is not marked")
        app.tap(AccessibilityID.Devices.revoke(other), at: .either)
        app.enter(password, into: AccessibilityID.Devices.current, as: .secureTextField, at: .either)
        app.enter(Self.newPassword, into: AccessibilityID.Devices.new, as: .secureTextField, at: .either)
        app.enter(Self.newPassword, into: AccessibilityID.Devices.confirmation, as: .secureTextField, at: .either)
        app.tap(AccessibilityID.Devices.confirm, at: .outsideForm)
        app.waitForText("was removed", in: AccessibilityID.Devices.notice)
        XCTAssertTrue(app.buttons[AccessibilityID.Devices.confirm].disappears(within: 5), "still open")
        XCTAssertFalse(app.element(AccessibilityID.Devices.revoke(other)).isPresent, "a removed device offered again")
        app.closeScreen()
        app.closeSettings()
        step("the new password")
        app.lockAndUnlock(password: Self.newPassword)
    }

    /// Changes made on the other device wait here for an update of Watchword: removing it asks first, naming the vault
    /// (docs/02-architecture.md §7.8). Cancel removes nothing and leaves the form open; Remove Now removes the device.
    /// This device launches as one that has not been updated.
    @MainActor
    func testRemovingADeviceWhoseChangesWaitForAnUpdateAsksFirst() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount(arguments: ["--uitest", "--uitest-older-build"])
        app.addItem(title: "Library")
        app.openSettings()
        app.syncNow()
        step("a change made elsewhere waits")
        // The launch's first peer hook also enrols the other device and syncs it twice.
        app.runPeerHook(AccessibilityID.Debug.peerRename, expecting: "Renamed", finishWithin: 30)
        app.syncNow(expecting: "waiting for an update")
        app.waitForText("Update Watchword", in: AccessibilityID.Settings.syncNotice, timeout: 5)

        step("asked, and cancelled")
        app.openScreen(AccessibilityID.Settings.devices)
        let other = UITestNames.otherDevice
        app.tap(AccessibilityID.Devices.revoke(other), at: .either)
        sendRemoval(in: app)
        let question = app.staticTexts.matching(
            NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", "in “Personal” are", "in “Personal” are")
        ).firstMatch
        XCTAssertTrue(question.appears(within: 20), app.debugDescription)
        // The form behind the question has a Cancel of its own, with its identifier.
        let cancel = app.buttons.matching(
            NSPredicate(format: "label == %@ AND identifier != %@", "Cancel", AccessibilityID.Devices.cancel)
        ).firstMatch
        XCTAssertTrue(cancel.appears(within: 10), app.debugDescription)
        cancel.click()
        XCTAssertTrue(question.disappears(within: 10), "the question is still there")
        XCTAssertTrue(app.buttons[AccessibilityID.Devices.confirm].isPresent, "the form was closed")
        XCTAssertFalse(app.element(AccessibilityID.Devices.notice).isPresent, "removed all the same")

        step("asked again, and removed")
        sendRemoval(in: app)
        XCTAssertTrue(question.appears(within: 20), app.debugDescription)
        app.confirm("Remove Now")
        app.waitForText("was removed", in: AccessibilityID.Devices.notice)
        XCTAssertTrue(app.buttons[AccessibilityID.Devices.confirm].disappears(within: 5), "still open")
        XCTAssertFalse(app.element(AccessibilityID.Devices.revoke(other)).isPresent, "a removed device offered again")
    }

    /// Fills in the form's three passwords and presses its Remove.
    @MainActor
    private func sendRemoval(in app: XCUIApplication) {
        for (text, field) in [
            (OnboardingAndUnlockTests.password, AccessibilityID.Devices.current),
            (Self.newPassword, AccessibilityID.Devices.new), (Self.newPassword, AccessibilityID.Devices.confirmation),
        ] {
            app.enter(text, into: field, as: .secureTextField, at: .either)
        }
        app.tap(AccessibilityID.Devices.confirm, at: .outsideForm)
    }
}

/// Names `UITestPeer` gives the rest of the household (Apps/Shared/UITestPeer.swift), which the tests cannot import.
enum UITestNames {
    static let otherDevice = "Other UI-test device"
    static let changedPassword = "changed on the other device"
}
