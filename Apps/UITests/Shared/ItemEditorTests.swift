import XCTest

/// The full item editor, the item's screen and the list's search, on iOS and macOS (docs/04-test-plan.md §5; PRD F1.2,
/// F2.3, F6.3): what is typed into fields of several kinds is there when the item is opened again. What the editor
/// decides is tested in `WatchwordPresentationTests`.
final class ItemEditorTests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
        // A hang fails with a report rather than eating the job (`app:test` turns the allowances on).
        allowance(600)
    }

    @MainActor
    func testFieldsOfSeveralKindsAreReadBack() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()

        step("a new item")
        app.startNewItem(title: "Library")
        // A site and one that looks like it: saved only on the answer to a question.
        app.enter("citylibrary.org, cityl1brary.org", into: "edit.host", at: .either)
        app.enter("pat", into: "edit.username", at: .either)
        app.addField("One-time code", as: "totp", focusing: app.secureTextFields[AccessibilityID.Edit.value("totp.0")])
        app.enter("JBSW Y3DP EHPK 3PXP", into: AccessibilityID.Edit.value("totp.0"), as: .secureTextField, at: .below)
        // Return adds the tag, and does not press Save: `enter` ends with it on iOS only.
        #if os(iOS)
            app.enter("reading", into: AccessibilityID.Edit.newTag, at: .below)
        #else
            app.enter("reading\n", into: AccessibilityID.Edit.newTag, at: .below)
        #endif
        app.reveal(AccessibilityID.Edit.removeTag("reading"), as: .button, at: .either)

        step("the look-alike is confirmed")
        let save = app.buttons["edit.save"].firstMatch
        XCTAssertTrue(save.isPresent, "the editor closed on Return")
        save.click()
        app.confirm("Add Anyway")
        XCTAssertTrue(save.disappears(within: 10), "the editor is still open after the answer")

        step("read back")
        app.itemRow("Library").firstMatch.click()
        // Its row is there before the code is said to be hidden: a form on iOS makes a row only near the visible part.
        app.reveal(AccessibilityID.Detail.showOneTimeCode, as: .button, at: .either)
        XCTAssertFalse(app.element(AccessibilityID.Detail.oneTimeCode).isPresent, "the code is shown unasked")
        app.tap(AccessibilityID.Detail.showOneTimeCode, at: .either)
        XCTAssertTrue(app.element(AccessibilityID.Detail.oneTimeCode).appears(within: 10), app.debugDescription)
        app.waitForText("reading", in: AccessibilityID.Detail.tags, as: .staticText)

        step("edited")
        app.buttons["detail.edit"].firstMatch.click()
        let username = app.reveal("edit.username", as: .textField, at: .top)
        XCTAssertEqual(username.value as? String, "pat")
        username.click()
        username.clearAndType("sam")
        // Cancel asks first, now that something would be lost.
        app.tapWhenEnabled(AccessibilityID.Edit.cancel, at: .outsideForm)
        app.confirm("Keep Editing")
        app.saveItem("Library")
        XCTAssertTrue(app.staticTexts["sam"].firstMatch.appears(within: 10), app.debugDescription)
        app.reveal(AccessibilityID.Detail.showOneTimeCode, as: .button, at: .either)

        step("moved, renamed and taken out")
        app.buttons["detail.edit"].firstMatch.click()
        app.chooseMore("Move Up", of: "totp.0")
        let below = app.reveal("edit.username", as: .textField, at: .either)
        let more = app.reveal(AccessibilityID.Edit.more("totp.0"), at: .either)
        XCTAssertLessThan(more.frameNow.minY, below.frameNow.minY, "the code is not above the user name")
        app.chooseMore("Rename", of: "totp.0")
        // The name has the focus without a tap.
        let name = app.textFields[AccessibilityID.Edit.label("totp.0")].firstMatch
        XCTAssertTrue(name.appears(within: 10), app.debugDescription)
        XCTAssertTrue(name.takesFocus(within: 10), "Rename left the focus elsewhere: \(app.debugDescription)")
        name.clearAndType("Library code")
        app.chooseMore("Remove…", of: "totp.0")
        // The question names the field as it is called now.
        XCTAssertTrue(
            app.staticTexts["Remove “Library code”?"].firstMatch.appears(within: 10), app.debugDescription)
        app.confirm("Remove")
        XCTAssertTrue(more.disappears(within: 10), "the field is still there")
        app.saveItem("Library")
    }

    /// PROBE, never for main: whether a box just asked for ever lacks the focus.
    @MainActor
    func testProbeNewBoxTakesFocus() throws {
        let app = XCUIApplication.launchedWithAccount()
        app.startNewItem(title: "Library")
        app.enter("pat", into: "edit.username", at: .either)
        app.addField("One-time code", as: "totp")
        app.enter("JBSW Y3DP EHPK 3PXP", into: AccessibilityID.Edit.value("totp.0"), as: .secureTextField, at: .below)
        app.saveItem("Library")
        app.itemRow("Library").firstMatch.click()
        let end = Date().addingTimeInterval(470)
        func check(_ box: XCUIElement, _ what: String) {
            print("PROBE \(box.takesFocus(within: 4) ? "took" : "MISSED") \(what)")
        }
        while Date() < end {
            app.buttons["detail.edit"].firstMatch.click()
            app.chooseMore("Move Up", of: "totp.0")
            for row in ["totp.0", "username.0"] {
                app.chooseMore("Rename", of: row)
                check(app.textFields[AccessibilityID.Edit.label(row)].firstMatch, "rename")
            }
            app.chooseMore("Move Down", of: "totp.0")
            app.chooseMore("Rename", of: "totp.0")
            check(app.textFields[AccessibilityID.Edit.label("totp.0")].firstMatch, "moved, its box open")
            app.reveal(AccessibilityID.Edit.addField, at: .below).click()
            app.chooseFromMenu("Recovery codes")
            check(app.textViews[AccessibilityID.Edit.value("recoveryCodes.0")].firstMatch, "added codes")
            app.reveal(AccessibilityID.Edit.addField, at: .below).click()
            app.chooseFromMenu("One-time code")
            check(app.secureTextFields[AccessibilityID.Edit.value("totp.1")].firstMatch, "added secret")
            app.tapWhenEnabled(AccessibilityID.Edit.cancel, at: .outsideForm)
            // Moved up and down again with blank boxes added, nothing may have changed, and nothing is then asked.
            let discard = app.buttons.matching(NSPredicate(format: "label == %@", "Discard Changes")).firstMatch
            if discard.appears(within: 2) { discard.click() }
            XCTAssertTrue(app.buttons["detail.edit"].firstMatch.appears(within: 10))
        }
    }

    /// The keyboard makes two hyphens a dash and straight quotes curly ones in an ordinary field, and a site then
    /// refuses the password.
    @MainActor
    func testWhatIsTypedIsKeptAndARecoveryCodeIsMarkedUsed() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()

        step("a new item")
        app.startNewItem(title: "Mail")
        let password = #"a--b "c" d'e"#
        app.tapWhenEnabled(AccessibilityID.Edit.show("password.0"), at: .either)
        app.enter(password, into: "edit.password", at: .either)
        app.addField("Recovery codes", as: "recoveryCodes")
        let codes = ["alpha--1", #"bravo"2"'3'"#]
        app.typeLines(codes.joined(separator: "\n"), into: AccessibilityID.Edit.value("recoveryCodes.0"))
        app.saveItem("Mail")

        step("read back")
        app.itemRow("Mail").firstMatch.click()
        app.tapWhenEnabled("detail.copy.Password.show", at: .either)
        XCTAssertTrue(app.staticTexts[password].firstMatch.appears(within: 10), app.debugDescription)
        app.tapWhenEnabled(AccessibilityID.Detail.showCodes, at: .either)
        for code in codes {
            XCTAssertTrue(app.staticTexts[code].firstMatch.appears(within: 10), app.debugDescription)
        }

        step("marked")
        app.waitForText("2 of 2", in: AccessibilityID.Detail.unusedCodes, as: .staticText)
        app.tapWhenEnabled(AccessibilityID.Detail.markCode(1), at: .either)
        app.waitForText("1 of 2", in: AccessibilityID.Detail.unusedCodes, as: .staticText)
    }

    /// The list is searched by the core's rule (PRD F2.3), which `ItemSearchTests` tests: here, that the list's search
    /// field reaches it. Two words, in another case and order, that no one field of the item holds.
    @MainActor
    func testTheListShowsWhatIsSearchedFor() throws {
        step("launch")
        let app = XCUIApplication.launchedWithAccount()

        step("two items")
        app.addLogin(title: "Library", host: "citylibrary.org", username: "pat", password: nil)
        app.addLogin(title: "Mail", host: "mail.example", username: "sam", password: nil)

        step("one is found")
        let search = app.searchFields.firstMatch
        XCTAssertTrue(search.appears(within: 10), app.debugDescription)
        search.click()
        search.enterText("PAT library")
        XCTAssertTrue(app.itemRow("Mail").disappears(within: 10), "an item without the words is still listed")
        XCTAssertTrue(app.itemRow("Library").isPresent, "the item with both words is not listed")

        step("neither is")
        search.enterText(" sam")
        XCTAssertTrue(app.itemRow("Library").disappears(within: 10), "an item with two of three words is listed")
    }
}

extension XCUIApplication {
    /// Opens the editor on a new item and gives it a title.
    func startNewItem(title: String) {
        let add = buttons["items.add"].firstMatch
        XCTAssertTrue(add.appears(within: 10), debugDescription)
        add.click()
        enter(title, into: "edit.title", at: .top)
    }

    /// Saves, and waits for the list or the item to be back.
    func saveItem(_ title: String) {
        let save = buttons["edit.save"].firstMatch
        save.click()
        XCTAssertTrue(save.disappears(within: 10), "the editor is still open")
    }

    /// Adds a field from the editor's menu, and waits for its row. `box`, its value's, then has the focus without a tap;
    /// that is asked first, since looking for the row can scroll, which ends the typing on iOS.
    func addField(_ name: String, as kind: String, focusing box: XCUIElement? = nil) {
        reveal(AccessibilityID.Edit.addField, at: .below).click()
        chooseFromMenu(name)
        if let box {
            XCTAssertTrue(
                box.firstMatch.takesFocus(within: 10), "a new field left the focus elsewhere: \(debugDescription)")
        }
        reveal(AccessibilityID.Edit.label(kind + ".0"), as: .textField, at: .either)
    }

    /// Chooses from the More menu of `row`.
    func chooseMore(_ name: String, of row: String) {
        reveal(AccessibilityID.Edit.more(row), at: .either).click()
        chooseFromMenu(name)
    }

    /// The menu just opened: its items are buttons on iOS and menu items on macOS.
    func chooseFromMenu(_ name: String) {
        #if os(iOS)
            let choices = buttons.matching(NSPredicate(format: "label == %@", name))
        #else
            let choices = menuItems.matching(NSPredicate(format: "title == %@ OR label == %@", name, name))
        #endif
        XCTAssertTrue(choices.firstMatch.appears(within: 10), debugDescription)
        #if os(iOS)
            choices.firstMatch.click()
        #else
            // Every row's menu has the same items, and only an open one's can be pressed.
            (choices.allElementsBoundByIndex.first { $0.isHittable } ?? choices.firstMatch).click()
        #endif
    }

    /// Types into the control of several lines with `identifier`: Return is a line there, so it does not end the
    /// typing.
    func typeLines(_ text: String, into identifier: String) {
        let field = reveal(identifier, as: .textView, at: .below)
        field.click()
        field.enterText(text)
    }
}
