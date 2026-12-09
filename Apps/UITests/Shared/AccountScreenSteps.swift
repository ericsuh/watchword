import XCTest

#if os(macOS)
    /// The sign of a scroll-wheel delta that moves a form towards its end, as `scroll` has found it.
    @MainActor private var macScrollSign: CGFloat = 1
#endif

/// Steps the account-screen UI tests and the screenshot tour share. Elements are found by the identifiers in
/// `AccessibilityID` (Apps/Shared/AccessibilityID.swift, compiled into these bundles too).
extension XCUIApplication {
    /// The first element with `identifier`, of `type` when the caller names one, else of the type the identifier was
    /// first seen with in this run (`ElementTypes`), and of any type only for one not seen yet. A lookup of any type
    /// costs about three times a typed one on a CI simulator and stalls more often (docs/04-test-plan.md §5).
    func element(_ identifier: String, as type: XCUIElement.ElementType? = nil) -> XCUIElement {
        descendants(matching: type ?? ElementTypes.type(of: identifier) ?? .any)[identifier].firstMatch
    }

    /// Where a form's target is likely to be, so that `reveal` scrolls that way first.
    enum FormPosition {
        /// Near the top (Settings' Sync Now and UI-test section): scroll back up only.
        case top
        /// Below the fold (Settings' account rows, a review's last buttons): scroll down only.
        case below
        /// Either: down a little first, then up.
        case anywhere
    }

    /// What `reveal` requires of the element before it returns it.
    enum Reach {
        /// On screen and hittable: what a step that clicks, touches or types into it needs.
        case hittable
        /// There, and hittable if it comes to be within a moment: a control that may be disabled, which is not
        /// hittable while it is, and whose caller waits for it to be enabled (`tapWhenEnabled`) or asks whether it is.
        case present
        /// On screen: its middle inside the visible area and, on iOS, not under the keyboard. What "shown" means for
        /// an element nobody acts on: a label or an image is never hittable, and is not asked to be.
        case onScreen
    }

    /// The element with `identifier`, scrolled to if it is not on screen yet. A form's rows out of view are either not
    /// in the hierarchy or in it with a frame outside the visible area (iOS), and asking such an element whether it is
    /// hittable can itself fail ("activation point invalid"); so the frame decides first. An element above the visible
    /// area scrolls the form back, one below scrolls it on, one not there yet scrolls the way `position` says, and one
    /// on screen but not yet hittable (a sheet still animating in) is waited for, not scrolled past. Bounded: at most
    /// eight scrolls and short waits, then a failure with the tree and a screenshot attached.
    ///
    /// Queries are counted here. Each one walks the app's whole accessibility tree (the item list, Settings and the
    /// account screen over it): one to two seconds on a CI simulator, and now and then half a minute. The common
    /// case, an element already in view, is two: its frame, then whether it can be hit. It was five or six, and a
    /// field under the keyboard a dozen more, which made the export test 331 queries and 439 s on a good run. The
    /// lookup names `type` (or the type learnt for the identifier, `element(_:as:)`), and an element first seen here
    /// is looked up by its type from then on.
    ///
    /// `reach` says what the element must be before it is returned (`Reach`); `.onScreen` asks nothing of whether it
    /// can be hit, and fails the step unless it is on screen and clear of the keyboard.
    ///
    /// An element not there at first is waited for, two seconds, only where `position` is `.anywhere`: a target that
    /// may be on a screen still arriving. Where the caller says the target is above or below the fold of a screen
    /// already shown (`.top`, `.below`: Settings' rows), absence means out of view, so the scrolling starts at once:
    /// the wait failed every time there, about two hundred times over 24 passing iOS legs, each a two-second wait
    /// and XCUITest's triage of the failed wait on top (docs/04-test-plan.md §5).
    @discardableResult
    func reveal(
        _ identifier: String, as type: XCUIElement.ElementType? = nil, at position: FormPosition = .anywhere,
        reach: Reach = .hittable, file: StaticString = #filePath, line: UInt = #line
    ) -> XCUIElement {
        var kind = type ?? ElementTypes.type(of: identifier)
        var target = element(identifier, as: kind)
        // A lookup of any type that has found its element has learnt the type from its snapshot (`details(of:)`,
        // iOS): every query this step still makes asks for that type.
        func typeOnceFound() {
            guard kind == nil, let learnt = ElementTypes.type(of: identifier) else { return }
            kind = learnt
            target = element(identifier, as: learnt)
        }
        var frame = presentFrame(of: target)
        // Not there yet (the screen it is on is still arriving) is waited for once, before anything is scrolled.
        if frame == nil, position == .anywhere, target.appears(within: 2) { frame = presentFrame(of: target) }
        if frame != nil { typeOnceFound() }
        if let frame, isVisible(frame, of: target) {
            if reach == .onScreen ? !isUnderKeyboard(frame) : target.canBeHit { return target }
        }
        #if os(iOS)
            // A field typed into outside `enter` leaves the keyboard up over the foot of the form, which the window's
            // frame does not show: a row under it passes as on screen and is not hittable.
            dismissKeyboard(ifCovering: frame)
        #endif
        let defaults: [Bool]
        switch position {
        case .top: defaults = Array(repeating: false, count: 8)
        case .below: defaults = Array(repeating: true, count: 8)
        case .anywhere: defaults = [true, true, true, false, false, false, false, false]
        }
        for towardsEnd in defaults {
            guard let frame = presentFrame(of: target) else {
                scroll(towardsEnd: towardsEnd, to: identifier, as: kind)
                continue
            }
            typeOnceFound()
            if isVisible(frame, of: target) {
                if reach == .onScreen {
                    // Shown unless the keyboard is over it; then the keyboard is put away and the frame read again.
                    if !isUnderKeyboard(frame) { return target }
                    #if os(iOS)
                        dismissKeyboard(ifCovering: frame)
                    #endif
                    continue
                }
                if target.canBeHit { return target }
                #if os(iOS)
                    dismissKeyboard(ifCovering: frame)
                #endif
                if waitUntilHittable(target, timeout: 2) || reach == .present { return target }
                scroll(towardsEnd: towardsEnd, to: identifier, as: kind)
            } else {
                scroll(towardsEnd: direction(toward: target, at: frame) ?? towardsEnd, to: identifier, as: kind)
            }
        }
        if reach == .onScreen {
            if let frame = presentFrame(of: target), isVisible(frame, of: target), !isUnderKeyboard(frame) {
                return target
            }
            attachTree("reveal \(identifier)", target: identifier)
            XCTFail("\(identifier) is not on screen", file: file, line: line)
            return target
        }
        if isReachable(target) { return target }
        if !target.appears(within: 2) {
            attachTree("reveal \(identifier)", target: identifier)
            XCTFail("\(identifier) was not found", file: file, line: line)
        } else if reach != .present, !waitUntilHittable(target, timeout: 2) {
            // In the hierarchy but not reachable: off the screen, or under a sheet that is still there.
            attachTree("reveal \(identifier)", target: identifier)
            XCTFail("\(identifier) is not hittable", file: file, line: line)
        }
        return target
    }

    /// `element`'s frame if it is in the hierarchy, `nil` if it is not, or has gone by the time it is read. Whether it
    /// is there is asked first: that is the cheapest query there is, and a snapshot of an element that is not there is
    /// looked for three times over before it gives up. The frame then comes from a snapshot (`details(of:)`), which is
    /// `nil` for an element that went in between: a read of `frame` there would fail the step on an element that
    /// is simply no longer there (a keyboard put away, a sheet closing). Every frame a step decides on or reports is
    /// read here (docs/04-test-plan.md §5). On iOS the snapshot also teaches `ElementTypes` the element's type.
    func presentFrame(of element: XCUIElement) -> CGRect? {
        guard element.isPresent else { return nil }
        return details(of: element)?.frame
    }

    /// The frame and state of `element`, from one snapshot; `nil` if it has gone. On iOS the snapshot's type is
    /// remembered for its identifier (`ElementTypes`), so that later lookups of it name the type; macOS lookups are
    /// left as they were. A snapshot that cannot be had of an element still there is a query that stalled after
    /// XCUITest's own three attempts: it fails the test here, once, rather than being asked for again
    /// (docs/04-test-plan.md §5).
    func details(of element: XCUIElement) -> (frame: CGRect, isEnabled: Bool)? {
        do {
            let snapshot = try element.snapshot()
            #if os(iOS)
                ElementTypes.learn(from: snapshot)
            #endif
            return (snapshot.frame, snapshot.isEnabled)
        } catch {
            // Gone between the check and the snapshot: a screen on its way out.
            guard element.isPresent else { return nil }
            XCTFail(
                "an element that is there gave no snapshot (\(error.localizedDescription)); the app or the "
                    + "simulator's accessibility service is not answering")
            return nil
        }
    }

    /// The scrolling container holding `element`, innermost last: a form's rows are in one, toolbar items and header
    /// buttons are not. Found by the element's identifier; `nil` for one with none or outside any container.
    private func container(of element: XCUIElement) -> XCUIElement? {
        let identifier = element.identifier
        guard !identifier.isEmpty else { return nil }
        #if os(iOS)
            let queries = [collectionViews, tables, scrollViews]
        #else
            let queries = [scrollViews, tables, outlines]
        #endif
        for query in queries {
            if let found = query.containing(.any, identifier: identifier).allElementsBoundByIndex.last, found.exists {
                return found
            }
        }
        return nil
    }

    /// The window's frame, joined with the frontmost sheet's on macOS (a sheet may reach past its window's edge). On
    /// iOS the app fills the screen, so its own frame is the window's, at one query rather than two (an existence
    /// check and a frame): this is asked before every click, and each query is a snapshot of the whole tree. For the
    /// same reason the macOS frames are read with `frame`, not by snapshot (`presentFrame`), which would take the
    /// whole window's tree before every click: a sheet that closes between its existence check and its frame fails
    /// the step on that read. Not seen to happen; recorded in docs/04-test-plan.md §5 as left open.
    private var windowFrame: CGRect {
        #if os(iOS)
            return frameNow
        #else
            var frame = windows.firstMatch.exists ? windows.firstMatch.frame : .zero
            if let sheet = sheets.allElementsBoundByIndex.last, sheet.exists { frame = frame.union(sheet.frame) }
            return frame
        #endif
    }

    /// Where `element` can be seen and clicked: inside its scrolling container, kept clear of the bars along that
    /// container's edges (a sheet's toolbar at its foot, the home indicator), for a form's row; the window itself,
    /// with no margin, for anything outside a container (a toolbar item such as Done, a header button).
    func visibleFrame(for element: XCUIElement) -> CGRect {
        guard let container = container(of: element) else { return windowFrame }
        let frame = container.frame.intersection(windowFrame)
        return frame.height > 3 * Self.edgeMargin ? frame.insetBy(dx: 0, dy: Self.edgeMargin) : frame
    }

    /// Keeps clear of a bar along an edge of a scrolling container (a toolbar, the home indicator).
    private static let edgeMargin: CGFloat = 36

    /// Whether `element`'s middle is inside the area where it can be seen. Asks nothing of an element not there.
    ///
    /// On iOS that area is the window, kept clear of its edges: a form row out of view has a frame outside it, a sheet
    /// has no toolbar along its foot, and asking which scrolling container holds an element costs a query over the
    /// whole tree each time, which made every step of an iOS run several seconds long. On macOS a sheet's toolbar sits
    /// along the foot of its form, so a row is judged against its own container (`visibleFrame(for:)`).
    func isOnScreen(_ element: XCUIElement) -> Bool {
        guard let frame = presentFrame(of: element) else { return false }
        return isVisible(frame, of: element)
    }

    /// Whether the middle of `frame`, `element`'s own, is inside the area where `element` can be seen.
    private func isVisible(_ frame: CGRect, of element: XCUIElement) -> Bool {
        let visible = visibleArea(for: element)
        return !frame.isEmpty && !visible.isEmpty && visible.contains(CGPoint(x: frame.midX, y: frame.midY))
    }

    /// The area `isOnScreen` judges by: the window kept clear of its edges on iOS, the element's container on macOS.
    private func visibleArea(for element: XCUIElement) -> CGRect {
        #if os(iOS)
            return windowFrame.insetBy(dx: 0, dy: Self.edgeMargin)
        #else
            return visibleFrame(for: element)
        #endif
    }

    /// Which way to scroll to bring `element`, whose frame is `frame`, into view: towards the end if it is below, back
    /// if it is above, `nil` if it is in view, has no frame, or is in no scrolling container (then scrolling would not
    /// move it).
    private func direction(toward element: XCUIElement, at frame: CGRect) -> Bool? {
        #if os(macOS)
            guard container(of: element) != nil else { return nil }
        #endif
        // On iOS, off the window's edge is out of the form's view: a toolbar item never is.
        let visible = visibleArea(for: element)
        guard !frame.isEmpty, !visible.isEmpty else { return nil }
        if frame.midY > visible.maxY { return true }
        if frame.midY < visible.minY { return false }
        return nil
    }

    /// Whether the keyboard is up over the foot of `frame` (iOS; never on macOS). The keyboard is read once, by
    /// `presentFrame`, so a keyboard that goes while it is asked about is simply not there.
    private func isUnderKeyboard(_ frame: CGRect) -> Bool {
        #if os(iOS)
            guard let keyboard = presentFrame(of: keyboards.firstMatch) else { return false }
            return frame.maxY > keyboard.minY
        #else
            return false
        #endif
    }

    #if os(iOS)
        /// Puts the keyboard away if it is up and the target, whose frame is `frame`, is under it or not there yet
        /// (`nil`: a row below the fold, which the form will scroll up into the keyboard's place). Asked only once the
        /// quick check has failed, and of the keyboard, whose own small tree answers at once. Return first, which ends
        /// editing in a SwiftUI field with no submit action; then a downward swipe on the form, which a form that
        /// dismisses its keyboard on scrolling honours.
        func dismissKeyboard(ifCovering frame: CGRect?) {
            let keyboard = keyboards.firstMatch
            guard let covered = presentFrame(of: keyboard) else { return }
            if let frame, !frame.isEmpty, frame.maxY <= covered.minY { return }
            for label in ["Return", "return", "Done", "done", "Go", "go"] {
                let key = keyboard.buttons[label]
                if key.isPresent, key.canBeHit {
                    key.click()
                    if keyboard.disappears(within: 2) { return }
                    break
                }
            }
            // As `scroll` does on iOS: the swipe lands on whatever is on top, the sheet's form included.
            swipeDown()
            if !keyboard.disappears(within: 2) {
                print("UI-test note: the keyboard is still up")
            }
        }
    #endif

    /// On screen and hittable; `isHittable` is asked only of an element on screen.
    func isReachable(_ element: XCUIElement) -> Bool {
        isOnScreen(element) && element.canBeHit
    }

    /// One step of scrolling the frontmost form. On iOS a swipe, which lands on whatever is on top (a sheet included).
    /// On macOS a scroll-wheel event, which needs a scroll view the pointer can reach: the one holding the target if it
    /// is in the hierarchy, else the frontmost sheet's (sheets nest, so the last one listed is on top), never one a
    /// sheet covers. Nothing is scrolled when there is no such view, so the caller's own check reports what is missing.
    /// The view chosen is scrolled only once it is at rest and hittable (`settledFrame`, which fails the step with the
    /// tree if it does not come to be): a scroll event is synthesised at the view's middle, and sent while a sheet was
    /// still arriving over it, it found an element being torn down there and failed the tour (task #38).
    /// The target is looked up as `type` when the caller knows it, else as `element(_:as:)` does.
    private func scroll(towardsEnd: Bool, to identifier: String, as type: XCUIElement.ElementType? = nil) {
        #if os(iOS)
            if towardsEnd { swipeUp() } else { swipeDown() }
        #else
            let kind = type ?? ElementTypes.type(of: identifier) ?? .any
            let holding = scrollViews.containing(kind, identifier: identifier).allElementsBoundByIndex.last
            let frontmost = sheets.allElementsBoundByIndex.last?.scrollViews.firstMatch
            let target = element(identifier, as: kind)
            let before = presentFrame(of: target)?.midY
            // The window's own list only when no sheet covers it.
            let window = frontmost == nil ? windows.firstMatch.scrollViews.firstMatch : nil
            for candidate in [holding, frontmost, window].compactMap({ $0 })
            where candidate.isPresent && isOnScreen(candidate) {
                let name = "the scroll view to reach \(identifier) in"
                guard settledFrame(of: candidate, identifier: identifier, name: name) != nil else { return }
                candidate.scroll(byDeltaX: 0, deltaY: (towardsEnd ? -240 : 240) * macScrollSign)
                // Which sign of deltaY moves a form on is learnt from the first scroll that moved the target: had
                // it moved the wrong way, the sign is turned round for every scroll after.
                if let before, let after = presentFrame(of: target)?.midY {
                    let moved = after - before
                    if moved != 0, (moved > 0) == towardsEnd { macScrollSign = -macScrollSign }
                }
                return
            }
        #endif
    }

    /// Attaches the whole element tree and a screenshot to the running test, kept whether or not it passes, and prints
    /// a compact account of the same to the log, which can be read where the result bundle cannot: the target's
    /// frame and state, the window's and the frontmost sheet's frames, the area `reveal` judged by, the buttons on
    /// screen, and the start of the tree.
    func attachTree(_ reason: String, target identifier: String? = nil) {
        var lines = ["=== UI-test diagnostics: \(reason)"]
        if let identifier {
            let target = element(identifier)
            if target.exists {
                let hittable = isOnScreen(target) ? "\(target.isHittable)" : "not asked (off the visible area)"
                lines.append(
                    "target \(identifier): frame \(target.frame), exists true, hittable \(hittable), "
                        + "enabled \(target.isEnabled), visible area \(visibleFrame(for: target)), "
                        + "container \(container(of: target).map { "\($0.elementType.rawValue) \($0.frame)" } ?? "none")"
                )
            } else {
                lines.append("target \(identifier): does not exist")
            }
        }
        lines.append("window frame: \(windows.firstMatch.exists ? "\(windows.firstMatch.frame)" : "none")")
        #if os(macOS)
            let sheetFrames = sheets.allElementsBoundByIndex.map { "\($0.frame)" }
            lines.append(
                "sheet frames, frontmost last: \(sheetFrames.isEmpty ? "none" : sheetFrames.joined(separator: ", "))")
        #endif
        for button in buttons.allElementsBoundByIndex.prefix(40) where button.exists {
            lines.append(
                "button \(button.identifier.isEmpty ? "(no id)" : button.identifier) “\(button.label)” \(button.frame)")
        }
        let tree = debugDescription
        lines.append("element tree, first 150 lines:")
        lines += tree.split(separator: "\n", omittingEmptySubsequences: false).prefix(150).map(String.init)
        lines.append("=== end of UI-test diagnostics: \(reason)")
        print(lines.joined(separator: "\n"))

        let attachment = XCTAttachment(string: lines.joined(separator: "\n") + "\n\n" + tree)
        attachment.name = "element tree: \(reason)"
        attachment.lifetime = .keepAlways
        let screen = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        screen.name = "screen: \(reason)"
        screen.lifetime = .keepAlways
        XCTContext.runActivity(named: "Element tree (\(reason))") {
            $0.add(attachment)
            $0.add(screen)
        }
    }

    /// Waits until `element` can be clicked: on screen, and nothing (a sheet still closing, say) covers it. Polls in
    /// quarter-second waits rather than through a predicate on `hittable`, which fails outright for an element whose
    /// frame is off the screen.
    @discardableResult
    func waitUntilHittable(_ element: XCUIElement, timeout: TimeInterval = 10) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            if isReachable(element) { return true }
            _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
        } while Date() < deadline
        return false
    }

    /// Waits until `element` is enabled. Polls as `waitUntilHittable` does, reading the state from a snapshot on iOS
    /// (`details(of:)`, which reports a stalled query once and ends the test).
    func waitUntilEnabled(_ element: XCUIElement, timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            #if os(iOS)
                if details(of: element)?.isEnabled == true { return true }
            #else
                if element.isPresent, element.isEnabled { return true }
            #endif
            _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
        } while Date() < deadline
        return false
    }

    /// Settings, from wherever the test is: an account screen's sheet is closed first, and Settings opened if it is
    /// not open.
    func showSettings(file: StaticString = #filePath, line: UInt = #line) {
        if buttons[AccessibilityID.screenDone].firstMatch.isPresent { closeScreen(file: file, line: line) }
        if !buttons["settings.done"].isPresent {
            backToList()
            openSettings()
        }
    }

    /// Opens Settings and, from it, the account screen whose row has `identifier`, which opens in a sheet of its own.
    /// A click that did not open it (one made while Settings was still settling) is made once more. The row is a
    /// button, and looked up as one.
    func openScreen(_ identifier: String, file: StaticString = #filePath, line: UInt = #line) {
        showSettings(file: file, line: line)
        let done = buttons[AccessibilityID.screenDone].firstMatch
        for _ in 0..<2 {
            // `reveal` returns a row that can be hit, or has failed the test.
            reveal(identifier, as: .button, at: .below, file: file, line: line).click()
            if done.appears(within: 5) { return }
        }
        attachTree("open \(identifier)", target: identifier)
        XCTFail("\(identifier) did not open its screen", file: file, line: line)
    }

    /// Closes the account screen's sheet, from whatever is pushed on it, back to Settings. Waits for anything above it
    /// (a sheet of its own closing) to have gone first, and clicks again if the first click did not take.
    func closeScreen(file: StaticString = #filePath, line: UInt = #line) {
        let done = buttons[AccessibilityID.screenDone].firstMatch
        guard done.appears(within: 5) else {
            attachTree("close the screen", target: AccessibilityID.screenDone)
            XCTFail("no screen is open", file: file, line: line)
            return
        }
        for _ in 0..<2 {
            waitUntilHittable(done, timeout: 3)
            done.click()
            if done.disappears(within: 5) { return }
        }
        attachTree("close the screen", target: AccessibilityID.screenDone)
        XCTFail("the screen is still open", file: file, line: line)
    }

    /// Clicks the button with `identifier`, scrolling to it first. Every target of `tap` is a button (a toolbar item,
    /// a form's button, a row that opens a screen), on both platforms, and is looked up as one: a lookup of any type
    /// costs three times as much and is made again, as a button, by the click itself (docs/04-test-plan.md §5).
    func tap(_ identifier: String, file: StaticString = #filePath, line: UInt = #line) {
        reveal(identifier, as: .button, file: file, line: line).click()
    }

    /// Clicks the button with `identifier` once it is enabled: one that waits for something the app does first.
    func tapWhenEnabled(_ identifier: String, file: StaticString = #filePath, line: UInt = #line) {
        // A disabled control may not count as hittable, so it is only required to be there until it is enabled.
        let target = reveal(identifier, as: .button, reach: .present, file: file, line: line)
        XCTAssertTrue(waitUntilEnabled(target, timeout: 15), "\(identifier) stayed disabled", file: file, line: line)
        if !waitUntilHittable(target, timeout: 3) {
            attachTree("tap \(identifier)", target: identifier)
            XCTFail("\(identifier) is not hittable", file: file, line: line)
        }
        target.click()
    }

    /// Chooses the export format whose `ExportKind` raw value is `kind`, and waits until the form shows it chosen (the
    /// row's accessibility value is "Chosen"); a tap that chose nothing is made once more. The rows that depend on the
    /// format (the archive's passphrase fields) are there only once it is chosen: the tour, choosing the archive after
    /// a plaintext export's report had scrolled the form to its foot, went on to look for a passphrase field that the
    /// form never made (iOS, CI run 44416865943). Not a failure of its own when the value is never seen: the step that
    /// needs the format fails, with the tree attached here first.
    func chooseExportKind(_ kind: String, file: StaticString = #filePath, line: UInt = #line) {
        let identifier = AccessibilityID.Export.kind + "." + kind
        let chosen = buttons.matching(identifier: identifier)
            .matching(NSPredicate(format: "value == %@", "Chosen")).firstMatch
        for attempt in 1...2 {
            reveal(identifier, as: .button, file: file, line: line).click()
            if chosen.appears(within: 5) { return }
            print("UI-test note: \(identifier) was tapped and is not chosen; attempt \(attempt) of 2")
        }
        attachTree("choose \(identifier)", target: identifier)
    }

    /// Types into the single-line text or secure field with `identifier`. On iOS the text ends in Return, which ends
    /// editing in a field with no submit action and puts the keyboard away with the keystrokes already being sent:
    /// left up, it covered the next field or button, and finding that out and dismissing it cost a dozen queries each
    /// time. Not for a field that grows (Return is a line there) or one whose Return submits; on macOS, where Return
    /// would press a sheet's default button, the text is typed alone. The field is looked up as `type`: a text field
    /// unless the caller says secure (`.secureTextField`). The keys go only to a field that holds the focus (`focus`).
    func enter(
        _ text: String, into identifier: String, as type: XCUIElement.ElementType = .textField,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        let field = focus(identifier, as: type, file: file, line: line)
        #if os(iOS)
            field.typeText(text + "\n")
        #else
            field.typeText(text)
        #endif
    }

    /// The field with `identifier`, of `type`, holding keyboard focus, or a failure of the step with the tree attached.
    /// Keys are sent only to a field that holds the focus (docs/04-test-plan.md §5, "a step acts only on state it has
    /// checked is there"): typed into a field that had not yet taken it, `typeText` failed with "Neither element nor
    /// any descendant has keyboard focus" (CI run 44314899872, `edit.title` tapped as soon as it existed, its sheet
    /// still arriving). So the field is revealed first (on screen, hittable, no keyboard over it), tapped once only if
    /// the focus is not in it already (a tap on a focused iOS field moves the caret to the tap, and `replaceText`
    /// deletes from the caret), and the focus is waited for (`keyboardFocusIsIn`). A field the focus never reaches
    /// fails here, once: no second tap, and no keys sent anyway.
    @discardableResult
    func focus(
        _ identifier: String, as type: XCUIElement.ElementType = .textField,
        file: StaticString = #filePath, line: UInt = #line
    ) -> XCUIElement {
        let field = reveal(identifier, as: type, file: file, line: line)
        if !keyboardFocusIsIn(identifier, as: type) { field.click() }
        let deadline = Date().addingTimeInterval(10)
        while !keyboardFocusIsIn(identifier, as: type) {
            guard Date() < deadline else {
                attachTree("focus \(identifier)", target: identifier)
                XCTFail("\(identifier) did not take the keyboard focus", file: file, line: line)
                break
            }
            _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
        }
        return field
    }

    /// Whether the field with `identifier`, of `type`, or anything inside it holds keyboard focus: the condition
    /// `typeText` itself checks ("Neither element nor any descendant has keyboard focus"). Not the field's own
    /// `hasKeyboardFocus` alone: on an iOS simulator the focus of a secure field in an account screen's form is on an
    /// element inside the one with the identifier, so that flag stayed false through four taps while the keys went in
    /// (`revoke.current`, `export.password` and the rest of `enter`'s fields, in nearly every passing iOS leg).
    private func keyboardFocusIsIn(_ identifier: String, as type: XCUIElement.ElementType) -> Bool {
        let fields = descendants(matching: type).matching(identifier: identifier)
        let focused = NSPredicate(format: "hasKeyboardFocus == true")
        return fields.matching(focused).firstMatch.isPresent || fields.containing(focused).firstMatch.isPresent
    }

    /// Types `text` into the field with `identifier`, once it holds keyboard focus (`focus`), as it is: no Return
    /// added, so a field whose Return submits is submitted only where the text ends in "\n".
    func typeText(
        _ text: String, into identifier: String, as type: XCUIElement.ElementType = .textField,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        focus(identifier, as: type, file: file, line: line).typeText(text)
    }

    /// Replaces what the field with `identifier` holds by `text`, once it holds keyboard focus (`focus`). On macOS the
    /// text is selected and deleted. On iOS it is deleted backwards from the caret, at least as many times as the
    /// field has characters (an empty field reports its placeholder as its value, so deletions too many are harmless),
    /// which empties the field only if the caret is at its end. Nothing here puts it there: `focus` taps the field's
    /// centre, and only when the focus is not in it already, so the caret is at the end for an empty field, for a
    /// secure field (which clears when it is edited again), and for text shorter than half the field, and anywhere
    /// otherwise. So that is checked, not assumed (docs/04-test-plan.md §5, "a step acts only on state it has checked
    /// is there"): the field must read empty (its value empty or its placeholder) within five seconds of the
    /// deletions, or the step fails with the tree before typing, instead of leaving the old text's start in front of
    /// the new. Every call site's field holds a short name or a secure field's text.
    func replaceText(
        in identifier: String, with text: String, as type: XCUIElement.ElementType = .textField,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        let field = focus(identifier, as: type, file: file, line: line)
        if let value = field.value as? String, !value.isEmpty {
            #if os(macOS)
                field.typeKey("a", modifierFlags: .command)
                field.typeKey(.delete, modifierFlags: [])
            #else
                field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: max(value.count, 20)))
                let deadline = Date().addingTimeInterval(5)
                while let left = field.value as? String, !left.isEmpty, left != field.placeholderValue {
                    guard Date() < deadline else {
                        attachTree("replace text in \(identifier)", target: identifier)
                        XCTFail(
                            "\(identifier) still holds text after deleting: the caret was not at its end",
                            file: file, line: line)
                        return
                    }
                    _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
                }
            #endif
        }
        field.typeText(text)
    }

    /// Turns on the switch (a SwiftUI `Toggle`) with `identifier`, and waits until it reads on, or fails the step with
    /// the tree attached. The switch is revealed first (on screen, hittable, no keyboard over it). On iOS the element
    /// with the identifier spans the whole form row, and a touch on its centre does nothing; the control is the switch
    /// inside it (no identifier of its own; a CI tree shows a 370-point row holding a 63-point switch at its trailing
    /// edge). Before it is touched the control must be at rest (`settledFrame`: its frame and the keyboard's, or the
    /// keyboard's absence, the same in two snapshots a quarter of a second apart) and wholly on screen (inside
    /// `visibleArea`, the window less 36 points top and bottom, as `reveal` judges), moved there by one bounded drag if
    /// it is not (`drag(_:by:)`). Then **one press held for `switchPress`, never a tap**, at 85% of the control's width
    /// (an arbitrary point), and the value: no second touch. A switch already on is left on.
    ///
    /// Why a held press (docs/04-test-plan.md §5). XCUITest's tap lifts after 60 to 70 ms. On the first touch a switch
    /// in a form receives, such a tap often reaches the switch and changes nothing: in the app's own record of those
    /// misses the touch began and ended on the switch, not cancelled, and no recognizer of the switch or the form acted
    /// on it, the switch's own included, where on every hit the switch's recognizer acted at the lift. The misses came
    /// at any place on screen, after a drag of the form or none, early or late (experiment runs 48252090581 and
    /// 48252094153: 13 in 63). A press held 0.3 s, at the same point and on the same first touch, took 23 times in 23,
    /// against 7 misses in 24 taps (runs 48265633562, 48265637209), and 51 times in 51 in the UI tests' own first
    /// touches since. The length of the touch is what separated the misses from the hits; why a shorter first touch is
    /// dropped is not known, and is open (§5, issue #34). On every miss the switch's own press recognizer had not begun
    /// when the lift was handled, and on every hit it had (76 samples, runs 48393805421, 48393810683, 48402102642).
    /// Two candidate causes were tested and refuted: the form's content-touch delay (first touches still missed with
    /// it off, 4 in 18) and a touch the app handled only after its lift (hits were handled so too). Nor is it that the
    /// press outlasts the form's touch-duration observer: one held press whose observer gave up only 0.32 s in, after
    /// the lift, took all the same.
    ///
    /// **A mitigation of the test only.** A first touch of a person's length is dropped too: presses of 0.11 to 0.12 s
    /// missed 3 times in 17 (runs 48349339258, 48349345132, against 4 taps in 17; 0.15 s, none in 16). So the switch
    /// may ignore a person's first tap, a possible defect of the app that §5 lists as open and issue #34 tracks, and
    /// this press, unlike a person's tap, cannot show it. Earlier, touches made while the onboarding's keyboard was
    /// still going left the switch off (CI runs 43866587923, 44653388266): hence at rest.
    ///
    /// The touch is bracketed by the app's own record of what it received (`touchRecord`: each touch, the recognizers
    /// that acted and their states at its end, the switch's control events and the kit screen's binding), printed
    /// before the settle and after the value, when the run asked for the record (`launchForUITest`; off by default),
    /// and a miss also prints SpringBoard's tree (`attachSystemTree`). A miss in which nothing of the switch or the
    /// form acted is a missed touch; one whose record shows the switch's `valueChanged` and the binding is a value read
    /// that did not come back in time.
    func turnOn(_ identifier: String, file: StaticString = #filePath, line: UInt = #line) {
        let toggle = reveal(identifier, as: .switch, file: file, line: line)
        if toggle.isOn { return }
        #if os(iOS)
            // Where the row lists no switch inside it (an OS whose form switch is one element), the row is touched at
            // its trailing edge, where the switch is drawn; if that misses, the value below fails the step.
            let control = toggle.switches.firstMatch
            let inner = control.isPresent
            let touched = inner ? control : toggle
            // Read before the settle, so that the settle is still what comes right before the touch.
            let before = touchRecord()
            guard var rest = settledFrame(of: touched, identifier: identifier, file: file, line: line) else { return }
            if !visibleArea(for: touched).contains(rest) {
                // Not wholly inside the visible area: one bounded drag towards its middle, then at rest and inside.
                drag(toggle, by: rest.midY - visibleArea(for: touched).midY)
                guard let moved = settledFrame(of: touched, identifier: identifier, file: file, line: line) else {
                    return
                }
                rest = moved
                guard visibleArea(for: touched).contains(rest) else {
                    attachTree("turn on \(identifier)", target: identifier)
                    XCTFail("\(identifier) is not inside the visible area at \(rest)", file: file, line: line)
                    return
                }
            }
            touched.coordinate(withNormalizedOffset: CGVector(dx: inner ? 0.85 : 0.93, dy: 0.5))
                .press(forDuration: Self.switchPress)
        #else
            let rest = presentFrame(of: toggle) ?? .null
            toggle.click()
        #endif
        let taken = toggle.turnsOn(within: 5)
        print("UI-test note: \(identifier) touched at rest at \(rest): \(taken ? "on" : "still off")")
        #if os(iOS)
            print("UI-test note: touch record before the settle: \(before)")
            print("UI-test note: touch record after the value: \(touchRecord())")
        #endif
        if !taken {
            let now = presentFrame(of: toggle).map { "\($0)" } ?? "gone"
            print("UI-test note: \(identifier)'s row is now at \(now)")
            attachSystemTree("turn on \(identifier)")
            attachTree("turn on \(identifier)", target: identifier)
            XCTFail("\(identifier) did not turn on", file: file, line: line)
        }
    }

    /// How long `turnOn` holds a switch (iOS), where a tap lifts after 60 to 70 ms; see `turnOn`. An empirical value,
    /// not one derived from a known mechanism: the longest first touch seen to miss lasted 0.12 s, and presses held
    /// from 0.3 to 1.5 s all turned the switch, first touches (74 of 74) and later ones (runs 48265633562,
    /// 48265637209, 48196612603, and the UI tests at baaf91b). 0.15 s took 16 of 16, too few to call it safe. It keeps
    /// the UI tests clear of the drop that issue #34 tracks, and so cannot detect it: that issue, not this value, is
    /// where the drop stays visible until its cause is found.
    private static let switchPress: TimeInterval = 0.3

    /// The app's own record of the touches it received, its windows, its state and its notes
    /// (`AccessibilityID.Debug.touchRecord`, a Debug iOS launch that keeps the record only, `launchForUITest`): one
    /// snapshot of a view that never goes. Diagnostics only, so a launch without the record, or a read that fails, says
    /// so instead of failing the step.
    func touchRecord() -> String {
        #if os(iOS)
            // A launch without the record (the run did not ask for it, `launchForUITest`) costs no query here.
            guard recordsTouches else {
                return "off (TEST_RUNNER_\(Self.touchRecordVariable)=1 records the touches of a run)"
            }
            let probe = element(AccessibilityID.Debug.touchRecord)
            guard probe.isPresent else { return "none (no record in this launch)" }
            guard let snapshot = try? probe.snapshot() else { return "unreadable (its snapshot failed)" }
            ElementTypes.learn(from: snapshot)
            return snapshot.label
        #else
            return "none (iOS only)"
        #endif
    }

    /// Prints and attaches SpringBoard's element tree (iOS): a system alert, banner or sheet over the app, which need
    /// not deactivate the app and is not in its tree. Diagnostics, on a failing path only.
    func attachSystemTree(_ reason: String) {
        #if os(iOS)
            let tree = XCUIApplication(bundleIdentifier: "com.apple.springboard").debugDescription
            var lines = ["=== SpringBoard's tree: \(reason), first 300 lines"]
            lines += tree.split(separator: "\n", omittingEmptySubsequences: false).prefix(300).map(String.init)
            lines.append("=== end of SpringBoard's tree: \(reason)")
            print(lines.joined(separator: "\n"))
            let attachment = XCTAttachment(string: tree)
            attachment.name = "SpringBoard's tree: \(reason)"
            attachment.lifetime = .keepAlways
            XCTContext.runActivity(named: "SpringBoard's tree (\(reason))") { $0.add(attachment) }
        #endif
    }

    #if os(iOS)
        /// Moves the form holding `row` up by `distance` points (down for a negative one), as far as the form scrolls:
        /// one press on the row's leading part (its label, which takes no touch), a slow drag, and a hold at the end,
        /// so that the form stops where the finger does instead of flinging on. Bounded where a swipe is not: a swipe
        /// on a form too short to scroll bounces back, and on a long one can carry a row past the top. The end point is
        /// kept inside the visible area; the caller settles and checks where the row came to rest. No CI run has needed
        /// it yet: the switches `turnOn` touches came to rest inside the visible area (the kit switch by 0.67 points),
        /// so this path is untested in CI.
        func drag(_ row: XCUIElement, by distance: CGFloat) {
            guard let frame = presentFrame(of: row) else { return }
            let visible = windowFrame.insetBy(dx: 0, dy: Self.edgeMargin)
            let end = min(max(frame.midY - distance, visible.minY), visible.maxY)
            let start = row.coordinate(withNormalizedOffset: CGVector(dx: 0.2, dy: 0.5))
            start.press(
                forDuration: 0.1, thenDragTo: start.withOffset(CGVector(dx: 0, dy: end - frame.midY)),
                withVelocity: .slow, thenHoldForDuration: 0.3)
        }
    #endif

    /// The frame of `element` once it is at rest: the same in two snapshots a quarter of a second apart, as is, on
    /// iOS, the keyboard's frame (or its absence) and, on macOS, the number of sheets, and the element hittable. A form
    /// whose keyboard is still leaving, or which is still scrolling after a swipe, moves its rows under a touch, and a
    /// touch on a scrolling form only stops it; a scroll view under a sheet still arriving or leaving is not what a
    /// scroll event at its middle reaches (task #38: "Failed to hit test ScrollView", two sheets listed). Every read is
    /// one that cannot fail on an element that has just gone (`presentFrame`). Bounded at ten seconds; then the step
    /// fails with the tree attached (around `identifier`, the target the step is for) and `nil` is returned. `name` is
    /// what the failure calls `element`, by default `identifier`. A failure says which it was: the element moving, or
    /// the queries stalling so that fewer than two observations were made at all (one query took 17 to 22 s in run
    /// 48196612603, and the step then reported a control at rest as not at rest).
    func settledFrame(
        of element: XCUIElement, identifier: String, name: String? = nil, file: StaticString = #filePath,
        line: UInt = #line
    ) -> CGRect? {
        var observations = 0
        var lastTook: TimeInterval = 0
        func observe() -> (frame: CGRect, around: String)? {
            let started = Date()
            defer {
                observations += 1
                lastTook = Date().timeIntervalSince(started)
            }
            guard let frame = presentFrame(of: element) else { return nil }
            #if os(iOS)
                return (frame, presentFrame(of: keyboards.firstMatch).map { "keyboard \($0)" } ?? "no keyboard")
            #else
                return (frame, "\(sheets.count) sheets")
            #endif
        }
        let deadline = Date().addingTimeInterval(10)
        var last = observe()
        while Date() < deadline {
            _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
            let next = observe()
            if let next, let previous = last, next.frame == previous.frame, next.around == previous.around,
                element.canBeHit
            {
                return next.frame
            }
            last = next
        }
        attachTree("settle \(identifier)", target: identifier)
        if case .none = last {
            XCTFail("\(name ?? identifier) is not there to come to rest", file: file, line: line)
        } else if observations < 2 {
            let took = (lastTook * 10).rounded() / 10
            XCTFail(
                "only \(observations) snapshot of \(name ?? identifier) in 10 s (the last took \(took) s): the app's "
                    + "accessibility queries stalled", file: file, line: line)
        } else {
            XCTFail("\(name ?? identifier) did not come to rest", file: file, line: line)
        }
        return nil
    }

    /// The element with `identifier`, asserted shown: on screen, its middle inside the visible area and, on iOS, not
    /// under the keyboard, scrolled to if need be (`reveal` with `.onScreen`, which fails the step otherwise, with the
    /// tree attached). "Shown" is never asked with `exists`: a grouped form on iOS builds rows only near the visible
    /// area, so a row below the fold does not exist until scrolled to (CI run 44387442462 asked for the joiner's
    /// account check with `exists` and failed), and a row built just past the fold exists while nobody can see it. Nor
    /// with `isHittable`, which a label or an image never is (this device's mark in Devices is an 18-point image, and
    /// asking it to be hittable failed DeviceRevocationTests every time). What is shown is not thereby proved clear of
    /// everything else on screen: the step that next acts on that screen asks for hittable, and fails there if not.
    @discardableResult
    func expectShown(
        _ identifier: String, as type: XCUIElement.ElementType? = nil, at position: FormPosition = .anywhere,
        file: StaticString = #filePath, line: UInt = #line
    ) -> XCUIElement {
        reveal(identifier, as: type, at: position, reach: .onScreen, file: file, line: line)
    }

    /// Clicks a confirmation dialog's button labelled `label`. The button that opened the dialog is labelled
    /// differently ("Share This Vault…", "Discard…"), so the label alone finds the dialog's.
    func confirm(_ label: String, file: StaticString = #filePath, line: UInt = #line) {
        let button = buttons.matching(NSPredicate(format: "label == %@", label)).firstMatch
        XCTAssertTrue(button.appears(within: 10), debugDescription, file: file, line: line)
        button.click()
    }

    /// Waits for the element with `identifier`, of `type` (by default the type learnt for it, or any), to contain
    /// `text`. A plain text is `.staticText` on both platforms; say so where the caller knows it.
    func waitForText(
        _ text: String, in identifier: String, as type: XCUIElement.ElementType? = nil, timeout: TimeInterval = 15,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        let kind = type ?? ElementTypes.type(of: identifier) ?? .any
        let match = descendants(matching: kind).matching(identifier: identifier).matching(
            NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", text, text)
        ).firstMatch
        // A text that appears below the fold of a form (an export's report) is not in the hierarchy until shown: if
        // nothing with the identifier is there after a moment, the form is scrolled on, at most four times.
        if !match.appears(within: min(3, timeout)) {
            for _ in 0..<4 where !element(identifier, as: kind).isPresent {
                scroll(towardsEnd: true, to: identifier, as: kind)
            }
            if !match.appears(within: max(1, timeout - 3)) {
                attachTree("text \(text) in \(identifier)", target: identifier)
                XCTFail("no \(identifier) containing \(text)", file: file, line: line)
            }
        }
    }

    /// Runs one of the Settings section's UI-test hooks (`UITestPeer`) and waits for its own report, which names what
    /// it did (`AppModel`'s hooks), so an earlier hook's line is not taken for this one's.
    func runPeerHook(_ identifier: String, expecting text: String, file: StaticString = #filePath, line: UInt = #line) {
        showSettings(file: file, line: line)
        reveal(identifier, as: .button, at: .top, file: file, line: line).click()
        waitForText(text, in: "debug.peerStatus", as: .staticText, timeout: 20, file: file, line: line)
    }

    /// An item with a website, a user name and a password typed in (or generated when `password` is nil).
    func addLogin(title: String, host: String, username: String, password: String?) {
        let add = buttons["items.add"]
        XCTAssertTrue(add.appears(within: 10), debugDescription)
        add.click()
        let field = textFields["edit.title"]
        XCTAssertTrue(field.appears(within: 10), debugDescription)
        typeText(title, into: "edit.title")
        typeText(host, into: "edit.host")
        typeText(username, into: "edit.username")
        if let password {
            typeText(password, into: "edit.password", as: .secureTextField)
        } else {
            buttons["edit.generate"].click()
        }
        buttons["edit.save"].click()
        XCTAssertTrue(itemRow(title).appears(within: 10), debugDescription)
        XCTAssertTrue(field.disappears(within: 10), "the editor is still open")
    }

    /// Locks from the item list and unlocks with `password`, expecting the vault.
    func lockAndUnlock(password: String) {
        backToList()
        let lock = buttons["items.lock"].firstMatch
        XCTAssertTrue(lock.appears(within: 10), debugDescription)
        lock.click()
        let unlock = secureTextFields["unlock.password"]
        XCTAssertTrue(unlock.appears(within: 10), debugDescription)
        typeText(password + "\n", into: "unlock.password", as: .secureTextField)
        XCTAssertTrue(buttons["items.add"].appears(within: 15), debugDescription)
    }

    /// The app's argument that keeps the touch record (`UITestTouchRecord`, Debug iOS builds), and the test process's
    /// variable that asks for it: `xcodebuild` hands `TEST_RUNNER_WATCHWORD_UITEST_TOUCH_RECORD=1` to the tests without
    /// the prefix, as it does `app:screenshots`' appearance. Off by default (docs/04-test-plan.md §5): the record
    /// watches every touch and view and rewrites an accessibility label each time, at a cost to the accessibility
    /// queries every step makes that no run has measured.
    static let touchRecordArgument = "--uitest-touch-record"
    static let touchRecordVariable = "WATCHWORD_UITEST_TOUCH_RECORD"

    /// Whether this app was launched keeping the touch record: read from its launch arguments, not by a query.
    var recordsTouches: Bool { launchArguments.contains(Self.touchRecordArgument) }

    /// Launches the app, keeping the touch record when the run asked for it (`touchRecordVariable`, iOS only: the
    /// record is not built for macOS). Every UI test launches through this.
    func launchForUITest() {
        #if os(iOS)
            if ProcessInfo.processInfo.environment[Self.touchRecordVariable] == "1", !recordsTouches {
                launchArguments.append(Self.touchRecordArgument)
            }
        #endif
        launch()
    }

    /// Launches a `--uitest` app for the account-screen tests and creates the account.
    static func launchedWithAccount(arguments: [String] = ["--uitest"]) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = arguments
        app.launchEnvironment["WATCHWORD_UITEST_PASSWORD"] = OnboardingAndUnlockTests.password
        app.launchForUITest()
        app.createAccount(password: OnboardingAndUnlockTests.password)
        return app
    }
}

extension XCTestCase {
    /// Prints `STEP <time> [<test>] <name>` before a step of a long UI test. `app:diagnose` prints the last of these
    /// for every failed test at the end of the job log, so a test that stopped, even one whose app could not be
    /// queried any more, says where it was.
    func step(_ name: String) {
        print("STEP \(Date().ISO8601Format()) [\(self.name)] \(name)")
    }
}
