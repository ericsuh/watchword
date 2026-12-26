import XCTest

#if os(macOS)
    /// The sign of a scroll-wheel delta that moves a form towards its end, as `scroll` has found it.
    ///
    /// Kept for the whole runner, the one exception to "what a test learns lasts no longer than the test"
    /// (docs/04-test-plan.md §5): it is a fact about the machine (which way its scroll wheel moves a form), learnt only
    /// from a scroll that moved its target. Forgotten at each test, every test would be exposed to a form whose target
    /// does not move until the sign is right; kept, the tests before a scroll in the runner has moved its target are
    /// exposed, and so are the tests after a scroll that read a movement not its own (a row appearing above the target)
    /// as the wrong way and turned a right sign wrong, until a scroll that moves the form turns it back.
    @MainActor private var macScrollSign: CGFloat = 1
#endif

/// Steps the account-screen UI tests and the screenshot tour share. Elements are found by the identifiers in
/// `AccessibilityID` (Apps/Shared/AccessibilityID.swift, compiled into these bundles too).
extension XCUIApplication {
    /// The first element with `identifier`, of `type` when the caller names one, else of the type the identifier was
    /// first seen with in this test (`ElementTypes`), and of any type only for one not seen yet. A lookup of any type
    /// costs about three times a typed one on a CI simulator and stalls more often (docs/04-test-plan.md §5).
    func element(_ identifier: String, as type: XCUIElement.ElementType? = nil) -> XCUIElement {
        descendants(matching: type ?? ElementTypes.type(of: identifier) ?? .any)[identifier].firstMatch
    }

    /// Where a target is, which every caller of `reveal` and of the helpers over it names: a form's row (`.top`,
    /// `.below`, `.either`), which `reveal` scrolls for in that order and, on iOS, judges against the frontmost
    /// navigation bar as well as the window; or a control in no form (`.outsideForm`), judged by the window alone.
    /// There is no default, so no caller gets the window-only check without writing it: as a default it let taps on
    /// sharing-sheet rows land on the sheet's bar (mac-run 48243340462, review of PR #32 round 9), and it was named
    /// `.anywhere`, which read as "a row, anywhere in the form" (docs/04-test-plan.md §5).
    enum FormPosition {
        /// A row near the top (Settings' Sync Now and UI-test section, a step's first section): scroll back up only.
        case top
        /// A row below the fold (Settings' account rows, a review's last buttons): scroll down only.
        case below
        /// A row whose place depends on what came before: down a little first, then up.
        case either
        /// Not a form's row: a toolbar item (a sheet's Create, Save or Remove, the vaults' +) or a control on a screen
        /// with no form (the unlock screen's). Never a row: a row's middle under the bar passes the window's check.
        case outsideForm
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
    /// An element not there at first is waited for, two seconds, before anything is scrolled, wherever it is
    /// (`position` says which way to scroll, not whether its screen has arrived: a sheet just presented has its first
    /// field at `.top`, and a swipe down over a sheet still arriving can dismiss it). The one exception is a caller
    /// that says the target is a row of a screen already shown (`onShownScreen`: Settings' rows, the export report's
    /// last rows, the accept screen's own account check), where absence means out of view and the scrolling starts at
    /// once: the wait failed every time there, about two hundred times over 24 passing iOS legs, each a two-second
    /// wait and XCUITest's triage of the failed wait on top (docs/04-test-plan.md §5). Nothing infers it from
    /// `position`.
    ///
    /// On iOS a form row (`position` `.top`, `.below` or `.either`: the caller says the target is a row of a form) is
    /// in view only with its middle below the frontmost navigation bar as well (`underTopBar`): a sheet's list runs
    /// under its bar, and a Settings row an earlier swipe had left there, its middle above the sheet's own top edge,
    /// passed the window's check, was judged hittable by XCUITest and was tapped where it is not drawn (the tour, CI
    /// run 48025582954: `debug.peerPassword` at y 13 to 65 under a sheet starting at 62). Such a row is scrolled back,
    /// and one still under the bar after the scrolls fails as that, not as tapped.
    @discardableResult
    func reveal(
        _ identifier: String, as type: XCUIElement.ElementType? = nil, at position: FormPosition,
        onShownScreen: Bool = false, mayBeDisabled: Bool = false, file: StaticString = #filePath, line: UInt = #line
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
        // The window's frame, asked for at most once a call (iOS: it does not move while the form scrolls) and kept
        // for every check of the call; the frontmost bar's foot, asked for at most once a call and only for a form
        // row in the window's top quarter.
        var bars = TopBars()
        func underBar(_ frame: CGRect) -> Bool {
            guard position != .outsideForm else { return false }
            return underTopBar(frame, bars: &bars)
        }
        func inView(_ frame: CGRect) -> Bool { isVisible(frame, of: target, window: &bars.window) && !underBar(frame) }
        var frame = presentFrame(of: target)
        // Not there yet (the screen it is on may still be arriving) is waited for once, before anything is scrolled,
        // unless the caller says its screen is shown.
        if frame == nil, !onShownScreen, target.appears(within: 2) { frame = presentFrame(of: target) }
        if frame != nil { typeOnceFound() }
        if let frame, inView(frame), target.canBeHit { return target }
        #if os(iOS)
            // A field typed into outside `enter` leaves the keyboard up over the foot of the form, which the window's
            // frame does not show: a row under it passes as on screen and is not hittable.
            dismissKeyboard(ifCovering: frame)
        #endif
        let defaults: [Bool]
        switch position {
        case .top: defaults = Array(repeating: false, count: 8)
        case .below: defaults = Array(repeating: true, count: 8)
        case .either, .outsideForm: defaults = [true, true, true, false, false, false, false, false]
        }
        for towardsEnd in defaults {
            guard let frame = presentFrame(of: target) else {
                scroll(towardsEnd: towardsEnd, to: identifier, as: kind)
                continue
            }
            typeOnceFound()
            if inView(frame) {
                if target.canBeHit { return target }
                #if os(iOS)
                    dismissKeyboard(ifCovering: frame)
                #endif
                if waitUntilHittable(target, timeout: 2) || mayBeDisabled { return target }
                scroll(towardsEnd: towardsEnd, to: identifier, as: kind)
            } else if underBar(frame) {
                // Under the bar (or above the sheet): back, whichever way the caller expected it.
                scroll(towardsEnd: false, to: identifier, as: kind)
            } else {
                let way = direction(toward: target, at: frame, window: &bars.window)
                scroll(towardsEnd: way ?? towardsEnd, to: identifier, as: kind)
            }
        }
        let last = presentFrame(of: target)
        if let last, inView(last), target.canBeHit { return target }
        let failure: String?
        if !target.appears(within: 2) {
            failure = "\(identifier) was not found"
        } else if let last, underBar(last) {
            failure = "\(identifier) is under the screen's top bar"
        } else if !mayBeDisabled, !waitUntilHittable(target, timeout: 2) {
            // In the hierarchy but not reachable: off the screen, or under a sheet that is still there.
            failure = "\(identifier) is not hittable"
        } else {
            failure = nil
        }
        if let failure {
            failShowingHookStatus(failure, tree: "reveal \(identifier)", target: identifier, file: file, line: line)
        }
        return target
    }

    /// `element`'s frame if it is in the hierarchy, `nil` if it is not. Whether it is there is asked first: that is
    /// the cheapest query there is, and a snapshot of an element that is not there is looked for three times over
    /// before it gives up. On iOS the frame then comes from a snapshot (`details(of:)`), which also teaches
    /// `ElementTypes` the element's type.
    func presentFrame(of element: XCUIElement) -> CGRect? {
        guard element.isPresent else { return nil }
        #if os(iOS)
            return details(of: element)?.frame
        #else
            return element.frameNow
        #endif
    }

    /// The frame and state of `element`, from one snapshot; `nil` if it has gone. The snapshot's type is remembered
    /// for its identifier (`ElementTypes`), so that later lookups of it name the type. A snapshot that cannot be had
    /// of an element still there is a query that stalled after XCUITest's own three attempts: it fails the test here,
    /// once, rather than being asked for again (docs/04-test-plan.md §5).
    func details(of element: XCUIElement) -> (frame: CGRect, isEnabled: Bool)? {
        do {
            let snapshot = try element.snapshot()
            ElementTypes.learn(from: snapshot)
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
    /// check and a frame): this is asked before every click, and each query is a snapshot of the whole tree.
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
        var window: CGRect?
        return isVisible(frame, of: element, window: &window)
    }

    /// Whether the middle of `frame`, `element`'s own, is inside the area where `element` can be seen. `window` keeps
    /// the window's frame (`visibleArea`) for a caller that checks more than once (`reveal`).
    private func isVisible(_ frame: CGRect, of element: XCUIElement, window: inout CGRect?) -> Bool {
        let visible = visibleArea(for: element, window: &window)
        return !frame.isEmpty && !visible.isEmpty && visible.contains(CGPoint(x: frame.midX, y: frame.midY))
    }

    /// The area `isOnScreen` judges by: the window kept clear of its edges on iOS, the element's container on macOS.
    /// On iOS the window's frame is taken from `window` if it holds one, and kept there if it is asked for (a query).
    private func visibleArea(for element: XCUIElement, window: inout CGRect?) -> CGRect {
        #if os(iOS)
            let frame = window ?? windowFrame
            window = frame
            return frame.insetBy(dx: 0, dy: Self.edgeMargin)
        #else
            return visibleFrame(for: element)
        #endif
    }

    /// Which way to scroll to bring `element`, whose frame is `frame`, into view: towards the end if it is below, back
    /// if it is above, `nil` if it is in view, has no frame, or is in no scrolling container (then scrolling would not
    /// move it).
    private func direction(toward element: XCUIElement, at frame: CGRect, window: inout CGRect?) -> Bool? {
        #if os(macOS)
            guard container(of: element) != nil else { return nil }
        #endif
        // On iOS, off the window's edge is out of the form's view: a toolbar item never is.
        let visible = visibleArea(for: element, window: &window)
        guard !frame.isEmpty, !visible.isEmpty else { return nil }
        if frame.midY > visible.maxY { return true }
        if frame.midY < visible.minY { return false }
        return nil
    }

    /// Whether a form row whose frame is `frame` has its middle above the foot of the frontmost navigation bar, where
    /// it is not drawn (a sheet's list runs under the bar) or is outside the sheet altogether: always false on macOS,
    /// where a sheet's form is its own scroll view and `visibleFrame(for:)` judges by it. The bar is asked for only
    /// when the row's middle is in the upper quarter of the window, which no bar reaches below, and at most once per
    /// `reveal` (two queries: the bars, then one snapshot); the window's frame is the one `reveal`'s visibility check
    /// already holds (`bars.window`), so this asks nothing more of a row lower down. The last bar listed is the
    /// frontmost, as sheets nest. No bar, or one gone before its snapshot, leaves the window's own check.
    private func underTopBar(_ frame: CGRect, bars: inout TopBars) -> Bool {
        #if os(iOS)
            guard !frame.isEmpty else { return false }
            let window = bars.window ?? windowFrame
            bars.window = window
            guard frame.midY < window.minY + window.height / 4 else { return false }
            if bars.foot == nil {
                let bar = navigationBars.allElementsBoundByIndex.last
                bars.foot = .some(bar.flatMap { try? $0.snapshot() }.map { $0.frame.maxY })
            }
            guard let foot = bars.foot ?? nil else { return false }
            return frame.midY < foot
        #else
            return false
        #endif
    }

    /// What `reveal` has asked within one call: the window's frame (by its visibility check, and read again by
    /// `underTopBar`), which does not move while the form scrolls, and the frontmost bar's foot (`.some(nil)` when
    /// there is no bar), taken once a call at whatever height the bar has then. That foot can move afterwards: the
    /// account sheets set no `navigationBarTitleDisplayMode` (only the scanner's is `.inline`), so their bars have
    /// large titles, which collapse as the form scrolls. It only errs towards scrolling back, so `reveal` still
    /// converges: a large-title bar shrinks as fast as the rows rise, so rows go under it only once it has collapsed
    /// to its shortest, and a foot taken earlier is then at or below the real one; a row judged under it is scrolled
    /// back, which only moves rows down, and at the form's top no row is under the bar at any height.
    struct TopBars {
        var window: CGRect?
        var foot: CGFloat??
    }

    #if os(iOS)
        /// Puts the keyboard away if it is up and the target, whose frame is `frame`, is under it or not there yet
        /// (`nil`: a row below the fold, which the form will scroll up into the keyboard's place). Asked only once the
        /// quick check has failed, and of the keyboard, whose own small tree answers at once. Return first, which ends
        /// editing in a SwiftUI field with no submit action; then a downward swipe on the form, which a form that
        /// dismisses its keyboard on scrolling honours.
        func dismissKeyboard(ifCovering frame: CGRect?) {
            let keyboard = keyboards.firstMatch
            guard keyboard.isPresent else { return }
            let covered = keyboard.frameNow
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
    /// The target is looked up as `type` when the caller knows it, else as `element(_:as:)` does.
    private func scroll(towardsEnd: Bool, to identifier: String, as type: XCUIElement.ElementType? = nil) {
        #if os(iOS)
            if towardsEnd { swipeUp() } else { swipeDown() }
        #else
            let kind = type ?? ElementTypes.type(of: identifier) ?? .any
            let holding = scrollViews.containing(kind, identifier: identifier).allElementsBoundByIndex.last
            let frontmost = sheets.allElementsBoundByIndex.last?.scrollViews.firstMatch
            let target = element(identifier, as: kind)
            let before = target.exists ? target.frame.midY : nil
            // The window's own list only when no sheet covers it.
            let window = frontmost == nil ? windows.firstMatch.scrollViews.firstMatch : nil
            for candidate in [holding, frontmost, window].compactMap({ $0 })
            where candidate.exists && isOnScreen(candidate) {
                candidate.scroll(byDeltaX: 0, deltaY: (towardsEnd ? -240 : 240) * macScrollSign)
                // Which sign of deltaY moves a form on is learnt from the first scroll that moved the target: had
                // it moved the wrong way, the sign is turned round for every scroll after.
                if let before, target.exists {
                    let moved = target.frame.midY - before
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
    /// A click that did not open it (one made while Settings was still settling) is made once more. The row is looked
    /// up as `type`, a button unless the caller says otherwise (`tap` says when to pass `nil`; every Settings row that
    /// opens a screen is a SwiftUI `Button`, `SettingsView.screenButton`), and is a row of Settings, shown by then
    /// (`showSettings`), so it is revealed without the wait for a screen still arriving (`reveal`'s `onShownScreen`).
    func openScreen(
        _ identifier: String, as type: XCUIElement.ElementType? = .button, file: StaticString = #filePath,
        line: UInt = #line
    ) {
        showSettings(file: file, line: line)
        let done = buttons[AccessibilityID.screenDone].firstMatch
        for _ in 0..<2 {
            // `reveal` returns a row that can be hit, or has failed the test.
            reveal(identifier, as: type, at: .below, onShownScreen: true, file: file, line: line).click()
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

    /// Clicks the element with `identifier`, scrolling to it first, looked up as `type`: a button unless the caller
    /// says otherwise. A SwiftUI `Button` (a toolbar item, a form's button, a Settings row that opens a screen) is
    /// looked up as one, since a lookup of any type costs three times as much and is made again, as a button, by the
    /// click itself (docs/04-test-plan.md §5). A `NavigationLink` (a vault's row, Invite Someone, Accept an Invitation,
    /// the own full code's link, `VaultsView`) is passed `nil`, so the lookup is `element(_:as:)`'s default, the type
    /// learnt in this test or else any, as before every target was typed: no run has shown what type a link in a form
    /// reports (on macOS it may be a cell or a row rather than a button), and a wrong guess would fail every test that
    /// opens a vault. Name its type at those calls once a run on each platform shows it.
    ///
    /// `position` is required, as every helper over
    /// `reveal` requires it: a form's row is named `.top`, `.below` or `.either`, so on iOS one whose middle is under
    /// the frontmost navigation bar is scrolled back, or fails as "under the screen's top bar", and is never tapped
    /// there; only a toolbar item or a control outside any form is `.outsideForm`. Before, `tap` revealed every target
    /// by the window alone, so a row on a sharing sheet that a hook's reveal had left under the bar (`Accept.join`
    /// after `memberInvites`, `Invite.send` after `memberTypes`) would take the tap on the bar and fail 15 to 20 s later
    /// as a step that did not appear (review of PR #32, round 9; the same miss as `Accept.confirmScan`'s, mac-run
    /// 48243340462).
    func tap(
        _ identifier: String, as type: XCUIElement.ElementType? = .button, at position: FormPosition,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        reveal(identifier, as: type, at: position, file: file, line: line).click()
    }

    /// Clicks the element with `identifier` once it is enabled: one that waits for something the app does first. It is
    /// looked up as `type`, a button unless the caller says otherwise, as `tap`'s target is (`nil` for a
    /// `NavigationLink`).
    ///
    /// `position` is required, as `tap`'s and `runHook`'s are: every such control but the unlock screen's is a form's
    /// row, and a row (`.top`, `.below` or `.either`) is judged against the frontmost navigation bar as well as the
    /// window, so one whose middle is under the bar or above its sheet is scrolled back, not tapped where it is not
    /// drawn. Found by the window alone, `Accept.confirmScan`'s middle was at y 53, above the accept sheet's bar, once
    /// the form had been scrolled to its foot to show this device's account check; XCUITest called it hittable, the
    /// tap landed outside the sheet, and the screen never moved on (mac-run 48243340462). `.outsideForm` is for a
    /// control in no form (the unlock screen's), which the window alone judges. The control is revealed again once it
    /// is enabled, so the tap acts on the layout after the wait. `onShownScreen` as for `reveal`.
    func tapWhenEnabled(
        _ identifier: String, as type: XCUIElement.ElementType? = .button, at position: FormPosition,
        onShownScreen: Bool = false, file: StaticString = #filePath, line: UInt = #line
    ) {
        // A disabled control may not count as hittable, so it is only required to be there until it is enabled.
        let target = reveal(
            identifier, as: type, at: position, onShownScreen: onShownScreen, mayBeDisabled: true, file: file,
            line: line)
        if !waitUntilEnabled(target, timeout: 15) {
            failShowingHookStatus(
                "\(identifier) stayed disabled", tree: "tap \(identifier)", target: identifier, file: file, line: line)
        }
        // In view (below the top bar too, for a form row) and hittable, or the test has failed with the status line.
        reveal(identifier, as: type, at: position, onShownScreen: onShownScreen, file: file, line: line).click()
    }

    /// Says the Emergency Kit is saved and continues, on the onboarding screen whose Secret Key the caller has just
    /// seen. The one way a test takes this step.
    ///
    /// Both rows are scrolled to. Continue is the form's last row, and where it starts depends on the Secret Key, which
    /// is random: on an iPhone 17 a key that wraps to two lines puts the row's top just inside the window, and one that
    /// wraps to three puts the whole row below it, where the form has not made it. Tapped by its identifier alone it
    /// was found by the first kind of key and not by the second (mac-run 51799424516; docs/04-test-plan.md §5).
    func confirmEmergencyKit(file: StaticString = #filePath, line: UInt = #line) {
        // `.either`: the caller may have scrolled to Continue already.
        reveal("kit.confirmSaved", as: .switch, at: .either, onShownScreen: true, file: file, line: line)
            .toggleOn(in: self, file: file, line: line)
        tapWhenEnabled("kit.continue", at: .below, onShownScreen: true, file: file, line: line)
    }

    /// Chooses the export format whose `ExportKind` raw value is `kind`, and waits until the form shows it chosen (the
    /// row's accessibility value is "Chosen"); a tap that chose nothing is made once more. The rows that depend on the
    /// format (the archive's passphrase fields) are there only once it is chosen: the tour, choosing the archive after
    /// a plaintext export's report had scrolled the form to its foot, went on to look for a passphrase field that the
    /// form never made (iOS, CI run 44416865943). Not a failure of its own when the value is never seen: the step that
    /// needs the format fails, with the tree attached here first. `position` as for `tap`: the format rows are the
    /// export form's second section, so callers name `.top`.
    func chooseExportKind(
        _ kind: String, at position: FormPosition, file: StaticString = #filePath, line: UInt = #line
    ) {
        let identifier = AccessibilityID.Export.kind + "." + kind
        let chosen = buttons.matching(identifier: identifier)
            .matching(NSPredicate(format: "value == %@", "Chosen")).firstMatch
        for attempt in 1...2 {
            reveal(identifier, as: .button, at: position, file: file, line: line).click()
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
    /// unless the caller says secure (`.secureTextField`). `position` as for `tap`: a field is a form's row, so `.top`,
    /// `.below` or `.either`.
    func enter(
        _ text: String, into identifier: String, as type: XCUIElement.ElementType = .textField,
        at position: FormPosition, file: StaticString = #filePath, line: UInt = #line
    ) {
        let field = reveal(identifier, as: type, at: position, file: file, line: line)
        field.click()
        #if os(iOS)
            field.enterText(text + "\n")
        #else
            field.enterText(text)
        #endif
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
                failShowingHookStatus(
                    "no \(identifier) containing \(text)", tree: "text \(text) in \(identifier)", target: identifier,
                    file: file, line: line)
            }
        }
    }

    /// Runs one of the Settings section's UI-test hooks (`UITestPeer`), from wherever the test is, and follows it to
    /// its outcome (`runHook`). The hook's button is a row of Settings, shown by then (`showSettings`), so it is
    /// revealed without the wait for a screen still arriving (`onShownScreen`). The first such hook of a launch that
    /// edits also enrols the other device and syncs it twice, and its caller names a longer `finishWithin` for it.
    func runPeerHook(
        _ identifier: String, expecting text: String, finishWithin: TimeInterval = 20, file: StaticString = #filePath,
        line: UInt = #line
    ) {
        showSettings(file: file, line: line)
        runHook(
            identifier, at: .top, onShownScreen: true, expecting: text, finishWithin: finishWithin, file: file,
            line: line)
    }

    /// Runs the UI-test hook whose button has `identifier`, on the screen shown now, and follows the run its tap began
    /// through the app's own report of it (`AccessibilityID.Debug.HookReport`, docs/04-test-plan.md §5), so that each
    /// way it can go wrong fails as itself:
    ///
    /// 1. the button, revealed as a form row (`position`, `.top`, `.below` or `.either`, which every caller names, so
    ///    the check for a row under the top bar applies; waited for if absent unless `onShownScreen` says its screen
    ///    is shown, as `reveal` does), must be enabled ("stayed disabled": another action still working);
    /// 2. its value, the number of hook runs started so far, is read; then one tap;
    /// 3. a report of a later run of this hook must appear: the hook reports `started` before it awaits anything, so
    ///    none means the tap did not reach the action ("did not start it", with the button's frame in the tree);
    /// 4. that run must end: `failed` fails with the app's own error, a run still `started` fails as a hang, and
    ///    `succeeded` must say `text`.
    ///
    /// The waits (10 s to start; `finishWithin`, 20 s unless the caller names more, to end) are hang guards, not
    /// estimates: every slower answer is named by its phase. A caller whose hook does more than one step's work names
    /// its own: a launch's first peer hook that edits also enrols the other device and syncs it twice, and takes 30 s
    /// (`SyncConflictTests`' first rename kept the 30 s it had; `QuarantineTests` and the tour's parts 1, 2 and 9 do
    /// the same). Nothing is tapped twice.
    func runHook(
        _ identifier: String, at position: FormPosition, onShownScreen: Bool = false, expecting text: String,
        finishWithin: TimeInterval = 20, file: StaticString = #filePath, line: UInt = #line
    ) {
        guard position != .outsideForm else {
            XCTFail(
                "\(identifier) is a form row: reveal it at .top, .below or .either, not .outsideForm", file: file,
                line: line)
            return
        }
        let button = reveal(
            identifier, as: .button, at: position, onShownScreen: onShownScreen, file: file, line: line)
        guard waitUntilEnabled(button, timeout: 15) else {
            failShowingHookStatus(
                "\(identifier) stayed disabled: the app is still busy with something else", tree: "run \(identifier)",
                target: identifier, file: file, line: line)
            return
        }
        guard let runs = (button.value as? String).flatMap({ Int($0) }) else {
            attachTree("run \(identifier)", target: identifier)
            XCTFail("\(identifier) does not say how many hook runs have started (its value)", file: file, line: line)
            return
        }
        button.click()
        // Before the start, the line is scrolled for only once the button's count has risen: a run has begun, so there
        // is a line to find. After it, the run is known to have begun.
        let start = waitForHookReport(
            identifier, after: runs, timeout: 10, begun: { self.hasStarted(button, after: runs) }, until: { _ in true })
        guard let started = start.report else {
            attachTree("start \(identifier)", target: identifier)
            XCTFail(
                "the tap on \(identifier) did not start it (\(runs) runs before it); the status line reads "
                    + "\(start.description)", file: file, line: line)
            return
        }
        let end = waitForHookReport(
            identifier, after: started.run - 1, timeout: finishWithin, begun: { true }, until: { $0.phase != .started })
        switch end.report?.phase {
        case .succeeded? where end.label.contains(text):
            requireStatusOnDone(as: end, hook: identifier, file: file, line: line)
        case .succeeded?:
            XCTFail("\(identifier) succeeded and says \(end.description), not \(text)", file: file, line: line)
        case .failed?:
            XCTFail("\(identifier) failed: \(end.description)", file: file, line: line)
        case .started?, nil:
            attachTree("finish \(identifier)", target: AccessibilityID.Debug.peerStatus)
            XCTFail(
                "\(identifier) started (run \(started.run)) and had not finished after \(Int(finishWithin)) s; the "
                    + "status line reads \(end.description)", file: file, line: line)
        }
    }

    /// What the UI-test hooks' status line said last while `waitForHookReport` watched it.
    struct HookStatus {
        var label = ""
        var value = ""
        /// The report, if it is of the run being waited for and has got as far as was asked.
        var report: AccessibilityID.Debug.HookReport?
        var description: String {
            value.isEmpty && label.isEmpty ? "nothing (no status line)" : "'\(label)' (\(value))"
        }
    }

    /// Polls the status line (`AccessibilityID.Debug.peerStatus`, one snapshot every quarter of a second) until it
    /// reports a run of `hook` begun after `runs` runs for which `until` holds, or `timeout` passes. The line is the
    /// last row of Settings' hook section, and on a sharing screen a section of its own after the step's sections
    /// (`UITestHookStatusSection`), whatever step a run moves the screen to; it is drawn once a hook has run in this
    /// launch.
    ///
    /// The form is scrolled on, at most four times, only for a line that should be there and is not in the hierarchy (a
    /// form that builds only the rows near the visible area): one absent once `begun` says a hook run has begun, so the
    /// line has a status to show. A line absent before that does not exist yet (no hook has run in this launch), and
    /// one that is there but gave no snapshot is a query that did not answer: both are polled again, never scrolled
    /// for, since a swipe would move the form for nothing and could leave the next step's row under the bar (review of
    /// PR #32).
    private func waitForHookReport(
        _ hook: String, after runs: Int, timeout: TimeInterval, begun: () -> Bool,
        until: (AccessibilityID.Debug.HookReport) -> Bool
    ) -> HookStatus {
        let line = staticTexts[AccessibilityID.Debug.peerStatus].firstMatch
        let deadline = Date().addingTimeInterval(timeout)
        var seen = HookStatus()
        var scrolls = 0
        repeat {
            if line.isPresent {
                if let snapshot = try? line.snapshot() {
                    seen.label = snapshot.label
                    seen.value = (snapshot.value as? String) ?? ""
                    if let report = AccessibilityID.Debug.HookReport(value: seen.value),
                        report.isRun(of: hook, after: runs), until(report)
                    {
                        seen.report = report
                        return seen
                    }
                }
            } else if scrolls < 4, begun() {
                scrolls += 1
                scroll(towardsEnd: true, to: AccessibilityID.Debug.peerStatus)
                continue
            }
            _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
        } while Date() < deadline
        return seen
    }

    /// Waits for `identifier`, a sharing screen's next step in a vault sharing code flow, which comes only once the
    /// household member's device has done its part (their reveal, their answer, their invitation) and the screen has
    /// looked. On a timeout the test fails with the UI-test status line (`AppModel.uiTestStatusLine`), which says how
    /// the last hook ended and, once the household member's screen has stopped looking for this device's answer, why:
    /// that polling runs in no hook, so a wait like this one is where its end is read (docs/04-test-plan.md §5). The
    /// step is looked up as `type` where the caller knows it, else as `element(_:as:)` does.
    func waitForStep(
        _ identifier: String, as type: XCUIElement.ElementType? = nil, within timeout: TimeInterval,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        waitForStep(
            element(identifier, as: type), named: identifier, target: identifier, within: timeout, file: file,
            line: line)
    }

    /// `waitForStep` for a step found by a predicate (`named` is what the failure calls it; `target`, its identifier
    /// if it has one, for the tree).
    func waitForStep(
        _ step: XCUIElement, named name: String, target: String? = nil, within timeout: TimeInterval,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        guard !step.appears(within: timeout) else { return }
        failShowingHookStatus(
            "\(name) did not appear within \(Int(timeout)) s", tree: "step \(name)", target: target, file: file,
            line: line)
    }

    /// Fails the test with `message`, the element tree attached first (`reason`, `target`), and the UI-test status line
    /// as it reads now (`hookStatusNow`): every step helper fails this way (`reveal`, `tapWhenEnabled`, `waitForText`,
    /// `waitForStep`, `runHook`), so that in a vault sharing code flow no wait fails without saying how the last hook
    /// ended and whether the household member's screen stopped looking (docs/04-test-plan.md §5). Asked only once the
    /// test is failing, so it costs a passing step nothing. Nothing is scrolled, tapped or closed on the way: the
    /// screen XCUITest records with the failure is the one the step failed on (review of PR #32).
    func failShowingHookStatus(
        _ message: String, tree reason: String, target: String?, file: StaticString = #filePath, line: UInt = #line
    ) {
        attachTree(reason, target: target)
        XCTFail("\(message); the UI-test status line reads \(hookStatusNow())", file: file, line: line)
    }

    /// The UI-test status line as it reads now, in words for a failure's message, from where it is already in the
    /// hierarchy, moving nothing: the Done button of the account screen's sheet, or else Settings' (each carries the
    /// line as its value wherever the form is scrolled, `doneButtonReads`), or else the line itself if it is drawn.
    /// The words name where they read it ("on screen.done", "on settings.done", "as drawn"), or, for each Done button
    /// there, why it gave none (it carries no line: no hook has run in this launch; its query did not answer).
    private func hookStatusNow() -> String {
        let reads = doneButtonReads()
        if let found = firstCarried(reads) {
            return "\(HookStatus(label: found.status.line, value: found.status.report).description), on \(found.name)"
        }
        if let shown = drawnStatusLine() {
            return "\(shown.description), as drawn"
        }
        let why = describe(reads, noLine: "no hook has run in this launch")
        // "nothing" only where a Done button answered with no line; with none there, or none answering, the line is
        // not known, and a hook may have run.
        let answeredEmpty = reads.contains { if case .noLine = $0.read { true } else { false } }
        return "\(answeredEmpty ? "nothing" : "unknown") (\(why), and no status line is drawn)"
    }

    /// The status line as it is drawn, if it is in the hierarchy and its query answers.
    private func drawnStatusLine() -> HookStatus? {
        let shown = staticTexts[AccessibilityID.Debug.peerStatus].firstMatch
        guard shown.isPresent, let snapshot = try? shown.snapshot() else { return nil }
        return HookStatus(label: snapshot.label, value: (snapshot.value as? String) ?? "")
    }

    /// What one Done button there gave: the status line it carries (`AccessibilityID.Debug.DoneStatus`), no line
    /// (what that means depends on where it is asked: `describe`'s `noLine`), or no answer to its query.
    private enum DoneRead {
        case carries(AccessibilityID.Debug.DoneStatus)
        case noLine
        case unanswered
    }

    /// Each Done button in the hierarchy, the account screen's sheet's first, then Settings', with what it gave.
    private func doneButtonReads() -> [(name: String, read: DoneRead)] {
        [AccessibilityID.screenDone, "settings.done"].compactMap { (name: String) -> (name: String, read: DoneRead)? in
            let done = buttons[name].firstMatch
            guard done.isPresent else { return nil }
            guard let snapshot = try? done.snapshot() else { return (name, .unanswered) }
            guard let carried = AccessibilityID.Debug.DoneStatus(value: (snapshot.value as? String) ?? "") else {
                return (name, .noLine)
            }
            return (name, .carries(carried))
        }
    }

    /// The first Done button that carries a line, and the line.
    private func firstCarried(
        _ reads: [(name: String, read: DoneRead)]
    ) -> (name: String, status: AccessibilityID.Debug.DoneStatus)? {
        for (name, read) in reads {
            if case .carries(let status) = read { return (name, status) }
        }
        return nil
    }

    /// What the Done buttons gave, each by name: "settings.done carries '…' (…)", "screen.done carries no line
    /// (`noLine`)", "settings.done did not answer", or that there is no Done button. `noLine` is what a button with
    /// no line means where it is asked: at a failing step (`hookStatusNow`), that no hook has run in this launch; just
    /// after a hook run that succeeded (`requireStatusOnDone`), that its value is not reaching XCUITest.
    private func describe(_ reads: [(name: String, read: DoneRead)], noLine: String) -> String {
        guard !reads.isEmpty else { return "this screen has no Done button" }
        return reads.map { (name: String, read: DoneRead) -> String in
            switch read {
            case .carries(let status): return "\(name) carries '\(status.line)' (\(status.report))"
            case .noLine: return "\(name) carries no line (\(noLine))"
            case .unanswered: return "\(name) did not answer"
            }
        }.joined(separator: ", ")
    }

    /// After a hook run that succeeded, a Done button there (the account screen's sheet's, or else Settings', as
    /// `hookStatusNow` reads them) must carry the line as the status line shows it, within 5 s (a toolbar may be drawn
    /// a frame after the form): the line as it read when the run ended (`end`), or as it is drawn now, if something
    /// after the run moved it on (the household member's screen stopping, `AppModel.uiTestMemberStoppedLooking`). It
    /// is the check, on every hook run, that the read every failing step relies on works on this platform, so that a
    /// Done button whose value never reaches XCUITest fails here, naming itself, and not later as a failure message
    /// that says no hook has run (review of PR #32). Usually the Done button carries the line as it read at the run's
    /// end, and then the drawn line is not queried; each poll decides once, and the decision is what is acted on.
    private func requireStatusOnDone(as end: HookStatus, hook: String, file: StaticString, line: UInt) {
        typealias Done = AccessibilityID.Debug.DoneStatus
        let ended = Done(report: end.value, line: end.label)
        let deadline = Date().addingTimeInterval(5)
        var reads = doneButtonReads()
        while true {
            if let carried = firstCarried(reads)?.status {
                if carried == ended { return }
                if let now = drawnStatusLine(), carried == Done(report: now.value, line: now.label) { return }
            }
            guard Date() < deadline else { break }
            _ = XCTWaiter().wait(for: [XCTestExpectation(description: "a quarter of a second")], timeout: 0.25)
            reads = doneButtonReads()
        }
        let quoted = firstCarried(reads)
        attachTree("Done after \(hook)", target: quoted?.name ?? reads.first?.name)
        let now = drawnStatusLine().map { $0.description } ?? "nothing drawn"
        let why = describe(reads, noLine: "its value is not reaching XCUITest")
        XCTFail(
            "\(hook) succeeded and the status line read \(end.description) (now \(now)), but \(why): a failing step "
                + "reads the line there (04-test-plan.md §5)", file: file, line: line)
    }

    /// Whether a hook run has begun since `button` said `runs`: its value, the launch's count of runs, has risen. A
    /// button no longer there (the run moved its screen on) has begun one.
    private func hasStarted(_ button: XCUIElement, after runs: Int) -> Bool {
        guard button.isPresent else { return true }
        guard let snapshot = try? button.snapshot() else { return false }
        return ((snapshot.value as? String).flatMap { Int($0) } ?? 0) > runs
    }

    /// An item with a website, a user name and a password typed in (or generated when `password` is nil).
    func addLogin(title: String, host: String, username: String, password: String?) {
        let add = buttons["items.add"]
        XCTAssertTrue(add.appears(within: 10), debugDescription)
        add.click()
        let field = textFields["edit.title"]
        XCTAssertTrue(field.appears(within: 10), debugDescription)
        field.click()
        field.enterText(title)
        textFields["edit.host"].click()
        textFields["edit.host"].enterText(host)
        textFields["edit.username"].click()
        textFields["edit.username"].enterText(username)
        if let password {
            secureTextFields["edit.password"].click()
            secureTextFields["edit.password"].enterText(password)
        } else {
            buttons["edit.generate"].click()
        }
        buttons["edit.save"].click()
        XCTAssertTrue(itemRow(title).appears(within: 10), debugDescription)
        XCTAssertTrue(field.disappears(within: 10), "the editor is still open")
    }

    /// Locks from the item list and unlocks with `password`, expecting the vault.
    func lockAndUnlock(password: String) {
        lockAndEnter(password: password)
        XCTAssertTrue(buttons["items.add"].appears(within: 15), debugDescription)
    }

    /// Locks from the item list and enters `password`, whatever comes of it.
    func lockAndEnter(password: String) {
        backToList()
        let lock = buttons["items.lock"].firstMatch
        XCTAssertTrue(lock.appears(within: 10), debugDescription)
        lock.click()
        let unlock = secureTextFields["unlock.password"]
        XCTAssertTrue(unlock.appears(within: 10), debugDescription)
        unlock.click()
        unlock.enterText(password + "\n")
    }

    /// Opens the item called `title` and moves it to the trash, confirming.
    func moveToTrash(_ title: String) {
        itemRow(title).firstMatch.click()
        confirmMoveToTrash()
        XCTAssertTrue(itemRow(title).disappears(within: 10), "the trashed item is still listed")
        backToList()
    }

    /// Move to Trash on the item shown, and the confirmation, whatever comes of it.
    func confirmMoveToTrash() {
        let trash = buttons["detail.trash"].firstMatch
        XCTAssertTrue(trash.appears(within: 10), debugDescription)
        trash.click()
        // The dialog's button may or may not carry its identifier; it is the other button with the same label.
        let confirmTrash = buttons.matching(
            NSPredicate(format: "label == %@ AND identifier != %@", "Move to Trash", "detail.trash")
        ).firstMatch
        XCTAssertTrue(confirmTrash.appears(within: 10), debugDescription)
        confirmTrash.click()
    }

    /// Leaves the device as a restore onto other hardware does, with an empty Keychain, then locks and enters
    /// `password`: the unlock screen now asks for the Secret Key.
    func loseKeychainAndLock(password: String) {
        openSettings()
        runHook(AccessibilityID.Debug.forgetKeychain, at: .either, expecting: "Keychain is empty")
        closeSettings()
        lockAndEnter(password: password)
        XCTAssertTrue(
            secureTextFields[AccessibilityID.Unlock.secretKey].appears(within: 15), debugDescription)
    }

    /// Launches a `--uitest` app for the account-screen tests and creates the account.
    static func launchedWithAccount(arguments: [String] = ["--uitest"]) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = arguments
        app.launchEnvironment["WATCHWORD_UITEST_PASSWORD"] = OnboardingAndUnlockTests.password
        app.launch()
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
