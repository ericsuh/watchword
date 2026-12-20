import XCTest

#if canImport(UIKit)
    import UIKit
#endif

/// Screenshot capture for the screenshot tour (docs/04-test-plan.md §5): each call attaches one picture of the app to
/// the running test, kept whether or not the test passes, under a name `mise run app:screenshots` turns into
/// `Screenshots/<platform>/<name>.png`.
///
/// Adding a screen to the tour is one line where the tour reaches it:
///
///     Screens.capture("vault-list", in: app, showing: "Every vault this account can open")
///
/// Names are numbered in the order they are captured (`07-vault-list`), so the files sort in flow order and a screen
/// added in the middle renumbers the ones after it. A name is lower-case words joined by hyphens and is used once in
/// the whole tour.
///
/// The tour is several tests, its parts, each one flow from its own launch, so that each keeps a margin under its
/// execution-time allowance (docs/04-test-plan.md §5.2). A part numbers its screens from one and says in its index
/// which part of how many it is; `app:screenshots` puts the parts' screens in part order and numbers them again across
/// the whole tour (`mise-tasks/app/screenshots-index.py`), and a set with a part missing is incomplete.
///
/// Only a `--uitest` launch may be captured: in-memory ports and an account made by the test itself, so no real vault,
/// Keychain item or secret is ever in a picture. The Secret Key and the passwords that do appear belong to that
/// throwaway account and are generated afresh on every run.
///
/// The list of captures lives exactly as long as one run of a part: `begin(part:of:)` where the part starts, `end()`
/// in `tearDown`, and a capture or an index outside them fails. Every iteration of a test runs in one test process (a
/// retry, `-test-iterations`, `--repeat`), so a list kept for the whole process made a retried tour fail on its first
/// screen, already captured by the run that failed (run 48025582954, docs/04-test-plan.md §5.1).
@MainActor
enum Screens {
    /// The name of the text attachment that lists every captured screen, one `name<TAB>caption` line each, which is
    /// how `app:screenshots` knows what to expect in the result bundle.
    static let indexName = "screens-index"

    /// What `app:screenshots` sets (through xcodebuild's `TEST_RUNNER_` prefix) to the appearance of the set it is
    /// capturing: `light` or `dark`.
    static let appearanceVariable = "WATCHWORD_SCREENSHOT_APPEARANCE"

    /// Every screen captured so far in this run of a part, in order; nil outside one (before `begin(part:of:)`,
    /// after `end()`).
    private static var captured: [(name: String, caption: String)]?

    /// Which part of the tour is running, and of how many.
    private static var part = (number: 1, of: 1)

    /// Starts a run of part `number` of `count` with nothing captured. Called where each part starts, so each
    /// iteration of it (a retry, a repeat) numbers its screens from one.
    static func begin(part number: Int, of count: Int, file: StaticString = #filePath, line: UInt = #line) {
        guard (1...count).contains(number), count <= 20 else {
            XCTFail("part \(number) of \(count) is not a part of the tour", file: file, line: line)
            return
        }
        part = (number, count)
        captured = []
    }

    /// Ends the run: from here on a capture fails until the next `begin(part:of:)`. Called from the tour's
    /// `tearDown`.
    static func end() {
        captured = nil
    }

    /// The list of the run under way, or a failure that says the run was never begun.
    private static func run(file: StaticString, line: UInt) -> [(name: String, caption: String)]? {
        guard let captured else {
            let advice = "call Screens.begin(part:of:) where the part starts and Screens.end() in tearDown"
            XCTFail("no tour is running: \(advice)", file: file, line: line)
            return nil
        }
        return captured
    }

    /// `07-item-detail` for the seventh screen: the name of its attachment and, later, of its file.
    private static func numbered(_ name: String, at position: Int) -> String {
        (position < 10 ? "0" : "") + "\(position)-\(name)"
    }

    /// The arguments every tour launch needs: `--uitest`, and the appearance of the set being captured, light as
    /// much as dark, so that a set is what its name says whatever the machine is set to. Run as an ordinary test
    /// (`app:test`), with no set asked for, the tour follows the system like every other UI test.
    static var launchArguments: [String] {
        switch ProcessInfo.processInfo.environment[appearanceVariable] {
        case "light": return ["--uitest", "--uitest-appearance=light"]
        case "dark": return ["--uitest", "--uitest-appearance=dark"]
        default: return ["--uitest"]
        }
    }

    /// An iPad is toured in landscape, where the list and the detail are side by side as they are on the Mac. An
    /// iPhone stays in portrait, and the Mac has no orientation.
    static func prepareDevice() {
        #if os(iOS)
            if UIDevice.current.userInterfaceIdiom == .pad {
                if orientationBefore == nil {
                    orientationBefore = XCUIDevice.shared.orientation
                }
                XCUIDevice.shared.orientation = .landscapeLeft
            }
        #endif
    }

    #if os(iOS)
        /// The iPad's orientation before `prepareDevice` turned it, for `restoreDevice` to put back; nil when nothing
        /// was turned.
        private static var orientationBefore: UIDeviceOrientation?
    #endif

    /// Puts an iPad back in the orientation `prepareDevice` found it in (portrait, if that was none an interface can
    /// take: face up, unknown), after a part of the tour (its `tearDown`), so that the tests the runner takes next see
    /// the device as they would alone (docs/04-test-plan.md §5, "what a test learns lasts no longer than the test").
    /// A runner killed during a part runs no `tearDown`, and leaves the iPad turned for whatever runs on that simulator
    /// next.
    static func restoreDevice() {
        #if os(iOS)
            if let before = orientationBefore {
                XCUIDevice.shared.orientation = before.isValidInterfaceOrientation ? before : .portrait
                orientationBefore = nil
            }
        #endif
    }

    /// Attaches a picture of the app as it is now: the app's window on macOS (not the whole screen, which would show
    /// whatever else is on the machine), the whole screen on iOS (so the keyboard and system dialogs are in it).
    ///
    /// Capture after the thing that settles the screen: XCUITest waits for the app to be idle around every tap and
    /// keystroke, so a capture that follows one sees finished animations, and one that follows only
    /// `waitForExistence` may catch a sheet or the keyboard half way.
    ///
    /// - Parameters:
    ///   - name: Lower-case words joined by hyphens, such as `item-detail`; unique within the tour.
    ///   - app: The app under test, launched with `launchArguments`.
    ///   - caption: One line for the index saying what the picture should show.
    static func capture(
        _ name: String, in app: XCUIApplication, showing caption: String = "",
        file: StaticString = #filePath, line: UInt = #line
    ) {
        guard let captured = run(file: file, line: line) else { return }
        let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789-")
        let wellFormed =
            !name.isEmpty && name.count <= 40 && name.allSatisfy(allowed.contains)
            && !name.hasPrefix("-") && !name.hasSuffix("-") && !name.contains("--")
        guard wellFormed, captured.count < 99, !captured.contains(where: { $0.name == name }) else {
            XCTFail("'\(name)' is not a usable screen name, or was captured already", file: file, line: line)
            return
        }
        guard app.launchArguments.contains("--uitest") else {
            XCTFail(
                "only a --uitest launch may be captured: anything else could show a real vault", file: file, line: line)
            return
        }
        let label = numbered(name, at: captured.count + 1)

        #if os(macOS)
            let window = app.windows.firstMatch
            guard window.appears(within: 10) else {
                XCTFail("no window to capture for \(label)", file: file, line: line)
                return
            }
            let attachment = XCTAttachment(screenshot: window.screenshot())
        #else
            let screenshot = XCUIScreen.main.screenshot()
            let attachment: XCTAttachment
            if let png = upright(screenshot.image)?.pngData() {
                attachment = XCTAttachment(data: png, uniformTypeIdentifier: "public.png")
            } else {
                attachment = XCTAttachment(screenshot: screenshot)
            }
        #endif
        attachment.name = label
        attachment.lifetime = .keepAlways
        XCTContext.runActivity(named: "Screen \(label)") { $0.add(attachment) }
        // A tab or a line break in a caption would break the index's one-line-per-screen format.
        let oneLine = caption.split(whereSeparator: { $0.isNewline || $0 == "\t" }).joined(separator: " ")
        Screens.captured = captured + [(name, oneLine)]
    }

    #if !os(macOS)
        /// A capture of a rotated device holds the pixels as the screen has them in portrait, with the rotation as
        /// metadata that a PNG file does not carry, so written out as it is a landscape screen comes out on its side.
        /// Redrawing bakes the rotation into the pixels. Nil when the picture is upright already.
        private static func upright(_ image: UIImage) -> UIImage? {
            guard image.imageOrientation != .up else { return nil }
            let format = UIGraphicsImageRendererFormat()
            format.scale = image.scale
            return UIGraphicsImageRenderer(size: image.size, format: format).image { _ in
                image.draw(in: CGRect(origin: .zero, size: image.size))
            }
        }
    #endif

    /// Attaches the list of everything captured so far in this run of a part, after a `part<TAB>n<TAB>count` line
    /// that says which part it is. Each part calls it last: a part that fails part way attaches no index, and the task
    /// reports that rather than an incomplete set.
    static func attachIndex(file: StaticString = #filePath, line: UInt = #line) {
        guard let captured = run(file: file, line: line) else { return }
        let header = "part\t\(part.number)\t\(part.of)\n"
        let lines = header + captured.enumerated().map { "\(numbered($1.name, at: $0 + 1))\t\($1.caption)\n" }.joined()
        let attachment = XCTAttachment(string: lines)
        attachment.name = indexName
        attachment.lifetime = .keepAlways
        XCTContext.runActivity(named: "Screens index, part \(part.number) of \(part.of) (\(captured.count) screens)") {
            $0.add(attachment)
        }
    }
}
