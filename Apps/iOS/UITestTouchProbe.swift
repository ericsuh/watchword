#if DEBUG
    import SwiftUI
    import UIKit
    import UIKit.UIGestureRecognizerSubclass

    /// What the app saw of the touches a UI test made, for a test to read when a touch did not do what it should
    /// (docs/04-test-plan.md §5, the fourth rule). Debug builds launched with `--uitest` only, like `UITestPeer`; on iOS.
    ///
    /// The onboarding's Emergency Kit switch ignored about one first touch in ten on a CI simulator, at rest and with
    /// nothing over it in the app's tree, while every later touch took. From the test's side a touch that "did nothing"
    /// cannot be told from one that never arrived, one that a system gesture cancelled, or one the switch took and the
    /// screen undid. So every window of the app's scenes carries a gesture recognizer that recognises nothing and
    /// records each touch's start and end: where, in which window, on which view (and whether that view is inside a
    /// `UISwitch`), and which recognizers it was delivered to. Screens add notes of their own (the kit screen's switch
    /// binding changing, the screen appearing and going). The record lists the windows, the app's state and the safe
    /// area too, and is read through the accessibility label of a one-point view (`AccessibilityID.Debug.touchRecord`),
    /// which is set as things happen rather than computed when read, so reading it costs the app nothing and a touch
    /// makes nothing render.
    @MainActor
    final class UITestTouchRecord {
        static let shared = UITestTouchRecord()

        private var events: [String] = []
        private var touchesSeen = 0
        private weak var probe: UIView?
        private var watching = false

        /// The most recent events the label keeps: one touch is two (its start and its end), and a note or two.
        private static let kept = 10

        /// Starts recording into `probe`'s label, watching `window` and every other window of the app's scenes, now
        /// and as they appear.
        func attach(probe view: UIView, in window: UIWindow) {
            probe = view
            observe(window)
            for window in Self.windows { observe(window) }
            if !watching {
                watching = true
                let center = NotificationCenter.default
                // The window is taken out of the notification before the main-actor region: a `Notification` is not
                // `Sendable`, and a `UIWindow` (main-actor isolated) is.
                center.addObserver(forName: UIWindow.didBecomeVisibleNotification, object: nil, queue: .main) {
                    notification in
                    let window = notification.object as? UIWindow
                    MainActor.assumeIsolated {
                        if let window { UITestTouchRecord.shared.observe(window) }
                        UITestTouchRecord.shared.publish()
                    }
                }
                for name in [
                    UIWindow.didBecomeHiddenNotification, UIWindow.didBecomeKeyNotification,
                    UIApplication.didBecomeActiveNotification, UIApplication.willResignActiveNotification,
                ] {
                    center.addObserver(forName: name, object: nil, queue: .main) { _ in
                        MainActor.assumeIsolated { UITestTouchRecord.shared.publish() }
                    }
                }
            }
            publish()
        }

        /// A screen's own event (the kit's switch turning on), recorded beside the touches.
        func note(_ text: String) {
            guard AppEnvironment.isUITestLaunch else { return }
            append("note t=\(Self.time(ProcessInfo.processInfo.systemUptime)) \(text)")
        }

        fileprivate func record(_ phase: String, _ touches: Set<UITouch>, by observer: UIGestureRecognizer) {
            for touch in touches {
                if phase == "began" { touchesSeen += 1 }
                let point = touch.location(in: touch.window)
                let view = touch.view
                var inSwitch = false
                var ancestor = view
                while let current = ancestor, !inSwitch {
                    inSwitch = current is UISwitch
                    ancestor = current.superview
                }
                let recognizers = (touch.gestureRecognizers ?? []).filter { $0 !== observer }
                    .map { Self.name(of: $0) }.joined(separator: ", ")
                append(
                    "\(phase) t=\(Self.time(touch.timestamp)) at (\(Self.number(point.x)), \(Self.number(point.y))) "
                        + "window \(touch.window.map { Self.name(of: $0) } ?? "none") view "
                        + "\(view.map { Self.name(of: $0) } ?? "none") inSwitch \(inSwitch) recognizers [\(recognizers)]"
                )
            }
        }

        fileprivate func observe(_ window: UIWindow) {
            guard !(window.gestureRecognizers ?? []).contains(where: { $0 is UITestTouchObserver }) else { return }
            window.addGestureRecognizer(UITestTouchObserver.make())
        }

        private func append(_ event: String) {
            events.append(event)
            if events.count > Self.kept { events.removeFirst(events.count - Self.kept) }
            publish()
        }

        /// Sets the probe's label to the record as it stands.
        fileprivate func publish() {
            guard let probe else { return }
            let state: String
            switch UIApplication.shared.applicationState {
            case .active: state = "active"
            case .inactive: state = "inactive"
            case .background: state = "background"
            @unknown default: state = "unknown"
            }
            let windows = Self.windows.map { window in
                "\(Self.name(of: window)) level \(Self.number(window.windowLevel.rawValue)) "
                    + "\(window.isHidden ? "hidden" : "shown")\(window.isKeyWindow ? " key" : "") \(window.frame)"
            }
            let insets = Self.windows.first(where: { $0.isKeyWindow })?.safeAreaInsets
            let safeArea =
                insets.map {
                    "top \(Self.number($0.top)) bottom \(Self.number($0.bottom))"
                } ?? "no key window"
            probe.accessibilityLabel =
                "touches \(touchesSeen) | app \(state) | safe area \(safeArea) | windows: "
                + windows.joined(separator: "; ") + " | events: " + events.joined(separator: "; ")
        }

        private static var windows: [UIWindow] {
            UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap { $0.windows }
        }

        private static func name(of object: AnyObject) -> String { String(describing: type(of: object)) }

        private static func number(_ value: CGFloat) -> String { "\((value * 10).rounded() / 10)" }

        private static func time(_ uptime: TimeInterval) -> String { "\((uptime * 100).rounded() / 100)" }
    }

    /// Records every touch delivered to its window and recognises nothing: it cancels, delays and excludes no touch and
    /// no other recognizer, and fails as soon as the touches it saw have ended, so the switch, the form and the system
    /// gestures get each touch as they would without it.
    final class UITestTouchObserver: UIGestureRecognizer, UIGestureRecognizerDelegate {
        static func make() -> UITestTouchObserver {
            let observer = UITestTouchObserver(target: nil, action: nil)
            observer.cancelsTouchesInView = false
            observer.delaysTouchesBegan = false
            observer.delaysTouchesEnded = false
            observer.delegate = observer
            return observer
        }

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
            super.touchesBegan(touches, with: event)
            UITestTouchRecord.shared.record("began", touches, by: self)
        }

        override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent) {
            super.touchesEnded(touches, with: event)
            UITestTouchRecord.shared.record("ended", touches, by: self)
            failOnceEnded(event)
        }

        override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent) {
            super.touchesCancelled(touches, with: event)
            UITestTouchRecord.shared.record("cancelled", touches, by: self)
            failOnceEnded(event)
        }

        private func failOnceEnded(_ event: UIEvent) {
            let live = (event.allTouches ?? []).contains { $0.phase != .ended && $0.phase != .cancelled }
            if !live { state = .failed }
        }

        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            true
        }
    }

    /// The one-point view whose accessibility label is the record. It takes no touches.
    final class UITestTouchProbeView: UIView {
        override init(frame: CGRect) {
            super.init(frame: frame)
            isUserInteractionEnabled = false
            isAccessibilityElement = true
            accessibilityIdentifier = AccessibilityID.Debug.touchRecord
            accessibilityLabel = "no touches yet"
        }

        required init?(coder: NSCoder) {
            return nil
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard let window else { return }
            UITestTouchRecord.shared.attach(probe: self, in: window)
        }
    }

    private struct UITestTouchProbe: UIViewRepresentable {
        func makeUIView(context: Context) -> UITestTouchProbeView { UITestTouchProbeView(frame: .zero) }

        func updateUIView(_ view: UITestTouchProbeView, context: Context) {}
    }

    extension View {
        /// The touch record's probe, in a `--uitest` launch: one point at the top leading corner, taking no touches.
        func uiTestTouchProbe() -> some View {
            overlay(alignment: .topLeading) {
                if AppEnvironment.isUITestLaunch {
                    UITestTouchProbe().frame(width: 1, height: 1).allowsHitTesting(false)
                }
            }
        }
    }
#endif
