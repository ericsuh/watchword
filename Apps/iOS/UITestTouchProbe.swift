#if DEBUG
    import SwiftUI
    import UIKit
    import UIKit.UIGestureRecognizerSubclass

    /// What the app saw of the touches a UI test made, for a test to read when a touch did not do what it should
    /// (docs/04-test-plan.md §5, the fourth rule). Debug builds launched with `--uitest` and `--uitest-touch-record`
    /// only (`AppEnvironment.recordsUITestTouches`), which a run asks for
    /// (`TEST_RUNNER_WATCHWORD_UITEST_TOUCH_RECORD=1`) when it diagnoses a touch: it is off in ordinary runs, whose
    /// queries it would otherwise slow by an unmeasured amount. On iOS.
    ///
    /// The onboarding's Emergency Kit switch ignored between one first tap in ten and one in four on a CI simulator, at
    /// rest and with nothing over it in the app's tree. From the test's side a touch that "did nothing" cannot be told
    /// from one that never arrived, one that a system gesture cancelled, or one the switch took and the screen undid.
    /// So every window of the app's scenes carries a gesture recognizer that recognises nothing and records each
    /// touch's start and end: where, in which window, on which view (and whether that view is inside a `UISwitch`), the
    /// form's scroll state (its offset, and whether it was tracking, dragging or decelerating), the recognizers the
    /// touch went to and, at its end, the state of each, then and on the main queue's next turn. Every recognizer it
    /// meets, and every switch, gets the record's actions too, so the record shows which recognizers began, ended or
    /// were cancelled, and the switch's control events (touch down, up, cancel, value changed). Screens add notes of
    /// their own (the kit screen's switch binding changing, the screen appearing and going). The record lists the
    /// windows, the app's state and the safe area too, and is read through the accessibility label of a one-point view
    /// (`AccessibilityID.Debug.touchRecord`), which is set as things happen rather than computed when read, so reading
    /// it costs the app nothing and a touch makes nothing render. That record is what separated the misses from the
    /// hits: on every missed tap no recognizer of the switch or the form acted, the switch's own included, and a press
    /// held 0.3 s never missed. Why UIKit drops the shorter touch is not known (`turnOn`, docs/04-test-plan.md §5,
    /// open).
    @MainActor
    final class UITestTouchRecord {
        static let shared = UITestTouchRecord()

        private var events: [String] = []
        private var touchesSeen = 0
        private weak var probe: UIView?
        private var watching = false
        private let watchedControls = NSHashTable<UISwitch>.weakObjects()
        private var stalls: [String] = []
        private var lastBeat: TimeInterval = 0
        private var beat: Timer?

        /// The most recent events the label keeps: one touch is two (its start and its end), the recognizers that
        /// acted on it and the switch's control events, and a note or two.
        private static let kept = 30

        /// Starts recording into `probe`'s label, watching `window` and every other window of the app's scenes, now
        /// and as they appear.
        func attach(probe view: UIView, in window: UIWindow) {
            probe = view
            watchStalls()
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
            guard AppEnvironment.recordsUITestTouches else { return }
            append("note t=\(Self.time(ProcessInfo.processInfo.systemUptime)) \(text)")
            // A screen's views need not be in a window yet when it appears: the windows are swept again on the main
            // queue's next turn, so that what the screen shows is watched before a test touches it.
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    for window in Self.windows { UITestTouchRecord.shared.watchViews(in: window) }
                }
            }
            // Experiment v5 (not for merge): a second sweep a second later, for a form whose rows came after the turn.
            if Self.removesContentTouchDelay {
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                    MainActor.assumeIsolated {
                        for window in Self.windows { UITestTouchRecord.shared.watchViews(in: window) }
                    }
                }
            }
        }

        /// Experiment v5 (not for merge; docs/04-test-plan.md §5): whether this launch turns off every scroll view's
        /// content-touch delay (`delaysContentTouches`), to test whether that delay is what drops a short first touch
        /// on a form's switch.
        private static let removesContentTouchDelay =
            ProcessInfo.processInfo.arguments.contains("--uitest-no-content-touch-delay")

        /// Notes every stall of the main thread over 40 ms (as its start and end in uptime): a timer on the main run
        /// loop, in common modes, every 10 ms, and a gap between two of its turns is time the main thread spent on
        /// something else. A touch's down and up handled back to back, after its lift, fall in one.
        private func watchStalls() {
            guard beat == nil else { return }
            lastBeat = ProcessInfo.processInfo.systemUptime
            let timer = Timer(timeInterval: 0.01, repeats: true) { _ in
                MainActor.assumeIsolated { UITestTouchRecord.shared.heartbeat() }
            }
            RunLoop.main.add(timer, forMode: .common)
            beat = timer
        }

        private func heartbeat() {
            let now = ProcessInfo.processInfo.systemUptime
            if now - lastBeat > 0.04 {
                stalls.append("\(Self.time(lastBeat))-\(Self.time(now))")
                if stalls.count > Self.keptStalls { stalls.removeFirst(stalls.count - Self.keptStalls) }
                publish()
            }
            lastBeat = now
        }

        /// The most recent stalls the label keeps.
        private static let keptStalls = 12

        fileprivate func record(_ phase: String, _ touches: Set<UITouch>, by observer: UIGestureRecognizer) {
            for touch in touches {
                if phase == "began" { touchesSeen += 1 }
                let point = touch.location(in: touch.window)
                let view = touch.view
                var inSwitch = false
                var scrollView: UIScrollView?
                var ancestor = view
                while let current = ancestor {
                    if current is UISwitch { inSwitch = true }
                    if scrollView == nil, let scrolling = current as? UIScrollView { scrollView = scrolling }
                    ancestor = current.superview
                }
                let delivered = (touch.gestureRecognizers ?? []).filter { $0 !== observer }
                // Recognizers are normally watched before the touch, when a note or an earlier event swept the
                // windows (`watchViews`); one met here for the first time is watched now, and an action it sent before
                // this observer was given the touch is not in the record.
                for recognizer in delivered { watch(recognizer) }
                if let window = touch.window { watchViews(in: window) }
                // At the start, which recognizers the touch went to; at the end, the state each is in as this one is
                // given the end, and again on the main queue's next turn (once the end has been through them all,
                // before a recognizer still waiting on another is reset).
                let recognizers =
                    phase == "began"
                    ? "recognizers [\(delivered.map { Self.name(of: $0) }.joined(separator: ", "))]"
                    : "states [\(Self.states(of: delivered))]"
                if phase != "began" {
                    let watched = delivered.map { WeakRecognizer(recognizer: $0) }
                    DispatchQueue.main.async {
                        MainActor.assumeIsolated {
                            let left = watched.compactMap { $0.recognizer }
                            UITestTouchRecord.shared.append("next turn states [\(Self.states(of: left))]")
                        }
                    }
                }
                let scroll =
                    scrollView.map {
                        "scroll y \(Self.number($0.contentOffset.y))\($0.isTracking ? " tracking" : "")"
                            + "\($0.isDragging ? " dragging" : "")\($0.isDecelerating ? " decelerating" : "")"
                            + " delays \($0.delaysContentTouches)"
                    } ?? "no scroll view"
                // How long after the touch's own timestamp this phase reached the observer: a down handled after
                // the lift has a lag at least as long as the touch.
                let lag = ProcessInfo.processInfo.systemUptime - touch.timestamp
                append(
                    "\(phase) t=\(Self.time(touch.timestamp)) lag \(Self.time(lag)) "
                        + "at (\(Self.number(point.x)), \(Self.number(point.y))) "
                        + "window \(touch.window.map { Self.name(of: $0) } ?? "none") view "
                        + "\(view.map { Self.name(of: $0) } ?? "none") inSwitch \(inSwitch) \(scroll) \(recognizers)"
                )
            }
        }

        /// Adds the record's action to `recognizer` (adding it again is ignored), so that every state it moves to that
        /// sends actions (began, changed, ended, cancelled) is recorded.
        private func watch(_ recognizer: UIGestureRecognizer) {
            recognizer.addTarget(UITestTouchActions.shared, action: #selector(UITestTouchActions.recognizerActed(_:)))
        }

        /// Watches every recognizer of every view in `window`, and adds the record's actions to every switch there
        /// not yet watched: its touch-down, touch-up, cancel and value-changed events.
        private func watchViews(in window: UIWindow) {
            var views: [UIView] = [window]
            while let view = views.popLast() {
                views.append(contentsOf: view.subviews)
                for recognizer in view.gestureRecognizers ?? [] where !(recognizer is UITestTouchObserver) {
                    watch(recognizer)
                }
                if Self.removesContentTouchDelay, let scrolling = view as? UIScrollView,
                    scrolling.delaysContentTouches
                {
                    scrolling.delaysContentTouches = false
                    append("note content-touch delay off on \(Self.name(of: scrolling))")
                }
                guard let control = view as? UISwitch, !watchedControls.contains(control) else { continue }
                watchedControls.add(control)
                let actions = UITestTouchActions.shared
                control.addTarget(actions, action: #selector(UITestTouchActions.touchDown(_:)), for: .touchDown)
                control.addTarget(actions, action: #selector(UITestTouchActions.touchUpInside(_:)), for: .touchUpInside)
                control.addTarget(
                    actions, action: #selector(UITestTouchActions.touchUpOutside(_:)), for: .touchUpOutside)
                control.addTarget(actions, action: #selector(UITestTouchActions.touchCancel(_:)), for: .touchCancel)
                control.addTarget(actions, action: #selector(UITestTouchActions.valueChanged(_:)), for: .valueChanged)
            }
        }

        /// A recognizer's action. A change (a drag moving) is not recorded: a drag sends dozens, and the record keeps
        /// the touch's start and end and what began, ended or cancelled.
        fileprivate func acted(_ recognizer: UIGestureRecognizer) {
            if recognizer.state == .changed { return }
            let state = Self.name(of: recognizer.state)
            let view = recognizer.view.map { Self.name(of: $0) } ?? "none"
            append(
                "acted t=\(Self.time(ProcessInfo.processInfo.systemUptime)) \(Self.name(of: recognizer)) on \(view) "
                    + state)
        }

        fileprivate func control(_ event: String, _ control: UISwitch) {
            append("switch t=\(Self.time(ProcessInfo.processInfo.systemUptime)) \(event) isOn \(control.isOn)")
        }

        fileprivate func observe(_ window: UIWindow) {
            guard !(window.gestureRecognizers ?? []).contains(where: { $0 is UITestTouchObserver }) else { return }
            window.addGestureRecognizer(UITestTouchObserver.make())
        }

        fileprivate func append(_ event: String) {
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
                + windows.joined(separator: "; ") + " | stalls: " + stalls.joined(separator: ", ") + " | events: "
                + events.joined(separator: "; ")
        }

        private static var windows: [UIWindow] {
            UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap { $0.windows }
        }

        private static func name(of object: AnyObject) -> String { String(describing: type(of: object)) }

        private static func name(of state: UIGestureRecognizer.State) -> String {
            switch state {
            case .possible: "possible"
            case .began: "began"
            case .changed: "changed"
            case .ended: "ended"
            case .cancelled: "cancelled"
            case .failed: "failed"
            @unknown default: "unknown"
            }
        }

        /// Each recognizer's type, the type of the view it is on, and its state.
        private static func states(of recognizers: [UIGestureRecognizer]) -> String {
            recognizers.map {
                "\(name(of: $0))@\($0.view.map { name(of: $0) } ?? "none") \(name(of: $0.state))"
            }.joined(separator: ", ")
        }

        private static func number(_ value: CGFloat) -> String { "\((value * 10).rounded() / 10)" }

        private static func time(_ uptime: TimeInterval) -> String { "\((uptime * 100).rounded() / 100)" }
    }

    /// A recognizer held weakly across a turn of the main queue.
    private struct WeakRecognizer {
        weak var recognizer: UIGestureRecognizer?
    }

    /// The target of the record's actions: recognizers' state changes and a switch's control events.
    @MainActor
    final class UITestTouchActions: NSObject {
        static let shared = UITestTouchActions()

        @objc func recognizerActed(_ recognizer: UIGestureRecognizer) { UITestTouchRecord.shared.acted(recognizer) }

        @objc func touchDown(_ control: UISwitch) { UITestTouchRecord.shared.control("touchDown", control) }

        @objc func touchUpInside(_ control: UISwitch) { UITestTouchRecord.shared.control("touchUpInside", control) }

        @objc func touchUpOutside(_ control: UISwitch) { UITestTouchRecord.shared.control("touchUpOutside", control) }

        @objc func touchCancel(_ control: UISwitch) { UITestTouchRecord.shared.control("touchCancel", control) }

        @objc func valueChanged(_ control: UISwitch) { UITestTouchRecord.shared.control("valueChanged", control) }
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
        /// The touch record's probe, in a launch that keeps the record: one point at the top leading corner, taking
        /// no touches. Without it nothing is recorded or watched.
        func uiTestTouchProbe() -> some View {
            overlay(alignment: .topLeading) {
                if AppEnvironment.recordsUITestTouches {
                    UITestTouchProbe().frame(width: 1, height: 1).allowsHitTesting(false)
                }
            }
        }
    }
#endif
