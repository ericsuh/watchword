import XCTest

/// The UI-test hooks' run report (`AccessibilityID.Debug.HookReport`), which `runHook` reads from the status line's
/// accessibility value to tell a tap that started nothing, a hook still working and a hook that failed apart
/// (docs/04-test-plan.md §5). No app is launched: the report is plain text, compiled into this bundle with the rest of
/// `AccessibilityID`, and a parser that took a malformed or another run's value for this one would let a test pass on
/// a run it never began.
final class HookReportTests: XCTestCase {
    private typealias Report = AccessibilityID.Debug.HookReport

    func testEachPhaseReadsBackAsWritten() {
        for phase in [Report.Phase.started, .succeeded, .failed] {
            let report = Report(run: 4, hook: AccessibilityID.Debug.peerPassword, phase: phase)
            XCTAssertEqual(report.value, "4 debug.peerPassword \(phase.rawValue)")
            XCTAssertEqual(Report(value: report.value), report)
        }
    }

    func testAnythingButExactlyOneReportIsRefused() {
        let malformed = [
            "",
            "4",
            "4 debug.peerPassword",
            "4 debug.peerPassword started extra",
            "4  debug.peerPassword started",
            "4  started",
            " 4 debug.peerPassword started",
            "4 debug.peerPassword started ",
            "0 debug.peerPassword started",
            "-1 debug.peerPassword started",
            "four debug.peerPassword started",
            "4 debug.peerPassword finished",
            "4 debug.peerPassword Started",
        ]
        for value in malformed {
            XCTAssertNil(Report(value: value), "\"\(value)\" was read as a report")
        }
    }

    func testARunIsTheTapsOnlyIfItIsOfThatHookAndBegunAfterTheCountReadBeforeIt() {
        let report = Report(run: 5, hook: AccessibilityID.Debug.memberTypes, phase: .started)
        XCTAssertTrue(report.isRun(of: AccessibilityID.Debug.memberTypes, after: 4))
        // A run begun before the tap: the count read before it already included it.
        XCTAssertFalse(report.isRun(of: AccessibilityID.Debug.memberTypes, after: 5))
        // A strictly earlier run of the same hook (run 5, the count before the tap being 6): an earlier run can end,
        // and report, after a later one has begun (a sharing screen's hook buttons stay enabled while the app works).
        XCTAssertFalse(report.isRun(of: AccessibilityID.Debug.memberTypes, after: 6))
        // Another hook's run, begun after the tap: not this tap's.
        XCTAssertFalse(report.isRun(of: AccessibilityID.Debug.memberInvites, after: 4))
    }
}
