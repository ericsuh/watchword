import XCTest

/// The UI-test hooks' run report (`AccessibilityID.Debug.HookReport`), which `runHook` reads from the status line's
/// accessibility value to tell a tap that started nothing, a hook still working and a hook that failed apart
/// (docs/04-test-plan.md §5). No app is launched: the report is plain text, compiled into this bundle with the rest of
/// `AccessibilityID`, and a parser that took a malformed or another run's value for this one would let a test pass on
/// a run it never began.
///
/// XCTest, not Swift Testing (which CLAUDE.md asks of new suites), because of the tools around this bundle:
/// `mise run app:test`'s flaky-test report (`mise-tasks/app/flaky-tests.py`) names a test that passed only on its retry
/// from the result bundle or, failing that, from xcodebuild's XCTest lines alone (Swift Testing's name a test by its
/// display name, not an identifier), and no Swift Testing test has yet run in `Apps/` on either Xcode of the matrix.
/// This small parser check is not the place to try the first.
final class HookReportTests: XCTestCase {
    private typealias Report = AccessibilityID.Debug.HookReport

    func testEachPhaseReadsBackAsWritten() {
        for phase in [Report.Phase.started, .succeeded, .failed] {
            let report = Report(run: 4, hook: AccessibilityID.Debug.peerPassword, phase: phase)
            XCTAssertEqual(report.value, "4 debug.peerPassword \(phase.rawValue)")
            XCTAssertEqual(Report(value: report.value), report)
        }
    }

    /// Every field, against values written out by hand rather than by the writer: runs of one, two and three digits
    /// (the tour begins more than ten runs in one launch), three hooks and every phase. A parser that ignored the run
    /// or the hook, read only a run's first digit, or a writer that wrote a run's last digit only, fails here.
    func testRunAndHookAndPhaseReadBackFieldByField() {
        let cases: [(value: String, run: Int, hook: String, phase: Report.Phase)] = [
            ("1 debug.peerPassword started", 1, AccessibilityID.Debug.peerPassword, .started),
            ("9 debug.memberTypes succeeded", 9, AccessibilityID.Debug.memberTypes, .succeeded),
            ("10 debug.memberInvites failed", 10, AccessibilityID.Debug.memberInvites, .failed),
            ("11 debug.peerPassword succeeded", 11, AccessibilityID.Debug.peerPassword, .succeeded),
            ("12 debug.memberTypes failed", 12, AccessibilityID.Debug.memberTypes, .failed),
            ("123 debug.memberInvites started", 123, AccessibilityID.Debug.memberInvites, .started),
        ]
        for expected in cases {
            let parsed = Report(value: expected.value)
            XCTAssertEqual(parsed?.run, expected.run, "the run read from \"\(expected.value)\"")
            XCTAssertEqual(parsed?.hook, expected.hook, "the hook read from \"\(expected.value)\"")
            XCTAssertEqual(parsed?.phase, expected.phase, "the phase read from \"\(expected.value)\"")
            XCTAssertEqual(Report(run: expected.run, hook: expected.hook, phase: expected.phase).value, expected.value)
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
            // A run number written otherwise than the writer writes it, which `Int` alone would read.
            "+4 debug.peerPassword started",
            "04 debug.peerPassword started",
            "12x debug.peerPassword started",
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
        // Runs past nine, as numbers: run 10 is begun after 9 runs and not after 10, run 12 after 2.
        let tenth = Report(run: 10, hook: AccessibilityID.Debug.memberTypes, phase: .started)
        XCTAssertTrue(tenth.isRun(of: AccessibilityID.Debug.memberTypes, after: 9))
        XCTAssertFalse(tenth.isRun(of: AccessibilityID.Debug.memberTypes, after: 10))
        let twelfth = Report(run: 12, hook: AccessibilityID.Debug.memberTypes, phase: .started)
        XCTAssertTrue(twelfth.isRun(of: AccessibilityID.Debug.memberTypes, after: 2))
    }

    /// The status line as the Done buttons carry it (`AccessibilityID.Debug.DoneStatus`), which a failing step reads
    /// in place of scrolling for the line: the report and the words come back as written, split at the first line
    /// break only (an app error's words may hold another), an empty report stays empty, and a value with no break (a
    /// Done button no hook has given a line yet) is no status. A reader that split at the last break, or took a
    /// break-less value for a line, fails here.
    func testDoneStatusReadsBackAsWritten() {
        typealias Done = AccessibilityID.Debug.DoneStatus
        let written = Done(report: "4 debug.memberTypes failed", line: "UI test: They could not type it.\nTry again.")
        XCTAssertEqual(written.value, "4 debug.memberTypes failed\nUI test: They could not type it.\nTry again.")
        XCTAssertEqual(Done(value: written.value), written)
        XCTAssertEqual(
            Done(value: "\nUI test: The other device renamed it."),
            Done(report: "", line: "UI test: The other device renamed it."))
        XCTAssertNil(Done(value: ""))
        XCTAssertNil(Done(value: "4 debug.memberTypes failed"))
    }
}
