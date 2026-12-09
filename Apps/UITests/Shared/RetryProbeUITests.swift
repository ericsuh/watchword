import XCTest

/// A throwaway probe of PR #26's app retry (`mise run app:test`: `-retry-tests-on-failure -test-iterations 2`), on
/// branch `claude/test-reliability-retry-probe`, never merged. Each test fails on its first attempt; on the retry one
/// passes and the other is skipped, so a real result bundle and log hold both shapes for
/// `mise-tasks/app/flaky-tests.py`. Neither is in known-flakes.txt, so the leg must name both and fail, the skipped
/// one whatever the list says.
///
/// xcodebuild retries a test in the same runner process (run 48025582954: "Iteration 2 of 2" with no relaunch, and a
/// static the first attempt had filled was still filled), so a static count tells the attempts apart. Each attempt
/// prints its process ID: two failed attempts in different processes would mean the retry relaunched.
final class RetryProbeUITests: XCTestCase {
    @MainActor
    func testFailsOnceThenPasses() throws {
        let attempt = RetryProbeAttempts.next("RetryProbeUITests.testFailsOnceThenPasses")
        if attempt == 1 {
            XCTFail("RetryProbe: attempt 1, failing on purpose; the retry passes")
        }
    }

    @MainActor
    func testFailsOnceThenSkips() throws {
        let attempt = RetryProbeAttempts.next("RetryProbeUITests.testFailsOnceThenSkips")
        if attempt == 1 {
            XCTFail("RetryProbe: attempt 1, failing on purpose; the retry is skipped")
            return
        }
        throw XCTSkip("RetryProbe: attempt \(attempt), skipped on purpose: a skipped retry must never count")
    }
}

/// The attempts of each probe in this runner process.
@MainActor
private enum RetryProbeAttempts {
    private static var counts: [String: Int] = [:]

    static func next(_ test: String) -> Int {
        let attempt = counts[test, default: 0] + 1
        counts[test] = attempt
        print("RetryProbe: \(test) attempt \(attempt) in process \(ProcessInfo.processInfo.processIdentifier)")
        return attempt
    }
}
