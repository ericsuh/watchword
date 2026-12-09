import XCTest

/// A throwaway probe of PR #26's package re-run, never merged (`RetryProbeMarker`): it fails on its first run and
/// passes on the re-run, and known-flakes.txt does not list it, so `mise run test` must report it as flaky and fail.
final class RetryProbeXCTests: XCTestCase {
    func testFailsOnFirstRunOnly() throws {
        guard let run = RetryProbeMarker.run else {
            throw XCTSkip("RetryProbe: no GITHUB_RUN_ID or WATCHWORD_RETRY_PROBE_RUN, so the probe is off")
        }
        if try RetryProbeMarker.isFirstRun(of: "RetryProbeXCTests.testFailsOnFirstRunOnly", in: run) {
            XCTFail("RetryProbe: first run, process \(RetryProbeMarker.process), run \(run): failing on purpose")
        } else {
            print("RetryProbe: RetryProbeXCTests re-run, process \(RetryProbeMarker.process): passing")
        }
    }
}
