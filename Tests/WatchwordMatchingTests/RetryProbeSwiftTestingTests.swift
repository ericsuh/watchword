import Testing

/// A throwaway probe of PR #26's package re-run, never merged (`RetryProbeMarker`): it fails on its first run and
/// passes on the re-run, and known-flakes.txt does not list it, so `mise run test` must report it as flaky and fail.
@Suite("Retry probe (Swift Testing; throwaway)")
struct RetryProbeSwiftTestingTests {
    @Test("fails on its first run and passes on its re-run", .enabled(if: RetryProbeMarker.run != nil))
    func failsOnFirstRunOnly() throws {
        let run = try #require(RetryProbeMarker.run)
        if try RetryProbeMarker.isFirstRun(of: "RetryProbeSwiftTestingTests.failsOnFirstRunOnly", in: run) {
            Issue.record("RetryProbe: first run, process \(RetryProbeMarker.process), run \(run): failing on purpose")
        } else {
            print("RetryProbe: RetryProbeSwiftTestingTests re-run, process \(RetryProbeMarker.process): passing")
        }
    }
}
