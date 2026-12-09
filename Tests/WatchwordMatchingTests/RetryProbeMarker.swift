import Foundation

/// Part of a throwaway probe of PR #26's package re-run, on branch `claude/test-reliability-retry-probe`, never
/// merged. The `RetryProbe…` tests fail on their first run and pass on the re-run (`mise-tasks/test/rerun.sh`), which
/// is a new `swift test` process, so whether a test has already run is kept in a file, in a directory named for the
/// run.
enum RetryProbeMarker {
    /// The run the probes belong to: `$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT` on GitHub Actions (a re-run of the workflow
    /// starts afresh), else `$WATCHWORD_RETRY_PROBE_RUN`; nil outside both, and the probes are then disabled, so an
    /// unfiltered local `mise run test` on the probe branch is unaffected.
    static var run: String? {
        let environment = ProcessInfo.processInfo.environment
        if let id = environment["GITHUB_RUN_ID"], !id.isEmpty {
            return "\(id)-\(environment["GITHUB_RUN_ATTEMPT"] ?? "1")"
        }
        if let run = environment["WATCHWORD_RETRY_PROBE_RUN"], !run.isEmpty {
            return run
        }
        return nil
    }

    /// True the first time `test` asks during `run`, when the marker is written; false every later time. A marker
    /// that cannot be written throws, so the test fails on both runs: a failure of the probe, not of the re-run.
    static func isFirstRun(of test: String, in run: String) throws -> Bool {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
            "RetryProbe-\(run)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let marker = directory.appendingPathComponent(test)
        if FileManager.default.fileExists(atPath: marker.path) {
            return false
        }
        try Data(test.utf8).write(to: marker, options: .withoutOverwriting)
        return true
    }

    /// The test process's ID, printed by each run, so the log shows the re-run was a process of its own.
    static var process: Int32 { ProcessInfo.processInfo.processIdentifier }
}
