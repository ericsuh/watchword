"""mise-tasks/app/diagnose-summary.py, and the end of the app:diagnose task, against made-up result summaries and logs.

What is at stake: an iOS UI test that runs out of time leaves no element tree, and its job log is tens of thousands of
lines. The last lines of the log must say which tests failed, why, and the last steps each reached, and the very last
line must be the summary, even when a summary or a log is missing, malformed or hostile (it is a test run's output)."""

import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

HELPER = os.path.join(support.ROOT, "mise-tasks", "app", "diagnose-summary.py")
DIAGNOSE = os.path.join(support.ROOT, "mise-tasks", "app", "diagnose")

SHARING = "VaultSharingTests/testCreateRenameShareAndInvite()"


def summary(passed=0, failed=0, failures=(), result=None):
    """What `xcresulttool get test-results summary --compact` prints, reduced to the fields the helper reads."""
    return {
        "title": "Test - Watchword-iOS",
        "result": result or ("Failed" if failed else "Passed"),
        "totalTestCount": passed + failed,
        "passedTests": passed,
        "failedTests": failed,
        "skippedTests": 0,
        "testFailures": [
            {
                "testName": identifier.split("/")[-1],
                "targetName": "WatchwordUITests",
                "failureText": text,
                "testIdentifier": number,
                "testIdentifierString": identifier,
            }
            for number, (identifier, text) in enumerate(failures)
        ],
    }


def step(time, test, name):
    """A line as `XCTestCase.step` prints it; `test` is XCTestCase.name, `-[Class method]` on Apple platforms."""
    return f"STEP 2026-11-17T10:{time}Z [{test}] {name}\n"


class DiagnoseSummaryTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.work = self.path("work")
        os.makedirs(self.work)

    def bundle(self, name, report=None, logs=None):
        if report is not None:
            self.write(os.path.join("work", name + ".summary.json"), json.dumps(report))
        os.makedirs(os.path.join(self.work, name + ".logs"), exist_ok=True)
        for file, text in (logs or {}).items():
            self.write(os.path.join("work", name + ".logs", file), text)

    def run_helper(self):
        result = self.run_process([sys.executable, "-I", HELPER, self.work])
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.splitlines()

    def test_failed_tests_get_their_messages_and_last_thirty_steps_and_the_summary_is_last(self):
        steps = "".join(step(f"{n // 60:02d}:{n % 60:02d}", "-[VaultSharingTests testCreateRenameShareAndInvite]",
                             f"step {n}") for n in range(40))  # fmt: skip
        other = step("59:00", "-[DeviceRevocationTests testPasswordChangedElsewhereThenRevokeThatDevice]", "launch")
        self.bundle(
            "iOS",
            summary(passed=5, failed=1, failures=[(SHARING, "Test exceeded execution time allowance of 10 minutes")]),
            {"xcodebuild.log": "Test Suite 'All tests' started\n" + steps + other + "** TEST FAILED **\n"},
        )
        lines = self.run_helper()
        self.assertEqual(lines[-1], f"UI-test summary: 5 passed, 1 failed: {SHARING}")
        self.assertIn(f"--- iOS: {SHARING} failed", lines)
        self.assertIn("failure: Test exceeded execution time allowance of 10 minutes", lines)
        shown = [line for line in lines if line.startswith("  STEP ")]
        self.assertEqual(len(shown), 30)
        self.assertTrue(shown[0].endswith("] step 10") and shown[-1].endswith("] step 39"), shown)
        self.assertNotIn("launch", "\n".join(shown), "another test's step was shown")

    def test_a_line_in_both_logs_is_shown_once_in_time_order(self):
        test = "-[ImportExportTests testBackUpAndRestore]"
        late, early = step("05:00", test, "restore"), step("01:00", test, "export")
        identifier = "ImportExportTests/testBackUpAndRestore()"
        self.bundle(
            "iOS",
            summary(passed=1, failed=1, failures=[(identifier, "first"), (identifier, "second\nline two")]),
            {"xcodebuild.log": late + early, "runner-1.txt": "noise " + early + late},
        )
        lines = self.run_helper()
        shown = [line for line in lines if line.startswith("  STEP ")]
        self.assertEqual([line.split("] ")[-1] for line in shown], ["export", "restore"])
        self.assertEqual([line for line in lines if line.startswith("failure:")],
                         ["failure: first", "failure: second", "failure: line two"])  # fmt: skip
        self.assertEqual(lines.count(f"--- iOS: {identifier} failed"), 1, "one heading per test")

    def test_the_same_method_name_in_another_class_is_not_this_tests(self):
        self.bundle(
            "macOS",
            summary(failed=1, failures=[("QuarantineTests/testShare()", "boom")]),
            {"xcodebuild.log": step("00:00", "-[VaultSharingTests testShare]", "not mine")
             + step("00:01", "-[QuarantineTests testShare]", "mine")},
        )  # fmt: skip
        shown = [line for line in self.run_helper() if line.startswith("  STEP ")]
        self.assertEqual([line.split("] ")[-1] for line in shown], ["mine"])

    def test_a_test_without_steps_says_so(self):
        self.bundle("iOS", summary(failed=1, failures=[("SyncConflictTests/testRename()", "no")]), {})
        lines = self.run_helper()
        self.assertIn("no STEP lines for this test (it prints none, or it stopped before its first)", lines)
        self.assertEqual(lines[-1], "UI-test summary: 0 passed, 1 failed: SyncConflictTests/testRename()")

    def test_counts_and_names_add_up_across_bundles(self):
        self.bundle("iOS", summary(passed=3, failed=1, failures=[("ATests/testA()", "x")]))
        self.bundle("macOS", summary(passed=4))
        self.assertEqual(self.run_helper()[-1], "UI-test summary: 7 passed, 1 failed: iOS: ATests/testA()")

    def test_a_passing_run_still_ends_in_the_summary(self):
        self.bundle("macOS", summary(passed=8))
        self.assertEqual(self.run_helper()[-1], "UI-test summary: 8 passed, 0 failed: none")

    def test_a_run_that_failed_outside_any_test_is_noted(self):
        self.bundle("iOS", summary(passed=2, result="Failed"))
        self.assertEqual(
            self.run_helper()[-1],
            "UI-test summary: 2 passed, 0 failed: none (a run failed outside any test (see the runner logs above))",
        )

    def test_missing_and_malformed_summaries_are_reported_not_trusted(self):
        self.bundle("iOS", logs={"xcodebuild.log": "STEP"})
        self.write(os.path.join("work", "macOS.summary.json"), "[1, 2")
        hostile = {"passedTests": "9", "failedTests": -3, "testFailures": [7, {"failureText": 1}]}
        self.write(os.path.join("work", "tvOS.summary.json"), json.dumps(hostile))
        lines = self.run_helper()
        self.assertTrue(lines[-1].startswith("UI-test summary: 0 passed, 0 failed: tvOS: a test"), lines[-1])
        self.assertIn("no readable summary for iOS, macOS", lines[-1])

    def test_an_empty_work_directory(self):
        self.assertEqual(self.run_helper()[-1], "UI-test summary: 0 passed, 0 failed: none (no result bundle was read)")

    def test_links_are_not_followed_and_long_lines_are_cut(self):
        outside = self.write("outside.log", step("00:00", "-[ATests testA]", "from outside"))
        self.bundle("iOS", summary(failed=1, failures=[("ATests/testA()", "y" * 2000)]),
                    {"xcodebuild.log": step("00:01", "-[ATests testA]", "z" * 2000)})  # fmt: skip
        os.symlink(outside, os.path.join(self.work, "iOS.logs", "linked.log"))
        os.symlink(os.path.dirname(outside), os.path.join(self.work, "iOS.logs", "linked"))
        lines = self.run_helper()
        self.assertNotIn("from outside", "\n".join(lines))
        self.assertTrue(all(len(line) < 700 for line in lines), max(len(line) for line in lines))


# `xcrun xcresulttool …` as app:diagnose calls it: the summary from $STUB_SUMMARY, the diagnostics from
# $STUB_DIAGNOSTICS, and an export of attachments with nothing in it.
FAKE_XCRUN = r'''#!/usr/bin/env python3
import os, shutil, sys
arguments = sys.argv[1:]
output = arguments[arguments.index("--output-path") + 1] if "--output-path" in arguments else None
if arguments[:4] == ["xcresulttool", "get", "test-results", "summary"]:
    with open(os.environ["STUB_SUMMARY"]) as handle:
        sys.stdout.write(handle.read())
elif arguments[:3] == ["xcresulttool", "export", "diagnostics"]:
    shutil.copytree(os.environ["STUB_DIAGNOSTICS"], output, dirs_exist_ok=True)
elif arguments[:3] == ["xcresulttool", "export", "attachments"]:
    os.makedirs(output, exist_ok=True)
    with open(os.path.join(output, "manifest.json"), "w") as handle:
        handle.write("[]")
else:
    sys.exit("unexpected: " + " ".join(arguments))
'''


class DiagnoseTaskTests(support.ScriptTestCase):
    def test_the_last_lines_are_the_steps_of_the_failed_test_and_the_summary(self):
        self.install("xcrun", FAKE_XCRUN)
        os.makedirs(self.path("TestResults", "iOS.xcresult"))
        test = "-[ScreenshotTourTests testTourOfEveryScreen]"
        identifier = "ScreenshotTourTests/testTourOfEveryScreen()"
        self.write("TestResults/iOS.log", step("00:00", test, "launch") + "lots of build output\n")
        self.write("summary.json", json.dumps(summary(failed=1, failures=[(identifier, "timed out")])))
        runner = os.path.join("diagnostics", "WatchwordUITests-Runner", "StandardOutputAndStandardError-1.txt")
        self.write(runner, step("03:00", test, "tourVaultsAndSharing"))
        result = self.run_process(
            ["bash", DIAGNOSE], usage_results="TestResults", STUB_SUMMARY=self.path("summary.json"),
            STUB_DIAGNOSTICS=self.path("diagnostics"),
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[-1], f"UI-test summary: 0 passed, 1 failed: {identifier}")
        tail = lines[lines.index(f"--- iOS: {identifier} failed") :]
        self.assertEqual([line.split("] ")[-1] for line in tail if line.startswith("  STEP ")],
                         ["launch", "tourVaultsAndSharing"])  # fmt: skip

    def test_the_session_log_before_a_query_timeout_is_shown(self):
        """A stalled query is reported minutes after it began, and the session log runs on for thousands of lines
        after: what XCUITest saw while it waited must be printed from where it is, not from the file's end."""
        self.install("xcrun", FAKE_XCRUN)
        os.makedirs(self.path("TestResults", "iOS.xcresult"))
        self.write("summary.json", json.dumps(summary(failed=1, failures=[("ATests/testA()", "timed out")])))
        lines = [f"line {number}" for number in range(1, 1001)]
        lines[399] = "10:54:36 Failed to get matching snapshots: Timed out while evaluating UI query."
        self.write(os.path.join("diagnostics", "Runner", "Session-WatchwordUITests-1.log"), "\n".join(lines) + "\n")
        result = self.run_process(
            ["bash", DIAGNOSE], usage_results="TestResults", STUB_SUMMARY=self.path("summary.json"),
            STUB_DIAGNOSTICS=self.path("diagnostics"),
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stderr)
        shown = result.stdout.splitlines()
        heading = "::group::iOS: Runner/Session-WatchwordUITests-1.log, lines 250 to 400, before a UI query timed out"
        start = shown.index(heading)
        self.assertEqual(shown[start + 1], "line 250")
        self.assertEqual(shown[start + 151], lines[399])
        self.assertEqual(shown[start + 152], "::endgroup::")
        self.assertTrue(shown[-1].startswith("UI-test summary: 0 passed, 1 failed"))

    def test_a_lost_simulator_runtime_is_named_as_infrastructure(self):
        """ios-sim-runtime-vanishes: CoreSimulator lost the runtime under a booted device, and every test after it
        failed. The job log must say so before the summary, from xcodebuild's output (<platform>.log, chosen by name)
        and never from the host record or its heartbeat, whatever they hold (round 4 read iOS.heartbeat.log)."""
        self.install("xcrun", FAKE_XCRUN)
        os.makedirs(self.path("TestResults", "iOS.xcresult"))
        self.write("summary.json", json.dumps(summary(failed=1, failures=[("ATests/testA()", "crashed")])))
        self.write("TestResults/iOS.log", "Testing failed:\n\tThe simulator runtime is not available.\n")
        self.write("TestResults/iOS.host.log", "never finished bootstrapping Invalid device state\n")
        self.write("TestResults/iOS.heartbeat.log", "never finished bootstrapping Invalid device state\n")
        self.write("TestResults/iOS.other.log", "never finished bootstrapping Invalid device state\n")
        os.makedirs(self.path("diagnostics"))
        result = self.run_process(
            ["bash", DIAGNOSE], usage_results="TestResults", STUB_SUMMARY=self.path("summary.json"),
            STUB_DIAGNOSTICS=self.path("diagnostics"),
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        named = [line for line in lines if line.startswith("::error title=Simulator infrastructure::")]
        self.assertEqual(len(named), 1, named)
        self.assertIn("iOS: the simulator's runtime or device was lost", named[0])
        self.assertFalse(any("runner died" in line for line in lines), lines)
        # The run recorded the host (iOS.host.log is there), so the annotation that ends it points at the record.
        self.assertTrue(named[0].endswith(", and no test result followed (the host record above shows the host's"
                                          " state then)"), named[0])  # fmt: skip
        self.assertLess(lines.index(named[0]), len(lines) - 1)
        self.assertTrue(lines[-1].startswith("UI-test summary: 0 passed, 1 failed"))

    RUNNER_DIED = ("::error title=UI-test runner died loading::iOS: the UI-test runner died before it finished loading"
                   " (xcodebuild: \"never finished bootstrapping\"; its crash report, printed above where the result"
                   " bundle holds one, says where it was)")  # fmt: skip

    def test_a_runner_that_never_bootstrapped_is_named_without_a_bundle(self):
        """ios-runner-bootstrap-stall: the runner died loading, and xcodebuild may leave no bundle at all. No host
        record was taken (ci.yml's legs take none), so none is pointed at."""
        self.write("TestResults/iOS.log", "Test runner operation never finished bootstrapping.\n")
        result = self.run_process(["bash", DIAGNOSE], usage_results="TestResults")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertIn(self.RUNNER_DIED + ", and no test result followed", lines)
        self.assertTrue(lines[-1].startswith("UI-test summary: 0 passed, 0 failed: none"))

    def test_the_runner_xctest_aborted_at_bootstrap_is_named_with_no_retry(self):
        """PR #26's run 48313095526, attempt 4 (job 148575247598), as xcodebuild printed it: XCTest aborted its own
        runner in `handleStalledWait` while it waited for accessibility to load, before any test, and xcodebuild did
        not restart it, so the retry never applied. Named for what xcodebuild said, not as the simulator's or the
        test's, and the record of a run that took one is pointed at."""
        self.write("TestResults/iOS.host.log", "")
        log = ("2026-12-09 19:11:58.805900+0000 WatchwordUITests-Runner[6434:26128] [Default] Running tests...\n"
               "2026-12-09 19:15:26.668 xcodebuild[4562:18952] [MT] IDETestOperationsObserverDebug: 242.363 elapsed"
               " -- Testing started completed.\n"
               "\n"
               "Test session results, code coverage, and logs:\n"
               "\t/Users/runner/work/watchword/watchword/TestResults/iOS.xcresult\n"
               "\n"
               "Testing failed:\n"
               "\tWatchwordUITests-Runner (6434) encountered an error (Early unexpected exit, operation never finished"
               " bootstrapping - no restart will be attempted. (Underlying Error: The test runner crashed while"
               " preparing to run tests: WatchwordUITests-Runner at -[XCTWaiter(StallHandling) handleStalledWait:]))\n"
               "\n"
               "** TEST EXECUTE FAILED **\n")  # fmt: skip
        self.assertEqual(self.infrastructure(log), [
            self.RUNNER_DIED + ", and no test result followed: xcodebuild did not restart it (\"no restart will be"
            " attempted\"), so no retry ran (the host record above shows the host's state then)"])  # fmt: skip

    def infrastructure(self, log):
        self.write("TestResults/iOS.log", log)
        result = self.run_process(["bash", DIAGNOSE], usage_results="TestResults")
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line for line in result.stdout.splitlines()
                if "title=Simulator infrastructure" in line or "title=UI-test runner" in line]  # fmt: skip

    def test_a_loss_the_test_recovered_from_is_a_notice_not_the_failure(self):
        """The job failed for testB, but testA had met a lost device and passed on its retry: an error naming the
        simulator would send the reader away from testB."""
        log = ("Test case 'ATests.testA()' started\n"
               "Invalid device state\n"
               "Test case 'ATests.testA()' failed on 'iPhone' (30.0 seconds)\n"
               "Test case 'ATests.testA()' passed on 'iPhone' (12.0 seconds)\n"
               "Test case 'ATests.testB()' failed on 'iPhone' (3.0 seconds)\n")  # fmt: skip
        self.assertEqual(self.infrastructure(log), [
            "::notice title=Simulator infrastructure::iOS: the simulator's runtime or device was lost under the run"
            " (CoreSimulator, outside this repository), during ATests.testA, which passed later: it does not explain"
            " this job's failure"])  # fmt: skip

    def test_a_loss_in_the_failing_test_is_the_error(self):
        log = ("Test Case '-[WatchwordUITests.ATests testA]' started.\n"
               "Test runner operation never finished bootstrapping.\n"
               "Test Case '-[WatchwordUITests.ATests testA]' failed (600.0 seconds).\n"
               "Test Case '-[WatchwordUITests.ATests testA]' failed (600.0 seconds).\n")  # fmt: skip
        self.assertEqual(self.infrastructure(log), [self.RUNNER_DIED + ", during ATests.testA, which failed without"
                                                    " running to its end"])  # fmt: skip

    RUNTIME = ("title=Simulator infrastructure::iOS: the simulator's runtime or device was lost under the run"
               " (CoreSimulator, outside this repository)")  # fmt: skip

    def test_a_loss_in_a_case_the_runner_restarted_out_of_is_that_case_s(self):
        """Review r3 of this branch, its log as given: testA held the signature and ended with no result when
        xcodebuild restarted the runner; testB, the next test with a result, passed. 542f918 gave the signature to
        testB, as a notice that it "does not explain this job's failure", and so sent the reader away from testA, the
        job's failure. It is testA's, an error, and testB is not named."""
        log = ("Test Case '-[WatchwordUITests.VaultSharingTests testA]' started.\n"
               "Testing failed: Invalid device state\n"
               "Restarting after unexpected exit, crash, or test timeout in VaultSharingTests.testA(); summary will"
               " include totals from previous launches.\n"
               "Test Case '-[WatchwordUITests.VaultSharingTests testB]' started.\n"
               "Test Case '-[WatchwordUITests.VaultSharingTests testB]' passed (12.000 seconds).\n")  # fmt: skip
        self.assertEqual(self.infrastructure(log), [
            f"::error {self.RUNTIME}, during VaultSharingTests.testA, which ended with no result: that failure is the"
            " simulator's, not the test's"])  # fmt: skip
        # The restart line closed testA: the same signature after it, while xcodebuild relaunched the runner, was
        # during no test, and testA's own failure (no result) is there to explain the job's.
        moved = log.splitlines(keepends=True)
        moved[1], moved[2] = moved[2], moved[1]
        self.assertEqual(self.infrastructure("".join(moved)), [
            f"::notice {self.RUNTIME}, outside any test case: no test was running, so it explains no test's"
            " failure"])  # fmt: skip

    def test_a_loss_in_a_case_the_next_case_s_start_ended_is_that_case_s(self):
        """A case can end with neither a result nor a restart line: the next `started` line is the first sign."""
        log = ("Test case 'VaultSharingTests.testA()' started\n"
               "Unable to locate launchd_sim\n"
               "Test case 'VaultSharingTests.testB()' started\n"
               "Test case 'VaultSharingTests.testB()' passed on 'iPhone' (12.0 seconds)\n")  # fmt: skip
        self.assertEqual(self.infrastructure(log), [
            f"::error {self.RUNTIME}, during VaultSharingTests.testA, which ended with no result: that failure is the"
            " simulator's, not the test's"])  # fmt: skip
        # And testB's start opened testB: the same signature after it is testB's, which passed.
        moved = log.splitlines(keepends=True)
        moved[1], moved[2] = moved[2], moved[1]
        self.assertEqual(self.infrastructure("".join(moved)), [
            f"::notice {self.RUNTIME}, during VaultSharingTests.testB, which passed: it does not explain this job's"
            " failure"])  # fmt: skip

    def test_a_loss_in_the_case_the_output_ends_in_ends_the_run(self):
        """A runner that died with no restart leaves its case open at the end: it ended the run, so the record a run
        took is pointed at."""
        self.write("TestResults/iOS.host.log", "")
        log = ("Test Case '-[WatchwordUITests.ATests testA]' started.\n"
               "Test Case '-[WatchwordUITests.ATests testA]' passed (1.000 seconds).\n"
               "Test Case '-[WatchwordUITests.ATests testB]' started.\n"
               "(ipc/mig) server died\n")  # fmt: skip
        self.assertEqual(self.infrastructure(log), [
            f"::error {self.RUNTIME}, during ATests.testB, which ended with no result: that failure is the"
            " simulator's, not the test's (the host record above shows the host's state then)"])  # fmt: skip

    def test_a_runner_that_died_between_cases_is_no_later_case_s(self):
        """The runner died before its first case and xcodebuild restarted it; a later test failed for itself. The old
        rule gave the signature to the next test with a result; no test was running, and another failed."""
        log = ("Early unexpected exit, operation never finished bootstrapping - restart will be attempted\n"
               "Test Case '-[WatchwordUITests.ATests testA]' started.\n"
               "Test Case '-[WatchwordUITests.ATests testA]' passed (1.000 seconds).\n"
               "Test Case '-[WatchwordUITests.ATests testB]' started.\n"
               "Test Case '-[WatchwordUITests.ATests testB]' failed (1.000 seconds).\n")  # fmt: skip
        (line,) = self.infrastructure(log)
        self.assertTrue(line.startswith("::notice title=UI-test runner died loading::"), line)
        self.assertTrue(line.endswith(", outside any test case: no test was running, so it explains no test's"
                                      " failure"), line)  # fmt: skip
        # With no test failing, nothing else in the output explains the job's failure: an error.
        (line,) = self.infrastructure(log.replace("testB]' failed", "testB]' passed"))
        self.assertTrue(line.startswith("::error title=UI-test runner died loading::"), line)
        self.assertTrue(line.endswith(", outside any test case, and no test in this output failed: nothing else here"
                                      " explains this job's failure"), line)  # fmt: skip

    def test_a_name_that_is_not_an_identifier_is_not_repeated(self):
        log = ("Test case 'ATests.test::error::x()' started\nInvalid device state\n"
               "Test case 'ATests.test::error::x()' failed on 'iPhone' (1.0 seconds)\n")  # fmt: skip
        (line,) = self.infrastructure(log)
        self.assertIn("during a test, which failed", line)
        self.assertNotIn("::error::x", line)

    def test_an_ordinary_failure_names_no_infrastructure(self):
        self.write("TestResults/iOS.log", "Testing failed:\n\tATests.testA() failed\n")
        result = self.run_process(["bash", DIAGNOSE], usage_results="TestResults")
        self.assertNotIn("Simulator infrastructure", result.stdout)
        self.assertNotIn("UI-test runner died", result.stdout)

    def test_no_bundles_still_ends_in_the_summary(self):
        os.makedirs(self.path("TestResults"))
        result = self.run_process(["bash", DIAGNOSE], usage_results="TestResults")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.splitlines()[-1].startswith("UI-test summary: 0 passed, 0 failed: none"))


if __name__ == "__main__":
    unittest.main()
