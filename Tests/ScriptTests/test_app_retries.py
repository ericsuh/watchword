"""app:test's retry of a failed test, and the report of every test that passed only on it (mise-tasks/app/test,
mise-tasks/app/flaky-tests.py), with `--no-retry` and `--repeat`, and their way through `ci:gate` and mac-run.yml.

The policy (CLAUDE.md, "Flaky tests are bugs"): a retry is a safety net, so a test that needed it must be impossible to
miss, and its pass counts only for a test the known-flakes list names with its root-cause branch, for 14 days. The
report reads the result bundle's tree and xcodebuild's output together, fails where they disagree, and fails where
either cannot be read or is in a form it does not know. These tests run the task as it is, with a stand-in `xcodebuild`
that prints a run's output and a stand-in `xcrun` whose `xcresulttool get test-results tests` answers with a fixture of
the test tree. The fixtures hold the three cases that matter: a test that failed and then passed (flaky), one that
failed twice (a failure, not a flake) and one that passed at once. What Xcode 27 really prints and writes is only
checked by a run on a Mac (mac-run.yml)."""

import datetime
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
from test_app_tasks import AppTaskTestCase  # noqa: E402

FLAKY_HELPER = os.path.join(support.ROOT, "mise-tasks", "app", "flaky-tests.py")
GATE = os.path.join(support.ROOT, "mise-tasks", "ci", "gate")
MAC_RUN = os.path.join(support.ROOT, ".github", "workflows", "mac-run.yml")
UNLOCK = "WatchwordMacUITests/OnboardingTests/testUnlock()"
# When this module was loaded: the script reads the clock itself, later, perhaps the next day (test_package_retries.py).
TODAY = datetime.datetime.now(datetime.timezone.utc).date()
# The list the tests run with: the fixtures' flaky tests, with made-up root-cause branches, added today.
KNOWN = (f"{UNLOCK} claude/flake-unlock added={TODAY}\n"
         f"WatchwordUITests/OnboardingTests/testUnlock() claude/flake-unlock added={TODAY}\n"
         f"WatchwordUITests/VaultSharingTests/testCreateAndInvite() claude/flake-ios-sim-host-stall added={TODAY}\n"
         f"WatchwordUITests/VaultSharingTests/testJoin() claude/flake-ios-sim-host-stall added={TODAY}\n")

# `xcrun xcresulttool get test-results tests --path <bundle> --compact`: prints $STUB_TESTS_JSON's file, or fails when
# it is unset, as an xcresulttool that cannot read the bundle does. `simctl spawn` exits $STUB_SPAWN_STATUS (0 unless
# set); anything else (simctl) succeeds. Every call is appended to $STUB_XCRUN_LOG.
FAKE_XCRUN = r'''#!/usr/bin/env python3
import json, os, sys
arguments = sys.argv[1:]
with open(os.environ["STUB_XCRUN_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(arguments) + "\n")
if arguments[:2] == ["simctl", "spawn"]:
    sys.exit(int(os.environ.get("STUB_SPAWN_STATUS", "0")))
if arguments == ["xcresulttool", "version"]:
    print("xcresulttool version 24051, format version 3.53 (current)")
    sys.exit(0)
if arguments[:3] == ["xcresulttool", "get", "test-results"]:
    assert arguments[3] == "tests" and "--path" in arguments and "--compact" in arguments, arguments
    if not os.environ.get("STUB_TESTS_JSON"):
        sys.stderr.write("Error: this bundle cannot be read\n")
        sys.exit(1)
    with open(os.environ["STUB_TESTS_JSON"], encoding="utf-8") as handle:
        sys.stdout.write(handle.read())
'''


def case(name, *runs, kind="Repetition"):
    """A test case node whose runs had these results, in order."""
    node = {"nodeType": "Test Case", "name": name, "nodeIdentifier": f"OnboardingTests/{name}",
            "result": "Failed" if runs and runs[-1] == "Failed" else "Passed"}
    if runs:
        node["children"] = [
            {"nodeType": kind, "name": f"Run {number}", "result": result,
             "children": [{"nodeType": "Failure Message", "name": "XCTAssertTrue failed"}] if result == "Failed"
             else []}
            for number, result in enumerate(runs, 1)
        ]
    return node


def tree(*cases, bundle="WatchwordMacUITests"):
    """What `xcresulttool get test-results tests` prints, in the shape Xcode 16's schema gives it."""
    return {
        "devices": [{"deviceName": "My Mac", "platform": "macOS"}],
        "testPlanConfigurations": [{"configurationId": "1", "configurationName": "Configuration 1"}],
        "testNodes": [{"nodeType": "Test Plan", "name": "Watchword-macOS", "result": "Failed", "children": [
            {"nodeType": "UI test bundle", "name": bundle, "result": "Failed", "children": [
                {"nodeType": "Test Suite", "name": "OnboardingTests", "nodeIdentifier": "OnboardingTests",
                 "result": "Failed", "children": list(cases)}]}]}],
    }


# The fixture: testUnlock failed, then passed on its retry; testWrongPassword failed both times; testCreate passed.
# LEGACY_LOG and CURRENT_LOG say the same of the same tests.
THREE = tree(case("testUnlock()", "Failed", "Passed"), case("testWrongPassword()", "Failed", "Failed"),
             case("testCreate()"))

LEGACY_LOG = """Test Suite 'OnboardingTests' started at 2026-12-08 10:00:00.000.
Test Case '-[WatchwordMacUITests.OnboardingTests testCreate]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testCreate]' passed (1.204 seconds).
Test Case '-[WatchwordMacUITests.OnboardingTests testUnlock]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testUnlock]' failed (3.101 seconds).
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' failed (1.010 seconds).
Test Case '-[WatchwordMacUITests.OnboardingTests testUnlock]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testUnlock]' passed (2.990 seconds).
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' failed (1.002 seconds).

Failing tests:
\tOnboardingTests.testWrongPassword()
"""

# What xcodebuild says of a run in which testWrongPassword failed twice and testCreate passed: nothing retried.
CONSISTENT_LOG = """Test Case '-[WatchwordMacUITests.OnboardingTests testCreate]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testCreate]' passed (1.204 seconds).
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' failed (1.010 seconds).
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' started.
Test Case '-[WatchwordMacUITests.OnboardingTests testWrongPassword]' failed (1.002 seconds).
"""

# A test's result and no retry: an output the report can read that says nothing of the tests a tree fixture holds.
PASSING_LOG = "Test Case '-[WatchwordMacUITests.OnboardingTests testCreate]' passed (1.204 seconds).\n"

CURRENT_LOG = """Test case 'OnboardingTests.testCreate()' passed on 'My Mac - Watchword (4242)' (1.2 seconds)
Test case 'OnboardingTests.testUnlock()' failed on 'My Mac - Watchword (4242)' (3.1 seconds)
Test case 'OnboardingTests.testWrongPassword()' failed on 'My Mac - Watchword (4242)' (1.0 seconds)
Test case 'OnboardingTests.testUnlock()' passed on 'My Mac - Watchword (4242)' (3.0 seconds)
Test case 'OnboardingTests.testWrongPassword()' failed on 'My Mac - Watchword (4242)' (1.0 seconds)
"""

# Xcode 27's output for a test that hung (mac-run 47997475827, trimmed): no result line for the hung test, the runner
# restarted, and the retry passed. Then a test that crashed, with no allowance line at all, and passed on its retry.
HUNG_LOG = """Test Case '-[WatchwordUITests.VaultSharingTests testCreateAndInvite]' started (Iteration 1 of 2).
    t =   598.75s Checking existence of `"invite.confirmCode" Any`
Test Case '-[WatchwordUITests.VaultSharingTests testCreateAndInvite]' exceeded execution time allowance of 10 minutes. \
The test may have hung; check Xcode's test report for additional diagnostics.
Restarting after unexpected exit, crash, or test timeout; summary will include totals from previous launches.
Test Suite 'Selected tests' started at 2026-12-08 06:23:38.367.
Test Case '-[WatchwordUITests.VaultSharingTests testCreateAndInvite]' started (Iteration 2 of 2).
Test Case '-[WatchwordUITests.VaultSharingTests testCreateAndInvite]' passed (294.937 seconds).
Test Case '-[WatchwordUITests.VaultSharingTests testJoin]' started (Iteration 1 of 2).
Restarting after unexpected exit, crash, or test timeout; summary will include totals from previous launches.
Test Case '-[WatchwordUITests.VaultSharingTests testJoin]' started (Iteration 2 of 2).
Test Case '-[WatchwordUITests.VaultSharingTests testJoin]' passed (200.359 seconds).
Test Case '-[WatchwordUITests.VaultSharingTests testScan]' started (Iteration 1 of 2).
Test Case '-[WatchwordUITests.VaultSharingTests testScan]' passed (172.730 seconds).
\t Executed 3 tests, with 0 failures (0 unexpected) in 667.0 (667.1) seconds
** TEST SUCCEEDED **
"""

# What xcodebuild prints when the macOS scheme does not compile (trimmed): no test ran, and the bundle holds no tests.
COMPILE_ERROR_LOG = """CompileSwift normal arm64 /Users/runner/work/watchword/Apps/Mac/WatchwordMacApp.swift
/Users/runner/work/watchword/Apps/Mac/WatchwordMacApp.swift:12:9: error: cannot find 'vaultModel' in scope
The following build commands failed:
\tCompileSwift normal arm64 /Users/runner/work/watchword/Apps/Mac/WatchwordMacApp.swift (in target 'Watchword')
Testing failed:
\tCannot find 'vaultModel' in scope
** TEST FAILED **
"""

# What xcodebuild prints when the iOS test runner dies before its first test (trimmed): no test ran.
BOOTSTRAP_LOG = """Testing started
Testing failed:
\tWatchwordUITests-Runner (4242) encountered an error (Early unexpected exit, operation never finished \
bootstrapping - no restart will be attempted. (Underlying Error: Test runner exited before starting test execution.))
** TEST EXECUTE FAILED **
"""

# What the report says, once and as a plain line, of a run that failed and in which neither source names a test.
NO_TEST_RAN = "no test ran, as far as either source shows: xcodebuild exited 65"


class AppTestRetryTests(AppTaskTestCase):
    def setUp(self):
        super().setUp()
        self.install("xcrun", FAKE_XCRUN)
        self.write("xcrun.log", "")
        self.write("summary.md", "")
        self.write("output.txt", LEGACY_LOG)
        self.write("known-flakes.txt", KNOWN)

    def run_tests(self, tests=THREE, platform="macos", **environment):
        if tests is not None:
            environment["STUB_TESTS_JSON"] = self.write("tests.json", json.dumps(tests))
        environment.setdefault("usage_results", "TestResults")
        environment.setdefault("usage_known_flakes", self.path("known-flakes.txt"))
        environment.setdefault("STUB_XCRUN_LOG", self.path("xcrun.log"))
        environment = {key: value for key, value in environment.items() if value is not None}
        return self.task("test", usage_platform=platform, STUB_OUTPUT=self.path("output.txt"),
                         GITHUB_STEP_SUMMARY=self.path("summary.md"), **environment)

    def xcodebuild_test_calls(self):
        return [call for call in self.calls() if call[0] in ("test", "test-without-building")]

    def flaky_file(self):
        return self.read("TestResults", "flaky-tests.txt")

    def test_a_failed_test_is_retried_once(self):
        result = self.run_tests()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # flaky-tests.py loads known_flakes.py by path: -B, or the report writes __pycache__ beside the scripts
        # (PYTHONDONTWRITEBYTECODE is ignored under -I; merge-gate review of PR #26, round 3).
        self.assertNoBytecode(self.path("mise-tasks"))
        (call,) = self.xcodebuild_test_calls()
        self.assertIn("-retry-tests-on-failure", call)
        self.assertEqual(call[call.index("-test-iterations") + 1], "2")
        self.assertNotIn("-run-tests-until-failure", call)

    def test_a_test_that_passed_only_on_its_retry_is_reported_three_ways(self):
        result = self.run_tests()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"::warning title=Flaky test::macOS: {UNLOCK} passed only on retry (a known flake; root cause: "
                      "claude/flake-unlock)", result.stdout)
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n")
        summary = self.read("summary.md")
        self.assertIn("### Flaky tests (passed only on retry): macOS", summary)
        self.assertIn(f"- `{UNLOCK}` (passed only on retry): known flake, root cause `claude/flake-unlock`", summary)
        self.assertIn("read from the result bundle and xcodebuild's output", result.stdout)

    def test_a_retried_pass_of_a_test_not_on_the_list_fails_the_run_and_says_what_to_do(self):
        """A new flake blocks the pull request that met it, reported all the same (merge-gate review of PR #26)."""
        self.write("known-flakes.txt", "# nothing listed\n")
        result = self.run_tests()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"::error title=Flaky test::macOS: {UNLOCK} passed only on retry, which does not count: it is "
                      f"not in {self.path('known-flakes.txt')}. Fix it at its root cause, or add it there with the "
                      "branch or issue that fixes it", result.stdout)
        self.assertIn("::error::App tests failed: macOS", result.stdout)
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n")
        self.assertIn(f"- `{UNLOCK}` (passed only on retry): **not listed: fails the run**", self.read("summary.md"))

    def test_the_checked_in_list_is_the_default(self):
        result = self.run_tests(usage_known_flakes=None)
        self.assertEqual(result.returncode, 1, "testUnlock is not in mise-tasks/test/known-flakes.txt")
        # The path the task was run by, not resolved: the default is beside the task, which reads it from there.
        self.assertIn("it is not in " + self.path("mise-tasks", "test", "known-flakes.txt"), result.stdout)

    def test_a_bundle_that_misses_a_retry_the_output_shows_fails_closed(self):
        """The review's false negative: a tree that parses but does not show the retry. The output's evidence is
        reported, and the disagreement fails the run."""
        result = self.run_tests(tests=tree(case("testUnlock()"), case("testWrongPassword()", "Failed", "Failed"),
                                           case("testCreate()")))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("xcodebuild's output shows WatchwordMacUITests/OnboardingTests/testUnlock() failing, then not "
                      "failing on its retry; the result bundle does not", result.stdout)
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n")

    def test_an_output_that_contradicts_the_bundle_fails_closed(self):
        self.write("output.txt", LEGACY_LOG.replace("testUnlock]' passed", "testUnlock]' failed"))
        result = self.run_tests()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"the result bundle shows {UNLOCK} failing, then not failing on its retry; xcodebuild's output "
                      "does not", result.stdout)

    def test_a_test_the_output_never_names_is_no_disagreement(self):
        """Swift Testing's lines name display names only, so the output is silent about such a test."""
        flaky = case("swiftTestingCase()", "Failed", "Passed")
        self.write("known-flakes.txt",
                   KNOWN + f"WatchwordMacUITests/OnboardingTests/swiftTestingCase() #9 added={TODAY}\n")
        result = self.run_tests(tests=tree(*THREE["testNodes"][0]["children"][0]["children"][0]["children"], flaky))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("swiftTestingCase() passed only on retry (a known flake", result.stdout)

    def test_a_test_that_failed_twice_or_passed_at_once_is_not_called_flaky(self):
        result = self.run_tests()
        for name in ("testWrongPassword", "testCreate"):
            self.assertNotIn(name, self.flaky_file())
            self.assertNotIn(name, self.read("summary.md"))
            self.assertNotIn(f"{name}() passed only on retry", result.stdout)

    def test_a_failed_run_still_reports_the_test_its_retry_saved(self):
        """testWrongPassword failed both times, so xcodebuild fails the run; testUnlock is reported all the same."""
        result = self.run_tests(STUB_EXIT="65")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::App tests failed: macOS", result.stdout)
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n")

    def test_a_run_that_ran_no_test_fails_on_xcodebuild_s_status_without_flaky_test_annotations(self):
        """Merge-gate review of PR #26, round 7: a compile error in the macOS leg, and an iOS runner that died while
        bootstrapping, each got two `Flaky test` errors ("could not tell which tests passed only on retry"), calling
        a build or bootstrap failure a flaky-test problem. Where xcodebuild failed and neither source names a test,
        the report says so in one plain line; the leg fails on xcodebuild's status, as before."""
        no_tests = {"absent": None, "empty": {"testNodes": []},
                    "a plan with no test": {"testNodes": [{"nodeType": "Test Plan", "name": "Watchword-macOS",
                                                           "children": [{"nodeType": "UI test bundle",
                                                                         "name": "WatchwordMacUITests"}]}]}}
        legs = (("macos", "macOS", COMPILE_ERROR_LOG, {"STUB_EXIT": "65"}),
                ("ios", "iOS", BOOTSTRAP_LOG, {"STUB_TEST_EXIT": "65", "usage_simulator": "0000-SIM"}))
        for (platform, name, log, failure), (tree_name, tests) in ((leg, t) for leg in legs for t in no_tests.items()):
            with self.subTest(platform=platform, tree=tree_name):
                self.write("output.txt", log)
                self.write("summary.md", "")
                result = self.run_tests(tests=tests, platform=platform, **failure)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"::error::App tests failed: {name}", result.stdout)
                self.assertNotIn("Flaky test", result.stdout)
                self.assertNotIn("could not tell", result.stdout)
                self.assertEqual(result.stdout.count(f"{name}: {NO_TEST_RAN} and neither"), 1, result.stdout)
                self.assertEqual(self.flaky_file(), "")
                self.assertEqual(self.read("summary.md"), "")

    def test_no_flaky_test_leaves_an_empty_list_and_no_warning(self):
        self.write("output.txt", CONSISTENT_LOG)
        result = self.run_tests(tests=tree(case("testCreate()"), case("testWrongPassword()", "Failed", "Failed")))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.flaky_file(), "")
        self.assertNotIn("::warning", result.stdout)
        self.assertEqual(self.read("summary.md"), "")
        self.assertIn("macOS: no test passed only on retry (read from the result bundle and xcodebuild's output)",
                      result.stdout)

    def test_a_switch_touched_twice_is_a_warning_although_the_run_passed(self):
        """`toggleOn` goes round issue #34; the fault must stay visible. The note is the Swift source's own."""
        with open(os.path.join(support.ROOT, "Apps/UITests/Shared/OnboardingAndUnlockTests.swift"),
                  encoding="utf-8") as handle:
            (note,) = re.findall(r'print\("(UI-test note: .*touched once more.*)"\)', handle.read())
        note = note.replace("\\(identifier)", "kit.confirmSaved")
        self.assertNotIn("\\(", note)
        self.write("output.txt", CONSISTENT_LOG + f"{note}\n{note}\n")
        result = self.run_tests(tests=tree(case("testCreate()"), case("testWrongPassword()", "Failed", "Failed")))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::warning title=Switch touched twice::macOS: 2 time(s)", result.stdout)
        self.assertEqual(self.flaky_file(), "")

    def test_an_earlier_run_s_list_does_not_survive(self):
        self.write(os.path.join("TestResults", "flaky-tests.txt"), "macOS: SomethingOld/testOld()\n")
        self.write("output.txt", CONSISTENT_LOG)
        self.run_tests(tests=tree(case("testCreate()")))
        self.assertEqual(self.flaky_file(), "")
        self.write(os.path.join("TestResults", "flaky-tests.txt"), "macOS: SomethingOld/testOld()\n")
        self.run_tests(usage_no_retry="true")
        self.assertFalse(os.path.exists(self.path("TestResults", "flaky-tests.txt")))

    def test_an_unreadable_bundle_fails_the_run_and_still_reports_what_the_output_shows(self):
        """Merge-gate review of PR #26, round 2: the output alone was trusted when xcresulttool failed. Now either
        source missing fails the run; what the other shows is still reported."""
        result = self.run_tests(tests=None)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error title=Flaky test::macOS: could not tell which tests passed only on retry: the result "
                      "bundle's test tree could not be read (xcresulttool failed: see macOS.tests.err;", result.stdout)
        self.assertIn(f"::error title=Flaky test::macOS: {UNLOCK} passed only on retry, by the one source that could "
                      "be read, which is not trusted alone", result.stdout)
        self.assertNotIn("::warning", result.stdout, "a listed flake does not count either")
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n")

    def test_the_output_reads_the_newer_form_of_the_lines_too(self):
        self.write("output.txt", CURRENT_LOG)
        result = self.run_tests()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n", "one test, named once")
        self.assertNotIn("testWrongPassword", self.flaky_file())

    def test_the_output_counts_a_hang_or_a_crash_as_a_failure(self):
        """Neither writes a result line: a passed retry after one is still a test that passed only on retry."""
        self.write("output.txt", HUNG_LOG)
        hung = tree(case("testCreateAndInvite()", "Failed", "Passed"), case("testJoin()", "Failed", "Passed"),
                    case("testScan()"), bundle="WatchwordUITests")
        for node in hung["testNodes"][0]["children"][0]["children"][0]["children"]:
            node["nodeIdentifier"] = "VaultSharingTests/" + node["name"]
        hung["testNodes"][0]["children"][0]["children"][0]["name"] = "VaultSharingTests"
        result = self.run_tests(tests=hung)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.flaky_file(), "macOS: WatchwordUITests/VaultSharingTests/testCreateAndInvite()\n"
                         "macOS: WatchwordUITests/VaultSharingTests/testJoin()\n")
        self.assertNotIn("testScan", self.flaky_file())

    def test_an_expired_entry_does_not_count(self):
        """Merge-gate review of PR #26, round 2: an entry never expired. Now it counts for 14 days."""
        old = (TODAY - datetime.timedelta(days=20)).isoformat()
        self.write("known-flakes.txt", f"{UNLOCK} claude/flake-unlock added={old}\n")
        result = self.run_tests()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertRegex(result.stdout, re.escape(f"::error title=Flaky test::macOS: {UNLOCK} passed only on retry, "
                                                  f"which does not count: {UNLOCK}: its known-flakes entry is ")
                         + r"\d+" + re.escape(f" days old (added {old}), past the 14-day limit"))
        self.assertIn(f"- `{UNLOCK}` (passed only on retry): **expired entry: fails the run**", self.read("summary.md"))

    def test_nothing_readable_fails_rather_than_passing_as_a_clean_bill(self):
        """No tree from the bundle, and an xcodebuild output with no test's result in it: nobody can say that no
        test needed its retry, so the run fails closed."""
        self.write("output.txt", "** TEST SUCCEEDED **\n")
        result = self.run_tests(tests=None)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error title=Flaky test::macOS: could not tell which tests passed only on retry",
                      result.stdout)
        self.assertNotIn("no test passed only on retry", result.stdout)

    def test_without_results_the_retries_are_still_read(self):
        result = self.task("test", usage_platform="macos", STUB_OUTPUT=self.path("output.txt"),
                           STUB_XCRUN_LOG=self.path("xcrun.log"), usage_known_flakes=self.path("known-flakes.txt"),
                           STUB_TESTS_JSON=self.write("t.json", json.dumps(THREE)))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"::warning title=Flaky test::macOS: {UNLOCK} passed only on retry", result.stdout)
        (call,) = self.xcodebuild_test_calls()
        bundle = call[call.index("-resultBundlePath") + 1]
        self.assertFalse(os.path.exists(os.path.dirname(bundle)), "the task's own directory is removed")
        self.assertFalse(os.path.exists(self.path("TestResults")))

    def test_no_retry_runs_once_and_reports_no_flaky_test(self):
        result = self.run_tests(usage_no_retry="true")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (call,) = self.xcodebuild_test_calls()
        self.assertNotIn("-retry-tests-on-failure", call)
        self.assertNotIn("-test-iterations", call)
        self.assertNotIn("Flaky test", result.stdout)
        self.assertNotIn("passed only on retry", result.stdout)
        self.assertFalse(os.path.exists(self.path("TestResults", "flaky-tests.txt")))

    def test_the_raw_test_tree_and_the_tool_s_version_are_kept_beside_the_list(self):
        """Unaltered, so flaky-tests.py can be checked against real Xcode output from the uploaded artifact; with a
        retry, with --no-retry and with --repeat alike."""
        raw = json.dumps(THREE, indent=1) + "\n"
        for options in ({}, {"usage_no_retry": "true"}, {"usage_repeat": "3"}):
            with self.subTest(options=options):
                self.write("tests.json", raw)
                result = self.task("test", usage_platform="macos", usage_results="TestResults",
                                   usage_known_flakes=self.path("known-flakes.txt"),
                                   STUB_OUTPUT=self.path("output.txt"), STUB_XCRUN_LOG=self.path("xcrun.log"),
                                   STUB_TESTS_JSON=self.path("tests.json"), GITHUB_STEP_SUMMARY=self.path("summary.md"),
                                   **options)  # fmt: skip
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.read("TestResults", "macOS.tests.json"), raw)
                self.assertEqual(self.read("TestResults", "xcresulttool-version.txt"),
                                 "xcresulttool version 24051, format version 3.53 (current)\n")
                self.assertFalse(os.path.exists(self.path("TestResults", "macOS.tests.err")))

    def test_a_tree_the_tool_could_not_print_leaves_its_error(self):
        self.run_tests(tests=None)
        self.assertFalse(os.path.exists(self.path("TestResults", "macOS.tests.json")))
        self.assertEqual(self.read("TestResults", "macOS.tests.err"), "Error: this bundle cannot be read\n")

    def test_repeat_runs_until_the_first_failure_without_a_retry(self):
        result = self.run_tests(usage_repeat="25")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (call,) = self.xcodebuild_test_calls()
        self.assertEqual(call[call.index("-test-iterations") + 1], "25")
        self.assertIn("-run-tests-until-failure", call)
        self.assertNotIn("-retry-tests-on-failure", call)
        self.assertNotIn("Flaky test", result.stdout)

    def test_a_failure_while_repeating_fails_the_task(self):
        result = self.run_tests(usage_repeat="3", STUB_EXIT="65")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_repeat_takes_two_to_a_hundred(self):
        for value in ("1", "0", "101", "1000", "99999999999999999999", "abc", "3x", "-5", " 4"):
            with self.subTest(value=value):
                result = self.run_tests(usage_repeat=value)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("::error::--repeat takes a whole number from 2 to 100", result.stdout)
                self.assertEqual(self.xcodebuild_test_calls(), [])

    def test_ios_retries_the_tests_it_runs_not_the_build(self):
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        build = [call for call in self.calls() if call[0] == "build-for-testing"]
        self.assertEqual(len(build), 1)
        self.assertNotIn("-retry-tests-on-failure", build[0])
        (call,) = self.xcodebuild_test_calls()
        self.assertEqual(call[0], "test-without-building")
        self.assertIn("-retry-tests-on-failure", call)
        self.assertIn(f"::warning title=Flaky test::iOS: {UNLOCK} passed only on retry", result.stdout)
        self.assertEqual(self.flaky_file(), f"iOS: {UNLOCK}\n")

    def spawned(self, key):
        return ["simctl", "spawn", "0000-SIM", "defaults", "write", "com.apple.Accessibility", key, "-bool", "true"]

    def test_ios_switches_accessibility_on_between_the_boot_and_the_runner_s_launch(self):
        # One log for both tools, so that it holds the order of their calls.
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM", STUB_XCRUN_LOG=self.path("stub.log"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        boot = calls.index(["simctl", "bootstatus", "0000-SIM", "-b"])
        self.assertEqual(calls[boot - 1][0], "build-for-testing")
        self.assertEqual(calls[boot + 1:boot + 3], [self.spawned("AccessibilityEnabled"),
                                                    self.spawned("ApplicationAccessibilityEnabled")])
        self.assertEqual(calls[boot + 3][0], "test-without-building")
        self.assertNotIn("Could not set", result.stdout)

    def test_a_simulator_that_refuses_the_setting_is_tested_all_the_same(self):
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM", STUB_SPAWN_STATUS="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.xcodebuild_test_calls()), 1)
        for key in ("AccessibilityEnabled", "ApplicationAccessibilityEnabled"):
            self.assertIn(f"::warning::Could not set {key} in the simulator", result.stdout)

    def test_macos_touches_no_simulator(self):
        self.run_tests()
        self.assertNotIn("simctl", self.read("xcrun.log"))


class FlakyHelperTests(support.ScriptTestCase):
    """flaky-tests.py alone: what it believes of a test tree, and what it lets reach a workflow command."""

    def helper(self, tests=None, log=PASSING_LOG, status=None, **environment):
        self.write("summary.md", "")
        log = self.path("absent.log") if log is None else self.write("run.log", log)  # None: no output at all
        arguments = ["--platform", "macOS", "--log", log, "--out", self.path("flaky.txt"),
                     "--known-flakes", self.write("known-flakes.txt", KNOWN)]
        if status is not None:
            arguments += ["--xcodebuild-status", str(status)]
        if tests is not None:
            arguments += ["--tests", self.write("tests.json", tests if isinstance(tests, str) else json.dumps(tests))]
        environment.setdefault("GITHUB_STEP_SUMMARY", self.path("summary.md"))
        return self.run_process([sys.executable, "-I", "-B", FLAKY_HELPER, *arguments], **environment)

    def flaky(self):
        return self.read("flaky.txt") if os.path.exists(self.path("flaky.txt")) else ""

    def test_the_order_of_the_runs_does_not_matter(self):
        self.helper(tree(case("testUnlock()", "Passed", "Failed")))
        self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n")

    def test_test_case_run_nodes_count_as_runs(self):
        self.helper(tree(case("testUnlock()", "Failed", "Passed", kind="Test Case Run")))
        self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n")

    def test_runs_under_arguments_or_a_device_are_found(self):
        node = case("testUnlock()")
        node["children"] = [{"nodeType": "Device", "name": "My Mac", "children": [
            {"nodeType": "Repetition", "name": "First Run", "result": "Failed"},
            {"nodeType": "Repetition", "name": "Retry 1", "result": "Passed"}]}]
        self.helper(tree(node))
        self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n")

    def test_either_source_unusable_fails_the_run(self):
        """Merge-gate review of PR #26, round 2: where one source could not be read the other was trusted alone, and
        a format change in an Xcode update made a retried pass silent and green. Every combination of a tree that is
        missing, not JSON, unknown or empty with an output that is missing, empty or names no result fails, and so
        does each with the other source fine; what a readable source shows is still reported."""
        unknown = tree(case("testUnlock()", "Failed", "Passed", kind="Attempt"))
        trees = {"missing": None, "not JSON": "{not json", "not a tree": "[1, 2, 3]", "an unknown node": unknown,
                 "no test case": {"testNodes": [{"nodeType": "Test Plan", "name": "p", "children": []}]},
                 "a test case of an unknown type": {"testNodes": [{"nodeType": "Test Plan", "children": [
                     {"nodeType": "Test Case of the Future", "name": "x"}]}]},
                 "readable": THREE}
        logs = {"missing": None, "empty": "", "no result line": "** TEST SUCCEEDED **\n",
                "only Swift Testing lines": "✘ OnboardingTests.testUnlock() failed\n✔ passed (retry)\n",
                "readable": LEGACY_LOG}
        for (tree_name, tests), (log_name, log) in ((t, l) for t in trees.items() for l in logs.items()):
            if tree_name == log_name == "readable":
                continue
            with self.subTest(tree=tree_name, log=log_name):
                if os.path.exists(self.path("flaky.txt")):
                    os.remove(self.path("flaky.txt"))
                result = self.helper(tests, log=log)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error title=Flaky test::macOS: could not tell which tests passed only on retry",
                              result.stdout)
                self.assertIn("neither is trusted alone", result.stdout)
                self.assertNotIn("::warning", result.stdout)
                self.assertNotIn("no test passed only on retry", result.stdout)
                if tree_name != "readable":
                    self.assertIn("the result bundle's test tree could not be read", result.stdout)
                if log_name != "readable":
                    self.assertIn("xcodebuild's output is missing or names no test's result", result.stdout)
                if "readable" in (tree_name, log_name):
                    self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n", "what the readable source shows")

    # Trees and outputs in which no test ran: an absent tree (xcresulttool failed), and trees and outputs of Xcode's
    # forms that name no test.
    NO_TEST_TREES = {"absent": None, "empty": {"testNodes": []},
                     "a plan and a bundle": {"testNodes": [{"nodeType": "Test Plan", "name": "p", "children": [
                         {"nodeType": "Unit test bundle", "name": "WatchwordAppTests", "children": [
                             {"nodeType": "Failure Message", "name": "Build failed"}]}]}]}}
    NO_TEST_LOGS = {"empty": "", "a compile error": COMPILE_ERROR_LOG, "a runner that never started": BOOTSTRAP_LOG}

    def remove_flaky(self):
        if os.path.exists(self.path("flaky.txt")):
            os.remove(self.path("flaky.txt"))

    def test_a_failed_run_in_which_neither_source_names_a_test_says_so_in_one_plain_line(self):
        """Merge-gate review of PR #26, round 7: xcodebuild failed before any test ran (a compile error, a runner
        that died bootstrapping), and the report gave two `Flaky test` errors as if a retry could have been missed.
        Now it prints one plain line and no annotation, lists nothing, writes no summary, and still exits 1."""
        for (tree_name, tests), (log_name, log) in ((t, l) for t in self.NO_TEST_TREES.items()
                                                   for l in self.NO_TEST_LOGS.items()):
            with self.subTest(tree=tree_name, log=log_name):
                self.remove_flaky()
                result = self.helper(tests, log=log, status=65)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("::", result.stdout)
                self.assertEqual(result.stdout.count(f"macOS: {NO_TEST_RAN} and neither"), 1, result.stdout)
                self.assertEqual(self.flaky(), "")
                self.assertEqual(self.read("summary.md"), "")

    def test_a_run_that_exited_0_and_names_no_test_still_fails_closed(self):
        """The plain line is for a run xcodebuild failed. One it passed, of which neither source can say which tests
        needed the retry, fails with the errors, as does one whose status was not given."""
        for status in (0, None):
            for (tree_name, tests), (log_name, log) in ((t, l) for t in self.NO_TEST_TREES.items()
                                                       for l in self.NO_TEST_LOGS.items()):
                with self.subTest(status=status, tree=tree_name, log=log_name):
                    result = self.helper(tests, log=log, status=status)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("::error title=Flaky test::macOS: could not tell which tests passed only on retry",
                                  result.stdout)
                    self.assertNotIn("no test ran", result.stdout)

    def test_a_failed_run_where_either_source_may_name_a_test_still_fails_closed(self):
        """xcodebuild failed, but a source names a test, or is in a form the report does not know (which may hide
        one: a format change in a run that did run tests): the errors, as for a run that passed, and what a readable
        source shows. The plain line needs both sources to show, in a form the report knows, that no test ran."""
        unknown = tree(case("testUnlock()", "Failed", "Passed", kind="Attempt"))
        trees = {"an unknown node": unknown, "not JSON": "{not json", "not a tree": "[1, 2, 3]",
                 "a test case": THREE,
                 "only an unknown node": {"testNodes": [{"nodeType": "Test Plan", "name": "p", "children": [
                     {"nodeType": "Test Case of the Future", "name": "testUnlock()"}]}]},
                 # Swift Testing's free functions sit directly under the bundle, with no suite above them.
                 "a case with no suite": {"testNodes": [{"nodeType": "Test Plan", "name": "p", "children": [
                     {"nodeType": "UI test bundle", "name": "WatchwordMacUITests",
                      "children": [case("testUnlock()", "Failed", "Passed")]}]}]},
                 "a suite and no case": {"testNodes": [{"nodeType": "Test Plan", "name": "p", "children": [
                     {"nodeType": "UI test bundle", "name": "WatchwordMacUITests", "children": [
                         {"nodeType": "Test Suite", "name": "OnboardingTests"}]}]}]}}
        for tree_name, tests in trees.items():
            with self.subTest(tree=tree_name):
                self.remove_flaky()
                result = self.helper(tests, log=COMPILE_ERROR_LOG, status=65)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error title=Flaky test::macOS: could not tell", result.stdout)
                self.assertNotIn("no test ran", result.stdout)
                if tree_name in ("a test case", "a case with no suite"):
                    self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n", "what the readable source shows")
        logs = {"missing": None,
                "a suite line": "Test Suite 'All tests' started at 2026-12-08 10:00:00.000.\n** TEST FAILED **\n",
                "a started line": "Test Case '-[WatchwordMacUITests.OnboardingTests testUnlock]' started.\n",
                "a newer form of the lines": "Test case 'OnboardingTests/testUnlock()' failed on 'My Mac' (3.1 s)\n",
                "an executed count": "\t Executed 1 test, with 1 failure (0 unexpected) in 3.1 (3.1) seconds\n",
                "a restart": "Restarting after unexpected exit, crash, or test timeout; summary will include …\n",
                "Swift Testing lines": "✘ OnboardingTests.testUnlock() failed\n✔ passed (retry)\n",
                "a Swift Testing run": "◇ Test run started.\n✘ Test unlock() failed after 0.1 seconds.\n",
                "Swift Testing lines without symbols": "Test unlock() failed after 0.1 seconds.\n"
                                                       "Test unlock() passed after 0.2 seconds.\n"}
        for log_name, log in logs.items():
            with self.subTest(log=log_name):
                result = self.helper(None, log=log, status=65)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error title=Flaky test::macOS: could not tell", result.stdout)
                self.assertNotIn("no test ran", result.stdout)

    def test_a_failed_run_that_ran_tests_reports_its_retries(self):
        """A test failed twice, so xcodebuild failed; testUnlock needed its retry, and is reported as in any run."""
        result = self.helper(THREE, log=LEGACY_LOG, status=65)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"::warning title=Flaky test::macOS: {UNLOCK} passed only on retry", result.stdout)
        self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n")
        self.assertNotIn("no test ran", result.stdout)

    def test_the_review_s_demonstration_fails(self):
        """The review's case F: `Attempt` run nodes this parser does not know, and Swift Testing lines only."""
        tests = {"testNodes": [{"nodeType": "UI test bundle", "name": "WatchwordUITests", "children": [
            {"nodeType": "Test Suite", "name": "VaultSharingTests", "children": [
                {"nodeType": "Test Case", "name": "testInvite()", "nodeIdentifier": "VaultSharingTests/testInvite()",
                 "result": "Passed", "children": [{"nodeType": "Attempt", "result": "Failed"},
                                                  {"nodeType": "Attempt", "result": "Passed"}]}]}]}]}
        log = ("◇ VaultSharingTests.testInvite() started\n✘ VaultSharingTests.testInvite() failed\n"
               "✔ VaultSharingTests.testInvite() passed (retry)\n** TEST SUCCEEDED **\n")
        result = self.helper(tests, log=log)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("no test passed only on retry", result.stdout)

    def test_a_skipped_test_and_an_expected_failure_are_read(self):
        """Merge-gate review of PR #26, round 3: the allow-list held schema 0.1.0's 16 node types, but app:test asks for
        no --schema-version, and Apple's later published schema adds `Skip Message` and `Expected Failure` (copies in
        trunk-io/analytics-cli and codemagic-ci-cd/cli-tools). The iOS legs run a test that XCTSkips
        (AutoFillSettingsTests) and UIQuery's XCTExpectFailure, so a tree with them must be read, not refused."""
        skipped = case("testEnableAutoFillProvider()")
        skipped["result"] = "Skipped"
        skipped["children"] = [{"nodeType": "Skip Message", "name": "The AutoFill extension answers requests from "
                                "milestone 5; nothing to enable yet."}]
        unlock = case("testUnlock()", "Failed", "Passed")
        unlock["children"][1]["children"] = [{"nodeType": "Expected Failure", "name": "The simulator's accessibility "
                                              "service did not answer a query in time"}]
        result = self.helper(tree(skipped, unlock))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n")

    def test_a_failure_then_a_skip_or_an_expected_failure_needed_the_retry(self):
        """Merge-gate review of PR #26, round 4: a test whose first run failed and whose retry was skipped (an XCTSkip a
        failed first run can trigger) or ended as an expected failure was in neither report, and the leg could go green
        with the failure absorbed. A test runs twice only because its first run failed, so any run after a failure that
        did not fail means the test needed the retry, and is reported. Both readers see it, in either form of
        xcodebuild's lines. A skipped retry is no evidence the test passes, so it fails the run even for a listed test,
        as the package re-run fails a test skipped on its re-run; the list excuses only a retry that passed or ended as
        an expected failure."""
        legacy = ("Test Case '-[WatchwordMacUITests.OnboardingTests {0}]' failed (3.101 seconds).\n"
                  "Test Case '-[WatchwordMacUITests.OnboardingTests {0}]' skipped (0.101 seconds).\n")
        current = ("Test case 'OnboardingTests.{0}()' failed on 'My Mac - Watchword (4242)' (3.1 seconds)\n"
                   "Test case 'OnboardingTests.{0}()' skipped on 'My Mac - Watchword (4242)' (0.1 seconds)\n")
        for form, lines in (("legacy", legacy), ("current", current)):
            for name in ("testUnlock", "testExport"):  # listed, and not
                with self.subTest(form=form, test=name):
                    if os.path.exists(self.path("flaky.txt")):
                        os.remove(self.path("flaky.txt"))
                    result = self.helper(tree(case(f"{name}()", "Failed", "Skipped")), log=lines.format(name))
                    identifier = f"WatchwordMacUITests/OnboardingTests/{name}()"
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(f"::error title=Flaky test::macOS: {identifier} failed, then was skipped on its "
                                  "retry, which does not count: a retry that did not pass is no evidence the test "
                                  "passes, so it never counts, listed or not", result.stdout)
                    self.assertNotIn("::warning", result.stdout)
                    self.assertEqual(self.flaky(), f"macOS: {identifier}\n")
                    self.assertIn(f"- `{identifier}` (failed, then was skipped on its retry): **retry skipped: fails "
                                  "the run**", self.read("summary.md"))
        os.remove(self.path("flaky.txt"))
        for name, status in (("testUnlock", 0), ("testExport", 1)):  # listed, and not
            with self.subTest(expected_failure=name):
                if os.path.exists(self.path("flaky.txt")):
                    os.remove(self.path("flaky.txt"))
                result = self.helper(tree(case(f"{name}()", "Failed", "Expected Failure")),
                                     log=LEGACY_LOG.replace("testUnlock", name))
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertIn(f"{name}() failed, then ended as an expected failure on its retry", result.stdout)
                self.assertEqual(self.flaky(), f"macOS: WatchwordMacUITests/OnboardingTests/{name}()\n")
        self.assertIn(f"::warning title=Flaky test::macOS: {UNLOCK} failed, then ended as an expected failure on its "
                      "retry (a known flake; root cause: claude/flake-unlock)", self.helper(
                          tree(case("testUnlock()", "Failed", "Expected Failure")), log=LEGACY_LOG).stdout)
        unknown = case("testUnlock()", "Failed", "Passed")
        del unknown["children"][1]["result"]
        result = self.helper(tree(unknown), log=LEGACY_LOG)
        self.assertEqual(result.returncode, 1, "a retry with no result is no evidence either, listed or not")
        self.assertIn(f"{UNLOCK} failed, then ended as None on its retry, which does not count: a retry that did not "
                      "pass", result.stdout)
        self.assertIn("**retry did not pass: fails the run**", self.read("summary.md"))

    def test_a_test_skipped_without_a_failure_did_not_need_the_retry(self):
        """AutoFillSettingsTests skips unconditionally: one run, skipped, no failure, nothing to report."""
        skipped = case("testEnableAutoFillProvider()", "Skipped")
        log = ("Test Case '-[WatchwordMacUITests.OnboardingTests testEnableAutoFillProvider]' skipped (0.4 seconds).\n"
               + PASSING_LOG)
        result = self.helper(tree(skipped, case("testCreate()")), log=log)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.flaky(), "")
        self.assertIn("macOS: no test passed only on retry", result.stdout)

    def test_a_skipped_retry_one_source_misses_fails_closed(self):
        """The tree shows a failure and a skipped retry, and the output names only the failure (a skip line in a form
        the reader does not know): a disagreement, and the run fails. The other way round too."""
        only_failure = "Test Case '-[WatchwordMacUITests.OnboardingTests testUnlock]' failed (3.101 seconds).\n"
        result = self.helper(tree(case("testUnlock()", "Failed", "Skipped")), log=only_failure)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"the result bundle shows {UNLOCK} failing, then not failing on its retry; xcodebuild's output "
                      "does not", result.stdout)
        both = only_failure + "Test Case '-[WatchwordMacUITests.OnboardingTests testUnlock]' skipped (0.1 seconds).\n"
        result = self.helper(tree(case("testUnlock()", "Failed", "Failed")), log=both)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"xcodebuild's output shows {UNLOCK} failing, then not failing on its retry; the result bundle "
                      "does not", result.stdout)
        result = self.helper(None, log=both)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"::error title=Flaky test::macOS: {UNLOCK} failed, then was skipped on its retry, by the one "
                      "source that could be read", result.stdout)

    def test_an_unknown_node_type_is_named_with_where_it_is(self):
        """A CI failure on a format this parser does not know says which type, and where, at once."""
        node = case("testUnlock()", "Failed", "Passed", kind="Attempt")
        result = self.helper(tree(node, case("testCreate()")))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("the result bundle's test tree could not be read: it holds a node type outside Xcode's "
                      "published schemas: node type 'Attempt' at testNodes[0] > Test Plan \"Watchword-macOS\" > UI "
                      "test bundle \"WatchwordMacUITests\" > Test Suite \"OnboardingTests\" > Test Case "
                      "\"testUnlock()\" > Attempt \"Run 1\"; node type 'Attempt' at", result.stdout)
        self.assertIn("(compare macOS.tests.json with flaky-tests.py's NODE_TYPES)", result.stdout)

    def test_every_report_prints_the_tree_s_node_types_and_skeleton(self):
        """So that the next CI log is a real tree of the Xcode it ran, a fixture, even where its artifact cannot be
        fetched; the skeleton keeps a node's type, result, identifier and name, and nothing else."""
        node = case("testUnlock()", "Failed", "Passed")
        node["durationInSeconds"] = 3.1
        node["children"][0]["children"][0]["sourceLocation"] = {"filePath": "/Users/runner/x.swift", "lineNumber": 4}
        result = self.helper(tree(node, case("testCreate()")))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        (types,) = [line for line in lines if line.startswith("macOS: result bundle tree node types: ")]
        self.assertEqual(json.loads(types.split(": ", 2)[2]), {
            "Failure Message": 1, "Repetition": 2, "Test Case": 2, "Test Plan": 1, "Test Suite": 1,
            "UI test bundle": 1})  # fmt: skip
        (line,) = [line for line in lines if line.startswith("macOS: result bundle tree skeleton: ")]
        skeleton = json.loads(line.split(": ", 2)[2])
        expected = tree(node, case("testCreate()"))
        del expected["devices"], expected["testPlanConfigurations"]
        del expected["testNodes"][0]["children"][0]["children"][0]["children"][0]["durationInSeconds"]
        del expected["testNodes"][0]["children"][0]["children"][0]["children"][0]["children"][0]["children"][0][
            "sourceLocation"]
        self.assertEqual(skeleton, expected)
        result = self.helper(tree(case("testUnlock()", "Failed", "Passed", kind="Attempt")))
        self.assertIn("macOS: result bundle tree node types: ", result.stdout, "printed when the tree is refused too")
        self.assertIn('"Attempt": 2', result.stdout)

    def test_a_name_cannot_start_a_workflow_command_of_its_own(self):
        node = case("testUnlock()", "Failed", "Passed")
        node["nodeIdentifier"] = "OnboardingTests/testUnlock()\n::error::forged\r%0A"
        result = self.helper(tree(node))
        self.assertEqual(result.returncode, 1, "not on the list")
        warnings = [line for line in result.stdout.splitlines() if line.startswith("::")]
        self.assertEqual(len(warnings), 1, result.stdout)
        self.assertTrue(warnings[0].startswith("::error title=Flaky test::"), warnings)
        self.assertNotIn("::error::", result.stdout.replace(warnings[0], ""))
        self.assertNotIn("::", result.stdout.replace(warnings[0], ""), "nor in the tree's skeleton")
        self.assertIn("%250A", warnings[0], "a literal %0A in the name is not read back as a newline")
        self.assertEqual(len(self.flaky().splitlines()), 1)

    def test_the_summary_is_not_broken_by_a_backtick(self):
        node = case("testUnlock()", "Failed", "Passed")
        node["nodeIdentifier"] = "OnboardingTests/test`Unlock()"
        self.helper(tree(node))
        self.assertIn("- `WatchwordMacUITests/OnboardingTests/test'Unlock()`", self.read("summary.md"))

    def test_without_a_summary_file_it_still_warns(self):
        result = self.helper(tree(case("testUnlock()", "Failed", "Passed")), GITHUB_STEP_SUMMARY="")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::warning title=Flaky test::", result.stdout)
        self.assertEqual(self.read("summary.md"), "")


class GateRepeatTests(support.ScriptTestCase):
    """`mise run ci:gate app:test --repeat=<n>`: what mac-run.yml dispatches to verify a flake's fix on a Mac."""

    def setUp(self):
        super().setUp()
        self.write("mise.log", "")
        self.install("mise", "#!/bin/sh\necho \"$*\" >> \"$MISE_LOG\"\n")

    def gate(self, gate="app:test", repeat="", filter="", platform="macos", xcode="27.0"):
        return self.run_process(
            ["bash", GATE], usage_gate=gate, usage_filter=filter, usage_platform=platform, usage_appearance="light",
            usage_device="iphone", usage_xcode=xcode, usage_log=self.path("gate.log"), usage_repeat=repeat,
            MISE_LOG=self.path("mise.log"),
        )  # fmt: skip

    def mise_calls(self):
        return self.read("mise.log").splitlines()

    def test_a_repeat_reaches_app_test(self):
        result = self.gate(repeat="20")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mise_calls(), ["run app:test macos --results TestResults --repeat=20"])

    def test_a_repeat_goes_with_a_filter(self):
        result = self.gate(repeat="5", filter="WatchwordMacUITests/OnboardingTests")
        self.assertEqual(self.mise_calls()[0], "run app:test macos --results TestResults "
                         "--only-testing=WatchwordMacUITests/OnboardingTests --repeat=5")
        del result

    def test_no_repeat_is_app_test_as_ci_runs_it(self):
        result = self.gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.mise_calls(), ["run app:test macos --results TestResults"])

    def test_a_repeat_out_of_range_or_not_a_number_is_refused(self):
        for value in ("1", "101", "0", "07", "x", "--help", "5 6"):
            with self.subTest(value=value):
                result = self.gate(repeat=value)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("::error::--repeat takes a whole number from 2 to 100", result.stdout)
                self.assertEqual(self.mise_calls(), [])

    def test_a_repeat_is_refused_for_every_other_gate(self):
        for gate in ("test", "build", "app:release", "app:archive", "app:screenshots", "lint"):
            with self.subTest(gate=gate):
                result = self.gate(gate=gate, repeat="3")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(f"::error::--repeat applies only to app:test, not {gate}", result.stdout)
                self.assertEqual(self.mise_calls(), [])

    @staticmethod
    def steps_of(job, following):
        """The `mise run` lines of one job of ci.yml, `following` being the key of the next."""
        with open(os.path.join(support.ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
            workflow = handle.read()
        text = workflow[workflow.index(f"\n  {job}:\n"):workflow.index(f"\n  {following}:\n")]
        return re.findall(r"^\s+run: mise run (.+)$", text, flags=re.MULTILINE)

    def gate_steps(self, gate):
        self.write("mise.log", "")
        result = self.gate(gate=gate)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return [call[len("run "):] for call in self.mise_calls()]

    def test_the_lint_gate_runs_swift_format_and_what_the_scripts_job_runs(self):
        """docs/09 §5: each gate runs what ci.yml runs. An audit the `scripts` job has and the gate does not would let
        a mac-run `lint` pass with something CI fails on. On a Mac runner test:scripts leaves no module out."""
        steps = self.steps_of("scripts", "package-tests")
        self.assertIn("audit:known-flakes", steps)
        self.assertEqual(steps[0], "test:scripts --without-compiler")
        self.assertEqual(self.gate_steps("lint"), ["lint", "test:scripts", *steps[1:]])

    def test_three_gates_are_the_mac_package_job(self):
        """Nothing that job runs is out of a cloud session's reach, or differs in how it is run."""
        steps = self.steps_of("package-tests", "app-tests")
        self.assertIn("lint", steps)
        gates = self.gate_steps("test") + self.gate_steps("build:strict") + ["lint"]
        self.assertEqual(sorted(gates), sorted(steps))

    def test_mac_run_passes_the_input_through_env_as_one_word(self):
        with open(MAC_RUN, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("      repeat:\n", text)
        self.assertIn("          REPEAT: ${{ inputs.repeat }}\n", text)
        self.assertIn('"--repeat=$REPEAT"', text)
        run = text[text.index("- name: mise run ci:gate"):text.index("- name: Upload logs")]
        self.assertNotIn("${{ inputs.repeat }}\"", run)
        self.assertEqual(run.count("inputs.repeat"), 1, "the input reaches the shell only through env")
        group = text[text.index("concurrency:"):text.index("cancel-in-progress")]
        self.assertIn("${{ inputs.repeat }}", group, "a repeat is a request of its own: it cancels no other")


if __name__ == "__main__":
    unittest.main()
