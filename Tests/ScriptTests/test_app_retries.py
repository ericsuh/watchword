"""app:test's retry of a failed test, and the report of every test that passed only on it (mise-tasks/app/test,
mise-tasks/app/flaky-tests.py), with `--no-retry` and `--repeat`, and their way through `ci:gate` and mac-run.yml.

The policy (CLAUDE.md, "Flaky tests are bugs"): a retry is a safety net, so a test that needed it must be impossible to
miss. These tests run the task as it is, with a stand-in `xcodebuild` that prints a run's output and a stand-in `xcrun`
whose `xcresulttool get test-results tests` answers with a fixture of the test tree. The fixtures hold the three cases
that matter: a test that failed and then passed (flaky), one that failed twice (a failure, not a flake) and one that
passed at once. What Xcode 16.4 and 27 really print and write is only checked by a run on a Mac (mac-run.yml)."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
from test_app_tasks import AppTaskTestCase  # noqa: E402

FLAKY_HELPER = os.path.join(support.ROOT, "mise-tasks", "app", "flaky-tests.py")
GATE = os.path.join(support.ROOT, "mise-tasks", "ci", "gate")
MAC_RUN = os.path.join(support.ROOT, ".github", "workflows", "mac-run.yml")
UNLOCK = "WatchwordMacUITests/OnboardingTests/testUnlock()"

# `xcrun xcresulttool get test-results tests --path <bundle> --compact`: prints $STUB_TESTS_JSON's file, or fails when
# it is unset, as an xcresulttool that cannot read the bundle does. `simctl spawn <udid> defaults write <domain> <key>
# -bool <value>` stores the value (unless <key> is $STUB_DEFAULTS_IGNORED, a write that does not take) and `defaults
# read <domain> <key>` prints it as `defaults` does (1 or 0), or fails for a key never written. Anything else (simctl)
# succeeds. Every call is appended to $STUB_XCRUN_LOG.
FAKE_XCRUN = r'''#!/usr/bin/env python3
import json, os, sys
arguments = sys.argv[1:]
with open(os.environ["STUB_XCRUN_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(arguments) + "\n")
if arguments[:2] == ["simctl", "spawn"] and arguments[3:4] == ["defaults"]:
    store = os.environ["STUB_XCRUN_LOG"] + ".defaults"
    values = json.load(open(store)) if os.path.exists(store) else {}
    key = arguments[5] + " " + arguments[6]
    if arguments[4] == "write":
        if arguments[6] != os.environ.get("STUB_DEFAULTS_IGNORED"):
            values[key] = "1" if arguments[8] == "true" else "0"
            json.dump(values, open(store, "w"))
    elif arguments[4] == "read":
        if key not in values:
            sys.stderr.write("The domain/default pair does not exist\n")
            sys.exit(1)
        print(values[key])
    sys.exit(0)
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


class AppTestRetryTests(AppTaskTestCase):
    def setUp(self):
        super().setUp()
        self.install("xcrun", FAKE_XCRUN)
        self.write("xcrun.log", "")
        self.write("summary.md", "")
        self.write("output.txt", LEGACY_LOG)

    def run_tests(self, tests=THREE, platform="macos", **environment):
        if tests is not None:
            environment["STUB_TESTS_JSON"] = self.write("tests.json", json.dumps(tests))
        environment.setdefault("usage_results", "TestResults")
        environment = {key: value for key, value in environment.items() if value is not None}
        return self.task("test", usage_platform=platform, STUB_OUTPUT=self.path("output.txt"),
                         STUB_XCRUN_LOG=self.path("xcrun.log"), GITHUB_STEP_SUMMARY=self.path("summary.md"),
                         **environment)

    def xcodebuild_test_calls(self):
        return [call for call in self.calls() if call[0] in ("test", "test-without-building")]

    def flaky_file(self):
        return self.read("TestResults", "flaky-tests.txt")

    def test_a_failed_test_is_retried_once(self):
        result = self.run_tests()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (call,) = self.xcodebuild_test_calls()
        self.assertIn("-retry-tests-on-failure", call)
        self.assertEqual(call[call.index("-test-iterations") + 1], "2")
        self.assertNotIn("-run-tests-until-failure", call)

    def test_a_test_that_passed_only_on_its_retry_is_reported_three_ways(self):
        result = self.run_tests()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"::warning title=Flaky test::macOS: {UNLOCK} passed only on retry", result.stdout)
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n")
        summary = self.read("summary.md")
        self.assertIn("### Flaky tests (passed only on retry): macOS", summary)
        self.assertIn(f"- `{UNLOCK}`", summary)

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

    def test_no_flaky_test_leaves_an_empty_list_and_no_warning(self):
        result = self.run_tests(tests=tree(case("testCreate()"), case("testWrongPassword()", "Failed", "Failed")))
        self.assertEqual(self.flaky_file(), "")
        self.assertNotIn("::warning", result.stdout)
        self.assertEqual(self.read("summary.md"), "")
        self.assertIn("macOS: no test passed only on retry (read from the result bundle)", result.stdout)

    def test_an_earlier_run_s_list_does_not_survive(self):
        self.write(os.path.join("TestResults", "flaky-tests.txt"), "macOS: SomethingOld/testOld()\n")
        self.run_tests(tests=tree(case("testCreate()")))
        self.assertEqual(self.flaky_file(), "")
        self.write(os.path.join("TestResults", "flaky-tests.txt"), "macOS: SomethingOld/testOld()\n")
        self.run_tests(usage_no_retry="true")
        self.assertFalse(os.path.exists(self.path("TestResults", "flaky-tests.txt")))

    def test_an_unreadable_bundle_falls_back_to_xcodebuild_s_output(self):
        result = self.run_tests(tests=None)
        self.assertIn("the result bundle's test tree could not be read", result.stdout)
        self.assertIn(f"::warning title=Flaky test::macOS: {UNLOCK} passed only on retry", result.stdout)
        self.assertEqual(self.flaky_file(), f"macOS: {UNLOCK}\n")

    def test_the_fallback_reads_the_newer_form_of_the_lines_too(self):
        self.write("output.txt", CURRENT_LOG)
        result = self.run_tests(tests=None)
        self.assertEqual(self.flaky_file(), "macOS: OnboardingTests/testUnlock()\n")
        self.assertNotIn("testWrongPassword", self.flaky_file())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_fallback_counts_a_hang_or_a_crash_as_a_failure(self):
        """Neither writes a result line: a passed retry after one is still a test that passed only on retry."""
        self.write("output.txt", HUNG_LOG)
        result = self.run_tests(tests=None)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.flaky_file(), "macOS: WatchwordUITests/VaultSharingTests/testCreateAndInvite()\n"
                         "macOS: WatchwordUITests/VaultSharingTests/testJoin()\n")
        self.assertNotIn("testScan", self.flaky_file())

    def test_nothing_readable_is_a_warning_not_a_clean_bill(self):
        """No tree from the bundle, and an xcodebuild output with no test's result in it: nobody can say that no
        test needed its retry, so the task says it cannot tell."""
        self.write("output.txt", "** TEST SUCCEEDED **\n")
        result = self.run_tests(tests=None)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::warning title=Flaky test::macOS: could not tell which tests passed only on retry",
                      result.stdout)
        self.assertNotIn("no test passed only on retry", result.stdout)

    def test_without_results_the_retries_are_still_read(self):
        result = self.task("test", usage_platform="macos", STUB_OUTPUT=self.path("output.txt"),
                           STUB_XCRUN_LOG=self.path("xcrun.log"),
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

    def test_ios_presets_the_keyboard_once_the_device_has_booted(self):
        """docs/04-test-plan.md §5: the device shows nothing of its own. The keyboard's introduction counts as shown
        and its services are off in both domains the keyboard reads, written after bootstatus and before the tests."""
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = [json.loads(line) for line in self.read("xcrun.log").splitlines()]
        booted = calls.index(["simctl", "bootstatus", "0000-SIM", "-b"])
        writes = [call for call in calls if call[:5] == ["simctl", "spawn", "0000-SIM", "defaults", "write"]]
        self.assertTrue(all(calls.index(call) > booted for call in writes))
        expected = {"DidShowContinuousPathIntroduction": "true", "KeyboardContinuousPathEnabled": "false",
                    "KeyboardAutocorrection": "false", "KeyboardPrediction": "false",
                    "KeyboardCheckSpelling": "false"}  # fmt: skip
        for domain in ("com.apple.keyboard.preferences", "com.apple.Preferences"):
            written = {call[6]: call[8] for call in writes if call[5] == domain and call[7] == "-bool"}
            self.assertEqual(written, expected, domain)
        # Read back, every value in both domains, after the writes and before the tests.
        reads = [call for call in calls if call[:5] == ["simctl", "spawn", "0000-SIM", "defaults", "read"]]
        self.assertEqual({(call[5], call[6]) for call in reads},
                         {(domain, key) for domain in ("com.apple.keyboard.preferences", "com.apple.Preferences")
                          for key in expected})  # fmt: skip
        self.assertTrue(all(calls.index(call) > calls.index(writes[-1]) for call in reads))
        self.assertIn("  com.apple.Preferences KeyboardPrediction = 0", result.stdout)
        self.assertEqual([call[0] for call in self.calls()].count("test-without-building"), 1)

    def install_host_tools(self):
        """Enough of the host recorder's tools that it runs here: vm_stat; the rest may be missing or Linux's."""
        self.install("vm_stat", "#!/bin/sh\necho 'Mach Virtual Memory Statistics: (page size of 16384 bytes)'\n")

    def test_a_keyboard_value_that_does_not_take_fails_the_leg_before_any_test(self):
        """Round 1 printed the preferences and went on: a write that exited 0 without taking left the introduction in
        place and the rule unchecked. And under `set -e` a failure there skipped the host record."""
        self.install_host_tools()
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM", STUB_DEFAULTS_IGNORED="KeyboardPrediction",
                                usage_host_record="true", HOST_HEALTH_PERIOD="1")  # fmt: skip
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::App tests failed: iOS(device)", result.stdout)
        self.assertIn("::error::iOS: the keyboard preset did not take on 0000-SIM: com.apple.keyboard.preferences"
                      " KeyboardPrediction=(unreadable) (wrote 0);", result.stdout)  # fmt: skip
        self.assertNotIn("test-without-building", [call[0] for call in self.calls()])
        self.assertIn("::group::iOS: the host while the tests ran (iOS.host.log)", result.stdout)

    def test_a_device_that_does_not_boot_still_reports_the_host(self):
        self.install_host_tools()
        self.install("xcrun", FAKE_XCRUN.replace("import json, os, sys\n", "import json, os, sys\n"
                                                 "if sys.argv[1:3] == ['simctl', 'bootstatus']: sys.exit(3)\n", 1))
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM", usage_host_record="true",
                                HOST_HEALTH_PERIOD="1")  # fmt: skip
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::iOS: the simulator 0000-SIM did not finish booting", result.stdout)
        self.assertIn("::error::App tests failed: iOS(device)", result.stdout)
        self.assertIn("::group::iOS: the host while the tests ran (iOS.host.log)", result.stdout)
        self.assertEqual(self.read("stub.log").count('"test-without-building"'), 0)

    def test_the_host_is_recorded_only_when_asked(self):
        """docs/04-test-plan.md §5: the recorder's own effect on the stalls it studies is not measured, so ci.yml's
        iOS legs, which run app:test without --host-record, start no recorder and print no record; a mac-run dispatch
        (ci:gate) asks for it."""
        self.install_host_tools()
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM", HOST_HEALTH_PERIOD="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("the host while the tests ran", result.stdout)
        self.assertFalse(os.path.exists(self.path("TestResults", "iOS.host.log")))
        self.assertFalse(os.path.exists(self.path("TestResults", "iOS.heartbeat.log")))
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM", usage_host_record="true",
                                HOST_HEALTH_PERIOD="1")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::group::iOS: the host while the tests ran (iOS.host.log)", result.stdout)
        self.assertTrue(os.path.exists(self.path("TestResults", "iOS.host.log")))

    def test_a_host_record_with_macos_alone_is_refused(self):
        """It records the iOS leg's host: with macos alone it would record nothing, a request that means nothing."""
        result = self.run_tests(platform="macos", usage_host_record="true")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("::error::--host-record records the iOS leg's host; with macos it would record nothing",
                      result.stdout)  # fmt: skip
        self.assertEqual(self.xcodebuild_test_calls(), [])

    def test_without_results_the_recorder_still_reads_the_tests_output(self):
        """`app:test ios --repeat 5` with no --results: round 1 copied xcodebuild's output only into --results, so the
        recorder, which reads <record>/iOS.log, saw no stall and took no census. The tests' output here lasts three
        seconds and the census is due at once, so it is taken only if the recorder can read the output."""
        self.install_host_tools()
        self.install("xcodebuild-stand-in", support.FAKE_XCODEBUILD)
        self.install("xcodebuild", '#!/bin/sh\n"$(dirname "$0")/xcodebuild-stand-in" "$@"\nstatus=$?\n'
                                   'if [ "$1" = test-without-building ]; then sleep 3; fi\nexit $status\n')
        result = self.run_tests(platform="ios", usage_simulator="0000-SIM", usage_results="", usage_repeat="5",
                                usage_host_record="true", HOST_HEALTH_PERIOD="1", HOST_HEALTH_CENSUS="0")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(any(line.startswith("::group::iOS: census at ") for line in result.stdout.splitlines()),
                        result.stdout)  # fmt: skip


class FlakyHelperTests(support.ScriptTestCase):
    """flaky-tests.py alone: what it believes of a test tree, and what it lets reach a workflow command."""

    def helper(self, tests=None, log="", **environment):
        self.write("summary.md", "")
        arguments = ["--platform", "macOS", "--log", self.write("run.log", log), "--out", self.path("flaky.txt")]
        if tests is not None:
            arguments += ["--tests", self.write("tests.json", tests if isinstance(tests, str) else json.dumps(tests))]
        environment.setdefault("GITHUB_STEP_SUMMARY", self.path("summary.md"))
        return self.run_process([sys.executable, "-I", FLAKY_HELPER, *arguments], **environment)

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

    def test_a_tree_that_is_not_one_falls_back_to_the_log(self):
        result = self.helper("[1, 2, 3]", log=LEGACY_LOG)
        self.assertIn("could not be read; retries read from xcodebuild's output", result.stdout)
        self.assertEqual(self.flaky(), f"macOS: {UNLOCK}\n")

    def test_a_name_cannot_start_a_workflow_command_of_its_own(self):
        node = case("testUnlock()", "Failed", "Passed")
        node["nodeIdentifier"] = "OnboardingTests/testUnlock()\n::error::forged\r%0A"
        result = self.helper(tree(node))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        warnings = [line for line in result.stdout.splitlines() if line.startswith("::")]
        self.assertEqual(len(warnings), 1, result.stdout)
        self.assertTrue(warnings[0].startswith("::warning title=Flaky test::"), warnings)
        self.assertNotIn("::error::", result.stdout.replace(warnings[0], ""))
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

    def test_an_ios_run_records_the_host_and_a_macos_run_does_not(self):
        """mac-run is where the iOS stalls are studied, so a dispatched iOS (or all) run asks app:test for the host's
        record; ci.yml's legs do not, and neither does a macOS run, which has no iOS leg to record."""
        for platform, expected in (("ios", " --host-record"), ("all", " --host-record"), ("macos", "")):
            with self.subTest(platform=platform):
                self.write("mise.log", "")
                result = self.gate(platform=platform, repeat="5")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.mise_calls(),
                                 [f"run app:test {platform} --results TestResults --repeat=5{expected}"])  # fmt: skip

    def test_a_repeat_out_of_range_or_not_a_number_is_refused(self):
        for value in ("1", "101", "0", "07", "x", "--help", "5 6"):
            with self.subTest(value=value):
                result = self.gate(repeat=value)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("::error::--repeat takes a whole number from 2 to 100", result.stdout)
                self.assertEqual(self.mise_calls(), [])

    def test_a_repeat_is_refused_for_every_other_gate(self):
        for gate in ("test", "build", "app:release", "app:screenshots", "lint"):
            with self.subTest(gate=gate):
                result = self.gate(gate=gate, repeat="3")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn(f"::error::--repeat applies only to app:test, not {gate}", result.stdout)
                self.assertEqual(self.mise_calls(), [])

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
