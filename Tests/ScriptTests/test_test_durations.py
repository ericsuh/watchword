"""app:test's report of each UI test's duration against its execution-time allowance (mise-tasks/app/test-durations.py,
run by mise-tasks/app/test).

The rule (docs/04-test-plan.md §5.2): every UI test keeps a real margin under its allowance on the slowest CI leg, its
typical duration at most a third of the allowance. PR #32's sharing test ran into its 600 s allowance with every step
succeeding: nothing said, while it took 300 to 400 s, that it had half its margin left. The report says it on every
run, from xcodebuild's output, and never fails the task. These tests run the helper on made-up output in the forms
Xcode 16.4 and 27 print, and the task as it is with a stand-in xcodebuild; what a real run prints is checked on a Mac
(mac-run.yml)."""

import contextlib
import datetime
import io
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
from test_app_retries import FAKE_XCRUN, case  # noqa: E402
from test_app_tasks import AppTaskTestCase  # noqa: E402

HELPER = os.path.join(support.ROOT, "mise-tasks", "app", "test-durations.py")

# One iOS leg, trimmed: a test that printed its allowance and took 250 s (over a third), one that took 100 s with no
# allowance line (the default), one skipped, one that ran into its allowance and passed on its retry, and a re-print
# of a result line by the summary at the end, which is not a run.
LOG = """Test Suite 'Selected tests' started at 2026-12-08 06:00:00.000.
Test Case '-[WatchwordUITests.VaultSharingTests testInviteWithAVaultSharingCode]' started (Iteration 1 of 2).
ALLOWANCE 600 [-[VaultSharingTests testInviteWithAVaultSharingCode]]
STEP 2026-12-08T06:00:01Z [-[VaultSharingTests testInviteWithAVaultSharingCode]] launch
    t =     0.01s Start Test at 2026-12-08 06:00:01.000
    t =     0.20s Set Up
    t =     1.00s Tap "vaults.add" Button
    t =     1.01s     Wait for app to idle
    t =     1.10s     Find the "vaults.add" Button
    t =     1.50s     Check for interrupting elements affecting "vaults.add" Button
    t =     2.00s Checking existence of `"vault.member.You" Any`
    t =     2.40s Find the Target Application 'org.watchword'
Test Case '-[WatchwordUITests.VaultSharingTests testInviteWithAVaultSharingCode]' passed (250.125 seconds).
Test Case '-[WatchwordUITests.QuarantineTests testDiscardAHeldAsideVersion]' started (Iteration 1 of 2).
    t =     0.50s Checking existence of `"quarantine.row.0" Any`
Test Case '-[WatchwordUITests.QuarantineTests testDiscardAHeldAsideVersion]' passed (100.000 seconds).
Test Case '-[WatchwordUITests.AutoFillSettingsTests testEnable]' started (Iteration 1 of 2).
Test Case '-[WatchwordUITests.AutoFillSettingsTests testEnable]' skipped (2.000 seconds).
Test Case '-[WatchwordUITests.DeviceRevocationTests testRevoke]' started (Iteration 1 of 2).
ALLOWANCE 600 [-[DeviceRevocationTests testRevoke]]
    t =   598.75s Checking existence of `"devices.confirm" Button`
Test Case '-[WatchwordUITests.DeviceRevocationTests testRevoke]' exceeded execution time allowance of 10 minutes. \
The test may have hung; check Xcode's test report for additional diagnostics.
Restarting after unexpected exit, crash, or test timeout; summary will include totals from previous launches.
Test Case '-[WatchwordUITests.DeviceRevocationTests testRevoke]' started (Iteration 2 of 2).
ALLOWANCE 600 [-[DeviceRevocationTests testRevoke]]
Test Case '-[WatchwordUITests.DeviceRevocationTests testRevoke]' passed (150.000 seconds).
Failing tests:
Test Case '-[WatchwordUITests.QuarantineTests testDiscardAHeldAsideVersion]' passed (100.000 seconds).
** TEST SUCCEEDED **
"""

# The result bundle's tree for LOG: the task's retry report reads it beside the output, and trusts neither alone
# (test_app_retries.py). testRevoke failed and then passed, so it is a known flake here, listed for today; the
# durations are what these tests are about, and the retry report's own rules are tested in test_app_retries.py.
SUITES = (("VaultSharingTests", case("testInviteWithAVaultSharingCode()")),
          ("QuarantineTests", case("testDiscardAHeldAsideVersion()")),
          ("AutoFillSettingsTests", dict(case("testEnable()"), result="Skipped")),
          ("DeviceRevocationTests", case("testRevoke()", "Failed", "Passed")))
TREE = {
    "devices": [{"deviceName": "iPhone 17", "platform": "iOS Simulator"}],
    "testPlanConfigurations": [{"configurationId": "1", "configurationName": "Configuration 1"}],
    "testNodes": [{"nodeType": "Test Plan", "name": "Watchword-iOS", "result": "Passed", "children": [
        {"nodeType": "UI test bundle", "name": "WatchwordUITests", "result": "Passed", "children": [
            {"nodeType": "Test Suite", "name": suite, "nodeIdentifier": suite, "result": "Passed",
             "children": [dict(node, nodeIdentifier=f"{suite}/{node['name']}")]}
            for suite, node in SUITES]}]}],
}


def known_flakes():
    """The list that lets the retried testRevoke pass, dated (UTC, as its check is) when the test writes the file, not
    when this module is imported. A run that crosses midnight between the write and the task's check still reads an
    entry one day old, well inside its 14 days."""
    today = datetime.datetime.now(datetime.timezone.utc).date()
    return f"WatchwordUITests/DeviceRevocationTests/testRevoke() claude/flake-revoke added={today}\n"


# Xcode 27's newer result lines, for a test that set a shorter allowance of its own.
CURRENT_LOG = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 1).
ALLOWANCE 300 [-[OnboardingTests testUnlock]]
Test case 'OnboardingTests.testUnlock()' passed on 'iPhone 17 - Watchword (4242)' (90.5 seconds)
"""

START = "Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 1).\n"


class DurationHelperTests(support.ScriptTestCase):
    def helper(self, log, *arguments, **environment):
        self.write("summary.md", "")
        environment.setdefault("GITHUB_STEP_SUMMARY", self.path("summary.md"))
        command = [sys.executable, "-I", HELPER, "--platform", "iOS", "--log", self.write("run.log", log),
                   "--out", self.path("durations.txt"), *arguments]  # fmt: skip
        return self.run_process(command, **environment)

    def warnings(self, result):
        return [line for line in result.stdout.splitlines() if line.startswith("::")]

    def test_each_run_is_set_against_its_allowance(self):
        result = self.helper(LOG)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            self.read("durations.txt").splitlines(),
            [
                "iOS: VaultSharingTests/testInviteWithAVaultSharingCode 250.1 s of 600 s (41.7%), 5 activities, "
                "3 queries",
                "iOS: QuarantineTests/testDiscardAHeldAsideVersion 100 s of 600 s (16.7%), allowance assumed "
                "(the run printed none), 1 activities, 1 queries",
                "iOS: DeviceRevocationTests/testRevoke exceeded its 600 s allowance, 1 activities, 1 queries",
                "iOS: DeviceRevocationTests/testRevoke 150 s of 600 s (25.0%), 0 activities, 0 queries",
            ],
        )

    def test_a_test_above_a_third_or_past_its_allowance_is_a_warning_once(self):
        result = self.helper(LOG)
        warnings = self.warnings(result)
        self.assertEqual(len(warnings), 2, result.stdout)
        self.assertTrue(
            warnings[0].startswith(
                "::warning title=UI test near its allowance::iOS: VaultSharingTests/testInviteWithAVaultSharingCode "
                "took 250.1 s (41.7%) of its 600 s allowance"
            ),
            warnings,
        )
        self.assertIn("DeviceRevocationTests/testRevoke exceeded its 600 s allowance", warnings[1])
        self.assertIn("docs/04-test-plan.md §5.2", warnings[1])

    def test_the_threshold_is_the_rule_s_third_unless_told_otherwise(self):
        self.assertEqual(len(self.warnings(self.helper(LOG, "--warn-share", "0.5"))), 1)
        self.assertEqual(len(self.warnings(self.helper(LOG, "--warn-share", "0.1"))), 3)

    def test_a_test_s_own_allowance_wins_over_the_default(self):
        self.helper(CURRENT_LOG, "--default-allowance", "600")
        self.assertEqual(
            self.read("durations.txt"),
            "iOS: OnboardingTests/testUnlock 90.5 s of 300 s (30.2%), 0 activities, 0 queries\n",
        )

    def test_an_allowance_above_the_ceiling_is_measured_against_the_ceiling(self):
        """xcodebuild holds every test to `-maximum-test-execution-time-allowance` (600 s in app:test) whatever it set,
        so a test that printed 900 had 600: measured against 900 its 250 s would read 28 %, under the line, while it
        used 42 % of the limit it really had (review of PR #33, M1). The printed number is warned about too."""
        result = self.helper(LOG.replace("ALLOWANCE 600 [-[VaultSharingTests", "ALLOWANCE 900 [-[VaultSharingTests"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("testInviteWithAVaultSharingCode 250.1 s of 600 s (41.7%)", self.read("durations.txt"))
        warnings = self.warnings(result)
        self.assertIn(
            "VaultSharingTests/testInviteWithAVaultSharingCode took 250.1 s (41.7%) of its 600 s allowance",
            warnings[0])
        printed = [line for line in warnings if "printed an allowance of 900 s" in line]
        self.assertEqual(len(printed), 1, warnings)
        self.assertIn("above xcodebuild's ceiling of 600 s", printed[0])
        self.assertIn("| `VaultSharingTests/testInviteWithAVaultSharingCode` ⚠ | 1 | 250.1 s | 250.1 s | 600 s "
                      "| 41.7% |",
                      self.read("summary.md"))  # fmt: skip

    def test_the_ceiling_can_be_set_and_bounds_the_default_too(self):
        self.helper(CURRENT_LOG, "--maximum-allowance", "200")
        self.assertIn("testUnlock 90.5 s of 200 s (45.2%)", self.read("durations.txt"))
        os.remove(self.path("durations.txt"))
        result = self.helper(LOG, "--default-allowance", "900", "--maximum-allowance", "300")
        self.assertIn("QuarantineTests/testDiscardAHeldAsideVersion 100 s of 300 s (33.3%)", self.read("durations.txt"))
        # A test that printed no allowance asked for none: only a printed one above the ceiling is reported as asked.
        self.assertNotIn("QuarantineTests/testDiscardAHeldAsideVersion printed an allowance", result.stdout)

    def test_a_run_that_ended_with_no_result_is_a_warning(self):
        """A run the runner cut off with no result line and no `exceeded` line (a crash of the runner, or an allowance
        kill whose line is missing) has no duration: nothing shows it kept its margin, so it is warned about rather
        than left as a "?" in the table (review of PR #33, L4)."""
        log = (
            "Test Case '-[WatchwordUITests.QuarantineTests testDiscardAHeldAsideVersion]' started (Iteration 1 of 1).\n"
            "ALLOWANCE 600 [-[QuarantineTests testDiscardAHeldAsideVersion]]\n"
            "    t =     0.50s Checking existence of `\"quarantine.row.0\" Any`\n"
            "Restarting after unexpected exit, crash, or test timeout; summary will include totals from previous "
            "launches.\n"
            "Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 1).\n"
            "Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (90.000 seconds).\n"
        )
        result = self.helper(log)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "iOS: QuarantineTests/testDiscardAHeldAsideVersion ended with no result (600 s allowance)",
            self.read("durations.txt"),
        )
        warnings = self.warnings(result)
        self.assertEqual(len(warnings), 1, result.stdout)
        self.assertIn("QuarantineTests/testDiscardAHeldAsideVersion ended with no result (a run", warnings[0])
        self.assertIn("its duration is unknown", warnings[0])
        summary = self.read("summary.md")
        self.assertIn("1 of 2 tests went over it or ended with no result.", summary)
        self.assertIn("| `QuarantineTests/testDiscardAHeldAsideVersion` ⚠ | 1 | ? | ? | 600 s | unknown |", summary)

    def test_the_summary_has_a_row_per_test(self):
        self.helper(LOG)
        summary = self.read("summary.md")
        self.assertIn("### UI-test durations: iOS", summary)
        self.assertIn("2 of 3 tests went over it or ended with no result.", summary)
        self.assertIn(
            "| `VaultSharingTests/testInviteWithAVaultSharingCode` ⚠ | 1 | 250.1 s | 250.1 s | 600 s | 41.7% | 5 | 3 |",
            summary,
        )
        self.assertIn(
            "| `DeviceRevocationTests/testRevoke` ⚠ | 2 | 375 s | 600 s | 600 s | exceeded | 0 | 0 |", summary
        )
        self.assertIn("| `QuarantineTests/testDiscardAHeldAsideVersion` | 1 | 100 s |", summary)
        self.assertNotIn("AutoFillSettingsTests", summary)

    def test_lines_append_to_the_file_the_task_empties(self):
        self.helper(LOG)
        self.helper(CURRENT_LOG)
        self.assertEqual(len(self.read("durations.txt").splitlines()), 5)

    def test_a_name_cannot_start_a_workflow_command_of_its_own(self):
        forged = "x%0A::error::forged"
        log = LOG.replace("testInviteWithAVaultSharingCode", forged)
        result = self.helper(log)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.warnings(result)), 2, result.stdout)
        self.assertFalse([line for line in result.stdout.splitlines() if line.startswith("::error")], result.stdout)
        self.assertIn("x%250A::error::forged", self.warnings(result)[0])

    def test_an_unreadable_log_is_a_warning_and_no_failure(self):
        self.write("summary.md", "")
        result = self.run_process([sys.executable, "-I", HELPER, "--platform", "iOS", "--log", self.path("absent.log"),
                                   "--out", self.path("durations.txt")])  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("could not read xcodebuild's output", result.stdout)
        self.assertFalse(os.path.exists(self.path("durations.txt")))

    def test_files_it_cannot_write_are_warnings_and_no_failure(self):
        os.mkdir(self.path("a directory"))
        command = [sys.executable, "-I", HELPER, "--platform", "iOS", "--log", self.write("run.log", LOG),
                   "--out", self.path("a directory")]  # fmt: skip
        result = self.run_process(command, GITHUB_STEP_SUMMARY=self.path("a directory"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("could not write all of --out (IsADirectoryError); every line is below", result.stdout)
        self.assertIn("could not write the job summary (IsADirectoryError)", result.stdout)
        self.assertIn("UI-test durations (iOS)", result.stdout)

    def test_a_result_line_whose_number_does_not_read_is_no_result(self):
        # A test's own output can print anything, a result line with a number that is not one included.
        log = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 1).
Test Case '-[M.C t]' passed (. seconds).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (1.2.3 seconds).
"""
        result = self.helper(log)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("OnboardingTests/testUnlock ended with no result", result.stdout)

    def test_a_run_ended_by_the_next_test_s_start_says_so(self):
        log = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 1).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (1.2.3 seconds).
Test Case '-[WatchwordUITests.OnboardingTests testCreate]' started (Iteration 1 of 1).
Test Case '-[WatchwordUITests.OnboardingTests testCreate]' passed (10.0 seconds).
"""
        warnings = self.warnings(self.helper(log))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("OnboardingTests/testUnlock ended with no result (a run: the next test started)", warnings[0])
        self.assertNotIn("restarted", warnings[0])

    def test_a_long_run_and_a_lost_run_are_both_in_the_one_warning(self):
        log = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 2).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (250.0 seconds).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 2 of 2).
    t =   590.00s Tap "Unlock" Button
Restarting after unexpected exit, crash, or test timeout in OnboardingTests.testUnlock(); summary will include totals
"""
        warnings = self.warnings(self.helper(log))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("took 250 s (41.7%) of its 600 s allowance (assumed for a run that printed none)", warnings[0])
        self.assertIn("; and ended with no result (a run: the runner restarted)", warnings[0])
        self.assertIn("| `OnboardingTests/testUnlock` ⚠ | 2 | 250 s | 250 s | 600 s (2 assumed) | 41.7%, 1 unknown |",
                      self.read("summary.md"))

    def test_a_run_into_the_allowance_and_a_long_retry_are_each_their_own_run_s_numbers(self):
        """The usual case after a retry: the first run is killed at the allowance and the retry passes in 250 s. The
        warning gives the retry's 250 s beside its 42 %, never the killed run's 600 s beside it, which no run took
        (review of PR #33, round 16, M1)."""
        log = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 2).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' exceeded execution time allowance of 10 minutes.
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 2 of 2).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (250.0 seconds).
"""
        warnings = self.warnings(self.helper(log))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("exceeded its 600 s allowance; and took 250 s (41.7%) of its 600 s allowance (assumed for a "
                      "run that printed none)", warnings[0])  # fmt: skip
        self.assertNotIn("took 600 s", warnings[0])

    def test_runs_under_different_allowances_are_each_named_with_their_own(self):
        """A first run whose ALLOWANCE line was lost (its limit xcodebuild's word when it stopped it, else assumed) and
        a retry that printed 300: each clause gives the allowance of the runs it is about, and the table both (review
        of PR #33, rounds 17 and 18)."""
        log = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 2).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' exceeded execution time allowance of 10 minutes.
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 2 of 2).
ALLOWANCE 300 [-[OnboardingTests testUnlock]]
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (150.0 seconds).
"""
        warnings = self.warnings(self.helper(log))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("exceeded its 600 s allowance; and took 150 s (50.0%) of its 300 s allowance", warnings[0])
        self.assertIn("| `OnboardingTests/testUnlock` ⚠ | 2 | 375 s | 600 s | 300 to 600 s | exceeded |",
                      self.read("summary.md"))  # fmt: skip
        lost = log.replace("exceeded execution time allowance of 10 minutes.", "started (Iteration 9 of 9).", 1)
        lost = lost.replace("Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 9 of 9).",
                            "Restarting after unexpected exit, crash, or test timeout")
        warnings = self.warnings(self.helper(lost))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("took 150 s (50.0%) of its 300 s allowance; and ended with no result (a run: the runner "
                      "restarted)", warnings[0])  # fmt: skip
        self.assertIn("kept its margin under its 600 s allowance (assumed for a run that printed none); the rule",
                      warnings[0])  # fmt: skip
        # The long run is not the last: its own allowance, not the last run's, stands beside its share.
        later = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 2).
ALLOWANCE 300 [-[OnboardingTests testUnlock]]
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (150.0 seconds).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 2 of 2).
ALLOWANCE 600 [-[OnboardingTests testUnlock]]
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (100.0 seconds).
"""
        warnings = self.warnings(self.helper(later))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("took 150 s (50.0%) of its 300 s allowance", warnings[0])

    def test_a_stopped_run_is_measured_against_the_limit_xcodebuild_names(self):
        """xcodebuild names the limit a run it stopped had; no lost or late ALLOWANCE line (the one a killed runner is
        likeliest to lose) or default replaces it (review of PR #33, round 18, L1)."""
        log = ("Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 1).\n"
               "Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' exceeded execution time allowance of 5 "
               "minutes. Test failed.\n")  # fmt: skip
        result = self.helper(log)
        self.assertIn("OnboardingTests/testUnlock exceeded its 300 s allowance, 0 activities",
                      self.read("durations.txt"))  # fmt: skip
        self.assertNotIn("assumed", result.stdout)
        self.assertIn("| 1 | 300 s | 300 s | 300 s | exceeded |", self.read("summary.md"))
        # xcodebuild's word wins over a printed number too.
        os.remove(self.path("durations.txt"))
        printed = "(Iteration 1 of 1).\nALLOWANCE 600 [-[OnboardingTests testUnlock]]\n"
        self.helper(log.replace("(Iteration 1 of 1).\n", printed))
        self.assertIn("exceeded its 300 s allowance", self.read("durations.txt"))

    def test_the_table_s_longest_and_largest_share_are_each_their_own_maximum(self):
        """A 250 s run under 600 s (41.7%) and a 150 s run under 300 s (50%): the longest run and the largest share are
        different runs, and the table names its columns for what they are (review of PR #33, round 18, L2)."""
        log = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 2).
ALLOWANCE 600 [-[OnboardingTests testUnlock]]
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (250.0 seconds).
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 2 of 2).
ALLOWANCE 300 [-[OnboardingTests testUnlock]]
Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (150.0 seconds).
"""
        self.helper(log)
        summary = self.read("summary.md")
        self.assertIn("| Test | Runs | Typical | Longest | Allowance | Largest share | Activities | Queries |", summary)
        self.assertIn("Longest and Largest share are each the most of any run", summary)
        self.assertIn("| `OnboardingTests/testUnlock` ⚠ | 2 | 200 s | 250 s | 300 to 600 s | 50.0% |", summary)

    def test_a_margin_is_never_rounded_away(self):
        """200.4 s of 600 s is 33.4 %, over the line, and read "200 s (33%)" against "at most 33%"; a 599.6 s pass read
        "600 s of 600 s (100%)" (review of PR #33, round 18, L3)."""
        log = START.replace("Iteration 1 of 1", "Iteration 1 of 2") + (
            "ALLOWANCE 600 [-[OnboardingTests testUnlock]]\n"
            "Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' passed (200.4 seconds).\n")
        warnings = self.warnings(self.helper(log))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("took 200.4 s (33.4%) of its 600 s allowance; the rule is at most 33.3%", warnings[0])
        os.remove(self.path("durations.txt"))
        self.helper(log.replace("(200.4 seconds)", "(599.6 seconds)"))
        self.assertIn("testUnlock 599.6 s of 600 s (99.9%)", self.read("durations.txt"))

    def test_every_allowance_and_every_cause_is_named_once(self):
        """Three lost runs under three allowances name all three; two runs lost the same way name the cause once
        (review of PR #33, round 18, N2)."""
        restart = "Restarting after unexpected exit, crash, or test timeout\n"
        log = ""
        for allowance in ("60", "120", "300"):
            log += START + f"ALLOWANCE {allowance} [-[OnboardingTests testUnlock]]\n" + restart
        warnings = self.warnings(self.helper(log))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("(3 runs: the runner restarted)", warnings[0])
        self.assertIn("under its 60 s, 120 s and 300 s allowances;", warnings[0])

    def test_the_number_printed_above_the_ceiling_is_the_one_named(self):
        # 901 is what the test asked for; the rounding to 960 is XCTest's and never what the warning reports.
        result = self.helper(CURRENT_LOG.replace("ALLOWANCE 300", "ALLOWANCE 901"))
        self.assertIn("printed an allowance of 901 s, above xcodebuild's ceiling of 600 s", result.stdout)

    def test_a_run_the_log_ends_in_says_so(self):
        log = """Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' started (Iteration 1 of 1).
    t =    12.00s Tap "Unlock" Button
"""
        warnings = self.warnings(self.helper(log))
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("OnboardingTests/testUnlock ended with no result (a run: the log ends)", warnings[0])

    def test_a_printed_allowance_is_measured_as_xctest_rounds_it(self):
        """XCTest rounds `executionTimeAllowance` up to a whole minute, at least one: a printed 90 ran under 120 s and a
        printed 0 under 60 s, not under the default (review of PR #33, round 16, L2). `allowance(_:)` refuses both;
        this is for a number that got past it."""
        # 61 rounds down to a minute but XCTest rounds it up: the case that tells the two apart.
        for printed, expected in (("90", "50 s of 120 s (41.7%)"), ("61", "50 s of 120 s (41.7%)"),
                                  ("0", "50 s of 60 s (83.3%)")):  # fmt: skip
            with self.subTest(printed=printed):
                log = CURRENT_LOG.replace("ALLOWANCE 300", "ALLOWANCE " + printed).replace("(90.5 ", "(50.0 ")
                self.assertIn("ALLOWANCE " + printed + " ", log)
                if os.path.exists(self.path("durations.txt")):
                    os.remove(self.path("durations.txt"))
                self.helper(log)
                self.assertIn("OnboardingTests/testUnlock " + expected, self.read("durations.txt"))

    def test_an_unexpected_error_is_a_warning_and_exit_0(self):
        # The helper's source run into a fresh module (no bytecode written), its reader made to raise what nothing
        # expects.
        helper = types.ModuleType("test_durations")
        with open(HELPER, encoding="utf-8") as handle:
            exec(compile(handle.read(), HELPER, "exec"), helper.__dict__)

        def broken(path):
            raise RuntimeError("unexpected")

        helper.read_runs = broken
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = helper.main(["--platform", "iOS", "--log", self.write("run.log", LOG),
                                  "--out", self.path("durations.txt")])  # fmt: skip
        self.assertEqual(status, 0)
        self.assertIn("::warning::iOS: test-durations.py stopped on an unexpected RuntimeError", printed.getvalue())

    def test_wrong_arguments_are_refused(self):
        for arguments in (["--default-allowance", "0"], ["--maximum-allowance", "0"], ["--warn-share", "0"],
                          ["--warn-share", "2"]):  # fmt: skip
            with self.subTest(arguments=arguments):
                self.assertEqual(self.helper(LOG, *arguments).returncode, 2)


class AppTestDurationTests(AppTaskTestCase):
    """The task: after each scheme's tests, whatever their result, with the output kept."""

    def setUp(self):
        super().setUp()
        self.install("xcrun", FAKE_XCRUN)
        self.write("xcrun.log", "")
        self.write("summary.md", "")
        self.write("output.txt", LOG)

    def run_task(self, **environment):
        environment.setdefault("usage_simulator", "0000-SIM")
        return self.task("test", usage_platform="ios", STUB_OUTPUT=self.path("output.txt"),
                         STUB_XCRUN_LOG=self.path("xcrun.log"), GITHUB_STEP_SUMMARY=self.path("summary.md"),
                         STUB_TESTS_JSON=self.write("tests.json", json.dumps(TREE)),
                         usage_known_flakes=self.write("known-flakes.txt", known_flakes()), **environment)  # fmt: skip

    def test_the_task_writes_the_report_beside_the_bundles(self):
        self.write("TestResults/test-durations.txt", "an earlier run's line\n")
        result = self.run_task(usage_results="TestResults")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = self.read("TestResults", "test-durations.txt").splitlines()
        self.assertEqual(len(lines), 4, lines)
        self.assertTrue(all(line.startswith("iOS: ") for line in lines), lines)
        self.assertIn("::warning title=UI test near its allowance::iOS: VaultSharingTests/", result.stdout)
        self.assertIn("### UI-test durations: iOS", self.read("summary.md"))

    def test_a_repeat_is_reported_too(self):
        result = self.run_task(usage_results="TestResults", usage_repeat="3")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.read("TestResults", "test-durations.txt").splitlines()), 4)

    def test_a_printed_allowance_above_the_ceiling_is_reported_against_it(self):
        log = LOG.replace("ALLOWANCE 600 [-[VaultSharingTests", "ALLOWANCE 1800 [-[VaultSharingTests")
        self.write("output.txt", log)
        result = self.run_task(usage_results="TestResults")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("testInviteWithAVaultSharingCode 250.1 s of 600 s (41.7%)",
                      self.read("TestResults", "test-durations.txt"))  # fmt: skip
        self.assertIn("printed an allowance of 1800 s", result.stdout)

    def test_the_ceiling_is_the_default_allowance(self):
        """No test may set itself more than the 600 s the rule's third is measured from (docs/04-test-plan.md §5.2)."""
        self.run_task(usage_results="TestResults")
        for call in self.calls():
            if "-maximum-test-execution-time-allowance" in call:
                index = call.index("-maximum-test-execution-time-allowance")
                self.assertEqual(call[index + 1], "600")
                self.assertEqual(call[call.index("-default-test-execution-time-allowance") + 1], "600")
                break
        else:
            self.fail("no xcodebuild call set the allowances")


if __name__ == "__main__":
    unittest.main()
