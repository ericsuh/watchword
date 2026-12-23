"""`mise run test` and `test:adversarial` re-run once, alone, the package tests that failed (mise-tasks/test/rerun.sh,
mise-tasks/test/rerun.py), and report each that passed only then as flaky; such a pass leaves the task green only for a
test the known-flakes list names with its root-cause branch, and never for an adversarial test, whose re-run is
diagnosis; a failure that cannot be pinned to named tests is not re-run, and the gates that both frameworks and every
adversarial suite ran read the first run.

The fixtures' console lines and xUnit files are trimmed from a real run (Swift 6.4 on Linux, `swift test --parallel
--xunit-output`, two planted failures): Swift Testing writes `<file stem>-swift-testing.xml`, one `<testsuite>` per
test product, and its console names a test only by its display name."""

import contextlib
import datetime
import importlib.util
import io
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

TEST_TASK = os.path.join(support.ROOT, "mise-tasks", "test", "_default")
ADVERSARIAL_TASK = os.path.join(support.ROOT, "mise-tasks", "test", "adversarial")
LONG_TASK = os.path.join(support.ROOT, "mise-tasks", "test", "long")
RERUN = os.path.join(support.ROOT, "mise-tasks", "test", "rerun.py")
KNOWN_FLAKES = os.path.join(support.ROOT, "mise-tasks", "test", "known-flakes.txt")
KNOWN_FLAKES_MODULE = os.path.join(support.ROOT, "mise-tasks", "test", "known_flakes.py")
SUITE_LIST = os.path.join(support.ROOT, "mise-tasks", "test", "adversarial-suites.txt")
TODAY = datetime.datetime.now(datetime.timezone.utc).date()


def days_ago(days):
    return (TODAY - datetime.timedelta(days=days)).isoformat()

# Each call takes the next run from $STUB_HOME/runs.json: what it prints, its exit status, and the two xUnit files
# (null: not written). Every call's arguments go to $STUB_HOME/calls.jsonl.
FAKE_SWIFT = r'''#!/usr/bin/env python3
import json, os, sys
home = os.environ["STUB_HOME"]
arguments = sys.argv[1:]
with open(os.path.join(home, "calls.jsonl"), "a") as handle:
    handle.write(json.dumps(arguments) + "\n")
with open(os.path.join(home, "runs.json")) as handle:
    runs = json.load(handle)
counter = os.path.join(home, "counter")
number = int(open(counter).read()) if os.path.exists(counter) else 0
open(counter, "w").write(str(number + 1))
run = runs[number]
if "--xunit-output" in arguments:
    xunit = arguments[arguments.index("--xunit-output") + 1]
    stem, extension = os.path.splitext(xunit)
    for key, path in (("xctest", xunit), ("swift_testing", stem + "-swift-testing" + extension)):
        if run.get(key) is not None:
            open(path, "w").write(run[key])
sys.stdout.write(run["output"])
sys.exit(run.get("status", 0))
'''


def areas():
    with open(SUITE_LIST, encoding="utf-8") as handle:
        return [line for line in handle.read().splitlines() if line and not line.startswith(("#", "darwin: "))]


def suites_passed(but=()):
    return "".join(f'✔ Suite "Adversarial: {area}" passed after 0.100 seconds.\n' for area in areas() if area not in but)


def xunit(*cases):
    """An xUnit file of (classname, name, outcome) cases, outcome "passed", "failed" or "skipped"."""
    body = ""
    for classname, name, outcome in cases:
        body += f'    <testcase classname="{classname}" name="{name}" time="0.001"'
        if outcome == "failed":
            body += '>\n      <failure message="Expectation failed: Bool(false) (error): planted"/>\n    </testcase>\n'
        elif outcome == "skipped":
            body += ">\n      <skipped/>\n    </testcase>\n"
        else:
            body += "/>\n"
    return ('<?xml version="1.0" encoding="utf-8"?>\n<testsuites>\n  <testsuite name="TestResults" errors="0" '
            f'tests="{len(cases)}" failures="0" skipped="0" time="0.1">\n{body}  </testsuite>\n</testsuites>\n')


EMPTY_XCTEST = xunit()
XCTEST_RAN = "[1/40] Testing WatchwordMatchingTests.ItemRankerTests/testRetailSiteOffersOnlyRetailAccount\n"
UNLOCK = ("WatchwordSyncTests.AutoSyncPolicyTests", "unlock()")
UNLOCK_TITLE = "an unlock syncs at once, whatever else is pending"
TRUNCATED = ("WatchwordAdversarialTests.AdversarialArchiveTests", "truncated()")
TRUNCATED_TITLE = "a truncated archive is refused before any derivation, wherever it is cut"


def failed_test(title, suite, failed=True):
    if not failed:
        return f'✔ Test "{title}" passed after 0.001 seconds.\n✔ Suite "{suite}" passed after 0.002 seconds.\n'
    return (f'✘ Test "{title}" recorded an issue at AutoSyncPolicyTests.swift:26:9: Expectation failed: Bool(false)\n'
            f'✘ Test "{title}" failed after 0.001 seconds with 1 issue.\n'
            f'✘ Suite "{suite}" failed after 0.002 seconds with 1 issue.\n')


def run_started(body, tests=11, failed=False):
    word = "failed" if failed else "passed"
    return f"◇ Test run started.\n{body}{'✘' if failed else '✔'} Test run with {tests} tests in 2 suites {word} after 0.007 seconds.\n"


def first_run_failing_unlock(adversarial_failure=False):
    """The whole package's run: XCTest ran, every adversarial suite passed, AutoSyncPolicyTests/unlock() failed (and,
    if asked, the archive suite's truncated() too)."""
    sync = run_started(failed_test(UNLOCK_TITLE, "Automatic sync policy"), failed=True)
    if adversarial_failure:
        adversarial = run_started(failed_test(TRUNCATED_TITLE, "Adversarial: encrypted Watchword archive")
                                  + suites_passed(but=("encrypted Watchword archive",)), tests=900, failed=True)
    else:
        adversarial = run_started(suites_passed(), tests=900)
    note = "Note: Some test targets reported failures:\n  - WatchwordSyncTests (Swift Testing)\n"
    cases = [UNLOCK + ("failed",), ("WatchwordSyncTests.AutoSyncPolicyTests", "backoff()", "passed")]
    if adversarial_failure:
        note += "  - WatchwordAdversarialTests (Swift Testing)\n"
    cases.append(TRUNCATED + ("failed" if adversarial_failure else "passed",))
    return {"output": XCTEST_RAN + sync + adversarial + note, "status": 1, "xctest": EMPTY_XCTEST,
            "swift_testing": xunit(*cases)}


def retry_run(*results):
    """The re-run: (case, title, suite, passed) for each retried test."""
    output = ""
    cases = []
    for case, title, suite, passed in results:
        output += run_started(failed_test(title, suite, failed=not passed), tests=1, failed=not passed)
        cases.append(case + ("passed" if passed else "failed",))
    return {"output": output, "status": 0 if all(r[3] for r in results) else 1, "xctest": EMPTY_XCTEST,
            "swift_testing": xunit(*cases)}


class PackageRetryTestCase(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("swift", FAKE_SWIFT)
        self.install("uname", "#!/bin/sh\necho Linux\n")
        self.environment["STUB_HOME"] = self.scratch
        self.write("summary.md", "")
        # The fixtures' flaky tests, listed with made-up root-cause branches; a test overwrites it to list fewer.
        self.write("known-flakes.txt",
                   f"WatchwordSyncTests.AutoSyncPolicyTests/unlock() claude/flake-unlock added={TODAY}\n"
                   f"WatchwordMatchingTests.ItemRankerTests/testRetailSiteOffersOnlyRetailAccount #42 added={TODAY}\n")

    def task(self, script, runs, **usage):
        self.write("runs.json", json.dumps(runs))
        environment = {"GITHUB_STEP_SUMMARY": self.path("summary.md"), "usage_known_flakes": self.path("known-flakes.txt")}
        if script == TEST_TASK:
            environment.update(usage_log="test-output.log", usage_flaky_file="flaky-tests.txt")
        else:
            environment.update(usage_log="adversarial.log", usage_flaky_file="adversarial-flaky-tests.txt")
        environment.update(usage)
        return self.run_process(["bash", script], **environment)

    def calls(self):
        if not os.path.exists(self.path("calls.jsonl")):
            return []
        with open(self.path("calls.jsonl"), encoding="utf-8") as handle:
            return [json.loads(line) for line in handle]

    def retry_filter(self):
        (_, retry) = self.calls()
        return retry[retry.index("--filter") + 1]


class PackageTestRetryTests(PackageRetryTestCase):
    def test_a_test_that_passed_only_on_its_re_run_is_reported_three_ways_and_the_task_passes(self):
        result = self.task(TEST_TASK, [first_run_failing_unlock(),
                                       retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::warning title=Flaky test::package tests: WatchwordSyncTests.AutoSyncPolicyTests/unlock() "
                      "passed only on retry (a known flake; root cause: claude/flake-unlock)", result.stdout)
        self.assertNotIn("::error", result.stdout)
        self.assertEqual(self.read("flaky-tests.txt"), "package tests: WatchwordSyncTests.AutoSyncPolicyTests/unlock()\n")
        summary = self.read("summary.md")
        self.assertIn("Flaky tests (passed only on retry)", summary)
        self.assertIn("`WatchwordSyncTests.AutoSyncPolicyTests/unlock()`: known flake, root cause `claude/flake-unlock`",
                      summary)

    def test_the_re_run_writes_no_bytecode_beside_the_scripts(self):
        """rerun.py loads known_flakes.py by path; under `python3 -I` only -B keeps that import from writing
        mise-tasks/test/__pycache__ (merge-gate review of PR #26, round 3)."""
        tasks = self.copy_of_tasks("test")
        runs = [first_run_failing_unlock(), retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))]
        result = self.task(os.path.join(tasks, "test", "_default"), runs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("passed only on retry (a known flake", result.stdout)
        self.assertNoBytecode(tasks)

    def test_a_retried_pass_of_a_test_not_on_the_list_fails_and_says_what_to_do(self):
        """A new flake blocks the pull request that met it (merge-gate review of PR #26: otherwise a flake the pull
        request itself brought goes green with probability 1 - p squared), and is still reported three ways."""
        self.write("known-flakes.txt", "# nothing listed\n")
        result = self.task(TEST_TASK, [first_run_failing_unlock(),
                                       retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error title=Flaky test::package tests: WatchwordSyncTests.AutoSyncPolicyTests/unlock() passed "
                      "only on retry, which does not count: it is not in " + self.path("known-flakes.txt") +
                      ". Fix it at its root cause, or add it there with the branch or issue that fixes it", result.stdout)
        self.assertEqual(self.read("flaky-tests.txt"), "package tests: WatchwordSyncTests.AutoSyncPolicyTests/unlock()\n")
        self.assertIn("`WatchwordSyncTests.AutoSyncPolicyTests/unlock()`: **not listed: fails the run**",
                      self.read("summary.md"))

    def test_an_entry_past_its_date_no_longer_counts(self):
        """Merge-gate review of PR #26, round 2: an entry excused a retried pass for as long as it stayed. Now it
        counts for 14 days from its date, and a renewal with a reason starts them again."""
        for line, counts in ((f"added={days_ago(15)}", False), (f"added={days_ago(14)}", True),
                             (f"added={days_ago(40)} renewed={days_ago(3)} the fix waits on #12", True),
                             (f"added={days_ago(40)} renewed={days_ago(20)} the fix waits on #12", False)):
            with self.subTest(line=line):
                self.write("known-flakes.txt",
                           f"WatchwordSyncTests.AutoSyncPolicyTests/unlock() claude/flake-unlock {line}\n")
                for name in ("counter", "calls.jsonl", "summary.md"):
                    if os.path.exists(self.path(name)):
                        os.remove(self.path(name))
                result = self.task(TEST_TASK, [first_run_failing_unlock(),
                                               retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))])
                if counts:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    continue
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("passed only on retry, which does not count: an entry past its date: "
                              "WatchwordSyncTests.AutoSyncPolicyTests/unlock(): its known-flakes entry is",
                              result.stdout)
                self.assertIn("past the 14-day limit. Fix the root cause (claude/flake-unlock) and remove the line, "
                              f"or renew it: append `renewed={TODAY} <why it is not fixed yet>`", result.stdout)
                self.assertIn("**listed, but its entry has expired: fails the run**", self.read("summary.md"))

    def test_a_list_that_cannot_be_read_fails_rather_than_counting_as_empty_and_fine(self):
        for text in ("WatchwordSyncTests.AutoSyncPolicyTests/unlock()\n",
                     "WatchwordSyncTests.AutoSyncPolicyTests/unlock() not a branch\n", None):
            with self.subTest(text=text):
                if text is None:
                    os.remove(self.path("known-flakes.txt"))
                else:
                    self.write("known-flakes.txt", text)
                for name in ("counter", "calls.jsonl"):
                    if os.path.exists(self.path(name)):
                        os.remove(self.path(name))
                result = self.task(TEST_TASK, [first_run_failing_unlock(),
                                               retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("the known-flakes list cannot be used", result.stdout)

    def test_the_re_run_selects_exactly_the_failed_tests_without_building(self):
        self.task(TEST_TASK, [first_run_failing_unlock(),
                              retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))])
        first, retry = self.calls()
        self.assertNotIn("--skip-build", first)
        self.assertIn("--skip-build", retry)
        self.assertIn("--parallel", retry)
        self.assertEqual(retry.count("--filter"), 1)
        selected = re.compile(self.retry_filter())
        self.assertTrue(selected.search("WatchwordSyncTests.AutoSyncPolicyTests/unlock()"))
        self.assertTrue(selected.search("WatchwordSyncTests.AutoSyncPolicyTests/unlock()/AutoSyncPolicyTests.swift:20:5"))
        for other in ("WatchwordSyncTests.AutoSyncPolicyTests/unlockLater()",
                      "WatchwordSyncTests.AutoSyncPolicyTests/backoff()",
                      "XWatchwordSyncTests.AutoSyncPolicyTests/unlock()",
                      "WatchwordSyncTestsAAutoSyncPolicyTests/unlock()"):
            self.assertIsNone(selected.search(other), other)

    def test_the_re_run_does_not_widen_to_the_caller_s_filter(self):
        result = self.task(TEST_TASK, [first_run_failing_unlock(),
                                       retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))],
                           usage_filter="WatchwordSyncTests")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        first, retry = self.calls()
        self.assertEqual(first[first.index("--filter") + 1], "WatchwordSyncTests")
        self.assertEqual(retry.count("--filter"), 1)
        self.assertNotEqual(self.retry_filter(), "WatchwordSyncTests")

    def test_a_second_failure_fails_the_task_and_names_the_test(self):
        result = self.task(TEST_TASK, [first_run_failing_unlock(),
                                       retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", False))])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::package tests: WatchwordSyncTests.AutoSyncPolicyTests/unlock() failed again on its "
                      "re-run", result.stdout)
        self.assertNotIn("Flaky test", result.stdout)
        self.assertFalse(os.path.exists(self.path("flaky-tests.txt")))

    def test_a_retried_test_the_re_run_did_not_run_fails(self):
        retry = retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))
        retry["swift_testing"] = xunit()
        result = self.task(TEST_TASK, [first_run_failing_unlock(), retry])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("unlock() did not run again on its re-run", result.stdout)

    def test_a_retried_test_the_re_run_skipped_fails(self):
        retry = retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))
        retry["swift_testing"] = xunit(UNLOCK + ("skipped",))
        result = self.task(TEST_TASK, [first_run_failing_unlock(), retry])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("unlock() was skipped on its re-run", result.stdout)

    def test_a_re_run_that_crashed_fails_even_if_its_file_says_passed(self):
        retry = retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))
        retry["output"] += "◇ Test run started.\n"
        result = self.task(TEST_TASK, [first_run_failing_unlock(), retry])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("a Swift Testing run in the re-run did not finish", result.stdout)

    def test_an_xctest_failure_is_re_run_by_its_class_and_method(self):
        first = first_run_failing_unlock()
        first["swift_testing"] = xunit(("WatchwordSyncTests.AutoSyncPolicyTests", "unlock()", "passed"),
                                       TRUNCATED + ("passed",))
        first["output"] = first["output"].replace(failed_test(UNLOCK_TITLE, "Automatic sync policy"), "").replace(
            "WatchwordSyncTests (Swift Testing)", "WatchwordMatchingTests (XCTest)")
        first["xctest"] = xunit(("WatchwordMatchingTests.ItemRankerTests", "testRetailSiteOffersOnlyRetailAccount",
                                 "failed"), ("WatchwordMatchingTests.ItemRankerTests", "testAWS", "passed"))
        retry = {"output": "[1/1] Testing WatchwordMatchingTests.ItemRankerTests/testRetailSiteOffersOnlyRetailAccount\n",
                 "status": 0, "swift_testing": xunit(),
                 "xctest": xunit(("WatchwordMatchingTests.ItemRankerTests", "testRetailSiteOffersOnlyRetailAccount",
                                  "passed"))}
        result = self.task(TEST_TASK, [first, retry])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.retry_filter(),
                         r"(^WatchwordMatchingTests\.ItemRankerTests/testRetailSiteOffersOnlyRetailAccount$)")
        self.assertIn("WatchwordMatchingTests.ItemRankerTests/testRetailSiteOffersOnlyRetailAccount passed only on "
                      "retry", result.stdout)

    def test_no_retry_runs_once(self):
        result = self.task(TEST_TASK, [first_run_failing_unlock()], usage_no_retry="true")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertNotIn("re-run", result.stdout)

    def test_a_pass_is_not_re_run(self):
        run = first_run_failing_unlock()
        run.update(status=0, output=XCTEST_RAN + run_started("", tests=11) + run_started(suites_passed(), tests=900))
        result = self.task(TEST_TASK, [run])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertFalse(os.path.exists(self.path("flaky-tests.txt")))


class UnaccountedFailureTests(PackageRetryTestCase):
    """A failure that cannot be pinned to named tests is never re-run: a re-run of what it can name would pass and
    hide the rest."""

    def assert_not_re_run(self, first, reason):
        result = self.task(TEST_TASK, [first])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 1, "no re-run")
        self.assertIn("nothing was re-run", result.stdout)
        self.assertIn(reason, result.stderr)

    def test_a_run_that_did_not_finish_a_crash(self):
        first = first_run_failing_unlock()
        first["output"] = first["output"].replace("✘ Test run with 11 tests in 2 suites failed after 0.007 seconds.\n", "")
        self.assert_not_re_run(first, "did not finish")

    def test_a_failed_test_the_xunit_file_does_not_name(self):
        first = first_run_failing_unlock()
        first["swift_testing"] = None
        self.assert_not_re_run(first, "the output shows 1 failed Swift Testing tests and the xUnit file names 0")

    def test_a_file_an_earlier_run_left_does_not_stand_for_this_one(self):
        self.write("test-output.xunit-swift-testing.xml", xunit(UNLOCK + ("failed",)))
        first = first_run_failing_unlock()
        first["swift_testing"] = None
        self.assert_not_re_run(first, "the xUnit file names 0")

    def test_a_failure_outside_any_test_a_build_failure(self):
        self.assert_not_re_run({"output": "error: compile command failed\n", "status": 1}, "no failed test is named")

    def test_a_target_that_reported_failures_without_a_named_failed_test(self):
        first = first_run_failing_unlock()
        first["output"] += "  - WatchwordMatchingTests (XCTest)\n"
        self.assert_not_re_run(first, "WatchwordMatchingTests (XCTest) reported failures")

    def test_more_failures_than_a_flake(self):
        first = first_run_failing_unlock()
        names = [f"test{number}()" for number in range(21)]
        first["swift_testing"] = xunit(*[("WatchwordSyncTests.AutoSyncPolicyTests", name, "failed") for name in names])
        first["output"] = first["output"].replace(
            failed_test(UNLOCK_TITLE, "Automatic sync policy"),
            "".join(f'✘ Test {name} failed after 0.001 seconds with 1 issue.\n' for name in names))
        self.assert_not_re_run(first, "21 tests failed, more than the 20")

    def test_a_name_that_cannot_be_selected_exactly(self):
        first = first_run_failing_unlock()
        first["swift_testing"] = xunit(("WatchwordSyncTests.AutoSyncPolicyTests", "unlock() || .*", "failed"))
        self.assert_not_re_run(first, "cannot select")


class AdversarialSuitesAcrossTheRetryTests(PackageRetryTestCase):
    """A re-run never turns a failed adversarial (security) test green (merge-gate review of PR #26): it runs, for
    diagnosis, and the task fails whatever it showed. `lockWinsDuringArchiveDerivation`, a known flake, is the test of
    "lock() always wins": a change that makes the lock lose the race some of the time would otherwise merge with a
    warning."""

    def test_an_adversarial_test_that_passed_on_its_re_run_still_fails_the_task(self):
        retry = {"output": run_started(failed_test(UNLOCK_TITLE, "Automatic sync policy", failed=False), tests=1)
                 + run_started(failed_test(TRUNCATED_TITLE, "Adversarial: encrypted Watchword archive", failed=False),
                               tests=1),
                 "status": 0, "xctest": EMPTY_XCTEST,
                 "swift_testing": xunit(UNLOCK + ("passed",), TRUNCATED + ("passed",))}
        result = self.task(TEST_TASK, [first_run_failing_unlock(adversarial_failure=True), retry])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 2, "the re-run ran, for diagnosis")
        self.assertIn("::error title=Flaky test::package tests: WatchwordAdversarialTests.AdversarialArchiveTests/"
                      "truncated() passed only on retry, which does not count: an adversarial (security) test",
                      result.stdout)
        self.assertIn("::warning title=Flaky test::package tests: WatchwordSyncTests.AutoSyncPolicyTests/unlock() "
                      "passed only on retry (a known flake", result.stdout)
        self.assertIn("**adversarial: fails the run**", self.read("summary.md"))
        self.assertEqual(self.read("flaky-tests.txt").splitlines(), [
            "package tests: WatchwordAdversarialTests.AdversarialArchiveTests/truncated()",
            "package tests: WatchwordSyncTests.AutoSyncPolicyTests/unlock()"])

    def test_listing_an_adversarial_test_does_not_make_its_re_run_count(self):
        self.write("known-flakes.txt",
                   f"WatchwordAdversarialTests.AdversarialArchiveTests/truncated() claude/flake-x added={TODAY}\n"
                   f"WatchwordSyncTests.AutoSyncPolicyTests/unlock() claude/flake-unlock added={TODAY}\n")
        retry = {"output": run_started(failed_test(TRUNCATED_TITLE, "Adversarial: encrypted Watchword archive",
                                                   failed=False), tests=1),
                 "status": 0, "xctest": EMPTY_XCTEST, "swift_testing": xunit(TRUNCATED + ("passed",))}
        first = first_run_failing_unlock(adversarial_failure=True)
        first["swift_testing"] = xunit(TRUNCATED + ("failed",))
        first["output"] = first["output"].replace(failed_test(UNLOCK_TITLE, "Automatic sync policy"), "")
        first["output"] = first["output"].replace("  - WatchwordSyncTests (Swift Testing)\n", "")
        result = self.task(TEST_TASK, [first, retry])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("is an adversarial (security) test, which a retry never passes", result.stdout)

    def test_the_suite_check_alone_refuses_a_suite_that_failed_whatever_its_re_run_showed(self):
        """The same rule, held a second time: check_adversarial_suites, given a re-run log in which the suite passed."""
        first = first_run_failing_unlock(adversarial_failure=True)["output"]
        retry = run_started(failed_test(TRUNCATED_TITLE, "Adversarial: encrypted Watchword archive", failed=False),
                            tests=1)
        self.write("first.log", first)
        self.write("retry.log", retry)
        script = os.path.join(support.ROOT, "mise-tasks", "test", "adversarial-suites.sh")
        result = self.run_process(["bash", "-c", f'source "{script}"; check_adversarial_suites first.log retry.log'])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::Adversarial suite failed: encrypted Watchword archive", result.stdout)
        self.assertIn("diagnosis only", result.stdout)

    def test_without_its_re_run_a_failed_suite_is_an_error(self):
        result = self.task(TEST_TASK, [first_run_failing_unlock(adversarial_failure=True)], usage_no_retry="true")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 1)

    def test_a_re_run_that_does_not_show_the_suite_passing_does_not_count(self):
        retry = {"output": run_started("", tests=2), "status": 0, "xctest": EMPTY_XCTEST,
                 "swift_testing": xunit(UNLOCK + ("passed",), TRUNCATED + ("passed",))}
        result = self.task(TEST_TASK, [first_run_failing_unlock(adversarial_failure=True), retry])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("truncated() passed only on retry, which does not count: an adversarial", result.stdout)

    def test_the_adversarial_task_retries_and_checks_the_same_way(self):
        first = first_run_failing_unlock(adversarial_failure=True)
        first["output"] = first["output"].split("◇ Test run started.\n", 2)[2]
        first["output"] = "◇ Test run started.\n" + first["output"]
        first["swift_testing"] = xunit(TRUNCATED + ("failed",))
        first["output"] = first["output"].replace("  - WatchwordSyncTests (Swift Testing)\n", "")
        retry = retry_run((TRUNCATED, TRUNCATED_TITLE, "Adversarial: encrypted Watchword archive", True))
        result = self.task(ADVERSARIAL_TASK, [first, retry])
        self.assertEqual(result.returncode, 1, "a re-run never passes test:adversarial")
        self.assertIn("adversarial tests: WatchwordAdversarialTests.AdversarialArchiveTests/truncated() passed only on "
                      "retry, which does not count: an adversarial (security) test: it failed, then passed when run "
                      "alone", result.stdout)
        self.assertEqual(self.read("adversarial-flaky-tests.txt"),
                         "adversarial tests: WatchwordAdversarialTests.AdversarialArchiveTests/truncated()\n")
        first_call, retry_call = self.calls()
        self.assertEqual(first_call[first_call.index("--filter") + 1], "WatchwordAdversarialTests")
        self.assertEqual(retry_call.count("--filter"), 1)

    def test_a_test_the_adversarial_re_run_skipped_fails_the_task(self):
        first = first_run_failing_unlock(adversarial_failure=True)
        first["swift_testing"] = xunit(TRUNCATED + ("failed",))
        first["output"] = first["output"].replace(failed_test(UNLOCK_TITLE, "Automatic sync policy"), "")
        first["output"] = first["output"].replace("  - WatchwordSyncTests (Swift Testing)\n", "")
        retry = retry_run((TRUNCATED, TRUNCATED_TITLE, "Adversarial: encrypted Watchword archive", True))
        retry["output"] += '✘ Test "a truncated archive helper" skipped.\n'
        result = self.task(ADVERSARIAL_TASK, [first, retry])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("an adversarial (security) test", result.stdout)


class SkippedAdversarialTestTests(PackageRetryTestCase):
    """`mise run test` fails when a test of the security suite was skipped, as `test:adversarial` does: on macOS, where
    ci.yml runs the suite in no job of its own, this is what a disabled security test has to get past. A suite whose
    every test is disabled still prints that it passed."""

    def passing_run(self, *cases):
        return {"output": XCTEST_RAN + run_started(suites_passed(), tests=900), "status": 0, "xctest": EMPTY_XCTEST,
                "swift_testing": xunit(UNLOCK + ("passed",), *cases)}

    def test_a_run_with_no_adversarial_test_skipped_passes(self):
        result = self.task(TEST_TASK, [self.passing_run(TRUNCATED + ("passed",))])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("No test of WatchwordAdversarialTests was skipped (1 ran).", result.stdout)

    def test_a_skipped_adversarial_test_fails_the_run_and_is_named(self):
        result = self.task(TEST_TASK, [self.passing_run(TRUNCATED + ("skipped",), (TRUNCATED[0], "tampered()", "passed"))])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"::error::{'/'.join(TRUNCATED)} was skipped", result.stdout)
        self.assertNotIn("tampered()", result.stdout)

    def test_a_skipped_test_of_another_target_is_no_failure(self):
        """The Keychain round trip is skipped wherever the test process is not signed, CI's runners included; a target
        whose name merely starts as the security suite's does is another target."""
        others = (("WatchwordPlatformTests.SystemKeychainStoreTests", "roundTrip()", "skipped"),
                  ("WatchwordAdversarialTestsSupport.Helpers", "roundTrip()", "skipped"))
        result = self.task(TEST_TASK, [self.passing_run(TRUNCATED + ("passed",), *others)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_file_that_cannot_show_it_fails_the_run(self):
        for name, text in (("no adversarial test named", xunit(UNLOCK + ("passed",))), ("cut off", "<testsuites>"),
                           ("no file", None)):
            with self.subTest(file=name):
                for file in ("counter", "calls.jsonl"):
                    if os.path.exists(self.path(file)):
                        os.remove(self.path(file))
                result = self.task(TEST_TASK, [{**self.passing_run(), "swift_testing": text}])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::", result.stdout)
                self.assertIn("cannot be read", result.stdout)

    def test_a_retried_run_is_read_by_its_first_run(self):
        """The re-run holds only what failed, so it says nothing about what the first run skipped."""
        first = first_run_failing_unlock()
        first["swift_testing"] = xunit(UNLOCK + ("failed",), TRUNCATED + ("skipped",))
        result = self.task(TEST_TASK, [first, retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"::error::{'/'.join(TRUNCATED)} was skipped", result.stdout)

    def test_a_filtered_run_does_not_ask(self):
        result = self.task(TEST_TASK, [self.passing_run()], usage_filter="WatchwordSyncTests")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class LongTaskTests(support.ScriptTestCase):
    """`test:long` runs the adversarial target once: a failure there is the task's, with no re-run (CLAUDE.md, "Flaky
    tests are bugs": a re-run never passes a security test)."""

    def test_a_failure_fails_the_task_and_nothing_is_re_run(self):
        self.install("swift", '#!/bin/sh\necho "$*" >> "$STUB_LOG"\necho "Test run with 900 tests failed"\nexit 1\n')
        self.write("swift.log", "")
        result = self.run_process(["bash", LONG_TASK], STUB_LOG=self.path("swift.log"))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.read("swift.log"), "test --parallel --filter WatchwordAdversarialTests|LongRunning\n")


class KnownFlakesListTests(support.ScriptTestCase):
    """mise-tasks/test/known-flakes.txt and its parser: strict, so a wrong line is an error and never an empty list."""

    def setUp(self):
        super().setUp()
        specification = importlib.util.spec_from_file_location("known_flakes", KNOWN_FLAKES_MODULE)
        self.module = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(self.module)

    def load(self, text):
        return self.module.load(self.write("list.txt", text))

    def test_the_checked_in_list_parses_and_names_a_root_cause_for_each_test(self):
        entries = self.module.load(KNOWN_FLAKES)
        for identifier in entries:
            self.assertFalse(self.module.is_adversarial(identifier), identifier)
        # In date as of the day it was last written, whatever today is: whether it is in date today is
        # `audit:known-flakes`'s to say, in ci.yml's `scripts` job, never a script test's, which would turn red on a
        # fixed day whatever the change under test. An empty list is a valid one.
        if entries:
            written = max(entry.renewed or entry.added for entry in entries.values())
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(self.module.check(KNOWN_FLAKES, now=written), 0)
            self.assertIn("none older than 14 days", output.getvalue())

    def test_entries_and_their_matches(self):
        entries = self.load(f"# a comment\n\nWatchwordSyncTests.A/b(_:) claude/flake-b added={TODAY}\n"
                            f"WatchwordUITests/OnboardingTests/testUnlock() #7 added={TODAY}\n"
                            f"WatchwordKitTests.C/d() https://github.com/o/r/issues/12 added={days_ago(30)} "
                            f"renewed={days_ago(2)} waits on the sync rewrite\n")
        self.assertEqual(self.module.find(entries, "WatchwordSyncTests.A/b(_:)").cause, "claude/flake-b")
        self.assertEqual(self.module.find(entries, "OnboardingTests/testUnlock()").cause, "#7",
                         "xcodebuild's newer form")
        self.assertIsNone(self.module.find(entries, "WatchwordSyncTests.A/b()"))
        self.assertIsNone(self.module.find(entries, "A/b(_:)"), "only a whole component after a slash")
        renewed = self.module.find(entries, "WatchwordKitTests.C/d()")
        self.assertEqual((renewed.renewed.isoformat(), renewed.reason), (days_ago(2), "waits on the sync rewrite"))

    def test_an_entry_counts_for_14_days_from_its_later_date(self):
        entries = self.load(f"WatchwordSyncTests.A/b() claude/a added={days_ago(14)}\n"
                            f"WatchwordSyncTests.A/c() claude/a added={days_ago(15)}\n"
                            f"WatchwordSyncTests.A/d() claude/a added={days_ago(60)} renewed={days_ago(1)} "
                            "still open\n")
        expired = {name for name, entry in entries.items() if self.module.expired(entry)}
        self.assertEqual(expired, {"WatchwordSyncTests.A/c()"})
        message = self.module.expiry_message("WatchwordSyncTests.A/c()", entries["WatchwordSyncTests.A/c()"])
        self.assertIn(f"15 days old (added {days_ago(15)}), past the 14-day limit", message)
        self.assertIn("Fix the root cause (claude/a)", message)

    def test_the_audit_fails_on_an_expired_entry_and_says_what_to_do(self):
        """`mise run audit:known-flakes`, in ci.yml's `scripts` job: offline, by date, so an entry nobody renews turns
        `Required checks` red on every pull request until the flake is fixed or the entry renewed with a reason."""
        fresh = self.write("fresh.txt", f"WatchwordSyncTests.A/b() claude/a added={TODAY}\n")
        stale = self.write("stale.txt", f"WatchwordSyncTests.A/b() claude/a added={days_ago(15)}\n")
        broken = self.write("broken.txt", "WatchwordSyncTests.A/b() claude/a\n")
        script = [sys.executable, "-I", "-B", KNOWN_FLAKES_MODULE, "check"]
        result = self.run_process(script + [fresh])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 entries, none older than 14 days", result.stdout)
        result = self.run_process(script + [stale])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error title=Known flake expired::WatchwordSyncTests.A/b(): its known-flakes entry is 15 "
                      "days old", result.stdout)
        self.assertIn(f"renew it: append `renewed={TODAY} <why it is not fixed yet>`", result.stdout)
        result = self.run_process(script + [broken])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("expected", result.stdout)
        self.assertEqual(self.run_process(script).returncode, 2)
        with open(os.path.join(support.ROOT, "mise.toml"), encoding="utf-8") as handle:
            tasks = handle.read()
        self.assertIn('run = "python3 -I -B mise-tasks/test/known_flakes.py check '
                      'mise-tasks/test/known-flakes.txt"', tasks)
        self.assertRegex(tasks, r'\[tasks\.audit\]\n[^\[]*depends = \[[^\]]*"audit:known-flakes"')

    def test_wrong_lines_are_refused(self):
        added = f"added={TODAY}"
        cases = {
            "WatchwordSyncTests.A/b()\n": "expected",
            "WatchwordSyncTests.A/b() claude/flake-b\n": "expected",
            f"WatchwordSyncTests.A/b() claude/flake-b {added} extra\n": "expected",
            f"WatchwordSyncTests.A/b() main {added}\n": "is not a branch",
            f"WatchwordSyncTests.A/b() claude/flake b {added}\n": "expected",
            f"WatchwordAdversarialTests.AdversarialArchiveTests/lockWinsDuringArchiveDerivation() claude/f {added}\n":
                "adversarial",
            f"WatchwordSyncTests.A/b() claude/a {added}\nWatchwordSyncTests.A/b() claude/b {added}\n": "listed twice",
            f"not an identifier claude/a {added}\n": "is not a test identifier",
            f"WatchwordSyncTests.A/b(); claude/a {added}\n": "is not a test identifier",
            "WatchwordSyncTests.A/b() claude/a added=2026-13-01\n": "is not a date",
            "WatchwordSyncTests.A/b() claude/a added=26-1-1\n": "expected `added=YYYY-MM-DD`",
            f"WatchwordSyncTests.A/b() claude/a added={(TODAY + datetime.timedelta(days=2)).isoformat()}\n":
                "is in the future",
            f"WatchwordSyncTests.A/b() claude/a {added} renewed={TODAY}\n": "expected",
            f"WatchwordSyncTests.A/b() claude/a {added} renewed={days_ago(1)} why\n": "renewed before it was added",
            f"WatchwordSyncTests.A/b() claude/a {added} later={TODAY} why\n": "expected `renewed=YYYY-MM-DD`",
            f"WatchwordSyncTests.A/b() claude/a {added} renewed={TODAY} {'x' * 301}\n": "at most 300 characters",
        }
        for text, message in cases.items():
            with self.subTest(text=text):
                with self.assertRaises(self.module.ListError) as raised:
                    self.load(text)
                self.assertIn(message, str(raised.exception))

    def test_a_missing_list_is_an_error(self):
        with self.assertRaises(self.module.ListError):
            self.module.load(self.path("absent.txt"))


class RerunHelperTests(support.ScriptTestCase):
    """rerun.py on its own: the filter it builds."""

    def plan(self, swift_testing, output, xctest=None):
        log = self.write("run.log", output)
        self.write("run.xunit-swift-testing.xml", swift_testing)
        if xctest is not None:
            self.write("run.xunit.xml", xctest)
        return self.run_process([sys.executable, "-I", "-B", RERUN, "plan", "--log", log, "--xunit",
                                 self.path("run.xunit.xml"), "--ids", self.path("ids.txt")])

    def test_nested_types_match_either_separator(self):
        result = self.plan(xunit(("WatchwordKitTests.Outer.Inner", "case()", "failed")),
                           run_started("✘ Test case() failed after 0.001 seconds with 1 issue.\n", failed=True))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        selected = re.compile(result.stdout.strip())
        self.assertTrue(selected.search("WatchwordKitTests.Outer.Inner/case()"))
        self.assertTrue(selected.search("WatchwordKitTests.Outer/Inner/case()"))
        self.assertIsNone(selected.search("WatchwordKitTests.OuterXInner/case()"))
        self.assertEqual(self.read("ids.txt"), "WatchwordKitTests.Outer.Inner/case()\n")

    def test_a_display_name_that_looks_like_the_run_s_summary_is_not_counted_as_a_test(self):
        result = self.plan(xunit(UNLOCK + ("failed",)),
                           run_started(failed_test(UNLOCK_TITLE, "Automatic sync policy"), failed=True))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_colour_codes_do_not_hide_a_line(self):
        output = run_started(failed_test(UNLOCK_TITLE, "Automatic sync policy"), failed=True)
        coloured = "\n".join("\x1b[91m" + line[:1] + "\x1b[0m" + line[1:] for line in output.splitlines()) + "\n"
        self.assertEqual(self.plan(xunit(UNLOCK + ("failed",)), coloured).returncode, 0)


if __name__ == "__main__":
    unittest.main()
