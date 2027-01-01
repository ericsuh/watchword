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
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_contract_runs  # noqa: E402

TEST_TASK = os.path.join("test", "_default")
ADVERSARIAL_TASK = os.path.join("test", "adversarial")
LONG_TASK = os.path.join("test", "long")
RERUN = os.path.join(support.ROOT, "mise-tasks", "test", "rerun.py")
KNOWN_FLAKES = os.path.join(support.ROOT, "mise-tasks", "test", "known-flakes.txt")
KNOWN_FLAKES_MODULE = os.path.join(support.ROOT, "mise-tasks", "test", "known_flakes.py")
REQUIRED_LIST = os.path.join(support.ROOT, "mise-tasks", "test", "required-suites.txt")
SUITE_LIST = os.path.join(support.ROOT, "mise-tasks", "test", "adversarial-suites.txt")
LONG_LIST = os.path.join(support.ROOT, "mise-tasks", "test", "long-suites.txt")
# When this module was loaded. A script a test runs reads the clock itself, later, and the day may have changed (UTC):
# such a test uses entries whose standing is the same a day on, and never expects the script to name this date. What
# turns on one day is tested in this process, with the date passed in (KnownFlakesListTests).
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
    """The adversarial suites a run on Linux must show."""
    with open(SUITE_LIST, encoding="utf-8") as handle:
        return [line.replace("linux: ", "", 1) for line in handle.read().splitlines()
                if line and not line.startswith(("#", "darwin: "))]


def required(location):
    """{`<target>.<type>`: the tests of it that may be skipped} for each suite required-suites.txt names for "linux" or
    "darwin"."""
    with open(REQUIRED_LIST, encoding="utf-8") as handle:
        lines = [line.split(": ", 1) for line in handle.read().splitlines() if line and not line.startswith("#")]
    return {suite: place.partition(", may skip ")[2].split() for place, suite in lines if place.split(",")[0] == location}


def long_suites():
    """[(half, `<target>.<type>`, display name)] as long-suites.txt lists them."""
    with open(LONG_LIST, encoding="utf-8") as handle:
        return [tuple(line.split(" ", 2)) for line in handle.read().splitlines() if line and not line.startswith("#")]


def suites_passed(but=()):
    """Every suite a whole run on Linux must show."""
    names = [f"Adversarial: {area}" for area in areas() if area not in but]
    return "".join(f'✔ Suite "{name}" passed after 0.100 seconds.\n' for name in names)


def xunit(*cases):
    """An xUnit file of (classname, name, outcome) cases, outcome "passed", "failed" or "skipped". `whole` below is a
    whole run's, with the suites this platform requires."""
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


def whole(*cases, location="linux", but=()):
    return xunit(*cases, *[(suite, "runs()", "passed") for suite in required(location) if suite not in but])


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
    adversarial += test_contract_runs.printed("linux")
    note = "Note: Some test targets reported failures:\n  - WatchwordSyncTests (Swift Testing)\n"
    cases = [UNLOCK + ("failed",), ("WatchwordSyncTests.AutoSyncPolicyTests", "backoff()", "passed")]
    if adversarial_failure:
        note += "  - WatchwordAdversarialTests (Swift Testing)\n"
    cases.append(TRUNCATED + ("failed" if adversarial_failure else "passed",))
    return {"output": XCTEST_RAN + sync + adversarial + note, "status": 1, "xctest": EMPTY_XCTEST,
            "swift_testing": whole(*cases)}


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
        # What the contract runs are held to (contract_runs.py): the sources as they are.
        for name in ("Sources", "Apps", "docs"):
            os.symlink(os.path.join(support.ROOT, name), self.path(name))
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
        return self.run_process(["bash", self.task_with_plain_swift(script)], **environment)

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
        runs = [first_run_failing_unlock(), retry_run((UNLOCK, UNLOCK_TITLE, "Automatic sync policy", True))]
        result = self.task(TEST_TASK, runs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("passed only on retry (a known flake", result.stdout)
        self.assertNoBytecode(self.path("mise-tasks"))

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
        for line, counts in ((f"added={days_ago(20)}", False), (f"added={days_ago(10)}", True),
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
                self.assertRegex(result.stdout, r"past the 14-day limit\. Fix the root cause \(claude/flake-unlock\) "
                                 r"and remove the line, or renew it: append `renewed=\d{4}-\d\d-\d\d <why ")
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
        first["swift_testing"] = whole(("WatchwordSyncTests.AutoSyncPolicyTests", "unlock()", "passed"),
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
        run.update(status=0, output=XCTEST_RAN + run_started("", tests=11) + run_started(suites_passed(), tests=900)
                   + test_contract_runs.printed("linux"))
        result = self.task(TEST_TASK, [run])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertFalse(os.path.exists(self.path("flaky-tests.txt")))


class PlatformOnlySuiteTests(PackageRetryTestCase):
    """What an unfiltered `test` asks of the suites only one platform compiles (required-suites.txt), and, on a Mac, of
    the SQLite its tests ran over (ADR 0012, D2 and D3)."""

    VERSION = "SecureMemoryTests.SQLiteVersionTests"
    KEYCHAIN = "WatchwordAppleServicesTests.SystemKeychainStoreTests"
    CLOUD = "WatchwordAppleServicesTests.CloudKitTransportTests"

    def passing(self, cases, suites=None, location="linux"):
        return {"output": XCTEST_RAN + run_started("", tests=11)
                + run_started(suites_passed() if suites is None else suites, tests=900)
                + test_contract_runs.printed(location),
                "status": 0, "xctest": EMPTY_XCTEST, "swift_testing": cases}

    def again(self):
        for name in ("counter", "calls.jsonl"):
            if os.path.exists(self.path(name)):
                os.remove(self.path(name))

    def on_linux(self, *cases, but=(), xctest=EMPTY_XCTEST):
        self.again()
        return self.task(TEST_TASK, [{**self.passing(whole(TRUNCATED + ("passed",), *cases, but=but)), "xctest": xctest}])

    def on_a_mac(self, *cases, but=(), sqlite="", bundle=support.universal(arm64=support.SQLITE_MARK)):
        self.install("uname", "#!/bin/sh\necho Darwin\n")
        for tool in ("lipo", "otool"):
            self.install(tool, support.FAKE_BINARY_TOOL)
        self.task_with_plain_swift(TEST_TASK)
        shutil.copy(os.path.join(support.ROOT, "mise-tasks", "system-sqlite.sh"), self.path("mise-tasks"))
        with open(SUITE_LIST, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines() if line and not line.startswith(("#", "linux: "))]
        areas_there = [line.replace("darwin: ", "", 1) for line in lines]
        self.again()
        # A path that says sqlite, as this work's own checkout does: only what a binary loads may count.
        products = self.path("sqlite-products")
        shutil.rmtree(products, ignore_errors=True)
        os.makedirs(products)
        if bundle is not None:
            self.write("sqlite-products/WatchwordStoreTests.xctest/Contents/MacOS/WatchwordStoreTests",
                       bundle.encode("latin-1"))
        suites = "".join(f'✔ Suite "Adversarial: {area}" passed after 0.100 seconds.\n' for area in areas_there)
        run = self.passing(whole(TRUNCATED + ("passed",), *cases, location="darwin", but=but), suites, "darwin")
        return self.task(TEST_TASK, [run, {"output": products + "\n", "status": 0}], STUB_SQLITE=sqlite)

    def assert_not_run(self, result, suite, why):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"::error::{suite}, which this platform requires (required-suites.txt), {why}", result.stdout)

    def test_a_suite_missing_on_its_own_platform_fails(self):
        self.assert_not_run(self.on_linux(but=(self.VERSION,)), self.VERSION, "ran no test")
        for name in ("SecureMemoryTests.SQLiteVersionTests2", "SecureMemoryTests.Outer.SQLiteVersionTests",
                     "OtherTests.SQLiteVersionTests"):
            with self.subTest(another=name):
                self.assert_not_run(self.on_linux((name, "runs()", "passed"), but=(self.VERSION,)), self.VERSION, "ran no test")

    def test_a_suite_whose_tests_are_disabled_has_not_run(self):
        """Swift Testing prints `Suite "SQLite version" passed` for it."""
        for others in ((), ((self.VERSION, "another()", "passed"),)):
            with self.subTest(others=others):
                result = self.on_linux((self.VERSION, "loadedLibrary()", "skipped"), *others, but=(self.VERSION,))
                self.assert_not_run(result, self.VERSION, "skipped loadedLibrary()")

    def test_an_xctest_class_can_be_one(self):
        result = self.on_linux(but=(self.VERSION,), xctest=xunit((self.VERSION, "testRuns", "passed")))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_failure_that_passed_on_its_re_run_did_run(self):
        """Only a listed flake's pass leaves the task going this far."""
        self.write("known-flakes.txt", f"{self.VERSION}/loadedLibrary() #1 added={TODAY}\n")
        first = {**first_run_failing_unlock(), "swift_testing": whole((self.VERSION, "loadedLibrary()", "failed"),
                                                                      TRUNCATED + ("passed",), but=(self.VERSION,))}
        first["output"] = first["output"].replace("  - WatchwordSyncTests (", "  - SecureMemoryTests (")
        again = retry_run(((self.VERSION, "loadedLibrary()"), "the library", "SQLite version", True))
        result = self.task(TEST_TASK, [first, again])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_suite_that_may_skip_must_still_run_a_test(self):
        """The real CloudKit needs a signed process, which `swift test` is not."""
        skips = (self.CLOUD, "realCloudKit()", "skipped")
        result = self.on_a_mac(skips)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_not_run(self.on_a_mac(skips, but=(self.CLOUD,)), self.CLOUD, "ran no test")

    def test_only_a_named_test_may_skip(self):
        other = "WatchwordAppleServicesTests.CoordinatedFileSyncTransportTests"
        for suite, name in ((self.KEYCHAIN, "errorMapping()"), (self.CLOUD, "roundTrip()"), (other, "realCloudKit()")):
            with self.subTest(suite=suite, name=name):
                result = self.on_a_mac((suite, name, "skipped"), (self.CLOUD, "realCloudKit()", "skipped"))
                self.assert_not_run(result, suite, f"skipped {name}")
                self.assertNotIn(f"{self.CLOUD}, which this platform requires (required-suites.txt), skipped realCloudKit()",
                                 result.stdout)

    def test_each_platform_answers_for_its_own(self):
        result = self.on_linux()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"Not required on linux: {self.KEYCHAIN} (darwin)", result.stdout)
        self.assertIn("Every suite linux requires ran (2).", result.stdout)
        result = self.on_a_mac()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"Not required on darwin: {self.VERSION} (linux)", result.stdout)
        self.assert_not_run(self.on_a_mac(but=(self.KEYCHAIN,)), self.KEYCHAIN, "ran no test")

    def test_a_list_that_cannot_be_read_fails(self):
        self.copy_of_tasks("test")
        path = self.path("mise-tasks", "test", "required-suites.txt")
        with open(path, encoding="utf-8") as handle:
            kept = handle.read()
        for text in ("Linux: A.B\n", "linux: Some suite\n", "linux: SQLiteVersionTests\n", "linux,may skip: A.B\n",
                     f"linux: {self.VERSION}\n", "darwin, may skip a(): A.B extra\n", "darwin, may skip: A.B\n",
                     "darwin, may skip a: A.B\n", "darwin, may skip a(),b(): A.B\n"):
            with self.subTest(line=text):
                self.write(path, kept + text)
                result = self.on_linux()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::required-suites.txt", result.stdout)
        for text in ("# nothing\n", None):
            with self.subTest(text=text):
                self.write(path, text) if text else os.remove(path)
                result = self.on_linux()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::required-suites.txt", result.stdout)

    def test_a_filtered_or_adversarial_run_does_not_ask(self):
        nothing = xunit(TRUNCATED + ("passed",))
        result = self.task(TEST_TASK, [self.passing(nothing, "")], usage_filter="WatchwordSyncTests")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.again()
        result = self.task(ADVERSARIAL_TASK, [self.passing(nothing)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_contract_run_that_did_not_happen_fails_the_unfiltered_run_alone(self):
        """contract_runs.py's refusals are test_contract_runs.py's; this is that `test` asks it, about its first run."""
        run = self.passing(whole(TRUNCATED + ("passed",)))
        gone = "contract-ran: SyncTransport FileSyncTransport\n"
        self.assertIn(gone, run["output"])
        run["output"] = run["output"].replace(gone, "")
        result = self.task(TEST_TASK, [run])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::contract-runs.txt: SyncTransportContract did not run over FileSyncTransport", result.stdout)
        self.again()
        result = self.task(TEST_TASK, [run], usage_filter="WatchwordSyncTests")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_on_a_mac_the_tests_ran_over_the_system_s_sqlite(self):
        result = self.on_a_mac()
        self.assertIn("Package tests: SQLite is the system's (/usr/lib/libsqlite3.dylib)", result.stdout)
        for expected, setting in (
            ("loads /opt/homebrew/lib/libsqlite3.0.dylib, not the system's SQLite",
             {"sqlite": "/opt/homebrew/lib/libsqlite3.0.dylib"}),
            ("Package tests: no binary was found to load SQLite", {"bundle": support.universal(arm64="nothing of it")}),
            ("No test bundle under", {"bundle": None}),
        ):
            with self.subTest(expected=expected):
                result = self.on_a_mac(**setting)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::", result.stdout)
                self.assertIn(expected, result.stdout)


class RequiredSuiteListTests(unittest.TestCase):
    """The two lists of suites against the tests: a name that is no suite would fail every run, and a suite that leaves the
    list, or a file a platform compiles out, would be fewer tests and no failure. The names here come from Tests/."""

    SUITE = re.compile(r'@Suite\(\s*"([^"]+)"[^\n]*\)\s*(?:@\w+\s+)*(?:final )?(?:struct|class|actor|enum) (\w+)')

    @staticmethod
    def sources():
        """(target, file name, text) for each Swift file in Tests/."""
        root = os.path.join(support.ROOT, "Tests")
        for where, _, names in os.walk(root):
            for name in names:
                if name.endswith(".swift"):
                    with open(os.path.join(where, name), encoding="utf-8") as handle:
                        yield os.path.relpath(where, root).split(os.sep)[0], name, handle.read()

    def guarded(self):
        """{file: (its whole-file condition, [(display name, `<target>.<type>`)], the names of the tests that may be
        skipped)} for each file one condition covers."""
        found = {}
        for target, name, text in self.sources():
            code = [line for line in text.splitlines() if line.strip() and not line.strip().startswith("//")]
            tests = re.search(r"@Test\b|@Suite\b|XCTestCase", text)
            # From a test's attribute to its function, so that a condition is that test's. One on a suite is no test's: the
            # count finds it.
            asks = r"\.enabled\(\s*if:|\.disabled\("
            conditional = [name for between, name in re.findall(r"(?s)@Test\b(.*?)\bfunc (\w+)\(\)", "\n".join(code))
                           if re.search(asks, between)]
            self.assertEqual(len(conditional), len(re.findall(asks, "\n".join(code))), name)
            if tests and code[0].startswith("#if ") and code[-1].startswith("#endif"):
                suites = [(title, f"{target}.{kind}") for title, kind in self.SUITE.findall(text)]
                found[name] = (code[0][4:], suites, conditional)
        return found

    def listed(self):
        with open(SUITE_LIST, encoding="utf-8") as handle:
            return [line for line in handle.read().splitlines() if line and not line.startswith("#")]

    def test_every_suite_only_one_platform_compiles_is_listed(self):
        expected = {place: set(required(place)) for place in ("linux", "darwin")}
        for place, suites in expected.items():
            suites |= {"Adversarial: " + line[len(place) + 2:] for line in self.listed() if line.startswith(place + ": ")}
        found = {"linux": set(), "darwin": set()}
        for name, (condition, suites, _) in self.guarded().items():
            with self.subTest(file=name):
                self.assertTrue(suites, "a guarded file with no suite named: XCTest, or an unnamed @Suite")
                if condition != "os(Linux)":
                    self.assertRegex(condition, r"^canImport\((Darwin|Security|CloudKit|PDFKit)\)",
                                     "neither Linux's nor an Apple framework's")
                found["linux" if condition == "os(Linux)" else "darwin"].update(
                    title if title.startswith("Adversarial: ") else kind for title, kind in suites)
        self.assertEqual(found, expected)

    def test_a_suite_may_skip_only_where_a_test_of_it_asks(self):
        """`, may skip` is for a test whose condition is a fact of the process it runs in, not a way to turn one off."""
        asks = {kind: {f"{name}()" for name in conditional}
                for _, suites, conditional in self.guarded().values() if conditional for _, kind in suites}
        listed = {suite: set(names) for place in ("linux", "darwin") for suite, names in required(place).items() if names}
        self.assertEqual(listed, asks)

    def test_every_adversarial_suite_is_listed_once(self):
        """Without this a line deleted from adversarial-suites.txt is a suite nobody requires."""
        suites = [title for _, _, text in self.sources() for title, _ in self.SUITE.findall(text)
                  if title.startswith("Adversarial: ")]
        self.assertEqual(len(suites), len(set(suites)))
        self.assertEqual(sorted(suites), sorted("Adversarial: " + re.sub("^(darwin|linux): ", "", line) for line in self.listed()))
        written = sum(len(re.findall(r'(?m)^(?!\s*//).*"Adversarial: ', text)) for _, _, text in self.sources())
        self.assertEqual(written, len(suites), "an adversarial suite is declared in a form SUITE does not read")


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
        return {"output": XCTEST_RAN + run_started(suites_passed(), tests=900) + test_contract_runs.printed("linux"),
                "status": 0, "xctest": EMPTY_XCTEST,
                "swift_testing": whole(UNLOCK + ("passed",), *cases)}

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
        """The real CloudKit is skipped wherever the test process is not signed, CI's runners included; a target whose
        name merely starts as the security suite's does is another target."""
        others = (("WatchwordAppleServicesTests.CloudKitTransportTests", "realCloudKit()", "skipped"),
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
    """`test:long` runs each long test once: a failure there is the task's, with no re-run (CLAUDE.md, "Flaky tests are
    bugs": a re-run never passes a security test). Its two halves are the nightly's two jobs, and hold every suite."""

    RUNNER = "WatchwordSyncTests-test-runner"

    def says(self, result="passed", but=(), system="Linux"):
        """What a run of every long and adversarial suite prints, less the suites named in `but`."""
        with open(SUITE_LIST, encoding="utf-8") as handle:
            names = [line for line in handle.read().splitlines() if line and not line.startswith("#")]
        elsewhere = "linux: " if system == "Darwin" else "darwin: "
        names = ["Adversarial: " + re.sub("^(darwin|linux): ", "", name) for name in names
                 if not name.startswith(elsewhere)]
        names += [title for _, _, title in long_suites()]
        lines = [f'✔ Suite "{name}" passed after 0.100 seconds.' for name in names if name not in but]
        return "\n".join(lines + [f"✔ Test run with 900 tests in 27 suites {result} after 9.000 seconds."])

    def long(self, says=None, status=0, system="Linux", **usage):
        """The result, and each test run: its program, its arguments and the two knobs it was given."""
        self.write("says.log", (self.says(system=system) if says is None else says) + "\n")
        runs_tests = ('printf "%s\\t" "${0##*/}" "$@" >> "$STUB_LOG"\n'
                      'echo "$WATCHWORD_LONG_TESTS $WATCHWORD_TEST_SEED" >> "$STUB_LOG"\n'
                      f'cat "$STUB_SAYS"\nexit {status}\n')
        self.install("uname", f"#!/bin/sh\necho {system}\n")
        self.install("swift", '#!/bin/sh\ncase "$*" in\n'
                              '  build*--show-bin-path*) dirname "$0"; exit "${STUB_BIN_PATH:-0}" ;;\n'
                              '  build*) echo "$*" >> "$STUB_LOG.builds"; exit "${STUB_BUILD:-0}" ;;\nesac\n' + runs_tests)
        self.install(self.RUNNER, "#!/bin/sh\n" + runs_tests)
        self.write("swift.log", "")
        self.write("swift.log.builds", "")
        result = self.run_process(["bash", self.task_with_plain_swift(LONG_TASK)], STUB_LOG=self.path("swift.log"),
                                  STUB_SAYS=self.path("says.log"), **usage)
        runs = [line.split("\t") for line in self.read("swift.log").splitlines()]
        return result, [run[:-1] for run in runs], [run[-1] for run in runs]

    def test_a_failure_fails_the_task_and_nothing_is_re_run(self):
        for half in ("usage_only_sync", "usage_without_sync"):
            for system in ("Linux", "Darwin"):
                with self.subTest(half=half, system=system):
                    result, runs, _ = self.long(self.says("failed"), 1, system, **{half: "true"})
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertEqual(len(runs), 1)

    def test_without_a_flag_both_halves_run_even_if_the_first_fails(self):
        result, runs, knobs = self.long(self.says("failed"), 1, usage_seed="1234")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(knobs, ["1 1234", "1 1234"])
        halves = [self.long(**{half: "true"})[1][0] for half in ("usage_without_sync", "usage_only_sync")]
        self.assertEqual(runs, halves)
        self.assertEqual(self.long()[0].returncode, 0)

    def test_the_sync_half_is_optimised_and_keeps_its_assertions(self):
        """On Linux only its own target is built, and its runner started; elsewhere `swift test` does both."""
        flags = "--scratch-path .build/optimised -Xswiftc -O -Xswiftc -assert-config -Xswiftc Debug"
        _, (run,), _ = self.long(usage_only_sync="true")
        self.assertEqual(run[0], self.RUNNER)
        self.assertEqual(self.read("swift.log.builds"), f"build --target {self.RUNNER} {flags}\n")
        _, (run,), _ = self.long(usage_only_sync="true", system="Darwin")
        self.assertEqual(run[0], "swift")
        self.assertTrue(" ".join(run).endswith(flags), run)
        _, (run,), _ = self.long(usage_without_sync="true")
        self.assertNotIn("-Xswiftc", run)

    def test_every_run_is_parallel(self):
        """The nightly's limits rest on it."""
        for system in ("Linux", "Darwin"):
            _, runs, _ = self.long(system=system)
            self.assertEqual([run.count("--parallel") for run in runs], [1, 1])

    def test_a_sync_half_that_does_not_build_or_cannot_say_where_fails(self):
        for failure in ("STUB_BUILD", "STUB_BIN_PATH"):
            with self.subTest(failure=failure):
                result, runs, _ = self.long(usage_only_sync="true", **{failure: "1"})
                self.assertEqual((result.returncode, runs), (1, []))

    def test_a_half_that_ran_no_test_fails(self):
        for says in ("", "Test run with 0 tests in 0 suites passed"):
            for half in ("usage_only_sync", "usage_without_sync"):
                with self.subTest(says=says, half=half):
                    result, _, _ = self.long(says, **{half: "true"})
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("::error::No long test ran", result.stdout)

    def test_a_half_fails_unless_each_of_its_suites_ran(self):
        """By name, from the same list the suites in the tree are held to below: some test having run is not enough."""
        halves = {"sync": "usage_only_sync", "rest": "usage_without_sync"}
        for half, _, title in long_suites():
            for other in halves:
                with self.subTest(suite=title, half=other):
                    result, _, _ = self.long(self.says(but=[title]), **{halves[other]: "true"})
                    self.assertEqual(result.returncode, 1 if other == half else 0, result.stdout + result.stderr)
                    self.assertEqual(f"twice: {title} (" in result.stdout, other == half, result.stdout)
        result, _, _ = self.long(self.says(but=["Adversarial: sync log"]), usage_without_sync="true")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::Adversarial suite missing: sync log\n", result.stdout)

    def test_a_long_suite_reported_as_failed_fails_its_half_whatever_the_exit_status(self):
        title = next(title for half, _, title in long_suites() if half == "sync")
        says = f'✘ Suite "{title}" failed after 0.100 seconds with 1 issue.\n' + self.says(but=[title])
        result, _, _ = self.long(says, usage_only_sync="true")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"::error::Long suite failed: {title} (", result.stdout)

    def test_a_skipped_test_fails_either_half(self):
        """A suite whose every test is disabled is reported as passed, so the suites' names do not show it."""
        for half in ("usage_only_sync", "usage_without_sync"):
            for system in ("Linux", "Darwin"):
                for line in ('➜ Test "devices converge" skipped: "off"', "➜ Test convergence(_:) skipped."):
                    with self.subTest(half=half, system=system, line=line):
                        result, _, _ = self.long(line + "\n" + self.says(system=system), system=system, **{half: "true"})
                        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                        self.assertIn(f"::error::A test was skipped; the security suite and the long run each run whole "
                                      f"or fail:\n{line}\n", result.stdout)

    def test_both_flags_at_once_are_refused(self):
        result, runs, _ = self.long(usage_only_sync="true", usage_without_sync="true")
        self.assertEqual((result.returncode, runs), (2, []))

    def test_every_long_suite_is_listed_in_the_half_that_runs_it(self):
        """Against the suites in the tree, so that a new one, in any target, cannot be in neither half, in both, or in
        one that does not say so. Every long suite is Swift Testing's: the Linux half's runner starts nothing else."""
        long, adversarial, named = [], [], {}
        for target, _, text in RequiredSuiteListTests.sources():
            named.update({f"{target}.{kind}": title for title, kind in RequiredSuiteListTests.SUITE.findall(text)})
            for kind, inherits in re.findall(r"^ *(?:[\w()]+ )*(?:struct|class|actor|enum) (\w+)([^{]*)", text, re.M):
                if "LongRunning" in kind:
                    self.assertNotIn("XCTestCase", inherits, f"{kind}: a long suite is a Swift Testing suite")
                    long.append(f"{target}.{kind}")
                elif target == "WatchwordAdversarialTests":
                    adversarial.append(f"{target}.{kind}")
        self.assertEqual(sorted((kind, title) for _, kind, title in long_suites()),
                         sorted((kind, named.get(kind)) for kind in long))

        def selected(run):
            chosen, left_out = (re.compile(run[run.index(flag) + 1]) if flag in run else None
                                for flag in ("--filter", "--skip"))
            return {kind for kind in long + adversarial
                    if chosen.search(kind + "/test()") and not (left_out and left_out.search(kind + "/test()"))}

        for system in ("Darwin", "Linux"):
            _, (rest, sync), _ = self.long(system=system)
            self.assertEqual(selected(sync), {kind for half, kind, _ in long_suites() if half == "sync"})
            self.assertEqual(selected(rest), {kind for half, kind, _ in long_suites() if half == "rest"} | set(adversarial))


class KnownFlakesListTests(support.ScriptTestCase):
    """mise-tasks/test/known-flakes.txt and its parser: strict, so a wrong line is an error and never an empty list."""

    NOW = datetime.date(2026, 12, 10)

    def days_ago(self, days):
        return (self.NOW - datetime.timedelta(days=days)).isoformat()

    def setUp(self):
        super().setUp()
        specification = importlib.util.spec_from_file_location("known_flakes", KNOWN_FLAKES_MODULE)
        self.module = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(self.module)

    def load(self, text):
        return self.module.load(self.write("list.txt", text), now=self.NOW)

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
        entries = self.load(f"# a comment\n\nWatchwordSyncTests.A/b(_:) claude/flake-b added={self.NOW}\n"
                            f"WatchwordUITests/OnboardingTests/testUnlock() #7 added={self.NOW}\n"
                            f"WatchwordKitTests.C/d() https://github.com/o/r/issues/12 added={self.days_ago(30)} "
                            f"renewed={self.days_ago(2)} waits on the sync rewrite\n")
        self.assertEqual(self.module.find(entries, "WatchwordSyncTests.A/b(_:)").cause, "claude/flake-b")
        self.assertEqual(self.module.find(entries, "OnboardingTests/testUnlock()").cause, "#7",
                         "xcodebuild's newer form")
        self.assertIsNone(self.module.find(entries, "WatchwordSyncTests.A/b()"))
        self.assertIsNone(self.module.find(entries, "A/b(_:)"), "only a whole component after a slash")
        self.assertEqual(len(self.load(f"WatchwordSyncTests.A/b() claude/a added={self.days_ago(-1)}\n")), 1,
                         "a day ahead is a time zone, not a mistake")
        renewed = self.module.find(entries, "WatchwordKitTests.C/d()")
        self.assertEqual((renewed.renewed.isoformat(), renewed.reason), (self.days_ago(2), "waits on the sync rewrite"))

    def test_an_entry_counts_for_14_days_from_its_later_date(self):
        entries = self.load(f"WatchwordSyncTests.A/b() claude/a added={self.days_ago(14)}\n"
                            f"WatchwordSyncTests.A/c() claude/a added={self.days_ago(15)}\n"
                            f"WatchwordSyncTests.A/d() claude/a added={self.days_ago(60)} renewed={self.days_ago(1)} "
                            "still open\n")
        expired = {name for name, entry in entries.items() if self.module.expired(entry, self.NOW)}
        self.assertEqual(expired, {"WatchwordSyncTests.A/c()"})
        message = self.module.expiry_message("WatchwordSyncTests.A/c()", entries["WatchwordSyncTests.A/c()"],
                                             self.NOW)
        self.assertIn(f"15 days old (added {self.days_ago(15)}), past the 14-day limit", message)
        self.assertIn("Fix the root cause (claude/a)", message)
        self.assertIn(f"append `renewed={self.NOW} <why it is not fixed yet>`", message)
        # As rerun.py and flaky-tests.py call it, with no date: the module's own clock says the same.
        self.module.today = lambda: self.NOW
        self.assertEqual(self.module.expiry_message("WatchwordSyncTests.A/c()", entries["WatchwordSyncTests.A/c()"]),
                         message)

    def test_the_audit_fails_on_an_expired_entry_and_says_what_to_do(self):
        """`mise run audit:known-flakes`, in ci.yml's `scripts` job: offline, by date, so an entry nobody renews turns
        `Required checks` red on every pull request until the flake is fixed or the entry renewed with a reason."""
        fresh = self.write("fresh.txt", f"WatchwordSyncTests.A/b() claude/a added={TODAY}\n")
        stale = self.write("stale.txt", f"WatchwordSyncTests.A/b() claude/a added={days_ago(20)}\n")
        broken = self.write("broken.txt", "WatchwordSyncTests.A/b() claude/a\n")
        script = [sys.executable, "-I", "-B", KNOWN_FLAKES_MODULE, "check"]
        result = self.run_process(script + [fresh])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 entries, none older than 14 days", result.stdout)
        result = self.run_process(script + [stale])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"::error title=Known flake expired::WatchwordSyncTests\.A/b\(\): its "
                         r"known-flakes entry is \d+ days old .*append `renewed=\d{4}-\d\d-\d\d <why ")
        result = self.run_process(script + [broken])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("expected", result.stdout)
        self.assertEqual(self.run_process(script).returncode, 2)
        with open(os.path.join(support.ROOT, "mise.toml"), encoding="utf-8") as handle:
            tasks = handle.read()
        self.assertIn('run = "python3 -I -B mise-tasks/test/known_flakes.py check '
                      'mise-tasks/test/known-flakes.txt"', tasks)
        self.assertRegex(tasks, r'\[tasks\.audit\]\n[^\[]*depends = \[[^\]]*"audit:known-flakes"')

    def test_the_audit_counts_the_days_to_the_date_it_is_given(self):
        for days, status, said in ((14, 0, "1 entries, none older than 14 days"),
                                   (15, 1, "WatchwordSyncTests.A/b(): its known-flakes entry is 15 days old")):
            path = self.write("list.txt", f"WatchwordSyncTests.A/b() claude/a added={self.days_ago(days)}\n")
            with self.subTest(days=days), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(self.module.check(path, now=self.NOW), status)
            self.assertIn(said, output.getvalue())

    def test_wrong_lines_are_refused(self):
        added = f"added={self.NOW}"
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
            f"WatchwordSyncTests.A/b() claude/a added={(self.NOW + datetime.timedelta(days=2)).isoformat()}\n":
                "is in the future",
            f"WatchwordSyncTests.A/b() claude/a {added} renewed={self.NOW}\n": "expected",
            f"WatchwordSyncTests.A/b() claude/a {added} renewed={self.days_ago(1)} why\n":
                "renewed before it was added",
            f"WatchwordSyncTests.A/b() claude/a {added} later={self.NOW} why\n": "expected `renewed=YYYY-MM-DD`",
            f"WatchwordSyncTests.A/b() claude/a {added} renewed={self.NOW} {'x' * 301}\n": "at most 300 characters",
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
