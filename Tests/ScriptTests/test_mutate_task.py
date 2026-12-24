"""mise-tasks/test/mutate and mutate.py (`mise run test:mutate`), run as they are against a stand-in `swift` in a real
git repository made for the test.

What the task promises, and what is checked here: a mutant is applied only in a slot, a copy of HEAD in a private
directory of the user's cache (never the shared temporary directory), and each starts from HEAD even in a slot an
earlier mutant (or its tests, or a killed run) dirtied; slots are kept warm and used again by the next run, never by two
runs at once, and are back at HEAD's sources at the end, after an interruption too; a slot that will not build HEAD is
made again once from an empty .build and is otherwise an ERROR, never a BUILD-FAILED; `--clean-slots` removes the slots
and the lock files SwiftPM leaves beside them; the checkout's `git status` and the mutated files are the same
afterwards, or the run says so (exit 3); a `find` that does not match exactly once, a compiler's refusal, a filter that
runs nothing and a failing baseline are never read as a kill or a survival; a kill is a failed test the filter selects,
named in the run's xUnit files (an XCTest crash SwiftPM names is one), never an unnamed crash, a timeout or a known
flake, and a survival needs every test the baseline passed to pass again, judged on real `swift test --parallel` output
too (REAL_RUNS); nothing outside what the tool made is removed or written, whatever links are planted in a slot, and the
results go only to a new file or the tool's own, the logs only to a directory carrying the tool's marker. Whether a
real `.build` builds incrementally in a slot was measured, not tested (mutate.py's comment has the numbers)."""

import contextlib
import datetime
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

TASKS = os.path.join(support.ROOT, "mise-tasks", "test")
SCRIPT = os.path.join(TASKS, "mutate.py")
THING = "Sources/Lib/Thing.swift"
THING_TEXT = """public func answer() -> Int {
    return 42  // ANSWER
}

public func twice(_ x: Int) -> Int {
    return x  // SAME
}

public func again(_ x: Int) -> Int {
    return x  // SAME
}
"""

# `swift build --build-tests …` and `swift test --skip-build --parallel … --filter <f> --xunit-output <file>`, in a
# copy. It reads Sources/Lib/Thing.swift there ("mutated": anything but HEAD's file). BREAK does not compile, and a
# build fails while .build/out/poison exists in the copy. A test run writes the xUnit files `--parallel` writes
# (XCTest's at <file>, Swift Testing's at <file>-swift-testing.xml), naming each failed test, and:
# - filter Lib (or any) fails LibTests.<filter>Tests/check() on KILLME; AlwaysFails always does, Unmutated when mutated;
# - NoTests runs nothing; Block, when mutated, waits until it is killed (after writing $STUB_HOME/started), naming none;
# - when mutated: Crash exits 1 naming no test (no xUnit file, as a crashed runner leaves); Outside fails
#   LibTests.OtherTests/check(), which its filter does not select; KnownFlake fails LibTests.KnownFlakeTests/check();
#   XCFail fails an XCTest test; Lies exits 0 with a failed test in its xUnit file;
# - Dirty writes a stray file and changes a tracked one in the copy, Touch changes the checkout itself ($STUB_SOURCE).
# Each call is recorded in $STUB_HOME/calls.jsonl with what the copy held, and a file named like SwiftPM's locks is
# left in $TMPDIR.
FAKE_SWIFT = r'''#!/usr/bin/env python3
import hashlib, json, os, sys, tempfile
home = os.environ["STUB_HOME"]
arguments = sys.argv[1:]
cwd = os.getcwd()
thing = open("Sources/Lib/Thing.swift", encoding="utf-8").read()
call = {"arguments": arguments, "cwd": cwd, "thing": hashlib.sha256(thing.encode()).hexdigest(),
        "stray": os.path.exists("stray.txt"), "readme": open("README.md").read(),
        "seeded": os.path.isfile(".build/checkouts/dependency/Sources.swift"), "pid": os.getpid()}
with open(os.path.join(home, "calls.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps(call) + "\n")
lock = os.path.join(tempfile.gettempdir(), cwd.replace("/", "_") + "_.build.lock")
open(lock, "w").close()
if arguments[0] == "build":
    assert "--build-tests" in arguments, arguments
    if os.path.exists(".build/out/poison"):
        print("error: a build a killed run left half written")
        sys.exit(1)
    os.makedirs(".build/out", exist_ok=True)
    open(".build/out/built", "a").write("built\n")
    if "BREAK" in thing:
        print("Thing.swift:2:5: error: cannot find 'BREAK' in scope")
        sys.exit(1)
    print("Build complete!")
    sys.exit(0)
assert arguments[0] == "test" and "--skip-build" in arguments, arguments
selected = arguments[arguments.index("--filter") + 1]
xunit = arguments[arguments.index("--xunit-output") + 1] if "--xunit-output" in arguments else None
mutated = hashlib.sha256(thing.encode()).hexdigest() != os.environ["STUB_HEAD_THING"]


def finish(status, testing=(), xctest=(), ran=True):
    if xunit:
        stem, extension = os.path.splitext(xunit)
        for path, failed in ((xunit, xctest), (stem + "-swift-testing" + extension, testing)):
            cases = "".join('<testcase classname="%s" name="%s"><failure message="failed"/></testcase>' % case
                            for case in failed)
            if ran:
                cases += '<testcase classname="LibTests.PassingTests" name="passes()"/>'
            with open(path, "w") as handle:
                handle.write('<?xml version="1.0"?><testsuites><testsuite name="t">%s</testsuite></testsuites>' % cases)
    if not ran:
        print("Test run with 0 tests in 0 suites passed after 0.001 seconds.")
    elif status:
        print("Test run with 3 tests in 1 suite failed after 0.002 seconds with 1 issue.")
    else:
        print("Test run with 3 tests in 1 suite passed after 0.002 seconds.")
    sys.exit(status)


if selected == "NoTests":
    finish(0, ran=False)
if selected == "Block" and mutated:
    open(os.path.join(home, "started"), "w").close()
    os.mkfifo(os.path.join(home, "never"))
    open(os.path.join(home, "never")).read()  # blocks: nobody opens the other end
if selected == "Dirty":
    open("stray.txt", "w").close()
    open("README.md", "w").write("changed by a test\n")
if selected == "Touch":
    open(os.environ["STUB_SOURCE"], "a").write("// touched\n")
if mutated and selected == "Crash":
    print("error: Exited with unexpected signal code 11")
    sys.exit(1)
if mutated and selected == "Outside":
    finish(1, testing=[("LibTests.OtherTests", "check()")])
if mutated and selected == "XCFail":
    finish(1, xctest=[("LibTests.XCFailTests", "testCheck")])
if mutated and selected == "Lies":
    finish(0, testing=[("LibTests.LiesTests", "check()")])
if (mutated and selected in ("Unmutated", "KnownFlake")) or selected == "AlwaysFails" or "KILLME" in thing:
    finish(1, testing=[("LibTests.%sTests" % selected, "check()")])
finish(0)
'''


# Real output of `swift test --skip-build --parallel --filter <f> --xunit-output <file>` (Swift 6.4.1 on Linux, a
# package with one XCTest test, MiniTests.XT/testAnswer, and one Swift Testing test, MiniTests.ST/answerIsRight(), both
# checking answer() == 42): (exit status, console, <file>, <file stem>-swift-testing.xml), verbatim but for the
# checkout's path and a crash's backtraces. `head` passes; `wrong` makes answer() 41; `crash` makes it `fatalError`.
# Filters: MiniTests.XT (xct-*), MiniTests.ST (st-*), NoSuchTest (none), MiniTests.XT|MiniTests.ST (both-head). Under
# `--parallel` a passing XCTest run prints nothing but `[1/1] Testing …` (merge-gate review of PR #26, round 3), an
# XCTest crash is named as that test's failure, and a Swift Testing crash leaves its file cut off.
REAL_RUNS = {
    'xct-head': (
        0,
        '[1/1] Testing MiniTests.XT/testAnswer\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="1" failures="0" time="0.026822889">\n'
        '<testcase classname="MiniTests.XT" name="testAnswer" time="0.026822889">\n'
        '</testcase>\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n'
        '  <testsuite name="TestResults" errors="0" tests="0" failures="0" skipped="0" time="7.2224e-05">\n'
        '\n'
        '  </testsuite>\n'
        '</testsuites>\n',
    ),
    'xct-wrong': (
        1,
        '[1/1] Testing MiniTests.XT/testAnswer\n'
        "Test Suite 'Selected tests' started at 2026-12-09 05:30:19.767\n"
        "Test Suite 'XT' started at 2026-12-09 05:30:19.774\n"
        "Test Case 'XT.testAnswer' started at 2026-12-09 05:30:19.774\n"
        '/work/Mini/Tests/MiniTests/XT.swift:4: error: XT.testAnswer : '
        'XCTAssertEqual failed: ("41") is not equal to ("42") - \n'
        "Test Case 'XT.testAnswer' failed (0.001 seconds)\n"
        "Test Suite 'XT' failed at 2026-12-09 05:30:19.775\n"
        '\t Executed 1 test, with 1 failure (0 unexpected) in 0.001 (0.001) seconds\n'
        "Test Suite 'Selected tests' failed at 2026-12-09 05:30:19.775\n"
        '\t Executed 1 test, with 1 failure (0 unexpected) in 0.001 (0.001) seconds\n'
        '\n'
        'Note: Some test targets reported failures:\n'
        '  - MiniTests (XCTest)\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="1" failures="1" time="0.015772551">\n'
        '<testcase classname="MiniTests.XT" name="testAnswer" time="0.015772551">\n'
        '<failure message="failure"></failure>\n'
        '</testcase>\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n'
        '  <testsuite name="TestResults" errors="0" tests="0" failures="0" skipped="0" time="6.7216e-05">\n'
        '\n'
        '  </testsuite>\n'
        '</testsuites>\n',
    ),
    'xct-crash': (
        1,
        "error: Process '/work/Mini/.build/out/Products/Debug-linux-x86_64/MiniTests-test-runner "
        "MiniTests.XT/testAnswer' exited with unexpected signal code 4\n"
        '[1/1] Testing MiniTests.XT/testAnswer\n'
        "Test Suite 'Selected tests' started at 2026-12-09 05:30:21.200\n"
        "Test Suite 'XT' started at 2026-12-09 05:30:21.201\n"
        "Test Case 'XT.testAnswer' started at 2026-12-09 05:30:21.201\n"
        'Mini/Mini.swift:5: Fatal error: boom\n'
        '\n'
        '*** Signal 4: Backtracing from 0x7f907ed09fbf... done ***\n'
        '\n'
        '*** Program crashed: Illegal instruction at 0x00007f907ed09fbf ***\n'
        '[thread backtraces, registers and images trimmed]\n'
        'Note: Some test targets reported failures:\n'
        '  - MiniTests (XCTest)\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="1" failures="1" time="1.197439407">\n'
        '<testcase classname="MiniTests.XT" name="testAnswer" time="1.197439407">\n'
        '<failure message="failure"></failure>\n'
        '</testcase>\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n'
        '  <testsuite name="TestResults" errors="0" tests="0" failures="0" skipped="0" time="6.8083e-05">\n'
        '\n'
        '  </testsuite>\n'
        '</testsuites>\n',
    ),
    'st-head': (
        0,
        '◇ Test run started.\n'
        '↳ Testing Library Version: 6.4.1 (804dc4530ef3666)\n'
        '↳ Target Platform: x86_64-unknown-linux-gnu\n'
        '◇ Suite ST started.\n'
        '◇ Test answerIsRight() started.\n'
        '✔ Test answerIsRight() passed after 0.001 seconds.\n'
        '✔ Suite ST passed after 0.001 seconds.\n'
        '✔ Test run with 1 test in 1 suite passed after 0.001 seconds.\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="0" failures="0" time="0.0">\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n'
        '  <testsuite name="TestResults" errors="0" tests="1" failures="0" skipped="0" time="0.000967272">\n'
        '    <testcase classname="MiniTests.ST" name="answerIsRight()" time="0.00041684" />\n'
        '  </testsuite>\n'
        '</testsuites>\n',
    ),
    'st-wrong': (
        1,
        '◇ Test run started.\n'
        '↳ Testing Library Version: 6.4.1 (804dc4530ef3666)\n'
        '↳ Target Platform: x86_64-unknown-linux-gnu\n'
        '◇ Suite ST started.\n'
        '◇ Test answerIsRight() started.\n'
        '✘ Test answerIsRight() recorded an issue at ST.swift:4:32: Expectation failed: answer() == 42\n'
        '↳ answer() == 42 → false\n'
        '↳   answer() → 41\n'
        '✘ Test answerIsRight() failed after 0.001 seconds with 1 issue.\n'
        '✘ Suite ST failed after 0.001 seconds with 1 issue.\n'
        '✘ Test run with 1 test in 1 suite failed after 0.001 seconds with 1 issue.\n'
        'Note: Some test targets reported failures:\n'
        '  - MiniTests (Swift Testing)\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="0" failures="0" time="0.0">\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n'
        '  <testsuite name="TestResults" errors="0" tests="1" failures="1" skipped="0" time="0.001419259">\n'
        '    <testcase classname="MiniTests.ST" name="answerIsRight()" time="0.000887383" >\n'
        '      <failure message="Expectation failed: answer() == 42 (error)" />\n'
        '    </testcase>\n'
        '  </testsuite>\n'
        '</testsuites>\n',
    ),
    'st-crash': (
        1,
        '◇ Test run started.\n'
        '↳ Testing Library Version: 6.4.1 (804dc4530ef3666)\n'
        '↳ Target Platform: x86_64-unknown-linux-gnu\n'
        '◇ Suite ST started.\n'
        '◇ Test answerIsRight() started.\n'
        'Mini/Mini.swift:5: Fatal error: boom\n'
        'swift-runtime: failed to suspend thread 19651 retrying...\n'
        '\n'
        '*** Signal 4: Backtracing from 0x7fb64b309fbf... done ***\n'
        '\n'
        '*** Program crashed: Illegal instruction at 0x00007fb64b309fbf ***\n'
        '[thread backtraces, registers and images trimmed]\n'
        'Note: Some test targets reported failures:\n'
        '  - MiniTests (Swift Testing)\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="0" failures="0" time="0.0">\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n',
    ),
    'none': (
        0,
        'warning: No matching test cases were run\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="0" failures="0" time="0.0">\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n'
        '  <testsuite name="TestResults" errors="0" tests="0" failures="0" skipped="0" time="0.002589882">\n'
        '\n'
        '  </testsuite>\n'
        '</testsuites>\n',
    ),
    'both-head': (
        0,
        '[1/1] Testing MiniTests.XT/testAnswer\n'
        '◇ Test run started.\n'
        '↳ Testing Library Version: 6.4.1 (804dc4530ef3666)\n'
        '↳ Target Platform: x86_64-unknown-linux-gnu\n'
        '◇ Suite ST started.\n'
        '◇ Test answerIsRight() started.\n'
        '✔ Test answerIsRight() passed after 0.001 seconds.\n'
        '✔ Suite ST passed after 0.001 seconds.\n'
        '✔ Test run with 1 test in 1 suite passed after 0.001 seconds.\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '\n'
        '<testsuites>\n'
        '<testsuite name="TestResults" errors="0" tests="1" failures="0" time="0.034207959">\n'
        '<testcase classname="MiniTests.XT" name="testAnswer" time="0.034207959">\n'
        '</testcase>\n'
        '</testsuite>\n'
        '</testsuites>\n',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites>\n'
        '  <testsuite name="TestResults" errors="0" tests="1" failures="0" skipped="0" time="0.000955483">\n'
        '    <testcase classname="MiniTests.ST" name="answerIsRight()" time="0.000424118" />\n'
        '  </testsuite>\n'
        '</testsuites>\n',
    ),
}

# `swift`, replaying REAL_RUNS: the run named for the filter in $STUB_HOME/real.json, HEAD's or the mutated one.
REAL_SWIFT = r'''#!/usr/bin/env python3
import hashlib, json, os, sys
home = os.environ["STUB_HOME"]
arguments = sys.argv[1:]
with open(os.path.join(home, "calls.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps({"arguments": arguments, "cwd": os.getcwd()}) + "\n")
if arguments[0] == "build":
    print("Build complete!")
    sys.exit(0)
with open(os.path.join(home, "real.json"), encoding="utf-8") as handle:
    real = json.load(handle)
thing = open("Sources/Lib/Thing.swift", encoding="utf-8").read()
mutated = hashlib.sha256(thing.encode()).hexdigest() != os.environ["STUB_HEAD_THING"]
selected = arguments[arguments.index("--filter") + 1]
status, console, xctest, testing = real["runs"][real["plan"][selected]["mutated" if mutated else "head"]]
xunit = arguments[arguments.index("--xunit-output") + 1]
stem, extension = os.path.splitext(xunit)
for path, text in ((xunit, xctest), (stem + "-swift-testing" + extension, testing)):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
sys.stdout.write(console)
sys.exit(status)
'''


def mutant(name, find, replace, filter="Lib", file=THING):
    return {"name": name, "file": file, "find": find, "replace": replace, "filter": filter}


def load_module(script=SCRIPT):
    specification = importlib.util.spec_from_file_location("mutate", script)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def private_directories(*paths):
    """Makes each path in turn with mode 0700, as the tool makes the slots root and a repository's directory."""
    for path in paths:
        os.mkdir(path, 0o700)
        os.chmod(path, 0o700)
    return paths[-1]


def marked_slot(directory, number, name="Package", repository=None):
    """A slot as the tool makes one: its directory, its marker and an empty checkout."""
    module = load_module()
    home = os.path.join(directory, f"slot-{number}")
    os.makedirs(os.path.join(home, name))
    with open(os.path.join(home, module.MARKER), "w", encoding="utf-8") as handle:
        json.dump({"tool": module.TOOL, "repository": repository}, handle)
    return home


class MutateTaskTestCase(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("swift", FAKE_SWIFT)
        self.home = self.path("stub")
        os.makedirs(self.home)
        self.temporary = self.path("tmp")
        os.makedirs(self.temporary)
        self.checkout = self.path("Package")
        os.makedirs(self.checkout)
        self.write(os.path.join("Package", THING), THING_TEXT)
        self.write(os.path.join("Package", "README.md"), "the package\n")
        self.write(os.path.join("Package", "Package.swift"), "// swift-tools-version:6.0\n")
        self.write(os.path.join("Package", ".gitignore"), ".build/\n")
        self.write(os.path.join("Package", "mise-tasks", "swift.sh"), support.PLAIN_SWIFT)
        self.write(os.path.join("Package", ".build", "checkouts", "dependency", "Sources.swift"), "// a dependency\n")
        self.write(os.path.join("Package", ".build", "out", "Products", "big.o"), "never copied")
        support.git(self.checkout, "init", "-q")
        support.git(self.checkout, "add", ".")
        support.git(self.checkout, "commit", "-q", "-m", "the package")
        self.head_thing = hashlib.sha256(THING_TEXT.encode()).hexdigest()
        self.cache = self.path("cache")  # $XDG_CACHE_HOME: where the slots live, apart from $TMPDIR
        self.script = SCRIPT

    def mutate(self, mutants, *options, wait=True):
        if mutants is None:
            given = []
        else:
            self.write("mutants.json", json.dumps({"mutants": mutants}) if isinstance(mutants, list) else mutants)
            given = [self.path("mutants.json")]
        command = [sys.executable, "-I", "-B", self.script, *given, "--results", self.path("results.json"),
                   "--reserve-gb", "0", "--copy-size-gb", "0.001", *options]
        environment = {**self.environment, "TMPDIR": self.temporary, "XDG_CACHE_HOME": self.cache,
                       "STUB_HOME": self.home, "STUB_SOURCE": os.path.join(self.checkout, "README.md"),
                       "STUB_HEAD_THING": self.head_thing}
        if not wait:
            return subprocess.Popen(command, cwd=self.checkout, env=environment, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
        # Bounded, so a run that never ends (a child it failed to kill) fails the test instead of hanging the suite.
        return subprocess.run(command, cwd=self.checkout, env=environment, capture_output=True, text=True,
                              check=False, timeout=120)

    def results(self):
        with open(self.path("results.json"), encoding="utf-8") as handle:
            return json.load(handle)

    def statuses(self):
        return {entry["name"]: entry["status"] for entry in self.results()["mutants"]}

    def calls(self):
        path = os.path.join(self.home, "calls.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle]

    def slots_dir(self):
        """The repository's slots directory where the run put it: under the cache's real path, as the run resolves it
        (default_slots_dir), so a path the run reports is compared in the form the run means it."""
        parent = os.path.join(os.path.realpath(self.cache), "watchword-mutate-slots")
        (name,) = os.listdir(parent)
        self.assertTrue(name.startswith("Package-"), name)
        return os.path.join(parent, name)

    def expected_slots_dir(self):
        """Where the run will put this repository's slots, before it has: the cache's root, then `Package-<hash>` of
        the repository's git directory."""
        key = os.path.realpath(os.path.join(self.checkout, ".git"))
        digest = hashlib.sha256(key.encode()).hexdigest()[:12]
        return os.path.join(os.path.realpath(self.cache), "watchword-mutate-slots", f"Package-{digest}")

    def make_slots_dir(self):
        """The slots directory made as the tool makes it (mode 0700), empty."""
        os.makedirs(self.cache, exist_ok=True)
        directory = self.expected_slots_dir()
        return private_directories(os.path.dirname(directory), directory)

    def slot_checkout(self, number):
        return os.path.join(self.slots_dir(), f"slot-{number}", "Package")

    def assert_at_rest(self):
        """The checkout untouched, and every slot kept, unlocked, holding HEAD's sources and nothing else."""
        self.assertEqual(support.git(self.checkout, "status", "--porcelain"), "")
        with open(os.path.join(self.checkout, THING), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), THING_TEXT)
        directory = self.slots_dir()
        slots = [name for name in os.listdir(directory) if not name.endswith(".lock")]
        self.assertTrue(slots, "the slots are kept warm")
        for name in slots:
            checkout = os.path.join(directory, name, "Package")
            with open(os.path.join(checkout, THING), encoding="utf-8") as handle:
                self.assertEqual(handle.read(), THING_TEXT, f"{name} is back at HEAD")
            with open(os.path.join(checkout, "README.md"), encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "the package\n")
            self.assertFalse(os.path.exists(os.path.join(checkout, "stray.txt")))
            descriptor = os.open(os.path.join(directory, name + ".lock"), os.O_RDWR)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)  # raises if a run still held it
            finally:
                os.close(descriptor)

    def builds(self):
        return [call for call in self.calls() if call["arguments"][0] == "build"]


class MutateTaskTests(MutateTaskTestCase):
    def test_each_status_is_reported_for_what_it_is(self):
        result = self.mutate([
            mutant("killed", "return 42  // ANSWER", "return 41  // KILLME"),
            mutant("survived", "return 42  // ANSWER", "return 42  // still 42"),
            mutant("build-failed", "return 42  // ANSWER", "BREAK"),
            mutant("not-unique", "return x  // SAME", "return x + 1"),
            mutant("no-match", "return 43", "return 44"),
            mutant("ran-nothing", "return 42  // ANSWER", "return 0", filter="NoTests"),
        ])  # fmt: skip
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(self.statuses(), {
            "killed": "KILLED", "survived": "SURVIVED", "build-failed": "BUILD-FAILED", "not-unique": "ERROR",
            "no-match": "ERROR", "ran-nothing": "ERROR",
        })  # fmt: skip
        details = {entry["name"]: entry["detail"] for entry in self.results()["mutants"]}
        self.assertEqual(details["not-unique"], "find matches 2 times in HEAD's file, not once")
        self.assertEqual(details["no-match"], "find matches 0 times in HEAD's file, not once")
        self.assertEqual(details["ran-nothing"], "the filter's baseline did not pass unmutated: the filter ran no test "
                         "(its xUnit files name no test that passed)")
        self.assertEqual({entry["name"]: entry.get("log") for entry in self.results()["mutants"]}, {
            "killed": "mutant-1-killed.log", "survived": "mutant-2-survived.log",
            "build-failed": "mutant-3-build-failed.log", "not-unique": None, "no-match": None,
            "ran-nothing": "mutant-6-ran-nothing.log",
        }, "each mutant's files are named by its place in the file, which no other mutant's can be")  # fmt: skip
        self.assertIn("::error::1 mutants survived: survived", result.stdout)
        self.assertIn("::error::4 mutants reached no verdict: build-failed (BUILD-FAILED), not-unique (ERROR), "
                      "no-match (ERROR), ran-nothing (ERROR)", result.stdout)
        self.assertTrue(self.results()["source_unchanged"])
        self.assert_at_rest()

    def test_a_build_failure_runs_no_test(self):
        result = self.mutate([mutant("build-failed", "return 42  // ANSWER", "BREAK")])
        self.assertEqual([call["arguments"][0] for call in self.calls()], ["build", "build", "test", "build"],
                         "warm-up, the filter's baseline (build, test), then the mutant's build and no test")
        self.assertEqual(result.returncode, 1, "a compiler's refusal is no kill: the check did not pass")

    def test_report_only_does_not_fail_on_a_survivor(self):
        result = self.mutate([mutant("survived", "return 42  // ANSWER", "return 42  // still")], "--report-only")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.statuses(), {"survived": "SURVIVED"})

    def test_all_killed_passes(self):
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_copies_are_of_head_outside_the_checkout_and_seeded_with_dependencies_only(self):
        self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        warm_up, baseline_build, baseline_test, build, test = self.calls()
        self.assertEqual(baseline_test["thing"], self.head_thing, "the baseline runs the filter on HEAD")
        self.assertEqual(warm_up["thing"], self.head_thing, "a slot's first build in a run is of HEAD")
        cache = os.path.realpath(self.cache) + os.sep
        for call in (warm_up, baseline_build, baseline_test, build, test):
            self.assertTrue(os.path.realpath(call["cwd"]).startswith(cache), call["cwd"])
            self.assertEqual(os.path.basename(call["cwd"]), "Package", "the package keeps its directory's name")
            self.assertTrue(call["seeded"], "the dependency checkouts are copied from the checkout's .build")
        for flag in ("-debug-info-format", "-j"):
            self.assertIn(flag, build["arguments"])
        self.assertEqual("--disable-index-store" in build["arguments"], platform.system() == "Darwin")
        self.assertEqual(test["arguments"][test["arguments"].index("--filter") + 1], "Lib")
        self.assertIn("--parallel", test["arguments"], "XCTest writes its xUnit file only with --parallel")
        xunit = test["arguments"][test["arguments"].index("--xunit-output") + 1]
        self.assertEqual(os.path.dirname(xunit), self.path("results.logs"))
        self.assertEqual(os.stat(self.slots_dir()).st_mode & 0o777, 0o700, "the slots are private")
        self.assertEqual(os.stat(os.path.dirname(self.slots_dir())).st_mode & 0o777, 0o700)

    def test_every_mutant_starts_from_head_in_a_reused_copy(self):
        """One job: both mutants run in one copy. The first one's tests leave a stray file and change README.md
        there; the second must see neither, and only its own change to Thing.swift."""
        result = self.mutate([
            mutant("dirty", "return 42  // ANSWER", "return 41", filter="Dirty"),
            mutant("second", "public func again", "public func thrice", filter="Lib"),
        ], "--jobs", "1")  # fmt: skip
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)  # both survive
        calls = self.calls()
        self.assertEqual(len({call["cwd"] for call in calls}), 1, "one job, one copy")
        second = self.builds()[-1]
        self.assertFalse(second["stray"])
        self.assertEqual(second["readme"], "the package\n")
        expected = THING_TEXT.replace("public func again", "public func thrice", 1)
        self.assertEqual(second["thing"], hashlib.sha256(expected.encode()).hexdigest())
        self.assert_at_rest()

    def test_jobs_run_in_copies_of_their_own(self):
        mutants = [mutant(f"m{n}", "return 42  // ANSWER", f"return {n}  // KILLME") for n in range(4)]
        result = self.mutate(mutants, "--jobs", "2")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len({call["cwd"] for call in self.calls()}), 2)
        self.assertEqual({entry["slot"] for entry in self.results()["mutants"]}, {1, 2})
        self.assert_at_rest()

    def test_a_failing_baseline_is_not_read_as_kills(self):
        """The baseline runs whether or not `--baseline` is given (merge-gate review of PR #26: without it, a known
        flake or a broken filter in the filter's tests recorded a kill that never happened)."""
        for options in ((), ("--baseline",)):
            with self.subTest(options=options):
                result = self.mutate([
                    mutant("would-be-killed", "return 42  // ANSWER", "return 41", filter="AlwaysFails"),
                    mutant("killed", "return 42  // ANSWER", "return 41  // KILLME", filter="Unmutated"),
                ], *options)  # fmt: skip
                self.assertEqual(self.statuses(), {"would-be-killed": "ERROR", "killed": "KILLED"})
                baseline = {entry["filter"]: entry["passed"] for entry in self.results()["baseline"]}
                self.assertEqual(baseline, {"AlwaysFails": False, "Unmutated": True})
                self.assertIn("baseline AlwaysFails:", result.stdout)
                self.assertEqual(result.returncode, 1, "an ERROR is no kill")
                self.assert_at_rest()

    def test_a_change_to_the_checkout_during_the_run_is_caught(self):
        result = self.mutate([mutant("touch", "return 42  // ANSWER", "return 41", filter="Touch")])
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("changed during the run", result.stdout)
        self.assertFalse(self.results()["source_unchanged"])

    def test_uncommitted_changes_are_named_and_not_copied(self):
        with open(os.path.join(self.checkout, THING), "a", encoding="utf-8") as handle:
            handle.write("// uncommitted\n")
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        self.assertIn("has uncommitted changes; the slots hold HEAD", result.stdout)
        expected = THING_TEXT.replace("return 42  // ANSWER", "return 41  // KILLME")
        self.assertEqual(self.builds()[-1]["thing"], hashlib.sha256(expected.encode()).hexdigest())
        with open(os.path.join(self.checkout, THING), encoding="utf-8") as handle:
            self.assertTrue(handle.read().endswith("// uncommitted\n"))

    def test_a_test_run_past_the_timeout_is_a_timeout_not_a_kill(self):
        """Merge-gate review of PR #26, round 2: a hang that named no failed test counted as KILLED."""
        result = self.mutate([mutant("hangs", "return 42  // ANSWER", "return 41", filter="Block")], "--timeout", "1")
        self.assertEqual(self.statuses(), {"hangs": "TIMEOUT"})
        self.assertIn("timed out after 1 s, no failed test named", self.results()["mutants"][0]["detail"])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::1 mutants reached no verdict: hangs (TIMEOUT)", result.stdout)
        self.assert_at_rest()

    def test_an_interruption_stops_the_tests_and_removes_the_copies(self):
        process = self.mutate([mutant("hangs", "return 42  // ANSWER", "return 41", filter="Block")], wait=False)
        deadline = time.monotonic() + 60
        while not os.path.exists(os.path.join(self.home, "started")):
            self.assertLess(time.monotonic(), deadline, "the stand-in's test run never started")
            self.assertIsNone(process.poll(), process.stdout.read() if process.poll() is not None else "")
            time.sleep(0.05)
        process.send_signal(signal.SIGTERM)
        output, _ = process.communicate(timeout=60)
        self.assertEqual(process.returncode, 130, output)
        self.assertIn("Interrupted", output)
        test_pid = [call for call in self.calls() if call["arguments"][0] == "test"][0]["pid"]
        with self.assertRaises(ProcessLookupError):
            os.kill(test_pid, 0)
        self.assertTrue(self.results()["interrupted"])
        self.assertEqual(self.statuses(), {"hangs": "ERROR"})
        self.assert_at_rest()

    def test_slots_are_kept_warm_and_used_again_from_head_by_the_next_run(self):
        """The first run makes the slot; the second finds it warm (its build output still there), and although a
        killed run left a mutant and a stray file in it, builds only HEAD, then its own mutant."""
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")], "--jobs", "1")
        self.assertEqual([slot["created"] for slot in self.results()["slots"]], [True])
        checkout = self.slot_checkout(1)
        self.assertTrue(os.path.exists(os.path.join(checkout, ".build", "out", "built")))
        with open(os.path.join(checkout, THING), "w", encoding="utf-8") as handle:
            handle.write(THING_TEXT.replace("return 42  // ANSWER", "return 0  // left by a SIGKILL"))
        open(os.path.join(checkout, "stray.txt"), "w").close()
        first = len(self.calls())
        result = self.mutate([mutant("second", "public func again", "public func thrice")], "--jobs", "1")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)  # it survives
        self.assertEqual([slot["created"] for slot in self.results()["slots"]], [False])
        self.assertIn("(1 warm, 0 new)", result.stdout)
        self.assertIn("Warm slots kept for the next run", result.stdout)
        warm_up, _, build = [call for call in self.calls()[first:] if call["arguments"][0] == "build"]
        self.assertEqual(os.path.realpath(warm_up["cwd"]), os.path.realpath(checkout), "the same slot, at its path")
        self.assertEqual(warm_up["thing"], self.head_thing)
        self.assertFalse(warm_up["stray"])
        expected = THING_TEXT.replace("public func again", "public func thrice")
        self.assertEqual(build["thing"], hashlib.sha256(expected.encode()).hexdigest())
        with open(os.path.join(checkout, ".build", "out", "built"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().count("built"), 6, "the build output was kept, not made again")
        self.assert_at_rest()

    def test_a_slot_another_run_holds_is_never_used(self):
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")], "--jobs", "1")
        descriptor = os.open(os.path.join(self.slots_dir(), "slot-1.lock"), os.O_RDWR)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            first = len(self.calls())
            result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")], "--jobs", "1")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual([(s["slot"], s["created"]) for s in self.results()["slots"]], [(2, True)])
            for call in self.calls()[first:]:
                self.assertEqual(os.path.realpath(call["cwd"]), os.path.realpath(self.slot_checkout(2)))
            cleaned = self.mutate(None, "--clean-slots")
            self.assertIn("Kept slots 1: a run is using them", cleaned.stdout)
            self.assertTrue(os.path.isdir(self.slot_checkout(1)))
            self.assertFalse(os.path.exists(self.slot_checkout(2)))
        finally:
            os.close(descriptor)

    def test_a_warm_up_that_fails_is_made_again_from_an_empty_build(self):
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")], "--jobs", "1")
        build = os.path.join(self.slot_checkout(1), ".build")
        open(os.path.join(build, "out", "poison"), "w").close()
        first = len(self.calls())
        result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")], "--jobs", "1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.statuses(), {"second": "KILLED"})
        calls = [call["arguments"][0] for call in self.calls()[first:]]
        self.assertEqual(calls, ["build", "build", "build", "test", "build", "test"],
                         "warm-up, again from empty, baseline, mutant")
        self.assertFalse(os.path.exists(os.path.join(build, "out", "poison")))
        self.assertTrue(self.calls()[-1]["seeded"], "the seeded dependencies are kept")

    def test_a_slot_built_with_other_flags_is_built_again_from_an_empty_build(self):
        """A slot built without the index store kept test runners with no XCTest discovery after the flag was
        dropped: what a build derived under other flags is thrown away (the seed kept), once."""
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")], "--jobs", "1")
        built_with = os.path.join(self.slots_dir(), "slot-1", "built-with.json")
        with open(built_with, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), load_module().BUILD_FLAGS)
        with open(built_with, "w", encoding="utf-8") as handle:
            json.dump(["-debug-info-format", "none", "--disable-index-store", "--something-else"], handle)
        marker = os.path.join(self.slot_checkout(1), ".build", "out", "built")
        result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")], "--jobs", "1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with open(marker, encoding="utf-8") as handle:
            self.assertEqual(handle.read().count("built"), 3, "emptied: only this run's warm-up, baseline and mutant")
        self.assertTrue(self.calls()[-1]["seeded"], "the seeded dependencies are kept")
        first = len(self.calls())
        self.mutate([mutant("third", "return 42  // ANSWER", "return 39  // KILLME")], "--jobs", "1")
        with open(marker, encoding="utf-8") as handle:
            self.assertEqual(handle.read().count("built"), 6, "the same flags: kept")
        self.assertEqual(len(self.calls()) - first, 5)

    def test_a_slot_that_will_not_build_head_is_an_error_not_a_build_failure(self):
        with open(os.path.join(self.checkout, THING), "a", encoding="utf-8") as handle:
            handle.write("// BREAK\n")
        support.git(self.checkout, "commit", "-q", "-am", "HEAD does not build")
        self.head_thing = hashlib.sha256((THING_TEXT + "// BREAK\n").encode()).hexdigest()
        result = self.mutate([
            mutant("one", "return 42  // ANSWER", "return 41  // KILLME"),
            mutant("two", "public func again", "public func thrice"),
        ], "--jobs", "1")  # fmt: skip
        self.assertEqual(self.statuses(), {"one": "ERROR", "two": "ERROR"})
        for entry in self.results()["mutants"]:
            self.assertIn("HEAD does not build in slot 1", entry["detail"])
        self.assertEqual(len(self.builds()), 2, "tried twice, then given up for the run")
        self.assertEqual(result.returncode, 1, "no mutant killed is no pass (merge-gate review of PR #26)")
        self.assertIn("::error::2 mutants reached no verdict: one (ERROR), two (ERROR)", result.stdout)
        reported = self.mutate([mutant("one", "return 42  // ANSWER", "return 41  // KILLME")], "--report-only")
        self.assertEqual(reported.returncode, 0, "--report-only reports, whatever the statuses")
        self.assertEqual(self.statuses(), {"one": "ERROR"})

    def test_clean_slots_removes_the_slots_and_swiftpm_lock_files(self):
        self.mutate([mutant(f"m{n}", "return 42  // ANSWER", f"return {n}  // KILLME") for n in range(2)],
                    "--jobs", "2")
        self.assertTrue(any(name.endswith(".build.lock") for name in os.listdir(self.temporary)))
        directory = self.slots_dir()
        result = self.mutate(None, "--clean-slots")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Removed 2 warm slots", result.stdout)
        self.assert_only_lock_files_left(directory, 2)

    def assert_only_lock_files_left(self, directory, count):
        """The slots and SwiftPM's lock files are gone; the slots' own lock files stay, since unlinking one a run may
        have opened would let two runs hold one slot, and so do the directories: none is removed but a slot."""
        self.assertEqual(os.listdir(self.temporary), [])
        self.assertEqual(os.listdir(os.path.dirname(directory)), [os.path.basename(directory)])
        self.assertEqual(sorted(os.listdir(directory)), [f"slot-{n}.lock" for n in range(1, count + 1)])

    def test_clean_slots_after_a_run(self):
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")], "--clean-slots")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.statuses(), {"killed": "KILLED"})
        self.assert_only_lock_files_left(self.slots_dir(), 1)


class DiskStopTests(support.ScriptTestCase):
    def test_a_stop_for_disk_space_removes_the_slots_the_run_made_and_keeps_the_warm_ones(self):
        module = load_module()
        directory = private_directories(self.path("watchword-mutate-slots"), self.path("watchword-mutate-slots", "P"))
        for number in (1, 2):
            marked_slot(directory, number)
        open(os.path.join(directory, "slot-1", module.READY), "w").close()  # warm; slot 2 is this run's own
        runner = module.Runner(None, self.path("Package"), "HEAD", {}, self.path("logs"))
        runner.take_slots(directory, 1, new=False)
        runner.take_slots(directory, 1, new=True)
        self.assertEqual([(slot.number, slot.created) for slot in runner.slots], [(1, False), (2, True)])
        runner.disk_stop = "stopped: 2.9 GB free, below the 3.0 GB reserve"
        runner.release_slots()
        self.assertTrue(os.path.isdir(os.path.join(directory, "slot-1")))
        self.assertEqual(sorted(os.listdir(directory)), ["slot-1", "slot-1.lock", "slot-2.lock"])


class MutantsFileTests(MutateTaskTestCase):
    def assert_refused(self, mutants, message):
        result = self.mutate(mutants)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(message, result.stdout)
        self.assertEqual(self.calls(), [], "nothing was built")
        self.assertEqual(os.listdir(self.temporary), [])
        self.assertFalse(os.path.exists(self.cache), "no slots directory made for a refused request")

    def test_a_file_wrong_anywhere_runs_nothing(self):
        good = mutant("good", "return 42  // ANSWER", "return 41")
        cases = [
            ([good, {**good, "name": "typo", "fitler": "Lib"}], "needs exactly the keys"),
            ([good, good], "is not a unique"),
            ([mutant("outside", "a", "b", file="../elsewhere.swift")], "is not a file HEAD tracks"),
            ([mutant("untracked", "a", "b", file="Sources/Lib/New.swift")], "is not a file HEAD tracks"),
            ([mutant("option", "return 42", "return 41", filter="--help")], "not starting with '-'"),
            ([mutant("same", "return 42", "return 42")], "find must be non-empty and differ from replace"),
            ([mutant("empty", "", "x")], "find must be non-empty"),
            ([], "between 1 and 500 mutants"),
            ('{"mutants": [], "extra": 1}', 'expected one object with one key, "mutants"'),
            ("not json", "cannot read"),
            ([mutant("Same", "return 42  // ANSWER", "return 41"), mutant("x", "return 42  // ANSWER", "return 40"),
              mutant("same", "return 42  // ANSWER", "return 39")],
             "mutant 3: name 'same' differs only in case from mutant 1's; names must be unique ignoring case"),
        ]
        for mutants, message in cases:
            with self.subTest(message=message):
                self.assert_refused(mutants, message)

    def test_dry_run_checks_every_find_and_builds_nothing(self):
        result = self.mutate([
            mutant("once", "return 42  // ANSWER", "return 41"),
            mutant("twice", "return x  // SAME", "return x + 1"),
        ], "--dry-run")  # fmt: skip
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"once\s+READY\s+find matches once")
        self.assertRegex(result.stdout, r"twice\s+ERROR\s+find matches 2 times")
        self.assertEqual(self.calls(), [])
        self.assertEqual(os.listdir(self.temporary), [])
        self.assertFalse(os.path.exists(self.cache))

    def test_the_task_passes_its_flags_through(self):
        """mise-tasks/test/mutate is a wrapper: its `usage_` variables become mutate.py's options."""
        self.write("mutants.json", json.dumps({"mutants": [mutant("once", "return 42  // ANSWER", "return 41")]}))
        result = subprocess.run(
            ["bash", os.path.join(TASKS, "mutate")], cwd=self.checkout, capture_output=True, text=True, check=False,
            env={**self.environment, "TMPDIR": self.temporary, "usage_mutants": self.path("mutants.json"),
                 "usage_results": self.path("results.json"), "usage_timeout": "60", "usage_reserve_gb": "0",
                 "usage_copy_size_gb": "0.001", "usage_dry_run": "true", "usage_jobs": "1"},
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"once\s+READY")
        slots = self.make_slots_dir()
        marked_slot(slots, 1)
        result = subprocess.run(
            ["bash", os.path.join(TASKS, "mutate")], cwd=self.checkout, capture_output=True, text=True, check=False,
            env={**self.environment, "TMPDIR": self.temporary, "XDG_CACHE_HOME": self.cache,
                 "usage_results": self.path("results.json"), "usage_timeout": "60", "usage_reserve_gb": "0",
                 "usage_copy_size_gb": "0.001", "usage_clean_slots": "true"},
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Removed 1 warm slots", result.stdout)
        self.assertEqual(os.listdir(slots), ["slot-1.lock"])
        with open(os.path.join(TASKS, "mutate"), encoding="utf-8") as handle:
            self.assertNotIn("slots-dir", handle.read(), "the slots' place is not an option (round 2)")

    def test_the_task_writes_no_bytecode_beside_the_scripts(self):
        """mutate.py loads rerun.py and known_flakes.py by path; under `python3 -I` PYTHONDONTWRITEBYTECODE is
        ignored, so the wrapper passes -B (merge-gate review of PR #26, round 3)."""
        tasks = self.copy_of_tasks("test")
        self.write("mutants.json", json.dumps({"mutants": [mutant("once", "return 42  // ANSWER", "return 41")]}))
        result = subprocess.run(
            ["bash", os.path.join(tasks, "test", "mutate")], cwd=self.checkout, capture_output=True, text=True,
            check=False,
            env={**self.environment, "TMPDIR": self.temporary, "usage_mutants": self.path("mutants.json"),
                 "usage_results": self.path("results.json"), "usage_timeout": "60", "usage_reserve_gb": "0",
                 "usage_copy_size_gb": "0.001", "usage_dry_run": "true", "usage_jobs": "1"},
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNoBytecode(tasks)


class SlotSafetyTests(MutateTaskTestCase):
    """The tool removes only what it made (merge-gate review of PR #26: a slots directory that held the checkout lost
    it, `.git` included, through both a run's re-make of a half-made slot and `--clean-slots`; round 2: a link planted
    in a marked slot led a reset or an emptied `.build` into the checkout)."""

    def assert_checkout_intact(self, status=""):
        self.assertTrue(os.path.isdir(os.path.join(self.checkout, ".git")))
        self.assertEqual(support.git(self.checkout, "status", "--porcelain"), status)
        with open(os.path.join(self.checkout, THING), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), THING_TEXT)

    def test_the_slots_directory_is_not_an_option(self):
        """Round 1's two reproductions (a `--slots-dir` holding the checkout, run and cleaned) cannot be asked for: the
        slots live in the user's cache, under a name the tool derives."""
        for options in (("--slots-dir", self.path("X")), ("--clean-slots", "--slots-dir", self.path("X"))):
            with self.subTest(options=options):
                given = [mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")]
                result = self.mutate(given if "--clean-slots" not in options else None, *options)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("unrecognized arguments: --slots-dir", result.stderr)
                self.assertEqual(self.calls(), [])
                self.assert_checkout_intact()

    def test_a_slots_directory_inside_the_checkout_or_its_git_directory_is_refused(self):
        for inside in ((".cache",), (".git", "cache")):
            with self.subTest(inside=inside):
                self.cache = os.path.join(self.checkout, *inside)
                result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("is, holds or is inside", result.stdout)
                self.assertEqual(self.calls(), [])
                self.assertFalse(os.path.exists(self.cache), "nothing made there")
                self.assert_checkout_intact()

    def test_a_slot_whose_checkout_is_a_link_to_the_checkout_leaves_it_alone(self):
        """The review's demonstration (a), round 2: slot-1's `Package` replaced by a link to the real checkout. On
        831dc19 the next run's reset walked through the link and removed everything HEAD lacks, all of `.git` and an
        untracked file; now a slot whose checkout is not a real directory is half made, and is made again, the link
        unlinked and never followed."""
        self.write(os.path.join("Package", "untracked-notes.txt"), "precious\n")
        self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        slot = os.path.dirname(self.results()["slots"][0]["path"])
        shutil.rmtree(os.path.join(slot, "Package"))
        os.symlink(self.checkout, os.path.join(slot, "Package"))
        git_files = sorted(os.path.join(d, f) for d, _, fs in os.walk(os.path.join(self.checkout, ".git")) for f in fs)
        result = self.mutate([mutant("again", "return 42  // ANSWER", "return 40  // KILLME")])
        self.assertEqual(sorted(os.path.join(d, f) for d, _, fs in os.walk(os.path.join(self.checkout, ".git"))
                                for f in fs), git_files)
        self.assertEqual(self.read("Package", "untracked-notes.txt"), "precious\n")
        self.assert_checkout_intact(status="?? untracked-notes.txt")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(os.path.islink(os.path.join(slot, "Package")), "the slot was made again")

    def test_a_slot_whose_build_is_a_link_to_the_checkout_s_build_leaves_it_alone(self):
        """The review's demonstration (b), round 2: slot-1's `.build` replaced by a link to the checkout's, and the
        slot's record of its build flags removed. On 831dc19 the run emptied the checkout's `.build` through the link
        and exited 0; now the slot is made again, the link unlinked and never followed."""
        build = os.path.join(self.checkout, ".build")
        self.write(os.path.join("Package", ".build", "debug", "product"), "x")
        self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        slot = os.path.dirname(self.results()["slots"][0]["path"])
        before = sorted(os.path.relpath(os.path.join(d, f), build) for d, _, fs in os.walk(build) for f in fs)
        shutil.rmtree(os.path.join(slot, "Package", ".build"))
        os.symlink(build, os.path.join(slot, "Package", ".build"))
        os.remove(os.path.join(slot, "built-with.json"))
        result = self.mutate([mutant("again", "return 42  // ANSWER", "return 40  // KILLME")])
        after = sorted(os.path.relpath(os.path.join(d, f), build) for d, _, fs in os.walk(build) for f in fs)
        self.assertEqual(after, before, "the checkout's .build is as it was")
        self.assertEqual(self.read("Package", ".build", "debug", "product"), "x")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(os.path.islink(os.path.join(slot, "Package", ".build")))

    def test_a_slot_that_is_a_link_is_neither_used_nor_removed(self):
        """A `slot-<n>` that is a link to elsewhere counts as not the tool's: never followed, never removed."""
        slots = self.make_slots_dir()
        elsewhere = self.path("elsewhere")
        os.makedirs(elsewhere)
        self.write(os.path.join("elsewhere", "keep.txt"), "kept\n")
        marked_slot(self.path("elsewhere-slot"), 1)
        os.symlink(self.path("elsewhere-slot", "slot-1"), os.path.join(slots, "slot-1"))
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([s["slot"] for s in self.results()["slots"]], [2])
        cleaned = self.mutate(None, "--clean-slots")
        self.assertIn("Left alone: slot-1", cleaned.stdout)
        self.assertTrue(os.path.islink(os.path.join(slots, "slot-1")))
        self.assertTrue(os.path.isdir(self.path("elsewhere-slot", "slot-1", "Package")))
        self.assertEqual(self.read("elsewhere", "keep.txt"), "kept\n")

    def test_a_slot_without_the_marker_is_neither_used_nor_removed(self):
        """A `slot-1` the tool did not make (no marker): a run makes slot 2 beside it, and clean leaves it."""
        slots = self.make_slots_dir()
        os.makedirs(os.path.join(slots, "slot-1", "Package"))
        with open(os.path.join(slots, "slot-1", "Package", "keep.txt"), "w", encoding="utf-8") as handle:
            handle.write("someone's\n")
        open(os.path.join(slots, "slot-1", "ready"), "w").close()
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([(s["slot"], s["created"]) for s in self.results()["slots"]], [(2, True)])
        cleaned = self.mutate(None, "--clean-slots")
        self.assertIn("Removed 1 warm slots", cleaned.stdout)
        self.assertIn("Left alone: slot-1", cleaned.stdout)
        with open(os.path.join(slots, "slot-1", "Package", "keep.txt"), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "someone's\n")
        self.assertFalse(os.path.exists(os.path.join(slots, "slot-2")))


class PrivateSlotsTests(MutateTaskTestCase):
    """The slots live in a directory only the user can write (merge-gate review of PR #26, round 2: in the shared /tmp
    another user could plant a marked slot, so a forged marker was all it took). A root that is a link, another user's
    or open to others is refused before anything is made or removed, and so is one under a directory others can
    write."""

    def assert_refused(self, result, message):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(message, result.stdout)
        self.assertEqual(self.calls(), [], "nothing was built")

    def test_a_root_that_is_a_link_is_refused(self):
        os.makedirs(self.cache)
        planted = self.path("planted")
        os.makedirs(planted, 0o700)
        marked_slot(planted, 1)
        os.symlink(planted, os.path.join(self.cache, "watchword-mutate-slots"))
        for options in ((), ("--clean-slots",)):
            with self.subTest(options=options):
                given = None if options else [mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")]
                self.assert_refused(self.mutate(given, *options), "is a link or a file")
                self.assertEqual(sorted(os.listdir(planted)), ["slot-1"], "nothing made or removed through it")

    def test_a_root_open_to_other_users_is_refused(self):
        directory = self.make_slots_dir()
        marked_slot(directory, 1)
        for path in (os.path.dirname(directory), directory):
            with self.subTest(path=os.path.basename(path)):
                os.chmod(path, 0o770)
                try:
                    self.assert_refused(self.mutate(None, "--clean-slots"), "is open to other users (mode 770)")
                    self.assert_refused(self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")]),
                                        "is open to other users")
                finally:
                    os.chmod(path, 0o700)
                self.assertTrue(os.path.isdir(os.path.join(directory, "slot-1")), "nothing removed")

    def test_a_cache_under_a_directory_others_can_write_is_refused(self):
        shared = self.path("shared")
        os.makedirs(shared)
        os.chmod(shared, 0o777)  # writable by all, not sticky: another user could move the cache away
        self.cache = os.path.join(shared, "cache")
        self.assert_refused(self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")]),
                            "is writable by other users")
        os.chmod(shared, 0o1777)  # sticky, like /tmp: nobody else can move what the user made there
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_root_of_another_user_is_refused(self):
        module = load_module()
        directory = self.make_slots_dir()
        with mock.patch.object(module.os, "getuid", return_value=os.getuid() + 4242):
            with self.assertRaises(module.Refused) as refusal:
                module.slots_directory(directory, create=False)
        self.assertIn("belongs to another user", str(refusal.exception))

    def test_a_marker_of_another_user_marks_nothing(self):
        module = load_module()
        home = marked_slot(self.make_slots_dir(), 1)
        self.assertTrue(module.owned(home))
        with mock.patch.object(module.os, "getuid", return_value=os.getuid() + 4242):
            self.assertFalse(module.owned(home))

    def test_a_marker_that_is_a_link_marks_nothing(self):
        module = load_module()
        home = marked_slot(self.make_slots_dir(), 1)
        os.rename(os.path.join(home, module.MARKER), self.path("marker.json"))
        os.symlink(self.path("marker.json"), os.path.join(home, module.MARKER))
        self.assertFalse(module.owned(home))

    def test_the_root_is_made_private_and_made_again_when_removed(self):
        self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        shutil.rmtree(os.path.join(self.cache, "watchword-mutate-slots"))
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for path in (self.slots_dir(), os.path.dirname(self.slots_dir())):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o700)


class CleanSlotsTests(MutateTaskTestCase):
    """`--clean-slots` removes slots and nothing else, and says when it could not."""

    def test_no_directory_but_a_slot_is_removed(self):
        """The review's demonstration (round 2, Low): `--clean-slots` and a refused plan removed the user's own empty
        directories. Now no directory is removed but a slot this tool made."""
        directory = self.make_slots_dir()
        for options in (("--clean-slots",), ("--clean-slots", "--dry-run")):
            with self.subTest(options=options):
                result = self.mutate(None, *options)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(os.path.isdir(directory))
                self.assertTrue(os.path.isdir(os.path.dirname(directory)))
        refused = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")], "--copy-size-gb",
                              "100000")
        self.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
        self.assertTrue(os.path.isdir(directory), "a refused plan removes no directory")
        self.assertEqual(os.listdir(self.cache), ["watchword-mutate-slots"])

    def test_nothing_to_clean_says_so(self):
        result = self.mutate(None, "--clean-slots")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("No warm slots under", result.stdout)
        self.assertFalse(os.path.exists(self.cache), "nothing made to say so")

    def test_a_removal_that_fails_is_reported_and_exits_1(self):
        """The nit of round 2: a slot rmtree could not remove was reported as removed, and the exit was 0."""
        module = load_module()
        directory = private_directories(self.path("watchword-mutate-slots"), self.path("watchword-mutate-slots", "P"))
        marked_slot(directory, 1)
        real = shutil.rmtree

        def stubborn(path, **handlers):
            handler = handlers.get("onexc") or handlers.get("onerror")
            error = PermissionError(13, "Permission denied", path)
            handler(os.unlink, path, error if "onexc" in handlers else (PermissionError, error, None))

        output = io.StringIO()
        with mock.patch.object(module.shutil, "rmtree", stubborn), contextlib.redirect_stdout(output):
            status = module.report_clean(directory)
        self.assertEqual(status, 1)
        self.assertIn("::error::slot-1 under", output.getvalue())
        self.assertIn("was not removed", output.getvalue())
        self.assertIn("Permission denied", output.getvalue())
        self.assertTrue(os.path.isdir(os.path.join(directory, "slot-1")))
        real(os.path.join(directory, "slot-1"))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(module.report_clean(directory), 0)


class KillEvidenceTests(MutateTaskTestCase):
    """KILLED only when the test run's xUnit files name a failed test that the filter selects and that is not a known
    flake (merge-gate review of PR #26, round 2: any non-zero exit or a timeout counted as a kill)."""

    def test_only_a_failed_test_of_the_filter_is_a_kill(self):
        result = self.mutate([
            mutant("swift-testing", "return 42  // ANSWER", "return 41  // KILLME"),
            mutant("xctest", "return 42  // ANSWER", "return 41", filter="XCFail"),
            mutant("crash", "return 42  // ANSWER", "return 41", filter="Crash"),
            mutant("outside", "return 42  // ANSWER", "return 41", filter="Outside"),
            mutant("lies", "return 42  // ANSWER", "return 41", filter="Lies"),
        ])  # fmt: skip
        self.assertEqual(self.statuses(), {
            "swift-testing": "KILLED", "xctest": "KILLED", "crash": "ERROR", "outside": "ERROR", "lies": "ERROR",
        })  # fmt: skip
        details = {entry["name"]: entry["detail"] for entry in self.results()["mutants"]}
        self.assertEqual(details["swift-testing"], "failed: LibTests.LibTests/check()")
        self.assertEqual(details["xctest"], "failed: LibTests.XCFailTests/testCheck")
        self.assertIn("swift test exited 1 and named no failed test (a crash", details["crash"])
        self.assertIn("the failed tests are not the filter's (LibTests.OtherTests/check())", details["outside"])
        self.assertIn("swift test exited 0, but its xUnit files name failed tests", details["lies"])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("reached no verdict: crash (ERROR), outside (ERROR), lies (ERROR)", result.stdout)
        logs = sorted(os.listdir(self.path("results.logs")))
        self.assertIn("mutant-2-xctest.xml", logs)
        self.assertIn("mutant-2-xctest-swift-testing.xml", logs)

    def test_a_known_flake_failing_is_not_a_kill(self):
        tasks = self.path("tasks")
        os.makedirs(tasks)
        for name in ("mutate.py", "rerun.py", "known_flakes.py"):
            shutil.copy(os.path.join(TASKS, name), tasks)
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        with open(os.path.join(tasks, "known-flakes.txt"), "w", encoding="utf-8") as handle:
            handle.write(f"LibTests.KnownFlakeTests/check() claude/flake-fix added={today}\n")
        self.script = os.path.join(tasks, "mutate.py")
        result = self.mutate([mutant("flake", "return 42  // ANSWER", "return 41", filter="KnownFlake")])
        self.assertEqual(self.statuses(), {"flake": "ERROR"})
        self.assertIn("only known flakes failed (LibTests.KnownFlakeTests/check())",
                      self.results()["mutants"][0]["detail"])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        with open(os.path.join(tasks, "known-flakes.txt"), "w", encoding="utf-8") as handle:
            handle.write("not a list\n")
        refused = self.mutate([mutant("flake", "return 42  // ANSWER", "return 41", filter="KnownFlake")])
        self.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
        self.assertIn("the known-flakes list cannot be read", refused.stdout)

    def test_the_filter_selects_by_identifier_and_nested_type(self):
        selects = load_module().selects
        self.assertTrue(selects("LibTests.Outer", "LibTests.Outer.Inner/check()"))
        self.assertTrue(selects("LibTests.Outer/Inner", "LibTests.Outer.Inner/check()"))
        self.assertTrue(selects("check\\(\\)$", "LibTests.Outer/check()"))
        self.assertFalse(selects("Other", "LibTests.Outer/check()"))
        self.assertTrue(selects("(", "LibTests.Outer/check()"), "a regex Python cannot read is swift's to judge")


class RealOutputTests(MutateTaskTestCase):
    """The verdicts on what `swift test --parallel` really writes (REAL_RUNS), not on a stand-in's idea of it. At
    4a0733c an XCTest-only filter's baseline was "the filter ran no test", because only `[1/1] Testing …` is printed
    when XCTest tests pass under `--parallel`, so no mutant on it could be judged (merge-gate review of PR #26, round
    3). The xUnit files are now the one source: a run ran its filter when they name a test that passed."""

    def setUp(self):
        super().setUp()
        self.install("swift", REAL_SWIFT)

    def run_real(self, plan, *mutants, jobs=None):
        with open(os.path.join(self.home, "real.json"), "w", encoding="utf-8") as handle:
            json.dump({"runs": REAL_RUNS, "plan": plan}, handle)
        result = self.mutate(list(mutants), "--report-only", *(["--jobs", str(jobs)] if jobs else []))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        details = {entry["name"]: entry["detail"] for entry in self.results()["mutants"]}
        baselines = {entry["filter"]: entry["detail"] for entry in self.results()["baseline"]}
        return self.statuses(), details, baselines

    def test_an_xctest_only_filter_is_judged(self):
        statuses, details, baselines = self.run_real(
            {"MiniTests.XT": {"head": "xct-head", "mutated": "xct-wrong"},
             "MiniTests\\.XT": {"head": "xct-head", "mutated": "xct-head"}},
            mutant("wrong", "return 42  // ANSWER", "return 41", filter="MiniTests.XT"),
            mutant("same", "return 42  // ANSWER", "return 42", filter="MiniTests\\.XT"),
        )  # fmt: skip
        self.assertEqual(statuses, {"wrong": "KILLED", "same": "SURVIVED"})
        self.assertEqual(details["wrong"], "failed: MiniTests.XT/testAnswer")
        self.assertEqual(baselines["MiniTests.XT"], "passed: 1 XCTest, 0 Swift Testing tests")

    def test_a_swift_testing_only_filter_is_judged(self):
        statuses, details, baselines = self.run_real(
            {"MiniTests.ST": {"head": "st-head", "mutated": "st-wrong"},
             "MiniTests\\.ST": {"head": "st-head", "mutated": "st-head"}},
            mutant("wrong", "return 42  // ANSWER", "return 41", filter="MiniTests.ST"),
            mutant("same", "return 42  // ANSWER", "return 42", filter="MiniTests\\.ST"),
        )  # fmt: skip
        self.assertEqual(statuses, {"wrong": "KILLED", "same": "SURVIVED"})
        self.assertEqual(details["wrong"], "failed: MiniTests.ST/answerIsRight()")
        self.assertEqual(baselines["MiniTests.ST"], "passed: 0 XCTest, 1 Swift Testing tests")

    def test_a_filter_that_matches_nothing_ran_no_test(self):
        statuses, details, baselines = self.run_real(
            {"NoSuchTest": {"head": "none", "mutated": "none"}},
            mutant("nothing", "return 42  // ANSWER", "return 41", filter="NoSuchTest"),
        )  # fmt: skip
        self.assertEqual(statuses, {"nothing": "ERROR"})
        self.assertEqual(baselines["NoSuchTest"], "the filter ran no test (its xUnit files name no test that passed)")

    def test_a_run_that_names_fewer_tests_than_its_baseline_is_no_survival(self):
        """A mixed filter whose XCTest half stopped running (a toolchain that skipped XCTest discovery did that, round
        1) would otherwise pass as a survivor on its Swift Testing half alone."""
        statuses, details, baselines = self.run_real(
            {"MiniTests.XT|MiniTests.ST": {"head": "both-head", "mutated": "st-head"}},
            mutant("half", "return 42  // ANSWER", "return 42", filter="MiniTests.XT|MiniTests.ST"),
        )  # fmt: skip
        self.assertEqual(statuses, {"half": "ERROR"})
        self.assertEqual(details["half"], "ran 1 fewer tests than its baseline (MiniTests.XT/testAnswer did not pass "
                         "again): not a survival")
        self.assertEqual(baselines["MiniTests.XT|MiniTests.ST"], "passed: 1 XCTest, 1 Swift Testing tests")

    def test_each_mutant_is_judged_and_kept_from_files_of_its_own(self):
        """Merge-gate review of PR #26, round 4, its reproduction: a mutant's files were `mutant-<name>.xml` and
        `mutant-<name>-swift-testing.xml`, so mutant `a-swift-testing`'s XCTest file was mutant `a`'s Swift Testing
        file. With two jobs the runs raced over it (one mutant could be judged from the other's file), and whichever
        wrote last, one mutant's kept evidence was the other's. Each mutant's files now carry its place in the file."""
        statuses, details, baselines = self.run_real(
            {"MiniTests.ST": {"head": "st-head", "mutated": "st-wrong"},
             "MiniTests.XT": {"head": "xct-head", "mutated": "xct-head"}},
            mutant("a", "return 42  // ANSWER", "return 41", filter="MiniTests.ST"),
            mutant("a-swift-testing", "return 42  // ANSWER", "return 42", filter="MiniTests.XT"),
            jobs=2,
        )  # fmt: skip
        self.assertEqual(statuses, {"a": "KILLED", "a-swift-testing": "SURVIVED"})
        stems = {entry["name"]: entry["log"][:-len(".log")] for entry in self.results()["mutants"]}

        def cases(name):
            return set(re.findall(r'<testcase classname="([^"]+)" name="([^"]+)"', self.read("results.logs", name)))

        # Each mutant's files, found from its own result: its XCTest file and its Swift Testing file hold its run.
        a, other = stems["a"], stems["a-swift-testing"]
        self.assertEqual(cases(a + "-swift-testing.xml"), {("MiniTests.ST", "answerIsRight()")})
        self.assertIn("<failure", self.read("results.logs", a + "-swift-testing.xml"), "a's own failed run")
        self.assertEqual(cases(a + ".xml"), set())
        self.assertEqual(cases(other + ".xml"), {("MiniTests.XT", "testAnswer")},
                         "a-swift-testing's XCTest file holds its own passed run, not a's Swift Testing results")
        self.assertEqual(cases(other + "-swift-testing.xml"), set())
        self.assertEqual(stems, {"a": "mutant-1-a", "a-swift-testing": "mutant-2-a-swift-testing"})

    def test_a_crash_swiftpm_names_is_a_kill_and_one_it_cannot_is_an_error(self):
        """Under `--parallel` an XCTest test runs in a process of its own, and SwiftPM records its crash as that test's
        failure: the selected test failed on the mutant after passing on its baseline, which is a kill. A Swift Testing
        crash ends the whole run, its file cut off and no test named: an ERROR."""
        statuses, details, baselines = self.run_real(
            {"MiniTests.XT": {"head": "xct-head", "mutated": "xct-crash"},
             "MiniTests.ST": {"head": "st-head", "mutated": "st-crash"}},
            mutant("xctest-crash", "return 42  // ANSWER", "fatalError()", filter="MiniTests.XT"),
            mutant("testing-crash", "return 42  // ANSWER", "fatalError() ", filter="MiniTests.ST"),
        )  # fmt: skip
        self.assertEqual(statuses, {"xctest-crash": "KILLED", "testing-crash": "ERROR"})
        self.assertEqual(details["xctest-crash"], "failed: MiniTests.XT/testAnswer")
        self.assertIn("the test run's xUnit file cannot be read", details["testing-crash"])


class SlotLockTests(MutateTaskTestCase):
    """Lock files are never unlinked, so every run that opens `slot-<n>.lock` locks one inode (merge-gate review of PR
    #26: a lock unlinked while held let two runs hold one slot)."""

    def test_a_run_that_opened_the_lock_before_a_clean_still_excludes_every_other(self):
        module = load_module()
        self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")], "--jobs", "1")
        lock = os.path.join(self.slots_dir(), "slot-1.lock")
        opened_before = os.open(lock, os.O_RDWR)  # run B opens the file...
        try:
            removed, kept, foreign, failed = module.clean_slots(self.slots_dir())  # ...a clean runs...
            self.assertEqual((removed, kept, foreign, failed), ([1], [], [], []))
            fcntl.flock(opened_before, fcntl.LOCK_EX | fcntl.LOCK_NB)  # ...and B locks after it
            self.assertIsNone(module.try_lock(lock), "run C cannot lock slot 1 while B holds it")
        finally:
            os.close(opened_before)
        descriptor = module.try_lock(lock)
        self.assertIsNotNone(descriptor)
        os.close(descriptor)

    def test_a_lock_is_never_taken_through_a_link_or_in_a_directory_that_is_gone(self):
        module = load_module()
        self.assertIsNone(module.try_lock(self.path("gone", "slot-1.lock")))
        self.assertFalse(os.path.exists(self.path("gone")), "no directory made for a lock")
        self.write("target", "kept\n")
        os.symlink(self.path("target"), self.path("slot-1.lock"))
        with self.assertRaises(OSError):
            module.try_lock(self.path("slot-1.lock"))
        self.assertEqual(self.read("target"), "kept\n")


class ResultsPathTests(MutateTaskTestCase):
    """The run may write its results inside the checkout where asked: that is not "the checkout changed" (exit 3). It
    writes them only to a new file or over its own earlier results, never in a git directory or through a link, and
    empties a logs directory only if a run made it (merge-gate review of PR #26, round 2: `--results .git/config` broke
    the repository, and an ignored file, a file outside the checkout and a link's target were overwritten)."""

    KILLED = [mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")]

    def assert_refused(self, path, message):
        before = len(self.calls())
        result = self.mutate(self.KILLED, "--results", path)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(message, result.stdout)
        self.assertEqual(len(self.calls()), before, "nothing was built")
        return result

    def test_results_inside_the_checkout_that_git_does_not_ignore(self):
        result = self.mutate(self.KILLED, "--results", os.path.join(self.checkout, "out", "res.json"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with open(os.path.join(self.checkout, "out", "res.json"), encoding="utf-8") as handle:
            report = json.load(handle)
        self.assertTrue(report["source_unchanged"])
        self.assertEqual(report["tool"], load_module().TOOL)
        self.assertTrue(os.path.isfile(os.path.join(self.checkout, "out", "res.logs", "mutant-1-killed.log")))

    def test_a_change_beside_the_results_is_still_caught(self):
        result = self.mutate([mutant("touch", "return 42  // ANSWER", "return 41", filter="Touch")],
                             "--results", os.path.join(self.checkout, "out", "res.json"))
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)

    def test_a_tracked_results_path_is_refused(self):
        for path in ("README.md", "Sources.json"):  # the second's logs directory, Sources.logs, is tracked
            with self.subTest(path=path):
                if path == "Sources.json":
                    os.makedirs(os.path.join(self.checkout, "Sources.logs"), exist_ok=True)
                    self.write(os.path.join("Package", "Sources.logs", "mine.txt"), "mine\n")
                    support.git(self.checkout, "add", "Sources.logs")
                    support.git(self.checkout, "commit", "-q", "-m", "a tracked directory named like the logs")
                self.assert_refused(os.path.join(self.checkout, path), "a file the checkout tracks")
                self.assertEqual(support.git(self.checkout, "status", "--porcelain"), "")

    def test_nothing_is_written_in_a_git_directory(self):
        """The review's demonstration: `--results .git/config` exited 0 and broke the repository."""
        config = self.read("Package", ".git", "config")
        for path in (os.path.join(self.checkout, ".git", "config"), os.path.join(self.checkout, ".git", "new.json"),
                     os.path.join(self.checkout, ".git", "refs", "notes.json")):
            with self.subTest(path=path):
                self.assert_refused(path, "is in a git directory")
                self.assertEqual(self.read("Package", ".git", "config"), config)
                self.assertFalse(os.path.exists(os.path.join(self.checkout, ".git", "new.json")))
        bare = self.path("bare.git")
        support.git(self.checkout, "clone", "-q", "--bare", self.checkout, bare)
        self.assert_refused(os.path.join(bare, "results.json"), "is in a git directory")
        self.assertEqual(support.git(self.checkout, "status", "--porcelain"), "")

    def test_an_ignored_or_outside_file_is_not_overwritten(self):
        """The review's demonstration: an ignored `.build/notes.json` and a file outside the checkout were each
        overwritten with the report."""
        self.write(os.path.join("Package", ".build", "notes.json"), '{"mine": true}\n')
        self.write("outside.json", "mine\n")
        self.write("not-ours.json", '{"tool": "something else"}\n')
        for path, original in ((os.path.join(self.checkout, ".build", "notes.json"), '{"mine": true}\n'),
                               (self.path("outside.json"), "mine\n"),
                               (self.path("not-ours.json"), '{"tool": "something else"}\n')):
            with self.subTest(path=path):
                self.assert_refused(path, "is not a results file test:mutate wrote")
                with open(path, encoding="utf-8") as handle:
                    self.assertEqual(handle.read(), original)

    def test_a_results_path_that_is_a_link_is_not_written_through(self):
        """The review's demonstration: the target of a linked results path was overwritten. A link is refused even
        to an earlier results file of the tool's."""
        self.mutate(self.KILLED, "--results", self.path("earlier.json"))
        earlier = self.read("earlier.json")
        self.write("target.txt", "mine\n")
        for target in (self.path("target.txt"), self.path("earlier.json")):
            with self.subTest(target=target):
                link = self.path("linked.json")
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(link)
                os.symlink(target, link)
                result = self.mutate(self.KILLED, "--results", link)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("is a link", result.stdout)
        self.assertEqual(self.read("target.txt"), "mine\n")
        self.assertEqual(self.read("earlier.json"), earlier)

    def test_its_own_earlier_results_are_replaced(self):
        self.mutate(self.KILLED)
        first = self.results()
        result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([entry["name"] for entry in self.results()["mutants"]], ["second"])
        self.assertNotEqual(self.results()["mutants"], first["mutants"])
        self.assertEqual([name for name in os.listdir(self.scratch) if name.startswith(".results")], [],
                         "no temporary file left beside it")

    def test_a_results_file_that_appears_during_the_run_is_not_replaced(self):
        module = load_module()
        self.write("late.json", "mine\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertFalse(module.write_results(self.path("late.json"), {"tool": module.TOOL, "mutants": []}))
        self.assertEqual(self.read("late.json"), "mine\n")
        self.assertIn("was not replaced; the results follow", output.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(module.write_results(self.path("fresh.json"), {"tool": module.TOOL, "mutants": []}))
        self.assertEqual(json.loads(self.read("fresh.json"))["tool"], module.TOOL)

    def test_the_temporary_results_file_is_its_own_and_never_left_behind(self):
        """Merge-gate review of PR #26, round 3: a file at `.<name>.<pid>.tmp` was unlinked unchecked, and an
        interruption could leave the temporary file. It is now made by `mkstemp` and removed unless renamed."""
        module = load_module()
        planted = self.write(os.path.join("files", f".late.json.{os.getpid()}.tmp"), "someone else's\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(module.write_results(self.path("files", "late.json"), {"tool": module.TOOL, "mutants": []}))
        self.assertEqual(self.read("files", os.path.basename(planted)), "someone else's\n")
        expected = sorted([os.path.basename(planted), "late.json"])
        self.assertEqual(sorted(os.listdir(self.path("files"))), expected)
        with mock.patch.object(module.os, "replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                module.write_results(self.path("files", "other.json"), {"tool": module.TOOL, "mutants": []})
        self.assertEqual(sorted(os.listdir(self.path("files"))), expected, "a failed write leaves no temporary file")

    def test_a_logs_marker_the_tool_did_not_write_empties_nothing(self):
        """Merge-gate review of PR #26, round 3, its demonstration: `victim/notes.logs/` held an empty
        `.watchword-mutate-logs` and a `baseline-1.log` with "precious" in it, and `--results victim/notes.json`
        replaced the file. A marker now counts only as a regular file of the user's whose JSON names the tool and the
        user's uid."""
        self.write(os.path.join("victim", "notes.logs", ".watchword-mutate-logs"), "")
        self.write(os.path.join("victim", "notes.logs", "baseline-1.log"), "precious\n")
        self.assert_refused(self.path("victim", "notes.json"), "has a .watchword-mutate-logs that test:mutate did "
                            "not write")
        self.assertEqual(self.read("victim", "notes.logs", "baseline-1.log"), "precious\n")
        module = load_module()
        marker = self.path("victim", "notes.logs", ".watchword-mutate-logs")
        for content in ('{"tool": "something else", "uid": %d}' % os.getuid(),
                        '{"tool": "%s", "uid": %d}' % (module.TOOL, os.getuid() + 1),
                        '{"tool": "%s"}' % module.TOOL, "not json"):
            with self.subTest(content=content):
                with open(marker, "w", encoding="utf-8") as handle:
                    handle.write(content)
                self.assert_refused(self.path("victim", "notes.json"), "that test:mutate did not write")
                self.assertEqual(self.read("victim", "notes.logs", "baseline-1.log"), "precious\n")
        os.unlink(marker)
        self.write("real-marker", '{"tool": "%s", "uid": %d}' % (module.TOOL, os.getuid()))
        os.symlink(self.path("real-marker"), marker)
        self.assert_refused(self.path("victim", "notes.json"), "that test:mutate did not write")
        self.assertEqual(self.read("victim", "notes.logs", "baseline-1.log"), "precious\n")

    def test_its_own_marker_and_round_2_s_are_accepted(self):
        """A logs directory of a run in flight when round 3 landed carries round 2's line: it is used again, and its
        marker rewritten as JSON."""
        self.mutate(self.KILLED)
        module = load_module()
        marker = self.path("results.logs", ".watchword-mutate-logs")
        self.assertEqual(json.loads(self.read("results.logs", ".watchword-mutate-logs")),
                         {"tool": module.TOOL, "uid": os.getuid(), "about": "logs of one run, replaced by the next"})
        with open(marker, "wb") as handle:
            handle.write(module.LOGS_MARKER_ROUND_2)
        result = self.mutate(self.KILLED)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(self.read("results.logs", ".watchword-mutate-logs"))["tool"], module.TOOL)

    def test_a_logs_directory_a_run_did_not_make_is_not_emptied(self):
        self.write(os.path.join("elsewhere.logs", "notes.txt"), "mine\n")
        self.assert_refused(self.path("elsewhere.json"), "has no .watchword-mutate-logs")
        self.assertEqual(self.read("elsewhere.logs", "notes.txt"), "mine\n")

    def test_a_logs_directory_holding_anything_a_run_would_not_write_is_not_emptied(self):
        self.mutate(self.KILLED)
        logs = self.path("results.logs")
        self.write(os.path.join("results.logs", "notes.txt"), "mine\n")
        self.assert_refused(self.path("results.json"), "holds 'notes.txt'")
        os.unlink(os.path.join(logs, "notes.txt"))
        self.write("target.log", "mine\n")
        os.symlink(self.path("target.log"), os.path.join(logs, "mutant-linked.log"))
        self.assert_refused(self.path("results.json"), "holds 'mutant-linked.log'")
        self.assertEqual(self.read("target.log"), "mine\n")
        os.unlink(os.path.join(logs, "mutant-linked.log"))
        shutil.rmtree(logs)
        os.symlink(self.path("elsewhere"), logs)
        self.assert_refused(self.path("results.json"), "is not a directory of the user's")

    def test_a_previous_run_s_logs_are_replaced(self):
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")])
        result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(os.listdir(self.path("results.logs"))), [
            ".watchword-mutate-logs", "baseline-1-swift-testing.xml", "baseline-1.log", "baseline-1.xml",
            "mutant-1-second-swift-testing.xml", "mutant-1-second.log", "mutant-1-second.xml",
        ])  # fmt: skip

    def test_the_files_of_a_mutant_with_the_longest_name_are_a_run_s(self):
        """`mutant-<n>-` and an 80-character name: a run's files, so the next run empties the directory."""
        longest = [mutant("n" * 80, "return 42  // ANSWER", "return 41  // KILLME")]
        self.mutate(longest)
        self.assertIn("mutant-1-" + "n" * 80 + "-swift-testing.xml", os.listdir(self.path("results.logs")))
        result = self.mutate(longest)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_logs_directory_of_a_run_before_round_4_is_emptied(self):
        """Before round 4 a mutant's files were named `mutant-<name>.*`; a logs directory a run left then (its marker
        the tool's) is emptied and used again, not refused."""
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")])
        for suffix in (".log", ".xml", "-swift-testing.xml"):
            os.rename(self.path("results.logs", "mutant-1-first" + suffix),
                      self.path("results.logs", "mutant-first" + suffix))
        result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("mutant-first.log", os.listdir(self.path("results.logs")))


class SharedSlotsTests(MutateTaskTestCase):
    """Slots are keyed by repository, so its worktrees share them and a removed worktree leaves none behind."""

    def test_a_second_worktree_finds_the_first_worktree_s_slot_warm(self):
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")], "--jobs", "1")
        directory = self.slots_dir()
        worktree = self.path("Other")
        support.git(self.checkout, "worktree", "add", "-q", "--detach", worktree)
        main = self.checkout
        self.checkout = worktree
        try:
            result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")], "--jobs", "1")
        finally:
            self.checkout = main
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("(1 warm, 0 new)", result.stdout)
        self.assertEqual(self.slots_dir(), directory, "one set of slots for the repository")
        self.assertEqual(self.results()["slots"][0]["path"], os.path.join(directory, "slot-1", "Package"))

    def test_a_slot_of_another_repository_is_not_used_warm(self):
        module = load_module()
        self.mutate([mutant("first", "return 42  // ANSWER", "return 41  // KILLME")], "--jobs", "1")
        marker = os.path.join(self.slots_dir(), "slot-1", module.MARKER)
        with open(marker, "w", encoding="utf-8") as handle:
            json.dump({"tool": module.TOOL, "repository": "/elsewhere/.git"}, handle)
        result = self.mutate([mutant("second", "return 42  // ANSWER", "return 40  // KILLME")], "--jobs", "1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([(s["slot"], s["created"]) for s in self.results()["slots"]], [(2, True)])


class BuildFlagsTests(unittest.TestCase):
    """On Linux SwiftPM discovers XCTest tests through the index store: a slot built without it ran no XCTest test
    (`swift test` printed "Skipping XCTest discovery"), so the index store is disabled on macOS only."""

    def test_the_index_store_is_kept_off_darwin(self):
        flags = load_module().build_flags
        self.assertEqual(flags("Linux"), ["-debug-info-format", "none"])
        self.assertEqual(flags("Darwin"), ["-debug-info-format", "none", "--disable-index-store"])


class PlanJobsTests(unittest.TestCase):
    """How many slots run at once: what was asked, or cpus / 2 from 1 to 4 (on four cores, two warm slots ran nine
    mutants 1.4 to 1.7 times as fast as one), never more than there is work, using the free warm slots first and
    making new ones only while each fits above the reserve."""

    GB = 1 << 30

    def setUp(self):
        self.module = load_module()
        self.plan = self.module.plan_jobs

    def test_the_default_is_half_the_cpus_from_one_to_four(self):
        for cpus, expected in ((1, 1), (2, 1), (3, 1), (4, 2), (6, 3), (8, 4), (128, 4), (None, 1)):
            with self.subTest(cpus=cpus):
                self.assertEqual(self.plan(0, cpus, 100 * self.GB, 2 * self.GB, 3 * self.GB, 10), (expected, None))

    def test_the_disk_lowers_the_count_and_says_so(self):
        jobs, note = self.plan(4, 8, 8 * self.GB, 2 * self.GB, 3 * self.GB, 10)
        self.assertEqual(jobs, 2)
        self.assertIn("4 jobs asked for, 2 run", note)

    def test_warm_slots_need_no_new_space(self):
        self.assertEqual(self.plan(2, 8, 3.5 * self.GB, 2 * self.GB, 3 * self.GB, 10, warm=2), (2, None))
        jobs, note = self.plan(3, 8, 5 * self.GB, 2 * self.GB, 3 * self.GB, 10, warm=1)
        self.assertEqual(jobs, 2)
        self.assertIn("1 warm slots free", note)

    def test_no_warm_slot_and_no_room_for_a_new_one_is_refused(self):
        with self.assertRaises(self.module.Refused):
            self.plan(1, 8, 4 * self.GB, 2 * self.GB, 3 * self.GB, 10)

    def test_never_more_jobs_than_work(self):
        self.assertEqual(self.plan(8, 8, 100 * self.GB, 2 * self.GB, 3 * self.GB, 3), (3, None))


if __name__ == "__main__":
    unittest.main()
