"""mise-tasks/test/mutate and mutate.py (`mise run test:mutate`), run as they are against a stand-in `swift` in a real
git repository made for the test.

What the task promises, and what is checked here: a mutant is applied only in a slot, a copy of HEAD outside the
checkout, and each starts from HEAD even in a slot an earlier mutant (or its tests, or a killed run) dirtied; slots are
kept warm and used again by the next run, never by two runs at once, and are back at HEAD's sources at the end, after an
interruption too; a slot that will not build HEAD is made again once from an empty .build and is otherwise an ERROR,
never a BUILD-FAILED; `--clean-slots` removes the slots and the lock files SwiftPM leaves beside them; the checkout's
`git status` and the mutated files are the same afterwards, or the run says so (exit 3); a `find` that does not match
exactly once, a compiler's refusal, a filter that runs nothing and a failing baseline are never read as a kill or a
survival. Whether a real `.build` builds incrementally in a slot was measured, not tested (mutate.py's comment has the
numbers)."""

import fcntl
import hashlib
import importlib.util
import json
import os
import platform
import signal
import subprocess
import sys
import time
import unittest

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

# `swift build --build-tests …` and `swift test --skip-build … --filter <f>`, in a copy. It reads
# Sources/Lib/Thing.swift there: BREAK does not compile; a test run of filter Lib fails on KILLME, Unmutated fails on anything but HEAD's file,
# NoTests runs nothing, a build fails while .build/out/poison exists in the copy, Block waits until it is killed (after writing $STUB_HOME/started), Dirty writes a stray file and
# changes a tracked one in the copy, Touch changes the checkout itself ($STUB_SOURCE). Each call is recorded in
# $STUB_HOME/calls.jsonl with what the copy held, and a file named like SwiftPM's locks is left in $TMPDIR.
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
if selected == "NoTests":
    print("Test run with 0 tests in 0 suites passed after 0.001 seconds.")
    sys.exit(0)
if selected == "Block":
    open(os.path.join(home, "started"), "w").close()
    os.mkfifo(os.path.join(home, "never"))
    open(os.path.join(home, "never")).read()  # blocks: nobody opens the other end
if selected == "Dirty":
    open("stray.txt", "w").close()
    open("README.md", "w").write("changed by a test\n")
if selected == "Touch":
    open(os.environ["STUB_SOURCE"], "a").write("// touched\n")
if selected == "Unmutated" and hashlib.sha256(thing.encode()).hexdigest() != os.environ["STUB_HEAD_THING"]:
    print("Test run with 1 test in 1 suite failed after 0.001 seconds with 1 issue.")
    sys.exit(1)
if selected == "AlwaysFails" or "KILLME" in thing:
    print("Test run with 3 tests in 1 suite failed after 0.002 seconds with 1 issue.")
    sys.exit(1)
print("Test run with 3 tests in 1 suite passed after 0.002 seconds.")
'''


def mutant(name, find, replace, filter="Lib", file=THING):
    return {"name": name, "file": file, "find": find, "replace": replace, "filter": filter}


def load_module():
    specification = importlib.util.spec_from_file_location("mutate", SCRIPT)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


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
        self.write(os.path.join("Package", ".build", "checkouts", "dependency", "Sources.swift"), "// a dependency\n")
        self.write(os.path.join("Package", ".build", "out", "Products", "big.o"), "never copied")
        support.git(self.checkout, "init", "-q")
        support.git(self.checkout, "add", ".")
        support.git(self.checkout, "commit", "-q", "-m", "the package")
        self.head_thing = hashlib.sha256(THING_TEXT.encode()).hexdigest()

    def mutate(self, mutants, *options, wait=True):
        if mutants is None:
            given = []
        else:
            self.write("mutants.json", json.dumps({"mutants": mutants}) if isinstance(mutants, list) else mutants)
            given = [self.path("mutants.json")]
        command = [sys.executable, "-I", SCRIPT, *given, "--results", self.path("results.json"),
                   "--reserve-gb", "0", "--copy-size-gb", "0.001", *options]
        environment = {**self.environment, "TMPDIR": self.temporary, "STUB_HOME": self.home,
                       "STUB_SOURCE": os.path.join(self.checkout, "README.md"), "STUB_HEAD_THING": self.head_thing}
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
        parent = os.path.join(self.temporary, "watchword-mutate-slots")
        (name,) = os.listdir(parent)
        self.assertTrue(name.startswith("Package-"), name)
        return os.path.join(parent, name)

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
        self.assertEqual(details["ran-nothing"], "the filter ran no test")
        self.assertIn("::error::1 mutants survived: survived", result.stdout)
        self.assertTrue(self.results()["source_unchanged"])
        self.assert_at_rest()

    def test_a_build_failure_runs_no_test(self):
        self.mutate([mutant("build-failed", "return 42  // ANSWER", "BREAK")])
        self.assertEqual([call["arguments"][0] for call in self.calls()], ["build", "build"], "warm-up, then mutant")

    def test_report_only_does_not_fail_on_a_survivor(self):
        result = self.mutate([mutant("survived", "return 42  // ANSWER", "return 42  // still")], "--report-only")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.statuses(), {"survived": "SURVIVED"})

    def test_all_killed_passes(self):
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_copies_are_of_head_outside_the_checkout_and_seeded_with_dependencies_only(self):
        self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")])
        warm_up, build, test = self.calls()
        self.assertEqual(warm_up["thing"], self.head_thing, "a slot's first build in a run is of HEAD")
        temporary = os.path.realpath(self.temporary) + os.sep
        for call in (warm_up, build, test):
            self.assertTrue(os.path.realpath(call["cwd"]).startswith(temporary), call["cwd"])
            self.assertEqual(os.path.basename(call["cwd"]), "Package", "the package keeps its directory's name")
            self.assertTrue(call["seeded"], "the dependency checkouts are copied from the checkout's .build")
        for flag in ("-debug-info-format", "-j"):
            self.assertIn(flag, build["arguments"])
        self.assertEqual("--disable-index-store" in build["arguments"], platform.system() == "Darwin")
        self.assertEqual(test["arguments"][test["arguments"].index("--filter") + 1], "Lib")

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
        result = self.mutate([
            mutant("would-be-killed", "return 42  // ANSWER", "return 41", filter="AlwaysFails"),
            mutant("killed", "return 42  // ANSWER", "return 41  // KILLME", filter="Unmutated"),
        ], "--baseline")  # fmt: skip
        self.assertEqual(self.statuses(), {"would-be-killed": "ERROR", "killed": "KILLED"})
        baseline = {entry["filter"]: entry["passed"] for entry in self.results()["baseline"]}
        self.assertEqual(baseline, {"AlwaysFails": False, "Unmutated": True})
        self.assertIn("baseline AlwaysFails:", result.stdout)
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

    def test_a_test_run_past_the_timeout_is_a_kill(self):
        result = self.mutate([mutant("hangs", "return 42  // ANSWER", "return 41", filter="Block")], "--timeout", "1")
        self.assertEqual(self.statuses(), {"hangs": "KILLED"})
        self.assertIn("timed out after 1 s", self.results()["mutants"][0]["detail"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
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
        warm_up, build = [call for call in self.calls()[first:] if call["arguments"][0] == "build"]
        self.assertEqual(os.path.realpath(warm_up["cwd"]), os.path.realpath(checkout), "the same slot, at its path")
        self.assertEqual(warm_up["thing"], self.head_thing)
        self.assertFalse(warm_up["stray"])
        expected = THING_TEXT.replace("public func again", "public func thrice")
        self.assertEqual(build["thing"], hashlib.sha256(expected.encode()).hexdigest())
        with open(os.path.join(checkout, ".build", "out", "built"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().count("built"), 4, "the build output was kept, not made again")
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
        self.assertEqual(calls, ["build", "build", "build", "test"], "warm-up, again from empty, mutant, test")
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
            self.assertEqual(handle.read().count("built"), 2, "emptied: only this run's warm-up and mutant built")
        self.assertTrue(self.calls()[-1]["seeded"], "the seeded dependencies are kept")
        first = len(self.calls())
        self.mutate([mutant("third", "return 42  // ANSWER", "return 39  // KILLME")], "--jobs", "1")
        with open(marker, encoding="utf-8") as handle:
            self.assertEqual(handle.read().count("built"), 4, "the same flags: kept")
        self.assertEqual(len(self.calls()) - first, 3)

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
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_clean_slots_removes_the_slots_and_swiftpm_lock_files(self):
        self.mutate([mutant(f"m{n}", "return 42  // ANSWER", f"return {n}  // KILLME") for n in range(2)],
                    "--jobs", "2")
        self.assertTrue(any(name.endswith(".build.lock") for name in os.listdir(self.temporary)))
        result = self.mutate(None, "--clean-slots")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Removed 2 warm slots", result.stdout)
        self.assertEqual(os.listdir(self.temporary), [], "the slots, their locks and SwiftPM's lock files are gone")

    def test_clean_slots_after_a_run(self):
        result = self.mutate([mutant("killed", "return 42  // ANSWER", "return 41  // KILLME")], "--clean-slots")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.statuses(), {"killed": "KILLED"})
        self.assertEqual(os.listdir(self.temporary), [])


class DiskStopTests(support.ScriptTestCase):
    def test_a_stop_for_disk_space_removes_the_slots_the_run_made_and_keeps_the_warm_ones(self):
        module = load_module()
        directory = self.path("slots")
        for number in (1, 2):
            os.makedirs(os.path.join(directory, f"slot-{number}", "Package"))
        open(os.path.join(directory, "slot-1", module.READY), "w").close()  # warm; slot 2 is this run's own
        runner = module.Runner(None, self.path("Package"), "HEAD", {}, self.path("logs"))
        runner.take_slots(directory, 1, new=False)
        runner.take_slots(directory, 1, new=True)
        self.assertEqual([(slot.number, slot.created) for slot in runner.slots], [(1, False), (2, True)])
        runner.disk_stop = "stopped: 2.9 GB free, below the 3.0 GB reserve"
        runner.release_slots()
        self.assertTrue(os.path.isdir(os.path.join(directory, "slot-1")))
        self.assertEqual(sorted(os.listdir(directory)), ["slot-1", "slot-1.lock"])


class MutantsFileTests(MutateTaskTestCase):
    def assert_refused(self, mutants, message):
        result = self.mutate(mutants)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(message, result.stdout)
        self.assertEqual(self.calls(), [], "nothing was built")
        self.assertEqual(os.listdir(self.temporary), [])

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
        slots = self.path("slots")
        os.makedirs(os.path.join(slots, "slot-1", "Package"))
        result = subprocess.run(
            ["bash", os.path.join(TASKS, "mutate")], cwd=self.checkout, capture_output=True, text=True, check=False,
            env={**self.environment, "TMPDIR": self.temporary, "usage_results": self.path("results.json"),
                 "usage_timeout": "60", "usage_reserve_gb": "0", "usage_copy_size_gb": "0.001",
                 "usage_clean_slots": "true", "usage_slots_dir": slots},
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Removed 1 warm slots", result.stdout)
        self.assertFalse(os.path.exists(slots))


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
