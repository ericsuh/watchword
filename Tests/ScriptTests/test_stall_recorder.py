"""The stall recorder (mise-tasks/app/stall-recorder.py) and app:test's running of it: what it records of a pause of the
iOS UI tests, and that it only observes (docs/04-test-plan.md §5, "A pause records itself").

`Pauses` is given made-up looks, and `Recorder` a clock and commands of the test's own, so nothing here waits for time
to pass. The task runs with stand-ins for xcodebuild and the Mac's tools, which wait for one another. That macOS's `ps`
and `sample` answer as the stand-ins do is shown only by a run on a Mac."""

import importlib.util
import json
import os
import select
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_app_retries  # noqa: E402
from test_app_tasks import AppTaskTestCase  # noqa: E402

RECORDER = os.path.join(support.ROOT, "mise-tasks", "app", "stall-recorder.py")
SIMULATOR = "05C22DCA-6EC8-42A1-8643-809849D2E8EC"
NO_PAUSE = "no pauses of the app of about 30 s or more"
# Lines of what `sample <pid> 2 50` wrote on a CI runner (mac-run 52670094718).
SAMPLE = """Analysis of sampling Watchword (pid 9198) every 50 milliseconds
Process:         Watchword [9198]
Date/Time:       2026-12-30 03:43:33.251 +0000

Call graph:
    12 Thread_33662   DispatchQueue_1: com.apple.main-thread  (serial)
    + 12 start  (in dyld) + 6688  [0x1023d5e80]
"""


def app_path(simulator=SIMULATOR):
    return (f"/Users/runner/Library/Developer/CoreSimulator/Devices/{simulator}/data/Containers/Bundle/Application/"
            "E59AEA4B-E209-4BDF-8655-FA807355E6AC/Watchword.app/Watchword")


APP = f" 9198 R+     1:02.50  99.5 {app_path()}\n"
OTHERS = "".join(f"  {pid} Ss     0:00.10  {30 - pid}.0 /usr/libexec/program {pid}\n" for pid in range(1, 20))


def load_recorder():
    specification = importlib.util.spec_from_file_location("stall_recorder", RECORDER)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


recorder = load_recorder()


class PausesTests(unittest.TestCase):
    def test_the_thresholds_and_bounds_are_the_plan_s(self):
        """A trial that lowered them (docs/04-test-plan.md §5) must not be merged."""
        self.assertEqual((recorder.LOOK, recorder.RECORD_AT, recorder.LONG), (1, (25, 60, 240), 30))
        self.assertEqual((recorder.MAX_PAUSES, recorder.MAX_SAMPLES, recorder.STACK_LINES), (20, 2, 200))
        self.assertEqual((recorder.PS_LIMIT, recorder.SAMPLE_LIMIT), (60, 240))

    def test_records_fall_due_at_25_60_and_240_s_of_one_pause(self):
        pauses, due = recorder.Pauses(0), []
        pauses.look(100, 1, 100)
        for now in range(101, 1000):
            self.assertIsNone(pauses.look(now, 1, 100))
            if pauses.due(now):
                due.append(now - 100)
        self.assertEqual((due, pauses.look(1000, 2, 1000).length), ([25, 60, 240], 900))
        self.assertEqual([pauses.due(now) for now in (1024, 1070, 1239, 1240)], [False, True, False, True],
                         "one record, however many had to wait")

    def test_a_pause_begins_when_the_log_was_last_written(self):
        """And the one before it lasted until then at most, and at least as long as was seen: nobody looked for 60 s."""
        # Seen late; just after the last look; and a clock put back, and put on.
        for changed, began, length, lasted in ((130, 130, 1, "1 to 30 s"), (100.5, 100.5, 0.5, "0 s"),
                                               (90, 100, 0, "0 s"), (170, 160, 1, "1 to 60 s")):
            with self.subTest(changed=changed):
                pauses = recorder.Pauses(0)
                pauses.look(100, 1, 100)
                over = pauses.look(160, 2, changed)
                self.assertEqual((over.length, over.lasted(), pauses.pause.began, pauses.gap),
                                 (length, lasted, began, 100))

    def test_a_run_lists_twenty_pauses(self):
        pauses, recorded = recorder.Pauses(0), 0
        for size in range(1, 30):
            pauses.look(size * 1000, size, size * 1000)
            for seconds in (30, 70):
                if pauses.due(size * 1000 + seconds):
                    recorded += 1
                    pauses.listed += not pauses.pause.listed
                    pauses.pause.listed = True
        self.assertEqual(recorded, 40, "the twentieth has its second record too")


class FakeClock:
    """Time that passes only when the recorder sleeps. `events` is what happens at which second."""

    def __init__(self, events):
        self.now, self.events = 0, dict(events)

    def monotonic(self):
        return 5000.0 + self.now

    def time(self):
        return 1798565609.0 + self.now  # 2026-12-29 17:33:29 UTC

    def sleep(self, seconds):
        self.now += seconds
        if self.now > 9999:
            raise AssertionError("the recorder does not end")
        for second in sorted(second for second in self.events if second <= self.now):
            self.events.pop(second)()


class FakeProcess:
    def __init__(self, clock, seconds, status, lingers):
        self.clock, self.ends, self.status, self.returncode = clock, clock.now + seconds, status, None
        self.lingers, self.killed = lingers, False

    def poll(self):
        if self.returncode is None and self.clock.now >= self.ends:
            self.returncode = self.status
        return self.returncode

    def kill(self):
        if not self.killed:
            self.killed, self.status, self.ends = True, -9, self.clock.now + self.lingers

    def wait(self, timeout=None):
        until = None if timeout is None else self.clock.now + timeout
        while self.poll() is None:
            if until is not None and self.clock.now >= until:
                raise subprocess.TimeoutExpired("", timeout)
            self.clock.sleep(1)


class RecorderTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.listing, self.sample, self.log = APP + OTHERS, SAMPLE, self.path("iOS.log")
        self.takes = {"ps": 0, "sample": 0}  # seconds
        self.blocks = {"ps": 0, "sample": 0}  # how long it takes to start one, with no look meanwhile
        self.lingers = 0  # how many of them a killed command takes to be gone
        self.status = {"ps": 0, "sample": 0}
        self.commands = []

    def start(self, command, stdin, stdout, stderr):
        self.commands.append((self.clock.now, *command))
        self.assertEqual((stdin, stderr), (subprocess.DEVNULL, subprocess.STDOUT))
        name = command[0]
        for _ in range(self.blocks[name]):
            self.clock.sleep(1)
        if self.status[name] is None:
            raise FileNotFoundError(name)
        stdout.write((self.listing if name == "ps" and not self.status[name] else "why").encode())
        if name == "sample" and self.sample and not self.status[name]:
            self.write(command[-1], self.sample)
        self.processes.append(FakeProcess(self.clock, self.takes[name], self.status[name], self.lingers))
        return self.processes[-1]

    def grow(self, text="    t =   380.66s Checking existence\n"):
        with open(self.log, "a", encoding="utf-8") as handle:
            handle.write(text)
        os.utime(self.log, (self.clock.time(), self.clock.time()))

    def record(self, until, events=(), parent=None):
        """Records until that second, with a line of output at the start, and returns what was written."""
        self.clock, self.processes = FakeClock({**dict(events), until: lambda: made.stop()}), []
        self.write("iOS.log", "")
        self.grow("    t =    52.50s     Wait for com.benchside.Watchword to idle\n")
        with open(self.path("stalls.txt"), "w", encoding="utf-8") as out, tempfile.TemporaryDirectory() as folder:
            made = recorder.Recorder(self.log, out, SIMULATOR, os.getppid() if parent is None else parent, folder,
                                     self.clock, self.start)
            made.record()
        self.assertTrue(all(process.killed or process.returncode is not None for process in self.processes),
                        "a command was left")
        return self.read("stalls.txt").splitlines()

    def started(self, name):
        return [command[0] for command in self.commands if command[1] == name]

    def test_a_pause_is_written_down_whole(self):
        self.takes = {"ps": 2, "sample": 89}
        lines = self.record(400, {269: self.grow})
        busiest = "99.5 Watchword, " + ", ".join(f"{30 - pid}.0 program {pid}" for pid in range(1, 10))
        self.assertEqual(lines[:2], ["The tests' output stopped at 17:33:29 UTC, after this line:",
                                     "      t =    52.50s     Wait for com.benchside.Watchword to idle"])
        for line, seconds in ((lines[2], 25), (lines[3], 60)):
            self.assertRegex(line, rf"^  {seconds} s in: load \d+; the app in state R\+, 1:02\.50 of processor time so "
                                   rf"far; busiest, in % of a processor: {busiest} \(`ps` took 2 s\)$")
        self.assertEqual(lines[4], "  The app's stacks (`sample`, started 62 s into the pause, took 89 s; "
                                   "Date/Time: 2026-12-30 03:43:33.251 +0000):")
        self.assertEqual(lines[5:12], [("  > " + line).rstrip() for line in SAMPLE.splitlines()])
        self.assertEqual((self.started("ps"), self.started("sample")), ([25, 60, 240, 331], [62, 242]))
        self.assertEqual(lines[-1], "2 pauses of the app of about 30 s or more (401 looks at the output in 400 s, at "
                                    "most 1 s apart)")
        self.assertEqual(lines.count("  No stacks: this run has its 2."), 1)
        sample = next(command for command in self.commands if command[1] == "sample")
        self.assertEqual(sample[1:-1], ("sample", "9198", "2", "50", "-file"))

    def test_no_look_waits_for_a_record(self):
        """`ps` has taken 55 s on a runner, and `sample` 143: a pause that ends meanwhile is still measured right, one
        that begins is dated right, and `sample` is not started for one that is over."""
        self.takes = {"ps": 55, "sample": 0}
        lines = self.record(220, {33: self.grow, 74: self.grow, 199: self.grow})
        self.assertEqual(lines[0], "The tests' output stopped at 17:33:29 UTC for 33 s, after this line:")
        self.assertEqual(lines[3], "The tests' output stopped at 17:34:43 UTC, after this line:")
        self.assertIn("  The output went on after 125 s.", lines)
        self.assertEqual((self.started("ps"), self.started("sample")), ([25, 99, 154], []))
        self.assertIn("  No stacks: it was over by then.", lines)
        self.assertEqual(lines[-1], "2 pauses of the app of about 30 s or more (221 looks at the output in "
                                    "220 s, at most 1 s apart; 1 more with no app running, or not recorded: "
                                    "17:34:02 for 41 s)")

    def test_stacks_that_may_be_of_the_app_after_the_pause_say_so(self):
        """`sample` reached the app 40 s after its start on a runner: a pause that ended while it ran may have been over
        by then."""
        self.takes = {"ps": 1, "sample": 89}
        heading = "  The app's stacks (`sample`, started 61 s into the pause, took 89 s; Date/Time: 2026-12-30 " \
                  "03:43:33.251 +0000"
        lines = self.record(200, {65: self.grow, 180: self.grow})
        self.assertIn(f"{heading}; the pause was over after 65 s, so these may be of the app after it):", lines)
        self.assertIn(f"{heading}):", self.record(200))
        self.assertIn(f"{heading}):", self.record(150), "it answered at the last look, in the pause")

    def test_a_long_pause_without_a_record_is_named(self):
        """As when the app is killed and XCUITest waits 300 s for it. Twenty at most, on one line of the job log."""
        self.listing = OTHERS
        self.assertEqual(self.record(310, {300: self.grow}), [
            f"{NO_PAUSE} (311 looks at the output in 310 s, at most 1 s apart; 1 more with no app running, or not "
            "recorded: 17:33:29 for 300 s)"])
        self.assertIn("; 1 more ", self.record(59, {30: self.grow})[-1], "one of 30 s, and none of 29")
        growth = {100 * number: self.grow for number in range(1, 22)}
        self.record(2200, growth)
        shown = self.show().stdout
        self.assertIn("; 22 more with no app running, or not recorded: 17:33:29 for 100 s, 17:35:09 for 100 s, ", shown)
        self.assertTrue(shown.endswith(", 18:05:09 for 100 s)\n"), "the twentieth, and the line is whole")
        self.listing += APP
        self.assertRegex(self.record(2200, growth)[-1], r"^20 pauses of the app of about 30 s or more, the most a run "
                         r"lists \(.*; 2 more .*: 18:06:49 for 100 s, 18:08:29 for 100 s\)$")

    def test_the_output_is_looked_at_once_more_at_the_end(self):
        """A pause that ended after the last look, since the runner held the recorder up, did not last to the end."""
        def write_and_hold_up():
            self.grow()
            self.clock.now += 20

        lines = self.record(290, {289.5: write_and_hold_up})  # both before the next look
        self.assertIn("  The output went on after 290 s.", lines)
        self.assertNotIn("The tests ended", "".join(lines))
        self.assertEqual(lines[-1], "1 pause of the app of about 30 s or more (291 looks at the output in 310 s, "
                                    "at most 21 s apart)")
        self.assertEqual(self.record(25), [f"{NO_PAUSE} (26 looks at the output in 25 s, at most 1 s apart)"],
                         "it starts no record")

    def test_a_look_that_comes_late_dates_a_pause_right(self):
        def write_and_hold_up():
            self.grow()
            self.clock.now += 30

        lines = self.record(50, {10: write_and_hold_up})
        self.assertEqual(lines[0], "The tests' output stopped at 17:33:39 UTC, after this line:")
        self.assertRegex(lines[2], "^  30 s in: ")

    def test_only_the_app_on_this_simulator_is_the_app(self):
        """On a person's Mac their own Watchword may be running, with their passwords in it. Without the app, a pause
        is not the app's, and is only named at the end."""
        for path in ("/Applications/Watchword.app/Contents/MacOS/Watchword", "/Applications/Watchword.app/Watchword",
                     app_path().replace("Watchword.app", "Other.app"), app_path("007D7B9C-DC89-4D7F-B8E7-2789F0CD2D1F"),
                     app_path() + "-Helper",
                     app_path().replace("Watchword.app/Watchword", "UITests-Runner.app/UITests-Runner")):
            self.listing = OTHERS + APP.replace(app_path(), path)
            self.assertEqual(self.record(300), [
                f"{NO_PAUSE} (301 looks at the output in 300 s, at most 1 s apart; 1 more with no app running, or not "
                "recorded: 17:33:29 for 300 s)"], path)
        self.assertEqual(self.started("sample"), [])
        self.assertIsNone(recorder.the_app([["501", "S", "0:00", "0.0", app_path()]], ""), "no simulator was found")
        for path, simulator in ((app_path(), SIMULATOR.lower()), (app_path(SIMULATOR.lower()), SIMULATOR)):
            self.assertIsNotNone(recorder.the_app([["501", "S", "0:00", "0.0", path]], simulator), "one ID")

    def test_a_command_that_fails_is_noted_and_another_is_not_guessed(self):
        for status, takes, why in ((1, 0, "exited 1: why"), (None, 0, "FileNotFoundError"),
                                   (0, 1000, "had not ended after 60 s")):
            with self.subTest(why=why):
                self.status["ps"], self.takes["ps"] = status, takes
                lines = self.record(130)
                self.assertRegex(lines[2], rf"^  25 s in: load \d+; no stacks, and no list of what ran: `ps` {why}$")
                self.assertEqual(self.started("sample"), [])

    def test_a_sample_that_fails_is_noted(self):
        for status, takes, report, why in ((1, 0, SAMPLE, "exited 1: why"), (None, 0, SAMPLE, "FileNotFoundError"),
                                           (0, 1000, SAMPLE, "had not ended after 240 s"), (0, 0, "", "wrote nothing")):
            with self.subTest(why=why):
                self.status["sample"], self.takes["sample"], self.sample = status, takes, report
                self.assertIn(f"  No stacks: `sample` {why}", self.record(400))

    def test_no_look_waits_for_a_killed_command(self):
        """On a runner one took about two minutes to be gone. The output goes on all that time, but for 35 s; the time
        is no pause, those 35 s are one, and no other command is started meanwhile."""
        self.takes["ps"], self.lingers = 1000, 115
        lines = self.record(240, {second: self.grow for second in (*range(26, 121), *range(155, 211))})
        self.assertRegex(lines[2], "^  25 s in: .*`ps` had not ended after 60 s$")
        self.assertEqual(self.started("ps"), [25, 235])
        self.assertEqual(sum("had not ended" in line for line in lines), 2, "each is given up once")
        self.assertEqual(lines[-1], "2 pauses of the app of about 30 s or more (241 looks at the output in 240 s, at "
                                    "most 1 s apart; 1 more with no app running, or not recorded: 17:35:29 for 35 s)")

    def test_a_pause_that_ends_while_nobody_looks_may_have_been_longer(self):
        """A Mac too busy to start `ps` holds up the looks inside the very pause that is to be recorded."""
        self.blocks["ps"] = 280
        lines = self.record(320, {300: self.grow})
        self.assertEqual(lines[0], "The tests' output stopped at 17:33:29 UTC for 26 to 300 s, after this line:")
        self.assertRegex(lines[2], r"^  25 s in: .* \(`ps` took 281 s\)$")
        self.assertRegex(lines[-1], "^1 pause of .*, at most 281 s apart")
        self.takes["ps"] = 5
        self.assertRegex(self.record(320, {300: self.grow})[2], "took 285 s", "its limit is for the time it ran")
        self.takes["ps"] = 0
        self.listing = OTHERS
        self.assertIn("; 1 more with no app running, or not recorded: 17:33:29 for 26 to 300 s)",
                      self.record(320, {200: self.grow, 300: self.grow})[-1], "the last write: more is not known")
        self.listing, self.blocks = APP, {"ps": 0, "sample": 90}
        lines = self.record(200, {100: self.grow})
        self.assertIn("  The output went on after 62 to 100 s.", lines)
        self.assertIn("the pause was over after 62 to 100 s, so", "".join(lines))

    def test_an_answer_is_read_after_a_look(self):
        """A pause that ended while `ps` was slow to start is known to be over, and takes none of the run's stacks."""
        lines = self.record(170, {30: lambda: self.blocks.update(ps=100), 100: self.grow, 150: self.grow})
        self.assertEqual((self.started("ps"), self.started("sample")), ([25, 60], []))
        self.assertIn("  No stacks: it was over by then.", lines)

    def test_the_end_does_not_wait_for_a_killed_command(self):
        """app:test would kill the recorder after ten seconds: by then the last line is written."""
        self.takes["sample"], self.lingers, written = 1000, 1000, []
        lines = self.record(101, {102: lambda: written.extend(self.read("stalls.txt").splitlines())})
        self.assertEqual(lines[-3:], [
            "  The tests ended after 101 s.", "  No stacks: `sample` had not ended after 40 s",
            "1 pause of the app of about 30 s or more (102 looks at the output in 101 s, at most 1 s apart)"])
        self.assertEqual((written, self.clock.now), (lines, 106))

    def test_the_tests_end_while_a_command_runs(self):
        self.takes["sample"] = 89
        self.assertEqual(self.record(101)[-3:], [
            "  The tests ended after 101 s.", "  No stacks: `sample` had not ended after 40 s",
            "1 pause of the app of about 30 s or more (102 looks at the output in 101 s, at most 1 s apart)"])
        self.takes["ps"] = 50
        lines = self.record(65)
        self.assertEqual(lines[0], "The tests' output stopped at 17:33:29 UTC for 65 s, after this line:")
        self.assertRegex(lines[2], "`ps` had not ended after 40 s$")

    def test_it_ends_when_the_task_is_gone_and_a_failure_of_its_own_is_one_line(self):
        """And an output that is not there yet is none."""
        self.assertEqual(self.record(9, parent=1 << 30), [
            f"{NO_PAUSE} (1 looks at the output in 0 s, at most 0 s apart)"])
        self.assertIn("1 pause of the app", self.record(40, {1: lambda: os.remove(self.log)})[-1])

        def fail():
            raise ValueError("odd\n::error::x")

        self.takes["ps"] = 9
        self.assertEqual(self.record(99, {26: fail}), [
            f"the recorder stopped early (ValueError: odd ::error::x); {NO_PAUSE} (26 looks at the output in 26 s, at "
            "most 1 s apart)"])

    def show(self):
        return self.run_process([sys.executable, "-I", "-B", RECORDER, "show", "iOS", self.path("stalls.txt")])

    def test_nothing_recorded_can_be_a_workflow_command(self):
        """The output's last line, the programs' names and the stacks are all text from elsewhere. The runner acts on a
        line that starts with `::` once trimmed, and on `##[` anywhere in one."""
        self.sample = "::error::stack\n  ::stop-commands::x\n\x1b[2K\r##[error]stack\n\u2028::error::y\n"
        self.listing += "1 S 0:00 1.0 ::error::p##[error]\n"
        self.record(70, {1: lambda: self.grow("a\n::add-mask::a\r::error::b\x85::error::c ##[group]d\n\n")})
        lines = self.show().stdout.splitlines()
        self.assertEqual((lines[0][:9], lines[-1]), ("::group::", "::endgroup::"))
        self.assertGreater(len(lines), 8)
        for line in lines[1:-1]:
            self.assertTrue(line.startswith("| "), line)
        self.assertNotIn("##[", "".join(lines))
        self.assertIn("|   ::add-mask::a ::error::b ::error::c ## [group]d", lines)

    def test_the_log_has_the_first_200_lines_of_a_call_graph(self):
        self.sample = SAMPLE + "".join(f"    + line {number} {'x' * 1000}\n" for number in range(1000))
        self.assertEqual(sum(line.startswith("  >") for line in self.record(70)), 1007, "the file has all of it")
        shown = self.show().stdout.splitlines()
        stack = [line for line in shown if line.startswith("|   > ")]
        self.assertEqual(len(stack), 201)
        self.assertEqual(stack[:2], ["|   > Call graph:", "|   >     12 Thread_33662   DispatchQueue_1: "
                                                          "com.apple.main-thread  (serial)"])
        self.assertEqual(stack[-1], "|   > … (all 1007 lines are in stalls.txt)")
        self.assertEqual(max(map(len, shown)), 902)

    def test_what_a_killed_recorder_left_is_shown(self):
        for left, shown in ((b"", "iOS: the stall recorder wrote nothing\n"), (b"one\n", "iOS: one\n"),
                            (b"one\n  tw\xe2\x80", "::group::iOS:   tw\ufffd\n| one\n|   tw\ufffd\n::endgroup::\n")):
            self.write("stalls.txt", left)
            self.assertEqual(self.show().stdout, shown)
        os.remove(self.path("stalls.txt"))
        self.assertIn("FileNotFoundError", self.show().stderr)


# In place of xcodebuild: a test run first does what $STUB_THEN says (the shell's own commands; $PPID is the task). What
# it waits for with `until_` it waits for no longer than the test's directory is there.
WAITING_XCODEBUILD = r'''#!/bin/sh
until_() { while [ -d "$STUB_SCRATCH" ] && ! "$@" 2> /dev/null; do :; done; }
case "$1" in test-without-building) eval "$STUB_THEN" ;; esac
exec "$(dirname "$0")/plain-xcodebuild" "$@"
'''
READY = 'until_ [ -e "$STUB_SCRATCH/ready" ]'

# In place of the recorder: `show` prints one line; `record` writes down how it was started and does what is added here.
# `wait()` blocks until the test is over, so that none is left running whatever the task does.
STAND_IN = r'''import json, os, signal, subprocess, sys
if sys.argv[1] == "show":
    print("(shown)")
    sys.exit(0)
scratch = os.environ["STUB_SCRATCH"]
def wait():
    with open(os.path.join(scratch, "over")) as handle:
        handle.read()
def ready():
    with open(os.path.join(scratch, "ready.new"), "w") as handle:
        json.dump({"arguments": sys.argv[1:], "parent": os.getppid(), "pid": os.getpid(), "null": null}, handle)
    os.rename(os.path.join(scratch, "ready.new"), os.path.join(scratch, "ready"))
null = [os.fstat(number).st_rdev == os.stat(os.devnull).st_rdev for number in (0, 1, 2)]
'''
WAITS = "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\nready()\nwait()\n"
CRASHES = "ready()\nraise SystemExit('Traceback')\n"
# Hangs before the recorder has done anything.
HANGS_AT_ONCE = "ready()\nwait()\n"
# Hangs, and has started something that hangs, in the process group it made its own.
HANGS = ("os.setpgrp()\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nif os.fork():\n    ready()\nwait()\n")


class TaskTests(AppTaskTestCase):
    def setUp(self):
        super().setUp()
        self.install("xcrun", test_app_retries.FAKE_XCRUN)
        os.rename(os.path.join(self.bin, "xcodebuild"), os.path.join(self.bin, "plain-xcodebuild"))
        self.install("xcodebuild", WAITING_XCODEBUILD)
        os.mkfifo(self.path("over"))
        self.write("xcrun.log", "")
        self.output = test_app_retries.CONSISTENT_LOG.replace("WatchwordMacUITests", "WatchwordUITests")
        self.write("output.txt", self.output)
        self.write("tests.json", json.dumps(test_app_retries.tree(
            test_app_retries.case("testCreate()"), test_app_retries.case("testWrongPassword()", "Failed", "Failed"),
            bundle="WatchwordUITests")))
        self.script = self.path("mise-tasks", "app", "stall-recorder.py")
        # Every signal the task sends, written down.
        self.write("bash-env", 'kill() { echo "$*" >> "$STUB_SCRATCH/signals"; builtin kill "$@"; }\n')

    def stand_in(self, then):
        self.write(self.script, STAND_IN + then)

    def edit(self, path, old, new):
        text = self.read(path)
        self.assertEqual(text.count(old), 1, old)
        self.write(path, text.replace(old, new))

    def run_task(self, then=READY, **environment):
        """The finished task, once nothing it started is left: each has inherited a pipe, which must be at its end."""
        settings = {"usage_platform": "ios", "usage_results": "TestResults", "usage_simulator": SIMULATOR,
                    "STUB_CHECKOUTS": self.sources.plan(), "STUB_LOG": self.path("stub.log"),
                    "STUB_XCRUN_LOG": self.path("xcrun.log"), "STUB_OUTPUT": self.path("output.txt"),
                    "STUB_TESTS_JSON": self.path("tests.json"), "STUB_SCRATCH": self.scratch, "STUB_THEN": then,
                    "BASH_ENV": self.path("bash-env"), **environment}
        settings = {key: value for key, value in settings.items() if value is not None}
        self.write("signals", "")
        if os.path.exists(self.path("ready")):
            os.remove(self.path("ready"))
        alive, inherited = os.pipe()
        over = os.open(self.path("over"), os.O_RDWR)  # closed, it ends every stand-in that waits
        try:
            result = subprocess.run(["bash", self.path("mise-tasks", "app", "test")], cwd=self.scratch,
                                    env={**self.environment, **settings}, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, pass_fds=(inherited,), timeout=120, check=False,
                                    start_new_session=True)
            os.close(inherited)
            inherited = None
            ended, _, _ = select.select([alive], [], [], 10)
            self.assertTrue(ended and os.read(alive, 1) == b"", "the task left a process behind")
        finally:
            for descriptor in (alive, over, inherited):
                if descriptor is not None:
                    os.close(descriptor)
        return result

    def test_it_runs_beside_the_ios_tests_and_holds_nothing_of_the_task(self):
        self.stand_in(WAITS)
        self.write(os.path.join("TestResults", "iOS.stalls.txt"), "an earlier run's\n")
        result = self.run_task()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        started = json.loads(self.read("ready"))
        self.assertEqual(started["arguments"], ["record", "TestResults/iOS.log", "TestResults/iOS.stalls.txt",
                                                SIMULATOR, str(started["parent"])])
        self.assertEqual(started["null"], [True, True, True])
        self.assertEqual(self.read("signals"), f"{started['pid']}\n")
        self.assertEqual(result.stdout.count("(shown)\n"), 1)
        self.assertLess(result.stdout.index("(shown)\n"), result.stdout.index("iOS: no test passed only on retry"),
                        "stopped as soon as the tests are done")
        self.assertFalse(os.path.exists(self.path("TestResults", "iOS.stalls.txt")))

    def test_it_does_not_run_for_macos_or_where_no_output_is_kept(self):
        """What it starts, it stops and shows."""
        self.stand_in(WAITS)
        for settings in ({"usage_platform": "macos"}, {"usage_results": None, "usage_no_retry": "true"}):
            with self.subTest(settings=settings):
                result = self.run_task(":", **settings)
                self.assertIn("test" if "usage_platform" in settings else "test-without-building", self.actions())
                self.assertNotIn("(shown)", result.stdout)

    def test_nothing_that_becomes_of_it_changes_the_run(self):
        """Crashed, hung with a child of its own, or missing: the same status, output and log as with one that works,
        but for the line that says there is nothing to show."""
        self.edit("mise-tasks/app/test", "SECONDS + 10)", "SECONDS + 0)")  # the wait for one that hangs
        crashed = READY + '; pid=$(sed \'s/.*"pid": \\([0-9]*\\).*/\\1/\' "$STUB_SCRATCH/ready"); until_ gone'
        crashed = "gone() { ! kill -0 $pid; }; " + crashed
        for status in ("0", "65"):
            self.stand_in(WAITS)
            works = self.run_task(STUB_TEST_EXIT=status)
            self.assertEqual(works.returncode, 1 if status == "65" else 0, works.stdout + works.stderr)
            for what, then, waits in (("crashed", CRASHES, crashed), ("hung", HANGS, READY), ("missing", None, ":")):
                with self.subTest(what=what, status=status):
                    os.remove(self.script)
                    if then:
                        self.stand_in(then)
                    result = self.run_task(waits, STUB_TEST_EXIT=status)
                    nothing = "(shown)\n" if then else "iOS: no recording: a pause would not show here\n"
                    self.assertEqual((result.returncode, result.stdout),
                                     (works.returncode, works.stdout.replace("(shown)\n", nothing)))
                    if then:
                        self.assertEqual(result.stderr, works.stderr)
                    else:
                        self.assertIn("can't open file", result.stderr)
                        self.write(self.script, "")
                    self.assertEqual(self.read("TestResults", "iOS.log"), self.output)
                    if what == "crashed":
                        self.assertEqual(self.read("signals"), "", "its process ID may be somebody else's by now")
                    elif what == "hung":
                        pid = json.loads(self.read("ready"))["pid"]
                        self.assertEqual(self.read("signals"), f"{pid}\n-KILL -- -{pid}\n")

    def test_the_task_does_not_wait_for_a_recorder_that_cannot_be_killed(self):
        """One stuck in the kernel is gone long after SIGKILL: here once the task has gone on to its next program."""
        self.edit("mise-tasks/app/test", "SECONDS + 10)", "SECONDS + 0)")
        self.edit("mise-tasks/app/test", "SECONDS + 5)", "SECONDS + 0)")
        with open(self.path("bash-env"), "a", encoding="utf-8") as handle:
            handle.write('kill() { if [ "$1" != -KILL ]; then builtin kill "$@"; return; fi; held="$3"\n'
                         'python3() { unset -f python3; echo gone > "$STUB_SCRATCH/went-on"\n'
                         'builtin kill -KILL -- "$held"; command python3 "$@"; }; }\n')
        self.stand_in(HANGS)
        result = self.run_task()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.read("went-on"), result.stdout.count("(shown)\n")), ("gone\n", 1))
        self.assertEqual(result.stderr, "", "the shell reported the job it had given up on")

    def test_a_death_the_shell_knows_of_and_has_not_reported_is_never_reported(self):
        """Its list of running jobs can lack the recorder before it has said that the recorder was killed. Here the
        recorder is only unlisted then, and dies just before the task's next program."""
        with open(self.path("bash-env"), "a", encoding="utf-8") as handle:
            handle.write('jobs() { [ -e "$STUB_SCRATCH/unlisted" ] || builtin jobs "$@"; }\n'
                         'kill() { if [ "$1" != -KILL ]; then builtin kill "$@"; return; fi\n'
                         'held="$3"; : > "$STUB_SCRATCH/unlisted"\n'
                         'python3() { unset -f python3; builtin kill -KILL -- "$held"; command python3 "$@"; }; }\n')
        self.edit("mise-tasks/app/test", "SECONDS + 10)", "SECONDS + 0)")
        self.stand_in(HANGS)
        result = self.run_task()
        self.assertEqual((result.returncode, result.stderr), (0, ""), result.stdout)
        self.assertTrue(os.path.exists(self.path("unlisted")), "it was not killed: nothing is tested")

    def test_it_is_ended_whatever_fails_or_hangs_there(self):
        """With no `grep` for reading the shell's list of jobs; and before it has a process group of its own,
        when SIGTERM is enough."""
        with open(self.path("bash-env"), "a", encoding="utf-8") as handle:
            handle.write('grep() { [ "$1" != -x ] && command grep "$@"; }\n')
        for then in (WAITS, HANGS_AT_ONCE):
            with self.subTest(then=then):
                self.stand_in(then)
                result = self.run_task()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.read("signals"), f"{json.loads(self.read('ready'))['pid']}\n")

    def test_an_interrupted_task_ends_it_and_shows_what_it_has(self):
        """A cancelled job (SIGTERM), and Ctrl-C, which a terminal sends to the whole process group."""
        self.stand_in(WAITS)
        for then in ("kill -TERM $PPID; exit 1", "kill -INT 0"):
            with self.subTest(then=then):
                result = self.run_task(f"{READY}; {then}", usage_results=None)
                self.assertLess(result.returncode, 0, "ended by the signal")
                self.assertIn("(shown)\n", result.stdout)
                self.assertFalse(os.path.exists(os.path.dirname(json.loads(self.read("ready"))["arguments"][1])))

    def record_at_once(self, sample):
        """The recorder as it is, but for thresholds of nothing and no time between looks, and the Mac's tools."""
        self.edit(self.script, "\nLOOK = 1\n", "\nLOOK = 0\n")
        self.edit(self.script, "\nRECORD_AT = (25, 60, 240)", "\nRECORD_AT = (0, 0, 240)")
        self.write("listing", APP + OTHERS)
        self.install("ps", f"#!/bin/sh\necho \"$*\" > {self.path('ps-arguments')}\ncat {self.path('listing')}\n")
        self.install("sample", f"#!/bin/sh\necho \"$*\" > {self.path('sampled')}\n{sample}\n")

    def test_a_task_that_ends_while_the_app_is_sampled_ends_that_too(self):
        os.mkdir(self.path("temporary"))
        self.record_at_once(f"echo partial > \"$5\"; read -r _ < {self.path('over')}")
        result = self.run_task('until_ [ -s "$STUB_SCRATCH/sampled" ]', TMPDIR=self.path("temporary"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("|   No stacks: `sample` had not ended after ", result.stdout)
        self.assertEqual(os.listdir(self.path("temporary")), [])
        self.assertNotIn("KILL", self.read("signals"))

    def test_a_pause_reaches_the_job_log(self):
        self.write("report", SAMPLE + "::error::not one\n")
        group = f"{sys.executable} -I -c \"import os; print(os.getpgrp() - $PPID)\" > {self.path('group')}"
        self.record_at_once(f"{group}\ncat {self.path('report')} > \"$5\"")
        result = self.run_task('until_ grep -q "not one" TestResults/iOS.stalls.txt')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.read("group"), "0\n", "the recorder's, which the task can end whole")
        self.assertRegex(self.read("sampled"), r"^9198 2 50 -file /\S+\n$")
        self.assertEqual(self.read("ps-arguments"), "-A -r -ww -o pid= -o state= -o time= -o pcpu= -o comm=\n")
        lines = result.stdout.splitlines()
        shown = lines[lines.index("| " + self.read("TestResults", "iOS.stalls.txt").splitlines()[0]) - 1:]
        shown = shown[:shown.index("::endgroup::") + 1]
        self.assertRegex(shown[0], r"^::group::iOS: \d+ pauses? of the app of about 30 s or more ")
        self.assertIn("|   > ::error::not one", shown)
        self.assertGreater(lines.index(shown[0]), lines.index(self.output.splitlines()[-1]), "after the tests")
        self.assertEqual(self.read("TestResults", "iOS.log"), self.output)
        self.assertNoBytecode(self.path("mise-tasks"))


if __name__ == "__main__":
    unittest.main()
