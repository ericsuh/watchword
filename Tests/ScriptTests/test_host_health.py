"""mise-tasks/app/host-health.sh, the host recorder `app:test` runs beside the iOS UI tests, against stand-ins for the
macOS tools it reads (vm_stat, sysctl, memory_pressure, iostat, ps, pgrep, sample, sudo, sw_vers).

What is at stake (docs/04-test-plan.md §5, "the host's state is on record"): the iOS legs' stalls were the whole
host's, and nothing recorded what held it. The record must reach the job log, a stall must be sampled while it is
happening (an artifact is not readable from where the failures are read), the recorder must not outlive the task or
hold its output open, and a host without the tools (Linux) must record nothing and fail nothing."""

import os
import shutil
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

RECORDER = os.path.join(support.ROOT, "mise-tasks", "app", "host-health.sh")

VM_STAT = r'''#!/usr/bin/env python3
import os, sys
path = os.path.join(os.environ["HOME"], "vm-count")
count = int(open(path).read()) if os.path.exists(path) else 0
open(path, "w").write(str(count + 1))
print("Mach Virtual Memory Statistics: (page size of 16384 bytes)")
print("Pages free:                               1000.")
print("Pages occupied by compressor:             6400.")
print(f"Pageins:                                  {1000 + count * 500}.")
print("Pageouts:                                 10.")
print("Swapins:                                  0.")
print("Swapouts:                                 0.")
'''

SYSCTL = r'''#!/usr/bin/env python3
import sys
answers = {"vm.loadavg": "{ 7.50 5.25 3.00 }", "vm.swapusage": "total = 2048.00M  used = 512.00M  free = 1536.00M",
           "hw.model": "VirtualMac2,1", "hw.ncpu": "3", "hw.memsize": "7516192768"}
print(answers[sys.argv[-1]])
'''

PS = r'''#!/usr/bin/env python3
import sys
spec = sys.argv[sys.argv.index("-Ao") + 1]
if spec.startswith("pcpu=,command="):
    print(" 60.0 /Library/Developer/CoreSimulator/Volumes/iOS/SimulatorRuntime/launchd_sim")
    print(" 25.0 /Library/Developer/CoreSimulator/Devices/X/data/SpringBoard")
    print("  9.0 /usr/bin/xcodebuild test-without-building")
elif spec.startswith("pcpu=,ucomm="):
    print(" 60.0 launchd_sim")
    print(" 25.0 SpringBoard")
elif spec.startswith("rss=,ucomm="):
    print("2097152 SWBBuildService")
    print("1048576 Watchword")
elif "command=" in spec:
    print("  123     1  80.0 409600 01:02 /Users/runner/Library/Developer/CoreSimulator/Devices/X/data/Containers/Bundle/"
          "Application/Y/WatchwordUITests-Runner.app/WatchwordUITests-Runner")
    print("  777   700  70.0 02:00 /Library/Developer/CoreSimulator/Volumes/iOS/SimulatorRuntime/usr/libexec/diagnosticd")
    print("  888   880   1.0 02:00 /usr/bin/log stream --level debug")
else:
    print("  123     1  80.0 409600 R 01:02 WatchwordUITests-Runner")
'''

PGREP = r'''#!/usr/bin/env python3
import sys
if sys.argv[1] == "-f" and "WatchwordUITests-Runner" in sys.argv[2]:
    print(123)
elif sys.argv[1:] == ["-x", "SpringBoard"]:
    print(456)
else:
    sys.exit(1)
'''

SAMPLE = r'''#!/usr/bin/env python3
import sys
output = sys.argv[sys.argv.index("-file") + 1]
with open(output, "w") as handle:
    handle.write(f"Call graph of {sys.argv[1]}:\n    2 Thread_1 main-thread\n      2 mach_msg2_trap\n")
    handle.write("Binary Images:\n       0x100 - 0x200 dyld\n")
'''

SUDO = "#!/bin/sh\nexit 1\n"  # no passwordless sudo: the recorder falls back to sample alone

OTHERS = {
    "memory_pressure": "#!/bin/sh\necho 'System-wide memory free percentage: 12%'\n",
    "iostat": "#!/bin/sh\necho '  KB/t  xfrs   MB'\necho ' 20.00  100  1.50  30.00  200  4.20'\n",
    "sw_vers": "#!/bin/sh\necho 15.6\n",
}

DRIVER = r'''
set -euo pipefail
source "$RECORDER"
mkdir -p results
host_health_start results iOS
echo "first line of xcodebuild's output" > results/iOS.log
# The note the snapshot appends once its file is whole (it runs beside the loop, so its file is read only after this).
while ! grep -q 'stall 1: samples finished' results/iOS.host.log; do sleep 0.2; done
while [ "$(grep -c '^[0-9].* load ' results/iOS.host.log)" -lt 3 ] || [ ! -f results/iOS.census.txt ]; do sleep 0.2; done
host_health_stop
host_health_stop
host_health_report
'''


class HostHealthTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        for name, text in [("vm_stat", VM_STAT), ("sysctl", SYSCTL), ("ps", PS), ("pgrep", PGREP),
                           ("sample", SAMPLE), ("sudo", SUDO), *OTHERS.items()]:  # fmt: skip
            self.install(name, text)

    def record(self):
        result = self.run_process(["bash", "-c", DRIVER], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
                                  HOST_HEALTH_STALL="2", HOST_HEALTH_CENSUS="1")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.splitlines()

    def test_the_record_says_what_held_the_host(self):
        lines = self.record()
        self.assertEqual(lines[0], "::group::iOS: the host while the tests ran (iOS.host.log)")
        self.assertTrue(lines[1].startswith("# VirtualMac2,1, 3 cores, 7168 MB, macOS 15.6;"), lines[1])
        line = next(line for line in lines if line[:1].isdigit() and " load " in line)
        self.assertIn(" load 7.50 5.25 3.00 | free 12% swap 512.00M compressed 100M |", line)
        # 500 pages in since the last line, over however many whole seconds the line took to come.
        self.assertRegex(line, r" in [1-9][0-9]* out 0 swapin 0 swapout 0 pages/s ")
        self.assertIn("| disk 5.7 MB/s | simulator 85% | cpu: launchd_sim 60.0, SpringBoard 25.0 |", line)
        self.assertIn("| memory: SWBBuildService 2048M, Watchword 1024M | output lines ", line)
        # How many lines of xcodebuild's output existed when each line was written: none before the driver's first.
        counts = [line.rsplit(" ", 1)[1] for line in lines if line[:1].isdigit() and " load " in line]
        self.assertEqual(counts[-1], "1", counts)
        self.assertTrue(set(counts) <= {"0", "1"}, counts)

    def test_a_stall_is_sampled_while_it_happens(self):
        lines = self.record()
        self.assertTrue(any("xcodebuild's output has not grown for" in line and "stall 1 sampled" in line
                            for line in lines))  # fmt: skip
        start = next(index for index, line in enumerate(lines) if line.startswith("::group::iOS: stall 1 at "))
        stall = lines[start : lines.index("::endgroup::", start)]
        self.assertIn("## sample of runner [123], 2 s", stall)
        self.assertIn("Call graph of 123:", stall)
        self.assertIn("## sample of SpringBoard [456], 2 s", stall)
        self.assertIn("## Watchword: no process", stall)
        self.assertIn("## testmanagerd: no process", stall)
        self.assertNotIn("Binary Images:", stall)
        self.assertTrue(any("WatchwordUITests-Runner" in line for line in stall))
        # Found first, sampled together, the app first: a later test's process cannot stand in for the stalled one's.
        self.assertTrue(any(line.startswith("## samples started at the stall, finished at ") for line in stall))
        self.assertIn("## sampling, from the stall: Watchword:none runner:123 SpringBoard:456 backboardd:none"
                      " testmanagerd:none", stall)  # fmt: skip
        self.assertLess(stall.index("## Watchword: no process"), stall.index("## sample of runner [123], 2 s"))

    def test_the_samples_are_taken_together(self):
        """Each `sample` here takes four seconds: one after another, the two would take eight."""
        self.install("sample", SAMPLE.replace("import sys\n", "import sys, time\ntime.sleep(4)\n", 1))
        script = ('source "$RECORDER"; mkdir -p results; host_health_directory=results; host_health_name=iOS; '
                  "host_health_snapshot 1 100; cat results/iOS.stall-1.txt")
        started = time.monotonic()
        result = self.run_process(["bash", "-c", script], RECORDER=RECORDER)
        elapsed = time.monotonic() - started
        self.assertIn("Call graph of 123:", result.stdout)
        self.assertIn("Call graph of 456:", result.stdout)
        self.assertLess(elapsed, 7, elapsed)

    def test_slow_samples_neither_stop_the_record_nor_read_as_a_starved_host(self):
        """Round 1 waited for a stall's samples inside the loop, so on a loaded host the record went dark for as long
        as they took and `Host starved` named the recorder's own wait (mac-run 48031249064: 578 s from its stall
        snapshot). Here each sample takes eight seconds, eight periods: the lines must keep coming and nothing may be
        called starved."""
        self.install("sample", SAMPLE.replace("import sys\n", "import sys, time\ntime.sleep(8)\n", 1))
        result = self.run_process(["bash", "-c", DRIVER], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
                                  HOST_HEALTH_STALL="2", HOST_HEALTH_CENSUS="1")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        self.assertFalse([line for line in lines if "Host starved" in line], result.stdout)
        record = self.read("results/iOS.host.log").splitlines()
        sampled = next(index for index, line in enumerate(record) if "stall 1 sampled" in line)
        finished = next((index for index, line in enumerate(record) if "stall 1: samples finished" in line), None)
        self.assertIsNotNone(finished, record)
        during = [line for line in record[sampled + 1 : finished] if " load " in line and not line.startswith("#")]
        self.assertGreaterEqual(len(during), 4, record)

    def test_nothing_the_recorder_started_outlives_it(self):
        """Round 1 ended the loop's children only: the `sudo` and the root `sample` under it went on after the task,
        writing hidden files into --results. Here a sample runs, through sudo, for a minute; once the recorder is
        stopped, no sample may be alive and no hidden file left."""
        self.install("sudo", '#!/bin/sh\nprintf "%s\\n" "$*" >> "$HOME/sudo.log"\n[ "$1" = -n ] && shift\n"$@"\n')
        self.install("sample", "#!/usr/bin/env python3\nimport os, sys, time\n"
                     "open(sys.argv[sys.argv.index('-file') + 1], 'w').write('partial')\n"
                     "open(os.path.join(os.environ['HOME'], 'samples'), 'a').write(f'{os.getpid()}\\n')\n"
                     "time.sleep(60)\n")  # fmt: skip
        script = ('set -euo pipefail; source "$RECORDER"; mkdir -p results; host_health_start results iOS; '
                  'echo output > results/iOS.log; '
                  'while [ "$(wc -l < "$HOME/samples" 2> /dev/null || echo 0)" -lt 2 ]; do sleep 0.2; done; '
                  "host_health_stop; ls -a results")  # fmt: skip
        result = self.run_process(["bash", "-c", script], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
                                  HOST_HEALTH_STALL="1", GITHUB_ACTIONS="true")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse([name for name in result.stdout.split() if name.startswith(".iOS.sample-")], result.stdout)
        self.assertIn("-n sample", self.read("sudo.log"))
        pids = [int(line) for line in self.read("samples").split()]
        deadline = time.monotonic() + 10  # the signal is sent; this only waits for its delivery to be seen
        while time.monotonic() < deadline and any(self.alive(pid) for pid in pids):
            time.sleep(0.1)
        self.assertEqual([pid for pid in pids if self.alive(pid)], [])

    @staticmethod
    def alive(pid):
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
        return bool(state) and not state.startswith("Z")

    def test_sudo_is_tried_only_on_ci(self):
        """A cached sudo on a developer's Mac must not make `app:test` sample as root."""
        self.install("sudo", '#!/bin/sh\nprintf "%s\\n" "$*" >> "$HOME/sudo.log"\nexit 1\n')
        self.record()
        self.assertFalse(os.path.exists(self.path("sudo.log")))

    def test_a_census_names_whole_command_lines_once_the_tests_run(self):
        lines = self.record()
        start = next(index for index, line in enumerate(lines) if line.startswith("::group::iOS: census at "))
        census = lines[start : lines.index("::endgroup::", start)]
        self.assertTrue(any(line.endswith("SimulatorRuntime/usr/libexec/diagnosticd") for line in census), census)
        self.assertIn("## log readers (log stream, log collect, log show) and every diagnosticd", census)
        self.assertTrue(any(line.endswith("/usr/bin/log stream --level debug") for line in census), census)
        self.assertEqual(sum(line.startswith("::group::iOS: census") for line in lines), 1)

    def starved(self, record, output=None):
        """The report's annotations for a record (`HH:MM:SS output-lines` per line, as `line` builds them) and, if any,
        xcodebuild's output."""
        self.write("results/iOS.host.log", "# header, mentioning load average\n" + record)
        if output is not None:
            self.write("results/iOS.log", output)
        script = 'source "$RECORDER"; host_health_directory=results; host_health_name=iOS; host_health_report'
        result = self.run_process(["bash", "-c", script], RECORDER=RECORDER)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line for line in result.stdout.splitlines() if line.startswith(("::warning", "::notice"))]

    @staticmethod
    def line(time, lines, load="300.00 300.00 300.00", free="44%", swap="0.00M"):
        return (f"{time} load {load} | free {free} swap {swap} compressed 2052M | in 1 out 0 swapin 0 swapout 0"
                f" pages/s | disk 1.0 MB/s | simulator 150% | cpu: diagnosticd 60.0 | memory: Watchword 300M"
                f" | output lines {lines}\n")  # fmt: skip

    @staticmethod
    def output(*parts):
        """xcodebuild's output, as lists of lines; returns the text and the 1-based number of each part's last line."""
        lines, ends = [], []
        for part in parts:
            lines += part
            ends.append(len(lines))
        return "".join(line + "\n" for line in lines), ends

    CREATE = "-[WatchwordUITests.VaultSharingTests testCreateRenameShareAndInviteWithAVaultSharingCode]"
    JOIN = "-[WatchwordUITests.VaultSharingTests testJoinByScanningTheirScreen]"

    @classmethod
    def passing(cls, test=None, steps=20):
        test = test or cls.JOIN
        return [
            f"Test Case '{test}' started (Iteration 1 of 5).",
            "    t =     0.00s Start Test at 2026-12-08 21:02:33",
            *(f"    t = {index:7.2f}s Tap \"step.{index}\" Button" for index in range(1, steps)),
            f"Test Case '{test}' passed (60.000 seconds).",
        ]  # fmt: skip

    def test_a_gap_before_the_tests_is_not_named(self):
        """Round 2 named the longest gap anywhere in the record, and on this host the boot and the runner's launch
        alone leave 90 to 200 s gaps: every run warned, the passing ones too (mac-run 48143018888: 178 s from 22:13:26,
        during the runner's launch, before any test). A gap before the first test names nothing."""
        build = ["Command line invocation:", "    xcodebuild test-without-building", "Testing started"]
        text, (launched, passed) = self.output(build, self.passing())
        record = (self.line("22:13:14", 0) + self.line("22:13:26", launched)
                  + self.line("22:16:24", launched) + self.line("22:16:35", passed))  # fmt: skip
        self.assertEqual(self.starved(record, text), [])

    def test_a_gap_in_a_passing_run_is_stated_as_a_fact(self):
        """mac-run 48143013333: 200 s with no line during a test that passed. The gap is named, as what it is; nothing
        says a test's failure is the host's, since none failed."""
        text, (first, second) = self.output(self.passing(steps=10), self.passing(steps=10))
        record = self.line("20:19:58", first - 5) + self.line("20:20:08", first + 3) + self.line("20:23:28", second)
        self.assertEqual(self.starved(record, text), [
            "::notice title=Host gap::iOS: the host recorded nothing for 200 s from 20:20:08 (then load 300.00,"
            " free 44% swap 0.00M), during the tests; no failing step ran in it"])  # fmt: skip

    def test_only_a_gap_a_failing_step_ran_in_is_blamed(self):
        """mac-run 48143024414: the warning named a 99 s gap from 20:51:45, the runner's launch, but the query timed
        out in the step that began at 20:59:54, during a 77 s gap from 20:59:12; XCUITest printed the issue at
        21:02:32, after its spindump. Only that gap is the failure's; one in an earlier, passing test, or in the
        spindump after the step's last retry, is a fact."""
        failing = [
            f"Test Case '{self.CREATE}' started (Iteration 2 of 5).",
            "    t =     0.00s Start Test at 2026-12-08 20:57:35",
            "    t =   143.32s Checking existence of `\"invite.send\" Button`",
            "    t =   175.55s     Find the \"invite.send\" Button (retry 1)",
            "    t =   236.71s Checking existence of `Keyboard (First Match)`",
            "    t =   267.82s Checking existence of `Keyboard (First Match)` (retry 1)",
            "    t =   299.16s Checking existence of `Keyboard (First Match)` (retry 2)",
            "Resolve Package Graph",  # xcodebuild's own, after the spindump
            "/Users/runner/work/watchword/watchword/Apps/UITests/Shared/UIQuery.swift:50: error:"
            f" {self.CREATE} : Failed to get matching snapshots: Timed out while evaluating UI query.",
            "    t =   397.52s Tear Down",
            f"Test Case '{self.CREATE}' failed (398.559 seconds).",
        ]  # fmt: skip
        text, (launch, earlier, _) = self.output(["Testing started"], self.passing(steps=30), failing)
        keyboard = earlier + 5  # the failing step's line; its retries follow it
        issue = earlier + 9
        record = (self.line("20:51:45", launch) + self.line("20:53:24", launch)  # 99 s: the runner's launch
                  + self.line("20:53:35", earlier - 20) + self.line("20:54:45", earlier - 10)  # 70 s: a passing test
                  + self.line("20:54:56", earlier) + self.line("20:55:46", earlier + 2)
                  + self.line("20:56:36", earlier + 3) + self.line("20:57:26", earlier + 3)
                  + self.line("20:58:16", earlier + 4) + self.line("20:59:12", keyboard - 1)
                  + self.line("21:00:29", keyboard + 1, load="473.64 400.00 300.00", free="60%")  # 77 s: the failure
                  + self.line("21:00:40", keyboard + 2) + self.line("21:02:40", issue + 2))  # 120 s: the spindump
        self.assertEqual(self.starved(record, text), [
            "::notice title=Host gap::iOS: the host recorded nothing for 70 s from 20:53:35 (then load 300.00, free 44%"
            " swap 0.00M), during the tests; no failing step ran in it",
            "::warning title=Host starved::iOS: the host recorded nothing for 77 s from 20:59:12 (then load 473.64,"
            " free 60% swap 0.00M), while the step of"
            " VaultSharingTests/testCreateRenameShareAndInviteWithAVaultSharingCode that failed ran:"
            " a failure in a time the host ran nothing cannot be held against the test",
            "::notice title=Host gap::iOS: the host recorded nothing for 120 s from 21:00:40 (then load 300.00, free"
            " 44% swap 0.00M), during the tests; no failing step ran in it",
        ])  # fmt: skip

    def test_a_retried_check_is_still_the_step_that_failed(self):
        """PR #33's run 48220688240: the top-level existence check timed out, and XCUITest asked twice more on lines
        of its own (`(retry 1)`, `(retry 2)`). The step began at the first; a gap during it is the failure's."""
        failing = [
            f"Test Case '{self.CREATE}' started (Iteration 2 of 5).",
            "    t =   180.09s Checking existence of `\"invite.invitee\" Any`",
            "    t =   211.65s Checking existence of `\"invite.invitee\" Any` (retry 1)",
            "    t =   243.06s Checking existence of `\"invite.invitee\" Any` (retry 2)",
            f"/x/UIQuery.swift:66: error: {self.CREATE} : Failed to get matching snapshots",
            f"Test Case '{self.CREATE}' failed (410.941 seconds).",
        ]  # fmt: skip
        text, (begun,) = self.output(failing)
        record = self.line("04:14:20", begun - 4) + self.line("04:14:30", begun - 4) + self.line("04:16:00", begun - 3)
        warnings = self.starved(record, text)
        self.assertEqual(len(warnings), 1, warnings)
        self.assertTrue(warnings[0].startswith("::warning title=Host starved::iOS: the host recorded nothing for 90 s"
                                               " from 04:14:30"), warnings)  # fmt: skip

    def test_a_test_that_failed_without_an_issue_is_blamed_for_its_gap(self):
        """A crash or a test past its allowance prints `failed` with no issue line before it: its last step runs to that
        line."""
        crashed = [f"Test Case '{self.JOIN}' started (Iteration 1 of 2).", "    t =    10.00s Tap \"x\" Button",
                   f"Test Case '{self.JOIN}' failed (601.000 seconds)."]  # fmt: skip
        text, (ended,) = self.output(crashed)
        record = self.line("10:00:00", 2) + self.line("10:10:00", ended)
        self.assertEqual(len(self.starved(record, text)), 1)
        self.assertIn("while the step of VaultSharingTests/testJoinByScanningTheirScreen that failed ran",
                      self.starved(record, text)[0])  # fmt: skip

    def test_a_name_that_is_not_an_identifier_is_not_repeated(self):
        """The output is the tests', and a workflow command is read by the runner: only Class/test in identifier
        characters goes into one."""
        odd = "-[WatchwordUITests.VaultSharingTests test::error::x]"
        crashed = [f"Test Case '{odd}' started.", "    t =    10.00s Tap \"x\" Button",
                   f"Test Case '{odd}' failed (1 s)."]  # fmt: skip
        text, (ended,) = self.output(crashed)
        warnings = self.starved(self.line("10:00:00", 2) + self.line("10:10:00", ended), text)
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("while the step of a test that failed ran", warnings[0])
        self.assertEqual(warnings[0].count("::"), 2, warnings)

    def test_without_the_tests_output_nothing_is_named(self):
        record = self.line("12:20:50", 0) + self.line("12:24:09", 0)
        self.assertEqual(self.starved(record), [])

    def test_a_record_that_kept_up_names_nothing_and_midnight_is_no_gap(self):
        text, (ended,) = self.output(self.passing())
        record = "".join(self.line(time, ended) for time in ("23:59:41", "23:59:52", "00:00:03", "00:00:14"))
        self.assertEqual(self.starved(record, text), [])

    def test_an_earlier_run_s_files_are_not_reported(self):
        os.makedirs(self.path("results"))
        self.write("results/iOS.stall-3.txt", "# an earlier run's stall\n")
        self.write("results/iOS.census.txt", "# an earlier run's census\n")
        lines = self.record()
        self.assertFalse(any("earlier run" in line for line in lines))
        self.assertFalse(os.path.exists(self.path("results", "iOS.stall-3.txt")))
        self.assertTrue(os.path.exists(self.path("results", "iOS.census.txt")))  # this run's, written afresh

    def test_the_recorder_does_not_hold_the_task_s_output_open(self):
        """A caller reading app:test's output through a pipe waits for every process holding it: the recorder, which
        sleeps between lines, must not be one, or the task never seems to end."""
        script = 'source "$RECORDER"; mkdir -p results; host_health_start results iOS; echo "$host_health_pid"'
        started = time.monotonic()
        result = subprocess.run(["bash", "-c", script], cwd=self.scratch, capture_output=True, text=True, timeout=30,
                                env={**self.environment, "RECORDER": RECORDER, "HOST_HEALTH_PERIOD": "20"})  # fmt: skip
        recorder = int(result.stdout)
        self.addCleanup(subprocess.run, ["kill", str(recorder)], check=False, capture_output=True)
        self.assertLess(time.monotonic() - started, 15)

    def test_without_the_tools_nothing_is_recorded_and_nothing_fails(self):
        script = 'set -euo pipefail; source "$RECORDER"; mkdir -p results; host_health_start results iOS; ' \
                 "host_health_stop; host_health_report; ls results"
        # mkdir and ls alone: on a Mac, /usr/bin has vm_stat.
        bare = self.path("bare")
        os.makedirs(bare)
        for tool in ("mkdir", "ls"):
            os.symlink(shutil.which(tool), os.path.join(bare, tool))
        environment = {"PATH": bare, "RECORDER": RECORDER}
        result = self.run_process([shutil.which("bash"), "-c", script], **environment)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
