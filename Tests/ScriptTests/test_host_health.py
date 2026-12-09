"""mise-tasks/app/host-health.sh, the host recorder `app:test` runs beside the iOS UI tests, against stand-ins for the
macOS tools it reads (vm_stat, sysctl, memory_pressure, iostat, ps, pgrep, sample, sudo, sw_vers).

What is at stake (docs/04-test-plan.md §5, "the host's state is on record"): the iOS legs' stalls came with a loaded
host, and nothing recorded its state. The record must reach the job log, a stall must be sampled while it is happening
(an artifact is not readable from where the failures are read), a gap in the record must say which reading took the
time and whether the heartbeat beat meanwhile, and never more than that, the recorder must not outlive the task or hold
its output open, and a host without the tools (Linux) must record nothing and fail nothing."""

import datetime
import os
import re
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
import os, time
spec = sys.argv[sys.argv.index("-Ao") + 1]
with open(os.path.join(os.environ["HOME"], "ps-specs"), "a") as log:  # every request, to check what each read
    log.write(spec + "\n")
if spec.startswith("pid=,ppid=,pcpu=,ucomm="):
    block = os.path.join(os.environ["HOME"], "block-ps")
    if os.path.exists(block):  # one reading that blocks, as a process stuck in the kernel can make one
        os.remove(block)
        time.sleep(8)
    # By CPU, as `-r` sorts. The device's processes descend from launchd_sim (500), a grandchild among them; the host's
    # own diagnosticd (600) has a device process's name and is not counted; a name may hold a space.
    print("  502   501  50.0 Watchword       ")  # ps pads the name to its column
    print("  600     1  30.0 diagnosticd")
    print("  501   500  25.0 SpringBoard")
    print("  700     1  12.0 Google Chrome He")
    print("  500     1  10.0 launchd_sim")
    print("  503   500   5.0 diagnosticd")
    print("  520   521   1.0 xpcproxy")  # a chain four deep below launchd_sim: counted however the table is ordered
    print("  521   522   1.0 xpcproxy")
    print("  522   523   1.0 xpcproxy")
    print("  523   503   1.0 xpcproxy")
elif spec.startswith("rss=,ucomm="):
    print("2097152 SWBBuildService")
    print("1048576 Watchword")
elif "command=" in spec:
    print("  123     1  80.0 409600 01:02 /Users/runner/Library/Developer/CoreSimulator/Devices/X/data/Containers/"
          "Bundle/"
          "Application/Y/WatchwordUITests-Runner.app/WatchwordUITests-Runner")
    print("  777   700  70.0 02:00 /Library/Developer/CoreSimulator/Volumes/iOS/SimulatorRuntime/usr/libexec/"
          "diagnosticd")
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
    "iostat": '#!/bin/sh\nif [ -f "$HOME/block-iostat" ]; then rm -f "$HOME/block-iostat";'
              ' touch "$HOME/iostat-blocking"; sleep 5; fi\n'
              "echo '  KB/t  xfrs   MB'\necho ' 20.00  100  1.50  30.00  200  4.20'\n",
    "sw_vers": "#!/bin/sh\necho 15.6\n",
}

# For the drivers below: wait, but fail rather than hang if what is waited for never comes (a broken recorder).
WAIT = r'''
waited() {
  if [ "$SECONDS" -ge 60 ]; then echo "gave up waiting for: $1" >&2; host_health_stop; exit 1; fi
  sleep 0.2
}
'''

DRIVER = r'''
set -euo pipefail
source "$RECORDER"
mkdir -p results
host_health_start results iOS
echo "first line of xcodebuild's output" > results/iOS.log
# The note the snapshot appends once its file is whole (it runs beside the loop, so its file is read only after this).
while ! grep -q 'stall 1: samples finished' results/iOS.host.log; do sleep 0.2; done
while [ "$(grep -c '^[0-9].* load ' results/iOS.host.log)" -lt 3 ] || [ ! -f results/iOS.census.txt ]; do
  sleep 0.2
done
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

    def test_the_record_says_what_the_host_was_doing_and_how_long_each_reading_took(self):
        lines = self.record()
        self.assertEqual(lines[0], "::group::iOS: the host while the tests ran (iOS.host.log)")
        self.assertTrue(lines[1].startswith("# VirtualMac2,1, 3 cores, 7168 MB, macOS 15.6;"), lines[1])
        line = next(line for line in lines if line[:1].isdigit() and " load " in line)
        self.assertIn(" load 7.50 5.25 3.00 | free 12% swap 512.00M compressed 100M |", line)
        # 500 pages in since the last line, over however many whole seconds the line took to come.
        self.assertRegex(line, r" in [1-9][0-9]* out 0 swapin 0 swapout 0 pages/s ")
        # The devices' CPU: launchd_sim and its descendants (10 + 25 + 50 + 5 + 4), not the host's diagnosticd.
        self.assertIn("| disk 5.7 MB/s | devices 94% | cpu: Watchword 50.0, diagnosticd 30.0, SpringBoard 25.0,"
                      " Google Chrome He 12.0, launchd_sim 10.0 |", line)  # fmt: skip
        self.assertIn("| memory: SWBBuildService 2048M, Watchword 1024M | output lines ", line)
        # How long the readings took, in all and each, in whole seconds: what a gap in the record is made of.
        self.assertRegex(line, r" \| took [0-9]+ s: vm_stat [0-9]+ sysctl-load [0-9]+ memory_pressure [0-9]+"
                               r" sysctl-swap [0-9]+ iostat [0-9]+ ps-cpu [0-9]+ ps-memory [0-9]+$")
        # How many lines of xcodebuild's output existed when each line was written: none before the driver's first.
        counts = [re.search(r"\| output lines ([0-9]+) \|", line).group(1)
                  for line in lines if line[:1].isdigit() and " load " in line]  # fmt: skip
        self.assertEqual(counts[-1], "1", counts)
        self.assertTrue(set(counts) <= {"0", "1"}, counts)
        # The heartbeat beat beside the record, and the report says so in one line, inside the record's group.
        beats = next(line for line in lines if line.startswith("# heartbeat"))
        self.assertRegex(beats, r"^# heartbeat \(iOS\.heartbeat\.log, `date` and `sleep 1` in a loop that reads"
                                r" nothing\): [0-9]+ beats from [0-9:]{8} to [0-9:]{8}")
        self.assertLess(lines.index(beats), lines.index("::endgroup::"))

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

    def test_slow_samples_do_not_stop_the_record(self):
        """Round 1 waited for a stall's samples inside the loop, so on a loaded host the record went dark for as long
        as they took (mac-run 48031249064: 578 s from its stall snapshot). Here each sample takes eight seconds, eight
        periods: the lines must keep coming."""
        self.install("sample", SAMPLE.replace("import sys\n", "import sys, time\ntime.sleep(8)\n", 1))
        result = self.run_process(["bash", "-c", DRIVER], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
                                  HOST_HEALTH_STALL="2", HOST_HEALTH_CENSUS="1")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        self.assertFalse([line for line in lines if "Host record gap" in line], result.stdout)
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
                  "host_health_stop; ls -a results; wc -l < results/iOS.heartbeat.log > heartbeat-at-stop")  # fmt: skip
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
        # The heartbeat is in the group too: three seconds after the stop it has beaten no more.
        time.sleep(3)
        self.assertEqual(int(self.read("heartbeat-at-stop")), len(self.read("results/iOS.heartbeat.log").splitlines()))

    @staticmethod
    def alive(pid):
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
        return bool(state) and not state.startswith("Z")

    def test_sudo_is_tried_only_on_ci(self):
        """A cached sudo on a developer's Mac must not make `app:test` sample as root."""
        self.install("sudo", '#!/bin/sh\nprintf "%s\\n" "$*" >> "$HOME/sudo.log"\nexit 1\n')
        self.record()
        self.assertFalse(os.path.exists(self.path("sudo.log")))

    # A command that records each run, as whom, and fails, as a `sample -mayDie` of a process that exited does.
    FAILS = '#!/bin/sh\nprintf "%s\\n" "${AS_ROOT:-user} $*" >> "$HOME/runs.log"\nexit 3\n'

    def as_root(self, sudo):
        self.install("sudo", sudo)
        self.install("failing", self.FAILS)
        script = 'source "$RECORDER"; status=0; host_health_as_root failing one two || status=$?; echo "status $status"'
        result = self.run_process(["bash", "-c", script], RECORDER=RECORDER, GITHUB_ACTIONS="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(self.path("runs.log"), encoding="utf-8") as handle:
            return result.stdout.splitlines()[-1], handle.read().splitlines()

    def test_a_root_run_that_failed_is_not_run_again_as_the_user(self):
        """Round 5 ran `sudo -n <command>` and, when that returned nonzero, the command again unprivileged: a root
        `sample` of a process that exited, or a `launchctl print` that found nothing, ran twice on a loaded host, and
        the census printed launchctl's error twice. The command runs once, and its status is returned."""
        sudo = '#!/bin/sh\n[ "$1" = -n ] || exit 1\nshift\n[ "$1" = true ] && exit 0\nAS_ROOT=root exec "$@"\n'
        self.assertEqual(self.as_root(sudo), ("status 3", ["root one two"]))

    def test_a_refused_sudo_runs_the_command_once_as_the_user(self):
        self.assertEqual(self.as_root("#!/bin/sh\nexit 1\n"), ("status 3", ["user one two"]))

    def test_a_census_names_whole_command_lines_once_the_tests_run(self):
        lines = self.record()
        start = next(index for index, line in enumerate(lines) if line.startswith("::group::iOS: census at "))
        census = lines[start : lines.index("::endgroup::", start)]
        self.assertTrue(any(line.endswith("SimulatorRuntime/usr/libexec/diagnosticd") for line in census), census)
        self.assertIn("## log readers (log stream, log collect, log show) and every diagnosticd", census)
        self.assertTrue(any(line.endswith("/usr/bin/log stream --level debug") for line in census), census)
        self.assertEqual(sum(line.startswith("::group::iOS: census") for line in lines), 1)

    def gaps(self, record, output=None, beats=None):
        """The report's annotations for a record (as `line` builds its lines), and, if any, xcodebuild's output and the
        heartbeat's times."""
        self.write("results/iOS.host.log", "# header, mentioning load average\n" + record)
        if output is not None:
            self.write("results/iOS.log", output)
        if beats is not None:
            self.write("results/iOS.heartbeat.log", "".join(beat + "\n" for beat in beats))
        script = 'source "$RECORDER"; host_health_directory=results; host_health_name=iOS; host_health_report'
        result = self.run_process(["bash", "-c", script], RECORDER=RECORDER)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line for line in result.stdout.splitlines() if line.startswith(("::warning", "::notice"))]

    @staticmethod
    def line(time, lines, load="300.00 300.00 300.00", free="44%", swap="0.00M", took=None):
        took = took or "2 s: vm_stat 0 sysctl-load 0 memory_pressure 0 sysctl-swap 0 iostat 2 ps-cpu 0 ps-memory 0"
        return (f"{time} load {load} | free {free} swap {swap} compressed 2052M | in 1 out 0 swapin 0 swapout 0"
                f" pages/s | disk 1.0 MB/s | devices 150% | cpu: diagnosticd 60.0 | memory: Watchword 300M"
                f" | output lines {lines} | took {took}\n")  # fmt: skip

    @staticmethod
    def beats(start, end, silent=()):
        """A beat a second from `start` to `end` (HH:MM:SS, across midnight if need be), none in the `silent`
        (from, to) spans."""
        def seconds(stamp):
            hours, minutes, secs = map(int, stamp.split(":"))
            return hours * 3600 + minutes * 60 + secs

        first, last = seconds(start), seconds(end)
        last += 86400 if last < first else 0
        quiet = [(seconds(a), seconds(b) + (86400 if seconds(b) < seconds(a) else 0)) for a, b in silent]
        quiet = [(a + (86400 if a < first else 0), b + (86400 if a < first else 0)) for a, b in quiet]
        return [f"{t % 86400 // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d}" for t in range(first, last + 1)
                if not any(a < t < b for a, b in quiet)]  # fmt: skip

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
        self.assertEqual(self.gaps(record, text), [])

    TOOK = "; the readings of the line that ended it took 2 s, the longest iostat 2 s"

    def test_a_gap_in_a_passing_run_is_stated_as_a_fact(self):
        """mac-run 48143013333: 200 s with no line during a test that passed. The gap is named, as what it is; nothing
        says a test's failure is the host's, since none failed."""
        text, (first, second) = self.output(self.passing(steps=10), self.passing(steps=10))
        record = self.line("20:19:58", first - 5) + self.line("20:20:08", first + 3) + self.line("20:23:28", second)
        self.assertEqual(self.gaps(record, text), [
            "::notice title=Host record gap::iOS: no line in the host record for 200 s from 20:20:08 (the next: load"
            f" 300.00, free 44% swap 0.00M){self.TOOK}; no heartbeat recorded; no failing step ran in it"])  # fmt: skip

    def test_a_gap_is_never_held_to_clear_a_test(self):
        """Round 3 called a gap a failing step ran in `Host starved`, "a time the host ran nothing", and said the
        failure "cannot be held against the test". The runs it cited refute that: in mac-run 48240637231's gap
        xcodebuild's output streamed about 60 lines (taps, idle waits, the runner's "Remote query evaluation
        failed"), and in 48240624824's XCUITest's own spindump ran. A gap is the record's, stated as such: a notice,
        never a warning, and nothing that clears or blames anything."""
        failing = [
            f"Test Case '{self.JOIN}' started (Iteration 1 of 5).",
            "    t =    60.00s Checking existence of `\"accept.confirmScan\" Button`",
            "    t =    91.00s Checking existence of `\"accept.confirmScan\" Button` (retry 1)",
            f"/x/UIQuery.swift:66: error: {self.JOIN} : Failed to get matching snapshots",
            f"Test Case '{self.JOIN}' failed (300.000 seconds).",
        ]  # fmt: skip
        text, (ended,) = self.output(failing)
        took = "212 s: vm_stat 0 sysctl-load 0 memory_pressure 1 sysctl-swap 0 iostat 3 ps-cpu 205 ps-memory 3"
        record = self.line("07:38:57", 1) + self.line("07:39:07", 1) + self.line("07:42:49", ended, took=took)
        # A silence of the heartbeat before the gap is not the gap's.
        annotations = self.gaps(record, text, self.beats("07:38:50", "07:43:00", silent=[("07:38:51", "07:38:58")]))
        self.assertEqual(annotations, [
            "::notice title=Host record gap::iOS: no line in the host record for 222 s from 07:39:07 (the next: load"
            " 300.00, free 44% swap 0.00M); the readings of the line that ended it took 212 s, the longest ps-cpu"
            " 205 s; the heartbeat's longest silence in it 1 s; the failing step of"
            " VaultSharingTests/testJoinByScanningTheirScreen ran in it"])  # fmt: skip
        for word in ("warning", "starved", "held against", "ran nothing"):
            self.assertNotIn(word, annotations[0])

    def test_a_heartbeat_that_stopped_too_is_stated(self):
        """The heartbeat reads nothing; if it went silent through a gap, the record says so, as a fact."""
        text, (first, second) = self.output(self.passing(steps=10), self.passing(steps=10))
        record = self.line("10:00:00", first + 3) + self.line("10:02:00", second)
        beats = self.beats("09:59:50", "10:02:10", silent=[("10:00:30", "10:01:45")])
        self.assertEqual(self.gaps(record, text, beats), [
            "::notice title=Host record gap::iOS: no line in the host record for 120 s from 10:00:00 (the next: load"
            f" 300.00, free 44% swap 0.00M){self.TOOK}; the heartbeat's longest silence in it 75 s; no failing step ran"
            " in it"])  # fmt: skip

    def test_only_a_gap_a_failing_step_ran_in_is_said_to_hold_it(self):
        """mac-run 48143024414: round 2 named a 99 s gap from 20:51:45, the runner's launch, but the query timed out in
        the step that began at 20:59:54, during a 77 s gap from 20:59:12; XCUITest printed the issue at 21:02:32,
        after its spindump. Only that gap held the failing step; one in an earlier, passing test, or in the spindump
        after the step's last retry, did not."""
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
        self.assertEqual(self.gaps(record, text), [
            "::notice title=Host record gap::iOS: no line in the host record for 70 s from 20:53:35 (the next: load"
            f" 300.00, free 44% swap 0.00M){self.TOOK}; no heartbeat recorded; no failing step ran in it",
            "::notice title=Host record gap::iOS: no line in the host record for 77 s from 20:59:12 (the next: load"
            f" 473.64, free 60% swap 0.00M){self.TOOK}; no heartbeat recorded; the failing step of"
            " VaultSharingTests/testCreateRenameShareAndInviteWithAVaultSharingCode ran in it",
            "::notice title=Host record gap::iOS: no line in the host record for 120 s from 21:00:40 (the next: load"
            f" 300.00, free 44% swap 0.00M){self.TOOK}; no heartbeat recorded; no failing step ran in it",
        ])  # fmt: skip

    def test_a_retried_check_is_still_the_step_that_failed(self):
        """PR #33's run 48220688240: the top-level existence check timed out, and XCUITest asked twice more on lines
        of its own (`(retry 1)`, `(retry 2)`). The step began at the first; a gap during it held the failing step."""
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
        notices = self.gaps(record, text)
        self.assertEqual(len(notices), 1, notices)
        self.assertTrue(notices[0].startswith("::notice title=Host record gap::iOS: no line in the host record for 90 s"
                                              " from 04:14:30"), notices)  # fmt: skip
        self.assertTrue(notices[0].endswith("; the failing step of VaultSharingTests/"
                                            "testCreateRenameShareAndInviteWithAVaultSharingCode ran in it"), notices)

    def test_a_test_that_failed_without_an_issue_holds_its_gap(self):
        """A crash or a test past its allowance prints `failed` with no issue line before it: its last step runs to that
        line."""
        crashed = [f"Test Case '{self.JOIN}' started (Iteration 1 of 2).", "    t =    10.00s Tap \"x\" Button",
                   f"Test Case '{self.JOIN}' failed (601.000 seconds)."]  # fmt: skip
        text, (ended,) = self.output(crashed)
        record = self.line("10:00:00", 2) + self.line("10:10:00", ended)
        notices = self.gaps(record, text)
        self.assertEqual(len(notices), 1, notices)
        self.assertTrue(notices[0].endswith("; the failing step of VaultSharingTests/testJoinByScanningTheirScreen ran"
                                            " in it"), notices)  # fmt: skip

    def test_a_test_case_that_ended_with_no_result_holds_its_gaps(self):
        """mac-run 48396272376: the create test's second iteration ran past its 10-minute allowance (one tap's query
        answered 298 s after it was asked, three record gaps inside it), reached its `Tear Down`, and printed no result
        line: xcodebuild restarted the runner ("Restarting after unexpected exit, crash, or test timeout"). 540d79e saw
        no failure there and said "no failing step ran in it" of each gap. Which step held it is not known, so the
        whole case is named, as what it was."""
        killed = [f"Test Case '{self.CREATE}' started (Iteration 2 of 5).",
                  "    t =     0.34s Open com.ericsuh.Watchword",
                  "    t =   136.66s Tap \"invite.typedCode\" TextField",
                  "    t =   136.66s     Wait for com.ericsuh.Watchword to idle",
                  "    t =   197.82s         App event loop idle notification not received, will attempt to continue.",
                  "    t =   434.24s     Find the \"invite.typedCode\" TextField",
                  *(f"    t =   5{index:02d}.00s Tap \"step.{index}\" Button" for index in range(20)),
                  f"Test Case '{self.CREATE}' exceeded execution time allowance of 10 minutes. The test may have hung;"
                  " check Xcode's test report for additional diagnostics.",
                  "    t =   656.83s Tear Down",
                  "Restarting after unexpected exit, crash, or test timeout; summary will include totals from previous"
                  " launches."]  # fmt: skip
        relaunch = ["Test Suite 'Selected tests' started at 2026-12-09 21:09:33.626.",
                    "Test Suite 'WatchwordUITests.xctest' started at 2026-12-09 21:09:33.629.",
                    "Test Suite 'VaultSharingTests' started at 2026-12-09 21:09:33.629."]  # fmt: skip
        text, (first, second, _, third) = self.output(self.passing(self.CREATE), killed, relaunch, self.passing())
        record = (self.line("21:00:00", first + 1) + self.line("21:05:00", first + 2) + self.line("21:06:00", second)
                  + self.line("21:07:00", second + 1) + self.line("21:08:00", second + 3)
                  + self.line("21:10:00", third))  # fmt: skip
        notices = self.gaps(record, text)
        self.assertEqual(len(notices), 5, notices)
        named = ("; VaultSharingTests/testCreateRenameShareAndInviteWithAVaultSharingCode, which ended with no result"
                 " (its allowance ran out or its runner died), ran in it")  # fmt: skip
        self.assertTrue(notices[0].endswith(named), notices[0])  # 21:00 to 21:05: the case's launch step
        self.assertTrue(notices[1].endswith(named), notices[1])  # 21:05 to 21:06: to its "Restarting ..." line
        # 21:06 to 21:08 spans only the relaunch, after the case had ended; 21:08 to 21:10 the next case, which passed.
        for notice in notices[2:]:
            self.assertTrue(notice.endswith("; no failing step ran in it"), notice)
        self.assertFalse(any("failing step of" in notice for notice in notices), notices)

    def test_a_test_case_another_case_started_after_holds_its_gaps(self):
        """A case can end with neither a result nor xcodebuild's "Restarting …" line: the next `Test Case … started`
        line is the first sign it is over. It ended with no result, at the line before, and a gap inside it is named
        so; a gap only in the case that followed, which passed, held no failing step. The other ways a case ends (its
        result, the restart line, the end of the output) have tests of their own."""
        cut = [f"Test Case '{self.CREATE}' started (Iteration 1 of 5).",
               "    t =     0.34s Open com.ericsuh.Watchword",
               *(f"    t =   1{index:02d}.00s Tap \"step.{index}\" Button" for index in range(10))]  # fmt: skip
        text, (ended, passed) = self.output(cut, self.passing())
        record = (self.line("21:00:00", 2) + self.line("21:03:00", ended - 2)  # inside the case that ended so
                  + self.line("21:03:10", ended + 3) + self.line("21:06:10", passed))  # inside the next, which passed
        notices = self.gaps(record, text)
        self.assertEqual(len(notices), 2, notices)
        self.assertTrue(notices[0].endswith("; VaultSharingTests/testCreateRenameShareAndInviteWithAVaultSharingCode,"
                                            " which ended with no result (its allowance ran out or its runner died),"
                                            " ran in it"), notices[0])  # fmt: skip
        self.assertTrue(notices[1].endswith("; no failing step ran in it"), notices[1])

    def test_a_test_case_the_output_ends_in_holds_its_gap(self):
        """A runner that died with no restart leaves its case open at the end of the output: it ended there."""
        dead = [f"Test Case '{self.JOIN}' started (Iteration 1 of 1).", "    t =     0.34s Open com.ericsuh.Watchword"]
        text, (ended,) = self.output(dead)
        notices = self.gaps(self.line("10:00:00", 1) + self.line("10:10:00", ended), text)
        self.assertEqual(len(notices), 1, notices)
        self.assertIn("; VaultSharingTests/testJoinByScanningTheirScreen, which ended with no result", notices[0])

    def test_a_name_that_is_not_an_identifier_is_not_repeated(self):
        """The output is the tests', and a workflow command is read by the runner: only Class/test in identifier
        characters goes into one."""
        odd = "-[WatchwordUITests.VaultSharingTests test::error::x]"
        crashed = [f"Test Case '{odd}' started.", "    t =    10.00s Tap \"x\" Button",
                   f"Test Case '{odd}' failed (1 s)."]  # fmt: skip
        text, (ended,) = self.output(crashed)
        notices = self.gaps(self.line("10:00:00", 2) + self.line("10:10:00", ended), text)
        self.assertEqual(len(notices), 1, notices)
        self.assertIn("; the failing step of a test ran in it", notices[0])
        self.assertEqual(notices[0].count("::"), 2, notices)

    def test_a_line_without_its_readings_times_says_so(self):
        """A record line written before the readings were timed (or cut short) is not guessed at."""
        text, (first, second) = self.output(self.passing(steps=10), self.passing(steps=10))
        record = (self.line("20:00:00", first + 3)
                  + self.line("20:01:40", second).replace(" | took 2 s: vm_stat 0 sysctl-load 0 memory_pressure 0"
                                                          " sysctl-swap 0 iostat 2 ps-cpu 0 ps-memory 0", ""))
        notices = self.gaps(record, text)
        self.assertEqual(len(notices), 1, notices)
        self.assertIn("; how long its readings took was not recorded; no heartbeat recorded;", notices[0])

    def test_without_the_tests_output_nothing_is_named(self):
        record = self.line("12:20:50", 0) + self.line("12:24:09", 0)
        self.assertEqual(self.gaps(record), [])

    def test_a_record_that_kept_up_names_nothing_and_midnight_is_no_gap(self):
        text, (ended,) = self.output(self.passing())
        record = "".join(self.line(time, ended) for time in ("23:59:41", "23:59:52", "00:00:03", "00:00:14"))
        self.assertEqual(self.gaps(record, text, self.beats("23:59:30", "00:00:20")), [])

    def test_a_gap_across_midnight_reads_the_heartbeat_on_the_same_day(self):
        """The record and the heartbeat are both HH:MM:SS: across midnight each counts a day, and a record that
        begins just after midnight while the heartbeat began just before is on the heartbeat's next day."""
        text, (first, second) = self.output(self.passing(steps=10), self.passing(steps=10))
        record = self.line("00:00:09", first + 3) + self.line("00:01:49", second)
        notices = self.gaps(record, text, self.beats("23:59:58", "00:02:00"))
        self.assertEqual(len(notices), 1, notices)
        self.assertIn("for 100 s from 00:00:09", notices[0])
        self.assertIn("; the heartbeat's longest silence in it 1 s;", notices[0])
        record = self.line("23:59:50", first + 3) + self.line("00:01:30", second)
        notices = self.gaps(record, text, self.beats("23:59:40", "00:01:40", silent=[("23:59:55", "00:00:40")]))
        self.assertEqual(len(notices), 1, notices)
        self.assertIn("for 100 s from 23:59:50", notices[0])
        self.assertIn("; the heartbeat's longest silence in it 45 s;", notices[0])

    def test_a_reading_that_blocks_is_named_while_the_heartbeat_beats(self):
        """The recorder's own readings can block: its process table here takes eight seconds, eight periods. The
        record must show a gap whose line says that reading took the time, the heartbeat must have gone on beating,
        and the report must say both, and nothing about the host or the test."""
        driver = WAIT + r"""
set -euo pipefail
source "$RECORDER"
mkdir -p results
host_health_start results iOS
printf '%s\n' "Test Case '-[WatchwordUITests.VaultSharingTests testJoinByScanningTheirScreen]' started." \
  "    t =     0.00s Start Test" > results/iOS.log
while ! grep -q '^[0-9].* load .*| output lines 2 |' results/iOS.host.log; do waited "a line"; done
touch "$HOME/block-ps"
while ! grep -Eq ' ps-cpu ([7-9]|[1-9][0-9]) ' results/iOS.host.log; do waited "the blocked reading"; done
host_health_stop
host_health_report
"""
        result = self.run_process(["bash", "-c", driver], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        notices = [line for line in result.stdout.splitlines() if line.startswith("::")
                   and not line.startswith(("::group::", "::endgroup::"))]  # fmt: skip
        self.assertEqual(len(notices), 1, result.stdout)
        self.assertRegex(notices[0], r"^::notice title=Host record gap::iOS: no line in the host record for [0-9]+ s"
                                     r" from [0-9:]{8} \(the next: load 7\.50, free 12% swap 512\.00M\); the readings"
                                     r" of the line that ended it took ([89]|1[0-9]) s, the longest ps-cpu"
                                     r" ([89]|1[0-9]) s; the heartbeat's longest silence in it [0-3] s; no failing"
                                     r" step ran in it$")  # fmt: skip

    def test_the_record_s_lines_never_read_a_process_s_arguments(self):
        """A process's arguments are read out of its own memory, and on a loaded runner one reading of every
        process's arguments took 516 s of a 520 s line (mac-run 48347783064). The line asks only for what the kernel
        keeps about every process; whole command lines are for the census and the stall snapshots, which are not due
        here (both an hour away), so no `ps` the recorder ran may ask for `command=` or `args=`."""
        driver = WAIT + r"""
set -euo pipefail
source "$RECORDER"
mkdir -p results
host_health_start results iOS
echo "first line of xcodebuild's output" > results/iOS.log
while [ "$(grep -c '^[0-9].* load ' results/iOS.host.log)" -lt 3 ]; do waited "three lines"; done
host_health_stop
"""
        result = self.run_process(["bash", "-c", driver], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
                                  HOST_HEALTH_STALL="3600", HOST_HEALTH_CENSUS="3600")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        specs = self.read("ps-specs").splitlines()
        self.assertIn("pid=,ppid=,pcpu=,ucomm=", specs)
        self.assertEqual([spec for spec in specs if "command=" in spec or "args=" in spec], [], specs)
        self.assertNotIn(" ps-argv ", self.read("results/iOS.host.log"))

    def test_the_record_holds_only_its_lines_before_xcodebuild_s_output_exists(self):
        """The recorder starts with the build, before xcodebuild's output file exists, and reading that file's size
        then wrote the shell's own complaint into the record ("TestResults/iOS.log: No such file or directory", 14
        times in mac-run 48396272376), the redirection failing before the `2> /dev/null` after it applied. Until the
        output exists a line says `output lines 0`, and the record holds nothing but its lines and its notes."""
        driver = WAIT + r"""
set -euo pipefail
source "$RECORDER"
mkdir -p results
host_health_start results iOS
while [ "$(grep -c '^[0-9].* load ' results/iOS.host.log)" -lt 2 ]; do waited "two lines"; done
echo "first line of xcodebuild's output" > results/iOS.log
while [ "$(grep -c '^[0-9].* load ' results/iOS.host.log)" -lt 4 ]; do waited "four lines"; done
host_health_stop
"""
        result = self.run_process(["bash", "-c", driver], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
                                  HOST_HEALTH_STALL="3600", HOST_HEALTH_CENSUS="3600")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        record = self.read("results/iOS.host.log").splitlines()
        self.assertEqual([line for line in record if not re.match(r"#|[0-9]{2}:[0-9]{2}:[0-9]{2} load ", line)], [],
                         record)  # fmt: skip
        self.assertRegex(record[1], r"\| output lines 0 \|")
        self.assertRegex(record[-1], r"\| output lines 1 \|")

    def test_a_stall_s_age_is_never_overstated(self):
        """The loop once took its time before a line and the output's size after it, so growth seen after a line
        that blocked was credited to the line's start (mac-run 48240624824: "not grown for 224 s" at 07:43:05 of output
        that last grew at 07:40:19). Here the readings block for five seconds and the output grows four seconds in:
        the note's figure may not exceed the time since that growth."""
        driver = WAIT + r"""
set -euo pipefail
source "$RECORDER"
mkdir -p results
host_health_start results iOS
while [ "$(grep -c '^[0-9].* load ' results/iOS.host.log)" -lt 2 ]; do echo tick >> results/iOS.log; waited lines; done
touch "$HOME/block-iostat"
while [ ! -f "$HOME/iostat-blocking" ]; do echo tick >> results/iOS.log; waited "the blocked reading"; done
sleep 4
echo grew >> results/iOS.log
date +%s > "$HOME/grew"
while ! grep -q 'has not grown' results/iOS.host.log; do waited "the stall note"; done
host_health_stop
"""
        result = self.run_process(["bash", "-c", driver], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
                                  HOST_HEALTH_STALL="2")  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        note = next(line for line in self.read("results/iOS.host.log").splitlines() if "has not grown" in line)
        match = re.match(r"^# ([0-9]{2}):([0-9]{2}):([0-9]{2}) xcodebuild's output has not grown for at least"
                         r" ([0-9]+) s:", note)  # fmt: skip
        self.assertIsNotNone(match, note)
        hours, minutes, seconds, figure = map(int, match.groups())
        grew = datetime.datetime.fromtimestamp(int(self.read("grew")), datetime.timezone.utc)
        since = (hours * 3600 + minutes * 60 + seconds - (grew.hour * 3600 + grew.minute * 60 + grew.second)) % 86400
        self.assertLessEqual(figure, since + 1, note)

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
