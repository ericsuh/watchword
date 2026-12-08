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
while [ ! -f results/iOS.stall-1.txt ] || ! grep -q '^## sample of SpringBoard' results/iOS.stall-1.txt; do
  sleep 0.2
done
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
        self.assertTrue(line.endswith("| memory: SWBBuildService 2048M, Watchword 1024M"), line)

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
        driver = DRIVER.replace(
            "host_health_stop\nhost_health_stop\n",
            "waited=0\n"
            "while ! grep -q 'stall 1: samples finished' results/iOS.host.log && [ $waited -lt 150 ]; do\n"
            "  sleep 0.2; waited=$((waited + 1))\n"
            "done\n"
            "host_health_stop\n")  # fmt: skip
        result = self.run_process(["bash", "-c", driver], RECORDER=RECORDER, HOST_HEALTH_PERIOD="1",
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

    def starved(self, record):
        self.write("results/iOS.host.log", record)
        script = ('source "$RECORDER"; host_health_directory=results; host_health_name=iOS; host_health_report')
        result = self.run_process(["bash", "-c", script], RECORDER=RECORDER)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line for line in result.stdout.splitlines() if line.startswith("::warning")]

    def test_a_time_the_record_stopped_is_named(self):
        """mac-run 48043984606: no line for 199 s, the host swapping after it, and the UI query timed out then."""
        record = (
            "# header, mentioning load average\n"
            "12:20:38 load 321.85 351.42 292.34 | free 44% swap 0.00M compressed 2052M | in 1 out 0\n"
            "12:20:50 load 321.81 350.02 292.88 | free 44% swap 0.00M compressed 2062M | in 1 out 0\n"
            "12:24:09 load 314.14 347.45 292.64 | free 45% swap 0.00M compressed 2015M | in 9 out 0\n"
            "# 12:24:54 xcodebuild's output has not grown for 209 s: stall 1 sampled, iOS.stall-1.txt\n"
            "12:24:54 load 680.29 489.95 364.06 | free 24% swap 556.94M compressed 1798M | in 1 out 3\n"
        )
        self.assertEqual(self.starved(record), [
            "::warning title=Host starved::iOS: the host recorded nothing for 199 s from 12:20:50 (then load 314.14,"
            " free 45% swap 0.00M); a UI query that timed out then is the host's, not the test's"])  # fmt: skip

    def test_a_record_that_kept_up_names_nothing_and_midnight_is_no_gap(self):
        record = "".join(f"{time} load 1.00 1.00 1.00 | free 50% swap 0.00M compressed 1M | in 0\n"
                         for time in ("23:59:41", "23:59:52", "00:00:03", "00:00:14"))  # fmt: skip
        self.assertEqual(self.starved(record), [])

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
