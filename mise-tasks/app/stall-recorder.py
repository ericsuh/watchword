"""Records what the app under UI test, and the Mac, were doing while the tests' output stood still (data, not a task).

Usage: python3 -I -B stall-recorder.py record <xcodebuild output> <iOS.stalls.txt> <simulator> <app:test's process ID>
       python3 -I -B stall-recorder.py show <platform> <iOS.stalls.txt>

The rule, and what was measured, are in docs/04-test-plan.md §5, "Open: a pause with another cause". app:test runs
`record` beside xcodebuild, stops it with SIGTERM, and runs `show`.

A look is one `stat` of the log. A pause is the log not growing, and only its growing ends it. Once one has lasted each
of RECORD_AT a record is taken: one `ps` of every process and, from the second on, `sample` of the app that this `ps`
found. On a busy Mac either can take longer than the pause, so they run beside the looks, one at a time, and a record
that falls due meanwhile waits until the other is done.
"""

import contextlib
import datetime
import functools
import itertools
import os
import signal
import subprocess
import sys
import tempfile
import time

LOOK = 1
RECORD_AT = (25, 60, 240)  # the first under 30: while the app does not answer, XCUITest prints a line every 31 s or so
LONG = 30
MAX_PAUSES = 20
MAX_SAMPLES = 2
PS_LIMIT = 60
SAMPLE_LIMIT = 240
END_LIMIT = 5  # s, for a killed command to be gone; app:test kills a recorder that takes ten to end
PS = ["ps", "-A", "-r", "-ww", "-o", "pid=", "-o", "state=", "-o", "time=", "-o", "pcpu=", "-o", "comm="]
STACK = "  >"
STACK_LINES = 200  # of each stack, in the job log; the file has all of it
MAX_LINE = 900  # room for the last line with MAX_PAUSES times in it


class Pause:
    def __init__(self, began):
        self.began, self.length, self.longest = began, None, None  # once it is over: as seen, and as it may have been
        self.reached = 0  # how many of RECORD_AT its records have answered for
        self.listed = False

    def lasted(self):
        """A range where nobody looked at its end: from the last look that saw it to when the log was last written."""
        unsure = self.longest - self.length > LOOK
        return f"{self.length:.0f}{f' to {self.longest:.0f}' if unsure else ''} s"


class Pauses:
    """What is a pause and when it is recorded, given only what each look saw."""

    def __init__(self, now):
        self.size, self.looked, self.pause = None, now, Pause(now)
        self.listed = self.samples = self.gap = 0  # `gap`: the longest time between two looks

    def look(self, now, size, changed):
        """The pause that is over, if the log has another size. The next began when the log was last written, `changed`,
        however late this look is; but not outside the time since the last look, whatever was done to the clock. The
        one that is over is only known to have lasted until a look saw it: the log may have grown ever since."""
        over = None
        if size != self.size:
            over, self.size, self.pause = self.pause, size, Pause(max(self.looked, min(now, changed)))
            over.longest = self.pause.began - over.began
            over.length = min(over.longest, self.looked + LOOK - over.began)
        self.gap, self.looked = max(self.gap, now - self.looked), now
        return over

    def due(self, now):
        """Whether to take a record now: one, however many are due. Not asked while one is being taken."""
        reached = sum(now - self.pause.began >= seconds for seconds in RECORD_AT)
        if reached == self.pause.reached or (self.listed == MAX_PAUSES and not self.pause.listed):
            return False
        self.pause.reached = reached
        return True


def the_app(processes, simulator):
    """The app's row among those of PS, or None. By its path under this simulator's own directory, never by name alone:
    on a person's Mac their own Watchword may be running, with their passwords in its memory. The ID is compared in
    capitals, in case it is given in small letters."""
    return next((row for row in processes if f"/CoreSimulator/Devices/{simulator}/".upper() in row[-1].upper()
                 and row[-1].endswith("/Watchword.app/Watchword")), None)


def clean(text):
    """One line that the runner takes for no command: `show` puts something before a `::`, and `##[` is one anywhere."""
    return "".join(character if character.isprintable() else " " for character in text).replace("##[", "## [").rstrip()


class Recorder:
    def __init__(self, log, out, simulator, parent, folder, clock=time, start=subprocess.Popen):
        self.log, self.out, self.simulator, self.parent, self.folder = log, out, simulator, parent, folder
        self.clock, self.start = clock, start
        self.began = clock.monotonic()
        self.pauses, self.long, self.looks = Pauses(self.began), [], 0
        # The command under way: its process, output, start, time limit and what takes its answer (None once given up).
        self.running = None
        self.stopping = False

    def stop(self, *_):
        """On SIGTERM: only noted, since an exception here could lose sight of a command that is just being started."""
        self.stopping = True

    def note(self, line):
        self.out.write(clean(line) + "\n")
        self.out.flush()

    def record(self):
        """Looks until the tests are over; then says how the last pause stood, and what all of it came to."""
        problem = ""
        try:
            while not self.stopping and os.getppid() == self.parent:
                now = self.look()
                self.advance()  # after a look, so that an answer about a pause that is over is known to be one
                if self.running is None and self.pauses.due(now):
                    self.run(PS, PS_LIMIT, functools.partial(self.listed, self.pauses.pause, now, self.last_line()))
                self.clock.sleep(LOOK)
            now = self.look()
            self.pauses.pause.length = self.pauses.pause.longest = now - self.pauses.pause.began
            self.end(self.pauses.pause, "The tests ended after")
            self.advance()
        except Exception as error:  # whatever it is, the tests go on, and the run says that it was not watched
            problem = f"the recorder stopped early ({type(error).__name__}: {error}); "
        if self.running:
            self.running[0].kill()
        count, others = self.pauses.listed, [pause for pause in self.long if not pause.listed]
        unlisted = ", ".join(f"{self.at(pause)} for {pause.lasted()}" for pause in others[:MAX_PAUSES])
        self.note(f"{problem}{count or 'no'} pause{'' if count == 1 else 's'} of the app of about {LONG} s or more"
                  f"{', the most a run lists' if count == MAX_PAUSES else ''} ({self.looks} looks at the output in "
                  f"{self.clock.monotonic() - self.began:.0f} s, at most {self.pauses.gap:.0f} s apart"
                  f"{f'; {len(others)} more with no app running, or not recorded: {unlisted}' if others else ''})")
        if self.running:  # last, since a killed command can take minutes to go; it needs nothing more from anybody
            with self.running[1], contextlib.suppress(subprocess.TimeoutExpired):
                self.running[0].wait(END_LIMIT)

    def at(self, pause):
        """When it began, in UTC."""
        began = self.clock.time() - (self.clock.monotonic() - pause.began)
        return f"{datetime.datetime.fromtimestamp(began, datetime.timezone.utc):%H:%M:%S}"

    def look(self):
        """Notes a pause that is over, and returns the time of the look."""
        now, size, changed = self.clock.monotonic(), None, 0
        with contextlib.suppress(OSError):  # not there yet
            status = os.stat(self.log)
            size, changed = status.st_size, now - (self.clock.time() - status.st_mtime)
        self.looks += 1
        over = self.pauses.look(now, size, changed)
        if over:
            self.end(over, "The output went on after")
        return now

    def end(self, pause, how):
        if pause.listed:
            self.note(f"  {how} {pause.lasted()}.")
        if pause.longest >= LONG:
            self.long.append(pause)

    def run(self, command, limit, then):
        """Starts a command. Its output goes to a file without a name: nobody would empty a pipe between looks."""
        output, started = tempfile.TemporaryFile(), self.clock.monotonic()  # starting it can take long too
        try:
            process = self.start(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
        except OSError as error:
            output.close()
            then("", type(error).__name__, 0)
        else:
            self.running = (process, output, started, self.clock.monotonic() + limit, then)

    def advance(self):
        """Hands on what the command under way printed, or why that is no answer, once it has ended or is given up. One
        that is given up stays the one under way until it is gone, which no look waits for."""
        if self.running is None:
            return
        process, output, started, deadline, then = self.running
        now, problem = self.clock.monotonic(), None
        took = now - started
        if process.poll() is None:
            if then and (now >= deadline or self.stopping):
                process.kill()
                self.running = (process, output, started, deadline, None)
                then("", f"had not ended after {took:.0f} s", took)
            return
        self.running = None
        with output:
            output.seek(0)
            text = output.read().decode("utf-8", "replace")
        if process.returncode:
            problem = f"exited {process.returncode}: {text.strip()[:MAX_LINE]}"
        if then:
            then(text, problem, took)

    def listed(self, pause, due, last_line, text, problem, took):
        """What `ps` said of a pause. Without the app it is not the app's: before the first launch, or between two."""
        processes = [row for row in (line.split(None, 4) for line in text.splitlines()) if len(row) == 5]
        app = the_app(processes, self.simulator)
        if app is None and not problem:
            return
        over = pause.length is not None
        if not pause.listed:
            pause.listed = True
            self.pauses.listed += 1
            length = f" for {pause.lasted()}" if over else ""
            self.note(f"The tests' output stopped at {self.at(pause)} UTC{length}, after this line:")
            self.note(f"  {last_line}")
        when = f"  {due - pause.began:.0f} s in: load {os.getloadavg()[0]:.0f}"
        if problem:
            self.note(f"{when}; no stacks, and no list of what ran: `ps` {problem}")
            return
        busiest = ", ".join(f"{row[3]} {os.path.basename(row[4])}" for row in processes[:10])
        self.note(f"{when}; the app in state {app[1]}, {app[2]} of processor time so far; busiest, in % of a "
                  f"processor: {busiest} (`ps` took {took:.0f} s)")
        if pause.reached == 1:
            return
        if over or self.pauses.samples == MAX_SAMPLES:
            self.note(f"  No stacks: {'it was over by then' if over else f'this run has its {MAX_SAMPLES}'}.")
            return
        self.pauses.samples += 1
        report = os.path.join(self.folder, str(self.pauses.samples))
        # 2 s, every 50 ms: at its usual 1 ms `sample` took longer, and its call graph was empty.
        then = functools.partial(self.sampled, pause, self.clock.monotonic() - pause.began, report)
        self.run(["sample", app[0], "2", "50", "-file", report], SAMPLE_LIMIT, then)

    def sampled(self, pause, started, report, _, problem, took):
        """`sample` can take 40 s to reach the app: if the pause is over by now, and not because the
        tests are, the heading says so."""
        lines = []
        with contextlib.suppress(OSError), open(report, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        if problem or not lines:
            self.note(f"  No stacks: `sample` {problem or 'wrote nothing'}")
            return
        taken = next((" ".join(line.split()) for line in lines if line.startswith("Date/Time:")), "no time given")
        over = ""
        if pause is not self.pauses.pause:
            over = f"; the pause was over after {pause.lasted()}, so these may be of the app after it"
        self.note(f"  The app's stacks (`sample`, started {started:.0f} s into the pause, took {took:.0f} s; {taken}"
                  f"{over}):")
        for line in lines:
            self.note(f"{STACK} {line}")

    def last_line(self):
        text = b""
        with contextlib.suppress(OSError), open(self.log, "rb") as handle:
            handle.seek(max(0, os.fstat(handle.fileno()).st_size - 4096))
            text = handle.read()
        return text.decode("utf-8", "replace").rstrip().split("\n")[-1]


def show(name, path):
    """What to print of a recording: one plain line, or a group where there was a pause. Of each stack, the call graph's
    first lines: `sample` puts the main thread first there, after a header and before a list of every library."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines() or ["the stall recorder wrote nothing"]
    if len(lines) == 1:
        return [f"{name}: {lines[0][:MAX_LINE]}"]
    shown = []
    for is_stack, run in itertools.groupby(lines, lambda line: line.startswith(STACK)):
        run = list(run)
        if is_stack:
            graph = run.index(f"{STACK} Call graph:") if f"{STACK} Call graph:" in run else 0
            rest = f"{STACK} … (all {len(run)} lines are in {os.path.basename(path)})"
            run = run[graph:graph + STACK_LINES] + [rest]
        shown += ["| " + line[:MAX_LINE] for line in run]
    return [f"::group::{name}: {lines[-1][:MAX_LINE]}", *shown, "::endgroup::"]


def main():
    action, *arguments = sys.argv[1:]
    if action == "show":
        sys.stdout.reconfigure(encoding="utf-8")
        print("\n".join(show(*arguments)))
        return
    os.setpgrp()  # a process group of its own, so that app:test can end it with whatever it is running
    log, out, simulator, parent = arguments
    with open(out, "w", encoding="utf-8") as handle, tempfile.TemporaryDirectory() as folder:
        recorder = Recorder(log, handle, simulator, int(parent), folder)
        signal.signal(signal.SIGTERM, recorder.stop)
        recorder.record()


if __name__ == "__main__":
    main()
