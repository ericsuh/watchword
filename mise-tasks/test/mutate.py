"""Runs mutants of the package's sources, each in a copy of HEAD outside the checkout (`mise run test:mutate`; not a
task itself: mise runs only executable files).

Usage: python3 -I mutate.py <mutants.json> [--jobs N] [--baseline] [--report-only] [--results FILE] [--seed-build DIR]
                            [--timeout SECONDS] [--reserve-gb GB] [--copy-size-gb GB] [--dry-run]

The mutants file is JSON, one object with one key:

    {"mutants": [{"name": "merge-drops-seen", "file": "Sources/WatchwordSync/ItemMerge.swift",
                  "find": "exact text, matched once", "replace": "its replacement",
                  "filter": "WatchwordSyncTests.ItemMergeTests"}]}

`find` must occur exactly once (overlaps counted) in the file as HEAD has it; anything else is an ERROR for that
mutant, never a guess. `filter` is the `swift test --filter` regex whose tests should kill the mutant.

The rule (CLAUDE.md, "Tests", "Mutation checks"; docs/04-test-plan.md §7): a mutation check never edits the checkout
it is run from. So:

- Copies are `git archive HEAD`, extracted under $TMPDIR/watchword-mutate-<pid>-*/slot-<n>/<checkout's directory
  name> (Swift Build takes the package name from the directory). Each job owns one copy for the whole run, and before
  every mutant its tracked files are compared with HEAD's blobs and restored where they differ, files HEAD lacks are
  removed (outside `.build`), and the comparison is made again: a mutant always starts from HEAD.
- Why one copy per job and not one per mutant: a build is keyed by absolute paths. Measured with Swift 6.4 on Linux
  (Swift Build), a `.build` copied to another path rebuilds every task (about 790 to 1,300 of them, 3 to 7.5 minutes
  on four cores, depending on what else runs), and a copied clang module cache fails the build outright ("was
  compiled with module cache path ..."). So only the dependency sources are seeded from the checkout's `.build`
  (`checkouts`, `repositories`, `workspace-state.json`, `artifacts`: no network, no resolution), each copy builds once
  in full, and later mutants in it build incrementally (4 to 20 seconds for a change that leaves interfaces alone).
  Nothing is hard-linked: the compiler rewrites files in place.
- Builds use `-debug-info-format none --disable-index-store` (1.3 GB a copy on Linux instead of 2.4 GB) and
  `-j <cpus / jobs>`, so concurrent copies do not each claim every core.
- `--jobs` defaults to cpus / 8 (at least 1, at most 4), lowered (with a message) until the free space on the
  temporary directory's file system less `--copy-size-gb` a copy stays above `--reserve-gb`; free space is checked
  again before every build, and a watcher stops the run if it falls below the reserve meanwhile. Every copy pays one
  full build, so more jobs pay off only where the work after it (incremental builds and test runs) is longer than a
  full build. Measured on four cores (Linux, four mutants of WatchwordSync and two filters of about a second each,
  with --baseline, other builds running beside): 240 s with one job (a 205 s full build, then 4 to 8 s a mutant's
  build and 1 s its tests), 407 s with two, whose full builds shared the cores (377 and 382 s; 20.6 CPU minutes
  against 10.3). More jobs help with many mutants whose filters run for minutes (the adversarial target, a
  LongRunning suite), and on machines with more cores than one build keeps busy.
- Results: KILLED (the filter's tests failed or timed out), SURVIVED (they passed), BUILD-FAILED (the compiler
  refused the mutant: not a kill), ERROR (no unique match, a filter that ran no test, a failed baseline, no disk, an
  interruption). `--baseline` first runs each filter unmutated; a mutant whose baseline failed is an ERROR, not a kill.
- The checkout's `git status --porcelain` and the mutated files' SHA-256 are compared before and after (exit 3 if
  they differ). Copies are removed on exit, Ctrl-C, SIGTERM and SIGHUP, with every child process group killed first;
  a SIGKILL or a restart leaves a root behind, which the next run removes once its pid is gone.

Exit status: 0, or 1 if a mutant SURVIVED or none could run (0 for survivors with --report-only), 2 for a bad
request, 3 if the checkout changed, 4 if the run stopped because the disk fell below the reserve (a watcher checks
every two seconds and kills every build), 130 when interrupted.
Standard library only; Python 3.9 (what Xcode's command line tools bring).
"""

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

KILLED, SURVIVED, BUILD_FAILED, ERROR = "KILLED", "SURVIVED", "BUILD-FAILED", "ERROR"
ROOT_PREFIX = "watchword-mutate-"
SEEDED = ("checkouts", "repositories", "workspace-state.json", "artifacts")
BUILD_FLAGS = ["-debug-info-format", "none", "--disable-index-store"]
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
KEYS = {"name", "file", "find", "replace", "filter"}
GIB = 1 << 30
# `swift test` exits 0 when a filter matches nothing, so a pass counts only beside one of these.
TESTS_RAN = re.compile(r"Test run with [1-9][0-9]* tests?|Executed [1-9][0-9]* tests?")


class Refused(Exception):
    """A request this script will not run (exit 2)."""


class Interrupted(Exception):
    pass


def git(source, *arguments, data=False):
    done = subprocess.run(["git", "-C", source, *arguments], capture_output=True, check=False)
    if done.returncode != 0:
        raise Refused(f"git {' '.join(arguments)} failed: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout if data else done.stdout.decode()


def blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def occurrences(text, find):
    """How many places find matches in text, overlapping matches included."""
    count, start = 0, text.find(find)
    while start != -1:
        count += 1
        start = text.find(find, start + 1)
    return count


def load_mutants(path, tree):
    """The mutants, validated as a whole: a file that is wrong anywhere is refused, so a typo is never a mutant."""
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as error:
        raise Refused(f"cannot read {path}: {error}")
    if not isinstance(document, dict) or set(document) != {"mutants"} or not isinstance(document["mutants"], list):
        raise Refused(f'{path}: expected one object with one key, "mutants", a list')
    mutants, names = document["mutants"], set()
    if not mutants or len(mutants) > 500:
        raise Refused(f"{path}: between 1 and 500 mutants, not {len(mutants)}")
    for number, mutant in enumerate(mutants, 1):
        where = f"{path}, mutant {number}"
        if not isinstance(mutant, dict) or set(mutant) != KEYS:
            raise Refused(f"{where}: needs exactly the keys {', '.join(sorted(KEYS))}")
        if not all(isinstance(mutant[key], str) for key in KEYS):
            raise Refused(f"{where}: every value is a string")
        if not NAME.match(mutant["name"]) or mutant["name"] in names:
            raise Refused(f"{where}: name {mutant['name']!r} is not a unique [A-Za-z0-9._-] name of 1 to 80")
        names.add(mutant["name"])
        file = mutant["file"]
        if file != os.path.normpath(file) or file.startswith(("/", "../")) or file not in tree:
            raise Refused(f"{where}: {file!r} is not a file HEAD tracks, written relative to the checkout")
        if tree[file][0] not in ("100644", "100755"):
            raise Refused(f"{where}: {file!r} is not a regular file")
        if not mutant["find"] or mutant["find"] == mutant["replace"]:
            raise Refused(f"{where}: find must be non-empty and differ from replace")
        flt = mutant["filter"]
        if not flt or flt.startswith("-") or len(flt) > 300 or re.search(r"[\x00-\x1f\x7f]", flt):
            raise Refused(f"{where}: filter must be one line of at most 300 characters, not starting with '-'")
    return mutants


def plan_jobs(requested, cpus, free, copy_size, reserve, tasks):
    """(jobs, note): what was asked for (or cpus / 8, from 1 to 4), lowered so every copy fits above the reserve."""
    wanted = requested if requested else max(1, min((cpus or 1) // 8, 4))
    wanted = max(1, min(wanted, tasks))
    fits = int((free - reserve) // copy_size) if free > reserve else 0
    if fits < 1:
        raise Refused(
            f"{free / GIB:.1f} GB free; one copy needs {copy_size / GIB:.1f} GB above the {reserve / GIB:.1f} GB "
            "reserve. Free some space, or lower --reserve-gb or --copy-size-gb if you know better")
    if fits < wanted:
        return fits, (f"{wanted} jobs asked for, {fits} run: {free / GIB:.1f} GB free, {copy_size / GIB:.1f} GB a "
                      f"copy, {reserve / GIB:.1f} GB kept free")
    return wanted, None


def sweep_stale_roots(directory):
    """Removes roots a killed run left (its pid is gone), so a SIGKILL or a restart costs disk only until next time."""
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        match = re.match(re.escape(ROOT_PREFIX) + r"(\d+)-", name)
        path = os.path.join(directory, name)
        if not match or not os.path.isdir(path) or os.path.islink(path):
            continue
        pid = int(match.group(1))
        try:
            os.kill(pid, 0)
            continue  # still running (or not ours to judge)
        except ProcessLookupError:
            pass
        except PermissionError:
            continue
        print(f"Removing {path}, left by run {pid}, which is gone")
        remove_root(path)


def source_state(source, files):
    status = git(source, "status", "--porcelain=v1", "--untracked-files=all", data=True)
    hashes = {}
    for file in files:
        try:
            with open(os.path.join(source, file), "rb") as handle:
                hashes[file] = hashlib.sha256(handle.read()).hexdigest()
        except OSError:
            hashes[file] = None
    return status, hashes


class Runner:
    def __init__(self, options, source, head, tree, mutants):
        self.options, self.source, self.head, self.tree, self.mutants = options, source, head, tree, mutants
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.children = set()
        self.root = None
        self.slots = {}
        self.free_slots = queue.Queue()
        for number in range(1, options.jobs + 1):
            self.free_slots.put(number)
        self.baseline = {}
        self.blobs = {}
        self.disk_stop = None

    # Processes. Each child leads its own process group, so an interruption reaches the compiler and test processes
    # a `swift` starts, not only `swift` itself.

    def run(self, command, cwd, log, timeout=None):
        """(exit status or None on timeout, seconds). Appends the output to log."""
        if self.stopping.is_set():
            raise Interrupted()
        started = time.monotonic()
        with open(log, "ab") as output:
            output.write(("$ " + " ".join(command) + "\n").encode())
            output.flush()
            process = subprocess.Popen(command, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                                       stdin=subprocess.DEVNULL, start_new_session=True)
            with self.lock:
                self.children.add(process)
            if self.stopping.is_set():  # an interruption between the check above and the start
                self.kill(process)
            try:
                status = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.kill(process)
                process.wait()
                status = None
            finally:
                with self.lock:
                    self.children.discard(process)
        if self.stopping.is_set():
            raise Interrupted()
        return status, time.monotonic() - started

    @staticmethod
    def kill(process):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def kill_children(self):
        with self.lock:
            children = list(self.children)
        for process in children:
            self.kill(process)

    # Copies.

    def blob(self, oid):
        if oid not in self.blobs:
            self.blobs[oid] = git(self.source, "cat-file", "blob", oid, data=True)
        return self.blobs[oid]

    def make_slot(self, number, log):
        checkout = os.path.join(self.root, f"slot-{number}", os.path.basename(self.source.rstrip("/")))
        os.makedirs(checkout)
        archive = subprocess.Popen(["git", "-C", self.source, "archive", "--format=tar", self.head],
                                   stdout=subprocess.PIPE, start_new_session=True)
        extracted = subprocess.run(["tar", "-x", "-f", "-", "-C", checkout], stdin=archive.stdout,
                                   capture_output=True, check=False)
        archive.stdout.close()
        if archive.wait() != 0 or extracted.returncode != 0:
            raise RuntimeError(f"could not extract HEAD into {checkout}: {extracted.stderr.decode(errors='replace')}")
        seed = self.options.seed_build or os.path.join(self.source, ".build")
        build = os.path.join(checkout, ".build")
        os.makedirs(build)
        seeded = []
        for name in SEEDED:
            origin = os.path.join(seed, name)
            if os.path.islink(origin) or not os.path.exists(origin):
                continue
            if os.path.isdir(origin):
                shutil.copytree(origin, os.path.join(build, name), symlinks=True)
            else:
                shutil.copy2(origin, os.path.join(build, name))
            seeded.append(name)
        with open(log, "a", encoding="utf-8") as output:
            output.write(f"copy of {self.head} at {checkout}; seeded from {seed}: {', '.join(seeded) or 'nothing'}\n")
        return checkout

    def differences(self, checkout):
        """Paths whose content or mode differs from HEAD's, and files HEAD lacks (outside .build)."""
        changed, extra = [], []
        for path, (mode, oid) in self.tree.items():
            target = os.path.join(checkout, path)
            try:
                if mode == "120000":
                    same = os.path.islink(target) and blob_id(os.readlink(target).encode()) == oid
                else:
                    with open(target, "rb") as handle:
                        same = not os.path.islink(target) and blob_id(handle.read()) == oid
                    same = same and bool(os.stat(target).st_mode & 0o100) == (mode == "100755")
            except OSError:
                same = False
            if not same:
                changed.append(path)
        for directory, subdirectories, files in os.walk(checkout):
            relative = os.path.relpath(directory, checkout)
            if relative == ".":
                subdirectories[:] = [name for name in subdirectories if name != ".build"]
            for name in files + [d for d in subdirectories if os.path.islink(os.path.join(directory, d))]:
                path = os.path.normpath(os.path.join(relative, name))
                if path not in self.tree:
                    extra.append(path)
        return changed, extra

    def reset(self, checkout):
        """Brings the copy's sources back to HEAD, then checks that it is there."""
        changed, extra = self.differences(checkout)
        for path in extra:
            os.remove(os.path.join(checkout, path))
        for path in changed:
            mode, oid = self.tree[path]
            target = os.path.join(checkout, path)
            if os.path.lexists(target):
                if os.path.isdir(target) and not os.path.islink(target):
                    shutil.rmtree(target)
                else:
                    os.remove(target)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if mode == "120000":
                os.symlink(self.blob(oid).decode(), target)
            else:
                with open(target, "wb") as handle:
                    handle.write(self.blob(oid))
                os.chmod(target, 0o755 if mode == "100755" else 0o644)
        changed, extra = self.differences(checkout)
        if changed or extra:
            raise RuntimeError(f"the copy at {checkout} could not be brought back to HEAD: {changed + extra}")

    # Work.

    def check_disk(self):
        free = shutil.disk_usage(self.root).free
        if free < self.options.reserve:
            raise RuntimeError(f"{free / GIB:.1f} GB free, below the {self.options.reserve / GIB:.1f} GB reserve")

    def watch_disk(self, finished):
        """Stops the run (every child killed) the moment free space falls below the reserve: other builds share the
        disk, so the check before each build is not enough."""
        while not finished.wait(2):
            free = shutil.disk_usage(self.root).free
            if free < self.options.reserve:
                self.disk_stop = (f"stopped: {free / GIB:.1f} GB free, below the "
                                  f"{self.options.reserve / GIB:.1f} GB reserve")
                self.stopping.set()
                self.kill_children()
                return

    def build_and_test(self, checkout, filter, log):
        """(status, detail, build seconds, test seconds) for the copy as it stands."""
        cpus = max(1, (os.cpu_count() or 2) // self.options.jobs)
        status, build_seconds = self.run(["swift", "build", "--build-tests", "-j", str(cpus), *BUILD_FLAGS],
                                         checkout, log)
        if status != 0:
            return BUILD_FAILED, f"swift build exited {status}", build_seconds, 0.0
        before = os.path.getsize(log)
        status, test_seconds = self.run(["swift", "test", "--skip-build", *BUILD_FLAGS, "--filter", filter],
                                        checkout, log, timeout=self.options.timeout)
        if status is None:
            return KILLED, f"timed out after {self.options.timeout} s", build_seconds, test_seconds
        if status != 0:
            return KILLED, f"swift test exited {status}", build_seconds, test_seconds
        with open(log, "rb") as handle:
            handle.seek(before)
            output = handle.read().decode(errors="replace")
        if not TESTS_RAN.search(output):
            return ERROR, "the filter ran no test", build_seconds, test_seconds
        return SURVIVED, "the filter's tests passed", build_seconds, test_seconds

    @contextlib.contextmanager
    def slot(self, log):
        """A copy this thread has to itself until the block ends: made on first use, then reused, so it builds
        incrementally (see the module's comment for why not a new copy each time)."""
        number = self.free_slots.get()
        try:
            if number not in self.slots:
                self.slots[number] = self.make_slot(number, log)
            yield number, self.slots[number]
        finally:
            self.free_slots.put(number)

    def logfile(self, kind, name):
        directory = os.path.join(self.root, "logs")
        os.makedirs(directory, exist_ok=True)
        return os.path.join(directory, f"{kind}-{name}.log")

    def run_baseline(self, filter, number):
        log = self.logfile("baseline", str(number))
        result = {"filter": filter, "log": os.path.basename(log), "passed": False}
        try:
            self.check_disk()
            with self.slot(log) as (slot, checkout):
                self.reset(checkout)
                status, detail, build, test = self.build_and_test(checkout, filter, log)
            result.update(passed=status == SURVIVED, detail="passed" if status == SURVIVED else detail,
                          build_seconds=round(build, 1), test_seconds=round(test, 1), slot=slot)
        except Interrupted:
            result["detail"] = self.disk_stop or "interrupted"
        except Exception as error:  # noqa: BLE001 - reported, never swallowed
            result["detail"] = f"{type(error).__name__}: {error}"
        self.baseline[filter] = result
        return result

    def run_mutant(self, mutant, original):
        log = self.logfile("mutant", mutant["name"])
        result = {key: mutant[key] for key in ("name", "file", "filter")}
        result["log"] = os.path.basename(log)
        if self.options.baseline and not self.baseline.get(mutant["filter"], {}).get("passed"):
            result.update(status=ERROR, detail="the filter's baseline did not pass unmutated")
            return result
        try:
            self.check_disk()
            with self.slot(log) as (slot, checkout):
                result["slot"] = slot
                self.reset(checkout)
                mutated = original.replace(mutant["find"].encode(), mutant["replace"].encode(), 1)
                with open(os.path.join(checkout, mutant["file"]), "wb") as handle:
                    handle.write(mutated)
                status, detail, build, test = self.build_and_test(checkout, mutant["filter"], log)
            result.update(status=status, detail=detail, build_seconds=round(build, 1), test_seconds=round(test, 1))
        except Interrupted:
            result.update(status=ERROR, detail=self.disk_stop or "interrupted")
        except Exception as error:  # noqa: BLE001 - reported, never swallowed
            result.update(status=ERROR, detail=f"{type(error).__name__}: {error}")
        return result

    def pool(self, work):
        """Runs work (callables) on self.options.jobs threads, each holding one copy at a time; returns their results
        in order. An interruption kills every child process before waiting for the threads, which then stop."""
        results = [None] * len(work)
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=self.options.jobs)
        try:
            futures = {executor.submit(item): index for index, item in enumerate(work)}
            pending = set(futures)
            while pending:
                # Short waits, so the main thread is free to take a signal.
                done, pending = concurrent.futures.wait(pending, timeout=0.5)
                for future in done:
                    results[futures[future]] = future.result()
        except BaseException:
            self.stopping.set()
            self.kill_children()
            executor.shutdown(wait=True, cancel_futures=True)
            raise
        executor.shutdown(wait=True)
        return results


def table(rows, headings):
    widths = [max(len(str(row[i])) for row in rows + [headings]) for i in range(len(headings))]
    lines = ["  ".join(str(cell).ljust(width) for cell, width in zip(headings, widths)).rstrip()]
    lines.append("  ".join("-" * width for width in widths))
    lines += ["  ".join(str(cell).ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]
    return "\n".join(lines)


def parse(arguments):
    parser = argparse.ArgumentParser(prog="mise run test:mutate", description=__doc__.split("\n\n")[0])
    parser.add_argument("mutants")
    parser.add_argument("--jobs", type=int, default=0)
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--results", default="mutation-results.json")
    parser.add_argument("--seed-build", default="")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--reserve-gb", type=float, default=3.0)
    parser.add_argument("--copy-size-gb", type=float, default=2.0)
    parser.add_argument("--dry-run", action="store_true")
    options = parser.parse_args(arguments)
    if options.jobs < 0 or options.timeout < 1 or options.reserve_gb < 0 or options.copy_size_gb <= 0:
        parser.error("--jobs, --timeout, --reserve-gb and --copy-size-gb must be positive")
    options.reserve = int(options.reserve_gb * GIB)
    options.copy_size = int(options.copy_size_gb * GIB)
    return options


def remove_root(root):
    """Removes a run's copies, and the lock files SwiftPM leaves beside them in the temporary directory, named after
    the path (`_tmp_watchword-mutate-…_slot-1_…_.build.lock`)."""
    shutil.rmtree(root, ignore_errors=True)
    directory, name = os.path.split(root)
    try:
        leftovers = [entry for entry in os.listdir(directory) if name in entry and entry != name]
    except OSError:
        return
    for entry in leftovers:
        path = os.path.join(directory, entry)
        if os.path.isfile(path) or os.path.islink(path):
            try:
                os.remove(path)
            except OSError:
                pass


def main(arguments):
    sys.stdout.reconfigure(line_buffering=True)  # progress, not a block at the end, when piped
    options = parse(arguments)
    try:
        source = git(os.getcwd(), "rev-parse", "--show-toplevel").strip()
        head = git(source, "rev-parse", "HEAD").strip()
        tree = {}
        for entry in git(source, "ls-tree", "-r", "-z", head, data=True).split(b"\0"):
            if entry:
                meta, path = entry.split(b"\t", 1)
                mode, kind, oid = meta.decode().split()
                if kind == "blob":
                    tree[path.decode()] = (mode, oid)
        mutants = load_mutants(options.mutants, tree)
    except Refused as error:
        print(f"::error::{error}")
        return 2

    files = sorted({mutant["file"] for mutant in mutants})
    originals = {file: git(source, "cat-file", "blob", tree[file][1], data=True) for file in files}
    results, runnable = {}, []
    for mutant in mutants:
        count = occurrences(originals[mutant["file"]], mutant["find"].encode())
        if count != 1:
            results[mutant["name"]] = {key: mutant[key] for key in ("name", "file", "filter")}
            results[mutant["name"]].update(status=ERROR, detail=f"find matches {count} times in HEAD's file, not once")
        else:
            runnable.append(mutant)
    if git(source, "status", "--porcelain", "--untracked-files=no").strip():
        print(f"warning: {source} has uncommitted changes; the copies are of HEAD ({head[:12]}) and do not have them")

    if options.dry_run:
        rows = [(m["name"], results.get(m["name"], {}).get("status", "READY"),
                 results.get(m["name"], {}).get("detail", "find matches once")) for m in mutants]
        print(table(rows, ("mutant", "status", "detail")))
        return 1 if results else 0

    filters = sorted({m["filter"] for m in runnable}) if options.baseline else []
    if not runnable:
        print(table([(r["name"], r["status"], r["detail"]) for r in results.values()], ("mutant", "status", "detail")))
        print("::error::no mutant can run")
        return 1
    temporary = tempfile.gettempdir()
    sweep_stale_roots(temporary)
    try:
        jobs, note = plan_jobs(options.jobs, os.cpu_count(), shutil.disk_usage(temporary).free, options.copy_size,
                               options.reserve, max(1, len(runnable), len(filters)))
    except Refused as error:
        print(f"::error::{error}")
        return 2
    if note:
        print(note)
    options.jobs = jobs
    before = source_state(source, files)
    runner = Runner(options, source, head, tree, mutants)

    def stop(number, frame):
        runner.stopping.set()
        raise KeyboardInterrupt(f"signal {number}")

    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, stop)
    interrupted = False
    started = time.monotonic()
    runner.root = tempfile.mkdtemp(prefix=f"{ROOT_PREFIX}{os.getpid()}-", dir=temporary)
    print(f"{len(runnable)} mutants of {head[:12]}, {jobs} at a time, in copies under {runner.root}")
    finished = threading.Event()
    watchdog = threading.Thread(target=runner.watch_disk, args=(finished,), daemon=True)
    watchdog.start()
    try:
        if filters:
            for result in runner.pool([lambda f=f, n=n: runner.run_baseline(f, n) for n, f in enumerate(filters, 1)]):
                print(f"baseline {result['filter']}: {result['detail']}")
        for result in runner.pool([lambda m=m: runner.run_mutant(m, originals[m["file"]]) for m in runnable]):
            results[result["name"]] = result
            print(f"{result['name']}: {result['status']} ({result['detail']})")
    except KeyboardInterrupt:
        interrupted = True
        runner.stopping.set()
        print("Interrupted: stopping every build and test, then removing the copies")
    finally:
        finished.set()
        runner.stopping.set()
        runner.kill_children()
        for name in (m["name"] for m in mutants):
            results.setdefault(name, {"name": name, "status": ERROR, "detail": "interrupted before it ran"})
        after = source_state(source, files)
        unchanged = after == before
        report = {
            "head": head,
            "jobs": jobs,
            "seconds": round(time.monotonic() - started, 1),
            "source_unchanged": unchanged,
            "interrupted": interrupted,
            "baseline": [runner.baseline[f] for f in filters if f in runner.baseline],
            "mutants": [results[m["name"]] for m in mutants],
        }
        results_path = os.path.abspath(options.results)
        logs = os.path.splitext(results_path)[0] + ".logs"
        if os.path.isdir(os.path.join(runner.root, "logs")):
            shutil.rmtree(logs, ignore_errors=True)
            shutil.copytree(os.path.join(runner.root, "logs"), logs)
        with open(results_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
        remove_root(runner.root)
        if os.path.exists(runner.root):
            print(f"::error::could not remove {runner.root}")

    rows = [(r["name"], r["status"], r.get("build_seconds", ""), r.get("test_seconds", ""), r["detail"])
            for r in report["mutants"]]
    print()
    print(table(rows, ("mutant", "status", "build s", "test s", "detail")))
    print(f"\n{report['seconds']} s with {jobs} jobs. Results: {results_path}; logs: {logs}")
    if not unchanged:
        print(f"::error::{source} changed during the run (git status or a mutated file's hash): this script never "
              "writes there, so look at what else did")
        return 3
    if interrupted:
        return 130
    if runner.disk_stop:
        print(f"::error::{runner.disk_stop}")
        return 4
    survived = [r["name"] for r in report["mutants"] if r["status"] == SURVIVED]
    if survived and not options.report_only:
        print(f"::error::{len(survived)} mutants survived: {', '.join(survived)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
