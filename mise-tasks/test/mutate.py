"""Runs mutants of the package's sources, each in a warm copy of HEAD outside the checkout (`mise run test:mutate`; not
a task itself: mise runs only executable files).

Usage: python3 -I mutate.py <mutants.json> [--jobs N] [--baseline] [--report-only] [--results FILE] [--seed-build DIR]
                            [--slots-dir DIR] [--clean-slots] [--timeout SECONDS] [--reserve-gb GB]
                            [--copy-size-gb GB] [--dry-run]
       python3 -I mutate.py --clean-slots [--slots-dir DIR]

The mutants file is JSON, one object with one key:

    {"mutants": [{"name": "merge-drops-seen", "file": "Sources/WatchwordSync/ItemMerge.swift",
                  "find": "exact text, matched once", "replace": "its replacement",
                  "filter": "WatchwordSyncTests.ItemMergeTests"}]}

`find` must occur exactly once (overlaps counted) in the file as HEAD has it; anything else is an ERROR for that
mutant, never a guess. `filter` is the `swift test --filter` regex whose tests should kill the mutant.

The rule (CLAUDE.md, "Tests", "Mutation checks"; docs/04-test-plan.md §7): a mutation check never edits the checkout
it is run from, and every mutant starts from HEAD. So:

- Mutants run in slots: copies of HEAD (`git archive`) under --slots-dir, by default
  $TMPDIR/watchword-mutate-slots/<checkout's directory name>-<hash of its path>/slot-<n>/<checkout's directory name>
  (Swift Build takes the package name from the directory). A slot is kept after the run, warm, with its own `.build`
  at a path that never changes, and is used again by later runs of the same checkout: `--clean-slots` removes them.
- Why warm slots: a build is keyed by absolute paths. Measured with Swift 6.4 on Linux (Swift Build), a `.build`
  copied to another path rebuilds every task (about 790 to 1,300 of them, 3 to 7.5 minutes on four cores), and a
  copied clang module cache fails the build outright ("was compiled with module cache path ..."). So a new slot is
  seeded with the dependency sources only (`checkouts`, `repositories`, `workspace-state.json`, `artifacts` from the
  checkout's `.build`: no network, no resolution) and pays one full build; after that, a mutant costs the incremental
  build of its module and the modules that depend on it, and its test run. Nothing is hard-linked: the compiler
  rewrites files in place.
- Before each mutant (and before a slot's first build in a run, its warm-up, a build of HEAD) the slot's tracked
  files are compared with HEAD's blobs and restored where they differ, files HEAD lacks are removed (outside
  `.build`), and the comparison is made again. A slot is put back to HEAD's sources after each mutant and after an
  interruption, so a slot at rest holds HEAD; one a SIGKILL left holding a mutant is put back before it is used. A
  warm-up that fails (a build a kill left half written) is made again once from an empty `.build` (the seeded
  dependencies kept) before the slot is given up: a slot's own trouble is an ERROR, never a mutant's BUILD-FAILED.
- Each slot has a lock (`slot-<n>.lock`, `flock`), held for the whole run and released by the system if the run is
  killed, so two runs never share a slot: a run takes the free warm slots first, then makes new ones.
- Builds use `-debug-info-format none` (and `--disable-index-store` on macOS only: on Linux SwiftPM discovers the XCTest
  tests through the index store, `build_flags`) and `-j <cpus / jobs>`, so concurrent slots do not each claim every
  core.
- `--jobs` defaults to cpus / 2 (at least 1, at most 4) and never exceeds the work; new slots are made only while the
  free space on their disk less `--copy-size-gb` a slot stays above `--reserve-gb` (warm slots are already counted in
  the free space), free space is checked again before every build, and a watcher stops the run if it falls below the
  reserve meanwhile. The test phase is not split across slots: Swift Testing already runs one filter's tests in
  parallel in one process, and a shard in another slot would first pay that slot's build of the mutant.
- Measured on four cores (Linux, Swift 6.4, other agents' builds running beside, load 2 to 10), nine WatchwordSync
  mutants (seven that build and test, one `find` that is not unique, one whose filter ran no test, caught by its
  baseline) with --baseline, filters of 1.5 to 2 s:
  new slots: 362 s with one job (a 263 s full build first); 378 s with two where one slot was warm and the other new
  (its full build 324 s); before slots were kept, two new copies took 407 s against 240 s for one;
  warm slots: 122 s and 119 s with one job, 71 s and 87 s with two (1.4 to 1.7 times as fast). A warm mutant costs
  6 to 20 s of incremental build (WatchwordSync and what depends on it) and 1.5 to 2 s of tests, and one job keeps
  under one core busy (98 s of CPU in 122 s), so a second job runs beside it nearly free; the gain is capped by the
  shared cores and by the warm-up (9 to 17 s a slot, a build of HEAD after the last run's last mutant). So the
  default is cpus / 2: two jobs on four cores, whose first run pays two full builds at once.
- Results: KILLED (the filter's tests failed or timed out), SURVIVED (they passed), BUILD-FAILED (the compiler
  refused the mutant: not a kill), ERROR (no unique match, a filter that ran no test, a failed baseline, a slot that
  would not build HEAD, no disk, an interruption). `--baseline` first runs each filter unmutated; a mutant whose
  baseline failed is an ERROR, not a kill.
- The checkout's `git status --porcelain` and the mutated files' SHA-256 are compared before and after (exit 3 if
  they differ). On exit, Ctrl-C, SIGTERM and SIGHUP every child process group is killed, the slots are put back to
  HEAD's sources and their locks released; after a stop for disk space the slots the run made are removed.

Exit status: 0, or 1 if a mutant SURVIVED or none could run (0 for survivors with --report-only), 2 for a bad
request, 3 if the checkout changed, 4 if the run stopped because the disk fell below the reserve (a watcher checks
every two seconds and kills every build), 130 when interrupted.
Standard library only; Python 3.9 (what Xcode's command line tools bring).
"""

import argparse
import concurrent.futures
import contextlib
import fcntl
import hashlib
import json
import os
import platform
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
SLOTS_PARENT = "watchword-mutate-slots"
SLOT = re.compile(r"^slot-([1-9][0-9]{0,2})$")
READY = "ready"  # written into a slot once its copy and its seed are complete
SEED_STATE = "seed-workspace-state.json"  # the seed's workspace-state.json when the slot was seeded
SEEDED = ("checkouts", "repositories", "workspace-state.json", "artifacts")
BUILT_WITH = "built-with.json"  # the build flags of the slot's last warm-up


def build_flags(system):
    """No debug information anywhere; no index store on Darwin only. On Linux, SwiftPM finds the XCTest tests through
    the index store: without it it prints "Skipping XCTest discovery" and runs none, so a filter of XCTest tests only
    ran nothing (an ERROR) and a mutant that only an XCTest test kills survived a filter that also ran Swift Testing."""
    return ["-debug-info-format", "none", *(["--disable-index-store"] if system == "Darwin" else [])]


BUILD_FLAGS = build_flags(platform.system())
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


def default_jobs(cpus):
    """cpus / 2, from 1 to 4: what the warm-slot measurement supports (see the module's comment)."""
    return max(1, min((cpus or 1) // 2, 4))


def plan_jobs(requested, cpus, free, copy_size, reserve, tasks, warm=0):
    """(jobs, note): what was asked for (or the default), never more than the work, using the warm slots there are
    and making new ones only while each fits above the reserve."""
    wanted = requested if requested else default_jobs(cpus)
    wanted = max(1, min(wanted, tasks))
    reused = min(warm, wanted)
    fits = int((free - reserve) // copy_size) if free > reserve else 0
    jobs = reused + min(wanted - reused, fits)
    if jobs < 1:
        raise Refused(
            f"{free / GIB:.1f} GB free; a new slot needs {copy_size / GIB:.1f} GB above the {reserve / GIB:.1f} GB "
            "reserve, and no warm slot is free. Free some space (`mise run test:mutate --clean-slots` removes old "
            "slots), or lower --reserve-gb or --copy-size-gb if you know better")
    if jobs < wanted:
        return jobs, (f"{wanted} jobs asked for, {jobs} run: {reused} warm slots free, {free / GIB:.1f} GB free, "
                      f"{copy_size / GIB:.1f} GB a new slot, {reserve / GIB:.1f} GB kept free")
    return jobs, None


def default_slots_dir(source):
    name = os.path.basename(source.rstrip("/"))
    digest = hashlib.sha256(os.path.realpath(source).encode()).hexdigest()[:12]
    return os.path.join(tempfile.gettempdir(), SLOTS_PARENT, f"{name}-{digest}")


def disk_used(path):
    """Kilobytes under path (`du -sk`, which Linux and macOS share), or None."""
    done = subprocess.run(["du", "-sk", path], capture_output=True, check=False)
    try:
        return int(done.stdout.split()[0]) if done.returncode == 0 else None
    except (IndexError, ValueError):
        return None


def describe_size(kilobytes):
    return "an unknown amount" if kilobytes is None else f"{kilobytes / (1 << 20):.1f} GB"


def try_lock(path):
    """An open descriptor holding an exclusive flock on path, or None if another process holds it."""
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        return None
    return descriptor


def slot_numbers(directory):
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return sorted(int(SLOT.match(name).group(1)) for name in names
                  if SLOT.match(name) and os.path.isdir(os.path.join(directory, name)))


def remove_lock_leftovers(path):
    """The lock files SwiftPM leaves in the temporary directory, named after a package's path with `/` as `_`
    (`_tmp_watchword-mutate-slots_…_slot-1_watchword_.build.lock`)."""
    directory = tempfile.gettempdir()
    prefixes = {form.replace("/", "_") + "_" for form in (path, os.path.realpath(path))}
    try:
        entries = os.listdir(directory)
    except OSError:
        return
    for entry in entries:
        candidate = os.path.join(directory, entry)
        if any(entry.startswith(prefix) for prefix in prefixes) and os.path.isfile(candidate):
            try:
                os.remove(candidate)
            except OSError:
                pass


def clean_slots(directory):
    """Removes every slot under directory that no run holds; returns (removed, kept) slot numbers."""
    removed, kept = [], []
    try:
        names = os.listdir(directory)
    except OSError:
        return removed, kept
    numbers = set()
    for name in names:
        match = SLOT.match(name[:-5] if name.endswith(".lock") else name)
        if match:
            numbers.add(int(match.group(1)))
    for number in sorted(numbers):
        lock = os.path.join(directory, f"slot-{number}.lock")
        descriptor = try_lock(lock)
        if descriptor is None:
            kept.append(number)
            continue
        try:
            slot = os.path.join(directory, f"slot-{number}")
            if os.path.isdir(slot):
                for checkout in os.listdir(slot):
                    remove_lock_leftovers(os.path.join(slot, checkout))
                shutil.rmtree(slot, ignore_errors=True)
                removed.append(number)
            os.remove(lock)
        finally:
            os.close(descriptor)
    for path in (directory, os.path.dirname(directory)):
        with contextlib.suppress(OSError):
            os.rmdir(path)  # only if empty
    return removed, kept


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


class Slot:
    def __init__(self, number, directory, name, descriptor):
        self.number, self.descriptor = number, descriptor
        self.home = os.path.join(directory, f"slot-{number}")
        self.checkout = os.path.join(self.home, name)
        self.created = not os.path.exists(os.path.join(self.home, READY))
        self.warm_seconds = None  # set by this run's warm-up
        self.broken = None  # why this run gave the slot up


class Runner:
    def __init__(self, options, source, head, tree, logs):
        self.options, self.source, self.head, self.tree, self.logs = options, source, head, tree, logs
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.children = set()
        self.slots = []
        self.free_slots = queue.Queue()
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

    # Slots.

    def take_slots(self, directory, count, new):
        """Locks up to count more slots: warm ones (complete, and free) if new is False, otherwise ones to make (a
        number nobody uses, or a slot a killed run left half made)."""
        os.makedirs(directory, exist_ok=True)
        name = os.path.basename(self.source.rstrip("/"))
        held = {slot.number for slot in self.slots}
        existing = slot_numbers(directory)
        taken = 0
        for number in existing + [n for n in range(1, 1000) if n not in existing]:
            if taken == count:
                break
            if number in held:
                continue
            complete = os.path.exists(os.path.join(directory, f"slot-{number}", READY))
            if complete == new:
                continue
            descriptor = try_lock(os.path.join(directory, f"slot-{number}.lock"))
            if descriptor is None:
                continue
            self.slots.append(Slot(number, directory, name, descriptor))
            taken += 1

    def release_slots(self):
        """Puts every slot back to HEAD's sources and drops its lock. Best effort: the next run checks again. After a
        stop for disk space, the slots this run made are removed instead: they are what it added to the disk."""
        for slot in self.slots:
            if self.disk_stop and slot.created:
                for checkout in (os.listdir(slot.home) if os.path.isdir(slot.home) else []):
                    remove_lock_leftovers(os.path.join(slot.home, checkout))
                shutil.rmtree(slot.home, ignore_errors=True)
                with contextlib.suppress(OSError):
                    os.remove(os.path.join(os.path.dirname(slot.home), f"slot-{slot.number}.lock"))
            elif os.path.exists(os.path.join(slot.home, READY)):
                with contextlib.suppress(Exception):
                    self.reset(slot.checkout)
            os.close(slot.descriptor)

    def blob(self, oid):
        if oid not in self.blobs:
            self.blobs[oid] = git(self.source, "cat-file", "blob", oid, data=True)
        return self.blobs[oid]

    def seed(self, slot, log):
        """Copies the dependency sources into the slot's .build, replacing an older seed."""
        origin_build = self.options.seed_build or os.path.join(self.source, ".build")
        build = os.path.join(slot.checkout, ".build")
        os.makedirs(build, exist_ok=True)
        seeded = []
        for name in SEEDED:
            origin, target = os.path.join(origin_build, name), os.path.join(build, name)
            if os.path.isdir(target) and not os.path.islink(target):
                shutil.rmtree(target)
            elif os.path.lexists(target):
                os.remove(target)
            if os.path.islink(origin) or not os.path.exists(origin):
                continue
            if os.path.isdir(origin):
                shutil.copytree(origin, target, symlinks=True)
            else:
                shutil.copy2(origin, target)
            seeded.append(name)
        state = os.path.join(origin_build, "workspace-state.json")
        if os.path.isfile(state):
            shutil.copy2(state, os.path.join(slot.home, SEED_STATE))
        with open(log, "a", encoding="utf-8") as output:
            output.write(f"slot {slot.number} at {slot.checkout}: seeded from {origin_build}: "
                         f"{', '.join(seeded) or 'nothing'}\n")

    def seed_changed(self, slot):
        origin = os.path.join(self.options.seed_build or os.path.join(self.source, ".build"), "workspace-state.json")
        saved = os.path.join(slot.home, SEED_STATE)
        try:
            with open(origin, "rb") as now:
                current = now.read()
        except OSError:
            return False  # nothing to seed from: keep what the slot has
        try:
            with open(saved, "rb") as then:
                return then.read() != current
        except OSError:
            return True

    def prepare(self, slot, log):
        """Makes the slot if it is new or was left half made, reseeds it if the dependencies changed."""
        if not os.path.exists(os.path.join(slot.home, READY)):
            shutil.rmtree(slot.home, ignore_errors=True)
            os.makedirs(slot.checkout)
            archive = subprocess.Popen(["git", "-C", self.source, "archive", "--format=tar", self.head],
                                       stdout=subprocess.PIPE, start_new_session=True)
            extracted = subprocess.run(["tar", "-x", "-f", "-", "-C", slot.checkout], stdin=archive.stdout,
                                       capture_output=True, check=False)
            archive.stdout.close()
            if archive.wait() != 0 or extracted.returncode != 0:
                raise RuntimeError(f"could not extract HEAD into {slot.checkout}: "
                                   f"{extracted.stderr.decode(errors='replace')}")
            self.seed(slot, log)
            open(os.path.join(slot.home, READY), "w").close()
        elif self.seed_changed(slot):
            self.seed(slot, log)

    def warm_up(self, slot, log):
        """This run's first build in the slot, of HEAD. One that fails is made again from an empty .build (the seed
        kept); if that fails too the slot cannot be used, and that is the slot's ERROR, not a mutant's verdict."""
        self.prepare(slot, log)
        self.reset(slot.checkout)
        built_with = os.path.join(slot.home, BUILT_WITH)
        try:
            with open(built_with, encoding="utf-8") as handle:
                flags = json.load(handle)
        except (OSError, ValueError):
            flags = None
        if flags != BUILD_FLAGS:
            # A build system that is given new flags does not regenerate what it derived under the old ones: a slot
            # built without the index store kept its test runners without XCTest discovery after the flag was dropped.
            with open(log, "a", encoding="utf-8") as output:
                output.write(f"slot {slot.number}: built with {flags}, not {BUILD_FLAGS}: emptying its .build\n")
            self.empty_build(slot)
        status, seconds = self.build(slot.checkout, log)
        if status != 0:
            with open(log, "a", encoding="utf-8") as output:
                output.write(f"slot {slot.number}: HEAD did not build; building again from an empty .build\n")
            self.empty_build(slot)
            status, again = self.build(slot.checkout, log)
            seconds += again
            if status != 0:
                raise RuntimeError(f"HEAD does not build in slot {slot.number} ({slot.checkout})")
        with open(built_with, "w", encoding="utf-8") as handle:
            json.dump(BUILD_FLAGS, handle)
        slot.warm_seconds = round(seconds, 1)

    @staticmethod
    def empty_build(slot):
        """Removes everything from the slot's .build but the seeded dependencies."""
        build = os.path.join(slot.checkout, ".build")
        for name in os.listdir(build) if os.path.isdir(build) else ():
            if name not in SEEDED:
                path = os.path.join(build, name)
                if os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path)
                else:
                    os.remove(path)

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
        """Brings the slot's sources back to HEAD, then checks that it is there."""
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
            raise RuntimeError(f"the slot at {checkout} could not be brought back to HEAD: {changed + extra}")

    @contextlib.contextmanager
    def slot(self, log):
        """A slot this thread has to itself until the block ends, warmed up on its first use in the run and put back
        to HEAD's sources afterwards."""
        slot = self.free_slots.get()
        try:
            if slot.broken:
                raise RuntimeError(slot.broken)
            if slot.warm_seconds is None:
                try:
                    self.warm_up(slot, log)
                except Interrupted:
                    raise
                except Exception as error:  # noqa: BLE001 - the slot's, reported by every mutant that drew it
                    slot.broken = f"{type(error).__name__}: {error}"
                    raise
            self.reset(slot.checkout)
            yield slot
        finally:
            with contextlib.suppress(Exception):
                if os.path.exists(os.path.join(slot.home, READY)):
                    self.reset(slot.checkout)
            self.free_slots.put(slot)

    # Work.

    def check_disk(self):
        free = shutil.disk_usage(self.options.slots_dir).free
        if free < self.options.reserve:
            raise RuntimeError(f"{free / GIB:.1f} GB free, below the {self.options.reserve / GIB:.1f} GB reserve")

    def watch_disk(self, finished):
        """Stops the run (every child killed) the moment free space falls below the reserve: other builds share the
        disk, so the check before each build is not enough."""
        while not finished.wait(2):
            free = shutil.disk_usage(self.options.slots_dir).free
            if free < self.options.reserve:
                self.disk_stop = (f"stopped: {free / GIB:.1f} GB free, below the "
                                  f"{self.options.reserve / GIB:.1f} GB reserve")
                self.stopping.set()
                self.kill_children()
                return

    def build(self, checkout, log):
        cpus = max(1, (os.cpu_count() or 2) // self.options.jobs)
        return self.run(["swift", "build", "--build-tests", "-j", str(cpus), *BUILD_FLAGS], checkout, log)

    def build_and_test(self, checkout, filter, log):
        """(status, detail, build seconds, test seconds) for the slot as it stands."""
        status, build_seconds = self.build(checkout, log)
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

    def logfile(self, kind, name):
        return os.path.join(self.logs, f"{kind}-{name}.log")

    def run_baseline(self, filter, number):
        log = self.logfile("baseline", str(number))
        result = {"filter": filter, "log": os.path.basename(log), "passed": False}
        try:
            self.check_disk()
            with self.slot(log) as slot:
                status, detail, build, test = self.build_and_test(slot.checkout, filter, log)
            result.update(passed=status == SURVIVED, detail="passed" if status == SURVIVED else detail,
                          build_seconds=round(build, 1), test_seconds=round(test, 1), slot=slot.number)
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
            with self.slot(log) as slot:
                result["slot"] = slot.number
                mutated = original.replace(mutant["find"].encode(), mutant["replace"].encode(), 1)
                with open(os.path.join(slot.checkout, mutant["file"]), "wb") as handle:
                    handle.write(mutated)
                status, detail, build, test = self.build_and_test(slot.checkout, mutant["filter"], log)
            result.update(status=status, detail=detail, build_seconds=round(build, 1), test_seconds=round(test, 1))
        except Interrupted:
            result.update(status=ERROR, detail=self.disk_stop or "interrupted")
        except Exception as error:  # noqa: BLE001 - reported, never swallowed
            result.update(status=ERROR, detail=f"{type(error).__name__}: {error}")
        return result

    def pool(self, work):
        """Runs work (callables) on self.options.jobs threads, each holding one slot at a time; returns their results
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
    parser.add_argument("mutants", nargs="?")
    parser.add_argument("--jobs", type=int, default=0)
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--results", default="mutation-results.json")
    parser.add_argument("--seed-build", default="")
    parser.add_argument("--slots-dir", default="")
    parser.add_argument("--clean-slots", action="store_true")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--reserve-gb", type=float, default=3.0)
    parser.add_argument("--copy-size-gb", type=float, default=2.0)
    parser.add_argument("--dry-run", action="store_true")
    options = parser.parse_args(arguments)
    if options.jobs < 0 or options.timeout < 1 or options.reserve_gb < 0 or options.copy_size_gb <= 0:
        parser.error("--jobs, --timeout, --reserve-gb and --copy-size-gb must be positive")
    if not options.mutants and not options.clean_slots:
        parser.error("a mutants file, or --clean-slots")
    options.reserve = int(options.reserve_gb * GIB)
    options.copy_size = int(options.copy_size_gb * GIB)
    return options


def report_clean(directory):
    size = disk_used(directory) if os.path.isdir(directory) else 0
    removed, kept = clean_slots(directory)
    print(f"Removed {len(removed)} warm slots under {directory} ({describe_size(size)} before)")
    if kept:
        print(f"Kept slots {', '.join(map(str, kept))}: a run is using them")


def main(arguments):
    sys.stdout.reconfigure(line_buffering=True)  # progress, not a block at the end, when piped
    options = parse(arguments)
    try:
        source = git(os.getcwd(), "rev-parse", "--show-toplevel").strip()
    except Refused as error:
        print(f"::error::{error}")
        return 2
    options.slots_dir = os.path.abspath(options.slots_dir) if options.slots_dir else default_slots_dir(source)
    if not options.mutants:
        report_clean(options.slots_dir)
        return 0
    try:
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
        print(f"warning: {source} has uncommitted changes; the slots hold HEAD ({head[:12]}) and not them")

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
    results_path = os.path.abspath(options.results)
    logs = os.path.splitext(results_path)[0] + ".logs"
    shutil.rmtree(logs, ignore_errors=True)
    os.makedirs(logs)
    before = source_state(source, files)
    runner = Runner(options, source, head, tree, logs)
    tasks = max(1, len(runnable), len(filters))
    wanted = max(1, min(options.jobs or default_jobs(os.cpu_count()), tasks))
    disk = os.path.dirname(options.slots_dir)
    os.makedirs(disk, exist_ok=True)
    # Lock the free warm slots first, so the plan counts only those this run holds.
    runner.take_slots(options.slots_dir, wanted, new=False)
    try:
        jobs, note = plan_jobs(wanted, os.cpu_count(), shutil.disk_usage(disk).free, options.copy_size,
                               options.reserve, tasks, warm=len(runner.slots))
    except Refused as error:
        runner.release_slots()
        with contextlib.suppress(OSError):
            os.rmdir(options.slots_dir)
            os.rmdir(disk)
        print(f"::error::{error}")
        return 2
    if note:
        print(note)
    runner.take_slots(options.slots_dir, jobs - len(runner.slots), new=True)
    options.jobs = len(runner.slots)
    for slot in runner.slots:
        runner.free_slots.put(slot)

    def stop(number, frame):
        runner.stopping.set()
        raise KeyboardInterrupt(f"signal {number}")

    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, stop)
    interrupted = False
    started = time.monotonic()
    warm = sum(1 for slot in runner.slots if not slot.created)
    print(f"{len(runnable)} mutants of {head[:12]}, {options.jobs} at a time, in slots under {options.slots_dir} "
          f"({warm} warm, {options.jobs - warm} new)")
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
        print("Interrupted: stopping every build and test, then putting the slots back to HEAD")
    finally:
        finished.set()
        runner.stopping.set()
        runner.kill_children()
        runner.release_slots()
        for name in (m["name"] for m in mutants):
            results.setdefault(name, {"name": name, "status": ERROR, "detail": "interrupted before it ran"})
        after = source_state(source, files)
        unchanged = after == before
        report = {
            "head": head,
            "jobs": options.jobs,
            "seconds": round(time.monotonic() - started, 1),
            "source_unchanged": unchanged,
            "interrupted": interrupted,
            "slots": [{"slot": slot.number, "path": slot.checkout, "created": slot.created,
                       "warm_up_seconds": slot.warm_seconds} for slot in runner.slots],
            "baseline": [runner.baseline[f] for f in filters if f in runner.baseline],
            "mutants": [results[m["name"]] for m in mutants],
        }
        with open(results_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
        if options.clean_slots:
            report_clean(options.slots_dir)

    rows = [(r["name"], r["status"], r.get("build_seconds", ""), r.get("test_seconds", ""), r["detail"])
            for r in report["mutants"]]
    print()
    print(table(rows, ("mutant", "status", "build s", "test s", "detail")))
    warm_ups = ", ".join(f"slot {s['slot']} {s['warm_up_seconds']} s{' (new)' if s['created'] else ''}"
                         for s in report["slots"] if s["warm_up_seconds"] is not None)
    print(f"\n{report['seconds']} s with {options.jobs} jobs (warm-up: {warm_ups or 'none'}). "
          f"Results: {results_path}; logs: {logs}")
    if not options.clean_slots and os.path.isdir(options.slots_dir):
        print(f"Warm slots kept for the next run: {describe_size(disk_used(options.slots_dir))} under "
              f"{options.slots_dir} (`mise run test:mutate --clean-slots` removes them)")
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
