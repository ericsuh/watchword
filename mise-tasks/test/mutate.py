"""Runs mutants of the package's sources, each in a warm copy of HEAD outside the checkout (`mise run test:mutate`; not
a task itself: mise runs only executable files).

Usage: python3 -I mutate.py <mutants.json> [--jobs N] [--baseline] [--report-only] [--results FILE] [--seed-build DIR]
                            [--clean-slots] [--timeout SECONDS] [--reserve-gb GB] [--copy-size-gb GB] [--dry-run]
       python3 -I mutate.py --clean-slots

The mutants file is JSON, one object with one key:

    {"mutants": [{"name": "merge-drops-seen", "file": "Sources/WatchwordSync/ItemMerge.swift",
                  "find": "exact text, matched once", "replace": "its replacement",
                  "filter": "WatchwordSyncTests.ItemMergeTests"}]}

`find` must occur exactly once (overlaps counted) in the file as HEAD has it; anything else is an ERROR for that
mutant, never a guess. `filter` is the `swift test --filter` regex whose tests should kill the mutant. Names are unique
ignoring case (a file with two names that differ only in case is refused).

The rule (CLAUDE.md, "Tests", "Mutation checks"; docs/04-test-plan.md §7): a mutation check never edits the checkout
it is run from, and every mutant starts from HEAD. So:

- Mutants run in slots: copies of HEAD (`git archive`) under
  <cache>/watchword-mutate-slots/<repository>-<hash of its git common directory>/slot-<n>/<repository>, <cache> being
  $XDG_CACHE_HOME if it is an absolute path, else ~/.cache, and <repository> the main worktree's directory name (Swift
  Build takes the package name from the directory). A slot is kept after the run, warm, with its own `.build` at a path
  that never changes, and is used again by later runs from any worktree of the same repository (each resets it to its
  own HEAD, by blob): so a removed worktree leaves nothing, and the slots of a clone number at most what its concurrent
  runs ever needed at once (each at most --jobs), about 1.3 GB each. `--clean-slots` from any worktree removes them.
- The tool writes only inside directories it made, and removes only slots (merge-gate review of PR #26, rounds 1 and
  2: a slots directory that held the checkout, a slot planted in the shared /tmp with a forged marker, a link in a
  slot, and a results path naming someone else's file each damaged files the tool had not made). So:
  - the slots live in a private root, never in the shared temporary directory: `watchword-mutate-slots` and each
    repository's directory are made by this tool with mode 0700 and used only while they are real directories (not
    links) owned by the user with no group or other permission bits, below ancestors that no other user can write
    (or that are sticky). Anything else is refused (exit 2), as is a root that is, holds or is inside the checkout,
    the repository's git directory or any of its worktrees. There is no option to put the slots elsewhere but
    $XDG_CACHE_HOME, which goes through the same checks;
  - a slot is `os.mkdir`ed, and its first file is its marker (`watchword-mutate-slot.json`, naming the tool and the
    repository); a `slot-<n>` without it is never used, reset or removed. A slot is used, reset, seeded or emptied
    only while it, its checkout and the checkout's `.build` are real directories, so no path the tool joins under it
    leaves it; a marked slot whose layout is broken is made again. Every file the tool writes there is created
    (`O_EXCL`, `O_NOFOLLOW`) after unlinking what held the name, and removal (`shutil.rmtree`) unlinks a link and
    never follows one;
  - no directory but a slot is ever removed: `--clean-slots` leaves the root, the repository's directory and the lock
    files;
  - the results file is written only where nothing is, or over a results file this tool wrote (a regular file owned
    by the user, carrying `"tool": "watchword test:mutate"`), never in a git directory (an ancestor named `.git` or
    holding `HEAD`, `objects` and `refs`), by creating a file beside it (`mkstemp`) and renaming it into place; the
    logs directory is made by the run, or is one whose marker (`.watchword-mutate-logs`) is checked as a slot's is (a
    regular file of the user's, not a link, whose JSON names the tool and the user's uid) and that holds only a run's
    files, which are removed one by one. Neither may be a tracked path. A run's files there are named by their
    baseline's or mutant's place, `baseline-<n>.*` and `mutant-<n>-<name>.*` (LOG_NAME), so no two share a file on a
    case-sensitive or a case-insensitive file system, and each mutant is judged from its own run's files (round 4).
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
  killed, so two runs never share a slot: a run takes the free warm slots first, then makes new ones. Lock files are
  never unlinked: a run that opened one before another unlinked it would lock an orphan while a third locked the new
  file, and both would use the slot.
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
- Results, from the test run's xUnit files alone (the console is not read: under `--parallel` a passing XCTest run
  prints only `[1/1] Testing <test>`, merge-gate review of PR #26, round 3): KILLED (they name a failed test that the
  filter selects and the known-flakes list, mise-tasks/test/known-flakes.txt, does not name), SURVIVED (exit 0, no
  failed test, and every test the filter's baseline passed named as passed again), BUILD-FAILED (the compiler refused
  the mutant: not a kill), TIMEOUT (the tests ran past --timeout with no failed test named: a hang is not a named
  failure), ERROR (no unique match, a filter that ran no test (its files name no test that passed), a failed baseline,
  a run naming fewer passed tests than its baseline, a slot that would not build HEAD, no disk, an interruption, and a
  test run that failed without naming a failed test of the filter that is not a known flake: a crash SwiftPM could not
  attribute, the test runner's own failure, or a known flake). A crash SwiftPM names as a failed test is a kill: under
  `--parallel` each XCTest test runs in a process of its own, and its crash is recorded as that test's failure, which
  is what a kill is (the test that passed on HEAD failed on the mutant); a Swift Testing crash ends the run with its
  file cut off and no test named, an ERROR. `swift test` runs with `--parallel --xunit-output`, as `mise run test`
  does: without `--parallel` SwiftPM writes no XCTest xUnit file (Swift 6.4.1, measured), and the files are read with
  rerun.py's reader. Every filter is first run unmutated (its baseline, always; the `--baseline` flag is accepted and
  changes nothing): a mutant whose baseline failed is an ERROR, not a kill, and the baseline's detail counts the
  XCTest and Swift Testing tests that passed, since which frameworks a filter was meant to reach cannot be read from
  a run.
- The checkout's `git status --porcelain` (less the results file and logs directory, which the run was asked to
  write) and the mutated files' SHA-256 are compared before and after (exit 3 if they differ). On exit, Ctrl-C,
  SIGTERM and SIGHUP every child process group is killed, the slots are put back to HEAD's sources and their locks
  released; after a stop for disk space the slots the run made are removed.

Exit status: 0 only if every mutant was KILLED; 1 if any SURVIVED or reached no verdict (ERROR, BUILD-FAILED,
TIMEOUT), or if no mutant could run at all; with --report-only, 0 once the results are written, whatever the mutants'
statuses. Then, whatever --report-only says: 2 for a bad request (or a results file that appeared meanwhile and was not
replaced), 3 if the checkout changed, 4 if the run stopped because the disk fell below the reserve (a watcher checks
every two seconds and kills every build), 130 when interrupted. `--clean-slots` exits 1 if a slot could not be
removed (it is listed), whatever else the run did.
Standard library only; Python 3.9 (what Xcode's command line tools bring).
"""

import argparse
import concurrent.futures
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
import platform
import queue
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time


def load_rerun_module():
    """rerun.py beside this file, by path (under `python3 -I` the script's directory is not on sys.path): its xUnit
    reader, and through it known_flakes.py."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rerun.py")
    specification = importlib.util.spec_from_file_location("rerun", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


rerun = load_rerun_module()
known_flakes = rerun.known_flakes

KILLED, SURVIVED, BUILD_FAILED, TIMEOUT, ERROR = "KILLED", "SURVIVED", "BUILD-FAILED", "TIMEOUT", "ERROR"
NO_VERDICT = (ERROR, BUILD_FAILED, TIMEOUT)
ROOT_NAME = "watchword-mutate-slots"
SLOT = re.compile(r"^slot-([1-9][0-9]{0,2})$")
READY = "ready"  # written into a slot once its copy and its seed are complete
SEED_STATE = "seed-workspace-state.json"  # the seed's workspace-state.json when the slot was seeded
SEEDED = ("checkouts", "repositories", "workspace-state.json", "artifacts")
BUILT_WITH = "built-with.json"  # the build flags of the slot's last warm-up
# The first file written into a new slot, before anything else: what makes a `slot-<n>` directory this tool's to remove
# or reset. A `slot-<n>` without it is never touched (merge-gate review of PR #26: a slots directory that held the
# checkout lost it, `.git` included). Only the user can write in the private root, so only the user can forge it.
MARKER = "watchword-mutate-slot.json"
TOOL = "watchword test:mutate"
# The marker of a logs directory a run made (JSON naming the tool and the user's uid, checked as a slot's marker is:
# merge-gate review of PR #26, round 3, emptied a directory of the user's that held an empty file of that name), and
# what a run writes in it: the only entries an existing one may hold to be emptied and used again.
LOGS_MARKER = ".watchword-mutate-logs"
# What round 2 wrote there, accepted (and rewritten as JSON) so that a logs directory of a run in flight when round 3
# landed is not refused: it names the tool, and is checked as a file the same way.
LOGS_MARKER_ROUND_2 = b"watchword test:mutate: logs of one run, replaced by the next\n"
# What a run writes in its logs directory: `<stem>.log`, `<stem>.xml` (XCTest) and `<stem>-swift-testing.xml` (Swift
# Testing, SwiftPM's name beside the first), the stem `baseline-<n>` or `mutant-<n>-<name>`, n the filter's or the
# mutant's place (merge-gate review of PR #26, round 4: with the name alone as the stem, mutant `X-swift-testing`'s
# XCTest file was mutant `X`'s Swift Testing file, and on a case-insensitive file system `A` and `a` shared all three).
# A file's name gives its kind and number, which no case folding changes, so no two baselines or mutants of a run can
# share a file. `mutant-<name>` is what runs before round 4 wrote: accepted, so their logs directories are emptied.
LOG_NAME = re.compile(r"^(baseline-[0-9]+|mutant-([1-9][0-9]{0,2}-)?[A-Za-z0-9][A-Za-z0-9._-]{0,79})"
                      r"(\.log|\.xml|-swift-testing\.xml)$")
MAX_RESULTS_BYTES = 64 << 20


def build_flags(system):
    """No debug information anywhere; no index store on Darwin only. On Linux, SwiftPM finds the XCTest tests through
    the index store: without it it prints "Skipping XCTest discovery" and runs none, so a filter of XCTest tests only
    ran nothing (an ERROR) and a mutant that only an XCTest test kills survived a filter that also ran Swift Testing."""
    return ["-debug-info-format", "none", *(["--disable-index-store"] if system == "Darwin" else [])]


BUILD_FLAGS = build_flags(platform.system())
# The slot's own copy of the script every build goes through (HEAD's, like the rest of the slot).
SWIFT = ["bash", "mise-tasks/swift.sh"]
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
KEYS = {"name", "file", "find", "replace", "filter"}
GIB = 1 << 30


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
    mutants, names, folded = document["mutants"], set(), {}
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
        if mutant["name"].lower() in folded:
            # Two names a case-insensitive file system (macOS's default) and a reader cannot tell apart are one
            # mutant's name twice (merge-gate review of PR #26, round 4).
            raise Refused(f"{where}: name {mutant['name']!r} differs only in case from mutant "
                          f"{folded[mutant['name'].lower()]}'s; names must be unique ignoring case")
        names.add(mutant["name"])
        folded[mutant["name"].lower()] = number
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


def repository(source):
    """(key, name): the real path of the repository's git common directory, which every worktree of it shares, and the
    name a slot's copy takes (the main worktree's directory name, so that every worktree's runs build one package
    path)."""
    common = os.path.realpath(os.path.join(source, git(source, "rev-parse", "--git-common-dir").strip()))
    if os.path.basename(common) == ".git":
        return common, os.path.basename(os.path.dirname(common))
    return common, os.path.basename(source.rstrip("/"))


def user_cache():
    """$XDG_CACHE_HOME when it is an absolute path, else ~/.cache: the user's own, never the shared temporary
    directory."""
    configured = os.environ.get("XDG_CACHE_HOME", "")
    return configured if os.path.isabs(configured) else os.path.join(os.path.expanduser("~"), ".cache")


def default_slots_dir(key, name):
    """Keyed by repository, not by checkout: worktrees share one set of slots (each run resets a slot to its own HEAD,
    by blob), so a removed worktree leaves nothing behind, and `--clean-slots` from any worktree reaches them all."""
    digest = hashlib.sha256(key.encode()).hexdigest()[:12]
    return os.path.join(os.path.realpath(user_cache()), ROOT_NAME, f"{name}-{digest}")


def check_ancestors(path):
    """Every directory from / down to path (which exists, and is a real path) belongs to the user or root and is
    writable by nobody else, unless sticky: so no other user can move the slots root away and put another there."""
    uid, current = os.getuid(), os.sep
    for part in [""] + [part for part in path.split(os.sep) if part]:
        current = os.path.join(current, part) if part else current
        status = os.lstat(current)
        if not stat.S_ISDIR(status.st_mode):
            raise Refused(f"{current} is not a directory: the slots live in a private directory of the user's")
        if status.st_uid not in (0, uid):
            raise Refused(f"{current} belongs to another user: the slots must live where only the user can write")
        if status.st_mode & 0o022 and not status.st_mode & stat.S_ISVTX:
            raise Refused(f"{current} is writable by other users: the slots must live where only the user can write")


def private_directory(path, create):
    """Whether path is a directory this tool may use for slots: made here with mode 0700 when create is true, and
    otherwise a real directory (not a link) owned by the user with no group or other permission bits. False when it does
    not exist and create is false; Refused when it is anything else."""
    if create:
        with contextlib.suppress(FileExistsError):
            os.mkdir(path, 0o700)
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        if create:
            raise
        return False
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise Refused(f"{path} is a link or a file, not the directory test:mutate makes for its slots; remove it")
    if status.st_uid != os.getuid():
        raise Refused(f"{path} belongs to another user (uid {status.st_uid}); the slots must be the user's own")
    if status.st_mode & 0o077:
        raise Refused(f"{path} is open to other users (mode {stat.S_IMODE(status.st_mode):o}); the slots must be "
                      "private: `chmod 700` it, or remove it")
    return True


def slots_directory(directory, create):
    """Checks (and, with create, makes) the private root and the repository's directory under it; returns whether the
    repository's directory exists. Refused (exit 2) if either, or an ancestor, is not private."""
    root = os.path.dirname(directory)
    base = os.path.dirname(root)
    if create:
        os.makedirs(base, mode=0o700, exist_ok=True)
    elif not os.path.isdir(base):
        return False
    check_ancestors(os.path.realpath(base))
    if not private_directory(root, create):
        return False
    return private_directory(directory, create)


def protected_paths(source, key):
    """The checkout, the repository's git directory and every worktree of it: what no slots directory may be, hold, or
    be inside."""
    paths = {os.path.realpath(source), key}
    for line in git(source, "worktree", "list", "--porcelain").splitlines():
        if line.startswith("worktree "):
            paths.add(os.path.realpath(line[len("worktree "):]))
    return sorted(paths)


def inside(path, directory):
    return path == directory or path.startswith(directory.rstrip(os.sep) + os.sep)


def check_slots_dir(slots_dir, source, key):
    """Refused unless the slots directory and every protected path are apart: neither is, or is inside, the other."""
    slots = os.path.realpath(slots_dir)
    for path in protected_paths(source, key):
        if inside(slots, path) or inside(path, slots):
            raise Refused(f"the slots directory {slots_dir} is, holds or is inside {path} (the checkout, its "
                          "repository or one of its worktrees): slots are removed and rewritten, so they live apart "
                          "from all of them; set XDG_CACHE_HOME elsewhere")


def real_directory(path):
    """Whether path is a directory itself, not a link to one."""
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def layout_intact(home, name):
    """Whether a slot, its checkout and the checkout's `.build` (where it exists) are real directories, so that every
    path joined under the slot stays in it (os.walk follows a link at its top; seeding and emptying `.build` would
    follow one there: merge-gate review of PR #26, round 2)."""
    checkout = os.path.join(home, name)
    build = os.path.join(checkout, ".build")
    return real_directory(home) and real_directory(checkout) and (
        not os.path.lexists(build) or real_directory(build))


def create_file(path, data):
    """Writes data to a file created at path, never through what held the name: a file or link there is unlinked
    first (a directory refuses), and the new file is opened `O_EXCL | O_NOFOLLOW`."""
    with contextlib.suppress(FileNotFoundError):
        if stat.S_ISDIR(os.lstat(path).st_mode):
            raise RuntimeError(f"{path} is a directory, not a file this tool writes")
        os.unlink(path)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


def slot_marker(home):
    """The marker of a slot this tool made at home, or None: home must be a real directory (not a link) holding the
    marker as a regular file of the user's that names this tool."""
    try:
        if not real_directory(home):
            return None
        path = os.path.join(home, MARKER)
        status = os.lstat(path)
        if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_size > 4096:
            return None
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), encoding="utf-8") as handle:
            marker = json.load(handle)
    except (OSError, ValueError):
        return None
    return marker if isinstance(marker, dict) and marker.get("tool") == TOOL else None


def owned(home, key=None):
    """Whether home is a slot this tool made (for key's repository, when key is given)."""
    marker = slot_marker(home)
    return marker is not None and (key is None or marker.get("repository") == key)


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
    """An open descriptor holding an exclusive flock on path, or None if another process holds it (or the directory
    is gone). Lock files are never unlinked (every opener of `slot-<n>.lock` shares one inode, so flock excludes), and
    one is never opened through a link."""
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except FileNotFoundError:
        return None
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
    (`_home_me_.cache_watchword-mutate-slots_…_slot-1_watchword_.build.lock`). That directory may be the shared
    /tmp, so only regular files of the user's are removed: never a link, never another user's entry."""
    directory = tempfile.gettempdir()
    prefixes = {form.replace("/", "_") + "_" for form in (path, os.path.realpath(path))}
    try:
        entries = os.listdir(directory)
    except OSError:
        return
    for entry in entries:
        candidate = os.path.join(directory, entry)
        if not any(entry.startswith(prefix) for prefix in prefixes):
            continue
        try:
            status = os.lstat(candidate)
            if stat.S_ISREG(status.st_mode) and status.st_uid == os.getuid():
                os.remove(candidate)
        except OSError:
            pass


def remove_slot(home):
    """Removes a slot this tool made; returns None, or why something is left at its name. `shutil.rmtree` unlinks a
    link it meets and never follows one."""
    if not owned(home):  # checked just before the removal, under the slot's lock
        return "not a slot test:mutate made"
    for checkout in os.listdir(home):
        remove_lock_leftovers(os.path.join(home, checkout))
    problems = []
    if sys.version_info >= (3, 12):  # `onerror` is deprecated there
        shutil.rmtree(home, onexc=lambda function, path, error: problems.append(f"{path}: {error}"))
    else:
        shutil.rmtree(home, onerror=lambda function, path, info: problems.append(f"{path}: {info[1]}"))
    if os.path.lexists(home):
        return "; ".join(problems[:3]) or "it is still there"
    return None


def clean_slots(directory):
    """Removes every slot under directory that no run holds and that this tool made (its marker); returns (removed,
    kept, foreign, failed) slot numbers, failed as (number, why). No directory but a slot is removed, and lock files
    stay: unlinking one a run may have opened would let two runs lock one slot."""
    removed, kept, foreign, failed = [], [], [], []
    try:
        names = os.listdir(directory)
    except OSError:
        return removed, kept, foreign, failed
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
            if owned(slot):
                problem = remove_slot(slot)
                if problem:
                    failed.append((number, problem))
                else:
                    removed.append(number)
            elif os.path.lexists(slot):
                foreign.append(number)
        finally:
            os.close(descriptor)
    return removed, kept, foreign, failed


def source_state(source, files, outputs=()):
    """The checkout's `git status` (less the paths under outputs, relative to the checkout: what this run was asked to
    write there) and the mutated files' hashes."""
    entries = git(source, "status", "--porcelain=v1", "-z", "--untracked-files=all", data=True).split(b"\0")
    excluded = [output.encode() for output in outputs]
    status, index = [], 0
    while index < len(entries):
        entry, index = entries[index], index + 1
        if not entry:
            continue
        paths = [entry[3:]]
        if entry[:1] in (b"R", b"C") and index < len(entries):  # a rename or copy: its source follows
            paths.append(entries[index])
            index += 1
        if not all(any(path == out or path.startswith(out + b"/") for out in excluded) for path in paths):
            status.append(b"\0".join([entry] + paths[1:]))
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
    def __init__(self, options, source, head, tree, logs, key=None, name=None, flakes=None):
        self.options, self.source, self.head, self.tree, self.logs = options, source, head, tree, logs
        self.flakes = flakes or {}  # the known-flakes list: a failure of one of these tests is no kill
        self.key = key  # the repository a slot must be marked for to be used warm (None: any)
        self.name = name or os.path.basename(source.rstrip("/"))
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.children = set()
        self.slots = []
        self.free_slots = queue.Queue()
        self.baseline = {}
        self.baseline_tests = {}  # filter -> {framework: tests its baseline passed}
        self.blobs = {}
        self.disk_stop = None

    # Processes. Each child leads its own process group, so an interruption reaches the compiler and test processes
    # a `swift` starts, not only `swift` itself.

    def run(self, command, cwd, log, timeout=None):
        """(exit status or None on timeout, seconds). Appends the output to log."""
        if self.stopping.is_set():
            raise Interrupted()
        started = time.monotonic()
        with os.fdopen(os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644), "ab") as output:
            output.write(("$ " + " ".join(command) + "\n").encode())
            output.flush()
            # A slot is this checkout's HEAD, so mise reads its mise.toml (swift.sh asks where SQLite is) on the same
            # trust as the checkout's own, for this command alone.
            process = subprocess.Popen(command, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                                       stdin=subprocess.DEVNULL, start_new_session=True,
                                       env={**os.environ, "MISE_TRUSTED_CONFIG_PATHS": cwd})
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

    def state(self, home):
        """"warm" (this tool's, this repository's, complete, its layout intact), "half" (this tool's, to make again:
        left half made, or with a link where the slot, its checkout or `.build` should be), "absent", or "foreign":
        anything else at the name, which is never used or removed."""
        if not os.path.lexists(home):
            return "absent"
        if not owned(home, self.key):
            return "foreign"
        if not layout_intact(home, self.name):
            return "half"
        return "warm" if os.path.isfile(os.path.join(home, READY)) else "half"

    def require_layout(self, home):
        """Before the tool acts in a slot: it is this tool's, and its checkout and `.build` are real directories."""
        if not owned(home) or not layout_intact(home, self.name):
            raise RuntimeError(f"{home} is not a slot test:mutate made with its checkout and .build as real "
                               "directories; it is left alone (the next run makes it again)")

    def take_slots(self, directory, count, new):
        """Locks up to count more slots: warm ones (complete, and free) if new is False, otherwise ones to make (a
        number nobody uses, or a slot of this tool's a killed run left half made). What a number holds is checked
        again once its lock is held: another run may have removed or made it in between."""
        slots_directory(directory, create=True)
        held = {slot.number for slot in self.slots}
        existing = slot_numbers(directory)
        wanted = ("half", "absent") if new else ("warm",)
        taken = 0
        for number in existing + [n for n in range(1, 1000) if n not in existing]:
            if taken == count:
                break
            home = os.path.join(directory, f"slot-{number}")
            if number in held or self.state(home) not in wanted:
                continue
            descriptor = try_lock(os.path.join(directory, f"slot-{number}.lock"))
            if descriptor is None:
                continue
            if self.state(home) not in wanted:
                os.close(descriptor)
                continue
            self.slots.append(Slot(number, directory, self.name, descriptor))
            taken += 1

    def release_slots(self):
        """Puts every slot back to HEAD's sources and drops its lock. Best effort: the next run checks again. After a
        stop for disk space, the slots this run made are removed instead: they are what it added to the disk."""
        for slot in self.slots:
            if self.disk_stop and slot.created:
                if owned(slot.home):  # its lock file stays (clean_slots says why)
                    remove_slot(slot.home)
            elif owned(slot.home) and os.path.exists(os.path.join(slot.home, READY)):
                with contextlib.suppress(Exception):
                    self.reset(slot.checkout)
            os.close(slot.descriptor)

    def blob(self, oid):
        if oid not in self.blobs:
            self.blobs[oid] = git(self.source, "cat-file", "blob", oid, data=True)
        return self.blobs[oid]

    def seed(self, slot, log):
        """Copies the dependency sources into the slot's .build, replacing an older seed. Links in the seed are copied
        as links, never followed, and what the slot held at a seeded name is unlinked or removed without following
        one."""
        self.require_layout(slot.home)
        origin_build = self.options.seed_build or os.path.join(self.source, ".build")
        build = os.path.join(slot.checkout, ".build")
        if not os.path.lexists(build):
            os.mkdir(build)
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
            with open(state, "rb") as handle:
                create_file(os.path.join(slot.home, SEED_STATE), handle.read())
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
        """Makes the slot if it is new or was left half made, reseeds it if the dependencies changed. The marker is the
        first thing a new slot holds, and a slot is removed only if it carries it."""
        state = self.state(slot.home)
        if state == "foreign":
            raise RuntimeError(f"{slot.home} is not a slot test:mutate made; it is left alone")
        if state != "warm":
            if state == "half":
                problem = remove_slot(slot.home)
                if problem:
                    raise RuntimeError(f"{slot.home} could not be removed to be made again: {problem}")
            os.mkdir(slot.home, 0o700)  # fails if anything is at the name
            create_file(os.path.join(slot.home, MARKER),
                        json.dumps({"tool": TOOL, "repository": self.key, "slot": slot.number}).encode())
            os.mkdir(slot.checkout, 0o700)
            archive = subprocess.Popen(["git", "-C", self.source, "archive", "--format=tar", self.head],
                                       stdout=subprocess.PIPE, start_new_session=True)
            extracted = subprocess.run(["tar", "-x", "-f", "-", "-C", slot.checkout], stdin=archive.stdout,
                                       capture_output=True, check=False)
            archive.stdout.close()
            if archive.wait() != 0 or extracted.returncode != 0:
                raise RuntimeError(f"could not extract HEAD into {slot.checkout}: "
                                   f"{extracted.stderr.decode(errors='replace')}")
            self.seed(slot, log)
            create_file(os.path.join(slot.home, READY), b"")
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
        create_file(built_with, json.dumps(BUILD_FLAGS).encode())
        slot.warm_seconds = round(seconds, 1)

    def empty_build(self, slot):
        """Removes everything from the slot's .build but the seeded dependencies (a link is unlinked, not followed)."""
        self.require_layout(slot.home)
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
        """Brings the slot's sources back to HEAD, then checks that it is there. Only in a slot this tool made, whose
        checkout and `.build` are real directories: it removes every file HEAD lacks, and a link in the checkout is such
        a file (removed before anything is written, so nothing is written through one)."""
        self.require_layout(os.path.dirname(checkout))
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
                if owned(slot.home) and os.path.exists(os.path.join(slot.home, READY)):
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
        return self.run([*SWIFT, "build", "--build-tests", "-j", str(cpus), *BUILD_FLAGS], checkout, log)

    def build_and_test(self, checkout, filter, log, expected=None):
        """(status, detail, build seconds, test seconds, {framework: tests that passed}) for the slot as it stands.
        KILLED only when the test run's xUnit files name a failed test the filter selects that is not a known flake
        (merge-gate review of PR #26, round 2: a timeout or a known flake recorded a kill no test made); SURVIVED only
        when they name every test of expected (the baseline's) as passed again (round 3)."""
        status, build_seconds = self.build(checkout, log)
        if status != 0:
            return BUILD_FAILED, f"swift build exited {status}", build_seconds, 0.0, {}
        xunit = os.path.splitext(log)[0] + ".xml"
        for path in (xunit, rerun.swift_testing_file(xunit)):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        status, test_seconds = self.run(
            [*SWIFT, "test", "--skip-build", "--parallel", *BUILD_FLAGS, "--filter", filter, "--xunit-output", xunit],
            checkout, log, timeout=self.options.timeout)
        verdict, detail, passed = self.verdict(filter, status, xunit, expected)
        return verdict, detail, build_seconds, test_seconds, passed

    def verdict(self, filter, status, xunit, expected=None):
        """(status, detail, {framework: tests that passed}) of a test run from its exit status (None: timed out) and its
        xUnit files alone. Under `--parallel` a passing XCTest run prints only `[1/1] Testing <test>` (Swift 6.4.1), so
        the console says nothing reliable about what ran (merge-gate review of PR #26, round 3): a run ran the filter
        when its files name a test that passed. A crash SwiftPM names as a failed test (XCTest under `--parallel`: one
        process per test) is that test's failure, so a kill; one it cannot name (Swift Testing: the run ends and its
        file is cut off) is an ERROR."""
        failed, passed = [], {}
        for framework, path in (("XCTest", xunit), ("Swift Testing", rerun.swift_testing_file(xunit))):
            try:
                cases = rerun.read_cases(path)
            except rerun.Unaccounted as error:
                return ERROR, f"the test run's xUnit file cannot be read: {error}", {}
            failed += [f"{classname}/{name}" for classname, name, outcome in cases or () if outcome == "failed"]
            passed[framework] = {f"{classname}/{name}" for classname, name, outcome in cases or ()
                                 if outcome == "passed"}
        selected = [test for test in failed if selects(filter, test)]
        flakes = [test for test in selected if known_flakes.find(self.flakes, test) is not None]
        kills = [test for test in selected if test not in flakes]
        if kills and status != 0:
            more = f" and {len(kills) - 3} more" if len(kills) > 3 else ""
            return KILLED, f"failed: {', '.join(kills[:3])}{more}", passed
        if status is None:
            return TIMEOUT, (f"timed out after {self.options.timeout} s, no failed test named: a hang is not a "
                             "kill"), passed
        if status != 0:
            if flakes:
                return ERROR, f"only known flakes failed ({', '.join(flakes[:3])}): not a kill", passed
            if failed:
                return ERROR, f"the failed tests are not the filter's ({', '.join(failed[:3])}): not a kill", passed
            return ERROR, (f"swift test exited {status} and named no failed test (a crash it could not attribute, or "
                           "the test runner's own failure): not a kill"), passed
        if failed:
            return ERROR, (f"swift test exited 0, but its xUnit files name failed tests "
                           f"({', '.join(failed[:3])})"), passed
        if not any(passed.values()):
            return ERROR, "the filter ran no test (its xUnit files name no test that passed)", passed
        missing = sorted(set().union(*(expected or {}).values()) - set().union(*passed.values()))
        if missing:
            more = f" and {len(missing) - 3} more" if len(missing) > 3 else ""
            return ERROR, (f"ran {len(missing)} fewer tests than its baseline ({', '.join(missing[:3])}{more} did not "
                           "pass again): not a survival"), passed
        return SURVIVED, "the filter's tests passed", passed

    def logfile(self, kind, name):
        return os.path.join(self.logs, f"{kind}-{name}.log")

    def run_baseline(self, filter, number):
        log = self.logfile("baseline", str(number))
        result = {"filter": filter, "log": os.path.basename(log), "passed": False}
        try:
            self.check_disk()
            with self.slot(log) as slot:
                status, detail, build, test, passed = self.build_and_test(slot.checkout, filter, log)
            if status == SURVIVED:
                # What a mutant's run must name as passed again to survive, and what reached each framework: which
                # frameworks a filter was meant to reach cannot be read from a run, so the counts are shown instead.
                self.baseline_tests[filter] = passed
                counts = {framework: len(tests) for framework, tests in passed.items()}
                detail = (f"passed: {counts.get('XCTest', 0)} XCTest, {counts.get('Swift Testing', 0)} Swift "
                          "Testing tests")
                result["tests"] = counts
            result.update(passed=status == SURVIVED, detail=detail, build_seconds=round(build, 1),
                          test_seconds=round(test, 1), slot=slot.number)
        except Interrupted:
            result["detail"] = self.disk_stop or "interrupted"
        except Exception as error:  # noqa: BLE001 - reported, never swallowed
            result["detail"] = f"{type(error).__name__}: {error}"
        self.baseline[filter] = result
        return result

    def run_mutant(self, mutant, original, number):
        """number: the mutant's place in the mutants file, which makes its files' stem `mutant-<number>-<name>` its own
        (LOG_NAME)."""
        log = self.logfile("mutant", f"{number}-{mutant['name']}")
        result = {key: mutant[key] for key in ("name", "file", "filter")}
        result["log"] = os.path.basename(log)
        baseline = self.baseline.get(mutant["filter"], {})
        if not baseline.get("passed"):
            result.update(status=ERROR, detail="the filter's baseline did not pass unmutated: "
                                               f"{baseline.get('detail', 'it did not run')}")
            return result
        try:
            self.check_disk()
            with self.slot(log) as slot:
                result["slot"] = slot.number
                mutated = original.replace(mutant["find"].encode(), mutant["replace"].encode(), 1)
                with open(os.path.join(slot.checkout, mutant["file"]), "wb") as handle:
                    handle.write(mutated)
                status, detail, build, test, _ = self.build_and_test(slot.checkout, mutant["filter"], log,
                                                                     self.baseline_tests.get(mutant["filter"]))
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


def selects(filter, identifier):
    """Whether a `swift test --filter` regex selects a test, by its xUnit identifier `Module.Type/name` or the form with
    nested types joined by `/` (Swift Testing writes either). A filter Python cannot read is swift's to judge: it ran
    only what the filter selected."""
    classname, _, name = identifier.rpartition("/")
    module, _, types = classname.partition(".")
    forms = [identifier, f"{module}.{types.replace('.', '/')}/{name}"]
    try:
        pattern = re.compile(filter)
    except re.error:
        return True
    return any(pattern.search(form) for form in forms)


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
    """Removes the slots no run holds and says what it did; 1 if a slot could not be removed, else 0."""
    if not slots_directory(directory, create=False):
        print(f"No warm slots under {directory}")
        return 0
    size = disk_used(directory)
    removed, kept, foreign, failed = clean_slots(directory)
    print(f"Removed {len(removed)} warm slots under {directory} ({describe_size(size)} before)")
    if kept:
        print(f"Kept slots {', '.join(map(str, kept))}: a run is using them")
    if foreign:
        print(f"Left alone: {', '.join(f'slot-{n}' for n in foreign)} under {directory}, which test:mutate did not "
              "make (no marker)")
    for number, problem in failed:
        print(f"::error::slot-{number} under {directory} was not removed: {problem}")
    return 1 if failed else 0


def in_git_directory(path):
    """Whether path would be written in a git directory: an ancestor of it (its real parent, inclusive) is named `.git`
    or holds `HEAD`, `objects` and `refs` (a bare repository, a submodule's or a worktree's git directory)."""
    directory = os.path.realpath(os.path.dirname(os.path.abspath(path)))
    while True:
        if os.path.basename(directory) == ".git" or (
                os.path.isfile(os.path.join(directory, "HEAD")) and os.path.isdir(os.path.join(directory, "objects"))
                and os.path.isdir(os.path.join(directory, "refs"))):
            return True
        parent = os.path.dirname(directory)
        if parent == directory:
            return False
        directory = parent


def foreign_results(path):
    """None if the results may be written at path (nothing there, or a results file this tool wrote: a regular file,
    not a link, of the user's, whose JSON names the tool), else why not."""
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(status.st_mode):
        return "is a link"
    if not stat.S_ISREG(status.st_mode):
        return "is not a regular file"
    if status.st_uid != os.getuid():
        return "belongs to another user"
    if status.st_size > MAX_RESULTS_BYTES:
        return "is larger than a results file of test:mutate"
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
            document = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError):
        document = None
    if not isinstance(document, dict) or document.get("tool") != TOOL:
        return f'is not a results file test:mutate wrote (no "tool": "{TOOL}" in it)'
    return None


def logs_marker(logs):
    """Whether logs holds this tool's marker: a regular file of the user's (not a link, at most 4 KB, opened without
    following one) whose JSON names the tool and the user's uid, or round 2's line."""
    path = os.path.join(logs, LOGS_MARKER)
    try:
        status = os.lstat(path)
        if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_size > 4096:
            return False
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
            data = handle.read(4097)
    except OSError:
        return False
    if data == LOGS_MARKER_ROUND_2:
        return True
    try:
        marker = json.loads(data.decode("utf-8"))
    except ValueError:
        return False
    return isinstance(marker, dict) and marker.get("tool") == TOOL and marker.get("uid") == os.getuid()


def foreign_logs(logs):
    """None if the logs directory may be used (nothing there, or one a run made: a real directory of the user's
    holding the tool's marker, checked as logs_marker says, and nothing but a run's files, none a link), else why
    not."""
    try:
        status = os.lstat(logs)
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != os.getuid():
        return "is not a directory of the user's (a link, a file or another user's)"
    entries = os.listdir(logs)
    if LOGS_MARKER not in entries:
        return f"has no {LOGS_MARKER} (it is not a logs directory test:mutate made)"
    if not logs_marker(logs):
        return (f"has a {LOGS_MARKER} that test:mutate did not write (it must be a regular file of the user's whose "
                f'JSON names "{TOOL}" and the user\'s uid)')
    for entry in entries:
        try:
            regular = stat.S_ISREG(os.lstat(os.path.join(logs, entry)).st_mode)
        except OSError:
            regular = False
        if not regular or (entry != LOGS_MARKER and not LOG_NAME.match(entry)):
            return f"holds {entry!r}, which a run of test:mutate would not have written there"
    return None


def check_outputs(source, tree, results_path, logs):
    """The results file and logs directory, relative to the checkout when they are inside it ([] when not). Refused if
    either is in a git directory, is or holds a tracked path, or holds what this tool did not write: the results are
    written only where nothing is or over this tool's own results, and the logs directory is emptied only if a run made
    it (merge-gate review of PR #26, round 2: `--results .git/config` broke the repository)."""
    outputs, root = [], os.path.realpath(source)
    tracked = set(tree) | {path for path in git(source, "ls-files", "-z").split("\0") if path}
    for path in (results_path, logs):
        if in_git_directory(path):
            raise Refused(f"{path} is in a git directory; write the results elsewhere")
        real = os.path.realpath(path)
        if inside(real, root):
            relative = os.path.relpath(real, root)
            if relative == "." or any(t == relative or t.startswith(relative + "/") for t in tracked):
                raise Refused(f"{path} is, or holds, a file the checkout tracks; write the results elsewhere")
            outputs.append(relative)
    reason = foreign_results(results_path)
    if reason:
        raise Refused(f"{results_path} {reason}: test:mutate writes its results only to a new file or over its own "
                      "earlier results; name other --results, or remove it")
    reason = foreign_logs(logs)
    if reason:
        raise Refused(f"{logs} {reason}; it is emptied before a run, so move it or name other --results")
    return outputs


def prepare_logs(logs):
    """The run's logs directory, empty but for its marker: made fresh, or the files of an earlier run's removed one by
    one (foreign_logs checked it; the directory itself stays)."""
    if os.path.lexists(logs):
        reason = foreign_logs(logs)
        if reason:
            raise Refused(f"{logs} {reason}")
        for entry in os.listdir(logs):
            if entry != LOGS_MARKER:
                os.unlink(os.path.join(logs, entry))
        create_file(os.path.join(logs, LOGS_MARKER), logs_marker_data())  # round 2's line becomes JSON
        return
    os.makedirs(os.path.dirname(logs), exist_ok=True)
    os.mkdir(logs, 0o755)
    create_file(os.path.join(logs, LOGS_MARKER), logs_marker_data())


def logs_marker_data():
    return (json.dumps({"tool": TOOL, "uid": os.getuid(), "about": "logs of one run, replaced by the next"}) +
            "\n").encode()


def write_results(results_path, report):
    """Writes the report by creating a file beside results_path and renaming it into place, so nothing is written
    through a link; only where nothing is or over this tool's own results (checked again, just before). False, with
    the report printed, when something else appeared there meanwhile."""
    text = json.dumps(report, indent=2) + "\n"
    reason = foreign_results(results_path)
    if reason:
        print(f"::error::{results_path} {reason} now, so it was not replaced; the results follow")
        print(text)
        return False
    directory, name = os.path.split(results_path)
    # A name nobody else holds (`mkstemp`: O_EXCL, random), so nothing already there is unlinked or written through,
    # and removed again unless the rename took it (merge-gate review of PR #26, round 3).
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=f".{name}.", suffix=".tmp")
    renamed = False
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(temporary, 0o644)
        os.replace(temporary, results_path)
        renamed = True
    finally:
        if not renamed:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
    return True


def known_flakes_list():
    """The known-flakes list beside this file: every entry, expired or not, since a flake past its date is still a
    flake."""
    return known_flakes.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "known-flakes.txt"))


def main(arguments):
    sys.stdout.reconfigure(line_buffering=True)  # progress, not a block at the end, when piped
    options = parse(arguments)
    try:
        source = git(os.getcwd(), "rev-parse", "--show-toplevel").strip()
    except Refused as error:
        print(f"::error::{error}")
        return 2
    try:
        key, name = repository(source)
        options.slots_dir = default_slots_dir(key, name)
        check_slots_dir(options.slots_dir, source, key)
        slots_directory(options.slots_dir, create=False)  # an existing root must already be private
    except Refused as error:
        print(f"::error::{error}")
        return 2
    if not options.mutants:
        try:
            return report_clean(options.slots_dir)
        except Refused as error:
            print(f"::error::{error}")
            return 2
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
        flakes = known_flakes_list()
    except known_flakes.ListError as error:
        print(f"::error::the known-flakes list cannot be read, so a kill cannot be told from a known flake: {error}")
        return 2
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

    # Every filter runs unmutated first: a filter whose tests fail without the mutant would otherwise record a kill that
    # never happened (`--baseline` is accepted, and changes nothing).
    filters = sorted({m["filter"] for m in runnable})
    if not runnable:
        print(table([(r["name"], r["status"], r["detail"]) for r in results.values()], ("mutant", "status", "detail")))
        print("::error::no mutant can run")
        return 1
    results_path = os.path.abspath(options.results)
    logs = os.path.splitext(results_path)[0] + ".logs"
    try:
        outputs = check_outputs(source, tree, results_path, logs)
        prepare_logs(logs)
    except Refused as error:
        print(f"::error::{error}")
        return 2
    before = source_state(source, files, outputs)
    runner = Runner(options, source, head, tree, logs, key=key, name=name, flakes=flakes)
    tasks = max(1, len(runnable), len(filters))
    wanted = max(1, min(options.jobs or default_jobs(os.cpu_count()), tasks))
    # Lock the free warm slots first, so the plan counts only those this run holds. This makes the private root.
    try:
        runner.take_slots(options.slots_dir, wanted, new=False)
        jobs, note = plan_jobs(wanted, os.cpu_count(), shutil.disk_usage(options.slots_dir).free, options.copy_size,
                               options.reserve, tasks, warm=len(runner.slots))
    except Refused as error:
        runner.release_slots()  # no directory is removed: the root and the repository's are the tool's, and stay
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
    cleaned = 0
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
        places = {m["name"]: number for number, m in enumerate(mutants, 1)}
        for result in runner.pool([lambda m=m: runner.run_mutant(m, originals[m["file"]], places[m["name"]])
                                   for m in runnable]):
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
        after = source_state(source, files, outputs)
        unchanged = after == before
        report = {
            "tool": TOOL,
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
        written = write_results(results_path, report)
        if options.clean_slots:
            cleaned = report_clean(options.slots_dir)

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
    if not written:
        return 2
    # Exit 0 only for a run that killed every mutant: a mutant that survived, or that reached no verdict (ERROR,
    # BUILD-FAILED, TIMEOUT), is a check not passed, and whoever reads only `$?` must see that (merge-gate review of
    # PR #26).
    survived = [r["name"] for r in report["mutants"] if r["status"] == SURVIVED]
    undecided = [f"{r['name']} ({r['status']})" for r in report["mutants"] if r["status"] in NO_VERDICT]
    if options.report_only:
        return cleaned
    if survived:
        print(f"::error::{len(survived)} mutants survived: {', '.join(survived)}")
    if undecided:
        print(f"::error::{len(undecided)} mutants reached no verdict: {', '.join(undecided)}")
    return 1 if survived or undecided or cleaned else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
