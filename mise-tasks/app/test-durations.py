"""Reports how long each UI test of one app:test run took against its execution-time allowance (data, not a task).

Usage: python3 -I test-durations.py --platform <name> --log <xcodebuild output> --out <test-durations.txt>
                                    [--default-allowance <seconds>] [--maximum-allowance <seconds>]
                                    [--warn-share <fraction>]

The rule (docs/04-test-plan.md §5.2): every UI test keeps a real margin under its allowance on the slowest CI leg, its
typical duration at most about a third of the allowance. A test drifting towards its allowance passes until the day
it does not (PR #32's sharing test: 643 s against 600, every step having succeeded), so each run's duration is put
beside its allowance here, where it can be seen while there is still a margin:

- one line per test run on standard output and appended to --out (which app:test empties at its start and CI uploads
  with the result bundles, TestResults/test-durations.txt): the test, its duration, its allowance, the share of it used,
  how many top-level XCUITest activities (`t = …s <activity>` lines) it made, and how many accessibility queries at any
  depth (`Find the …`, `Checking existence of …`, …), the measure of the query work a test does; durations and shares to
  one decimal, so that no margin is rounded away;
- `::warning title=UI test near its allowance::<platform>: <test> …`, once per test, naming every reason that applies: a
  run that ended used more than --warn-share of its allowance (a third by default, the rule's line; the warning gives
  that run's duration, share and allowance, the run that used the most), it ran into its allowance, or one of its runs
  ended with no result (its duration unknown, so nothing says it kept the margin; the warning says what ended it); each
  reason names the allowances of its own runs;
- the same warning, once per test, for a test that printed an allowance above --maximum-allowance, giving the number it
  printed;
- a "UI-test durations" section appended to $GITHUB_STEP_SUMMARY, when it is set: per test the median and the longest
  duration, the allowance (a range where runs differed) and the largest share, the last two each the most of any run,
  not always one run's.

Where it reads: xcodebuild's output, which app:test keeps beside the bundle (<results>/<platform>.log). A run begins at
`Test Case '-[Module.Class test]' started` and ends at its `passed`/`failed (N seconds)` line, N a decimal number (a
`skipped` one is left out, and one whose N is not a number is no result line), at `exceeded execution time allowance`
(counted as the whole allowance), or with no result at the next test's start, the runner's restart or the log's end (no
duration: counted as unknown). Its allowance is, in this order: the one xcodebuild names for a run it stopped (`exceeded
execution time allowance of N minutes`), its own word for the limit; the one the test printed (`ALLOWANCE <seconds>
[-[Class test]]`, from `allowance(_:)` in Apps/UITests/Shared/UIQuery.swift), rounded up to a whole minute and at least
60 s, as XCTest rounds `executionTimeAllowance`; or, for a run that printed none, --default-allowance (app:test's
`-default-test-execution-time-allowance`), which is an assumption (every test prints its line at the start of setUp, so
a missing one was lost) and is said to be one. A printed or assumed allowance is never more than --maximum-allowance
(app:test's `-maximum-test-execution-time-allowance`): xcodebuild holds every test to that ceiling whatever it asked
for, so a printed 1800 is measured against 600, the limit the run really had.

Everything read is a test run's output: the file is capped, links are not followed, names are cut to one line and
escaped before they reach a workflow command or Markdown. Exits 0 unless its arguments are wrong (a file it cannot
write, --out or the job summary, is a warning, and so is an unexpected error): the exit status of app:test is
xcodebuild's. The warning for an allowance above --maximum-allowance is for one a test printed, never the default.
"""

import argparse
import math
import os
import re
import statistics
import sys

MAX_LOG_BYTES = 256 << 20
MAX_NAME = 300
# `Test Case '-[WatchwordUITests.VaultSharingTests testInvite]' started (Iteration 1 of 2).`
STARTED = re.compile(r"Test Case '-\[(?:[^\s.\]]+\.)?([^\s\]]+) ([^\s\]]+)\]' started")
# `Test Case '-[WatchwordUITests.VaultSharingTests testInvite]' passed (225.468 seconds).`
ENDED = re.compile(
    r"Test Case '-\[(?:[^\s.\]]+\.)?([^\s\]]+) ([^\s\]]+)\]' (passed|failed|skipped) \(([0-9]+(?:\.[0-9]+)?) seconds\)")
# `Test case 'VaultSharingTests.testInvite()' passed on 'iPhone 17 - Watchword (123)' (225.4 seconds)`
CURRENT = re.compile(
    r"Test [Cc]ase '([^'\s.]+)\.([^'\s.(]+)\(\)' (passed|failed|skipped) on '[^']*' \(([0-9]+(?:\.[0-9]+)?) seconds\)")
# `Test Case '-[WatchwordUITests.VaultSharingTests testInvite]' exceeded execution time allowance of 10 minutes.`: the
# limit the run had, in xcodebuild's own words, which no lost or late ALLOWANCE line can change.
EXCEEDED = re.compile(
    r"Test Case '-\[(?:[^\s.\]]+\.)?([^\s\]]+) ([^\s\]]+)\]' exceeded execution time allowance"
    r"(?: of ([0-9]{1,4}) minutes?\b)?")
RESTARTED = "Restarting after unexpected exit, crash, or test timeout"
# `ALLOWANCE 600 [-[VaultSharingTests testInvite]]`, printed by the test's setUp.
ALLOWANCE = re.compile(r"(?:^|\s)ALLOWANCE ([0-9]{1,6}) \[-\[(?:[^\s.\]]+\.)?([^\s\]]+) ([^\s\]]+)\]\]")
# A top-level activity: `    t =    37.95s Checking existence of …`. A nested one has more spaces after the `s`.
ACTIVITY = re.compile(r"(?:^|\s)t =\s+[0-9.]+s \S")
# A query of the app's accessibility tree, at any depth (a tap begins with one of its own): what each step costs.
QUERY = re.compile(
    r"(?:^|\s)t =\s+[0-9.]+s\s+(?:Find the |Checking existence of |Get all elements|Get number of matches"
    r"|Requesting snapshot)")


class Run:
    def __init__(self, name):
        self.name = name
        self.duration = None  # seconds, or None when the run ended with no result line
        self.exceeded = False
        self.activities = 0
        self.queries = 0
        self.allowance = None  # as printed, before the ceiling
        self.stated = None  # seconds, from xcodebuild's own `exceeded … of N minutes` line
        self.cut = None  # for a run with no result: what ended it (the next test's start, a restart, the log's end)


def one_line(text):
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    return text if len(text) <= MAX_NAME else text[:MAX_NAME] + "…"


def command_data(text):
    """Text as the data of a workflow command, which ends at a newline (docs.github.com, workflow commands)."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def read_runs(path):
    """Every test run in xcodebuild's output, in order, or None if the file cannot be read."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_LOG_BYTES:
            return None
    except OSError:
        return None
    runs, running, allowances = [], None, {}

    def finish(run, cut=None):
        run.cut = cut
        if run.allowance is None:
            run.allowance = allowances.get(run.name)
        runs.append(run)

    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = STARTED.search(line)
                if match:
                    if running:  # a start with no end: the runner moved on without a result line
                        finish(running, "the next test started")
                    running = Run("{}/{}".format(*match.groups()))
                    continue
                match = ALLOWANCE.search(line)
                if match:
                    seconds, case, test = match.groups()
                    name = f"{case}/{test}"
                    allowances[name] = int(seconds)
                    if running and running.name == name:
                        running.allowance = int(seconds)
                    continue
                match = ENDED.search(line) or CURRENT.search(line)
                if match:
                    case, test, outcome, seconds = match.groups()
                    name = f"{case}/{test}"
                    # A result line of a test not running here is a re-print (app:diagnose's summary), not a run.
                    if running and running.name == name:
                        running.duration = float(seconds)
                        if outcome != "skipped":  # a skipped test did none of its work: nothing to measure
                            finish(running)
                        running = None
                    continue
                match = EXCEEDED.search(line)
                if match:
                    case, test, minutes = match.groups()
                    name = f"{case}/{test}"
                    if running and running.name == name:
                        running.exceeded = True
                        if minutes is not None:
                            running.stated = int(minutes) * 60
                        finish(running)
                        running = None
                    continue
                if RESTARTED in line and running:
                    finish(running, "the runner restarted")
                    running = None
                    continue
                if running and ACTIVITY.search(line):
                    running.activities += 1
                if running and QUERY.search(line):
                    running.queries += 1
    except OSError:
        return None
    if running:
        finish(running, "the log ends")
    return runs


def describe(seconds):
    """Seconds to one decimal, without a trailing ".0": 250 s, 200.4 s. Never rounded to a whole number, which made a
    599.6 s pass read "600 s of 600 s" and hid a share just over the line (review of PR #33, round 18, L3)."""
    text = f"{seconds:.1f}"
    return (text[:-2] if text.endswith(".0") else text) + " s"


def percent(share):
    """A share to one decimal (41.7%), for the same reason as describe."""
    return f"{share:.1%}"


def allowances(limits):
    """(seconds, assumed) pairs as a phrase, each allowance once: "600 s allowance", "300 s and 600 s allowances" for
    runs that differed, and what was assumed for a run that printed none and was not stopped by xcodebuild."""
    named = [describe(each) for each in sorted({seconds for seconds, _ in limits})]
    phrase = f"{named[0]} allowance" if len(named) == 1 else f"{', '.join(named[:-1])} and {named[-1]} allowances"
    if any(assumed for _, assumed in limits):
        phrase += " (assumed for a run that printed none)"
    return phrase


def as_xctest_holds(seconds):
    """The allowance XCTest applies for a printed one: `executionTimeAllowance` is rounded up to a whole minute, and
    never less than one (Apple's documentation of the property). `allowance(_:)` refuses anything but whole minutes, so
    this changes only a number that got past it, a printed 0 or 90 included."""
    return max(60, math.ceil(seconds / 60) * 60)


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--platform", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--default-allowance", type=int, default=600)
    parser.add_argument("--maximum-allowance", type=int, default=600)
    parser.add_argument("--warn-share", type=float, default=1 / 3)
    options = parser.parse_args(arguments)
    if options.default_allowance <= 0 or options.maximum_allowance <= 0 or not 0 < options.warn_share <= 1:
        parser.error("--default-allowance and --maximum-allowance must be positive and --warn-share in (0, 1]")
    platform = one_line(options.platform)
    try:
        return report(options, platform)
    except Exception as error:  # noqa: BLE001 - app:test's status is xcodebuild's; this report only informs it.
        print(f"::warning::{command_data(platform)}: test-durations.py stopped on an unexpected {type(error).__name__}")
        return 0


def report(options, platform):
    """Reads the log, prints and writes the report; see the module's docstring."""

    runs = read_runs(options.log)
    if runs is None:
        print(f"::warning title=UI test near its allowance::{command_data(platform)}: could not read xcodebuild's "
              "output, so no test's duration was set against its allowance")
        return 0
    if not runs:
        print(f"{platform}: no test ran, so no duration to report")
        return 0

    lines, worst, order = [], {}, []
    for run in runs:
        name = one_line(run.name)
        # The limit the run had: xcodebuild's own word for a run it stopped, then the printed allowance as XCTest holds
        # it, then the default, which is an assumption (the line is printed at the start of setUp, so missing means
        # lost) and is said to be one (review of PR #33, round 18, L1).
        assumed = run.stated is None and run.allowance is None
        if run.stated is not None:
            allowance = run.stated
        else:
            asked = options.default_allowance if assumed else as_xctest_holds(run.allowance)
            allowance = min(asked, options.maximum_allowance)
        limit = (allowance, assumed)
        if run.exceeded:
            took, share, said = allowance, None, f"exceeded its {allowances([limit])}"
        elif run.duration is None:
            took, share, said = None, None, f"ended with no result ({allowances([limit])})"
        else:
            took, share = run.duration, run.duration / allowance
            said = f"{describe(run.duration)} of {describe(allowance)} ({percent(share)})"
            if assumed:
                said += ", allowance assumed (the run printed none)"
        lines.append(f"{platform}: {name} {said}, {run.activities} activities, {run.queries} queries")
        if name not in worst:
            # Each reason keeps the limits of its own runs, so no clause gives one run's allowance beside another run's
            # outcome (review of PR #33, rounds 17 and 18): a test's runs can differ (a printed line lost or late).
            worst[name] = {"took": [], "limits": [], "share": 0.0, "exceeded": [], "activities": [],
                           "queries": [], "unknown": [], "cuts": [], "asked": None, "slowest": None}
            order.append(name)
        entry = worst[name]
        entry["limits"].append(limit)
        entry["activities"].append(run.activities)
        entry["queries"].append(run.queries)
        if took is not None:
            entry["took"].append(took)
        if run.exceeded:
            entry["exceeded"].append(limit)
        elif run.duration is None:
            entry["unknown"].append(limit)
            if run.cut not in entry["cuts"]:
                entry["cuts"].append(run.cut)
        # Only an allowance the test printed: a default above the ceiling is bounded too, but no test asked for it.
        if run.allowance is not None and run.allowance > options.maximum_allowance:
            entry["asked"] = max(entry["asked"] or 0, run.allowance)
        if share is not None and share > entry["share"]:
            # The finished run the share is of, so the warning names one run's numbers, never another run's beside it.
            entry["share"], entry["slowest"] = share, (run.duration, limit)

    try:
        with open(options.out, "a", encoding="utf-8") as handle:
            for line in lines:
                handle.write(line + "\n")
    except OSError as error:
        print(f"::warning::{command_data(platform)}: test-durations.py could not write all of --out "
              f"({type(error).__name__}); every line is below")
    print(f"UI-test durations ({platform}), each against its allowance; the rule is at most "
          f"{percent(options.warn_share)} of it (docs/04-test-plan.md §5.2):")
    for line in lines:
        print(f"  {line}")

    over = [name for name in order
            if worst[name]["exceeded"] or worst[name]["share"] > options.warn_share or worst[name]["unknown"]]
    for name in over:
        # One warning per test, naming every reason that applies: a test can both run long and lose a run.
        entry = worst[name]
        details = []
        if entry["exceeded"]:
            details.append(f"exceeded its {allowances(entry['exceeded'])}")
        if entry["share"] > options.warn_share:
            took, limit = entry["slowest"]
            details.append(f"took {describe(took)} ({percent(entry['share'])}) of its {allowances([limit])}")
        if entry["unknown"]:
            lost = len(entry["unknown"])
            runs_said = "a run" if lost == 1 else f"{lost} runs"
            details.append(f"ended with no result ({runs_said}: {', '.join(entry['cuts'])}); its duration is "
                           f"unknown, so nothing shows it kept its margin under its {allowances(entry['unknown'])}")
        print(f"::warning title=UI test near its allowance::{command_data(platform)}: {command_data(name)} "
              f"{'; and '.join(details)}; the rule is at most {percent(options.warn_share)} "
              "(docs/04-test-plan.md §5.2)")
    # A number above the ceiling is refused where it is written (`allowance(_:)`); one that got through anyway is
    # said here, because the run was measured against the ceiling, not against what the test asked for.
    for name in order:
        entry = worst[name]
        if entry["asked"] is not None:
            print(f"::warning title=UI test near its allowance::{command_data(platform)}: {command_data(name)} "
                  f"printed an allowance of {describe(entry['asked'])}, above xcodebuild's ceiling of "
                  f"{describe(options.maximum_allowance)}, so it is measured against the ceiling, the limit it had; "
                  "the allowance is never raised (docs/04-test-plan.md §5.2)")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            write_summary(summary, platform, options, order, worst, over)
        except OSError as error:
            print(f"::warning::{command_data(platform)}: test-durations.py could not write the job summary "
                  f"({type(error).__name__})")
    return 0


def write_summary(summary, platform, options, order, worst, over):
    """Appends the "UI-test durations" section to the job summary at summary."""
    with open(summary, "a", encoding="utf-8") as handle:
        handle.write(f"\n### UI-test durations: {platform}\n\n")
        handle.write(f"Each test against its execution-time allowance. The rule is at most "
                     f"{percent(options.warn_share)} (docs/04-test-plan.md §5.2); "
                     f"{len(over)} of {len(order)} tests went over it or ended with no result. Longest and "
                     "Largest share are each the most of any run, of a test's runs not always the same one.\n\n")
        handle.write("| Test | Runs | Typical | Longest | Allowance | Largest share | Activities | Queries |\n")
        handle.write("|---|---|---|---|---|---|---|---|\n")
        for name in order:
            entry = worst[name]
            typical = describe(statistics.median(entry["took"])) if entry["took"] else "?"
            longest = describe(max(entry["took"])) if entry["took"] else "?"
            if entry["exceeded"]:
                share = "exceeded"
            elif not entry["took"]:
                share = "unknown"
            else:
                share = percent(entry["share"])
            if entry["unknown"] and entry["took"]:
                share += f", {len(entry['unknown'])} unknown"  # the largest of the runs that ended, not of them all
            mark = " ⚠" if name in over else ""
            seconds = [limit for limit, _ in entry["limits"]]
            low, high = min(seconds), max(seconds)
            allowance = describe(low) if low == high else f"{describe(low)[:-2]} to {describe(high)}"
            assumed = sum(1 for _, guessed in entry["limits"] if guessed)
            if assumed:
                allowance += f" ({assumed} assumed)"
            handle.write(f"| `{name.replace('`', chr(39)).replace('|', '/')}`{mark} | {len(entry['activities'])} "
                         f"| {typical} | {longest} | {allowance} | {share} "
                         f"| {statistics.median(entry['activities']):.0f} "
                         f"| {statistics.median(entry['queries']):.0f} |\n")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
