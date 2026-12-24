"""Re-runs the package tests that failed, once, and reports each that passed only on its re-run (`mise run test` and
`test:adversarial`, through rerun.sh; not a task itself: mise runs only executable files).

    python3 -I rerun.py plan --log <first run's output> --xunit <its --xunit-output file> --ids <file to write>
    python3 -I rerun.py report --ids <file> --log <re-run's output> --xunit <its --xunit-output file>
                               --status <re-run's exit status> --label <name> --out <flaky-tests.txt>
                               --known-flakes <known-flakes.txt>
    python3 -I rerun.py skipped --xunit <first run's --xunit-output file> --target <test target>
    python3 -I rerun.py required --xunit <first run's --xunit-output file> --list <required-suites.txt>
                                 --platform <uname -s>

The rule (CLAUDE.md, "Flaky tests are bugs"): package tests flake too (a month of runs found four), so a failed test
is run once more, alone. A pass then leaves the task green only for a test the known-flakes list
(known-flakes.txt, read through known_flakes.py) names with the branch or issue fixing its root cause; any other
test that passed only on its re-run fails the task, as does a listed test whose entry is more than 14 days old
(known_flakes.py), and an adversarial (WatchwordAdversarialTests) test always does:
its re-run is diagnosis ("failed, then passed alone"), never a pass, because a nondeterministic failure of a security
test may be the violation it exists to catch. Every test that needed the re-run is reported, listed or not, the same
three ways as the app tests' retry: a `Flaky test` annotation (`::warning` for a listed test, `::error` otherwise), a
"Flaky tests (passed only on retry)" section in $GITHUB_STEP_SUMMARY, and the --out file. A second failure fails.

`plan` names the failed tests from the xUnit files `swift test --xunit-output <file>` writes: <file> for XCTest and
<file stem>-swift-testing.xml for Swift Testing, whose console output names a test only by its display name, which
`--filter` does not match. It prints one `--filter` regex that selects exactly those tests (each anchored on its
module, types and function) and writes their identifiers to --ids. It refuses (exit 3, the reason on stderr, nothing
re-run) unless it can account for the whole failure: every Swift Testing run that started finished (a crash ends a
run without its summary line, and the crashed test is then in no file), the console's failed Swift Testing tests are
as many as the file's, every target swift's closing note says "reported failures" has a failed test named, at least
one test failed, and no more than --max (20) did: more is a breakage, not a flake. Re-running what it can name while
something else failed would pass and hide the rest.

`report` reads the re-run's xUnit files: each identifier must be there and have passed (not failed, not skipped), the
re-run must have exited 0 and every Swift Testing run in it finished. Exit 0 then, after reporting, if every retried
test is listed in --known-flakes and none is adversarial; 1 otherwise, naming what failed again or why a pass does not
count. A list that cannot be read or parsed is an error, never an empty list.

`skipped` is `test`'s check that no test of the security suite was skipped, which `test:adversarial` makes on its
console output: exit 1 if one was, or if the file cannot show that none was.

`required` is `test`'s check that each suite required-suites.txt names for this platform ran: exit 1 unless a test of each
is in the files as run, and none as skipped but those the list names.
Standard library only; Python 3.9.
"""

import argparse
import importlib.util
import os
import re
import sys
import xml.etree.ElementTree as ElementTree


def load_known_flakes_module():
    """known_flakes.py beside this file, by path: under `python3 -I` the script's directory is not on sys.path."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_flakes.py")
    specification = importlib.util.spec_from_file_location("known_flakes", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


known_flakes = load_known_flakes_module()

MAX_XML_BYTES = 64 << 20
MAX_LOG_BYTES = 256 << 20
STARTED = re.compile(r"Test run started\.")
FINISHED = re.compile(r"Test run with [0-9]+ tests?( in [0-9]+ suites?)? (passed|failed) after ")
# `✘ Test "a sentence" failed after 0.001 seconds with 1 issue.` or `✘ Test unlock() failed after …`, never a suite's
# line or the run's, nor a passing test whose title has the words: one per failed test, parameterised or not.
TEST_FAILED = re.compile(
    r'^[^\w"]*Test (?!run with ).* failed after [0-9]+(\.[0-9]+)? seconds( with [0-9]+ issues?[^"]*)?\.$')
COLOUR = re.compile(r"\x1b\[[0-9;]*m")
# swift's summary after the run: "Note: Some test targets reported failures:", then "  - <target> (<framework>)".
NOTE = re.compile(r"Some test targets reported failures:$")
TARGET = re.compile(r"^\s+- ([A-Za-z_][A-Za-z0-9_]*) \((XCTest|Swift Testing)\)$")
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
FUNCTION = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\((?:[A-Za-z0-9_]*:)*\))?$")


class Unaccounted(Exception):
    """The failure cannot be pinned to named tests: nothing is re-run."""


def swift_testing_file(xunit):
    stem, extension = os.path.splitext(xunit)
    return f"{stem}-swift-testing{extension}"


def read_cases(path):
    """[(classname, name, outcome)] from one xUnit file, outcome "failed", "skipped" or "passed"; None if there is no
    file."""
    if not os.path.exists(path):
        return None
    if os.path.getsize(path) > MAX_XML_BYTES:
        raise Unaccounted(f"{path} is larger than {MAX_XML_BYTES} bytes")
    try:
        root = ElementTree.parse(path).getroot()
    except (ElementTree.ParseError, OSError) as error:
        raise Unaccounted(f"{path} cannot be read: {error}")
    cases = []
    for case in root.iter("testcase"):
        if case.find("failure") is not None or case.find("error") is not None:
            outcome = "failed"
        elif case.find("skipped") is not None:
            outcome = "skipped"
        else:
            outcome = "passed"
        cases.append((case.get("classname", ""), case.get("name", ""), outcome))
    return cases


def identifier(classname, name, framework):
    """(identifier, --filter regex) for a test case, or Unaccounted for a name this cannot select exactly."""
    parts = classname.split(".")
    if len(parts) < 2 or not all(IDENTIFIER.match(part) for part in parts):
        raise Unaccounted(f"cannot select test {classname!r} {name!r} exactly")
    if framework == "XCTest":
        if not IDENTIFIER.match(name):
            raise Unaccounted(f"cannot select XCTest test {classname}/{name} exactly")
        return f"{classname}/{name}", "^" + re.escape(classname) + "/" + re.escape(name) + "$"
    if not FUNCTION.match(name):
        raise Unaccounted(f"cannot select Swift Testing test {classname}/{name} exactly")
    module, types = parts[0], parts[1:]
    # Swift Testing's identifier separates nested types with `.` or `/` depending on the version: allow either.
    return (f"{classname}/{name}",
            "^" + re.escape(module) + r"\." + "[./]".join(re.escape(t) for t in types) + "/" + re.escape(name))


def console(path):
    """(Swift Testing runs started, runs finished, failed Swift Testing tests, {(target, framework)} the summary says
    reported failures) from a run's output."""
    if not os.path.isfile(path) or os.path.getsize(path) > MAX_LOG_BYTES:
        raise Unaccounted(f"{path} cannot be read")
    started = finished = failed = 0
    targets = set()
    in_note = False
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = COLOUR.sub("", line).rstrip("\n")
            started += bool(STARTED.search(line))
            finished += bool(FINISHED.search(line))
            failed += bool(TEST_FAILED.search(line))
            reported = TARGET.match(line)
            if in_note and reported:
                targets.add((reported.group(1), reported.group(2)))
                continue
            in_note = NOTE.search(line) is not None
    return started, finished, failed, targets


def failed_tests(log, xunit):
    """[(identifier, regex)] of every failed test, or Unaccounted."""
    started, finished, console_failed, targets = console(log)
    if started != finished:
        raise Unaccounted(f"{started - finished} of {started} Swift Testing runs did not finish (a crash?)")
    found = []
    named = {"XCTest": 0, "Swift Testing": 0}
    modules = set()
    for framework, path in (("XCTest", xunit), ("Swift Testing", swift_testing_file(xunit))):
        for classname, name, outcome in read_cases(path) or []:
            if outcome == "failed":
                found.append(identifier(classname, name, framework))
                named[framework] += 1
                modules.add((classname.split(".")[0], framework))
    if console_failed != named["Swift Testing"]:
        raise Unaccounted(f"the output shows {console_failed} failed Swift Testing tests and the xUnit file names "
                          f"{named['Swift Testing']}")
    # swift's own summary of which targets failed: each must be accounted for by a failed test the files name.
    unnamed = sorted(targets - modules)
    if unnamed:
        target, framework = unnamed[0]
        raise Unaccounted(f"{target} ({framework}) reported failures, and no failed test of it is named")
    return sorted(set(found))


def plan(arguments):
    try:
        tests = failed_tests(arguments.log, arguments.xunit)
        if not tests:
            raise Unaccounted("no failed test is named (a build failure, or a failure outside any test)")
        if len(tests) > arguments.max:
            raise Unaccounted(f"{len(tests)} tests failed, more than the {arguments.max} a re-run is for")
    except Unaccounted as error:
        sys.stderr.write(f"{error}\n")
        return 3
    with open(arguments.ids, "w", encoding="utf-8") as handle:
        for test, _ in tests:
            handle.write(test + "\n")
    print("|".join(f"({regex})" for _, regex in tests))
    return 0


def skipped(arguments):
    """No test of the target may have been skipped, read from the first run's Swift Testing xUnit file, which names each
    test's target where the console does not. A file that is missing, unreadable or names no test of the target fails:
    it is evidence of nothing.

    What it cannot see: a test that cancels itself while it runs (Swift Testing's `Test.cancel`) is written to that file
    as passed. `audit:unsafe` refuses one."""
    path = swift_testing_file(arguments.xunit)
    try:
        cases = [(f"{classname}/{name}", outcome) for classname, name, outcome in read_cases(path) or []
                 if classname.split(".")[0] == arguments.target]
    except Unaccounted as error:
        print(f"::error::whether a test of {arguments.target} was skipped cannot be read: {error}")
        return 1
    if not cases:
        print(f"::error::{path} names no test of {arguments.target}, so whether one was skipped cannot be read")
        return 1
    found = sorted({test for test, outcome in cases if outcome == "skipped"})
    for test in found:
        print(f"::error::{command_data(f'{test} was skipped; the security suite runs whole or the run fails')}")
    if not found:
        print(f"No test of {arguments.target} was skipped ({len(cases)} ran).")
    return 1 if found else 0


# `<linux|darwin>[, may skip <test>...]: <target>.<type>`, named as the xUnit files name each test and its suite.
REQUIRED_FORM = "<linux|darwin>[, may skip <test()>...]: <target>.<type>"
REQUIRED_SUITE = re.compile(r"^(linux|darwin)(?:, may skip((?: [A-Za-z0-9_]+\([A-Za-z0-9_:]*\))+))?"
                            r": ([A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_.]*)$")


def read_required(path):
    """[(platform, the tests that may be skipped, suite)] in the list, which must be whole: a line in another form or a
    suite named twice is an error, since each could be a suite that nobody asks for."""
    try:
        with open(path, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines() if line and not line.startswith("#")]
    except (OSError, UnicodeDecodeError) as error:
        raise Unaccounted(f"it cannot be read: {error}")
    found = []
    for line in lines:
        match = REQUIRED_SUITE.match(line)
        if match is None:
            raise Unaccounted(f"expected `{REQUIRED_FORM}`, found: {line}")
        found.append((match.group(1), (match.group(2) or "").split(), match.group(3)))
    if len({(platform, suite) for platform, _, suite in found}) != len(found):
        raise Unaccounted("it names a suite twice")
    return found


def required(arguments):
    """Each suite the list names for this platform must have run a test and skipped none but those it names. The console
    says less: it prints `Suite "…" passed` for a suite whose tests are all disabled, and names a skipped test by its
    title alone.

    A failed test counts as run: `test` gets this far with one only if it passed its re-run as a listed flake."""
    platform = arguments.platform.lower()
    try:
        suites = read_required(arguments.list)
    except Unaccounted as error:
        print(f"::error::required-suites.txt: {command_data(str(error))}")
        return 1
    try:
        cases = [case for path in (arguments.xunit, swift_testing_file(arguments.xunit)) for case in read_cases(path) or []]
    except Unaccounted as error:
        print(f"::error::whether the suites this platform requires ran cannot be read: {error}")
        return 1
    count = missing = 0
    for place, may_skip, suite in suites:
        if place != platform:
            print(f"Not required on {platform}: {suite} ({place})")
            continue
        count += 1
        outcomes = [(name, outcome) for classname, name, outcome in cases if classname == suite]
        skipped_tests = sorted({name for name, outcome in outcomes if outcome == "skipped"} - set(may_skip))
        why = None
        if skipped_tests:
            why = f"skipped {', '.join(skipped_tests)}"
        elif len(outcomes) == sum(outcome == "skipped" for _, outcome in outcomes):
            why = "ran no test"
        if why is not None:
            missing += 1
            print(f"::error::{command_data(f'{suite}, which this platform requires (required-suites.txt), {why}')}")
    if not count:
        print(f"::error::required-suites.txt names no suite for {platform}")
        return 1
    if not missing:
        print(f"Every suite {platform} requires ran ({count}).")
    return 1 if missing else 0


def command_data(text):
    """Text as the data of a workflow command, which ends at a newline (docs.github.com, workflow commands)."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def report(arguments):
    with open(arguments.ids, encoding="utf-8") as handle:
        wanted = [line.strip() for line in handle if line.strip()]
    outcome = {test: "did not run again" for test in wanted}
    try:
        started, finished, _, _ = console(arguments.log)
        for path in (arguments.xunit, swift_testing_file(arguments.xunit)):
            for classname, name, result in read_cases(path) or []:
                key = f"{classname}/{name}"
                if key in outcome and outcome[key] != "failed again":
                    outcome[key] = {"failed": "failed again", "skipped": "was skipped", "passed": "passed"}[result]
    except Unaccounted as error:
        print(f"::error::{arguments.label}: the re-run cannot be read: {error}")
        return 1
    passed = [test for test in wanted if outcome[test] == "passed"]
    if arguments.status != 0 or started != finished or len(passed) != len(wanted):
        for test in wanted:
            if outcome[test] != "passed":
                print(f"::error::{command_data(f'{arguments.label}: {test} {outcome[test]} on its re-run')}")
        if arguments.status != 0 and len(passed) == len(wanted):
            print(f"::error::{arguments.label}: the re-run exited {arguments.status}")
        if started != finished:
            print(f"::error::{arguments.label}: a Swift Testing run in the re-run did not finish")
        return 1
    with open(arguments.out, "a", encoding="utf-8") as handle:
        for test in passed:
            handle.write(f"{arguments.label}: {test}\n")
    try:
        entries = known_flakes.load(arguments.known_flakes)
        problem = None
    except known_flakes.ListError as error:
        entries, problem = {}, str(error)
    listed, refused = [], []
    for test in passed:
        entry = known_flakes.find(entries, test)
        if known_flakes.is_adversarial(test):
            refused.append((test, "an adversarial (security) test: it failed, then passed when run alone, and a re-run "
                                  "never passes a security test. Find the root cause: a nondeterministic failure here "
                                  "may be the violation the test checks for"))
        elif entry is None:
            listing = os.path.normpath(arguments.known_flakes)
            refused.append((test, f"it is not in {listing}. Fix it at its root cause, or add it there with the "
                                  "branch or issue that fixes it (CLAUDE.md, \"Flaky tests are bugs\")"))
        elif known_flakes.expired(entry):
            refused.append((test, "an entry past its date: " + known_flakes.expiry_message(test, entry)))
        else:
            listed.append((test, entry.cause))
    if problem:
        print(f"::error::{command_data(f'{arguments.label}: the known-flakes list cannot be used: {problem}')}")
    for test, cause in listed:
        message = f"{arguments.label}: {test} passed only on retry (a known flake; root cause: {cause})"
        print(f"::warning title=Flaky test::{command_data(message)}")
    for test, reason in refused:
        message = f"{arguments.label}: {test} passed only on retry, which does not count: {reason}"
        print(f"::error title=Flaky test::{command_data(message)}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"### Flaky tests (passed only on retry): {arguments.label}\n\n")
            handle.write("A flaky test is a bug: fix it at its root cause (CLAUDE.md, \"Flaky tests are bugs\"). A "
                         "retried pass counts only for a test in the known-flakes list, never an adversarial one.\n\n")
            for test, cause in listed:
                handle.write(f"- `{test}`: known flake, root cause `{cause}`\n")
            for test, _ in refused:
                if known_flakes.is_adversarial(test):
                    kind = "adversarial: fails the run"
                elif known_flakes.find(entries, test) is not None:
                    kind = "listed, but its entry has expired: fails the run"
                else:
                    kind = "not listed: fails the run"
                handle.write(f"- `{test}`: **{kind}**\n")
            handle.write("\n")
    return 1 if refused else 0


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    planning = commands.add_parser("plan")
    planning.add_argument("--log", required=True)
    planning.add_argument("--xunit", required=True)
    planning.add_argument("--ids", required=True)
    planning.add_argument("--max", type=int, default=20)
    reporting = commands.add_parser("report")
    reporting.add_argument("--ids", required=True)
    reporting.add_argument("--log", required=True)
    reporting.add_argument("--xunit", required=True)
    reporting.add_argument("--status", type=int, required=True)
    reporting.add_argument("--label", required=True)
    reporting.add_argument("--out", required=True)
    reporting.add_argument("--known-flakes", required=True)
    skipping = commands.add_parser("skipped")
    skipping.add_argument("--xunit", required=True)
    skipping.add_argument("--target", required=True)
    requiring = commands.add_parser("required")
    requiring.add_argument("--xunit", required=True)
    requiring.add_argument("--list", required=True)
    requiring.add_argument("--platform", required=True)
    options = parser.parse_args(arguments)
    return {"plan": plan, "report": report, "skipped": skipped, "required": required}[options.command](options)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
