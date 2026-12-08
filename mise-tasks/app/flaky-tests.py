"""Reports the tests of one app:test run that failed and then passed on their retry (data, not a task).

Usage: python3 -I flaky-tests.py --platform <name> --log <xcodebuild output> --out <flaky-tests.txt>
                                 [--tests <xcresulttool get test-results tests --compact output>]

app:test retries a failed test once (`-retry-tests-on-failure -test-iterations 2`) and passes when the retry does. A
retry is a safety net, not a fix (CLAUDE.md, "Flaky tests are bugs"), so each such test must be impossible to miss:

- `::warning title=Flaky test::<platform>: <identifier> passed only on retry`, one line each, which GitHub shows on the
  run and the pull request;
- a "Flaky tests (passed only on retry)" section appended to $GITHUB_STEP_SUMMARY, when it is set;
- `<platform>: <identifier>` lines appended to --out, which app:test empties at its start and CI uploads with the
  result bundles (TestResults/flaky-tests.txt).

Where it reads: the result bundle's test tree (Xcode 16's `xcresulttool get test-results tests`, which app:diagnose's
`get test-results summary` comes with). A test case's runs are its `Repetition` (or `Test Case Run`) nodes; a test with
a failed run and a passed run passed only on its retry, whatever order the runs are listed in. Where the bundle cannot
be read, xcodebuild's own output: `Test Case '-[Module.Class test]' failed (…)` and `Test case 'Class.test()' failed
on '…' (…)`, the same per test. Swift Testing's lines name a test by its display name, which is not an identifier, so
the fallback reads XCTest's only; the app's UI tests are XCTest. A run where neither source could be read says so in a
warning: no output is not "no flaky tests".

Everything read is a test run's output: files are capped, links are not followed, identifiers are cut to one line
and escaped before they reach a workflow command or Markdown. Exits 0 unless its arguments are wrong: the exit status
of app:test is xcodebuild's.
"""

import argparse
import json
import os
import re
import sys

MAX_TESTS_BYTES = 64 << 20
MAX_LOG_BYTES = 256 << 20
MAX_IDENTIFIER = 300
RUN_NODES = ("Repetition", "Test Case Run")
BUNDLE_NODES = ("Unit test bundle", "UI test bundle")
# `Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' failed (12.3 seconds).`
LEGACY = re.compile(r"Test Case '-\[([^\s.\]]+)\.([^\s\]]+) ([^\s\]]+)\]' (passed|failed) \(")
# `Test case 'OnboardingTests.testUnlock()' failed on 'My Mac - Watchword (123)' (12.3 seconds)`
CURRENT = re.compile(r"Test [Cc]ase '([^'\s]+)\.([^'\s.]+\([^'\s]*\))' (passed|failed) on '")
# A hang or a crash writes no result line (Xcode 27, mac-run 47997475827): the test exceeded its allowance, or the
# runner restarted while it ran, and the next launch goes on with other tests. Either is a failure of the test that
# was running.
# `Test Case '-[WatchwordUITests.VaultSharingTests testInvite]' started (Iteration 1 of 3).`
STARTED = re.compile(r"Test Case '-\[([^\s.\]]+)\.([^\s\]]+) ([^\s\]]+)\]' started")
# `Test Case '-[WatchwordUITests.VaultSharingTests testInvite]' exceeded execution time allowance of 10 minutes. …`
EXCEEDED = re.compile(r"Test Case '-\[([^\s.\]]+)\.([^\s\]]+) ([^\s\]]+)\]' exceeded execution time allowance")
RESTARTED = "Restarting after unexpected exit, crash, or test timeout"


def readable(path, limit):
    try:
        return not os.path.islink(path) and os.path.isfile(path) and os.path.getsize(path) <= limit
    except OSError:
        return False


def from_tests(path):
    """The identifiers of tests whose runs include a failure and a pass, or None if the file cannot be read."""
    if not readable(path, MAX_TESTS_BYTES):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("testNodes"), list):
        return None
    flaky = []
    stack = [(node, "") for node in reversed(document["testNodes"])]
    while stack:
        node, bundle = stack.pop()
        if not isinstance(node, dict):
            continue
        kind, children = node.get("nodeType"), node.get("children")
        children = children if isinstance(children, list) else []
        if kind in BUNDLE_NODES and isinstance(node.get("name"), str):
            bundle = node["name"]
        if kind == "Test Case":
            outcomes, runs = set(), list(children)
            while runs:
                run = runs.pop()
                if not isinstance(run, dict):
                    continue
                if run.get("nodeType") in RUN_NODES:
                    outcomes.add(run.get("result"))
                more = run.get("children")
                if isinstance(more, list) and run.get("nodeType") != "Test Case":
                    runs.extend(more)
            if {"Failed", "Passed"} <= outcomes:
                name = node.get("nodeIdentifier") or node.get("name")
                if isinstance(name, str):
                    flaky.append(f"{bundle}/{name}" if bundle else name)
            continue
        stack.extend((child, bundle) for child in reversed(children))
    return flaky


def from_log(path):
    """The same from xcodebuild's output, or None if it cannot be read or reports no test's result."""
    if not readable(path, MAX_LOG_BYTES):
        return None
    outcomes, order = {}, []
    running = None  # the test started and not yet ended, in the legacy form

    def record(identifier, outcome):
        if identifier not in outcomes:
            outcomes[identifier] = set()
            order.append(identifier)
        outcomes[identifier].add(outcome)

    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = LEGACY.search(line)
                if match:
                    module, case, test, outcome = match.groups()
                    record(f"{module}/{case}/{test}()", outcome)
                    running = None
                    continue
                match = CURRENT.search(line)
                if match:
                    case, test, outcome = match.groups()
                    record(f"{case}/{test}", outcome)
                    continue
                match = STARTED.search(line)
                if match:
                    running = "{}/{}/{}()".format(*match.groups())
                    continue
                match = EXCEEDED.search(line)
                if match:
                    record("{}/{}/{}()".format(*match.groups()), "failed")
                    continue
                if RESTARTED in line and running:
                    record(running, "failed")
                    running = None
    except OSError:
        return None
    if not order:  # no test's result at all: this output says nothing either way
        return None
    return [identifier for identifier in order if outcomes[identifier] == {"passed", "failed"}]


def one_line(text):
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    return text if len(text) <= MAX_IDENTIFIER else text[:MAX_IDENTIFIER] + "…"


def command_data(text):
    """Text as the data of a workflow command, which ends at a newline (docs.github.com, workflow commands)."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--platform", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--tests")
    options = parser.parse_args(arguments)
    platform = one_line(options.platform)

    flaky = from_tests(options.tests) if options.tests else None
    source = "the result bundle"
    if flaky is None:
        flaky = from_log(options.log)
        source = "xcodebuild's output"
        if flaky is None:
            print(f"::warning title=Flaky test::{command_data(platform)}: could not tell which tests passed only on "
                  "retry; neither the result bundle nor xcodebuild's output could be read")
            return 0
        print(f"{platform}: the result bundle's test tree could not be read; retries read from xcodebuild's output")
    flaky = list(dict.fromkeys(one_line(identifier) for identifier in flaky))

    if not flaky:
        print(f"{platform}: no test passed only on retry (read from {source})")
        return 0
    with open(options.out, "a", encoding="utf-8") as handle:
        for identifier in flaky:
            handle.write(f"{platform}: {identifier}\n")
    for identifier in flaky:
        print(f"::warning title=Flaky test::{command_data(f'{platform}: {identifier} passed only on retry')}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"\n### Flaky tests (passed only on retry): {platform}\n\n")
            handle.write("Each failed, then passed when retried. The retry is a safety net: fix each at its root cause "
                         "on its own branch (CLAUDE.md, \"Flaky tests are bugs\").\n\n")
            for identifier in flaky:
                handle.write(f"- `{identifier.replace('`', chr(39))}`\n")
    print(f"{platform}: {len(flaky)} tests passed only on retry (read from {source}); listed in {options.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
