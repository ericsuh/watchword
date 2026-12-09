"""Reports the tests of one app:test run that failed and then passed on their retry (data, not a task).

Usage: python3 -I flaky-tests.py --platform <name> --log <xcodebuild output> --out <flaky-tests.txt>
                                 --known-flakes <known-flakes.txt>
                                 [--tests <xcresulttool get test-results tests --compact output>]

app:test retries a failed test once (`-retry-tests-on-failure -test-iterations 2`). A retry is a safety net, not a
fix (CLAUDE.md, "Flaky tests are bugs"), so each such test must be impossible to miss, and its pass counts only if
the known-flakes list (mise-tasks/test/known-flakes.txt, read through known_flakes.py) names it with the branch or
issue fixing its root cause:

- `Flaky test` annotations, one each: `::warning` for a listed test, `::error` (the run fails) for any other, saying
  to fix it or list it with its root-cause branch;
- a "Flaky tests (passed only on retry)" section appended to $GITHUB_STEP_SUMMARY, when it is set;
- `<platform>: <identifier>` lines appended to --out, which app:test empties at its start and CI uploads with the
  result bundles (TestResults/flaky-tests.txt).

Where it reads, both, and it believes neither alone: the result bundle's test tree (Xcode 16's `xcresulttool get
test-results tests`), where a test case's runs are its `Repetition` (or `Test Case Run`) nodes and a test with a failed
run and a passed run passed only on its retry, whatever order the runs are listed in; and xcodebuild's own output:
`Test Case '-[Module.Class test]' failed (…)` and `Test case 'Class.test()' failed on '…' (…)`, the same per test (a
hang or a crash counts as a failure of the test that was running). app:test calls this only for a run with retries on,
and whether a retry happened is what the two sources are there to say, so both are required: a tree that is missing
(xcresulttool failed), is not JSON, holds no test case, or holds a node type outside Xcode's schema (a format this
parser does not know), and an output that is missing or names no test's result, each fails the run, whatever the
other source says (merge-gate review of PR #26, round 2: either alone let a format change pass a retried test in
silence). The report is their union. Where they disagree about a test both mention (one shows it failing then
passing, the other does not), the run fails: a parser that misreads Xcode's tree must not become "no test passed only
on retry". A test the output never mentions is no disagreement: Swift Testing's lines name a test by its display name,
which is not an identifier, so the output is read for XCTest's lines only (the app's UI tests are XCTest). Identifiers
are compared with the output's newer form, `Class/test()`, standing for the tree's `Bundle/Class/test()`.

Everything read is a test run's output: files are capped, links are not followed, identifiers are cut to one line
and escaped before they reach a workflow command or Markdown. Exits 0 when both sources were read, they agree, and
every test that needed the retry is a listed known flake whose entry is no more than 14 days old (known_flakes.py), 1
otherwise; app:test fails the platform's run on 1 (or 2, a usage error).
"""

import argparse
import importlib.util
import json
import os
import re
import sys


def load_known_flakes_module():
    """mise-tasks/test/known_flakes.py, by path: under `python3 -I` no script directory is on sys.path."""
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(os.path.dirname(here), "test", "known_flakes.py")
    specification = importlib.util.spec_from_file_location("known_flakes", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


known_flakes = load_known_flakes_module()

MAX_TESTS_BYTES = 64 << 20
MAX_LOG_BYTES = 256 << 20
MAX_IDENTIFIER = 300
RUN_NODES = ("Repetition", "Test Case Run")
BUNDLE_NODES = ("Unit test bundle", "UI test bundle")
# Every node type of Xcode's schema for `xcresulttool get test-results tests` (Xcode 16 and later). A node of any other
# type means the format moved, and a retry may sit under it unseen: the tree is then not read at all.
NODE_TYPES = frozenset((
    "Test Plan", "Unit test bundle", "UI test bundle", "Test Suite", "Test Case", "Device", "Test Plan Configuration",
    "Arguments", "Repetition", "Test Case Run", "Failure Message", "Source Code Reference", "Attachment",
    "Expression", "Test Value", "Runtime Warning"))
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
    """The identifiers of tests whose runs include a failure and a pass, or None if the file cannot be read or is not
    a tree this parser knows: no test case in it, or a node whose type is not in Xcode's schema."""
    if not readable(path, MAX_TESTS_BYTES):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("testNodes"), list):
        return None
    flaky, cases = [], 0
    stack = [(node, "") for node in reversed(document["testNodes"])]
    while stack:
        node, bundle = stack.pop()
        if not isinstance(node, dict) or node.get("nodeType") not in NODE_TYPES:
            return None
        kind, children = node.get("nodeType"), node.get("children")
        children = children if isinstance(children, list) else []
        if kind in BUNDLE_NODES and isinstance(node.get("name"), str):
            bundle = node["name"]
        if kind == "Test Case":
            cases += 1
            outcomes, runs = set(), list(children)
            while runs:
                run = runs.pop()
                if not isinstance(run, dict) or run.get("nodeType") not in NODE_TYPES:
                    return None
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
    return flaky if cases else None


def from_log(path):
    """(flaky identifiers, every identifier with a result) from xcodebuild's output, or None if it cannot be read or
    reports no test's result."""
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
    return [identifier for identifier in order if outcomes[identifier] == {"passed", "failed"}], set(order)


def same_test(tree_identifier, log_identifier):
    """The output's `Class/test()` (its newer form has no bundle) stands for the tree's `Bundle/Class/test()`."""
    return tree_identifier == log_identifier or tree_identifier.endswith("/" + log_identifier)


def combine(tree, log):
    """(union of the flaky tests, [disagreements]) of the tree's list and the output's (flaky, seen)."""
    flaky_in_log, seen_in_log = log
    union = list(tree)
    disagreements = []
    for identifier in flaky_in_log:
        if not any(same_test(test, identifier) for test in tree):
            union.append(identifier)
            disagreements.append(f"xcodebuild's output shows {identifier} failing, then passing; the result bundle "
                                 "does not")
    for test in tree:
        mentioned = any(same_test(test, identifier) for identifier in seen_in_log)
        if mentioned and not any(same_test(test, identifier) for identifier in flaky_in_log):
            disagreements.append(f"the result bundle shows {test} failing, then passing; xcodebuild's output does "
                                 "not")
    return union, disagreements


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
    parser.add_argument("--known-flakes", required=True)
    parser.add_argument("--tests")
    options = parser.parse_args(arguments)
    platform = one_line(options.platform)

    tree = from_tests(options.tests) if options.tests else None
    log = from_log(options.log)
    unread = []
    if tree is None:
        unread.append(f"the result bundle's test tree could not be read (xcresulttool failed: see "
                      f"{platform}.tests.err) or is in a form this report does not know (no test case, or a node type "
                      f"outside Xcode's schema: compare {platform}.tests.json with flaky-tests.py)")
    if log is None:
        unread.append("xcodebuild's output is missing or names no test's result")
    if unread:
        for reason in unread:
            message = f"{platform}: could not tell which tests passed only on retry: {reason}"
            print(f"::error title=Flaky test::{command_data(message)}")
        # What the one source that could be read shows is still reported, so that no retried pass goes unseen.
        shown = list(dict.fromkeys(one_line(identifier) for identifier in (tree if log is None else log[0]) or ()))
        with open(options.out, "a", encoding="utf-8") as handle:
            for identifier in shown:
                handle.write(f"{platform}: {identifier}\n")
        for identifier in shown:
            message = (f"{platform}: {identifier} passed only on retry, by the one source that could be read, which "
                       "is not trusted alone")
            print(f"::error title=Flaky test::{command_data(message)}")
        print(f"{platform}: both the result bundle and xcodebuild's output are needed; neither is trusted alone")
        return 1
    flaky, disagreements = combine(tree, log)
    source = "the result bundle and xcodebuild's output"
    flaky = list(dict.fromkeys(one_line(identifier) for identifier in flaky))
    for disagreement in disagreements:
        print(f"::error title=Flaky test::{command_data(f'{platform}: {one_line(disagreement)}')}")

    try:
        entries, problem = known_flakes.load(options.known_flakes), None
    except known_flakes.ListError as error:
        entries, problem = {}, str(error)
    if problem and flaky:
        print(f"::error::{command_data(f'{platform}: the known-flakes list cannot be used: {problem}')}")
    listed, refused = [], []
    for identifier in flaky:
        entry = known_flakes.find(entries, identifier)
        if entry is None or known_flakes.is_adversarial(identifier):
            refused.append((identifier, f"it is not in {os.path.normpath(options.known_flakes)}. Fix it at its root "
                                        "cause, or add it there with the branch or issue that fixes it (CLAUDE.md, "
                                        "\"Flaky tests are bugs\")"))
        elif known_flakes.expired(entry):
            refused.append((identifier, known_flakes.expiry_message(identifier, entry)))
        else:
            listed.append((identifier, entry.cause))

    if not flaky:
        print(f"{platform}: no test passed only on retry (read from {source})")
        return 1 if disagreements else 0
    with open(options.out, "a", encoding="utf-8") as handle:
        for identifier in flaky:
            handle.write(f"{platform}: {identifier}\n")
    for identifier, cause in listed:
        message = f"{platform}: {identifier} passed only on retry (a known flake; root cause: {cause})"
        print(f"::warning title=Flaky test::{command_data(message)}")
    for identifier, reason in refused:
        message = f"{platform}: {identifier} passed only on retry, which does not count: {reason}"
        print(f"::error title=Flaky test::{command_data(message)}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"\n### Flaky tests (passed only on retry): {platform}\n\n")
            handle.write("Each failed, then passed when retried. The retry is a safety net: fix each at its root cause "
                         "on its own branch (CLAUDE.md, \"Flaky tests are bugs\"). A retried pass counts only for a "
                         "test in the known-flakes list.\n\n")
            for identifier, cause in listed:
                handle.write(f"- `{identifier.replace('`', chr(39))}`: known flake, root cause "
                             f"`{cause.replace('`', chr(39))}`\n")
            for identifier, _ in refused:
                kind = "expired entry" if known_flakes.find(entries, identifier) else "not listed"
                handle.write(f"- `{identifier.replace('`', chr(39))}`: **{kind}: fails the run**\n")
    print(f"{platform}: {len(flaky)} tests passed only on retry (read from {source}); listed in {options.out}")
    return 1 if refused or disagreements else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
