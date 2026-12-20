"""Reports the tests of one app:test run that failed and then did not fail on their retry (data, not a task).

Usage: python3 -I flaky-tests.py --platform <name> --log <xcodebuild output> --out <flaky-tests.txt>
                                 --known-flakes <known-flakes.txt>
                                 [--tests <xcresulttool get test-results tests --compact output>]
                                 [--xcodebuild-status <the test run's exit status>]

app:test retries a failed test once (`-retry-tests-on-failure -test-iterations 2`). A retry is a safety net, not a fix
(CLAUDE.md, "Flaky tests are bugs"), so each test that needed it must be impossible to miss, and it counts only if the
known-flakes list (mise-tasks/test/known-flakes.txt, read through known_flakes.py) names it with the branch or issue
fixing its root cause, and its retry passed or ended as an expected failure: a skipped retry (or one with any other
result) is no evidence the test passes, and never counts, listed or not, as in the package re-run. A test runs a second
time only because its first run failed, so a test that needed the retry is one with a failed run and a run that did not
fail, whatever that run was: passed, skipped (an `XCTSkip` a failed first run can trigger), an expected failure, or any
other result (merge-gate review of PR #26, round 4: a failure followed by a skip was in neither report, and the leg
could go green with the failure absorbed). Each is:

- `Flaky test` annotations, one each: `::warning` for a listed test, `::error` (the run fails) for any other, saying
  to fix it or list it with its root-cause branch;
- a "Flaky tests (passed only on retry)" section appended to $GITHUB_STEP_SUMMARY, when it is set;
- `<platform>: <identifier>` lines appended to --out, which app:test empties at its start and CI uploads with the
  result bundles (TestResults/flaky-tests.txt).

Where it reads, both, and it believes neither alone: the result bundle's test tree (Xcode 16's `xcresulttool get
test-results tests`), where a test case's runs are its `Repetition` (or `Test Case Run`) nodes and a test with a failed
run and a run with any other result needed its retry, whatever order the runs are listed in; and xcodebuild's own
output: `Test Case '-[Module.Class test]' failed (…)` (or `passed`, `skipped`) and `Test case 'Class.test()' failed on
'…' (…)`, the same per test (a hang or a crash counts as a failure of the test that was running). Both readers have read
one real retried run, on macOS with Xcode 27 (Mac run 48253798933, the retry probe): each retry was two `Repetition`
nodes, the skipped retry carried a `Skip Message`, and xcodebuild printed `Test Case '-[…]' failed (`, `passed (` and
`skipped (` lines. No iOS run has been read yet: there the shapes are still taken from published schemas and a hung
run's log, not shown. app:test calls this only for a run with retries on, and whether a retry happened is what the two
sources are there to say, so both are required: a tree that is missing (xcresulttool failed), is not JSON, holds no test
case, or holds a node type outside Xcode's schema (a format this parser does not know: the error names each such type
and where it is), and an output that is missing or names no test's result, each fails the run, whatever the other source
says (merge-gate review of PR #26, round 2: either alone let a format change pass a retried test in silence). Every
report prints the tree's node types and its skeleton (type, result, identifier, name; nothing else) as JSON lines, so a
CI log holds a real tree of the Xcode it ran. The report is their union. Where they disagree about a test both mention
(one shows it failing then not failing, the other does not), the run fails: a parser that misreads Xcode's tree must not
become "no test passed only on retry". A test the output never mentions is no disagreement: Swift Testing's lines name a
test by its display name, which is not an identifier, so the output is read for XCTest's lines only (the app's UI tests
are XCTest). Identifiers are compared with the output's newer form, `Class/test()`, standing for the tree's
`Bundle/Class/test()`.

A run in which no test ran is not a flaky-test question (merge-gate review of PR #26, round 7: a compile error, or a
test runner that died bootstrapping, got two `Flaky test` errors). Where xcodebuild exited non-zero
(--xcodebuild-status; absent means 0) and neither source names a test, the report says so in one plain line, with no
annotation, nothing in --out and no summary, and still exits 1: the run fails on xcodebuild's status. Each source is
read narrowly for that, so that a format change in a run that did run tests stays loud: the tree names no test only when
xcresulttool printed none (no --tests), or a tree that parses, holds only node types this parser knows, and holds no
test suite, case or run; the output only when it can be read and no line of it looks like any test's activity, in any
form either reader or a person would know (TEST_ACTIVITY). Anything else, and every run xcodebuild passed, is read as
above, failing closed.

Everything read is a test run's output: files are capped, links are not followed, identifiers are cut to one line
and escaped before they reach a workflow command or Markdown. Exits 0 when both sources were read, they agree, and
every test that needed the retry is a listed known flake whose entry is no more than 14 days old (known_flakes.py) and
whose retry passed or ended as an expected failure, 1 otherwise; app:test fails the platform's run on 1 (or 2, a usage error).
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
# Every node type of Apple's published schemas for `xcresulttool get test-results tests` (the JSON schema `xcrun
# xcresulttool get test-results tests --help` prints; app:test asks for no --schema-version, so it gets the tool's
# newest). Schema 0.1.0 (Xcode 16) has the first 16; a later one adds `Skip Message` (an XCTSkip's reason: the iOS
# legs run AutoFillSettingsTests, which skips) and `Expected Failure` (UIQuery's XCTExpectFailure). No real tree was
# reachable when this list was written (merge-gate review of PR #26, round 3); the first one read since (Mac run
# 48253798933, macOS, Xcode 27) held only types listed here. The copies of the schemas it follows are public,
# 0.1.0 in nehcuh/cmspark (companion/tests/fixtures/workspace-ui-705/xcresult-schema-0.1.0/tests.json) and in
# the enums of a7ex/xcresultparser, diogot/swift-xcresult-parser and XCTestHTMLReport, the later one in
# trunk-io/analytics-cli (xcresult/xcrun-xcresulttool-get-test-results-tests-json-schema.json) and
# codemagic-ci-cd/cli-tools (src/codemagic/models/xctests/xcresult/xcresult.py). A node of any other type means the
# format moved, and a retry may sit under it unseen: the tree is then not read at all, and the error names the type
# and where it is. Every report prints the tree's node types and a skeleton of it (main), so a CI log is a fixture.
NODE_TYPES = frozenset((
    "Test Plan", "Unit test bundle", "UI test bundle", "Test Suite", "Test Case", "Device", "Test Plan Configuration",
    "Arguments", "Repetition", "Test Case Run", "Failure Message", "Source Code Reference", "Attachment",
    "Expression", "Test Value", "Runtime Warning", "Skip Message", "Expected Failure"))
MAX_SKELETON = 64 << 10
MAX_UNKNOWN_SHOWN = 5
# `Test Case '-[WatchwordUITests.OnboardingTests testUnlock]' failed (12.3 seconds).`
# `Test Case '-[WatchwordUITests.AutoFillSettingsTests testEnableAutoFillProvider]' skipped (0.412 seconds).`
LEGACY = re.compile(r"Test Case '-\[([^\s.\]]+)\.([^\s\]]+) ([^\s\]]+)\]' (passed|failed|skipped) \(")
# `Test case 'OnboardingTests.testUnlock()' failed on 'My Mac - Watchword (123)' (12.3 seconds)`
CURRENT = re.compile(r"Test [Cc]ase '([^'\s]+)\.([^'\s.]+\([^'\s]*\))' (passed|failed|skipped) on '")
# A hang or a crash writes no result line (Xcode 27, mac-run 47997475827): the test exceeded its allowance, or the
# runner restarted while it ran, and the next launch goes on with other tests. Either is a failure of the test that
# was running.
# `Test Case '-[WatchwordUITests.VaultSharingTests testInvite]' started (Iteration 1 of 3).`
STARTED = re.compile(r"Test Case '-\[([^\s.\]]+)\.([^\s\]]+) ([^\s\]]+)\]' started")
# `Test Case '-[WatchwordUITests.VaultSharingTests testInvite]' exceeded execution time allowance of 10 minutes. …`
EXCEEDED = re.compile(r"Test Case '-\[([^\s.\]]+)\.([^\s\]]+) ([^\s\]]+)\]' exceeded execution time allowance")
RESTARTED = "Restarting after unexpected exit, crash, or test timeout"
# Any line of the output that shows a test, a suite or a test run at work, in a form a reader above knows or not:
# XCTest's `Test Suite '…`, `Test Case '…` and `Executed N tests`, Xcode's `Test case '…`, a word `Test` or `Suite` with
# a result (Swift Testing's `◇ Test run started.`, `✘ Test unlock() failed after …`), and a line starting with one of
# Swift Testing's symbols. Only where no line matches, and the tree names no test either, is a failed run one in which
# no test ran (main): broad, so that a line of a new form is more likely to keep the report loud than to quiet it.
TEST_ACTIVITY = re.compile(r"Test (?:Suite|Case|case) '|\bExecuted \d+ tests?\b"
                           r"|\b(?:Test|Suite)\b.*\b(?:started|passed|failed|skipped)\b|^\s*[◇✔✘↳⚠➜⊘]")
# The node types of a test that ran: a tree holding none of them (and no unknown type) names no test.
RAN_NODES = ("Test Suite", "Test Case") + RUN_NODES


# What the retry of a test that failed did, by the result its run ended with (the tree's names; the output's lines are
# read into the same), for the report's lines. Any other result is named as it is.
RETRY_DID = {"Passed": "passed only on retry", "Skipped": "failed, then was skipped on its retry",
             "Expected Failure": "failed, then ended as an expected failure on its retry"}
LOG_RESULTS = {"passed": "Passed", "skipped": "Skipped"}
# The only retries the known-flakes list can excuse: one that passed, or ended as an expected failure. A skipped retry
# (or one with any other result, or none) is no evidence the test passes, and is refused listed or not, as the package
# re-run refuses a test "skipped on its re-run" (rerun.py report).
EXCUSABLE = (RETRY_DID["Passed"], RETRY_DID["Expected Failure"])


def retry_did(results):
    """What the retry did, from the results of a test's runs that did not fail (one, under two iterations)."""
    for result in ("Passed", "Skipped", "Expected Failure"):
        if result in results:
            return RETRY_DID[result]
    other = sorted(repr(result) for result in results)
    return f"failed, then ended as {one_line(', '.join(other))} on its retry"


def readable(path, limit):
    try:
        return not os.path.islink(path) and os.path.isfile(path) and os.path.getsize(path) <= limit
    except OSError:
        return False


def load_tree(path):
    """The tree xcresulttool printed, or None if it cannot be read or is not a JSON object with a `testNodes` list."""
    if not readable(path, MAX_TESTS_BYTES):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("testNodes"), list):
        return None
    return document


def children_of(node):
    children = node.get("children")
    return children if isinstance(children, list) else []


def label(node):
    name = node.get("name") if isinstance(node.get("name"), str) else ""
    return one_line(f"{node.get('nodeType')} \"{name[:60]}\"")


def survey(document):
    """({node type: count}, [unknown node: its type and where it is in the tree]) over every node of the tree."""
    inventory, unknown = {}, []
    stack = [(node, f"testNodes[{index}]") for index, node in reversed(list(enumerate(document["testNodes"])))]
    while stack:
        node, where = stack.pop()
        if not isinstance(node, dict):
            unknown.append(f"a node that is not an object, at {where}")
            continue
        kind = node.get("nodeType")
        inventory[str(kind)] = inventory.get(str(kind), 0) + 1
        here = f"{where} > {label(node)}"
        if kind not in NODE_TYPES:
            unknown.append(f"node type {one_line(repr(kind))} at {here}")
        stack.extend((child, here) for child in reversed(children_of(node)))
    return inventory, unknown


def skeleton(node):
    """The node with only what says what the tree is made of: its type, result, identifier and name (cut short), and
    its children's skeletons."""
    if not isinstance(node, dict):
        return "(not an object)"
    kept = {}
    for key in ("nodeType", "result", "nodeIdentifier", "name"):
        value = node.get(key)
        if value is not None:
            kept[key] = value[:100] if isinstance(value, str) else value
    if isinstance(node.get("children"), list):
        kept["children"] = [skeleton(child) for child in node["children"]]
    return kept


def from_tests(path):
    """[(identifier, what its retry did)] of the tests whose runs include a failure and a run that did not fail, or None
    if the file cannot be read or is not a tree this parser knows: no test case in it, or a node whose type is not in
    Xcode's schema."""
    document = load_tree(path)
    if document is None:
        return None
    flaky, problems = examine(document)
    return None if problems else flaky


def examine(document):
    """([(identifier, what its retry did)] of the tests whose runs include a failure and a run that did not fail, [why
    the tree is not one this parser knows]): every node whose type is outside NODE_TYPES, named with its place in the
    tree, or no test case at all. A run's result that is not "Failed" (Passed, Skipped, Expected Failure, another value
    or none) did not fail: under `-retry-tests-on-failure` only a failure makes a second run, so the two together are a
    test that needed its retry."""
    _, unknown = survey(document)
    if unknown:
        more = f", and {len(unknown) - MAX_UNKNOWN_SHOWN} more" if len(unknown) > MAX_UNKNOWN_SHOWN else ""
        return [], [f"it holds a node type outside Xcode's published schemas: "
                    f"{'; '.join(unknown[:MAX_UNKNOWN_SHOWN])}{more}"]
    flaky, cases = [], 0
    stack = [(node, "") for node in reversed(document["testNodes"])]
    while stack:
        node, bundle = stack.pop()
        kind, children = node.get("nodeType"), node.get("children")
        children = children if isinstance(children, list) else []
        if kind in BUNDLE_NODES and isinstance(node.get("name"), str):
            bundle = node["name"]
        if kind == "Test Case":
            cases += 1
            outcomes, runs = [], list(children)
            while runs:
                run = runs.pop()
                if run.get("nodeType") in RUN_NODES:
                    outcomes.append(run.get("result"))
                more = run.get("children")
                if isinstance(more, list) and run.get("nodeType") != "Test Case":
                    runs.extend(more)
            others = {outcome for outcome in outcomes if outcome != "Failed"}
            if "Failed" in outcomes and others:
                name = node.get("nodeIdentifier") or node.get("name")
                if isinstance(name, str):
                    flaky.append((f"{bundle}/{name}" if bundle else name, retry_did(others)))
            continue
        stack.extend((child, bundle) for child in reversed(children))
    return flaky, [] if cases else ["it holds no test case"]


def from_log(path):
    """([(identifier, what its retry did)] of the tests with a failed result and another, every identifier with a
    result) from xcodebuild's output, or None if it cannot be read or reports no test's result."""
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
    flaky = []
    for identifier in order:
        others = {LOG_RESULTS[outcome] for outcome in outcomes[identifier] if outcome != "failed"}
        if "failed" in outcomes[identifier] and others:
            flaky.append((identifier, retry_did(others)))
    return flaky, set(order)


def tree_names_no_test(given, document):
    """True only if the tree shows that no test ran: xcresulttool printed nothing (`given` false), or the tree parses,
    holds only known node types and none of a test that ran. A tree given that does not parse, or holds a node type
    outside Xcode's schemas, may name one."""
    if not given:
        return True
    if document is None:
        return False
    inventory, unknown = survey(document)
    return not unknown and not any(kind in inventory for kind in RAN_NODES)


def log_names_no_test(path):
    """True only if xcodebuild's output can be read and no line of it shows a test at work (TEST_ACTIVITY,
    RESTARTED)."""
    if not readable(path, MAX_LOG_BYTES):
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return not any(TEST_ACTIVITY.search(line) or RESTARTED in line for line in handle)
    except OSError:
        return False


def needed_retry(pairs):
    """{identifier cut to one line: what its retry did} of [(identifier, what its retry did)], in order, each once (the
    first account kept)."""
    tests = {}
    for identifier, did in pairs or ():
        tests.setdefault(one_line(identifier), did)
    return tests


def same_test(tree_identifier, log_identifier):
    """The output's `Class/test()` (its newer form has no bundle) stands for the tree's `Bundle/Class/test()`."""
    return tree_identifier == log_identifier or tree_identifier.endswith("/" + log_identifier)


def combine(tree, log):
    """(union of the tests that needed the retry, [disagreements]) of the tree's [(identifier, what its retry did)] and
    the output's (the same, seen). Where both name a test, the tree's account of its retry is the one kept; they are
    compared by test, not by account, since an expected failure may be printed as a pass."""
    flaky_in_log, seen_in_log = log
    union = list(tree)
    disagreements = []
    for identifier, did in flaky_in_log:
        if not any(same_test(test, identifier) for test, _ in tree):
            union.append((identifier, did))
            disagreements.append(f"xcodebuild's output shows {identifier} failing, then not failing on its retry; "
                                 "the result bundle does not")
    for test, _ in tree:
        mentioned = any(same_test(test, identifier) for identifier in seen_in_log)
        if mentioned and not any(same_test(test, identifier) for identifier, _ in flaky_in_log):
            disagreements.append(f"the result bundle shows {test} failing, then not failing on its retry; "
                                 "xcodebuild's output does not")
    return union, disagreements


def report_tree(platform, document):
    """Prints what the tree is made of, on every report: its node types with their counts, and its skeleton as one
    JSON line (64 KB at most), so that a CI log holds a real tree of the Xcode it ran, a fixture for this parser,
    where the uploaded artifact cannot be fetched (merge-gate review of PR #26, round 3)."""
    inventory, _ = survey(document)
    print(f"{platform}: result bundle tree node types: {inert_json(inventory)}")
    try:
        text = inert_json({"testNodes": [skeleton(node) for node in document["testNodes"]]})
    except RecursionError:
        text = None
    if text is None or len(text) > MAX_SKELETON:
        print(f"{platform}: result bundle tree skeleton not printed: larger than {MAX_SKELETON} bytes")
    else:
        print(f"{platform}: result bundle tree skeleton: {text}")


def inert_json(value):
    """value as one line of JSON in which no `::` appears (written `:\\u003a`, the same JSON), so that nothing a test
    named can look like a workflow command, wherever it lands in the line."""
    return json.dumps(value, sort_keys=True).replace("::", ":\\u003a")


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
    parser.add_argument("--xcodebuild-status", type=int, default=0)
    options = parser.parse_args(arguments)
    platform = one_line(options.platform)

    document = load_tree(options.tests) if options.tests else None
    tree, problems = None, []
    if document is not None:
        report_tree(platform, document)
        tree, problems = examine(document)
        tree = None if problems else tree
    log = from_log(options.log)
    unread = []
    if document is None:
        unread.append(f"the result bundle's test tree could not be read (xcresulttool failed: see "
                      f"{platform}.tests.err; or its output is not a JSON object with a testNodes list)")
    elif problems:
        unread.append(f"the result bundle's test tree could not be read: {'; '.join(problems)} (compare "
                      f"{platform}.tests.json with flaky-tests.py's NODE_TYPES)")
    if log is None:
        unread.append("xcodebuild's output is missing or names no test's result")
    if (unread and options.xcodebuild_status != 0 and tree_names_no_test(options.tests is not None, document)
            and log_names_no_test(options.log)):
        print(f"{platform}: no test ran, as far as either source shows: xcodebuild exited {options.xcodebuild_status} "
              "and neither the result bundle nor its output names a test (a build that did not compile, or a test "
              "runner that never started), so there is no retry to report; the run fails on xcodebuild's status")
        return 1
    if unread:
        for reason in unread:
            message = f"{platform}: could not tell which tests passed only on retry: {reason}"
            print(f"::error title=Flaky test::{command_data(message)}")
        # What the one source that could be read shows is still reported, so that no retried pass goes unseen.
        shown = needed_retry(tree if log is None else log[0])
        with open(options.out, "a", encoding="utf-8") as handle:
            for identifier in shown:
                handle.write(f"{platform}: {identifier}\n")
        for identifier, did in shown.items():
            message = (f"{platform}: {identifier} {did}, by the one source that could be read, which is not trusted "
                       "alone")
            print(f"::error title=Flaky test::{command_data(message)}")
        print(f"{platform}: both the result bundle and xcodebuild's output are needed; neither is trusted alone")
        return 1
    flaky, disagreements = combine(tree, log)
    source = "the result bundle and xcodebuild's output"
    flaky = needed_retry(flaky)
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
        if flaky[identifier] not in EXCUSABLE:
            refused.append((identifier, "a retry that did not pass is no evidence the test passes, so it never counts, "
                                        "listed or not (the known-flakes list excuses only a retry that passed or "
                                        "ended as an expected failure). Fix it at its root cause (CLAUDE.md, \"Flaky "
                                        "tests are bugs\")"))
        elif entry is None or known_flakes.is_adversarial(identifier):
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
        message = f"{platform}: {identifier} {flaky[identifier]} (a known flake; root cause: {cause})"
        print(f"::warning title=Flaky test::{command_data(message)}")
    for identifier, reason in refused:
        message = f"{platform}: {identifier} {flaky[identifier]}, which does not count: {reason}"
        print(f"::error title=Flaky test::{command_data(message)}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"\n### Flaky tests (passed only on retry): {platform}\n\n")
            handle.write("Each failed, then did not fail when retried (it passed, or was skipped or an expected "
                         "failure, as said). The retry is a safety net: fix each at its root cause on its own branch "
                         "(CLAUDE.md, \"Flaky tests are bugs\"). A retried test counts only if the known-flakes list "
                         "names it.\n\n")
            for identifier, cause in listed:
                handle.write(f"- `{identifier.replace('`', chr(39))}` ({flaky[identifier]}): known flake, root cause "
                             f"`{cause.replace('`', chr(39))}`\n")
            for identifier, _ in refused:
                if flaky[identifier] not in EXCUSABLE:
                    kind = "retry skipped" if flaky[identifier] == RETRY_DID["Skipped"] else "retry did not pass"
                else:
                    kind = "expired entry" if known_flakes.find(entries, identifier) else "not listed"
                handle.write(f"- `{identifier.replace('`', chr(39))}` ({flaky[identifier]}): **{kind}: fails the "
                             "run**\n")
    print(f"{platform}: {len(flaky)} tests needed the retry (read from {source}); listed in {options.out}")
    return 1 if refused or disagreements else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
