"""Name a failure of the simulator itself as one, and a UI-test runner that died loading for what xcodebuild says of it,
each only where it explains a failure (docs/04-test-plan.md §5, its `app:diagnose` item). Called by
`app:diagnose` with the logs in a results directory; it reads only app:test's copies of xcodebuild's output, chosen by
name: <results>/<platform>.log, a platform being letters, digits and underscores (iOS, macOS). Any other
`<name>.<kind>.log`, the host record (iOS.host.log) and its heartbeat (iOS.heartbeat.log) among them, is not
xcodebuild's output and is not read.

The signatures: the simulator's runtime or device lost under the run (ios-sim-runtime-vanishes: two windows in
November 2026, several runner VMs at once; CoreSimulator's or the runner image's, not this repository's), and a UI-test
runner that died before it finished loading (ios-runner-bootstrap-stall). The first is named as the simulator's. The
second is named for what xcodebuild says and no more: "never finished bootstrapping" is printed for any runner that dies
before its first test, whatever killed it, code the runner loads included, so the annotation says where to look (the
runner's crash report, which app:diagnose prints) and does not clear the test. In the one read in full (PR #26's run
48313095526, attempt 4) XCTest aborted its own runner: its main thread had spent two minutes in dyld loading an
accessibility bundle while XCTest waited for accessibility to load, before any test began.

A signature is attributed to the test case open when it appears: a case opens at its `started` line and closes at its
result line, at xcodebuild's "Restarting after unexpected exit, crash, or test timeout", at the next `started` line, or
at the end of the output, and one closed with no result ended with no result, a failure (its allowance ran out or its
runner died). Not to the next test with a result: across a restart that is another test, which may have passed while
the one that held the signature is the job's failure. A test's outcome is its last case's. A signature is an error only
where it explains a failure: its test's outcome is a failure or no result. Otherwise the test recovered (on its retry,
or a later iteration) and the job failed for something else, so it is a notice: an error there would send the reader
away from the real failure. A signature with no case open (before the first, between two, or in xcodebuild's closing
"Testing failed:" lines) is an error if no case began after it (the run ended there), or if no test in the output
failed (nothing else explains the job's failure); otherwise a notice that no test was running. Where the run recorded
the host (<platform>.host.log beside the output, `app:test --host-record`), an annotation that ends the run (no case
began after it, or its case was open at the end of the output) points at that record; otherwise it does not.

Test names come from the output and reach workflow commands only if they are plain identifiers. Never fails."""

import os
import re
import sys

SIGNATURES = (
    ("runtime", re.compile(r"simulator runtime is not available|Unable to locate launchd_sim|Invalid device state|"
                           r"\(ipc/mig\) server died")),
    ("bootstrap", re.compile(r"never finished bootstrapping")),
)
CURRENT = re.compile(r"Test case '([^']+)' (passed|failed)")
LEGACY = re.compile(r"Test Case '-\[([^\]]+)\]' (passed|failed)")
CURRENT_STARTED = re.compile(r"Test case '([^']+)' started")
LEGACY_STARTED = re.compile(r"Test Case '-\[([^\]]+)\]' started")
RESTARTED = "Restarting after unexpected exit, crash, or test timeout"
PLAIN = re.compile(r"^[A-Za-z0-9_.]{1,200}$")
PLATFORM = re.compile(r"^[A-Za-z0-9_]{1,200}\.log$")


def case_name(match, legacy):
    """`Class.test` from a matched name, in either of xcodebuild's spellings, or None if it is not one."""
    if not legacy:
        name = match.group(1)
        if name.endswith("()"):
            name = name[:-2]
        return ".".join(name.split(".")[-2:])
    parts = match.group(1).split(" ")
    if len(parts) != 2:
        return None
    return parts[0].split(".")[-1] + "." + parts[1]


def test_name(line):
    """(name, passed) of a test result line, or None. The name is `Class.test` as the output spells it."""
    for pattern, legacy in ((CURRENT, False), (LEGACY, True)):
        match = pattern.search(line)
        if match:
            name = case_name(match, legacy)
            return (name, match.group(2) == "passed") if name is not None else None
    return None


def started_name(line):
    for pattern, legacy in ((CURRENT_STARTED, False), (LEGACY_STARTED, True)):
        match = pattern.search(line)
        if match:
            return case_name(match, legacy)
    return None


class Case:
    """One run of a test, from its `started` line (or, for a result with none open, that line alone) to what closed
    it. `outcome` is "passed", "failed", or None: closed with no result (its allowance ran out, its runner died), which
    is a failure."""

    def __init__(self, name):
        self.name, self.outcome, self.ended_output = name, None, False


def cases_and_signatures(lines):
    """Every test case in the output, in order, and every signature as (kind, the case open when it appeared or None,
    how many cases had begun by then, whether xcodebuild would restart). A case closes at its result line, at
    xcodebuild's "Restarting after unexpected exit…", at the next `started` line, or at the end of the output, as
    host-health.sh's gaps read the same output (docs/04-test-plan.md §5)."""
    cases, signatures, open_case = [], [], None
    for line in lines:
        for kind, pattern in SIGNATURES:
            if pattern.search(line):
                signatures.append((kind, open_case, len(cases), "no restart will be attempted" not in line))
        started = started_name(line)
        result = test_name(line) if started is None else None
        if started is not None:
            open_case = Case(started)
            cases.append(open_case)
        elif result is not None:
            name, passed = result
            if open_case is None or open_case.name != name:
                open_case = Case(name)  # a result with no `started` of its own (a retry's): a case of its own
                cases.append(open_case)
            open_case.outcome = "passed" if passed else "failed"
            open_case = None
        elif RESTARTED in line:
            open_case = None
    if open_case is not None:
        open_case.ended_output = True
    return cases, signatures


def classify(platform, lines, recorded=False):
    cases, signatures = cases_and_signatures(lines)
    last = {}  # each test's last case in the output, whose outcome is the test's
    for case in cases:
        last[case.name] = case
    any_failed = any(case.outcome != "passed" for case in last.values())
    said = set()
    out = []
    for kind, case, begun, restarted in signatures:
        if case is None:
            ended = begun == len(cases)  # no case began after it: the run ended there
            key = (kind, "ended" if ended else "outside")
            if ended:
                text = message(platform, kind, None, "ended", recorded, restarted)
            else:
                text = message(platform, kind, None, "outside-failed" if any_failed else "outside-alone", recorded)
        else:
            final = last[case.name]
            key = (kind, case.name)
            if final.outcome == "passed":
                outcome = "passed-later" if final is not case else "passed"
            else:
                outcome = final.outcome or "unfinished"
            ends_run = final is case and case.ended_output
            text = message(platform, kind, case.name if case.name and PLAIN.match(case.name) else None, outcome,
                           recorded and ends_run)  # fmt: skip
        if key not in said:
            said.add(key)
            out.append(text)
    return out


def message(platform, kind, name, outcome, recorded=False, restarted=True):
    """The annotation for a signature. `outcome`: "ended" (no case open and none began after it), "outside-alone" or
    "outside-failed" (no case open, cases after it, and no test / some test failed), or, for the case open then, its
    test's outcome: "failed", "unfinished" (its last case ended with no result), "passed" or "passed-later"."""
    record = " (the host record above shows the host's state then)" if recorded else ""
    test = name or "a test"
    if kind == "runtime":
        head = (f"title=Simulator infrastructure::{platform}: the simulator's runtime or device was lost under the run"
                " (CoreSimulator, outside this repository)")
        blamed = ": that failure is the simulator's, not the test's"
    else:
        head = (f"title=UI-test runner died loading::{platform}: the UI-test runner died before it finished loading"
                " (xcodebuild: \"never finished bootstrapping\"; its crash report, printed above where the result"
                " bundle holds one, says where it was)")
        blamed = ""
    if outcome == "ended":
        retry = ""
        if kind == "bootstrap" and not restarted:
            retry = ": xcodebuild did not restart it (\"no restart will be attempted\"), so no retry ran"
        return f"::error {head}, and no test result followed{retry}{record}"
    if outcome == "outside-alone":
        return (f"::error {head}, outside any test case, and no test in this output failed: nothing else here"
                " explains this job's failure")
    if outcome == "outside-failed":
        return f"::notice {head}, outside any test case: no test was running, so it explains no test's failure"
    if outcome == "unfinished":
        return f"::error {head}, during {test}, which ended with no result{blamed}{record}"
    if outcome == "failed":
        if kind == "runtime":
            return f"::error {head}, during {test}, which failed{blamed}{record}"
        return f"::error {head}, during {test}, which failed without running to its end{record}"
    later = " later" if outcome == "passed-later" else ""
    return f"::notice {head}, during {test}, which passed{later}: it does not explain this job's failure"


def main(paths):
    for path in paths:
        try:
            if os.path.islink(path) or not os.path.isfile(path) or not PLATFORM.match(os.path.basename(path)):
                continue
            platform = os.path.basename(path)[: -len(".log")]
            with open(path, encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
            recorded = os.path.isfile(path[: -len(".log")] + ".host.log")
            for line in classify(platform, lines, recorded):
                print(line)
        except OSError as error:
            print(f"::warning::diagnose-infrastructure could not read a log: {error.strerror}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
