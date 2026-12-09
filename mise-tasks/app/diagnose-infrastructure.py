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
accessibility bundle while XCTest waited for accessibility to load, before any test began. A signature is attributed
to the test whose result follows it in the output, the test that was running. It is an error only where it explains a
failure: that test's last result in the output is a failure, or no result follows (the run ended there). Otherwise the
test recovered (on its retry, or a later iteration) and the job failed for something else, so it is a notice: an error
there would send the reader away from the real failure. Where the run recorded the host (<platform>.host.log beside the
output, `app:test --host-record`), an annotation that ends the run points at that record; otherwise it does not.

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
PLAIN = re.compile(r"^[A-Za-z0-9_.]{1,200}$")
PLATFORM = re.compile(r"^[A-Za-z0-9_]{1,200}\.log$")


def test_name(line):
    """(name, passed) of a test result line, or None. Both of xcodebuild's spellings name `Class.test`."""
    match = CURRENT.search(line)
    if match:
        name = match.group(1)
        if name.endswith("()"):
            name = name[:-2]
        name = ".".join(name.split(".")[-2:])
    else:
        match = LEGACY.search(line)
        if not match:
            return None
        parts = match.group(1).split(" ")
        if len(parts) != 2:
            return None
        name = parts[0].split(".")[-1] + "." + parts[1]
    return (name if PLAIN.match(name) else None), match.group(2) == "passed"


def classify(platform, lines, recorded=False):
    results = [(index, test_name(line)) for index, line in enumerate(lines)]
    results = [(index, result) for index, result in results if result is not None]
    last = {}
    for _, (name, passed) in results:
        if name is not None:
            last[name] = passed
    said = set()
    out = []
    for index, line in enumerate(lines):
        for kind, pattern in SIGNATURES:
            if not pattern.search(line):
                continue
            following = next((result for at, result in results if at > index), None)
            if following is None:
                key, explains, name = (kind, None), True, None
            else:
                name = following[0]
                explains = name is None or not last.get(name, False)
                key = (kind, name)
            if key in said:
                continue
            said.add(key)
            restarted = "no restart will be attempted" not in line
            out.append(message(platform, kind, name, following is None, explains, recorded, restarted))
    return out


def message(platform, kind, name, ended, explains, recorded, restarted=True):
    record = " (the host record above shows the host's state then)" if recorded else ""
    if kind == "runtime":
        head = (f"title=Simulator infrastructure::{platform}: the simulator's runtime or device was lost under the run"
                " (CoreSimulator, outside this repository)")
        if ended:
            return f"::error {head}, and no test result followed{record}"
        if explains:
            failed = name or "a test"
            return f"::error {head}, during {failed}, which failed: that failure is the simulator's, not the test's"
        return f"::notice {head}, during {name}, which passed later: it does not explain this job's failure"
    head = (f"title=UI-test runner died loading::{platform}: the UI-test runner died before it finished loading"
            " (xcodebuild: \"never finished bootstrapping\"; its crash report, printed above where the result bundle"
            " holds one, says where it was)")
    if ended:
        retry = ""
        if not restarted:
            retry = ": xcodebuild did not restart it (\"no restart will be attempted\"), so no retry ran"
        return f"::error {head}, and no test result followed{retry}{record}"
    if explains:
        return f"::error {head}, during {name or 'a test'}, which failed without running to its end"
    return f"::notice {head}, during {name}, which passed later: it does not explain this job's failure"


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
