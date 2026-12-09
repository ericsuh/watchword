"""`.github/scripts/install-mise.sh`, run as it is against a stand-in `curl`, `uname` and `sleep`.

Nightly 42471666123 failed two jobs at "Install mise" on an HTTP 504 from GitHub's release CDN: `curl: (22)` on the
Linux runner and `curl: (56)` on the macOS one, for the same answer. The script now retries a failure that says nothing
about the release (no answer, a transport error, 408, 429 or 5xx), a bounded number of times, deciding by the HTTP
status rather than curl's exit status; any other answer, and a checksum mismatch, fail at once (docs/07-supply-chain.md
§3.3). The archive is made here, so the copy of the script under test differs from the repository's in the two digest
lines alone, which name the stand-in archive's digest (no real release can be served to a stand-in `curl`)."""

import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
from test_artifact_uploads import legs, workflows  # noqa: E402

SCRIPT = os.path.join(support.ROOT, ".github", "scripts", "install-mise.sh")
DIGEST_LINE = re.compile(r'^readonly (MISE_SHA256_MACOS_ARM64|MISE_SHA256_LINUX_X64)="[0-9a-f]{64}"$', re.MULTILINE)

# `curl … --write-out '%{http_code}' --output <file> <url>`: answers from $CURL_PLAN, one entry a call, in order
# ({"code": "504", "exit": 0, "body": path or null}); writes the body to the output, prints the code and exits as the
# entry says (22 for an error answer under --fail, as curl does), and records every call's arguments in $CURL_CALLS.
FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, shutil, sys
arguments = sys.argv[1:]
with open(os.environ["CURL_CALLS"], "a", encoding="utf-8") as log:
    log.write(json.dumps(arguments) + "\n")
with open(os.environ["CURL_CALLS"], encoding="utf-8") as log:
    call = sum(1 for _ in log) - 1
plan = json.load(open(os.environ["CURL_PLAN"], encoding="utf-8"))
answer = plan[call] if call < len(plan) else {"code": "000", "exit": 7, "body": None}
output = arguments[arguments.index("--output") + 1]
if answer.get("body"):
    shutil.copyfile(answer["body"], output)
elif answer["code"] != "000":
    open(output, "w").write("<html>an error page</html>\n")
if "--write-out" in arguments and "%{http_code}" in arguments[arguments.index("--write-out") + 1]:
    sys.stdout.write(answer["code"])
if answer["exit"] == 0 and "--fail" in arguments and int(answer["code"]) >= 400:
    sys.exit(22)
sys.exit(answer["exit"])
'''

FAKE_UNAME = """#!/bin/sh
case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; *) echo "uname: $*" >&2; exit 1 ;; esac
"""

FAKE_SLEEP = """#!/bin/sh
echo "$1" >> "$SLEEP_LOG"
"""


def mise_archive(contents=b"#!/bin/sh\necho mise\n"):
    """A release tarball as mise publishes one, as far as the script reads it: mise/bin/mise."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        entry = tarfile.TarInfo("mise/bin/mise")
        entry.size, entry.mode = len(contents), 0o755
        archive.addfile(entry, io.BytesIO(contents))
    return gzip.compress(data.getvalue(), mtime=0)


class InstallMiseTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("curl", FAKE_CURL)
        self.install("uname", FAKE_UNAME)
        self.install("sleep", FAKE_SLEEP)
        served = mise_archive()
        self.good = self.write("served/good.tar.gz", served)
        self.bad = self.write("served/bad.tar.gz", mise_archive(b"#!/bin/sh\necho something else\n"))
        with open(SCRIPT, encoding="utf-8") as handle:
            text = handle.read()
        self.assertEqual(len(DIGEST_LINE.findall(text)), 2, "the script pins two digests, one line each")
        digest = hashlib.sha256(served).hexdigest()
        self.script = self.write("install-mise.sh", DIGEST_LINE.sub(lambda m: f'readonly {m.group(1)}="{digest}"', text))
        self.version = re.search(r'^readonly MISE_VERSION="([^"]+)"$', text, re.MULTILINE).group(1)
        os.mkdir(self.path("runner"))
        for name in ("path", "env", "summary", "calls.jsonl", "sleeps"):
            self.write(name, "")

    def run_script(self, *answers):
        """Runs the script with curl answering as listed: each (code, curl exit, body), body "good", "bad" or None."""
        plan = [{"code": code, "exit": status, "body": {"good": self.good, "bad": self.bad}.get(body)}
                for code, status, body in answers]
        self.write("plan.json", json.dumps(plan))
        result = self.run_process(
            ["bash", self.script],
            RUNNER_TEMP=self.path("runner"),
            GITHUB_PATH=self.path("path"),
            GITHUB_ENV=self.path("env"),
            GITHUB_STEP_SUMMARY=self.path("summary"),
            GITHUB_WORKSPACE=self.scratch,
            CURL_PLAN=self.path("plan.json"),
            CURL_CALLS=self.path("calls.jsonl"),
            SLEEP_LOG=self.path("sleeps"),
        )
        calls = [json.loads(line) for line in self.read("calls.jsonl").splitlines()]
        sleeps = [int(line) for line in self.read("sleeps").split()]
        return result, calls, sleeps

    def assertInstalled(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(os.path.isfile(self.path("runner", "mise", "bin", "mise")))
        self.assertEqual(self.read("path").strip(), self.path("runner", "mise", "bin"))
        self.assertIn("MISE_LOCKED=1", self.read("env"))

    def assertNotInstalled(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(os.path.exists(self.path("runner", "mise", "bin", "mise")))
        self.assertEqual(self.read("path"), "")
        self.assertEqual(self.read("env"), "")

    def test_a_first_download_that_verifies_installs_with_nothing_to_report(self):
        result, calls, sleeps = self.run_script(("200", 0, "good"))
        self.assertInstalled(result)
        self.assertEqual((len(calls), sleeps), (1, []))
        self.assertNotIn("::warning", result.stdout)
        self.assertEqual(self.read("summary"), "")

    def test_every_call_fetches_the_pinned_url_over_https_only_and_ends_on_a_stall_not_on_slowness(self):
        """An attempt is bounded by a connect timeout and a low-speed limit, never by a total time: the pinned archives
        are about 34 MB (macOS) and 42 MB (Linux), and a total cap fails a slow download that was working, which a retry
        only starts again. curl starts both limits again on each hop of a redirect, so the hops are bounded too: the
        pinned URL redirects once, and with curl's default of 50 an attempt would have no stall bound at all."""
        _, calls, _ = self.run_script(("504", 0, None), ("200", 0, "good"))
        url = f"https://github.com/jdx/mise/releases/download/v{self.version}/mise-v{self.version}-linux-x64.tar.gz"
        self.assertEqual(len(calls), 2)
        for arguments in calls:
            self.assertEqual(arguments[-1], url)
            self.assertEqual(arguments[arguments.index("--proto") + 1], "=https")
            self.assertIn("--max-redirs", arguments)
            self.assertEqual(arguments[arguments.index("--max-redirs") + 1], "1")
            self.assertIn("--connect-timeout", arguments)
            self.assertGreater(int(arguments[arguments.index("--speed-limit") + 1]), 0)
            self.assertGreater(int(arguments[arguments.index("--speed-time") + 1]), 0)
            self.assertNotIn("--max-time", arguments)
            self.assertFalse(any(a.startswith(("--max-time=", "-m")) for a in arguments), arguments)

    def test_a_stalled_transfer_is_retried(self):
        """The low-speed limit ends a stalled attempt with exit 28, a transport error."""
        result, calls, sleeps = self.run_script(("200", 28, None), ("200", 0, "good"))
        self.assertInstalled(result)
        self.assertEqual((len(calls), sleeps), (2, [5]))

    def test_a_504_then_success_installs_and_reports_the_retry(self):
        """Nightly 42471666123's Linux job: the CDN answered 504 once."""
        result, calls, sleeps = self.run_script(("504", 0, None), ("200", 0, "good"))
        self.assertInstalled(result)
        self.assertEqual((len(calls), sleeps), (2, [5]))
        self.assertIn("::warning::mise download attempt 1 of 4 failed (HTTP 504", result.stdout)
        self.assertIn("needed 2 attempts", self.read("summary"))

    def test_macos_curl_s_exit_56_for_a_504_is_retried_too(self):
        """The same nightly's macOS job: curl reported the 504 as exit 56, which curl's own --retry does not retry."""
        result, calls, sleeps = self.run_script(("504", 56, None), ("200", 0, "good"))
        self.assertInstalled(result)
        self.assertEqual((len(calls), sleeps), (2, [5]))

    def test_no_answer_and_a_broken_transfer_are_retried(self):
        """Includes a redirect cut off by a reset (302, exit 56): the transport error's 3xx branch."""
        answers = (("000", 6, None), ("000", 28, None), ("200", 18, None), ("302", 56, None), ("429", 0, None),
                   ("408", 0, None))
        for first in answers:
            with self.subTest(first=first):
                for name in ("path", "env", "summary", "calls.jsonl", "sleeps"):
                    self.write(name, "")
                result, calls, sleeps = self.run_script(first, ("200", 0, "good"))
                self.assertInstalled(result)
                self.assertEqual((len(calls), sleeps), (2, [5]))

    def test_every_transport_exit_is_retried(self):
        for status in (5, 6, 7, 16, 18, 28, 35, 52, 55, 56, 92):
            with self.subTest(status=status):
                for name in ("path", "env", "summary", "calls.jsonl", "sleeps"):
                    self.write(name, "")
                result, calls, sleeps = self.run_script(("000", status, None), ("200", 0, "good"))
                self.assertInstalled(result)
                self.assertEqual((len(calls), sleeps), (2, [5]))

    def test_a_curl_exit_that_is_not_a_transport_error_fails_at_once(self):
        """Retrying every non-zero exit retries what the same command would do again: a redirect off HTTPS refused
        by --proto (1), a malformed URL (3), a write error (23), too many redirects (47), a certificate that does not
        verify (60). Kills the first version of the retry, which retried every curl exit."""
        for status in (1, 3, 22, 23, 47, 60, 77):
            with self.subTest(status=status):
                for name in ("path", "env", "summary", "calls.jsonl", "sleeps"):
                    self.write(name, "")
                result, calls, sleeps = self.run_script(("000", status, None), ("200", 0, "good"))
                self.assertNotInstalled(result)
                self.assertEqual((len(calls), sleeps), (1, []))
                self.assertIn(f"(curl exit {status})", result.stdout)
                self.assertIn("not retried", result.stdout)

    def test_a_refusal_cut_off_by_a_transport_error_is_still_a_refusal(self):
        """A 404 whose body was cut off (exit 56) is the server's answer, not weather."""
        for status, code in ((56, "404"), (18, "403"), (52, "410")):
            with self.subTest(status=status, code=code):
                for name in ("path", "env", "summary", "calls.jsonl", "sleeps"):
                    self.write(name, "")
                result, calls, sleeps = self.run_script((code, status, None), ("200", 0, "good"))
                self.assertNotInstalled(result)
                self.assertEqual((len(calls), sleeps), (1, []))

    def test_an_answer_that_is_not_weather_fails_at_once(self):
        for code in ("404", "403", "410", "301"):
            with self.subTest(code=code):
                for name in ("path", "env", "summary", "calls.jsonl", "sleeps"):
                    self.write(name, "")
                result, calls, sleeps = self.run_script((code, 0, None), ("200", 0, "good"))
                self.assertNotInstalled(result)
                self.assertEqual((len(calls), sleeps), (1, []))
                self.assertIn(f"::error::mise {self.version} download answered HTTP {code}", result.stdout)

    def test_retries_are_bounded(self):
        result, calls, sleeps = self.run_script(*[("503", 0, None)] * 6, ("200", 0, "good"))
        self.assertNotInstalled(result)
        self.assertEqual((len(calls), sleeps), (4, [5, 10, 20]))
        self.assertIn("::error::mise", result.stdout)
        self.assertIn("failed 4 times (last: HTTP 503, curl exit 0)", result.stdout)

    def test_a_checksum_mismatch_fails_at_once_and_is_never_retried(self):
        """A mismatch is a wrong pin or a tampered asset, not weather: nothing is unpacked and nothing fetched again."""
        result, calls, sleeps = self.run_script(("200", 0, "bad"), ("200", 0, "good"))
        self.assertNotInstalled(result)
        self.assertEqual((len(calls), sleeps), (1, []))

    def test_a_mismatch_after_a_retry_still_fails_and_claims_nothing(self):
        result, calls, sleeps = self.run_script(("502", 0, None), ("200", 0, "bad"), ("200", 0, "good"))
        self.assertNotInstalled(result)
        self.assertEqual((len(calls), sleeps), (2, [5]))
        self.assertEqual(self.read("summary"), "")


class StallBoundTests(unittest.TestCase):
    """The worst case the script states for stalls is computed from the arguments it passes, and every job that runs it
    allows that long, so a stall ends in the script's `::error::` rather than in the job's timeout. The bound was once
    stated as 215 s, inside a 5-minute job, while curl followed up to 50 redirects and starts its connect timeout and
    low-speed window again on each (the merge-gate review of eb5f379)."""

    def setUp(self):
        with open(SCRIPT, encoding="utf-8") as handle:
            self.text = handle.read()
        self.code = "\n".join(line for line in self.text.splitlines() if not line.lstrip().startswith("#"))

    def number(self, pattern, text=None):
        found = re.findall(pattern, self.code if text is None else text, re.MULTILINE)
        self.assertEqual(len(found), 1, pattern)
        return int(found[0])

    def worst_stall(self):
        """Seconds for every attempt to stall on every hop curl may follow, plus the delays between attempts."""
        hops = self.number(r"--max-redirs (\d+)\b") + 1
        attempt = hops * (self.number(r"--connect-timeout (\d+)\b") + self.number(r"--speed-time (\d+)\b"))
        delays = re.findall(r"^delays=\(([0-9 ]+)\)$", self.code, re.MULTILINE)
        self.assertEqual(len(delays), 1)
        attempts = self.number(r"^readonly ATTEMPTS=(\d+)$")
        self.assertEqual(len(delays[0].split()), attempts - 1)
        return attempts * attempt + sum(int(delay) for delay in delays[0].split())

    def test_the_stated_bound_is_the_one_the_arguments_give(self):
        bound = self.worst_stall()
        self.assertEqual(self.number(r"fail the step within [^=]*= (\d+) s", " ".join(self.text.split())), bound)
        with open(os.path.join(support.ROOT, "docs", "07-supply-chain.md"), encoding="utf-8") as handle:
            docs = " ".join(handle.read().split())
        self.assertEqual(re.findall(r"stalls and refusals fail the step within (\d+) s", docs), [str(bound)])

    def test_every_job_that_runs_the_script_allows_the_bound(self):
        """A job's limit is each number its `timeout-minutes` can take on each matrix leg (both arms of a conditional
        expression); with none, GitHub's default of 360 minutes."""
        bound, checked = self.worst_stall(), []
        for name, document in workflows().items():
            for job_name, job in document.get("jobs", {}).items():
                if not any("install-mise.sh" in step.get("run", "") for step in job.get("steps", [])):
                    continue
                for leg in legs(job):
                    limit = str(job.get("timeout-minutes", 360))
                    limit = re.sub(r"matrix\.([A-Za-z0-9_-]+)", lambda m: str(leg[m.group(1)]), limit)
                    minutes = [int(value) for value in re.findall(r"\b\d+\b", limit)]
                    self.assertTrue(minutes, f"{name} {job_name}: no number in timeout-minutes {limit!r}")
                    self.assertGreaterEqual(min(minutes) * 60, bound, f"{name} {job_name} {leg}: {limit!r}")
                    checked.append((name, job_name))
        self.assertIn(("security-nightly.yml", "action-pinning-audit"), checked)
        self.assertIn(("ci.yml", "lint"), checked)


if __name__ == "__main__":
    unittest.main()
