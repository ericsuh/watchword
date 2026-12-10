"""The inline script of ci.yml's `Required checks` job, run as it is in the file against a stand-in `gh`.

`Required checks` is the one check branch protection names, so what it lets through is what can merge. It judged
`needs.*.result`, and a matrix job's result turned out not to be its legs' together: in run 44175108735 the Xcode 16.4
leg of the package tests was cancelled by the platform after 33 minutes without a runner, having run no step, the
matrix job's result was still `success`, and the gate went green (docs/06-adversarial-review.md Z119). The step tested
here asks the API for every job of the run attempt instead, and holds them to a list of the jobs it expects.

The Xcode 16.4 leg was dropped with Xcode 16 (2026-12-10), and `package-tests` is one job now; the runs below are
replayed as they would list today's jobs, that leg left out, and the cancelled leg the tests play is the package
tests' remaining job."""

import itertools
import json
import os
import random
import re
import subprocess
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

CI = os.path.join(support.ROOT, ".github", "workflows", "ci.yml")
AUDIT = os.path.join(support.ROOT, ".github", "scripts", "yaml-audit.py")
STEP = "Fail unless every job of this run succeeded"
REPO = "ericsuh/watchword"
LISTING = f"repos/{REPO}/actions/runs/44175108735/attempts/1/jobs?per_page=100"
CANCELLED_LEG = "Package tests (Xcode 27 / macOS 27)"
# What the step asks when a job was cancelled: this attempt, then the runs of its branch of this workflow.
ATTEMPT = f"repos/{REPO}/actions/runs/44175108735/attempts/1"
WORKFLOW_ID = 383674041
RUNS = f"repos/{REPO}/actions/workflows/{WORKFLOW_ID}/runs"
BRANCH = "claude/a-branch"
STARTED = "2026-11-17T20:59:47Z"


def workflow():
    """ci.yml as the repository's own YAML reader reads it."""
    done = subprocess.run([sys.executable, "-I", AUDIT, "dump", CI], capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def job_names(job):
    """A job's names as GitHub reports them: its `name:` with each matrix leg's values filled in."""
    legs = job.get("strategy", {}).get("matrix", {}).get("include")
    if not legs:
        assert "${{" not in job["name"], job["name"]
        return [job["name"]]
    names = []
    for leg in legs:
        name = re.sub(r"\$\{\{ *matrix\.([a-z_]+) *\}\}", lambda match: leg[match.group(1)], job["name"])
        assert "${{" not in name, name
        names.append(name)
    return names


class RequiredChecksTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("gh", support.FAKE_GH)
        self.script = self.write("step.sh", support.workflow_script(STEP, CI))
        self.job = workflow()["jobs"]["required"]
        self.step = next(step for step in self.job["steps"] if step.get("name") == STEP)
        self.expected = self.step["env"]["EXPECTED"].splitlines()
        self.own = self.step["env"]["SELF"]

    def jobs(self, **changes):
        """The run's jobs as the API lists them when all is well: every expected job completed and successful, and
        this one still running, each on a runner with steps. changes: {name: (status, conclusion)}, or
        (status, conclusion, ran) where ran=False lists the job as run 44175108735 listed its leg that never got a
        runner (`runner_name` "", `runner_id` 0, no steps), or None to leave a job out."""
        listed = {name: ("completed", "success", True) for name in self.expected}
        listed[self.own] = ("in_progress", None, True)
        for name, state in changes.items():
            if state is None:
                del listed[name]
            else:
                listed[name] = state if len(state) == 3 else (*state, True)
        return [self.listed_job(name, *state) for name, state in listed.items()]

    @staticmethod
    def listed_job(name, status, conclusion, ran):
        if not ran:
            return {"name": name, "status": status, "conclusion": conclusion, "runner_id": 0, "runner_name": "",
                    "steps": []}
        steps = [{"name": "Set up job", "status": "completed", "conclusion": "success", "number": 1}]
        return {"name": name, "status": status, "conclusion": conclusion, "runner_id": 1000002457,
                "runner_name": "GitHub Actions 1000002457", "steps": steps}

    def page(self, jobs):
        return {"total_count": len(jobs), "jobs": jobs}

    def run_step(self, responses, **environment):
        """The step against these answers, with `GITHUB_STEP_SUMMARY` an empty scratch file unless `environment` says
        otherwise, as the runner gives each step a file of its own."""
        self.write("gh/responses.json", json.dumps(responses))
        self.write("gh/calls.jsonl", "")
        self.write("summary.md", "")
        values = {"REPO": REPO, "RUN_ID": "44175108735", "RUN_ATTEMPT": "1", "SELF": self.own}
        values["EXPECTED"] = self.step["env"]["EXPECTED"]
        values["GITHUB_STEP_SUMMARY"] = self.path("summary.md")
        values.update(environment)
        return self.run_process(["bash", self.script], GH_STUB=self.path("gh"), GH_TOKEN="not-a-token", **values)

    def summary(self):
        return self.read("summary.md")

    @staticmethod
    def errors(result):
        """The step's `::error::` lines, in order, without the command. GitHub makes annotations of the first ten of a
        step only (the actions toolkit's docs/problem-matchers.md: "10 error annotations ... per step"); the rest stay
        in the log."""
        return [line[len("::error::"):] for line in result.stdout.splitlines() if line.startswith("::error::")]

    def check(self, jobs, **environment):
        return self.run_step({LISTING: self.page(jobs)}, **environment)

    def calls(self):
        return [json.loads(line) for line in self.read("gh", "calls.jsonl").splitlines()]

    def assert_fails(self, result, *expected):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for text in expected:
            self.assertIn(text, result.stdout)

    def test_every_job_successful_passes(self):
        result = self.check(self.jobs())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("::error", result.stdout)
        for name in self.expected:
            self.assertIn(name + "\n", result.stdout)
        self.assertEqual(self.calls(), [{"method": "GET", "path": LISTING, "body": None, "paginate": True}])

    def test_a_leg_cancelled_before_it_ran_fails_the_gate(self):
        """What happened: the leg's own conclusion is `cancelled`, whatever `needs.package-tests.result` says. The
        step does not read `needs` at all."""
        result = self.check(self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)}))
        expected = f'::error::Job "{CANCELLED_LEG}" did not succeed: status completed, conclusion cancelled'
        self.assert_fails(result, expected)
        self.assertEqual(result.stdout.count("did not succeed"), 1)
        with open(self.script, encoding="utf-8") as handle:
            self.assertNotIn("needs.", handle.read())
        self.assertEqual(self.step["if"], "always()")

    # A job cancelled with no runner and no step tested nothing. Two causes list it exactly alike: GitHub never gave it
    # a runner (23 jobs from 2026-11-06 to 12-07 UTC, "The job was not acquired by Runner of type hosted even after
    # multiple attempts"), or a newer push cancelled the run while it queued (87 in the same days, "Canceling since a
    # higher priority waiting request ... exists"). The gate still fails either way, and says which, as far as the runs
    # of the branch show it, so that a superseded run is not re-run and nobody hunts for a flaky test in either
    # (docs/08-repository-hardening.md §5).
    NEVER_RAN = "never ran: it was cancelled with no runner and no step"
    # Not a job that passed, said once for the run: the verdict when the gate can say nothing more, and otherwise a
    # plain line under it.
    GENERIC = (
        "Not every job of this run succeeded; a job that never ran, or had not started when this check ran, is not a"
        " job that passed"
    )
    SUPERSEDED = "this run is superseded, so there is nothing to re-run here"
    RERUN = "re-run the failed jobs"
    CAPACITY = "no newer push the gate can see cancelled them: GitHub-hosted runner capacity did"
    OLDER_RERUN = "a re-run of an older run of this branch did"
    # The gate says only what the listing shows: GitHub promises neither that the branch's listing is current seconds
    # after a newer run is created nor that a pull request's head branch keeps its name, so "no newer run" is "none
    # listed", and the advice to re-run says so and sends its reader to the pull request first (merge-gate review of
    # PR #29, round 7). `CERTAIN` is what it said before, as though it knew.
    NONE_LISTED = "no newer run of this workflow is listed for this branch"
    UNLESS = (
        "No newer run of this branch is listed, so re-run the failed jobs, unless someone cancelled the run on purpose"
        " or the pull request or branch shows a newer run than this one"
    )
    CERTAIN = ("this workflow has no newer run", "This is the branch's newest run", "so no newer push cancelled them")
    # "Newer" is matched on head repository and kind as well as branch, so the newest run named is the newest of those,
    # not of the branch: a greater id of another kind may be listed (merge-gate review of PR #29, round 8).
    SAME = "from the same head repository and of the same kind (pull request, or push and dispatch)"
    NEWEST_LISTED = f"it is the newest run listed for this branch {SAME}"
    # When the gate cannot tell, it says why, in words true of that case (merge-gate review of PR #29, round 5: one
    # sentence said "could not be read or its runs listed" when the runs were listed and this run was not among them),
    # and names a person's cancel as the no-newer-run verdict does.
    UNKNOWN = "so the gate cannot tell which"
    UNREAD = "this run's branch could not be read"
    NO_HEAD = "the API gives this run no head repository or branch"
    UNLISTED = "this workflow's runs of this branch could not be listed"
    NOT_ON_PAGE = "this run is not among the runs listed for its branch"
    # GitHub does not document the order of a workflow's runs, so the page is trusted to show the branch's newest run
    # only when it is the whole listing (merge-gate review of PR #29, round 6).
    NO_COUNT = "the API did not say how many runs this branch has"
    MORE_RUNS = "this branch has more runs than one page lists"
    NO_TOTAL = object()
    PERSON = "or a person cancelled the run (re-run the failed jobs unless that was on purpose)"
    OTHERS_PASSED = "Every other job succeeded, but"
    NONE_RAN = "No job of this run ran: all"
    NEVER_GOT_A_RUNNER = "never got a runner"
    # What the step said before it asked: "every job that ran" when none had, and a re-run for a superseded run.
    OLD_HEADLINE = "Every job that ran succeeded"
    # A job not completed, with no runner and no step, when the gate starts: one the run was cancelling, before the
    # jobs API listed it so (run 48232841801's gate saw 8 queued and 4 cancelled; merge-gate review of PR #29,
    # round 4).
    NOT_STARTED = "had not started when this check ran: it had no runner and no step"
    STILL_LISTED = "still listed as not started when this check ran"

    def unran_line(self, name):
        """A job that never ran, in one line: one annotation a job, not two (merge-gate review of PR #29, round 3)."""
        return f'Job "{name}" did not succeed: status completed, conclusion cancelled; it {self.NEVER_RAN}'

    def waiting_line(self, name, status="queued"):
        """A job that had not started when the gate ran, in one line of its own."""
        return f'Job "{name}" did not succeed: status {status}, conclusion none; it {self.NOT_STARTED}'

    def gate_listing(self, listed):
        """A listing as the jobs API gave it to a gate that started seconds after its run was cancelled: `listed` is
        (name, status, conclusion) in the API's order, none of them with a runner or a step, then this job."""
        jobs = [self.listed_job(name, status, conclusion, False) for name, status, conclusion in listed]
        return [*jobs, self.listed_job(self.own, "in_progress", None, True)]

    def all_unrun(self):
        return self.jobs(**{name: ("completed", "cancelled", False) for name in self.expected})

    @staticmethod
    def run_entry(run_id, started, event="pull_request", repository=REPO, branch=BRANCH, created=None, attempt=1):
        """A run as the API describes it. `started` is `run_started_at`, which a re-run resets; `created` is the
        run's `created_at` in a listing (the same as `started` unless given), which a re-run keeps."""
        return {"id": run_id, "run_attempt": attempt, "run_started_at": started, "created_at": created or started,
                "event": event, "head_branch": branch,
                "head_repository": None if repository is None else {"full_name": repository}}

    def check_with_runs(self, jobs, runs=(), own=None, omit=(), attempt=1, listed=None, total=None):
        """The listing, then this attempt as `actions/runs/{id}/attempts/{n}` describes it (a pull request run on
        BRANCH unless `own` says otherwise), then the branch's runs of the workflow: `runs` and then this one, or
        `listed` exactly, in its order, when given. Its `total_count` is `total`, or, unless given, the number of
        different ids listed, as for a page that is the whole listing; `NO_TOTAL` leaves it out. `omit` leaves
        "attempt" or "runs" unanswered, as a request that fails. For a later attempt the attempt endpoint's
        `created_at` is the attempt's, as GitHub gives it (run 43819230576: 06:47:44 for attempt 1, 07:56:57 for
        attempt 2), and the listing's is the run's."""
        own = own or self.run_entry(44175108735, STARTED)
        listing = LISTING.replace("/attempts/1/", f"/attempts/{attempt}/")
        endpoint = ATTEMPT.replace("/attempts/1", f"/attempts/{attempt}")
        described = dict(own, workflow_id=WORKFLOW_ID, run_attempt=attempt, created_at=own["run_started_at"])
        # A run with no branch is answered as a request for branch "-" would be, listing it: the step must not ask.
        branch = own["head_branch"] or "-"
        branch_runs = f"{RUNS}?{urllib.parse.urlencode([('branch', branch), ('per_page', '100')])}"
        listed = [*runs, own] if listed is None else listed
        answer = {"total_count": len({json.dumps(run["id"]) for run in listed}) if total is None else total,
                  "workflow_runs": listed}
        if total is self.NO_TOTAL:
            del answer["total_count"]
        responses = {listing: self.page(jobs), endpoint: described, branch_runs: answer}
        for name in omit:
            del responses[{"attempt": endpoint, "runs": branch_runs}[name]]
        return self.run_step(responses, RUN_ATTEMPT=str(attempt))

    def assert_no_rerun_advice(self, result):
        self.assertNotIn(self.RERUN, result.stdout)
        self.assertNotIn(self.OLD_HEADLINE, result.stdout)

    def test_a_job_that_never_got_a_runner_is_named_as_such(self):
        result = self.check_with_runs(self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)}))
        self.assert_fails(
            result,
            f"::error::{self.unran_line(CANCELLED_LEG)}",
            f"::error::{self.OTHERS_PASSED} 1 {self.NEVER_GOT_A_RUNNER}, and {self.NONE_LISTED}",
            self.CAPACITY,
            '"The job was not acquired by Runner of type hosted"',
            self.UNLESS,
            "is not a job that passed",
        )
        for text in self.CERTAIN:
            self.assertNotIn(text, result.stdout)
        self.assertNotIn(self.SUPERSEDED, result.stdout)
        self.assertNotIn(self.OLD_HEADLINE, result.stdout)
        self.assertEqual(
            self.calls(),
            [
                {"method": "GET", "path": LISTING, "body": None, "paginate": True},
                {"method": "GET", "path": ATTEMPT, "body": None, "paginate": False},
                {"method": "GET", "path": f"{RUNS}?branch=claude%2Fa-branch&per_page=100", "body": None,
                 "paginate": False},
            ],
        )

    def test_several_jobs_that_never_got_a_runner_are_counted(self):
        changes = {
            CANCELLED_LEG: ("completed", "cancelled", False),
            "Strict memory safety": ("completed", "cancelled", False),
        }
        result = self.check_with_runs(self.jobs(**changes))
        self.assert_fails(result, f"{self.OTHERS_PASSED} 2 {self.NEVER_GOT_A_RUNNER}", self.UNLESS)
        self.assertEqual(result.stdout.count(self.NEVER_RAN), 2)

    def test_a_null_runner_name_counts_as_none(self):
        jobs = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        for job in jobs:
            if job["name"] == CANCELLED_LEG:
                job["runner_name"] = None
                del job["steps"]
        self.assert_fails(self.check_with_runs(jobs), self.unran_line(CANCELLED_LEG), self.OTHERS_PASSED)

    # Run 48088235848's gate, as its log lists the jobs (job 147608759775): a newer push cancelled every job while it
    # queued, and `Required checks` (`always()`) started before the jobs API had caught up, so four jobs were listed
    # cancelled and eight still queued, none with a runner. The API lists all twelve cancelled since. One of the four
    # was the Xcode 16.4 leg, since dropped, so it is left out here: three cancelled and eight queued.
    RUN_48088235848 = (
        ("App tests (iOS simulator, the rest)", "completed", "cancelled"),
        ("App tests (iOS simulator, tour)", "queued", None),
        ("App tests (macOS)", "queued", None),
        ("Package tests (Xcode 27 / macOS 27)", "completed", "cancelled"),
        ("swift-format lint", "queued", None),
        ("Release build (iOS simulator)", "queued", None),
        ("App tests (iOS simulator, sharing and devices)", "completed", "cancelled"),
        ("Adversarial security tests", "queued", None),
        ("Release build (macOS)", "queued", None),
        ("App tests (iOS simulator, import and export)", "queued", None),
        ("Strict memory safety", "queued", None),
    )
    # Run 48232841801's gate, from its log and annotations (job 148071589333, started 2026-12-09T05:27:25Z, head
    # bb8411c): eight queued and four cancelled, none with a runner; run 48236137266 of the branch had superseded it.
    # The Xcode 16.4 leg, one of the four and since dropped, is left out.
    RUN_48232841801 = (
        ("Release build (iOS simulator)", "queued", None),
        ("App tests (iOS simulator, sharing and devices)", "queued", None),
        ("App tests (iOS simulator, import and export)", "queued", None),
        ("Package tests (Xcode 27 / macOS 27)", "queued", None),
        ("App tests (iOS simulator, tour)", "completed", "cancelled"),
        ("App tests (macOS)", "completed", "cancelled"),
        ("Adversarial security tests", "queued", None),
        ("Strict memory safety", "queued", None),
        ("Release build (macOS)", "completed", "cancelled"),
        ("swift-format lint", "queued", None),
        ("App tests (iOS simulator, the rest)", "queued", None),
    )

    def test_a_superseded_run_is_never_sent_to_be_run_again(self):
        """Run 48088235848: a newer push cancelled every job while it queued, and `Required checks` still ran
        (`always()`), seconds later, while the jobs API still listed eight of them queued and four cancelled, none
        with a runner (three cancelled here: the fourth was the Xcode 16.4 leg, since dropped). None ran, so nothing
        "that ran succeeded", and a re-run would spend every macOS job on a commit nobody wants and cancel the newer
        run in the same group. (Once the API caught up, every job lists as one that never got a runner:
        `test_a_superseded_run_says_so_first`.)"""
        newer = self.run_entry(48088235999, "2026-11-17T21:30:00Z")
        result = self.check_with_runs(self.gate_listing(self.RUN_48088235848), [newer])
        self.assert_fails(
            result,
            "::error::Run 48088235999 of this workflow, for the same branch, was created after this one",
            self.SUPERSEDED,
            "run 48088235999 is the one that counts",
            "is not a job that passed",
        )
        self.assertEqual(result.stdout.count(self.NEVER_RAN), 3)
        self.assertEqual(result.stdout.count(self.NOT_STARTED), 8)
        self.assert_no_rerun_advice(result)
        self.assertNotIn(self.OTHERS_PASSED, result.stdout)
        self.assertNotIn(self.NONE_RAN, result.stdout)
        self.assertEqual(len(self.calls()), 3)

    def test_a_run_whose_jobs_were_all_cancelled_before_they_started_says_none_ran(self):
        """No newer run: a person cancelled the run, or no runner came for any job. Never "every other job
        succeeded"."""
        result = self.check_with_runs(self.all_unrun())
        self.assert_fails(
            result,
            f"::error::{self.NONE_RAN} {len(self.expected)} were cancelled before they got a runner, and"
            f" {self.NONE_LISTED}",
            self.CAPACITY,
            self.OLDER_RERUN,
            "or a person cancelled the run",
            self.UNLESS,
        )
        self.assertNotIn(self.OTHERS_PASSED, result.stdout)
        self.assertNotIn(self.OLD_HEADLINE, result.stdout)
        self.assertNotIn(self.SUPERSEDED, result.stdout)

    def test_one_job_without_a_runner_in_a_superseded_run_is_not_sent_to_be_run_again(self):
        """Runs 44385989824 and 44629318365, attempt 2 of each: eleven jobs passed, one was still queued when a newer
        push cancelled the run. The listing is the one run 44175108735 gave for a job GitHub never found a runner for;
        only the newer run tells them apart."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        result = self.check_with_runs(unrun, [self.run_entry(44396892392, "2026-11-17T21:00:00Z")])
        self.assert_fails(result, "Run 44396892392 of this workflow", self.SUPERSEDED)
        self.assert_no_rerun_advice(result)
        self.assertNotIn(self.OTHERS_PASSED, result.stdout)

    def test_a_newer_run_is_named_beside_any_other_failure(self):
        """A job cancelled on a runner (a newer push stops running jobs too) beside one that failed: no word about
        runner supply, but the run is still superseded."""
        jobs = self.jobs(
            **{CANCELLED_LEG: ("completed", "cancelled", True), "App tests (macOS)": ("completed", "failure")}
        )
        result = self.check_with_runs(jobs, [self.run_entry(48088235999, "2026-11-17T21:30:00Z")])
        self.assert_fails(result, self.SUPERSEDED, f'Job "{CANCELLED_LEG}" did not succeed')
        self.assertNotIn(self.NEVER_RAN, result.stdout)
        self.assertNotIn(self.NEVER_GOT_A_RUNNER, result.stdout)
        self.assert_no_rerun_advice(result)

    def test_when_the_gate_cannot_tell_every_cause_is_named_with_why(self):
        """The gate asks the API twice more; if it cannot tell, it names every cause (runner capacity, another run of
        the branch, a person), the words on the job's page that tell them apart and the remedy of each, and says what it
        could not do, in words true of that case and no other's. The verdict is red either way."""
        later = "2026-11-17T21:30:00Z"
        cases = {
            "this attempt not answered": {"omit": ("attempt",), "why": self.UNREAD},
            "the branch's runs not answered": {"omit": ("runs",), "why": self.UNLISTED},
            # The runs were listed, an older one among them, but this run was not on the page.
            "this run not on the page": {
                "own": self.run_entry(44175108735, STARTED),
                "drop_self": True,
                "why": self.NOT_ON_PAGE,
            },
            # The runs were listed, this one among them, but the page is not known to be the whole listing.
            "the listing gives no count": {"total": self.NO_TOTAL, "why": self.NO_COUNT},
            "the branch has more runs than the page lists": {"total": 101, "why": self.MORE_RUNS},
            "this attempt has no branch": {
                "own": self.run_entry(44175108735, STARTED, branch=None),
                "asks": False,
                "why": self.NO_HEAD,
            },
            # A deleted fork: no head repository. Another run without one, on a branch of the same name, is not the
            # same head, and a missing field matches nothing.
            "this attempt has no head repository": {
                "own": self.run_entry(44175108735, STARTED, repository=None),
                "runs": [self.run_entry(44200000001, later, repository=None)],
                "asks": False,
                "why": self.NO_HEAD,
            },
        }
        reasons = {self.UNREAD, self.NO_HEAD, self.UNLISTED, self.NOT_ON_PAGE, self.NO_COUNT, self.MORE_RUNS}
        for label, case in cases.items():
            for jobs, lead in ((self.all_unrun(), self.NONE_RAN), (self.jobs(**{CANCELLED_LEG: ("completed",
                    "cancelled", False)}), self.OTHERS_PASSED)):
                with self.subTest(case=label, lead=lead):
                    if case.get("drop_self"):
                        responses = {
                            LISTING: self.page(jobs),
                            ATTEMPT: dict(case["own"], workflow_id=WORKFLOW_ID),
                            f"{RUNS}?branch=claude%2Fa-branch&per_page=100": {
                                "total_count": 1,
                                "workflow_runs": [self.run_entry(44100000000, "2026-11-17T20:00:00Z")],
                            },
                        }
                        result = self.run_step(responses)
                    else:
                        result = self.check_with_runs(
                            jobs, case.get("runs", ()), own=case.get("own"), omit=case.get("omit", ()),
                            total=case.get("total"),
                        )
                    self.assert_fails(
                        result,
                        lead,
                        f"{case['why']}, {self.UNKNOWN}",
                        '"The job was not acquired by Runner of type hosted": re-run the failed jobs',
                        '"Canceling since a higher priority waiting request ... exists": if the branch has a newer run'
                        " there is nothing to re-run, see that run; if not, re-run the failed jobs",
                        f"{self.PERSON}; {case['why']}",
                        "is not a job that passed",
                    )
                    self.assertIn(case["why"], self.errors(result)[0])
                    for other in reasons - {case["why"]}:
                        self.assertNotIn(other, result.stdout)
                    self.assertNotIn("the gate did not look", result.stdout)
                    self.assertNotIn(self.UNLESS, result.stdout)
                    self.assertNotIn(self.SUPERSEDED, result.stdout)
                    self.assertNotIn(self.OLD_HEADLINE, result.stdout)
                    if case.get("asks") is False:
                        self.assertEqual([call["path"] for call in self.calls()], [LISTING, ATTEMPT])

    def test_only_a_later_run_of_the_same_branch_and_kind_supersedes(self):
        """What the concurrency group (`CI-<ref>`) would not have cancelled this run for does not count: an earlier
        run, even one re-run since (its `run_started_at` is then later than this run's), another fork's branch of the
        same name, a push or dispatch where this is a pull request, this run itself, and an id that is not one. Each
        alone leaves the gate saying no newer run of the branch is listed."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        later = "2026-11-17T21:30:00Z"
        others = [
            self.run_entry(44100000000, "2026-11-17T20:00:00Z"),
            self.run_entry(44100000001, later, created="2026-11-17T20:00:00Z", attempt=2),
            self.run_entry(44200000001, later, repository="someone/watchword"),
            self.run_entry(44200000002, later, event="push"),
            self.run_entry(44200000003, later, event="workflow_dispatch"),
            self.run_entry(44175108735, later),
            self.run_entry("44200000004; echo", later),
            self.run_entry("044200000005", later),
            self.run_entry("4417510873", later),
            self.run_entry(None, later),
        ]
        result = self.check_with_runs(unrun, others)
        self.assert_fails(result, self.CAPACITY, self.UNLESS)
        self.assertNotIn(self.SUPERSEDED, result.stdout)
        result = self.check_with_runs(unrun, [*others, self.run_entry(44200000007, later)])
        self.assert_fails(result, "Run 44200000007 of this workflow", self.SUPERSEDED)
        self.assert_no_rerun_advice(result)

    # "Newer" is by run id, which a re-run keeps. By `run_started_at`, which GitHub resets on every re-run, both of
    # the next two cases came out backwards (merge-gate review of PR #29, round 2), and 6 of the 25 superseded attempts
    # of 2026-11-06 to 12-07 no longer read as superseded once their superseding run had been re-run
    # (docs/08-repository-hardening.md §5).

    def test_an_old_run_re_run_since_does_not_supersede_the_newest(self):
        """Run A of the branch, superseded long ago, is re-run while this run (B, the branch's newest) queues. A's
        re-run joins the concurrency group and cancels B's queued jobs, and A's attempt 2 has started after B did. B
        is the head the pull request needs: the gate must tell its reader to re-run it, not point at A."""
        old = self.run_entry(44100000000, "2026-11-17T21:10:00Z", created="2026-11-17T08:00:00Z", attempt=2)
        for jobs, lead in ((self.all_unrun(), self.NONE_RAN), (self.jobs(**{CANCELLED_LEG: ("completed",
                "cancelled", False)}), self.OTHERS_PASSED)):
            with self.subTest(lead=lead):
                result = self.check_with_runs(jobs, [old])
                self.assert_fails(result, lead, self.CAPACITY, self.OLDER_RERUN, self.UNLESS)
                self.assertNotIn(self.SUPERSEDED, result.stdout)
                self.assertNotIn("Run 44100000000", result.stdout)

    def test_a_re_run_of_an_obsolete_run_is_superseded_by_the_run_created_after_it(self):
        """This attempt is attempt 2 of run B, made after the branch's newer run C was created and started. C's
        `run_started_at` is earlier than this attempt's start, and the attempt endpoint's `created_at` is this
        attempt's own; only the id says C is newer. Advising a re-run here would spend the macOS jobs on a commit
        nobody wants and, rejoining the group, cancel C if it is still running."""
        own = self.run_entry(44175108735, "2026-11-17T23:00:00Z", created=STARTED, attempt=2)
        newer = self.run_entry(44200000001, "2026-11-17T21:30:00Z")
        result = self.check_with_runs(self.all_unrun(), [newer], own=own, attempt=2)
        self.assert_fails(
            result,
            "::error::Run 44200000001 of this workflow, for the same branch, was created after this one",
            self.SUPERSEDED,
            "whatever cancelled its jobs",
            "run 44200000001 is the one that counts",
        )
        self.assert_no_rerun_advice(result)
        self.assertNotIn(self.NONE_RAN, result.stdout)
        self.assertEqual(
            [call["path"] for call in self.calls()],
            [LISTING.replace("/attempts/1/", "/attempts/2/"), f"{ATTEMPT[:-1]}2",
             f"{RUNS}?branch=claude%2Fa-branch&per_page=100"],
        )

    def test_a_run_created_in_the_same_second_with_a_greater_id_is_newer(self):
        """Times have a second's resolution; two pushes in one second tie by time and not by id."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        result = self.check_with_runs(unrun, [self.run_entry(44175108736, STARTED)])
        self.assert_fails(result, "Run 44175108736 of this workflow", self.SUPERSEDED)
        self.assert_no_rerun_advice(result)
        # Ids of different lengths compare as numbers, not as text.
        result = self.check_with_runs(unrun, [self.run_entry(9175108735, STARTED)])
        self.assertNotIn(self.SUPERSEDED, result.stdout)
        result = self.check_with_runs(unrun, [self.run_entry(100000000000, STARTED)])
        self.assert_fails(result, "Run 100000000000 of this workflow", self.SUPERSEDED)

    def test_the_run_that_counts_is_the_newest_whatever_the_listing_order(self):
        """GitHub does not document the order of a workflow's runs (newest first today). With two runs of the branch
        newer than this one, the gate named the first newer one listed, so a listing oldest first sent the reader to a
        run that was itself superseded (merge-gate review of PR #29, round 5). It names the greatest id, whatever the
        order: every permutation of an older run, two newer ones and this one, then a newer id of another length and
        greater ids of another kind (a push and a dispatch, which are not this pull request's group), in several
        orders. The run named is then not the newest listed for the branch, so the gate says which runs it is the
        newest of (merge-gate review of PR #29, round 8, whose proof of concept listed a dispatch)."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        own = self.run_entry(44175108735, STARTED)
        older = self.run_entry(44100000000, "2026-11-17T20:00:00Z")
        between = self.run_entry(44175108740, "2026-11-17T21:00:00Z")
        newest = self.run_entry(44175108799, "2026-11-17T22:00:00Z")
        for listed in itertools.permutations([older, between, newest, own]):
            with self.subTest(order=[run["id"] for run in listed]):
                result = self.check_with_runs(unrun, listed=list(listed))
                errors = self.errors(result)
                self.assertTrue(errors[0].startswith("Run 44175108799 of this workflow, for the same"), errors[0])
                self.assertIn(f"run 44175108799 is the one that counts: {self.NEWEST_LISTED}", errors[0])
                self.assertNotIn("44175108740", result.stdout)
                self.assert_no_rerun_advice(result)
        longer = self.run_entry(100000000000, "2026-11-17T23:00:00Z")
        push = self.run_entry(200000000000, "2026-11-17T23:30:00Z", event="push")
        dispatch = self.run_entry(300000000000, "2026-11-17T23:45:00Z", event="workflow_dispatch")
        runs = [between, newest, longer, push, dispatch, older, own]
        shuffled = [runs, runs[::-1]]
        for seed in range(3):
            order = list(runs)
            random.Random(seed).shuffle(order)
            shuffled.append(order)
        for listed in shuffled:
            with self.subTest(order=[run["id"] for run in listed]):
                result = self.check_with_runs(unrun, listed=listed)
                self.assertIn(f"run 100000000000 is the one that counts: {self.NEWEST_LISTED}", self.errors(result)[0])
                for other in ("44175108740", "44175108799", "200000000000", "300000000000"):
                    self.assertNotIn(other, result.stdout)

    def test_a_page_that_is_not_the_whole_listing_never_says_this_is_the_newest(self):
        """A branch with more runs than the page of 100 holds. If GitHub listed them oldest first, page 1 could hold
        this run and 99 older ones while every newer run sat on page 2, and the gate told its reader this was the
        branch's newest run and to re-run it (merge-gate review of PR #29, round 6, whose proof of concept is the first
        case). The page holds no newer run here in any order, and the gate cannot tell: it says why and advises no
        re-run. So too when the listing gives no `total_count`, or one that is not a number, and when the page repeats
        a run, so that 100 entries are 99 runs of 100."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        own = self.run_entry(44175108735, STARTED)
        older = [self.run_entry(44175100000 + index, "2026-11-17T20:00:00Z") for index in range(99)]
        orders = {"oldest first": [*older, own], "newest first": [own, *older[::-1]]}
        for seed in range(2):
            order = [*older, own]
            random.Random(seed).shuffle(order)
            orders[f"shuffled {seed}"] = order
        repeated = [*older[:98], older[0], own]
        cases = [(label, listed, 150, self.MORE_RUNS) for label, listed in orders.items()]
        cases += [
            ("one more run than the page", [*older, own], 101, self.MORE_RUNS),
            ("a run repeated", repeated, 100, self.MORE_RUNS),
            ("no count", [*older, own], self.NO_TOTAL, self.NO_COUNT),
            ("a null count", [*older, own], None, self.NO_COUNT),
            ("a count as text", [*older, own], "150", self.NO_COUNT),
        ]
        for label, listed, total, why in cases:
            for jobs, lead in ((self.all_unrun(), self.NONE_RAN), (unrun, self.OTHERS_PASSED)):
                with self.subTest(case=label, lead=lead):
                    if total is None:
                        own_entry = dict(own, workflow_id=WORKFLOW_ID)
                        responses = {
                            LISTING: self.page(jobs),
                            ATTEMPT: own_entry,
                            f"{RUNS}?branch=claude%2Fa-branch&per_page=100": {"total_count": None,
                                                                             "workflow_runs": listed},
                        }
                        result = self.run_step(responses)
                    else:
                        result = self.check_with_runs(jobs, listed=listed, total=total)
                    errors = self.errors(result)
                    self.assertTrue(errors[0].startswith(lead), errors[0])
                    self.assertIn(f"{self.PERSON}; {why}, {self.UNKNOWN}", errors[0])
                    self.assertNotIn(self.UNLESS, result.stdout)
                    self.assertNotIn(self.NONE_LISTED, result.stdout)
                    self.assertNotIn(self.SUPERSEDED, result.stdout)
                    self.assertLessEqual(len(errors), 10)
                    self.assertEqual(result.returncode, 1)

    def test_a_newer_run_on_a_page_that_is_not_the_whole_listing_is_not_said_to_be_the_newest(self):
        """A newer run on the page shows this run superseded in any order, so there is still nothing to re-run. But
        when the page is not the whole listing, or lacks this run, a newer run still may sit off the page, so the gate
        does not call the one it saw the one that counts: it says the branch's newest run counts, that run or one
        created after it, and why it cannot say which."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        own = self.run_entry(44175108735, STARTED)
        newer = self.run_entry(44175108799, "2026-11-17T22:00:00Z")
        older = [self.run_entry(44175100000 + index, "2026-11-17T20:00:00Z") for index in range(98)]
        cases = {
            "more runs than the page lists": ([*older, own, newer], 150, self.MORE_RUNS),
            "no count": ([*older, own, newer], self.NO_TOTAL, self.NO_COUNT),
            "this run not listed": ([*older, newer], None, self.NOT_ON_PAGE),
        }
        for label, (listed, total, why) in cases.items():
            with self.subTest(case=label):
                result = self.check_with_runs(unrun, listed=listed, total=total)
                errors = self.errors(result)
                self.assertTrue(errors[0].startswith("Run 44175108799 of this workflow, for the same"), errors[0])
                self.assertIn(self.SUPERSEDED, errors[0])
                self.assertIn(
                    f"the one that counts is the branch's newest run {self.SAME}, run 44175108799 or one created after"
                    f" it ({why})",
                    errors[0],
                )
                self.assertNotIn("run 44175108799 is the one that counts", result.stdout)
                self.assertNotIn(self.NEWEST_LISTED, result.stdout)
                self.assert_no_rerun_advice(result)
                self.assertEqual(result.returncode, 1)

    def test_a_whole_listing_is_trusted_at_its_edges(self):
        """A page is the whole listing when it holds at least `total_count` different runs: exactly 100 of 100, or
        more than a count that has fallen behind. Then the gate says what it saw, as before."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        own = self.run_entry(44175108735, STARTED)
        older = [self.run_entry(44175100000 + index, "2026-11-17T20:00:00Z") for index in range(99)]
        for total in (100, 99, 0):
            with self.subTest(total=total):
                result = self.check_with_runs(unrun, listed=[*older, own], total=total)
                self.assert_fails(result, self.CAPACITY, self.UNLESS)
                self.assertNotIn(self.UNKNOWN, result.stdout)
                newer = self.run_entry(44175108799, "2026-11-17T22:00:00Z")
                result = self.check_with_runs(unrun, listed=[*older[1:], own, newer], total=total)
                self.assert_fails(result, "run 44175108799 is the one that counts")
                self.assertNotIn("or one created after it", result.stdout)

    def test_a_fork_s_run_and_a_push_run_are_superseded_by_their_own_kind(self):
        later = "2026-11-17T21:30:00Z"
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        fork = self.run_entry(44175108735, STARTED, repository="someone/watchword")
        cases = {
            "a fork's pull request": (fork, self.run_entry(44200000001, later, repository="someone/watchword")),
            "a push to main": (
                self.run_entry(44175108735, STARTED, event="push", branch="main"),
                self.run_entry(44200000001, later, event="workflow_dispatch", branch="main"),
            ),
        }
        for label, (own, newer) in cases.items():
            with self.subTest(case=label):
                result = self.check_with_runs(unrun, [newer], own=own)
                self.assert_fails(result, "Run 44200000001 of this workflow", self.SUPERSEDED)
                self.assert_no_rerun_advice(result)

    def test_a_failure_with_nothing_cancelled_or_unfinished_asks_nothing_more(self):
        """Every job completed and none was cancelled: nothing cut the run short, so its failures are its own, newer
        run or not, and the gate asks nothing more. (A job still unfinished asks: a superseded run's gate often sees
        its jobs queued, `test_a_superseded_run_whose_jobs_are_still_listed_queued_says_so_first`.)"""
        for state in (("completed", "failure"), ("completed", "timed_out"), ("completed", "failure", False)):
            with self.subTest(state=state):
                result = self.check(self.jobs(**{"App tests (macOS)": state}))
                self.assert_fails(result, 'Job "App tests (macOS)" did not succeed')
                self.assertEqual([call["path"] for call in self.calls()], [LISTING])
                self.assertEqual(self.errors(result)[0], self.GENERIC)
                self.assertNotIn(self.NEVER_GOT_A_RUNNER, result.stdout)
                self.assertNotIn(self.NOT_STARTED, result.stdout)
                self.assertNotIn(self.SUPERSEDED, result.stdout)

    def test_a_job_that_ran_is_never_said_not_to_have(self):
        """Cancelled on a runner (a timeout's cancel, a person's), or with a step run, or failed without a runner, or
        unfinished on a runner: each is a job that did not succeed, never one that "never ran" or "had not started",
        and no word about runner supply."""
        cases = {
            "cancelled on a runner": ("completed", "cancelled", True),
            "failed": ("completed", "failure", True),
            "failed without a runner": ("completed", "failure", False),
            "running on a runner": ("in_progress", None, True),
            "queued on a runner": ("queued", None, True),
        }
        for label, state in cases.items():
            with self.subTest(case=label):
                result = self.check_with_runs(self.jobs(**{CANCELLED_LEG: state}))
                self.assert_fails(result, f'Job "{CANCELLED_LEG}" did not succeed')
                self.assertNotIn(self.NEVER_RAN, result.stdout)
                self.assertNotIn(self.NOT_STARTED, result.stdout)
                self.assertNotIn(self.NEVER_GOT_A_RUNNER, result.stdout)
                self.assert_no_rerun_advice(result)
                self.assertEqual(self.errors(result)[0], self.GENERIC)
        jobs = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        for job in jobs:
            if job["name"] == CANCELLED_LEG:
                job["steps"] = [{"name": "Set up job", "status": "completed", "conclusion": "cancelled", "number": 1}]
        result = self.check_with_runs(jobs)
        self.assert_fails(result, f'Job "{CANCELLED_LEG}" did not succeed')
        self.assertNotIn(self.NEVER_RAN, result.stdout)
        # A runner was assigned, and the job was cancelled before its first step.
        for job in jobs:
            if job["name"] == CANCELLED_LEG:
                job["steps"], job["runner_name"], job["runner_id"] = [], "GitHub Actions 1000002457", 1000002457
        result = self.check_with_runs(jobs)
        self.assert_fails(result, f'Job "{CANCELLED_LEG}" did not succeed')
        self.assertNotIn(self.NEVER_RAN, result.stdout)

    # A superseded run's gate often starts before the jobs API lists its jobs cancelled: GitHub counts `needs:` done
    # once the run is cancelled, and the listing catches up seconds later (48088235848 and 48065231941 saw eight
    # queued and four cancelled, 48232841801 the same). The gate asked about a newer run only when a job was listed
    # cancelled, and listed every queued job as a failure ahead of those that never ran (merge-gate review of PR #29,
    # round 4). A job unfinished with no runner and no step had not started: it is asked about like one that never ran,
    # and named in a line of its own among them, after every real failure.

    def assert_no_job_read_as_failed_ahead(self, result):
        """No line names an unstarted job as a failure: each queued job's line says it had not started."""
        for line in self.errors(result) + result.stdout.splitlines():
            if "conclusion none" in line:
                self.assertIn(self.NOT_STARTED, line)

    def test_a_superseded_run_whose_jobs_are_still_listed_queued_says_so_first(self):
        """Run 48232841801's gate-time listing, eight queued and four cancelled, with run 48236137266 newer."""
        newer = self.run_entry(48236137266, "2026-12-09T05:27:20Z")
        result = self.check_with_runs(self.gate_listing(self.RUN_48232841801), [newer])
        self.assert_fails(result)
        self.assertEqual(len(self.calls()), 3)
        errors = self.assert_bounded(result, "Run 48236137266 of this workflow, for the same branch", self.expected)
        self.assertIn(self.SUPERSEDED, errors[0])
        self.assert_no_rerun_advice(result)
        self.assert_no_job_read_as_failed_ahead(result)
        for name, status, _ in self.RUN_48232841801:
            line = self.unran_line(name) if status == "completed" else self.waiting_line(name)
            self.assertEqual(result.stdout.count(line), 1, name)
            self.assertEqual(self.summary().count(f"- {line}"), 1, name)

    def test_a_run_whose_jobs_are_all_still_queued_is_asked_about(self):
        """Every job queued with no runner when the gate starts: with a newer run, superseded; with none, the causes
        and the remedy, without saying they were cancelled or that any job failed; unable to look, every cause and
        what the gate could not do."""
        queued = tuple((name, "queued", None) for name in self.expected)
        newer = self.run_entry(48236137266, "2026-12-09T05:27:20Z")
        result = self.check_with_runs(self.gate_listing(queued), [newer])
        self.assertEqual(len(self.calls()), 3)
        errors = self.assert_bounded(result, "Run 48236137266 of this workflow", self.expected)
        self.assertIn(self.SUPERSEDED, errors[0])
        self.assertEqual(result.stdout.count(self.NOT_STARTED), len(self.expected))
        self.assertNotIn(self.NEVER_RAN, result.stdout)
        self.assert_no_rerun_advice(result)
        self.assert_no_job_read_as_failed_ahead(result)

        result = self.check_with_runs(self.gate_listing(queued))
        count = len(self.expected)
        lead = f"No job of this run ran: none of the {count} got a runner ({count} {self.STILL_LISTED}"
        errors = self.assert_bounded(result, lead, self.expected)
        self.assertTrue(errors[0].startswith(lead), errors[0])
        for text in (self.NONE_LISTED, self.CAPACITY, self.OLDER_RERUN, self.UNLESS):
            self.assertIn(text, errors[0])
        self.assertNotIn("were cancelled before they got a runner", result.stdout)
        self.assertNotIn(self.SUPERSEDED, result.stdout)
        self.assertNotIn(self.OTHERS_PASSED, result.stdout)
        self.assert_no_job_read_as_failed_ahead(result)

        result = self.check_with_runs(self.gate_listing(queued), omit=("runs",))
        errors = self.assert_bounded(result, lead, self.expected)
        self.assertIn(f"{self.PERSON}; {self.UNLISTED}, {self.UNKNOWN}", errors[0])
        self.assertNotIn(self.SUPERSEDED, result.stdout)

    def test_a_job_that_had_not_started_beside_passing_jobs_is_named_as_such(self):
        for state, status in ((("queued", None, False), "queued"), (("waiting", None, False), "waiting"),
                              # Not a listing the API gives: the classification rests on status and runner, and a
                              # conclusion on an unfinished job does not make it one that was cancelled.
                              (("in_progress", "cancelled", False), "in_progress")):
            with self.subTest(status=status):
                result = self.check_with_runs(self.jobs(**{CANCELLED_LEG: state}))
                self.assertEqual(len(self.calls()), 3)
                errors = self.errors(result)
                self.assertTrue(
                    errors[0].startswith(f"{self.OTHERS_PASSED} 1 {self.NEVER_GOT_A_RUNNER} (1 {self.STILL_LISTED}"),
                    errors[0],
                )
                self.assertIn(self.UNLESS, errors[0])
                self.assertEqual(len(errors), 2)
                self.assertTrue(errors[1].startswith(f'Job "{CANCELLED_LEG}" did not succeed: status {status}'))
                self.assertIn(self.NOT_STARTED, errors[1])
                self.assertNotIn(self.NEVER_RAN, result.stdout)
                result = self.check_with_runs(
                    self.jobs(**{CANCELLED_LEG: state}), [self.run_entry(48236137266, "2026-12-09T05:27:20Z")]
                )
                self.assertIn(self.SUPERSEDED, self.errors(result)[0])
                self.assert_no_rerun_advice(result)

    def test_an_unfinished_job_on_a_runner_is_asked_about_and_listed_as_a_failure(self):
        """Still running when the gate starts: a listing behind a cancel (or a `needs:` miss). It asks, and the job
        is a line of its own ahead of any that never ran, never one that had not started."""
        changes = {name: ("queued", None, False) for name in self.expected[:4]}
        changes["Release build (macOS)"] = ("in_progress", None, True)
        for runs, first in (([self.run_entry(48236137266, "2026-12-09T05:27:20Z")], self.SUPERSEDED),
                            ([], self.GENERIC)):
            with self.subTest(newer=bool(runs)):
                result = self.check_with_runs(self.jobs(**changes), runs)
                self.assertEqual(len(self.calls()), 3)
                errors = self.errors(result)
                self.assertIn(first, errors[0])
                self.assertEqual(
                    errors[1], 'Job "Release build (macOS)" did not succeed: status in_progress, conclusion none'
                )
                self.assertEqual(sum(self.NOT_STARTED in line for line in errors[2:]), 4)
                self.assert_no_rerun_advice(result)

    def test_a_failure_comes_before_jobs_that_had_not_started(self):
        """One job failed on its runner and the run was then cancelled, the rest still queued at gate time: the
        failure is the first job line, with or without a newer run."""
        failed = "Strict memory safety"
        listed = tuple((name, "queued", None) for name in self.expected if name != failed)
        jobs = self.gate_listing(listed) + [self.listed_job(failed, "completed", "failure", True)]
        for runs, first in (([self.run_entry(48236137266, "2026-12-09T05:27:20Z")], self.SUPERSEDED),
                            ([], self.GENERIC)):
            with self.subTest(newer=bool(runs)):
                result = self.check_with_runs(jobs, runs)
                errors = self.assert_bounded(result, first, self.expected)
                self.assertEqual(errors[1], f'Job "{failed}" did not succeed: status completed, conclusion failure')
                self.assert_no_rerun_advice(result)

    def test_the_first_step_says_no_more_than_needs_shows(self):
        """`needs.<job_id>.result` is success, failure, cancelled or skipped ("Possible values are", GitHub's contexts
        reference, the `needs` context): a cancelled job's own check has no failure, so the line must not send the
        reader to one (merge-gate review of PR #29, round 4); a result is never "had not finished", and for an ordinary
        failure the next step gives a status and a conclusion, not a cause, so the line names neither (round 5)."""
        step = next(step for step in self.job["steps"] if step.get("name") == "Fail unless every gate job succeeded")
        self.assertIn(
            '"::error::A required job failed, was cancelled or was skipped: the next step names each job that did not'
            ' succeed"',
            step["run"],
        )
        tested = re.findall(r"contains\(needs\.\*\.result, '([a-z]+)'\)", step["if"])
        self.assertEqual(tested, ["failure", "cancelled", "skipped"])
        line = re.search(r'"::error::([^"]*)"', step["run"]).group(1)
        for word in ("failed", "was cancelled", "was skipped"):
            self.assertIn(word, line)
        for word in ("has the failure", "had not finished", "not started", "why", "because"):
            self.assertNotIn(word, step["run"])

    def test_runner_supply_is_named_only_when_every_other_job_passed(self):
        """A job that never ran beside one that failed, or beside a listing the gate cannot vouch for, is named, but
        the run is not called sound apart from runner supply, and no re-run is advised."""
        unrun = (CANCELLED_LEG, ("completed", "cancelled", False))
        cases = {
            "another job failed": self.jobs(**dict([unrun, ("App tests (macOS)", ("completed", "failure"))])),
            "a leg is missing": self.jobs(**dict([unrun, ("Release build (macOS)", None)])),
            "an unknown job": self.jobs(**dict([unrun, ("A new job", ("completed", "success"))])),
            "this job is missing": self.jobs(**dict([unrun, (self.own, None)])),
        }
        for label, jobs in cases.items():
            with self.subTest(case=label):
                result = self.check_with_runs(jobs)
                self.assert_fails(result, self.unran_line(CANCELLED_LEG))
                # The job that failed or the listing's fault comes before the job that never ran.
                self.assertEqual(self.errors(result)[0], self.GENERIC)
                self.assertTrue(self.errors(result)[-1].startswith(self.unran_line(CANCELLED_LEG)))
                self.assertNotIn(self.NEVER_GOT_A_RUNNER, result.stdout)
                self.assert_no_rerun_advice(result)

    # GitHub makes annotations, which the check and the run's summary show, of a step's first ten `::error::` lines
    # only (https://github.com/actions/toolkit/blob/main/docs/problem-matchers.md: "10 error annotations ... per
    # step"); the rest stay in the log. Run 48228476556, superseded, had eleven jobs that never ran, the step printed
    # two error lines for each before its diagnosis, and the check's annotations were ten lines about five jobs, without
    # the "superseded" one (merge-gate review of PR #29, round 3). So the run's verdict comes first, there are ten error
    # lines at most, and every job's line is in the log once and in the job summary.

    def assert_bounded(self, result, verdict, failed):
        """The verdict is the first error line; there are at most ten; each of `failed` (job names) is named once in the
        log, and the summary has the verdict and every one of them."""
        errors = self.errors(result)
        self.assertIn(verdict, errors[0])
        self.assertLessEqual(len(errors), 10, "\n".join(errors))
        for name in failed:
            self.assertEqual(result.stdout.count(f'Job "{name}" did not succeed'), 1, name)
        named = [line for line in errors if line.startswith("Job ")]
        if len(failed) > 9:
            self.assertEqual(len(named), 8)
            self.assertIn(f"...and {len(failed) - 8} more, not made annotations", errors[-1])
            self.assertIn("in this step's log below and in the job summary", errors[-1])
        else:
            self.assertEqual(len(named), len(failed))
            self.assertNotIn("more, not made annotations", result.stdout)
        summary = self.summary()
        self.assertTrue(summary.startswith("### Required checks: run 44175108735, attempt "), summary)
        self.assertIn(errors[0], summary)
        for name in failed:
            self.assertEqual(summary.count(f'- Job "{name}" did not succeed'), 1, name)
        return errors

    def test_a_superseded_run_says_so_first(self):
        """Every job never ran and a newer run exists: "superseded" is the first annotation, not the twenty-fifth."""
        result = self.check_with_runs(self.all_unrun(), [self.run_entry(48232841801, "2026-11-17T21:30:00Z")])
        self.assert_fails(result)
        errors = self.assert_bounded(result, "Run 48232841801 of this workflow", self.expected)
        self.assertIn(self.SUPERSEDED, errors[0])
        self.assertNotIn(self.GENERIC, errors)
        self.assertIn(self.GENERIC + "\n", result.stdout)
        self.assertIn(self.SUPERSEDED, self.summary())
        for name in self.expected:
            self.assertIn(self.unran_line(name), result.stdout)

    def test_many_jobs_that_never_got_a_runner_say_so_first(self):
        """No newer run: the advice to re-run is the first annotation, with five legs not acquired (two lines each put
        it eleventh before) and with every leg."""
        for count in (5, 9, 10, len(self.expected)):
            with self.subTest(count=count):
                names = self.expected[:count]
                jobs = self.jobs(**{name: ("completed", "cancelled", False) for name in names})
                result = self.check_with_runs(jobs)
                lead = self.NONE_RAN if count == len(self.expected) else self.OTHERS_PASSED
                errors = self.assert_bounded(result, lead, names)
                self.assertIn(self.UNLESS, errors[0])
                self.assertNotIn(self.SUPERSEDED, result.stdout)

    def test_when_the_gate_cannot_tell_it_says_so_first(self):
        for jobs, lead in ((self.all_unrun(), self.NONE_RAN), (self.jobs(**{name: ("completed", "cancelled", False)
                for name in self.expected[:6]}), self.OTHERS_PASSED)):
            with self.subTest(lead=lead):
                result = self.check_with_runs(jobs, omit=("runs",))
                failed = [job["name"] for job in jobs if job["conclusion"] == "cancelled"]
                errors = self.assert_bounded(result, lead, failed)
                self.assertIn(self.UNKNOWN, errors[0])

    def test_a_failure_is_never_cut_for_a_job_that_never_ran(self):
        """One leg failed on its runner and eleven never ran: the failure is an annotation, ahead of them."""
        failed = "Release build (iOS simulator)"
        changes = {name: ("completed", "cancelled", False) for name in self.expected if name != failed}
        changes[failed] = ("completed", "failure")
        result = self.check_with_runs(self.jobs(**changes))
        errors = self.assert_bounded(result, self.GENERIC, self.expected)
        self.assertEqual(errors[1], f'Job "{failed}" did not succeed: status completed, conclusion failure')

    def test_without_a_diagnosis_the_run_level_line_is_first(self):
        result = self.check(self.jobs(**{"App tests (macOS)": ("completed", "failure")}))
        self.assert_fails(result)
        self.assertEqual(
            self.errors(result),
            [self.GENERIC, 'Job "App tests (macOS)" did not succeed: status completed, conclusion failure'],
        )
        self.assertIn('- Job "App tests (macOS)" did not succeed', self.summary())

    def test_without_a_step_summary_the_step_still_fails_and_says_why(self):
        newer = self.run_entry(48232841801, "2026-11-17T21:30:00Z")
        for value in (None, ""):
            with self.subTest(summary=value):
                own = self.run_entry(44175108735, STARTED)
                described = dict(own, workflow_id=WORKFLOW_ID, created_at=own["run_started_at"])
                responses = {
                    LISTING: self.page(self.all_unrun()),
                    ATTEMPT: described,
                    f"{RUNS}?branch=claude%2Fa-branch&per_page=100": {"total_count": 2, "workflow_runs": [newer, own]},
                }
                environment = {} if value is None else {"GITHUB_STEP_SUMMARY": value}
                self.write("gh/responses.json", json.dumps(responses))
                self.write("gh/calls.jsonl", "")
                values = {"REPO": REPO, "RUN_ID": "44175108735", "RUN_ATTEMPT": "1", "SELF": self.own,
                          "EXPECTED": self.step["env"]["EXPECTED"], **environment}
                result = self.run_process(["bash", self.script], GH_STUB=self.path("gh"), GH_TOKEN="not-a-token",
                                          **values)
                self.assert_fails(result, self.SUPERSEDED)
                self.assertIn(self.SUPERSEDED, self.errors(result)[0])
                self.assertNotIn("unbound variable", result.stderr)

    def test_a_passing_run_writes_no_summary(self):
        result = self.check(self.jobs())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.summary(), "")

    def test_a_job_that_failed_or_was_skipped_fails_the_gate(self):
        for conclusion in ("failure", "skipped", "timed_out", "neutral", "action_required", "startup_failure"):
            with self.subTest(conclusion=conclusion):
                result = self.check(self.jobs(**{"App tests (macOS)": ("completed", conclusion)}))
                expected = f'Job "App tests (macOS)" did not succeed: status completed, conclusion {conclusion}'
                self.assert_fails(result, expected)

    def test_a_job_that_has_not_finished_fails_the_gate_without_waiting(self):
        # Every status the REST description lists but `completed`.
        for status in ("queued", "in_progress", "waiting", "requested", "pending"):
            with self.subTest(status=status):
                result = self.check(self.jobs(**{"Release build (macOS)": (status, None)}))
                expected = f'Job "Release build (macOS)" did not succeed: status {status}, conclusion none'
                self.assert_fails(result, expected)

    def test_every_job_that_did_not_succeed_is_named(self):
        changes = {CANCELLED_LEG: ("completed", "cancelled"), "Strict memory safety": ("completed", "failure")}
        result = self.check(self.jobs(**changes))
        self.assert_fails(
            result, f'Job "{CANCELLED_LEG}" did not succeed', 'Job "Strict memory safety" did not succeed'
        )

    def test_the_job_itself_is_set_aside_and_must_be_there(self):
        """It is in the listing, still running; that must not fail it. But a listing without it is not this run's."""
        result = self.check(self.jobs(**{self.own: None}))
        self.assert_fails(result, f'Expected this job ("{self.own}") once among the run\'s jobs and found it 0 times')
        twice = self.jobs() + [{"name": self.own, "status": "completed", "conclusion": "success"}]
        self.assert_fails(self.check(twice), "found it 2 times")

    def test_an_empty_listing_fails(self):
        self.assert_fails(self.check([]), "the listing is empty or is not this run's")
        self.assert_fails(self.run_step({LISTING: {}}))

    def test_a_request_that_fails_fails_the_gate(self):
        result = self.run_step({})
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("completed and succeeded", result.stdout)
        self.assertIn("HTTP 404", result.stderr)

    def test_a_second_page_is_read(self):
        """More jobs than a page holds: the failure on the second page counts, and so does the success."""
        jobs = self.jobs()
        pages = [self.page(jobs[:5]), self.page(jobs[5:])]
        result = self.run_step({LISTING: pages})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.calls()[0]["paginate"])
        jobs[-2]["conclusion"] = "cancelled"
        result = self.run_step({LISTING: [self.page(jobs[:5]), self.page(jobs[5:])]})
        self.assert_fails(result, f'Job "{jobs[-2]["name"]}" did not succeed: status completed, conclusion cancelled')
        # Only the first page arriving is a listing with jobs missing.
        result = self.run_step({LISTING: self.page(self.jobs()[:5])})
        self.assert_fails(result, "a leg that was never created has not passed")

    def test_a_leg_that_was_never_created_fails_the_gate(self):
        """A mistyped matrix entry makes no job, so no job fails: only the list of what should be there shows it."""
        result = self.check(self.jobs(**{"App tests (iOS simulator, tour)": None}))
        expected = 'Expected job "App tests (iOS simulator, tour)" once among the run\'s jobs and found it 0 times'
        self.assert_fails(result, expected)

    def test_a_job_the_gate_does_not_know_fails_it(self):
        result = self.check(self.jobs(**{"A new job": ("completed", "success")}))
        self.assert_fails(result, '::error::Job "A new job" is not one this gate expects')
        twice = self.jobs() + [{"name": CANCELLED_LEG, "status": "completed", "conclusion": "success"}]
        expected = f'Expected job "{CANCELLED_LEG}" once among the run\'s jobs and found it 2 times'
        self.assert_fails(self.check(twice), expected)

    def test_one_name_inside_another_is_not_that_job(self):
        jobs = self.jobs(**{"App tests (macOS)": None, "App tests (macOS) again": ("completed", "success")})
        unknown = 'Job "App tests (macOS) again" is not one this gate expects'
        self.assert_fails(self.check(jobs), unknown, 'Expected job "App tests (macOS)" once')

    def test_values_that_are_not_what_they_should_be_check_nothing(self):
        values = (
            ("RUN_ID", "1; echo"),
            ("RUN_ATTEMPT", ""),
            ("REPO", "ericsuh/watchword/../other"),
            ("RUN_ID", ""),
            # Ids are compared by length and then digit by digit, so a leading zero would make a smaller id look
            # larger; GitHub never sends one.
            ("RUN_ID", "044175108735"),
        )
        for name, value in values:
            with self.subTest(variable=name, value=value):
                result = self.check(self.jobs(), **{name: value})
                self.assert_fails(result, "nothing was checked")
                self.assertEqual(self.calls(), [])

    def test_a_later_attempt_asks_for_its_own_jobs(self):
        """A re-run of failed jobs, as attempt 2 of run 44175108735 went: every job listed under the new attempt,
        those carried over as well as the one run again, so it passes."""
        listing = LISTING.replace("/attempts/1/", "/attempts/2/")
        result = self.run_step({listing: self.page(self.jobs())}, RUN_ATTEMPT="2")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.calls()[0]["path"], listing)

    def test_a_later_attempt_that_lists_only_what_it_ran_fails_closed(self):
        """GitHub's REST description does not say that a later attempt lists the jobs it carried over. If one ever
        listed only the leg it ran again, the gate must go red, not judge the re-run leg alone."""
        listing = LISTING.replace("/attempts/1/", "/attempts/2/")
        rerun = [job for job in self.jobs() if job["name"] in (CANCELLED_LEG, self.own)]
        result = self.run_step({listing: self.page(rerun)}, RUN_ATTEMPT="2")
        self.assert_fails(result, 'Expected job "Adversarial security tests" once among the run\'s jobs and found it 0')
        self.assertNotIn(f'Expected job "{CANCELLED_LEG}"', result.stdout)

    def test_the_list_of_expected_jobs_is_the_workflow_s_jobs(self):
        """EXPECTED is written by hand beside the jobs it names. If a job or a matrix leg is added, renamed or removed
        and the list is not, the gate would fail every run, or worse, not expect a job that should block."""
        jobs = workflow()["jobs"]
        others = {key: job for key, job in jobs.items() if key != "required"}
        names = [name for job in others.values() for name in job_names(job)]
        self.assertEqual(len(names), len(set(names)), "two jobs have the same name")
        self.assertEqual(sorted(self.expected), sorted(names))
        self.assertEqual(len(self.expected), len(set(self.expected)))
        self.assertTrue(all(name == name.strip() and name for name in self.expected))
        self.assertEqual(self.own, self.job["name"])
        self.assertNotIn(self.own, names)

    def test_the_gate_waits_for_every_job(self):
        jobs = workflow()["jobs"]
        self.assertEqual(sorted(self.job["needs"]), sorted(key for key in jobs if key != "required"))
        self.assertEqual(self.job["if"], "always()")

    def test_the_job_has_only_the_token_it_needs_and_takes_values_through_env(self):
        self.assertEqual(self.job["permissions"], {"contents": "read", "actions": "read"})
        self.assertFalse(any("uses" in step for step in self.job["steps"]), "the gate checks nothing out")
        with open(self.script, encoding="utf-8") as handle:
            self.assertNotIn("${{", handle.read())
        env = self.step["env"]
        self.assertEqual(env["GH_TOKEN"], "${{ github.token }}")
        self.assertEqual(env["REPO"], "${{ github.repository }}")
        self.assertEqual(env["RUN_ID"], "${{ github.run_id }}")
        self.assertEqual(env["RUN_ATTEMPT"], "${{ github.run_attempt }}")
        # No other job of the workflow reads run metadata.
        for key, job in workflow()["jobs"].items():
            if key != "required":
                self.assertEqual(job["permissions"], {"contents": "read"}, key)


if __name__ == "__main__":
    unittest.main()
