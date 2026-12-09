"""The inline script of ci.yml's `Required checks` job, run as it is in the file against a stand-in `gh`.

`Required checks` is the one check branch protection names, so what it lets through is what can merge. It judged
`needs.*.result`, and a matrix job's result turned out not to be its legs' together: in run 44175108735 the Xcode 16.4
leg of the package tests was cancelled by the platform after 33 minutes without a runner, having run no step, the
matrix job's result was still `success`, and the gate went green (docs/06-adversarial-review.md Z119). The step tested
here asks the API for every job of the run attempt instead, and holds them to a list of the jobs it expects."""

import json
import os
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
CANCELLED_LEG = "Package tests (Xcode 16.4 / macOS 15)"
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
        self.write("gh/responses.json", json.dumps(responses))
        self.write("gh/calls.jsonl", "")
        values = {"REPO": REPO, "RUN_ID": "44175108735", "RUN_ATTEMPT": "1", "SELF": self.own}
        values["EXPECTED"] = self.step["env"]["EXPECTED"]
        values.update(environment)
        return self.run_process(["bash", self.script], GH_STUB=self.path("gh"), GH_TOKEN="not-a-token", **values)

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
    SUPERSEDED = "this run is superseded, so there is nothing to re-run here"
    RERUN = "re-run the failed jobs"
    CAPACITY = "no newer push cancelled them: either GitHub-hosted runner capacity did"
    UNLESS = "Unless someone cancelled it on purpose, re-run the failed jobs"
    UNKNOWN = "this branch's runs could not be listed, so the gate cannot tell which"
    OTHERS_PASSED = "Every other job succeeded, but"
    NONE_RAN = "No job of this run ran: all"
    NEVER_GOT_A_RUNNER = "never got a runner"
    # What the step said before it asked: "every job that ran" when none had, and a re-run for a superseded run.
    OLD_HEADLINE = "Every job that ran succeeded"

    def all_unrun(self):
        return self.jobs(**{name: ("completed", "cancelled", False) for name in self.expected})

    @staticmethod
    def run_entry(run_id, started, event="pull_request", repository=REPO, branch=BRANCH):
        return {"id": run_id, "run_started_at": started, "created_at": started, "event": event, "head_branch": branch,
                "head_repository": None if repository is None else {"full_name": repository}}

    def check_with_runs(self, jobs, runs=(), own=None, omit=()):
        """The listing, then this attempt as `actions/runs/{id}/attempts/{n}` describes it (a pull request run on
        BRANCH unless `own` says otherwise), then the branch's runs of the workflow: this one and `runs`. `omit` leaves
        "attempt" or "runs" unanswered, as a request that fails."""
        own = own or self.run_entry(44175108735, STARTED)
        attempt = dict(own, workflow_id=WORKFLOW_ID)
        # A run with no branch is answered as a request for branch "-" would be, listing it: the step must not ask.
        branch = own["head_branch"] or "-"
        branch_runs = f"{RUNS}?{urllib.parse.urlencode([('branch', branch), ('per_page', '100')])}"
        responses = {
            LISTING: self.page(jobs),
            ATTEMPT: attempt,
            branch_runs: {"total_count": len(runs) + 1, "workflow_runs": [*runs, own]},
        }
        for name in omit:
            del responses[{"attempt": ATTEMPT, "runs": branch_runs}[name]]
        return self.run_step(responses)

    def assert_no_rerun_advice(self, result):
        self.assertNotIn(self.RERUN, result.stdout)
        self.assertNotIn(self.OLD_HEADLINE, result.stdout)

    def test_a_job_that_never_got_a_runner_is_named_as_such(self):
        result = self.check_with_runs(self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)}))
        self.assert_fails(
            result,
            f'::error::Job "{CANCELLED_LEG}" {self.NEVER_RAN}',
            f"::error::{self.OTHERS_PASSED} 1 {self.NEVER_GOT_A_RUNNER}, and no newer run",
            self.CAPACITY,
            '"The job was not acquired by Runner of type hosted"',
            self.UNLESS,
            "is not a job that passed",
        )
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
        self.assert_fails(self.check_with_runs(jobs), f'Job "{CANCELLED_LEG}" {self.NEVER_RAN}', self.OTHERS_PASSED)

    def test_a_superseded_run_is_never_sent_to_be_run_again(self):
        """Run 48088235848: a newer push cancelled every job while it queued, and `Required checks` still ran
        (`always()`). Every job lists as one that never got a runner; none ran, so nothing "that ran succeeded", and a
        re-run would spend twelve macOS jobs on a commit nobody wants and cancel the newer run in the same group."""
        newer = self.run_entry(48088235999, "2026-11-17T21:30:00Z")
        result = self.check_with_runs(self.all_unrun(), [newer])
        self.assert_fails(
            result,
            "::error::Run 48088235999 of this workflow, for the same branch, started after this one did",
            self.SUPERSEDED,
            "run 48088235999 is the one that counts",
            "is not a job that passed",
        )
        self.assertEqual(result.stdout.count(self.NEVER_RAN), len(self.expected))
        self.assert_no_rerun_advice(result)
        self.assertNotIn(self.OTHERS_PASSED, result.stdout)
        self.assertNotIn(self.NONE_RAN, result.stdout)

    def test_a_run_whose_jobs_were_all_cancelled_before_they_started_says_none_ran(self):
        """No newer run: a person cancelled the run, or no runner came for any job. Never "every other job
        succeeded"."""
        result = self.check_with_runs(self.all_unrun())
        self.assert_fails(
            result,
            f"::error::{self.NONE_RAN} {len(self.expected)} were cancelled before they got a runner, and no newer run",
            self.CAPACITY,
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

    def test_when_the_runs_cannot_be_listed_both_causes_are_named(self):
        """The gate asks the API twice more; if it cannot tell, it names both causes, the words on the job's page that
        tell them apart and the remedy of each, and says it could not tell. The verdict is red either way."""
        attempt_without_branch = self.run_entry(44175108735, STARTED, branch=None)
        cases = {
            "this attempt not answered": {"omit": ("attempt",)},
            "the branch's runs not answered": {"omit": ("runs",)},
            "this run not on the page": {"own": self.run_entry(44175108735, STARTED), "drop_self": True},
            "this attempt has no branch": {"own": attempt_without_branch},
        }
        for label, case in cases.items():
            for jobs, lead in ((self.all_unrun(), self.NONE_RAN), (self.jobs(**{CANCELLED_LEG: ("completed",
                    "cancelled", False)}), self.OTHERS_PASSED)):
                with self.subTest(case=label, lead=lead):
                    if case.get("drop_self"):
                        responses = {
                            LISTING: self.page(jobs),
                            ATTEMPT: dict(case["own"], workflow_id=WORKFLOW_ID),
                            f"{RUNS}?branch=claude%2Fa-branch&per_page=100": {"total_count": 0, "workflow_runs": []},
                        }
                        result = self.run_step(responses)
                    else:
                        result = self.check_with_runs(jobs, own=case.get("own"), omit=case.get("omit", ()))
                    self.assert_fails(
                        result,
                        lead,
                        self.UNKNOWN,
                        '"The job was not acquired by Runner of type hosted": re-run the failed jobs',
                        '"Canceling since a higher priority waiting request ... exists": nothing to re-run',
                        "is not a job that passed",
                    )
                    self.assertNotIn(self.UNLESS, result.stdout)
                    self.assertNotIn(self.SUPERSEDED, result.stdout)
                    self.assertNotIn(self.OLD_HEADLINE, result.stdout)

    def test_only_a_later_run_of_the_same_branch_and_kind_supersedes(self):
        """What the concurrency group (`CI-<ref>`) would not have cancelled this run for does not count: an earlier
        run, another fork's branch of the same name, a push or dispatch where this is a pull request, this run itself,
        and an answer that is not an id and a time. Each alone leaves the gate saying no newer run has started."""
        unrun = self.jobs(**{CANCELLED_LEG: ("completed", "cancelled", False)})
        later = "2026-11-17T21:30:00Z"
        others = [
            self.run_entry(44100000000, "2026-11-17T20:00:00Z"),
            self.run_entry(44200000001, later, repository="someone/watchword"),
            self.run_entry(44200000002, later, event="push"),
            self.run_entry(44200000003, later, event="workflow_dispatch"),
            self.run_entry(44175108735, later),
            self.run_entry("44200000004; echo", later),
            self.run_entry(44200000005, "tomorrow"),
            self.run_entry(44200000006, STARTED),
        ]
        result = self.check_with_runs(unrun, others)
        self.assert_fails(result, self.CAPACITY, self.UNLESS)
        self.assertNotIn(self.SUPERSEDED, result.stdout)
        result = self.check_with_runs(unrun, [*others, self.run_entry(44200000007, later)])
        self.assert_fails(result, "Run 44200000007 of this workflow", self.SUPERSEDED)
        self.assert_no_rerun_advice(result)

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

    def test_a_failure_with_nothing_cancelled_asks_nothing_more(self):
        for state in (("completed", "failure"), ("completed", "timed_out"), ("queued", None)):
            with self.subTest(state=state):
                result = self.check(self.jobs(**{"App tests (macOS)": state}))
                self.assert_fails(result, 'Job "App tests (macOS)" did not succeed')
                self.assertEqual([call["path"] for call in self.calls()], [LISTING])
                self.assertNotIn(self.NEVER_GOT_A_RUNNER, result.stdout)
                self.assertNotIn(self.SUPERSEDED, result.stdout)

    def test_a_job_that_ran_is_never_said_not_to_have(self):
        """Cancelled on a runner (a timeout's cancel, a person's), or with a step run, or failed or still queued
        without a runner: each is a job that did not succeed, never one that "never ran", and no word about runner
        supply."""
        cases = {
            "cancelled on a runner": ("completed", "cancelled", True),
            "failed": ("completed", "failure", True),
            "failed without a runner": ("completed", "failure", False),
            "queued without a runner": ("queued", None, False),
            # Not a listing the API gives, but a classification must not rest on the conclusion alone.
            "unfinished without a runner, conclusion cancelled": ("in_progress", "cancelled", False),
        }
        for label, state in cases.items():
            with self.subTest(case=label):
                result = self.check_with_runs(self.jobs(**{CANCELLED_LEG: state}))
                self.assert_fails(result, f'Job "{CANCELLED_LEG}" did not succeed')
                self.assertNotIn(self.NEVER_RAN, result.stdout)
                self.assertNotIn(self.NEVER_GOT_A_RUNNER, result.stdout)
                self.assert_no_rerun_advice(result)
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
                self.assert_fails(result, f'Job "{CANCELLED_LEG}" {self.NEVER_RAN}')
                self.assertNotIn(self.NEVER_GOT_A_RUNNER, result.stdout)
                self.assert_no_rerun_advice(result)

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
        values = (("RUN_ID", "1; echo"), ("RUN_ATTEMPT", ""), ("REPO", "ericsuh/watchword/../other"), ("RUN_ID", ""))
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
