"""The inline script of ci.yml's `plan` job, run as it is in the file against a stand-in `gh`.

It decides whether a run needs its Mac jobs. The rule (docs/08-repository-hardening.md §5): they are left out only where
the run can show that they could report nothing new, or where the run cannot let anything merge, and whatever cannot be
shown runs everything. So each test here takes a run that leaves them out and breaks one fact of its reasoning: every
one must turn the answer to `full`, and say why. What `Required checks` makes of the answer is test_required_checks.py's."""

import json
import os
import re
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_required_checks as gate  # noqa: E402

STEP = "Decide whether the Mac jobs run"
REPO = "ericsuh/watchword"
RUN_ID = "48300000001"
WORKFLOW_ID = 383674041
ELSEWHERE = "someone/watchword"


def sha(name):
    """A commit id a test can read: the name's letters as hexadecimal, padded."""
    return (name.encode().hex() + "0" * 40)[:40]


# A merge to main: MAIN, whose one parent is BEFORE, squashed from the head HEAD of a pull request that was up to date
# with BEFORE. Then a pull request of documents: its head DOCS, merged into MAIN for its run as MERGE.
BEFORE, HEAD, MAIN, DOCS, MERGE = (sha(name) for name in ("before", "head", "main", "docs", "merge"))
# Runs, oldest first: the push of BEFORE; the last weekly run of main, on some commit; the head's; the push of MAIN; then
# those a test adds.
PARENT, WEEKLY, TESTED, PUSHED, LATER, LATEST = (48100000001 + 10000000 * place for place in range(6))
# 60 days before the run that asks was created.
CREATED, SINCE = "2026-12-20T10:00:00Z", "2026-10-21"
TREE, OTHER_TREE, DOCS_TREE = (sha(name) for name in ("tree", "other", "dtree"))


class PlanTestCase(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("gh", support.FAKE_GH)
        self.job = gate.workflow()["jobs"]["plan"]
        self.step = next(step for step in self.job["steps"] if step.get("name") == STEP)
        self.script = self.write("step.sh", support.workflow_script(STEP, gate.CI))

    # What the API answers, by path.

    @staticmethod
    def commit(tree, *parents):
        return {"sha": "", "tree": {"sha": tree}, "parents": [{"sha": parent} for parent in parents]}

    @staticmethod
    def pull(head=HEAD, merge=MAIN, merged="2026-12-20T10:00:00Z", base="main", repository=REPO, number=70):
        return {"number": number, "merged_at": merged, "merge_commit_sha": merge, "state": "closed",
                "base": {"ref": base, "repo": {"full_name": repository}}, "head": {"sha": head}}

    @staticmethod
    def runs_path(commit=None, **fields):
        fields = {**({} if commit is None else {"head_sha": commit}), **fields, "per_page": "100"}
        return f"repos/{REPO}/actions/workflows/{WORKFLOW_ID}/runs?{urllib.parse.urlencode(fields)}"

    @classmethod
    def main_path(cls, event):
        return cls.runs_path(branch="main", event=event, created=f">={SINCE}")

    @staticmethod
    def jobs_path(run):
        return f"repos/{REPO}/actions/runs/{run}/jobs?filter=all&per_page=30"

    @staticmethod
    def run_of(run, event, commit, branch="main"):
        return {"id": run, "event": event, "head_sha": commit, "head_branch": branch}

    def runs(self, commit, **runs):
        """The listing of a commit's runs: event=run id, or a list of them."""
        entries = [self.run_of(run, event, commit) for event, ids in runs.items()
                   for run in (ids if isinstance(ids, list) else [ids])]
        return {self.runs_path(commit): {"total_count": len(entries), "workflow_runs": entries}}

    def main_runs(self, commit=BEFORE, **runs):
        """The two listings of main's scheduled and dispatched runs: event=run id, or a list of them."""
        answers = {}
        for event in ("schedule", "workflow_dispatch"):
            ids = runs.get(event, [])
            entries = [self.run_of(run, event, commit) for run in (ids if isinstance(ids, list) else [ids])]
            answers[self.main_path(event)] = {"total_count": len(entries), "workflow_runs": entries}
        return answers

    @staticmethod
    def gate_job(status="completed", conclusion="success", name="Required checks", attempt=1, ran=True):
        return {"name": name, "status": status, "conclusion": conclusion, "run_attempt": attempt,
                "runner_name": "GitHub Actions 7" if ran else "", "steps": [{"name": "Set up job"}] if ran else []}

    def listing(self, *jobs, beside=()):
        """A run's jobs: those given, and in each attempt `Plan` and the Linux package tests, which succeeded."""
        attempts = sorted({job["run_attempt"] for job in jobs} or {1}, key=str)
        others = [self.gate_job(name=name, attempt=attempt) for attempt in attempts
                  for name in ("Plan", "Package tests (Linux)")]
        every = [{**job, "id": place} for place, job in enumerate([*others, *beside, *jobs], 1)]
        return {"total_count": len(every), "jobs": every}

    def says(self, run, *jobs, beside=()):
        return {self.jobs_path(run): self.listing(*jobs, beside=beside)}

    def passes(self, *runs):
        return {path: answer for run in runs for path, answer in self.says(run, self.gate_job()).items()}

    def fails(self, *runs):
        """As a run whose Mac leg failed is listed."""
        leg = self.gate_job(conclusion="failure", name="App tests (macOS)")
        gate_job = self.gate_job(conclusion="failure")
        return {path: answer for run in runs for path, answer in self.says(run, gate_job, beside=[leg]).items()}

    def never_ran(self, *runs):
        """As a run is listed whose Mac leg was cancelled before it got a runner."""
        leg = self.gate_job(conclusion="cancelled", name="App tests (macOS)", ran=False)
        gate_job = self.gate_job(conclusion="failure")
        return {path: answer for run in runs for path, answer in self.says(run, gate_job, beside=[leg]).items()}

    def asking(self):
        """What the API says of the run that asks, and of a main whose last weekly run passed."""
        return {f"repos/{REPO}/actions/runs/{RUN_ID}": {"workflow_id": WORKFLOW_ID, "created_at": CREATED},
                **self.main_runs(schedule=WEEKLY), **self.passes(WEEKLY)}

    def merged(self):
        """What the API says of MAIN, the merge of a pull request whose own run passed over a BEFORE whose push run
        passed, while MAIN's push run, the one that asks, lists no gate yet."""
        return {
            **self.asking(),
            f"repos/{REPO}/git/commits/{MAIN}": self.commit(TREE, BEFORE),
            # Another pull request that merely contains the commit, still open: its `merge_commit_sha` is a test merge.
            f"repos/{REPO}/commits/{MAIN}/pulls?per_page=100": [self.pull(), self.pull(DOCS, MERGE, None, number=71)],
            f"repos/{REPO}/git/commits/{HEAD}": self.commit(TREE, BEFORE),
            f"repos/{REPO}/compare/{BEFORE}...{HEAD}?per_page=1": {
                "merge_base_commit": {"sha": BEFORE}, "behind_by": 0, "ahead_by": 3},
            **self.runs(HEAD, pull_request=TESTED), **self.passes(TESTED),
            **self.runs(MAIN, push=PUSHED), **self.says(PUSHED),
            **self.runs(BEFORE, push=PARENT), **self.passes(PARENT),
        }

    @staticmethod
    def on_main(commit):
        return f"repos/{REPO}/compare/{commit}...refs/heads/main?per_page=1"

    @staticmethod
    def changed(name="docs/02-architecture.md", status="modified", previous=None):
        return {"filename": name, "status": status, **({} if previous is None else {"previous_filename": previous})}

    def documents(self, *files):
        """What the API says of a ready pull request of documents, over a MAIN whose own push run passed."""
        return {
            **self.asking(),
            f"repos/{REPO}/git/commits/{MERGE}": self.commit(DOCS_TREE, MAIN, DOCS),
            self.on_main(MAIN): {"merge_base_commit": {"sha": MAIN}, "behind_by": 0, "ahead_by": 2},
            f"repos/{REPO}/compare/{MAIN}...{MERGE}": {"files": list(files) or [self.changed()]},
            **self.runs(MAIN, push=PUSHED), **self.passes(PUSHED),
        }

    # A run of the step.

    PUSH = {"EVENT": "push", "REF": "refs/heads/main", "SHA": MAIN, "DRAFT": "", "BASE_REF": "", "HEAD_SHA": ""}
    PULL_REQUEST = {"EVENT": "pull_request", "REF": "refs/pull/72/merge", "SHA": MERGE, "DRAFT": "false",
                    "BASE_REF": "main", "HEAD_SHA": DOCS}

    def run_step(self, responses, event, **changes):
        self.write("gh/responses.json", json.dumps(responses))
        self.write("gh/calls.jsonl", "")
        self.write("summary.md", "")
        self.write("output.txt", "")
        result = self.run_process(
            ["bash", self.script], GH_STUB=self.path("gh"), GH_TOKEN="not-a-token",
            **{"REPO": REPO, "RUN_ID": RUN_ID, "GITHUB_OUTPUT": self.path("output.txt"),
               "GITHUB_STEP_SUMMARY": self.path("summary.md"), **event, **changes})
        self.assertNotIn("unbound variable", result.stderr)
        return result

    def decide(self, responses, event, **changes):
        """(the answer, its reason): the one line the step prints, which the summary has too."""
        result = self.run_step(responses, event, **changes)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (line,) = result.stdout.splitlines()
        self.assertEqual(self.read("summary.md"), f"### Plan\n\n{line}\n")
        answer = re.fullmatch(r"mac=(full|none|draft)\n", self.read("output.txt"))
        self.assertIsNotNone(answer, self.read("output.txt"))
        said = "The Mac jobs run: " if answer.group(1) == "full" else "The Mac jobs are left out: "
        self.assertTrue(line.startswith(said), line)
        return answer.group(1), line[len(said):]

    def calls(self):
        return [json.loads(line) for line in self.read("gh", "calls.jsonl").splitlines()]

    def assert_full(self, responses, event, why, **changes):
        answer, reason = self.decide(responses, event, **changes)
        self.assertEqual(answer, "full", reason)
        self.assertIn(why, reason)

    def assert_every_request_matters(self, responses, event):
        """Each request the answer rests on, failing alone, turns it to `full`."""
        self.assertEqual(self.decide(responses, event)[0], "none")
        asked = [call["path"] for call in self.calls()]
        self.assertEqual(sorted(set(asked)), sorted(responses), "the answer asks for exactly what the test describes")
        self.assertTrue(all(call["method"] == "GET" for call in self.calls()))
        for path in responses:
            with self.subTest(fails=path):
                rest = {key: value for key, value in responses.items() if key != path}
                answer, reason = self.decide(rest, event)
                self.assertEqual(answer, "full", reason)
                self.assertIn("could not be", reason)


class EventTests(PlanTestCase):
    def test_a_draft_leaves_them_out_and_asks_nothing(self):
        for base in ("main", "claude/other"):
            with self.subTest(base=base):
                answer, reason = self.decide({}, self.PULL_REQUEST, DRAFT="true", BASE_REF=base)
                self.assertEqual(answer, "draft")
                self.assertIn("is a draft, which cannot merge", reason)
                self.assertEqual(self.calls(), [])

    def test_a_dispatch_or_an_event_it_does_not_know_runs_them(self):
        """Whatever the rest of the environment says: a dispatch on main's own commit too."""
        for event in ("workflow_dispatch", "merge_group", "schedule", "pull_request_target", ""):
            with self.subTest(event=event):
                everything = {**self.merged(), **self.documents()}
                self.assert_full(everything, {**self.PULL_REQUEST, "EVENT": event, "REF": "refs/heads/main"}, "always has")
                self.assert_full(everything, {**self.PUSH, "EVENT": event, "DRAFT": "true"}, "always has")
                self.assertEqual(self.calls(), [])

    def test_a_push_to_another_branch_runs_them(self):
        for ref in ("refs/heads/main2", "refs/heads/release", "refs/tags/main", ""):
            with self.subTest(ref=ref):
                self.assert_full(self.merged(), {**self.PUSH, "REF": ref}, "always has")

    def test_a_draft_state_that_is_not_known_is_not_a_draft_and_not_a_ready_pull_request(self):
        for draft in ("", "True", "null", "1"):
            with self.subTest(draft=draft):
                self.assert_full(self.documents(), self.PULL_REQUEST, "always has", DRAFT=draft)

    def test_a_pull_request_into_another_branch_runs_them(self):
        """Documents over a branch that nobody tested, which could be pointed at main later."""
        for base in ("claude/other", "", "Main"):
            with self.subTest(base=base):
                self.assert_full(self.documents(), self.PULL_REQUEST, "not into main", BASE_REF=base)

    def test_values_that_are_not_what_they_should_be_run_them_and_ask_nothing(self):
        for name, value in (("REPO", ""), ("REPO", "a/b/c"), ("RUN_ID", ""), ("RUN_ID", "0"),
                            ("RUN_ID", "1/2"), ("SHA", ""), ("SHA", "main"), ("SHA", MAIN[:39]), ("SHA", MAIN + "0")):
            for event, responses in ((self.PUSH, self.merged()), (self.PULL_REQUEST, self.documents())):
                with self.subTest(variable=name, value=value, event=event["EVENT"]):
                    self.assert_full(responses, {**event, name: value}, "is not what it should be")
                    self.assertEqual(self.calls(), [])
        for value in ("", "docs", DOCS[:39]):
            with self.subTest(head=value):
                self.assert_full(self.documents(), self.PULL_REQUEST, "head is not a commit id", HEAD_SHA=value)
                self.assertEqual(self.calls(), [])


class MergedTreeTests(PlanTestCase):
    """A push to main whose tree its pull request's own run tested: the five facts of docs/08 §5, (a) to (e)."""

    def assert_runs(self, why, changes):
        self.assert_full({**self.merged(), **changes}, self.PUSH, why)

    def test_a_merge_of_a_tested_tree_leaves_them_out(self):
        answer, reason = self.decide(self.merged(), self.PUSH)
        self.assertEqual((answer, reason), (
            "none", "this very tree passed already, in a run of this commit or of the pull request merged as it."))

    def test_every_request_it_makes_matters(self):
        self.assert_every_request_matters(self.merged(), self.PUSH)

    def test_a_commit_without_exactly_one_parent(self):
        path = f"repos/{REPO}/git/commits/{MAIN}"
        self.assert_runs("does not have one parent", {path: self.commit(TREE)})
        self.assert_runs("does not have one parent", {path: self.commit(TREE, BEFORE, HEAD)})
        self.assert_runs("has no tree that can be read", {path: {"tree": {}, "parents": [{"sha": BEFORE}]}})

    def test_a_commit_that_no_one_merged_pull_request_made(self):
        """A direct push, a commit a pull request merely contains, one two pull requests claim, one of a pull request
        that never merged, into another branch, or of another repository."""
        path = f"repos/{REPO}/commits/{MAIN}/pulls?per_page=100"
        for label, pulls in (
            ("none", []),
            ("contains it", [self.pull(merge=HEAD)]),
            ("two", [self.pull(), self.pull(DOCS, number=71)]),
            ("two, one elsewhere", [self.pull(), self.pull(DOCS, base="release", number=71)]),
            ("not merged", [self.pull(merged=None)]),
            ("another base", [self.pull(base="release")]),
            ("another repository", [self.pull(repository=ELSEWHERE)]),
            ("no head", [self.pull(head="")]),
            ("a page that may not be all of them", [self.pull()] + [self.pull(merge=HEAD, number=n) for n in range(99)]),
        ):
            with self.subTest(case=label):
                self.assert_runs("is not the merge of exactly one pull request into main", {path: pulls})

    def test_a_tree_that_is_not_the_head_s(self):
        """Main had moved, so the merge is a tree no run saw."""
        self.assert_runs("tree is not its pull request's head's",
                         {f"repos/{REPO}/git/commits/{HEAD}": self.commit(OTHER_TREE, BEFORE)})

    def test_a_head_that_was_not_up_to_date_with_main(self):
        """The pull request's run tested its head merged with main, which was then not the head's own tree."""
        path = f"repos/{REPO}/compare/{BEFORE}...{HEAD}?per_page=1"
        for label, base, behind in (("behind", BEFORE, 1), ("another base", sha("older"), 0), ("both", sha("older"), 2),
                                    ("unknown", None, None)):
            with self.subTest(case=label):
                self.assert_runs("not up to date with main", {path: {
                    "merge_base_commit": {"sha": base}, "behind_by": behind}})

    def test_a_pull_request_whose_gate_did_not_pass(self):
        """An administrator's bypass, a run cut short and one still going."""
        for label, answer in (("failed", self.fails(TESTED)), ("never ran", self.never_ran(TESTED)),
                              ("still going", self.says(TESTED, self.gate_job("in_progress", None))),
                              ("listed twice", self.says(TESTED, self.gate_job(), self.gate_job()))):
            with self.subTest(case=label):
                self.assert_runs(f"`Required checks` did not succeed in run {TESTED} of {HEAD}", answer)

    def test_a_run_that_reported_no_required_checks_is_no_evidence(self):
        """A draft's run is `Draft checks`, one into another branch `Branch checks`: neither tested the merge into main."""
        path = self.jobs_path(TESTED)
        for name in ("Draft checks", "Branch checks", "Required checks (old)", None):
            with self.subTest(name=name):
                jobs = [] if name is None else [self.gate_job(name=name)]
                self.assert_runs(f"no pull request's run of {HEAD} lists `Required checks`", {path: self.listing(*jobs)})
        # A dispatch on the head is not a run of the pull request's merge.
        self.assert_runs("no pull request's run", {**self.runs(HEAD, workflow_dispatch=LATER), **self.passes(LATER)})
        self.assert_runs("no pull request's run", self.runs(HEAD))

    def test_the_newest_run_that_passed_or_failed_decides_whatever_the_order(self):
        old, middle, new = 9, 48200000001, 48200000002
        for order in ((old, middle, new), (new, old, middle), (middle, new, old)):
            listed = self.runs(HEAD, pull_request=list(order))
            with self.subTest(order=order):
                self.assert_runs(f"did not succeed in run {new}", {**listed, **self.passes(old, middle), **self.fails(new)})
                draft = self.says(new, self.gate_job(name="Draft checks"))
                for label, answers in (("the newest", {**self.fails(old, middle), **self.passes(new)}),
                                       ("over a draft's", {**self.fails(old), **self.passes(middle), **draft}),
                                       # The same tree passed: running it again takes nothing away.
                                       ("over one that never ran", {**self.passes(middle), **self.never_ran(new)})):
                    with self.subTest(case=label):
                        self.assertEqual(self.decide({**self.merged(), **listed, **answers}, self.PUSH)[0], "none")
                self.assert_runs(f"did not succeed in run {middle}",
                                 {**listed, **self.passes(old), **self.fails(middle), **self.never_ran(new)})

    def test_a_listing_of_runs_that_is_not_whole_or_not_these_runs(self):
        run = self.run_of(TESTED, "pull_request", HEAD)
        weekly = self.run_of(WEEKLY, "schedule", BEFORE)
        for path, entry in ((self.runs_path(HEAD), run), (self.main_path("schedule"), weekly)):
            for label, answer in (("more than a page", {"total_count": 2, "workflow_runs": [entry]}),
                                  ("no count", {"workflow_runs": [entry]}),
                                  ("a count that is none", {"total_count": "1", "workflow_runs": [entry]})):
                with self.subTest(case=label, path=path):
                    self.assert_runs("listing of runs is not whole", {path: answer})
        # The filters are GitHub's to apply; an entry that does not match them is not taken for one that does.
        for label, path, entry, why in (
            ("another event", self.runs_path(HEAD), self.run_of(TESTED, "workflow_dispatch", HEAD), "no pull request's"),
            ("another commit", self.runs_path(HEAD), self.run_of(TESTED, "pull_request", DOCS), "no pull request's"),
            ("a name inside another", self.runs_path(HEAD), self.run_of(TESTED, "pull_request_target", HEAD),
             "no pull request's"),
            ("a pull request's run of a commit of main", self.runs_path(BEFORE),
             self.run_of(PARENT, "pull_request", BEFORE), "no run of main has passed"),
            ("another branch", self.main_path("schedule"), self.run_of(WEEKLY, "schedule", BEFORE, "Main"),
             "no scheduled or dispatched run of main has passed"),
            ("a push among the scheduled", self.main_path("schedule"), self.run_of(WEEKLY, "push", BEFORE),
             "no scheduled or dispatched run of main has passed"),
        ):
            with self.subTest(case=label):
                self.assert_runs(why, {path: {"total_count": 1, "workflow_runs": [entry]}})

    def test_a_listing_of_jobs_that_is_not_whole(self):
        for run in (TESTED, PARENT, WEEKLY):
            whole = self.listing(self.gate_job())
            for label, answer in (("more than a page", {**whole, "total_count": 101}), ("no count", {"jobs": whole["jobs"]}),
                                  ("no attempt", self.listing(self.gate_job(attempt="two")))):
                with self.subTest(run=run, case=label):
                    self.assert_runs(f"the listing of run {run}'s jobs is not whole", {self.jobs_path(run): answer})

    @staticmethod
    def pages(listing, size=2):
        return [{**listing, "jobs": listing["jobs"][start:start + size]}
                for start in range(0, len(listing["jobs"]), size)]

    def test_a_listing_of_jobs_in_pages_is_read_whole(self):
        """A run waiting for a Mac for hours has an attempt for each time it was queued again, and more jobs than GitHub
        lists in one answer. What counts can be on any page."""
        waited = [self.gate_job(conclusion="failure", attempt=attempt) for attempt in (1, 2, 3)]
        legs = [self.gate_job(conclusion="cancelled", name="App tests (macOS)", attempt=attempt, ran=False)
                for attempt in (1, 2, 3)]
        for run in (TESTED, PARENT, WEEKLY):
            with self.subTest(run=run):
                passed = self.pages(self.listing(*waited, self.gate_job(attempt=4), beside=legs))
                self.assertGreater(len(passed), 3)
                self.assertEqual(self.decide({**self.merged(), self.jobs_path(run): passed}, self.PUSH)[0], "none")
                self.assertTrue(all(call["paginate"] for call in self.calls() if "/jobs?" in call["path"]))
                failed = self.pages(self.listing(*waited, self.gate_job(conclusion="failure", attempt=4), beside=[
                    *legs, self.gate_job(conclusion="failure", name="App tests (macOS)", attempt=4)]))
                self.assertEqual(self.decide({**self.merged(), self.jobs_path(run): failed}, self.PUSH)[0], "full")

    def test_pages_that_do_not_make_one_listing(self):
        """Another attempt can begin between two pages, or a job move from one to the other."""
        pages = self.pages(self.listing(self.gate_job(), beside=[self.gate_job(name="App tests (macOS)")]))
        first, last = pages
        for label, answer in (("a page is missing", [first]), ("a page came twice", [first, first]),
                              ("a page counts more", [first, {**last, "total_count": 5}]),
                              ("the first counts fewer", [{**first, "total_count": 3}, last]),
                              ("a page has no jobs", [first, {"total_count": 4}]), ("no page", []),
                              ("no jobs, counted right", [{"total_count": 0}]),
                              ("null for jobs", [{"total_count": 0, "jobs": None}]),
                              ("all listed, and a page of null", [{**first, "total_count": 2},
                                                                  {"total_count": 2, "jobs": None}])):
            for run in (TESTED, PARENT, WEEKLY):
                with self.subTest(run=run, case=label):
                    self.assert_runs(f"the listing of run {run}'s jobs is not whole", {self.jobs_path(run): answer})

    def test_a_run_that_cannot_be_read(self):
        path = f"repos/{REPO}/actions/runs/{RUN_ID}"
        for run in ({"workflow_id": None}, {"workflow_id": ""}, {"workflow_id": "ci.yml"}, {"workflow_id": "1/2"},
                    {"created_at": None}, {"created_at": ""}, {"created_at": "yesterday"}):
            with self.subTest(run=run):
                self.assert_runs("this run's workflow and date could not be read",
                                 {path: {"workflow_id": WORKFLOW_ID, "created_at": CREATED, **run}})


class VerdictTests(PlanTestCase):
    """What a run's jobs say of it: that it passed, that it failed, or nothing yet."""

    def verdict(self, *jobs, beside=()):
        """How the push run of MAIN is read. Where it says nothing, the pull request merged as MAIN stands in for it."""
        responses = {**self.merged(), **self.says(PUSHED, *jobs, beside=beside)}
        answer, reason = self.decide(responses, self.PUSH)
        if answer == "full":
            self.assertEqual(reason, f"run {PUSHED} of main at {MAIN} failed, or a job of it was stopped.")
            return "failed"
        asked = [call["path"] for call in self.calls()]
        return "nothing" if f"repos/{REPO}/commits/{MAIN}/pulls?per_page=100" in asked else "passed"

    LEG = "App tests (macOS)"

    def test_what_one_attempt_says(self):
        done, failed = self.gate_job(), self.gate_job(conclusion="failure")
        stopped = self.gate_job(conclusion="cancelled")

        def leg(status="completed", conclusion="success", ran=True, name=self.LEG):
            return self.gate_job(status, conclusion, name, ran=ran)

        never, waiting = leg(conclusion="cancelled", ran=False), leg("queued", None, ran=False)
        left_out = leg(conclusion="skipped", ran=False)
        for label, expected, gate_job, beside in (
            ("every job succeeded", "passed", done, [leg()]),
            ("the Mac jobs were left out", "passed", done, [left_out]),
            ("a leg failed", "failed", failed, [leg(conclusion="failure")]),
            ("a leg timed out, by that name", "failed", failed, [leg(conclusion="timed_out")]),
            ("a conclusion it does not know", "failed", failed, [leg(conclusion="stale")]),
            # A person or a newer run stopped it, or it ran out of its own time: a job of the scheduled nightly run
            # 49009956804 was stopped by its limit of 120 minutes and is listed so, in a run listed `cancelled`.
            ("a leg was stopped after it started", "failed", failed, [leg(conclusion="cancelled")]),
            ("a leg was stopped on a runner before its first step", "failed", failed,
             [{**leg(conclusion="cancelled"), "steps": []}]),
            ("a leg was stopped in a step, its runner unnamed", "failed", failed,
             [{**leg(conclusion="cancelled"), "runner_name": None}]),
            # No runner came, a newer run took its place, or a person cancelled it.
            ("a leg never ran", "nothing", failed, [never]),
            ("a leg is still listed as waiting", "nothing", failed, [waiting]),
            ("a leg never ran, listed without the fields", "nothing", failed,
             [{key: value for key, value in never.items() if key not in ("runner_name", "steps")}]),
            ("no leg ran", "nothing", failed, [never, {**waiting, "name": "Package tests (macOS)"}, left_out]),
            # Run 48220601017: cancelled while two legs waited, after a third had failed.
            ("a leg never ran and another had failed", "failed", failed, [never, leg(conclusion="failure", name="other")]),
            ("a leg never ran and another was stopped", "failed", failed,
             [never, leg(conclusion="cancelled", name="other")]),
            ("a leg never ran and another timed out", "failed", failed,
             [never, leg(conclusion="timed_out", name="other")]),
            ("only the check itself failed", "failed", failed, [leg()]),
            ("only the check itself failed, the legs left out", "failed", failed, [left_out]),
            ("the check was cancelled", "nothing", stopped, [leg()]),
            ("the check was cancelled after a leg failed", "failed", stopped, [leg(conclusion="failure")]),
            ("the check is still going", "nothing", self.gate_job("in_progress", None), [leg()]),
            ("the check is still going, and a leg failed", "failed", self.gate_job("in_progress", None),
             [leg(conclusion="failure")]),
            ("the check says success before it is done", "nothing", self.gate_job("in_progress", "success"), [leg()]),
            ("the check has no conclusion", "failed", self.gate_job(conclusion=None), [leg()]),
            ("the check was skipped", "failed", self.gate_job(conclusion="skipped"), [leg()]),
        ):
            with self.subTest(case=label):
                self.assertEqual(self.verdict(gate_job, beside=beside), expected)
        with self.subTest(case="no such check, so nothing is made of the rest"):
            self.assertEqual(self.verdict(beside=[leg(conclusion="failure")]), "nothing")
        with self.subTest(case="two such checks"):
            self.assertEqual(self.verdict(done, done), "failed")

    def test_the_newest_attempt_that_says_something_is_the_one_that_counts(self):
        def attempt(number, state):
            gate_job = self.gate_job(conclusion="success" if state == "passed" else "failure", attempt=number)
            leg = self.gate_job(conclusion={"passed": "success", "failed": "failure", "never ran": "cancelled"}[state],
                                name=self.LEG, attempt=number, ran=state != "never ran")
            return [leg, gate_job]

        for states, expected in ((("failed", "passed"), "passed"), (("passed", "failed"), "failed"),
                                 (("failed", "never ran"), "failed"), (("passed", "never ran"), "passed"),
                                 (("never ran", "passed"), "passed"), (("never ran", "never ran"), "nothing"),
                                 (("passed",) * 9 + ("failed",), "failed"), (("failed",) * 9 + ("passed",), "passed")):
            jobs = [job for number, state in enumerate(states, 1) for job in attempt(number, state)]
            for listed in (jobs, jobs[::-1]):
                with self.subTest(states=states, first=listed[0]["run_attempt"]):
                    self.assertEqual(self.verdict(beside=listed), expected)
        # A re-run lists its check only once everything before it is done, so until then the last attempt stands.
        going = self.gate_job("in_progress", None, name=self.LEG, attempt=2)
        self.assertEqual(self.verdict(beside=[*attempt(1, "failed"), going]), "failed")
        self.assertEqual(self.verdict(beside=[*attempt(1, "passed"), going]), "passed")


class MainTests(PlanTestCase):
    """A failure of main lasts until something newer passes: what is left out rests on a chain of tested commits and on
    the last scheduled or dispatched run of main, never on one commit alone. MAIN has been merged over BEFORE, and the
    question is asked by MAIN's own push, and by a pull request of documents over MAIN."""

    def world(self, **changes):
        return {**self.merged(), **self.documents(), **self.says(PUSHED), **changes}

    def assert_both(self, expected, changes, why=""):
        for event in (self.PUSH, self.PULL_REQUEST):
            with self.subTest(asks=event["EVENT"]):
                answer, reason = self.decide({**self.world(), **changes}, event)
                self.assertEqual(answer, expected, reason)
                self.assertIn(why, reason)

    def with_weekly(self, commit, run, answer, **runs):
        """A weekly run of main on `commit`, as both listings that hold it show it; `runs` are the commit's others."""
        return {**self.runs(commit, schedule=run, **runs), **self.main_runs(commit, schedule=[WEEKLY, run]), **answer}

    def test_a_merge_over_a_tested_main_leaves_them_out_before_its_own_run_has_finished(self):
        self.assert_both("none", {})
        self.assert_both("none", self.runs(MAIN))
        self.assert_both("none", self.never_ran(PUSHED))

    def test_a_run_of_the_commit_itself_is_enough_whatever_its_event(self):
        """Its push, a dispatch or the weekly run: each tests the whole tree, or rests on this rule itself."""
        for event in ("push", "workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                changes = {**self.runs(MAIN, **{event: LATER}), **self.passes(LATER), **self.runs(BEFORE)}
                self.assert_both("none", changes)
                self.assert_both("full", {**changes, **self.fails(LATER)}, f"run {LATER} of main at {MAIN} failed")

    def test_the_newest_run_of_the_commit_decides_across_the_events(self):
        listed = self.runs(MAIN, push=PUSHED, workflow_dispatch=LATER, schedule=LATEST)
        self.assert_both("none", {**listed, **self.fails(PUSHED, LATER), **self.passes(LATEST)})
        self.assert_both("full", {**listed, **self.passes(PUSHED, LATER), **self.fails(LATEST)}, f"run {LATEST} of main")
        self.assert_both("full", {**listed, **self.passes(PUSHED), **self.fails(LATER), **self.never_ran(LATEST)},
                         f"run {LATER} of main")
        self.assert_both("none", {**listed, **self.fails(PUSHED), **self.passes(LATER), **self.never_ran(LATEST)})

    def test_a_parent_that_no_run_of_its_own_passed_shows_nothing(self):
        """One step back and no more: the parent's own pull request is not asked."""
        why = f"no run of main has passed at {BEFORE}, the commit before {MAIN}"
        for label, changes in (
            ("failed", self.fails(PARENT)), ("still going", self.says(PARENT)), ("no run", self.runs(BEFORE)),
            ("never ran", self.never_ran(PARENT)),
            # From before the check had its name.
            ("no such check", self.says(PARENT, self.gate_job(name="Checks"))),
        ):
            with self.subTest(case=label):
                self.assert_both("full", changes, why)

    def test_a_parent_whose_run_is_from_before_the_plan_job_counts_as_it_is(self):
        old = {"total_count": 2, "jobs": [{**self.gate_job(name="App tests (macOS)"), "id": 1},
                                          {**self.gate_job(), "id": 2}]}
        self.assert_both("none", {self.jobs_path(PARENT): old})

    def test_a_weekly_run_that_fails_before_the_merge(self):
        """It was on BEFORE, whose push had passed, and so had the pull request's run."""
        failed = self.with_weekly(BEFORE, LATER, self.fails(LATER), push=PARENT)
        self.assert_both("full", failed, f"no run of main has passed at {BEFORE}")

    def test_a_weekly_run_that_fails_after_the_merge(self):
        """MAIN's push left its Mac jobs out and passed while the weekly run on BEFORE was going. Then that fails: MAIN
        has a pass, its parent is not asked about, and still nothing may rest on it, nor on what is merged over it."""
        going = self.with_weekly(BEFORE, LATER, self.says(LATER), push=PARENT)
        self.assert_both("none", going)
        failed = {**going, **self.fails(LATER), **self.passes(PUSHED)}
        self.assert_both("full", failed, f"run {LATER}, the last scheduled or dispatched run of main, failed")
        self.assert_both("full", failed, "fix it, then dispatch ci.yml on main")

    def test_a_failed_weekly_run_is_answered_by_its_own_re_run_or_a_newer_run(self):
        failed = {**self.with_weekly(BEFORE, LATER, self.fails(LATER), push=PARENT), **self.passes(PUSHED)}
        self.assert_both("full", failed)
        again = [self.gate_job(conclusion="failure"), self.gate_job(attempt=2)]
        self.assert_both("none", {**failed, **self.says(LATER, *again)})
        newer = {**failed, **self.main_runs(MAIN, schedule=[LATER, WEEKLY], workflow_dispatch=LATEST)}
        self.assert_both("none", {**newer, **self.passes(LATEST)})
        self.assert_both("full", {**newer, **self.never_ran(LATEST)}, f"run {LATER}, the last")
        # A pass that is older is no answer, whichever listing it is in.
        older = {**failed, **self.main_runs(MAIN, schedule=LATER, workflow_dispatch=WEEKLY)}
        self.assert_both("full", older, f"run {LATER}, the last")

    def test_a_main_that_no_scheduled_or_dispatched_run_has_passed(self):
        """None in the 60 days before this run: a failure older than that is not listed, so nothing listed is not
        taken for nothing failed. A dispatch, or the next Sunday, ends it."""
        why = f"no scheduled or dispatched run of main has passed since {SINCE}: dispatch ci.yml on main"
        for changes in (self.main_runs(), self.never_ran(WEEKLY), self.says(WEEKLY)):
            self.assert_both("full", {**changes, **self.passes(PUSHED)}, why)
        self.assert_both("none", {**self.main_runs(workflow_dispatch=LATER), **self.passes(LATER)})

    def test_two_quick_merges_do_not_forget_a_failure(self):
        """The failure is one commit further back. BEFORE's push ran everything for it, and MAIN's push cancelled that
        run, so BEFORE has no pass although all else about it is in order, and MAIN runs everything in its turn."""
        cancelled = {
            "before a runner came": self.never_ran(PUSHED),
            "part-way": self.says(PUSHED, self.gate_job(conclusion="failure"),
                                  beside=[self.gate_job(conclusion="cancelled", name="App tests (macOS)")])}
        for label, answer in cancelled.items():
            with self.subTest(cancelled=label):
                run = next(iter(answer.values()))
                self.assert_both("full", {self.jobs_path(PARENT): run}, f"no run of main has passed at {BEFORE}")

    def test_a_dispatch_that_cancels_the_push_s_run_speaks_for_the_commit(self):
        """They share a concurrency group. What was stopped part-way is no pass; what the dispatch says is newer."""
        stopped = self.says(PUSHED, self.gate_job(conclusion="failure"),
                            beside=[self.gate_job(conclusion="cancelled", name="App tests (macOS)")])
        dispatched = {**self.runs(MAIN, push=PUSHED, workflow_dispatch=LATER), **stopped,
                      **self.main_runs(MAIN, schedule=WEEKLY, workflow_dispatch=LATER)}
        self.assert_both("none", {**dispatched, **self.passes(LATER)})
        self.assert_both("full", {**dispatched, **self.fails(LATER)}, f"run {LATER} of main at {MAIN} failed")
        self.assert_both("full", {**dispatched, **self.says(LATER)}, f"run {PUSHED} of main at {MAIN} failed")

    def test_what_cannot_be_read_is_not_taken_for_nothing_failed(self):
        """Each listing of main's runs and of their jobs, on both ways to a `none`."""
        everything = self.world()
        for path in (self.runs_path(MAIN), self.jobs_path(PUSHED), self.runs_path(BEFORE), self.jobs_path(PARENT),
                     self.main_path("schedule"), self.main_path("workflow_dispatch"), self.jobs_path(WEEKLY)):
            for event in (self.PUSH, self.PULL_REQUEST):
                with self.subTest(fails=path, asks=event["EVENT"]):
                    rest = {key: value for key, value in everything.items() if key != path}
                    self.assert_full(rest, event, "could not be listed")


class DocumentsOnlyTests(PlanTestCase):
    """A ready pull request whose tree differs by documents alone from a main that was tested."""

    def assert_runs(self, why, changes, **environment):
        self.assert_full({**self.documents(), **changes}, self.PULL_REQUEST, why, **environment)

    FILES = f"repos/{REPO}/compare/{MAIN}...{MERGE}"

    def test_documents_over_a_tested_main_leave_them_out(self):
        files = [self.changed(), self.changed("CLAUDE.md"), self.changed("README.md", "added"),
                 self.changed("docs/adr/0012-platform-ports-and-linux-ci.md", "removed"),
                 self.changed("docs/adr/b.md", "renamed", "docs/a.md"), self.changed("docs/c.md", "copied", "README.md"),
                 self.changed("docs/d.md", "changed")]
        answer, reason = self.decide(self.documents(*files), self.PULL_REQUEST)
        self.assertEqual((answer, reason),
                         ("none", "the pull request changes documents only, and the main it merges into is tested."))

    def test_every_request_it_makes_matters(self):
        self.assert_every_request_matters(self.documents(), self.PULL_REQUEST)

    def test_any_other_file_runs_them_wherever_it_is_in_the_list(self):
        for name in ("Sources/WatchwordKit/VaultSession.swift", ".github/workflows/ci.yml", "mise.toml", "docs/a.md.swift",
                     "docs/tool.py", "docs/diagram.png", "docs/", "docs/.md/x", "Sources/docs/a.md", "docs.md",
                     "notes/README.md", "Sources/README.md", "CLAUDE.md/x", "CLAUDExmd", "docs/axmd", "xdocs/a.md",
                     "Package.swift\ndocs/a.md", "docs/a.md\nPackage.swift", "docs/a b.md", "docs//a.md", "DOCS/A.MD",
                     "docs/a.MD", "docs/a.md\n", "\ndocs/a.md", ""):
            for files in ([self.changed(name)], [self.changed(name), self.changed()], [self.changed(), self.changed(name)]):
                with self.subTest(name=name, place=len(files)):
                    self.assert_runs("changes 1 file(s) that are not documents", {self.FILES: {"files": files}})

    def test_both_names_of_a_rename_count(self):
        for status in ("renamed", "copied"):
            for name, previous in (("docs/a.md", "Sources/a.swift"), ("Sources/a.swift", "docs/a.md"),
                                   ("docs/a.md", None), ("docs/a.md", "")):
                with self.subTest(status=status, name=name, previous=previous):
                    self.assert_runs("changes 1 file(s) that are not documents",
                                     {self.FILES: {"files": [self.changed(name, status, previous)]}})

    def test_a_status_it_does_not_know_is_not_a_document_s(self):
        for status in ("unchanged", "type-changed", "", None):
            with self.subTest(status=status):
                self.assert_runs("changes 1 file(s) that are not documents",
                                 {self.FILES: {"files": [self.changed(status=status)]}})

    def test_a_list_that_is_empty_missing_or_as_long_as_one_may_be(self):
        """GitHub lists 300 files at most and does not say when there were more."""
        self.assert_runs("is empty", {self.FILES: {"files": []}})
        self.assert_runs("could not be listed", {self.FILES: {}})
        self.assert_runs("could not be listed", {self.FILES: {"files": "none"}})
        many = [self.changed(f"docs/{number}.md") for number in range(300)]
        self.assertEqual(self.decide(self.documents(*many[:299]), self.PULL_REQUEST)[0], "none")
        self.assert_runs("more files than one comparison lists", {self.FILES: {"files": many}})

    def test_the_files_are_those_of_the_tree_the_run_tests(self):
        """The comparison is between main as the run merged it and that merge, not between the branches' ends: a pull
        request behind main is judged by what its run checks out."""
        self.decide(self.documents(), self.PULL_REQUEST)
        self.assertIn(self.FILES, [call["path"] for call in self.calls()])

    def test_a_main_that_is_not_shown_to_be_tested(self):
        """Documents over a broken main would otherwise merge as green, and stand as evidence for the next.
        `MainTests` has every way to it."""
        why = f"it changes documents only, but main at {MAIN} is not shown to be tested (run {PUSHED} of main at {MAIN}"
        self.assert_runs(why, self.fails(PUSHED))


class TestMergeTests(PlanTestCase):
    """A ready pull request into main must be tested as its merge into main, whatever its files and whatever else the
    plan would say; where the API shows it is not, there is no answer, and `required` fails."""

    def assert_wrong(self, why, changes, **environment):
        result = self.run_step({**self.documents(self.changed("Package.swift")), **changes}, self.PULL_REQUEST,
                               **environment)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        (line,) = result.stdout.splitlines()
        self.assertTrue(line.startswith("::error::This run's commit "), line)
        self.assertIn(why, line)
        self.assertIn("Push a commit to the pull request", line)
        self.assertEqual(self.read("output.txt"), "")

    COMMIT = f"repos/{REPO}/git/commits/{MERGE}"

    def test_a_merge_of_the_head_into_main_is_planned_like_any_other(self):
        self.assert_full(self.documents(self.changed("Package.swift")), self.PULL_REQUEST, "not documents")

    def test_a_commit_that_does_not_merge_the_head(self):
        self.assert_wrong("is not a merge of two", {self.COMMIT: self.commit(DOCS_TREE, MAIN)})
        self.assert_wrong("is not a merge of two", {self.COMMIT: self.commit(DOCS_TREE)})
        self.assert_wrong("is not a merge of two", {self.COMMIT: self.commit(DOCS_TREE, MAIN, DOCS, HEAD)})
        self.assert_wrong(f"merges {HEAD}, which is not the pull request's head",
                          {self.COMMIT: self.commit(DOCS_TREE, MAIN, HEAD)})
        self.assert_wrong(f"merges {MAIN}, which is not the pull request's head",
                          {self.COMMIT: self.commit(DOCS_TREE, DOCS, MAIN)})

    def test_a_merge_into_a_commit_that_is_not_on_main(self):
        """The merge GitHub made while the pull request was into another branch."""
        self.assert_wrong(f"into {MAIN}, which is not on main",
                          {self.on_main(MAIN): {"merge_base_commit": {"sha": BEFORE}, "behind_by": 1}})

    def test_what_cannot_be_read_shows_nothing_and_runs_everything(self):
        for path in (self.COMMIT, self.on_main(MAIN)):
            responses = {key: value for key, value in self.documents().items() if key != path}
            with self.subTest(fails=path):
                self.assert_full(responses, self.PULL_REQUEST, "could not be")
        self.assert_full({**self.documents(), self.on_main(MAIN): {"merge_base_commit": None}}, self.PULL_REQUEST,
                         "could not be compared")
        self.assert_full({**self.documents(), self.COMMIT: {"tree": {}, "parents": []}}, self.PULL_REQUEST,
                         "has no tree that can be read")

    def test_only_a_ready_pull_request_into_main_is_held_to_it(self):
        """A draft's run and one into another branch are not the check a merge waits for."""
        stale = {**self.documents(), self.COMMIT: self.commit(DOCS_TREE, BEFORE, HEAD)}
        self.assertEqual(self.decide(stale, self.PULL_REQUEST, DRAFT="true")[0], "draft")
        self.assert_full(stale, self.PULL_REQUEST, "not into main", BASE_REF="claude/other")
        self.assert_full(stale, {**self.PULL_REQUEST, "EVENT": "workflow_dispatch"}, "always has")


class PlanJobTests(PlanTestCase):
    def test_the_job_only_reads_checks_nothing_out_and_takes_values_through_env(self):
        self.assertEqual(self.job["permissions"], {"contents": "read", "pull-requests": "read", "actions": "read"})
        self.assertFalse(any("uses" in step for step in self.job["steps"]))
        self.assertEqual(self.job["outputs"], {"mac": "${{ steps.decide.outputs.mac }}"})
        self.assertEqual(self.step["id"], "decide")
        self.assertNotIn("${{", self.read("step.sh"))
        self.assertEqual(self.step["env"], {
            "GH_TOKEN": "${{ github.token }}", "REPO": "${{ github.repository }}", "RUN_ID": "${{ github.run_id }}",
            "EVENT": "${{ github.event_name }}", "REF": "${{ github.ref }}", "SHA": "${{ github.sha }}",
            "DRAFT": "${{ github.event.pull_request.draft }}", "BASE_REF": "${{ github.event.pull_request.base.ref }}",
            "HEAD_SHA": "${{ github.event.pull_request.head.sha }}"})
        # A plan that fails must fail: `required` then has no answer to believe.
        self.assertNotIn("continue-on-error", self.job)
        self.assertNotIn("continue-on-error", self.step)

    def test_a_failure_to_write_the_answer_fails_the_step(self):
        self.write("gh/responses.json", "{}")
        self.write("gh/calls.jsonl", "")
        result = self.run_process(["bash", self.script], GH_STUB=self.path("gh"), GH_TOKEN="not-a-token", REPO=REPO,
                                  RUN_ID=RUN_ID, GITHUB_OUTPUT=self.path("no-such-directory", "output"),
                                  **{**self.PULL_REQUEST, "DRAFT": "true"})
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
