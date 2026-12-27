"""release.yml: what lets a tag be built, signed and published, and where the secrets and the write token are
(docs/07-supply-chain.md §4.1).

The two jobs that check nothing out are inline scripts, run here as they are in the file against a stand-in `gh`. The
rest is the file's shape: which job may do what, which step is given which secret. What the environment `release`
enforces is GitHub's and its settings', and no test of the tree shows it."""

import hashlib
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_required_checks  # noqa: E402

RELEASE = os.path.join(support.ROOT, ".github", "workflows", "release.yml")
REPO = "ericsuh/watchword"
SHA, MAIN, OTHER = "a" * 40, "b" * 40, "c" * 40
TAG = "v1.2.3"
RUNS = f"repos/{REPO}/actions/workflows/ci.yml/runs?head_sha={SHA}&branch=main&per_page=100"
COMMIT_OF_TAG = f"repos/{REPO}/commits/tags/{TAG}"
MAIN_REF = f"repos/{REPO}/git/ref/heads/main"
COMPARE = f"repos/{REPO}/compare/{MAIN}...{SHA}"
ENVIRONMENT = f"repos/{REPO}/environments/release"
POLICIES = f"{ENVIRONMENT}/deployment-branch-policies"
RELEASES = f"repos/{REPO}/releases?per_page=100"
OWNER = REPO.partition("/")[0]
RUN = 5000


def jobs_of(run):
    return f"repos/{REPO}/actions/runs/{run}/jobs?filter=latest&per_page=100"


def a_run(number=RUN, **changes):
    return {"id": number, "event": "push", "head_branch": "main", "head_sha": SHA,
            "head_repository": {"full_name": REPO}, **changes}


def listing(*runs, total=None):
    return {"total_count": len(runs) if total is None else total, "workflow_runs": list(runs)}


def jobs(*verdicts, total=None):
    found = [{"name": "Plan", "status": "completed", "conclusion": "success"}]
    found += [{"name": name, "status": status, "conclusion": conclusion} for name, status, conclusion in verdicts]
    return {"total_count": len(found) if total is None else total, "jobs": found}


PASSED = jobs(("Required checks", "completed", "success"))


def reviewed(*reviewers):
    return {"type": "required_reviewers",
            "reviewers": [{"type": kind, "reviewer": {"login": login}} for kind, login in reviewers]}


def releases(*tags):
    return [{"tag_name": tag, "draft": False} for tag in tags]


class InlineStepTestCase(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("gh", support.FAKE_GH)
        self.write("output.txt", "")

    def step(self, name, responses, directory=None, **environment):
        script = self.write("step.sh", support.workflow_script(name, RELEASE))
        self.write("responses.json", json.dumps(responses))
        self.write("calls.jsonl", "")
        return self.run_process(["bash", "--noprofile", "--norc", "-eo", "pipefail", script], GH_STUB=self.scratch,
                                GITHUB_OUTPUT=self.path("output.txt"), GH_TOKEN="a-token", REPO=REPO, **environment)

    def calls(self):
        return [json.loads(line) for line in self.read("calls.jsonl").splitlines()]


class CheckTests(InlineStepTestCase):
    def answers(self, **changes):
        answers = {
            COMMIT_OF_TAG: {"sha": SHA},
            MAIN_REF: {"object": {"sha": MAIN}},
            COMPARE: {"status": "behind"},
            RUNS: listing(a_run()),
            jobs_of(RUN): PASSED,
            RELEASES: [releases()],
            ENVIRONMENT: self.environment_with(),
            POLICIES: {"total_count": 1, "branch_policies": [{"name": "v*", "type": "tag"}]},
        }
        for path, answer in changes.pop("responses", {}).items():
            if answer is None:
                del answers[path]
            else:
                answers[path] = answer
        return answers

    def environment_with(self, *reviewers, **changes):
        custom = {"protected_branches": False, "custom_branch_policies": True}
        rules = [{"type": "branch_policy"}, reviewed(*(reviewers or [("User", OWNER)]))]
        return {"protection_rules": rules, "deployment_branch_policy": custom, "can_admins_bypass": False, **changes}

    def check(self, responses=None, **environment):
        self.write("output.txt", "")
        tag = environment.get("TAG", TAG)
        values = {"TAG": tag, "REF": f"refs/tags/{tag}", "SHA": SHA, "RUN": "41", "ATTEMPT": "2",
                  "TEAM": "ABCDE12345", "OWNER": OWNER, **environment}
        return self.step("Check the tag, its commit and the environment", self.answers(responses=responses or {}),
                         **values)

    def assert_refused(self, result, expected):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::", result.stdout)
        self.assertIn(expected, result.stdout)
        self.assertEqual(self.read("output.txt"), "")

    def test_a_commit_of_main_that_passed_goes_on(self):
        for status in ("behind", "identical"):
            with self.subTest(status=status):
                result = self.check({COMPARE: {"status": status}})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.read("output.txt"), f"commit={SHA}\nversion=1.2.3\nbuild=41.2\n")
                self.assertNotIn("::", result.stdout)
        self.assertEqual({call["method"] for call in self.calls()}, {"GET"})

    def test_a_tag_in_another_form_is_refused_before_anything_is_asked(self):
        for tag in ("v1.2", "v1.2.3.4", "v1.2.3-beta.1", "v1.2.3+4", "v01.2.3", "v1.2.x", "version", "v", "v1.2.3\n",
                    "xv1.2.3", "v1.2.1234567", "v$(id).0.0"):
            with self.subTest(tag=tag):
                self.assert_refused(self.check(TAG=tag), "The tag is not vMAJOR.MINOR.PATCH")
                self.assertEqual(self.calls(), [])
        self.assert_refused(self.check(REF=f"refs/heads/{TAG}"), "This run is not a tag's")
        for team in ("", "ABCDE1234", "ABCDE12345X", "xABCDE12345"):
            with self.subTest(team=team):
                self.assert_refused(self.check(TEAM=team), "APPLE_TEAM_ID is not set")
        for commit in ("", "main", SHA + "a", "x" + SHA):
            with self.subTest(commit=commit):
                self.assert_refused(self.check(SHA=commit), "This run names no commit")
                self.assertEqual(self.calls(), [])

    def test_a_commit_that_is_not_on_main_is_refused(self):
        for status in ("ahead", "diverged", "null"):
            with self.subTest(status=status):
                self.assert_refused(self.check({COMPARE: {"status": status}}), f"{SHA} is not on main")

    def test_a_tag_that_was_moved_since_is_refused(self):
        self.assert_refused(self.check({COMMIT_OF_TAG: {"sha": OTHER}}), "has been moved")

    def test_the_verdict_must_be_success(self):
        verdicts = {
            "it failed": (("Required checks", "completed", "failure"), "did not pass"),
            "it was skipped": (("Required checks", "completed", "skipped"), "did not pass"),
            "it was cancelled": (("Required checks", "completed", "cancelled"), "were cancelled"),
            "it is still running": (("Required checks", "in_progress", None), "have not finished"),
            "it is queued": (("Required checks", "queued", None), "have not finished"),
            "it gave no conclusion": (("Required checks", "completed", None), "did not pass"),
            "another job's": (("Required checks (old)", "completed", "success"), "have not finished"),
            "a draft's": (("Draft checks", "completed", "success"), "have not finished"),
        }
        for name, (verdict, expected) in verdicts.items():
            with self.subTest(case=name):
                self.assert_refused(self.check({jobs_of(RUN): jobs(verdict)}), expected)
        both = jobs(("Required checks", "completed", "success"), ("Required checks", "completed", "failure"))
        self.assert_refused(self.check({jobs_of(RUN): both}), "listed more than once")
        self.assert_refused(self.check({jobs_of(RUN): jobs(("Required checks", "completed", "success"), total=101)}),
                            "did not pass")

    def test_only_ci_yml_s_own_run_of_main_counts(self):
        """A check of the same name from another app or workflow is never looked at: the only question asked is of
        ci.yml's runs. Of those, a pull request's, another branch's, a fork's or another commit's is no evidence."""
        others = {
            "a pull request's": a_run(event="pull_request"),
            "another branch's": a_run(head_branch="feature"),
            "a fork's": a_run(head_repository={"full_name": "somebody/watchword"}),
            "another commit's": a_run(head_sha=OTHER),
            "another event's": a_run(event="workflow_run"),
        }
        for name, other in others.items():
            with self.subTest(case=name):
                self.assert_refused(self.check({RUNS: listing(other)}), "ci.yml has not run on")
        self.assert_refused(self.check({RUNS: listing()}), "ci.yml has not run on")
        asked = [call["path"] for call in self.calls()]
        self.assertFalse([path for path in asked if "check-runs" in path or "status" in path.split("/")])

    def test_the_newest_run_speaks(self):
        """A dispatch or a scheduled run after the push's is newer evidence about the same commit, good or bad."""
        failed = jobs(("Required checks", "completed", "failure"))
        runs = listing(a_run(6000, event="schedule"), a_run(5000), a_run(7000, event="pull_request"))
        self.assert_refused(self.check({RUNS: runs, jobs_of(6000): failed}), "actions/runs/6000")
        result = self.check({RUNS: runs, jobs_of(6000): PASSED, jobs_of(5000): failed})
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_a_listing_that_is_not_whole_is_no_evidence(self):
        self.assert_refused(self.check({RUNS: listing(a_run(), total=101)}), "listing of ci.yml's runs is not whole")

    def test_a_version_that_is_not_above_every_release_is_refused(self):
        for listed in ([], ["v1.2.2"], ["v1.1.9", "v0.9.9"], ["v1.2.2", "v1.0.10"], ["v0.3.4"], ["v0.2.3"]):
            with self.subTest(released=listed):
                result = self.check({RELEASES: [releases(*listed)]})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for listed in (["v1.2.3"], ["v1.2.4"], ["v1.2.10"], ["v1.10.0"], ["v1.3.0"], ["v2.0.0"], ["v10.0.0"],
                       ["v1.2.2", "v1.2.4", "v0.1.0"]):
            with self.subTest(released=listed):
                self.assert_refused(self.check({RELEASES: [releases(*listed)]}), "which is released")
        # On a later page of the listing.
        pages = [releases("v1.2.2"), releases("v1.2.4")]
        self.assert_refused(self.check({RELEASES: pages}), '"v1.2.4"')

    def test_a_release_that_is_not_of_a_version_is_named(self):
        for tag in ("nightly", "v1.2", "v1.2.3-beta", "xv0.1.0", "v0.1.0\n::warning::x", "v0.1.0.1", "v0.1.0x",
                    'x"v0.1.0'):
            with self.subTest(tag=tag):
                result = self.check({RELEASES: [releases(tag)]})
                self.assert_refused(result, f"The release {json.dumps(tag)} is not of a version")
                self.assertEqual(len(result.stdout.splitlines()), 1)

    def test_an_environment_without_its_rules_is_refused(self):
        protected = {"protected_branches": True, "custom_branch_policies": False}
        cases = {
            "no rules": ({"protection_rules": [], "deployment_branch_policy": None}, 'has the reviewers ""'),
            "a wait only": (self.environment_with(protection_rules=[{"type": "wait_timer"}]), 'has the reviewers ""'),
            "a rule of another kind": (self.environment_with(protection_rules=[
                {**reviewed(("User", OWNER)), "type": "another"}]), 'has the reviewers ""'),
            "nobody named": (self.environment_with(protection_rules=[reviewed()]), 'has the reviewers ""'),
            "somebody else": (self.environment_with(("User", "somebody")), '"User somebody", not ericsuh alone'),
            "a longer name": (self.environment_with(("User", OWNER + "2")), "alone"),
            "somebody as well": (self.environment_with(("User", OWNER), ("User", "somebody")), "alone"),
            "a team": (self.environment_with(("Team", OWNER)), f'"Team {OWNER}"'),
            "a second rule": (self.environment_with(protection_rules=[
                reviewed(("User", OWNER)), reviewed(("User", "somebody"))]), "alone"),
            "any ref": (self.environment_with(deployment_branch_policy=None), "no rule for which tags"),
            "protected branches": (self.environment_with(deployment_branch_policy=protected), "no rule for which tags"),
            "administrators may pass": (self.environment_with(can_admins_bypass=True), "Administrators can pass"),
            "no answer to that": (self.environment_with(can_admins_bypass=None), "Administrators can pass"),
        }
        for name, (answer, expected) in cases.items():
            with self.subTest(case=name):
                self.assert_refused(self.check({ENVIRONMENT: answer}), expected)
        for policies in ([], [{"name": "v*", "type": "branch"}], [{"name": "*", "type": "tag"}],
                         [{"name": "v*", "type": "tag"}, {"name": "main", "type": "branch"}]):
            with self.subTest(policies=policies):
                self.assert_refused(self.check({POLICIES: {"branch_policies": policies}}), "not the tags v* alone")

    def test_a_bypass_that_github_does_not_mention_is_said(self):
        answer = self.environment_with()
        del answer["can_admins_bypass"]
        result = self.check({ENVIRONMENT: answer})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::notice::GitHub did not say whether administrators can pass", result.stdout)

    def test_a_question_that_cannot_be_answered_ends_the_run(self):
        """Each question by itself: what could not be read is named, and nothing is asked after it."""
        said = {COMMIT_OF_TAG: "The tag's commit could not be read", MAIN_REF: "main could not be read",
                COMPARE: "could not be compared with main", RUNS: "The runs of ci.yml could not be listed",
                jobs_of(RUN): f"The jobs of https://github.com/{REPO}/actions/runs/{RUN} could not be listed",
                RELEASES: "The releases could not be listed", ENVIRONMENT: "The environment release could not be read",
                POLICIES: "The refs the environment release admits could not be read"}
        self.assertEqual(set(said), set(self.answers()))
        for path, expected in said.items():
            with self.subTest(path=path):
                self.assert_refused(self.check({path: None}), expected)
        for main in ("", "main", MAIN + "b", "x" + MAIN):
            with self.subTest(main=main):
                self.assert_refused(self.check({MAIN_REF: {"object": {"sha": main}}}), "main names no commit")


class PublishTests(InlineStepTestCase):
    def publish(self, data=b"the signed app", digest=None, tag_commit=SHA, answer=None, name="Watchword-1.2.3.zip",
                **environment):
        self.write(os.path.join("signed", name), data)
        read_back = f"repos/{REPO}/releases/tags/{TAG}"
        responses = {COMMIT_OF_TAG: {"sha": tag_commit}, read_back: answer or {"immutable": True}}
        if tag_commit is None:
            del responses[COMMIT_OF_TAG]
        if answer == "none":
            del responses[read_back]
        return self.step("Create the release", responses, TAG=TAG, COMMIT=SHA, VERSION="1.2.3", BUILD="41.2",
                         SHA256=hashlib.sha256(b"the signed app").hexdigest() if digest is None else digest,
                         **environment)

    def assert_not_published(self, result, expected):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::", result.stdout)
        self.assertIn(expected, result.stdout)
        self.assertEqual(self.releases(), [])

    def releases(self):
        return [call for call in self.calls() if call["method"] == "RELEASE"]

    def test_the_release_holds_the_file_and_its_checksum(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        release, = self.releases()
        given = release["body"]
        self.assertEqual((release["path"], given[:2]), (TAG, ["Watchword-1.2.3.zip", "Watchword-1.2.3.zip.sha256"]))
        self.assertIn("--verify-tag", given)
        self.assertEqual(given[given.index("--repo") + 1], REPO)
        self.assertEqual(given[given.index("--title") + 1], "Watchword 1.2.3")
        digest = hashlib.sha256(b"the signed app").hexdigest()
        self.assertEqual(self.read("signed", "Watchword-1.2.3.zip.sha256"), f"{digest}  Watchword-1.2.3.zip\n")
        notes = given[given.index("--notes") + 1]
        self.assertTrue(notes.endswith(
            f"\nSHA-256: `{digest}`\n\nBuilt from commit `{SHA}`. How to check that this repository's release workflow "
            f"made this file from it:\nhttps://github.com/{REPO}/blob/{TAG}/README.md#checking-a-download"), notes)

    def test_the_readme_s_command_asks_the_whole_question(self):
        """`--repo` alone is content with any workflow on any branch. The command is in the README because the notes of
        a release can be edited, which is also why they give none of their own."""
        with open(os.path.join(support.ROOT, "README.md"), encoding="utf-8") as handle:
            section = handle.read().split("\n## Checking a download\n")[1].split("\n## ")[0]
        command, = re.findall(r"```sh\n(.*?)```", section, re.DOTALL)
        self.install("gh", """#!/bin/sh
printf '%s\\n' "$*" >> asked.txt
[ "$1" != api ] || { [ -z "$AWAY" ] && echo the-commit; }
""")
        api = "api repos/ericsuh/watchword/commits/tags/v0.2.0 --jq .sha\n"
        self.assertEqual(self.run_process(["bash", "-c", command], AWAY="").returncode, 0)
        self.assertEqual(self.read("asked.txt"), api + (
            "attestation verify Watchword-0.2.0.zip --repo ericsuh/watchword "
            "--signer-workflow ericsuh/watchword/.github/workflows/release.yml "
            "--source-ref refs/tags/v0.2.0 --source-digest the-commit\n"))
        self.write("asked.txt", "")
        self.assertNotEqual(self.run_process(["bash", "-c", command], AWAY="1").returncode, 0)
        self.assertEqual(self.read("asked.txt"), api, "asked without a commit")

    def test_a_release_whose_files_can_be_replaced_ends_in_red(self):
        for answer, expected in (({"immutable": False}, "does not call it immutable"),
                                 ({"immutable": None}, "does not call it immutable"),
                                 ("none", "could not be read back")):
            with self.subTest(answer=answer):
                result = self.publish(answer=answer)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(expected, result.stdout)
                self.assertEqual(len(self.releases()), 1)

    def test_a_file_that_is_not_the_signing_job_s_is_not_published(self):
        digest = hashlib.sha256(b"the signed app").hexdigest()
        cases = [({"data": b"another"}, "is not the file the signing job made"),
                 ({"digest": "0" * 64}, "is not the file the signing job made")]
        cases += [({"digest": one}, "The signing job gave no SHA-256") for one in ("", "x", digest + "0", "x" + digest)]
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.assert_not_published(self.publish(**changes), expected)

    def test_an_artifact_without_the_file_is_not_published(self):
        self.assert_not_published(self.publish(name="Another.zip"), "The artifact does not hold Watchword-1.2.3.zip")
        os.symlink("Another.zip", self.path("signed", "Watchword-1.2.3.zip"))
        self.assert_not_published(self.publish(name="Another.zip"), "The artifact does not hold Watchword-1.2.3.zip")

    def test_a_tag_that_was_moved_is_not_published(self):
        self.assert_not_published(self.publish(tag_commit=OTHER), "has been moved")
        self.assert_not_published(self.publish(tag_commit=None), "The tag's commit could not be read")

    def test_a_release_that_exists_already_ends_in_red_and_is_not_changed(self):
        """gh refuses it. Nothing here deletes, edits or overwrites one to get past that."""
        result = self.publish(GH_RELEASE_EXIT="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("nothing in it was changed", result.stdout)
        script = support.workflow_script("Create the release", RELEASE)
        for word in ("--clobber", "release upload", "release edit", "release delete", "--method", " -X "):
            self.assertNotIn(word, script)


class ShapeTests(unittest.TestCase):
    """Which job may do what. Every permission and every secret is named here, so another fails until it is added."""

    @classmethod
    def setUpClass(cls):
        cls.workflow = test_required_checks.workflow(RELEASE)
        cls.jobs = cls.workflow["jobs"]
        with open(RELEASE, encoding="utf-8") as handle:
            cls.text = handle.read()

    def runs(self, job):
        return "\n".join(step.get("run", "") for step in self.jobs[job]["steps"])

    def test_only_a_version_tag_starts_it(self):
        self.assertEqual(self.workflow["on"], {"push": {"tags": ["v*"]}})
        self.assertEqual(self.workflow["concurrency"]["cancel-in-progress"], "false")

    def test_each_job_has_the_permissions_its_work_needs(self):
        self.assertIn("\npermissions: {}\n", self.text)
        read = {"contents": "read"}
        self.assertEqual({name: job["permissions"] for name, job in self.jobs.items()}, {
            "check": {**read, "actions": "read"}, "build-macos": read, "build-ios": read, "sign-macos": read,
            "upload-ios": read, "attest": {"id-token": "write", "attestations": "write"},
            "publish": {"contents": "write"}})

    def test_every_job_waits_for_the_check_and_the_platforms_for_nothing_of_each_other(self):
        needs = {name: job.get("needs", []) for name, job in self.jobs.items()}
        self.assertEqual({name: [needed] if isinstance(needed, str) else needed for name, needed in needs.items()}, {
            "check": [], "build-macos": ["check"], "build-ios": ["check"], "sign-macos": ["check", "build-macos"],
            "upload-ios": ["check", "build-ios"], "attest": ["check", "sign-macos"],
            "publish": ["check", "sign-macos", "attest"]})
        # An `if:` could run a job although one it needs failed.
        self.assertEqual([name for name, job in self.jobs.items() if "if" in job or "continue-on-error" in job], [])

    def test_only_the_jobs_that_sign_are_in_the_environment(self):
        self.assertEqual({name: job["environment"] for name, job in self.jobs.items() if "environment" in job},
                         {"sign-macos": "release", "upload-ios": "release"})

    def test_each_secret_reaches_the_one_step_that_uses_it(self):
        connect, public = {"ASC_KEY_P8"}, {"ASC_KEY_ID", "ASC_ISSUER_ID"}
        expected = {
            ("sign-macos", "Sign, notarise and staple"): connect | {
                "DEVELOPER_ID_P12", "DEVELOPER_ID_P12_PASSWORD", "MAC_APP_PROFILE", "MAC_AUTOFILL_PROFILE"},
            ("upload-ios", "Sign, upload and see it arrive"): connect | {
                "DISTRIBUTION_P12", "DISTRIBUTION_P12_PASSWORD", "IOS_APP_PROFILE", "IOS_AUTOFILL_PROFILE"},
        }
        found = {}
        for name, job in self.jobs.items():
            for step in job["steps"]:
                names = set(re.findall(r"secrets\.([A-Z0-9_]+)", json.dumps(step)))
                if names:
                    found[name, step["name"]] = names
                    self.assertEqual({key: value for key, value in step["env"].items() if "secrets" in value},
                                     {key: f"${{{{ secrets.{key} }}}}" for key in names})
                    self.assertEqual({key: value for key, value in step["env"].items() if key in public},
                                     {key: f"${{{{ vars.{key} }}}}" for key in public})
                    self.assertTrue(step["run"].startswith("python3 -I -B mise-tasks/app/distribute.py "), step["run"])
        self.assertEqual(found, expected)
        # The team ID is the repository's: three of the five jobs that read it are outside the environment.
        self.assertEqual({name: step["env"]["TEAM"] for name, job in self.jobs.items() for step in job["steps"]
                          if "TEAM" in step.get("env", {})},
                         dict.fromkeys(("check", "build-macos", "build-ios", "sign-macos", "upload-ios"),
                                       "${{ vars.APPLE_TEAM_ID }}"))
        self.assertEqual(set(re.findall(r"\bvars\.([A-Za-z0-9_]+)", self.text)), public | {"APPLE_TEAM_ID"})
        self.assertEqual(len(re.findall(r"\bsecrets\b *[.\[]", re.sub(r"(?m)^\s*#.*$", "", self.text))), 10)

    def test_a_job_with_a_secret_builds_nothing_and_cleans_up_however_it_ends(self):
        for name in ("sign-macos", "upload-ios"):
            with self.subTest(job=name):
                commands = self.runs(name)
                for word in ("mise run", "mise install", "install-mise", "xcodebuild", "swift "):
                    self.assertNotIn(word, commands)
                steps = [step.get("name", "") for step in self.jobs[name]["steps"]]
                signing = next(index for index, step in enumerate(steps) if step.startswith("Sign, "))
                clean = self.jobs[name]["steps"][signing + 1]
                self.assertEqual((clean["if"], clean["run"]),
                                 ("always()", "python3 -I -B mise-tasks/app/distribute.py clean"))

    def test_the_jobs_with_a_write_token_run_nothing_of_the_repository(self):
        for name in ("check", "attest", "publish"):
            uses = [step.get("uses", "").split("@")[0] for step in self.jobs[name]["steps"]]
            self.assertNotIn("actions/checkout", uses)
            self.assertEqual(self.jobs[name]["runs-on"], "ubuntu-24.04")

    def test_what_is_checked_out_is_the_commit_that_was_checked(self):
        for name in ("build-macos", "build-ios", "sign-macos", "upload-ios"):
            step = self.jobs[name]["steps"][0]
            self.assertEqual(step["with"], {"ref": "${{ needs.check.outputs.commit }}", "persist-credentials": "false"})

    def test_what_is_signed_and_published_is_the_artifact_of_the_job_before_by_its_digest(self):
        for name, before in (("sign-macos", "build-macos"), ("upload-ios", "build-ios"), ("publish", "sign-macos")):
            with self.subTest(job=name):
                fetch, = (step for step in self.jobs[name]["steps"] if "download-artifact" in step.get("uses", ""))
                self.assertEqual(fetch["with"]["artifact-ids"], f"${{{{ needs.{before}.outputs.artifact }}}}")
                digests = [step["env"]["SHA256"] for step in self.jobs[name]["steps"] if "SHA256" in step.get("env", {})]
                self.assertEqual(digests, [f"${{{{ needs.{before}.outputs.sha256 }}}}"])
        self.assertEqual(self.jobs["attest"]["steps"][0]["with"]["subject-digest"],
                         "sha256:${{ needs.sign-macos.outputs.sha256 }}")

    def test_no_expression_is_written_into_a_script(self):
        for name, job in self.jobs.items():
            for step in job["steps"]:
                with self.subTest(job=name, step=step.get("name")):
                    self.assertNotIn("${{", step.get("run", ""))
        for step in ("Check the tag, its commit and the environment", "Create the release"):
            self.assertNotIn("${{", support.workflow_script(step, RELEASE))
            self.assertTrue(support.workflow_script(step, RELEASE).startswith("set -euo pipefail\n"))


if __name__ == "__main__":
    unittest.main()
