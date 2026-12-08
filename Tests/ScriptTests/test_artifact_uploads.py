"""Every `actions/upload-artifact` step in every workflow, and `.github/scripts/report-upload-failure.sh`.

Run 44416098463's sharing leg and run 47888703303's Xcode 16.4 package tests passed every test and went red on
"Failed to CreateArtifact: Unable to make request: ENOTFOUND" in the step that uploads their logs. An upload of
diagnostics checks nothing, so it never decides a job's result: it runs with `continue-on-error: true`, and the step
right after it says, when it failed, which artifact is missing (docs/07-supply-chain.md §3.3). An upload that another
job consumes is a deliverable and stays fatal; the list of those is below, and a new upload is one or the other."""

import itertools
import json
import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

WORKFLOWS = os.path.join(support.ROOT, ".github", "workflows")
AUDIT = os.path.join(support.ROOT, ".github", "scripts", "yaml-audit.py")
REPORT = os.path.join(support.ROOT, ".github", "scripts", "report-upload-failure.sh")
REPORT_RUN = '.github/scripts/report-upload-failure.sh "$ARTIFACT"'

# (workflow, job, step name) of the uploads another job reads: screenshots.yml's `comment` links the set and the sheet.
DELIVERABLES = {
    ("screenshots.yml", "capture", "Upload the screenshots"),
    ("screenshots.yml", "capture", "Upload the contact sheet"),
}


def workflows():
    """Every workflow, as the repository's own YAML reader reads it: {file name: document}."""
    documents = {}
    for name in sorted(os.listdir(WORKFLOWS)):
        if name.endswith((".yml", ".yaml")):
            done = subprocess.run([sys.executable, "-I", AUDIT, "dump", os.path.join(WORKFLOWS, name)],
                                  capture_output=True, text=True, check=True)
            documents[name] = json.loads(done.stdout)
    return documents


def uploads():
    """(workflow, job, index, steps) for every upload-artifact step."""
    found = []
    for name, document in workflows().items():
        for job_name, job in document.get("jobs", {}).items():
            steps = job.get("steps", [])
            for index, step in enumerate(steps):
                if step.get("uses", "").startswith("actions/upload-artifact@"):
                    found.append((name, job_name, index, steps))
    return found


EXPRESSION = re.compile(r"\$\{\{\s*([^}]*?)\s*\}\}")


def legs(job):
    """The job's matrix legs, each a dict of its matrix values, in order (one empty leg without a matrix). Only the
    shapes the workflows use are read, an `include` list or axis lists, not both and no `exclude`: anything else raises,
    so a new shape is taught here before an artifact name is trusted to be unique in it."""
    matrix = job.get("strategy", {}).get("matrix")
    if matrix is None:
        return [{}]
    if not isinstance(matrix, dict) or "exclude" in matrix:
        raise ValueError(f"unsupported matrix: {matrix!r}")
    include = matrix.get("include")
    axes = {key: value for key, value in matrix.items() if key != "include"}
    if include is not None and axes:
        raise ValueError(f"unsupported matrix (axes and include): {matrix!r}")
    if include is not None:
        if not isinstance(include, list) or not all(isinstance(leg, dict) for leg in include):
            raise ValueError(f"unsupported include: {include!r}")
        return list(include)
    if not all(isinstance(values, list) and values for values in axes.values()):
        raise ValueError(f"unsupported matrix axes: {axes!r}")
    keys = sorted(axes)
    return [dict(zip(keys, values)) for values in itertools.product(*(axes[key] for key in keys))]


def rendered(name, leg, index):
    """`name` as the leg's runner would render it: `matrix.<key>` and `strategy.job-index` take the leg's values; any
    other expression is the same on every leg of the run, so it stays as written. A key the leg lacks raises: it
    would render empty, the same for every leg that lacks it."""
    def value(match):
        expression = match.group(1)
        if expression == "strategy.job-index":
            return str(index)
        if expression.startswith("matrix."):
            key = expression[len("matrix."):]
            if key not in leg:
                raise ValueError(f"{name!r}: no {key!r} in matrix leg {leg!r}")
            return str(leg[key])
        return match.group(0)
    return EXPRESSION.sub(value, name)


def name_clashes(document):
    """Diagnostic artifact names that more than one (job, leg) of one run would upload: [(name, [(job, leg index)])]."""
    owners = {}
    for job_name, job in document.get("jobs", {}).items():
        steps = job.get("steps", [])
        uploading = [step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]
        for index, leg in enumerate(legs(job) if uploading else []):
            for step in uploading:
                name = step.get("with", {}).get("name", "artifact")
                owners.setdefault(rendered(name, leg, index), []).append((job_name, index))
    return sorted((name, places) for name, places in owners.items() if len(places) > 1)


class UploadStepTests(unittest.TestCase):
    def test_there_are_uploads_to_check(self):
        self.assertGreaterEqual(len(uploads()), 7)

    def test_every_deliverable_named_here_exists_and_stays_fatal(self):
        seen = set()
        for workflow, job, index, steps in uploads():
            key = (workflow, job, steps[index].get("name"))
            if key in DELIVERABLES:
                seen.add(key)
                self.assertNotIn("continue-on-error", steps[index], key)
        self.assertEqual(seen, DELIVERABLES)

    def test_every_other_upload_is_diagnostics_that_cannot_fail_the_job_and_is_reported(self):
        for workflow, job, index, steps in uploads():
            step = steps[index]
            if (workflow, job, step.get("name")) in DELIVERABLES:
                continue
            with self.subTest(workflow=workflow, job=job, step=step.get("name")):
                self.assertEqual(step.get("continue-on-error"), "true")
                ident = step.get("id")
                self.assertRegex(ident or "", r"^[a-z_]+$")
                self.assertLess(index + 1, len(steps), "the report step follows the upload")
                report = steps[index + 1]
                self.assertEqual(report.get("if"), f"always() && steps.{ident}.outcome == 'failure'")
                self.assertEqual(report.get("run"), REPORT_RUN)
                self.assertEqual(report.get("env", {}).get("ARTIFACT"), step["with"]["name"])
                self.assertNotIn("continue-on-error", report, "the report itself exits 0 on every path")

    def test_every_diagnostic_artifact_name_is_unique_per_job_and_matrix_leg(self):
        """Two legs uploading one name make the second upload fail (409), which a diagnostic upload turns into a
        warning: that leg's evidence would be missing on exactly the run that needed it."""
        for workflow, document in workflows().items():
            diagnostic = {"jobs": {}}
            for job_name, job in document.get("jobs", {}).items():
                steps = [step for step in job.get("steps", [])
                         if step.get("uses", "").startswith("actions/upload-artifact@")
                         and (workflow, job_name, step.get("name")) not in DELIVERABLES]
                if steps:
                    diagnostic["jobs"][job_name] = dict(job, steps=steps)
            with self.subTest(workflow=workflow):
                self.assertEqual(name_clashes(diagnostic), [])

    def test_the_name_check_sees_a_fixed_name_in_a_matrix_and_a_name_two_jobs_share(self):
        """The check above, on workflows made to fail it, so it cannot pass by reading nothing."""
        upload = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"

        def job(name, matrix=None):
            body = {"steps": [{"uses": upload, "with": {"name": name}}]}
            if matrix is not None:
                body["strategy"] = {"matrix": matrix}
            return body
        two_legs = {"include": [{"leg": "a", "xcode": "1"}, {"leg": "b", "xcode": "1"}]}
        self.assertEqual(name_clashes({"jobs": {"t": job("test-logs", two_legs)}}),
                         [("test-logs", [("t", 0), ("t", 1)])])
        self.assertNotEqual(name_clashes({"jobs": {"t": job("logs-${{ matrix.xcode }}", two_legs)}}), [])
        self.assertEqual(name_clashes({"jobs": {"t": job("logs-${{ matrix.leg }}", two_legs)}}), [])
        self.assertEqual(name_clashes({"jobs": {"t": job("logs-${{ strategy.job-index }}", two_legs)}}), [])
        self.assertEqual(name_clashes({"jobs": {"t": job("logs-${{ matrix.p }}", {"p": ["ios", "macos"]})}}), [])
        self.assertNotEqual(name_clashes({"jobs": {"a": job("logs-${{ github.run_id }}"),
                                                   "b": job("logs-${{ github.run_id }}")}}), [])
        with self.assertRaises(ValueError):
            name_clashes({"jobs": {"t": job("logs-${{ matrix.missing }}", two_legs)}})
        with self.assertRaises(ValueError):
            name_clashes({"jobs": {"t": job("logs", {"p": ["a"], "include": [{"p": "b"}]})}})


class ReportScriptTests(support.ScriptTestCase):
    def report(self, *arguments, **environment):
        return self.run_process(["bash", REPORT, *arguments], **environment)

    def test_a_failed_upload_is_a_warning_and_a_summary_line_and_the_step_passes(self):
        summary = self.write("summary.md", "")
        result = self.report("xcresults-ios-sharing", GITHUB_STEP_SUMMARY=summary)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(result.stdout.startswith("::warning title=Artifact not uploaded::"), result.stdout)
        self.assertIn("artifact xcresults-ios-sharing failed", result.stdout)
        self.assertIn("`xcresults-ios-sharing` was not uploaded", self.read("summary.md"))

    def test_the_workflow_s_own_line_runs_it_with_the_name_from_the_environment(self):
        summary = self.write("summary.md", "")
        with open(REPORT, encoding="utf-8") as handle:
            script = self.write(".github/scripts/report-upload-failure.sh", handle.read())
        os.chmod(script, 0o755)
        result = self.run_process(["bash", "-e", "-o", "pipefail", "-c", REPORT_RUN],
                                  ARTIFACT="test-logs-0", GITHUB_STEP_SUMMARY=summary)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("`test-logs-0` was not uploaded", self.read("summary.md"))

    def test_it_passes_with_no_summary_and_with_one_it_cannot_write(self):
        for environment in ({}, {"GITHUB_STEP_SUMMARY": self.path("no", "such", "directory", "summary.md")}):
            with self.subTest(environment=environment):
                result = self.report("fuzz-artifacts", **environment)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("::warning title=Artifact not uploaded::", result.stdout)

    def test_a_name_that_is_not_a_plain_artifact_name_is_not_echoed(self):
        summary = self.write("summary.md", "")
        for name in ("", "a\n::error::forged", "x::stop-commands::y", "a b", "a" * 101):
            with self.subTest(name=name):
                result = self.report(name, GITHUB_STEP_SUMMARY=summary)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("artifact (unnamed) failed", result.stdout)
                self.assertEqual(result.stdout.count("\n"), 1, result.stdout)
                self.assertNotIn("forged", result.stdout + self.read("summary.md"))
                self.assertNotIn("stop-commands", result.stdout + self.read("summary.md"))


if __name__ == "__main__":
    unittest.main()
