"""Every `actions/upload-artifact` step in every workflow, and `.github/scripts/report-upload-failure.sh`.

Run 44416098463's sharing leg and run 47888703303's Xcode 16.4 package tests passed every test and went red on
"Failed to CreateArtifact: Unable to make request: ENOTFOUND" in the step that uploads their logs. An upload of
diagnostics checks nothing, so it never decides a job's result: it runs with `continue-on-error: true`, and the step
right after it says, when it failed, which artifact is missing (docs/07-supply-chain.md §3.3). An upload that another
job consumes is a deliverable and stays fatal; the list of those is below, and a new upload is one or the other."""

import json
import os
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
