#!/usr/bin/env bash
# Says that a diagnostic upload failed, without failing the job.
#
# An upload of logs, result bundles or crash files checks nothing, so it must not decide a job's result: each such
# `actions/upload-artifact` step runs with `continue-on-error: true`, and the step after it runs this when the upload's
# outcome was `failure` (docs/07-supply-chain.md §3.3). Run 44416098463's sharing leg and run 47888703303's Xcode 16.4
# package tests passed every test and still went red on "Failed to CreateArtifact: Unable to make request: ENOTFOUND".
# The loss is still visible: a `::warning::` on the run and a line in the job summary name the artifact that is
# missing. The job keeps the result its tests gave it, red or green.
#
# This exits 0 on every path: a report that could fail the job would put back what it replaces. It is a script rather
# than a mise task because the upload runs under `always()`, which includes a job whose `Install mise` failed.
#
# Usage: .github/scripts/report-upload-failure.sh <artifact name>
set -uo pipefail

name="${1:-}"
# The name goes into a workflow command and the summary; anything but a plain artifact name is not echoed.
if ! [[ "$name" =~ ^[A-Za-z0-9._-]{1,100}$ ]]; then
  name="(unnamed)"
fi

echo "::warning title=Artifact not uploaded::The upload of artifact ${name} failed (see the step above). This job's" \
  "result is its checks', not the upload's; this run's log is the only record of what the artifact would have held."
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  if ! echo "- Artifact \`${name}\` was not uploaded: the upload step failed. The job's result is unaffected." \
    >> "$GITHUB_STEP_SUMMARY" 2> /dev/null; then
    echo "::warning::Could not write to the job summary either"
  fi
fi
exit 0
