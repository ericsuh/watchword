# Sourced by `test` and `test:adversarial` (not a task: mise runs only executable files): runs the package tests, and
# re-runs once, alone, the tests that failed, reporting each that passed only then as flaky (rerun.py says how, and
# why a failure it cannot pin to named tests is never re-run). A pass on the re-run counts only for a test in the
# known-flakes list ($usage_known_flakes, by default known-flakes.txt beside this file), and never for an adversarial
# test: retry_failed_tests fails otherwise, after the re-run, which is then diagnosis.
#
#   first_run <log> <flaky file> <swift test arguments>
#   retry_failed_tests <log> <label> <flaky file> <swift test arguments, without --filter>
#
# The first run's output is <log>, which the callers' gates read (both frameworks ran, every adversarial suite ran),
# beside <log stem>.xunit.xml and <log stem>.xunit-swift-testing.xml. The re-run's output is <log stem>.retry.log,
# which only check_adversarial_suites reads, for a suite that failed in the first run. retry_failed_tests returns 0
# only when the re-run ran, every retried test passed, and each is a listed known flake.

first_run() {
  local log="$1" flaky="$2" stem="${1%.log}"
  shift 2
  # Files a previous run left must never stand for this run's: swift writes the Swift Testing file only if that
  # framework ran, and the flaky-test list is this run's alone.
  rm -f "$stem.xunit.xml" "$stem.xunit-swift-testing.xml" "$stem.retry.log" "$stem.retry.xunit.xml" \
    "$stem.retry.xunit-swift-testing.xml" "$stem.retry-ids.txt" "$flaky"
  local status=0 file
  bash "$(dirname "${BASH_SOURCE[0]}")/../swift.sh" test "$@" --xunit-output "$stem.xunit.xml" 2>&1 | tee "$log" || status=$?
  # Say which xUnit files this toolchain wrote: the re-run depends on them, and a toolchain that writes no Swift
  # Testing file would otherwise only show up the day a Swift Testing test fails.
  for file in "$stem.xunit.xml" "$stem.xunit-swift-testing.xml"; do
    if [ -f "$file" ]; then echo "xUnit file written: $file"; else echo "xUnit file not written: $file"; fi
  done
  return "$status"
}

retry_failed_tests() {
  local log="$1" label="$2" flaky="$3" stem="${1%.log}" here filter status=0
  shift 3
  here="$(dirname "${BASH_SOURCE[0]}")"
  if ! filter=$(python3 -I -B "$here/rerun.py" plan --log "$log" --xunit "$stem.xunit.xml" --ids "$stem.retry-ids.txt")
  then
    echo "::error::$label failed, and the failure is not pinned to named tests, so nothing was re-run"
    return 1
  fi
  echo "$label: re-running once, alone, the tests that failed:"
  sed 's/^/  /' "$stem.retry-ids.txt"
  bash "$here/../swift.sh" test "$@" --skip-build --filter "$filter" --xunit-output "$stem.retry.xunit.xml" 2>&1 \
    | tee "$stem.retry.log" || status=$?
  python3 -I -B "$here/rerun.py" report --ids "$stem.retry-ids.txt" --log "$stem.retry.log" \
    --xunit "$stem.retry.xunit.xml" --status "$status" --label "$label" --out "$flaky" \
    --known-flakes "${usage_known_flakes:-$here/known-flakes.txt}"
}
