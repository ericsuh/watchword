"""The fuzz fallback's time rules (`WatchwordFuzz mutate`, docs/04-test-plan.md §6.8), the call `mise-tasks/fuzz`
makes of it, and the `fuzz` gate's failure summary.

Where the toolchain has no libFuzzer runtime (Xcode 27), `mise run fuzz` falls back to `WatchwordFuzz mutate`, and the
nightly job's length is whatever that run's clock says. Two rules bound it: an input that takes longer than the timeout
is a finding, written out; and one still running some seconds after that is ended with the process by a watchdog
thread, which names it (a corpus seed with its path, or a mutation with its number) and says how to run it again under
the same bound. Building the harness takes minutes, so these tests compile only the file that holds those rules,
`Fuzz/Sources/WatchwordFuzz/Mutate.swift` (Foundation and Synchronization alone), beside a small driver whose stand-in
target sleeps for the number of milliseconds an input spells. The watchdog is about wall-clock time, so the inputs
really sleep: about seven seconds in all, with the grace shortened from the task's 10 seconds to 300 milliseconds.
Each run is given the time its test expects plus `SLACK`, and fails by name past that: a time rule that breaks must
fail its test, not hang the `lint` job until GitHub cancels it.

The compile needs `swiftc`, which nothing else in test:scripts does: these tests skip without it, except under GitHub
Actions, where the `lint` job runs on Xcode and a skip would be a gate that tests nothing."""

import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

MUTATE = os.path.join(support.ROOT, "Fuzz", "Sources", "WatchwordFuzz", "Mutate.swift")
GATE = os.path.join(support.ROOT, "mise-tasks", "ci", "gate")
FUZZ = os.path.join(support.ROOT, "mise-tasks", "fuzz")

# What a driver run may take beyond the seconds its test expects: process start-up and sleep slack on a loaded runner.
SLACK = 5

# `driver parse <budget> <seed> <options and paths>` prints the `MutateRun` that `mutate` would build from those
# arguments (`MutateRun(target:arguments:)`, grace included), or the error.
# `driver run <budget> <seed> <grace ms> <mutations> <options and paths>` builds the run the same way, shortens its
# grace, reads the corpus as `mutate` does (`files(under:)`) and runs it, with mutations that cycle through the
# comma-separated list; every input is the number of milliseconds the stand-in target sleeps on it. Arguments `mutate`
# would refuse, or a path that names no input, print the error and exit 2 before any input runs, as `WatchwordFuzz`
# does.
DRIVER = r"""
import Foundation

@main
enum Driver {
    static func main() {
        var arguments = Array(CommandLine.arguments.dropFirst())
        let mode = arguments.removeFirst()
        if mode == "parse" {
            do {
                let run = try MutateRun(target: "stand-in", arguments: arguments)
                let options = run.options
                let timeout = options.timeout.map { String($0) } ?? "none"
                print(
                    "\(run.budget) seed=\(run.seed) timeout=\(timeout) prefix=\(options.artifactPrefix ?? "none") "
                        + "paths=\(options.paths) grace=\(shown(run.grace))")
            } catch {
                print(error)
                exit(2)
            }
            return
        }
        let grace = Duration.milliseconds(Int(arguments.remove(at: 2))!)
        let mutations = arguments.remove(at: 2).split(separator: ",").map { Array($0.utf8) }
        var run: MutateRun
        let corpus: [(path: String, bytes: [UInt8])]
        do {
            run = try MutateRun(target: "stand-in", arguments: arguments)
            corpus = try files(under: run.options.paths)
        } catch {
            FileHandle.standardError.write(Data("\(error)\n".utf8))
            exit(2)
        }
        run.grace = grace
        var made = 0
        let passed = run.run(
            corpus: corpus,
            next: {
                defer { made += 1 }
                return mutations[made % mutations.count]
            },
            through: { bytes in
                Thread.sleep(forTimeInterval: (Double(String(decoding: bytes, as: UTF8.self)) ?? 0) / 1000)
            })
        exit(passed ? 0 : 1)
    }
}
"""


class FuzzFallbackTests(support.ScriptTestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("swiftc")
        if compiler is None:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                raise AssertionError("swiftc is not on PATH, and CI must run the fuzz fallback's tests")
            raise unittest.SkipTest("swiftc is not on PATH")
        cls.build = tempfile.mkdtemp(prefix="watchword-script-test-fuzz-")
        cls.addClassCleanup(shutil.rmtree, cls.build, ignore_errors=True)
        with open(os.path.join(cls.build, "Driver.swift"), "w", encoding="utf-8") as handle:
            handle.write(DRIVER)
        cls.driver = os.path.join(cls.build, "driver")
        command = [compiler, "-parse-as-library", "-o", cls.driver, MUTATE, os.path.join(cls.build, "Driver.swift")]
        if sys.platform == "darwin":
            # The harness's own floor (Fuzz/Package.swift), whatever the compiler would assume: `Atomic` needs macOS 15.
            command += ["-target", f"{platform.machine()}-apple-macosx15.0"]
        done = subprocess.run(
            command,
            cwd=cls.build,
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode != 0:
            raise AssertionError(f"the driver did not compile:\n{done.stdout}{done.stderr}")

    def corpus(self, *sleeps):
        """Corpus files, one per input, each spelling the milliseconds the stand-in sleeps on it."""
        return [self.write(os.path.join("corpus", f"seed-{index}"), str(sleep)) for index, sleep in enumerate(sleeps)]

    def drive(self, *arguments, expected=0):
        """Runs the driver, and returns what it did and how many seconds it took. `expected` is how many seconds the
        run takes by the rules under test; one still running `SLACK` seconds after that is killed, and the test fails
        naming it."""
        began = time.monotonic()
        try:
            done = subprocess.run(
                [self.driver, *arguments],
                cwd=self.scratch,
                env=self.environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=expected + SLACK,
            )
        except subprocess.TimeoutExpired:
            limit = expected + SLACK
            self.fail(f"the driver was still running {limit}s after it began ({expected}s expected): {arguments}")
        return done, time.monotonic() - began

    def test_budgets_and_options_are_parsed_or_refused(self):
        """And the watchdog's grace is 10 seconds in the run `mutate` builds: the driver builds it with the same
        initialiser, and `mutate` changes nothing on it afterwards. The other tests shorten it, so this is the one place
        its default is checked: with the task's `--timeout 30` (pinned below) it makes a target's bound, once the
        corpus has replayed, its share plus 40 seconds."""
        accepted = {
            ("112s", "1", "--timeout", "30", "--artifact-prefix", "artifacts/csv-", "Fuzz/Corpus/csv"): (
                'seconds(112) seed=1 timeout=30 prefix=artifacts/csv- paths=["Fuzz/Corpus/csv"] grace=10.000s'
            ),
            ("1000", "7", "a", "b"): 'mutations(1000) seed=7 timeout=none prefix=none paths=["a", "b"] grace=10.000s',
            ("0", "0", "a"): 'mutations(0) seed=0 timeout=none prefix=none paths=["a"] grace=10.000s',
        }
        for arguments, parsed in accepted.items():
            done, _ = self.drive("parse", *arguments)
            self.assertEqual((done.returncode, done.stdout.strip()), (0, parsed), arguments)
        refused = [
            ("s", "1", "a"),
            ("-1s", "1", "a"),
            ("1.5s", "1", "a"),
            ("-3", "1", "a"),
            ("1m", "1", "a"),
            ("1s", "x", "a"),
            ("1s", "-1", "a"),
            ("1s", "1", "--timeout", "0", "a"),
            ("1s", "1", "--timeout", "-1", "a"),
            ("1s", "1", "--timeout", "x", "a"),
            ("1s", "1", "a", "--timeout"),
            ("1s", "1", "a", "--artifact-prefix"),
            ("1s", "1"),
            ("1s", "a"),
            ("1s", "1", "--timeout", "30"),
        ]
        for arguments in refused:
            done, _ = self.drive("parse", *arguments)
            self.assertEqual((done.returncode, done.stdout.strip()), (2, "bad arguments"), arguments)

    def test_a_path_that_names_no_input_is_refused_before_any_input_runs(self):
        """A replay run from the wrong directory, or against an artifact laid out differently once downloaded, must not
        run nothing and pass: exit status 0 is what a trap that did not reproduce ends with (docs/04-test-plan.md
        §6.8). So a path that does not exist, and a directory with no file directly inside it (empty, or holding only
        a subdirectory, as an unzipped download can), stop the command with status 2 and the path, even beside a path
        that does name inputs. A file is one input whatever its length, so an empty one is replayed."""
        seeds = self.corpus(0)
        os.makedirs(self.path("empty"))
        os.makedirs(self.path("nested", "artifacts"))
        self.write(os.path.join("nested", "artifacts", "stand-in-timeout-seed-0"), "0")
        refused = {
            "artifacts/stand-in-timeout-seed-3": "no such file or directory",
            "empty": "no files directly inside it",
            "nested": "no files directly inside it",
        }
        for path, problem in refused.items():
            for paths in ([path], [*seeds, path]):
                done, _ = self.drive("run", "0", "7", "300", "0", "--timeout", "1", *paths)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (2, "", f"{path}: {problem}\n"), paths)
        self.write("blank", "")
        done, _ = self.drive("run", "0", "7", "300", "0", "--timeout", "1", "blank", "corpus")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(done.stdout.startswith("stand-in: replayed 2 inputs, then 0 mutations"), done.stdout)

    def test_a_run_longer_than_the_limit_is_not_ended_while_each_input_returns_in_time(self):
        """The watchdog's limit is per input: two seconds of quick inputs outlast the 1.3 s limit and pass."""
        seeds = self.corpus(0)
        done, took = self.drive("run", "2s", "7", "300", "100", "--timeout", "1", *seeds, expected=2.1)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stderr, "")
        self.assertRegex(
            done.stdout,
            r"^stand-in: replayed 1 inputs, then [0-9]+ mutations \(seed 7\) in 2\.[0-9]{3}s; slowest input "
            r"[0-9]+\.[0-9]{3}s\n$",
        )
        self.assertGreater(took, 2)

    def test_a_seed_slower_than_the_timeout_is_a_finding_written_out_with_a_bounded_replay(self):
        seeds = self.corpus(0, 1200)
        prefix = self.path("artifacts", "stand-in-")
        os.makedirs(self.path("artifacts"))
        done, _ = self.drive(
            "run", "30s", "7", "5000", "0", "--timeout", "1", "--artifact-prefix", prefix, *seeds, expected=1.2
        )
        self.assertEqual(done.returncode, 1)
        artifact = prefix + "timeout-seed-1"
        self.assertRegex(
            done.stderr,
            r"^stand-in: corpus seed 1 \(" + re.escape(seeds[1]) + r"\) took 1\.[0-9]{3}s, past the timeout of 1s \("
            + re.escape(artifact)
            + r"\)\. Replay it, bounded by the same timeout: WatchwordFuzz mutate stand-in 0 7 --timeout 1 "
            + re.escape(artifact)
            + "\n$",
        )
        with open(artifact, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "1200")
        self.assertNotIn("mutations", done.stdout)

    def test_a_seed_that_does_not_return_is_ended_named_and_replayed_alone(self):
        seeds = self.corpus(0, 60000)
        prefix = self.path("stand-in-")
        done, took = self.drive(
            "run", "30s", "7", "300", "0", "--timeout", "1", "--artifact-prefix", prefix, *seeds, expected=1.3
        )
        self.assertEqual(done.returncode, 1)
        self.assertLess(took, 10)
        self.assertEqual(
            done.stderr,
            f"stand-in: corpus seed 1 ({seeds[1]}) is still running 1.300s after it began, past the timeout of 1s: an "
            "input that does not return is a finding. Replay it, bounded by the same timeout: WatchwordFuzz mutate "
            f"stand-in 0 7 --timeout 1 {seeds[1]}\n",
        )
        self.assertFalse([name for name in os.listdir(self.scratch) if name.startswith("stand-in-")])

    def test_a_mutation_that_does_not_return_is_ended_named_and_replayed_by_count(self):
        """With a time budget: the third mutation hangs, and the replay's count runs the two before it, then it."""
        seeds = self.corpus(0, 5)
        done, took = self.drive("run", "30s", "7", "300", "0,0,60000", "--timeout", "1", *seeds, expected=1.3)
        self.assertEqual(done.returncode, 1)
        self.assertLess(took, 10)
        self.assertEqual(
            done.stderr,
            "stand-in: mutation 2 (random seed 7) is still running 1.300s after it began, past the timeout of 1s: an "
            "input that does not return is a finding. Replay it, bounded by the same timeout: WatchwordFuzz mutate "
            f"stand-in 3 7 --timeout 1 {seeds[0]} {seeds[1]}\n",
        )

    def test_a_replay_by_count_is_bounded_too(self):
        """The command a hang prints is itself watched: with a timeout, a count budget ends a hang as a time budget
        does."""
        seeds = self.corpus(0)
        done, took = self.drive("run", "1000000000", "7", "300", "0,60000", "--timeout", "1", *seeds, expected=1.3)
        self.assertEqual(done.returncode, 1)
        self.assertLess(took, 10)
        self.assertIn("stand-in: mutation 1 (random seed 7) is still running 1.300s after it began", done.stderr)
        self.assertIn("WatchwordFuzz mutate stand-in 2 7 --timeout 1 " + seeds[0] + "\n", done.stderr)


class FuzzTaskFallbackTests(support.ScriptTestCase):
    """`mise-tasks/fuzz` on a toolchain with no libFuzzer runtime, against a stand-in `swift`, `swiftc` and harness.
    The nightly's timeouts came from this call: it once passed a count of mutations derived from the budget, which an
    expensive target spent far past its share. A test of `mutate` alone cannot see the task go back to that, so this
    one pins the call itself: a time budget of the target's share, the per-input timeout and the artifact prefix."""

    TARGETS = ["csv", "amplify"]

    def fuzz(self, **environment):
        os.makedirs(self.path("Fuzz"))
        products = self.path("products")
        os.makedirs(products)
        self.install(
            "swift",
            f"#!/bin/sh\nfor word in \"$@\"; do [ \"$word\" = --show-bin-path ] && echo '{products}'; done\nexit 0\n",
        )
        self.install("swiftc", "#!/bin/sh\necho 'error: no such module: libFuzzer runtime' >&2\nexit 1\n")
        harness = os.path.join(products, "WatchwordFuzz")
        with open(harness, "w", encoding="utf-8") as handle:
            handle.write(
                "#!/bin/sh\n"
                'case "$1" in\n'
                f"list) printf '%s\\n' {' '.join(self.TARGETS)} ;;\n"
                'mutate) echo "$*" >> "$STUB_LOG"; [ "$2" != "${STUB_FAIL:-}" ] ;;\n'
                "*) exit 2 ;;\n"
                "esac\n"
            )
        os.chmod(harness, 0o755)
        defaults = {
            "usage_max_total_time": "10",
            "usage_seed": "7",
            "usage_corpus": "corpus",
            "usage_max_len": "65536",
            "STUB_LOG": self.path("mutate.log"),
        }
        return self.run_process(["bash", FUZZ], **{**defaults, **environment})

    def calls(self):
        return [
            f"mutate {name} 5s 7 --timeout 30 --artifact-prefix artifacts/{name}- Fuzz/Corpus/{name}"
            for name in self.TARGETS
        ]

    def test_each_target_is_mutated_for_its_share_of_the_time_under_the_timeout(self):
        done = self.fuzz()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.read("mutate.log").splitlines(), self.calls())
        self.assertIn(
            "::warning::This toolchain has no libFuzzer runtime (error: no such module: libFuzzer runtime); replaying",
            done.stdout,
        )
        headers = [line for line in done.stdout.splitlines() if line.startswith("=====")]
        self.assertEqual(headers, [f"===== replay and mutate {name} (5s, seed 7) =====" for name in self.TARGETS])
        self.assertTrue(done.stdout.endswith("No findings in: csv amplify\n"), done.stdout)
        self.assertTrue(os.path.isdir(self.path("artifacts")))

    def test_a_target_with_a_finding_fails_the_run_after_the_others_have_run(self):
        done = self.fuzz(STUB_FAIL="csv")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.read("mutate.log").splitlines(), self.calls())
        self.assertIn("::error::Fuzz targets with findings: csv (inputs in artifacts/)", done.stdout)

    def test_the_fallback_is_refused_when_libfuzzer_is_required(self):
        done = self.fuzz(usage_require="true")
        self.assertEqual(done.returncode, 1)
        self.assertIn("::error::This toolchain has no libFuzzer runtime", done.stdout)
        self.assertFalse(os.path.exists(self.path("mutate.log")))


class FuzzGateSummaryTests(support.ScriptTestCase):
    """`ci:gate fuzz`, as mac-run.yml runs it, against a stand-in `mise` that prints a failed fallback run's lines.
    Whoever reads a Mac run may see only the log's tail, so the summary must carry the lines that name the inputs (and
    a corpus path that names none), not only the `::error::` line that names the targets. The lines' wording is the one
    FuzzFallbackTests pins."""

    FINDINGS = [
        "amplify: corpus seed 3 (Fuzz/Corpus/amplify/cxf-items) took 31.200s, past the timeout of 30s "
        "(artifacts/amplify-timeout-seed-3). Replay it, bounded by the same timeout: WatchwordFuzz mutate amplify 0 1 "
        "--timeout 30 artifacts/amplify-timeout-seed-3",
        "csv: mutation 4021 (random seed 1) is still running 40.000s after it began, past the timeout of 30s: an input "
        "that does not return is a finding. Replay it, bounded by the same timeout: WatchwordFuzz mutate csv 4022 1 "
        "--timeout 30 Fuzz/Corpus/csv",
        "Fuzz/Corpus/zip: no files directly inside it",
    ]

    def gate(self, xcode):
        lines = ["===== replay and mutate amplify (112s, seed 1) ====="] + self.FINDINGS
        lines.append("::error::Fuzz targets with findings: amplify csv zip (inputs in artifacts/)")
        script = "#!/bin/sh\necho \"$*\" >> \"$STUB_LOG\"\n"
        script += "".join(f"echo '{line}'\n" for line in lines) + "exit 1\n"
        self.install("mise", script)
        return self.run_process(
            ["bash", GATE],
            STUB_LOG=self.path("mise.log"),
            usage_gate="fuzz",
            usage_platform="macos",
            usage_appearance="light",
            usage_device="iphone",
            usage_xcode=xcode,
            usage_log=self.path("gate.log"),
        )

    def test_a_failed_fuzz_gate_ends_with_the_lines_that_name_the_inputs(self):
        done = self.gate("27.0")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.read("mise.log"), "run fuzz --max-total-time 1800\n")
        header = "=== Failure summary: mise run fuzz --max-total-time 1800 (exit 1) ==="
        self.assertIn(header, done.stdout)
        summary = done.stdout.split(header, 1)[1].strip().splitlines()
        error = "::error::Fuzz targets with findings: amplify csv zip (inputs in artifacts/)"
        self.assertEqual(summary, self.FINDINGS + [error])

    def test_the_fuzz_gate_is_refused_on_xcode_16_4(self):
        done = self.gate("16.4")
        self.assertEqual(done.returncode, 2)
        self.assertIn("security-nightly.yml runs fuzz on Xcode 27.0 (xcode-27) only", done.stdout)
        self.assertFalse(os.path.exists(self.path("mise.log")))


if __name__ == "__main__":
    unittest.main()
