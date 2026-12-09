"""The fuzz fallback's time rules (`WatchwordFuzz mutate`, docs/04-test-plan.md §6.8), the call `mise-tasks/fuzz`
makes of it, and the `fuzz` gate's failure summary.

Where the toolchain has no libFuzzer runtime (Xcode 27), `mise run fuzz` falls back to `WatchwordFuzz mutate`, and the
nightly job's length is whatever that run's clock says. Three rules bound it: the time budget, read before every input;
an input that takes longer than the timeout is a finding, written out; and one still running some seconds after that
is ended with the process by a watchdog thread, which names it (a corpus seed with its path, or a mutation with its
number) and says how to run it again under the same bound. Building the harness takes minutes, so these tests compile
only the file that holds those rules, `Fuzz/Sources/WatchwordFuzz/Mutate.swift` (Foundation and Synchronization
alone), beside a small driver whose stand-in target takes the number of milliseconds an input spells.

They take it on a fake clock, not by sleeping (docs/04-test-plan.md §2): `mutate` reads every time rule from the
`RunClock` it is given, and the driver gives it one that moves only when the stand-in says. The watchdog runs on its own
thread as it does in the tool, and the fake makes it decide on every new time before the input returns, so each
outcome and every duration printed is exact, whatever the runner's load. One test is the exception, recorded in
CLAUDE.md and docs/04 §2: it lets the watchdog end a genuinely hung input on the real clock (about one second, the
least the tool's whole-second timeout allows), because what it checks, the tool's own clock wired to the watchdog, is
what a fake replaces. It asserts no duration. Every driver run has `HANG_GUARD` seconds before it is killed and its test
fails by name: not a measure of a pass, which takes milliseconds, but so that a broken rule fails its test instead of
hanging the `lint` job until GitHub cancels it.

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

# How long a driver run may go on before it counts as hung and its test fails. Fake-clock runs take milliseconds and
# the real-clock one about a second; this only turns a hang into a failure, and decides no pass.
HANG_GUARD = 30

# `driver parse <budget> <seed> <options and paths>` prints the `MutateRun` that `mutate` would build from those
# arguments (`MutateRun(target:arguments:)`, grace included), or the error.
# `driver run <budget> <seed> <grace ms> <mutations> <options and paths>` is `WatchwordFuzz mutate stand-in <budget>
# <seed> <options and paths>` as Replay.swift runs it, through the same two functions: `mutate(target:arguments:...)`
# builds the run, reads the corpus and runs it, and `exitStatus(of:)` chooses the exit status (0 passed, 1 a finding,
# 2 refused, with the path alone or the error and the usage text). What differs: the target (a stand-in whose input
# takes the milliseconds it spells, on the fake clock), the mutations (which cycle through the comma-separated list),
# the grace (shortened), and the clock (`FakeClock`).
# `driver real ...`, with the same arguments, passes no clock, so `mutate` runs on the tool's own; there an input
# spelling `hang` never returns, and any other returns at once.
DRIVER = r"""
import Foundation

/// A clock that moves only when the stand-in target says (`advance`), so the run's time rules are checked exactly and
/// nothing sleeps. The watchdog waits on it (`sleep`) from its own thread. To make what it decides independent of
/// thread scheduling, an input's `advance` waits for the watchdog's first wait (a run with a timeout starts one before
/// its first input), moves the time, then waits until the watchdog is waiting again for a time still ahead: so the
/// watchdog has looked at every new time before the input returns, and either ends the process (the input was past
/// its limit) or lets the runner measure the input. Its state is guarded by `condition`, hence `@unchecked`.
final class FakeClock: RunClock, @unchecked Sendable {
    private let condition = NSCondition()
    private let watched: Bool
    private var time = Duration.zero
    /// When the watchdog's wait ends, while it waits.
    private var wake: Duration?
    private var waits = 0

    init(watched: Bool) {
        self.watched = watched
    }

    func now() -> Duration {
        condition.lock()
        defer { condition.unlock() }
        return time
    }

    func sleep(for duration: Duration) {
        condition.lock()
        defer { condition.unlock() }
        let end = time + duration
        wake = end
        waits += 1
        condition.broadcast()
        while time < end { condition.wait() }
        wake = nil
    }

    func advance(by duration: Duration) {
        condition.lock()
        defer { condition.unlock() }
        guard watched else {
            time += duration
            return
        }
        while waits == 0 { condition.wait() }
        time += duration
        condition.broadcast()
        while wake.map({ $0 <= time }) ?? true { condition.wait() }
    }
}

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
        let list = arguments.remove(at: 2).split(separator: ",").map { Array($0.utf8) }
        let mutations: (UInt64, [[UInt8]]) -> () -> [UInt8] = { _, _ in
            var made = 0
            return {
                defer { made += 1 }
                return list[made % list.count]
            }
        }
        let status = exitStatus {
            if mode == "real" {
                return try mutate(
                    target: "stand-in", arguments: arguments, grace: grace, mutations: mutations,
                    through: { bytes in
                        guard String(decoding: bytes, as: UTF8.self) == "hang" else { return }
                        let never = NSCondition()
                        never.lock()
                        while true { never.wait() }
                    })
            }
            let clock = FakeClock(watched: arguments.contains("--timeout"))
            return try mutate(
                target: "stand-in", arguments: arguments, grace: grace, clock: clock, mutations: mutations,
                through: { bytes in
                    clock.advance(by: .milliseconds(Int(String(decoding: bytes, as: UTF8.self)) ?? 0))
                })
        }
        exit(status.rawValue)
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

    def corpus(self, *inputs):
        """Corpus files, one per input, each spelling the milliseconds the stand-in takes on it."""
        return [self.write(os.path.join("corpus", f"seed-{index}"), str(spelt)) for index, spelt in enumerate(inputs)]

    def drive(self, *arguments):
        """Runs the driver and returns what it did. One still running `HANG_GUARD` seconds after it began has hung:
        it is killed, and the test fails naming it."""
        try:
            return subprocess.run(
                [self.driver, *arguments],
                cwd=self.scratch,
                env=self.environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=HANG_GUARD,
            )
        except subprocess.TimeoutExpired:
            self.fail(f"the driver was still running {HANG_GUARD}s after it began: {arguments}")

    def hang(self, name, limit, replay):
        """What the watchdog writes when it ends the stand-in's input `name` at `limit` seconds."""
        return (
            f"stand-in: {name} is still running {limit} after it began, past the timeout of 1s: an input that does not "
            f"return is a finding. Replay it, bounded by the same timeout: {replay}\n"
        )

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
            done = self.drive("parse", *arguments)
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
            done = self.drive("parse", *arguments)
            self.assertEqual((done.returncode, done.stdout.strip()), (2, "bad arguments"), arguments)

    def test_the_exit_status_is_the_tools_own(self):
        """`mise-tasks/fuzz` reports each target by its status, so the status is the tool's, not the driver's: the
        driver exits with what `exitStatus(of:)` returns for `mutate`, as `Replay.main` does. A run with no finding
        passes (0); an input past the timeout is a finding (1); a path that names no input is refused (2, the path
        alone), and so are arguments `mutate` cannot read (2, with the usage text). A corpus read error was once
        reported as a finding, which the task would have called one."""
        seeds = self.corpus(0)
        done = self.drive("run", "2", "7", "300", "0", "--timeout", "1", *seeds)
        self.assertEqual((done.returncode, done.stderr), (0, ""), "passed")
        done = self.drive("run", "2", "7", "5000", "0,1200", "--timeout", "1", *seeds)
        self.assertEqual(
            (done.returncode, done.stderr),
            (
                1,
                "stand-in: mutation 1 (random seed 7) took 1.200s, past the timeout of 1s. Replay it, bounded by the "
                f"same timeout: WatchwordFuzz mutate stand-in 2 7 --timeout 1 {seeds[0]}\n",
            ),
            "a finding",
        )
        done = self.drive("run", "2", "7", "300", "0", "--timeout", "1", "missing")
        self.assertEqual((done.returncode, done.stderr), (2, "missing: no such file or directory\n"), "refused")
        done = self.drive("run", "2", "x", "300", "0", *seeds)
        self.assertEqual(done.returncode, 2, "bad usage")
        self.assertTrue(done.stderr.startswith("bad arguments\nusage: WatchwordFuzz list\n"), done.stderr)
        self.assertEqual(done.stdout, "")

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
                done = self.drive("run", "0", "7", "300", "0", "--timeout", "1", *paths)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (2, "", f"{path}: {problem}\n"), paths)
        self.write("blank", "")
        done = self.drive("run", "0", "7", "300", "0", "--timeout", "1", "blank", "corpus")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(done.stdout.startswith("stand-in: replayed 2 inputs, then 0 mutations"), done.stdout)

    def test_a_time_budget_is_read_before_every_input_and_the_limit_is_per_input(self):
        """Twenty inputs of 100 ms spend a two-second budget exactly, and the check before the twenty-first stops the
        run: the budget is read before every input, so a run ends at the first check past it. Those two seconds
        outlast the watchdog's 1.3 s limit and pass, because the limit is each input's. A budget is overrun by at most
        the input under way: 700 ms inputs spend one second in two."""
        seeds = self.corpus(0)
        done = self.drive("run", "2s", "7", "300", "100", "--timeout", "1", *seeds)
        self.assertEqual(
            (done.returncode, done.stdout, done.stderr),
            (0, "stand-in: replayed 1 inputs, then 20 mutations (seed 7) in 2.000s; slowest input 0.100s\n", ""),
        )
        done = self.drive("run", "1s", "7", "300", "700", *seeds)
        self.assertEqual(
            (done.returncode, done.stdout, done.stderr),
            (0, "stand-in: replayed 1 inputs, then 2 mutations (seed 7) in 1.400s; slowest input 0.700s\n", ""),
        )

    def test_the_timeout_and_the_watchdogs_limit_are_exact(self):
        """With `--timeout 1` and a grace of 300 ms: an input of exactly the timeout is not past it; a millisecond more
        is a finding the runner reports; so is one a millisecond short of the limit, timeout plus grace from the
        input's start; and one that reaches the limit is ended by the watchdog."""
        cases = [
            ("1000", 0, ""),
            ("1001", 1, "took 1.001s, past the timeout of 1s."),
            ("1299", 1, "took 1.299s, past the timeout of 1s."),
            ("1300", 1, "is still running 1.300s after it began, past the timeout of 1s:"),
        ]
        for index, (spelt, status, message) in enumerate(cases):
            seed = self.write(os.path.join(f"case-{index}", "seed"), spelt)
            done = self.drive("run", "0", "7", "300", "0", "--timeout", "1", seed)
            self.assertEqual(done.returncode, status, (spelt, done.stderr))
            if message:
                self.assertTrue(done.stderr.startswith(f"stand-in: corpus seed 0 ({seed}) {message}"), done.stderr)
            else:
                self.assertEqual(done.stderr, "", spelt)

    def test_a_seed_slower_than_the_timeout_is_a_finding_written_out_with_a_bounded_replay(self):
        seeds = self.corpus(0, 1200)
        prefix = self.path("artifacts", "stand-in-")
        os.makedirs(self.path("artifacts"))
        done = self.drive("run", "30s", "7", "5000", "0", "--timeout", "1", "--artifact-prefix", prefix, *seeds)
        self.assertEqual(done.returncode, 1)
        artifact = prefix + "timeout-seed-1"
        self.assertEqual(
            done.stderr,
            f"stand-in: corpus seed 1 ({seeds[1]}) took 1.200s, past the timeout of 1s ({artifact}). Replay it, "
            f"bounded by the same timeout: WatchwordFuzz mutate stand-in 0 7 --timeout 1 {artifact}\n",
        )
        with open(artifact, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "1200")
        self.assertNotIn("mutations", done.stdout)

    def test_a_seed_that_does_not_return_is_ended_named_and_replayed_alone(self):
        seeds = self.corpus(0, 60000)
        prefix = self.path("stand-in-")
        done = self.drive("run", "30s", "7", "300", "0", "--timeout", "1", "--artifact-prefix", prefix, *seeds)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(
            done.stderr,
            self.hang(
                f"corpus seed 1 ({seeds[1]})", "1.300s", f"WatchwordFuzz mutate stand-in 0 7 --timeout 1 {seeds[1]}"
            ),
        )
        self.assertFalse([name for name in os.listdir(self.scratch) if name.startswith("stand-in-")])

    def test_a_mutation_that_does_not_return_is_ended_named_and_replayed_by_count(self):
        """With a time budget: the third mutation hangs, and the replay's count runs the two before it, then it."""
        seeds = self.corpus(0, 5)
        done = self.drive("run", "30s", "7", "300", "0,0,60000", "--timeout", "1", *seeds)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(
            done.stderr,
            self.hang(
                "mutation 2 (random seed 7)",
                "1.300s",
                f"WatchwordFuzz mutate stand-in 3 7 --timeout 1 {seeds[0]} {seeds[1]}",
            ),
        )

    def test_a_replay_by_count_is_bounded_too(self):
        """The command a hang prints is itself watched: with a timeout, a count budget ends a hang as a time budget
        does."""
        seeds = self.corpus(0)
        done = self.drive("run", "1000000000", "7", "300", "0,60000", "--timeout", "1", *seeds)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(
            done.stderr,
            self.hang(
                "mutation 1 (random seed 7)", "1.300s", f"WatchwordFuzz mutate stand-in 2 7 --timeout 1 {seeds[0]}"
            ),
        )

    def test_the_tools_own_clock_ends_an_input_that_never_returns(self):
        """The one test here that waits in real time, an exception recorded in CLAUDE.md (Tests) and
        docs/04-test-plan.md §2: the others pass the fake clock, and this one checks what they replace, that `mutate`'s
        default clock (monotonic time and a real thread sleep) drives the watchdog. The input truly never returns, and
        the watchdog ends it a second after it began: `--timeout 1` is the least the tool accepts, and the grace is
        zero. Nothing here measures the run: under any load it passes once the watchdog has fired, and `HANG_GUARD`
        fails it if the watchdog never does."""
        seeds = self.corpus("hang")
        done = self.drive("real", "30s", "7", "0", "0", "--timeout", "1", *seeds)
        self.assertEqual(
            (done.returncode, done.stdout, done.stderr),
            (
                1,
                "",
                self.hang(
                    f"corpus seed 0 ({seeds[0]})", "1.000s", f"WatchwordFuzz mutate stand-in 0 7 --timeout 1 {seeds[0]}"
                ),
            ),
        )


class FuzzTaskFallbackTests(support.ScriptTestCase):
    """`mise-tasks/fuzz` on a toolchain with no libFuzzer runtime, against a stand-in `swift`, `swiftc` and harness.
    The nightly's timeouts came from this call: it once passed a count of mutations derived from the budget, which an
    expensive target spent far past its share. A test of `mutate` alone cannot see the task go back to that, so this
    one pins the call itself: a time budget of the target's share, the per-input timeout and the artifact prefix. And
    it pins how the task reports a target that failed: by what its exit status means in the mode that ran it, naming
    the files the run wrote to `artifacts/`, or saying it wrote none, never a finding's "inputs in artifacts/" for a
    target that wrote nothing.

    The stand-in harness ends each target as `STUB_RESULTS` says (`<target>=<status>[:<artifact>]`, space-separated;
    0 for a target it does not name), writing `artifacts/<target>-<artifact>` first when one is named (an empty file
    for `<status>::<artifact>`), in either mode: `mutate` for the fallback, and the libFuzzer build's command line
    (target from `WATCHWORD_FUZZ_TARGET`)."""

    TARGETS = ["csv", "amplify"]

    HARNESS = (
        "#!/bin/sh\n"
        'case "$1" in\n'
        "list) printf '%s\\n' $STUB_TARGETS; exit 0 ;;\n"
        'mutate) echo "$*" >> "$STUB_LOG"; name=$2 ;;\n'
        '*) [ -n "${WATCHWORD_FUZZ_TARGET:-}" ] || exit 2; echo "libfuzzer $WATCHWORD_FUZZ_TARGET $*" >> "$STUB_LOG"\n'
        "   name=$WATCHWORD_FUZZ_TARGET ;;\n"
        "esac\n"
        "result=0\n"
        "for rule in ${STUB_RESULTS:-}; do\n"
        '  case "$rule" in "$name="*) result=${rule#*=} ;; esac\n'
        "done\n"
        'case "$result" in\n'
        '*::*) : > "artifacts/$name-${result#*::}"; result=${result%%:*} ;;\n'
        '*:*) echo input > "artifacts/$name-${result#*:}"; result=${result%%:*} ;;\n'
        "esac\n"
        'exit "$result"\n'
    )

    def fuzz(self, targets=None, libfuzzer=False, **environment):
        os.makedirs(self.path("Fuzz"))
        products = self.path("products")
        os.makedirs(products)
        self.install(
            "swift",
            f"#!/bin/sh\nfor word in \"$@\"; do [ \"$word\" = --show-bin-path ] && echo '{products}'; done\nexit 0\n",
        )
        if libfuzzer:
            self.install("swiftc", "#!/bin/sh\nexit 0\n")
        else:
            self.install("swiftc", "#!/bin/sh\necho 'error: no such module: libFuzzer runtime' >&2\nexit 1\n")
        harness = os.path.join(products, "WatchwordFuzz")
        with open(harness, "w", encoding="utf-8") as handle:
            handle.write(self.HARNESS)
        os.chmod(harness, 0o755)
        defaults = {
            "usage_max_total_time": "10",
            "usage_seed": "7",
            "usage_corpus": "corpus",
            "usage_max_len": "65536",
            "STUB_LOG": self.path("mutate.log"),
            "STUB_TARGETS": " ".join(targets or self.TARGETS),
        }
        return self.run_process(["bash", FUZZ], **{**defaults, **environment})

    def calls(self, targets=None, share=5):
        return [
            f"mutate {name} {share}s 7 --timeout 30 --artifact-prefix artifacts/{name}- Fuzz/Corpus/{name}"
            for name in targets or self.TARGETS
        ]

    def errors(self, done):
        return [line for line in done.stdout.splitlines() if line.startswith("::error::")]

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
        self.assertEqual(self.errors(done), [])

    def test_a_target_with_a_finding_fails_the_run_after_the_others_have_run(self):
        done = self.fuzz(STUB_RESULTS="csv=1:timeout-seed-1")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.read("mutate.log").splitlines(), self.calls())
        self.assertEqual(
            self.errors(done), ["::error::Fuzz targets with findings: csv (artifacts/csv-timeout-seed-1)"]
        )

    def test_each_failed_fallback_target_is_reported_by_what_its_exit_status_means(self):
        """`WatchwordFuzz mutate` exits 1 on a finding, which writes the input out when it ran past the timeout and
        writes nothing when the watchdog ended it; 2 when it refused to run (a path that names no input), which writes
        nothing; and is killed by the signal of a trap, with no crash handler to write anything. Each is reported as
        what it is, with the files written or "nothing written", and a trap with the replay by time that
        `mise-tasks/fuzz`'s header describes (ten times the share, the same seed). The fallback writes only an input
        that ran, so an empty file is the empty input and is named as it is, without libFuzzer's note."""
        targets = ["csv", "amplify", "zip", "envelope", "host", "otpauth"]
        results = "csv=1:timeout-mutation-4 amplify=1 zip=2 envelope=132 host=3 otpauth=1::timeout-seed-0"
        done = self.fuzz(targets, STUB_RESULTS=results, usage_max_total_time="12")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertEqual(self.read("mutate.log").splitlines(), self.calls(targets, share=2))
        self.assertEqual(
            self.errors(done),
            [
                "::error::Fuzz targets with findings: csv (artifacts/csv-timeout-mutation-4), amplify (nothing "
                "written; the log names the input and its replay command), otpauth (artifacts/otpauth-timeout-seed-0)",
                "::error::Fuzz targets refused before any input ran: zip (exit status 2, nothing written; the log "
                "names the path or argument refused)",
                "::error::Fuzz targets that crashed: envelope (signal 4, SIGILL, nothing written; replay it by time: "
                "WatchwordFuzz mutate envelope 20s 7 --timeout 30 Fuzz/Corpus/envelope)",
                "::error::Fuzz targets that failed: host (exit status 3, nothing written)",
            ],
        )
        self.assertNotIn("No findings", done.stdout)

    def test_each_failed_libfuzzer_target_is_reported_by_what_its_exit_status_means(self):
        """libFuzzer exits 77 on a crash, 70 on a timeout and 71 out of memory, each after writing its current-input
        buffer, which is empty when no input was running: an out-of-memory exit noticed between inputs by the
        once-a-second RSS check writes `oom-da39a3ee…`, which names no input, so its line says the file is empty.
        It exits 72 on SIGINT or SIGTERM (not a finding), 1 on an error of its own, and dies by a signal, writing
        nothing, when it has no handler (SIGKILL) or its handler cannot run (a stack overflow's SIGSEGV, with no
        alternate signal stack). compiler-rt at llvm-project eec153d7: FuzzerLoop.cpp:160, 176-189, 270-277, 313-325;
        FuzzerUtilPosix.cpp:83-86. It prints no replay command, so a finding with no file points at its output."""
        empty = "oom-da39a3ee5e6b4b0d3255bfef95601890afd80709"
        targets = ["csv", "amplify", "zip", "1pux", "otpauth", "envelope", "cxf", "host", "archive"]
        results = (
            f"csv=77:crash-0a1b amplify=70:timeout-2c3d zip=71::{empty} 1pux=71:oom-4e5f otpauth=77 envelope=1 "
            "cxf=139 host=137 archive=72"
        )
        done = self.fuzz(targets, libfuzzer=True, STUB_RESULTS=results, usage_max_total_time="18")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        log = self.read("mutate.log").splitlines()
        self.assertEqual([line.split(" ")[:2] for line in log], [["libfuzzer", name] for name in targets])
        self.assertIn("-max_total_time=2 -artifact_prefix=artifacts/csv- ", log[0])
        self.assertEqual(
            self.errors(done),
            [
                "::error::Fuzz targets with findings: csv (artifacts/csv-crash-0a1b), amplify "
                f"(artifacts/amplify-timeout-2c3d), zip (artifacts/zip-{empty} [empty: the empty input, or no input "
                "was running]), 1pux (artifacts/1pux-oom-4e5f), otpauth (nothing written; libFuzzer printed what it "
                "found in the log)",
                "::error::Fuzz targets that crashed: cxf (signal 11, SIGSEGV, nothing written), host (signal 9, "
                "SIGKILL, nothing written)",
                "::error::Fuzz targets that failed: envelope (exit status 1, nothing written), archive (exit status "
                "72, interrupted by SIGINT or SIGTERM, nothing written)",
            ],
        )

    def test_an_artifact_left_by_an_earlier_run_is_not_reported_as_this_runs(self):
        """Only what a target's run wrote is named: a local run can find `artifacts/` holding an earlier run's files.
        One that the run writes again is its own, even under the same name."""
        os.makedirs(self.path("artifacts"))
        self.write(os.path.join("artifacts", "csv-timeout-seed-0"), "old")
        self.write(os.path.join("artifacts", "amplify-timeout-seed-1"), "old")
        old = time.time() - 60
        for name in ("csv-timeout-seed-0", "amplify-timeout-seed-1"):
            os.utime(self.path("artifacts", name), (old, old))
        done = self.fuzz(STUB_RESULTS="csv=1 amplify=1:timeout-seed-1")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(
            self.errors(done),
            [
                "::error::Fuzz targets with findings: csv (nothing written; the log names the input and its replay "
                "command), amplify (artifacts/amplify-timeout-seed-1)"
            ],
        )

    def test_the_fallback_is_refused_when_libfuzzer_is_required(self):
        done = self.fuzz(usage_require="true")
        self.assertEqual(done.returncode, 1)
        self.assertIn("::error::This toolchain has no libFuzzer runtime", done.stdout)
        self.assertFalse(os.path.exists(self.path("mutate.log")))


class FuzzGateSummaryTests(support.ScriptTestCase):
    """`ci:gate fuzz`, as mac-run.yml runs it, against a stand-in `mise` that prints a failed fallback run's lines.
    Whoever reads a Mac run may see only the log's tail, so the summary must carry the lines that name the inputs (and
    a corpus path that names none, and a trap's own message) as well as the `::error::` lines that sort the targets
    into findings, refusals and crashes. The inputs' wording is the one FuzzFallbackTests pins, the targets' the one
    FuzzTaskFallbackTests pins."""

    FINDINGS = [
        "amplify: corpus seed 3 (Fuzz/Corpus/amplify/cxf-items) took 31.200s, past the timeout of 30s "
        "(artifacts/amplify-timeout-seed-3). Replay it, bounded by the same timeout: WatchwordFuzz mutate amplify 0 1 "
        "--timeout 30 artifacts/amplify-timeout-seed-3",
        "csv: mutation 4021 (random seed 1) is still running 40.000s after it began, past the timeout of 30s: an input "
        "that does not return is a finding. Replay it, bounded by the same timeout: WatchwordFuzz mutate csv 4022 1 "
        "--timeout 30 Fuzz/Corpus/csv",
        "Fuzz/Corpus/zip: no files directly inside it",
        "Fatal error: Index out of range",
    ]

    # What mise-tasks/fuzz ends such a run with (FuzzTaskFallbackTests pins the wording).
    ERRORS = [
        "::error::Fuzz targets with findings: amplify (artifacts/amplify-timeout-seed-3), csv (nothing written; the "
        "log names the input and its replay command)",
        "::error::Fuzz targets refused before any input ran: zip (exit status 2, nothing written; the log names the "
        "path or argument refused)",
        "::error::Fuzz targets that crashed: envelope (signal 4, SIGILL, nothing written; replay it by time: "
        "WatchwordFuzz mutate envelope 1120s 1 --timeout 30 Fuzz/Corpus/envelope)",
    ]

    def gate(self, xcode):
        lines = ["===== replay and mutate amplify (112s, seed 1) ====="] + self.FINDINGS + self.ERRORS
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
        self.assertEqual(summary, self.FINDINGS + self.ERRORS)

    def test_the_fuzz_gate_is_refused_on_xcode_16_4(self):
        done = self.gate("16.4")
        self.assertEqual(done.returncode, 2)
        self.assertIn("security-nightly.yml runs fuzz on Xcode 27.0 (xcode-27) only", done.stdout)
        self.assertFalse(os.path.exists(self.path("mise.log")))


if __name__ == "__main__":
    unittest.main()
