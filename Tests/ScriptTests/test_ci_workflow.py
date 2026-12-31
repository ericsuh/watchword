"""What holds between the jobs of ci.yml: which of them run where, and that nothing falls between the two platforms.

`Required checks` itself is test_required_checks.py's, and the decision to leave the Mac jobs out test_plan_job.py's."""

import os
import re
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_required_checks as gate  # noqa: E402

SUITES = os.path.join(support.ROOT, "mise-tasks", "test", "adversarial-suites.txt")
SCRIPTS_TASK = os.path.join(support.ROOT, "mise-tasks", "test", "scripts")
CHECKOUT = "actions/checkout"
UPLOAD = "actions/upload-artifact"


def after(*steps):
    """The condition of a check that needs those steps and nothing else, so that one red check does not hide another."""
    return "${{ !cancelled() && " + " && ".join(f"steps.{step}.outcome == 'success'" for step in steps) + " }}"


BUILT = after("swift", "dependencies")
READY = after("setup")
AUDITED = after("dependencies")

# What each job that runs the repository's code does, in order: (the command, or the action; its `if:`). A check that
# leaves CI, moves behind a condition or becomes another command is a change to this table, in the same pull request.
STEPS = {
    "linux": [
        (CHECKOUT, None),
        (".github/scripts/install-mise.sh", None),
        ("mise install swift", None),
        ("mise install conda:libsqlite", None),
        ("mise run ci:swift-version", None),
        ("mise run audit:dependencies", None),
        ("mise run audit:portable-core", BUILT),
        ("mise run build -v", BUILT),
        ("mise run test --log test-output.log", BUILT),
        ("mise run test:adversarial", BUILT),
        ("mise run build:strict --verbose", BUILT),
        ("mise run test:scripts --only-compiler", after("swift")),
        (UPLOAD, "always()"),
    ],
    "scripts": [
        (CHECKOUT, None),
        (".github/scripts/install-mise.sh", None),
        ("mise run test:scripts --without-compiler", READY),
        ("mise run audit:actions", READY),
        ("mise run audit:mise-pins", READY),
        ("mise run audit:mise-lock", READY),
        ("mise run audit:unsafe", READY),
        ("mise run audit:known-flakes", READY),
    ],
    "package-tests": [
        (CHECKOUT, None),
        (".github/scripts/select-xcode.sh 27.0", None),
        (".github/scripts/install-mise.sh", None),
        ("mise run ci:swift-version", None),
        ("mise run audit:dependencies", READY),
        ("mise run lint", READY),
        ("mise run build -v", AUDITED),
        ("mise run test --coverage --log test-output.log", AUDITED),
        ("mise run build:strict --verbose", AUDITED),
        ("mise run audit:unsafe", READY),
        (UPLOAD, "always()"),
    ],
    "app-tests": [
        (CHECKOUT, None),
        (".github/scripts/select-xcode.sh 27.0", None),
        (".github/scripts/install-mise.sh", None),
        ("mise install xcodegen", None),
        ('mise run app:test "$PLATFORM" --results TestResults ${ONLY:+"--only-testing=$ONLY"} '
         '${SKIP:+"--skip-testing=$SKIP"}', None),
        ("mise run app:diagnose TestResults", "failure() || cancelled()"),
        ("mise run app:test ios --only-testing WatchwordUITests/AutoFillSettingsTests", "matrix.autofill"),
        ('mise run app:release "$PLATFORM"',
         "${{ !cancelled() && matrix.release && steps.setup.outcome == 'success' }}"),
        (UPLOAD, "always()"),
    ],
}
# Minutes. A job cut short is red, so too little time fails closed, but at every run, for everybody.
LEAST_TIMEOUT = {"plan": 5, "linux": 90, "scripts": 20, "package-tests": 35, "required": 5}
LEAST_LEG_TIMEOUT = {"macos": 70, "ios-tour": 75, "ios-interchange": 65, "ios-sharing": 55, "ios-rest": 60}


class CIWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.jobs = gate.workflow()["jobs"]

    def runs(self, job):
        return [step["run"] for step in self.jobs[job]["steps"] if "run" in step]

    def test_what_each_job_runs_and_when(self):
        """`Required checks` sees that a job succeeded, not what it did: a step replaced by `echo`, or put behind a
        condition that is never true, leaves it green."""
        self.assertEqual(sorted(self.jobs), sorted([*STEPS, "plan", "required"]))
        for job, expected in STEPS.items():
            with self.subTest(job=job):
                self.assertEqual([(step["run"] if "run" in step else step["uses"].split("@")[0], step.get("if"))
                                  for step in self.jobs[job]["steps"]], expected)

    def test_when_each_job_runs(self):
        """The Mac jobs where the plan says so (test_required_checks.py has the rule), and the others always."""
        conditions = {key: job.get("if") for key, job in self.jobs.items()}
        needed = "needs.plan.outputs.mac == 'full'"
        self.assertEqual(conditions, {"plan": None, "linux": None, "scripts": None, "package-tests": needed,
                                      "app-tests": needed, "required": "always()"})
        self.assertEqual({key: job.get("needs") for key, job in self.jobs.items() if key != "required"},
                         {"plan": None, "linux": None, "scripts": None, "package-tests": "plan", "app-tests": "plan"})

    def test_no_job_has_less_time_than_it_needs(self):
        for key, least in LEAST_TIMEOUT.items():
            with self.subTest(job=key):
                self.assertGreaterEqual(int(self.jobs[key]["timeout-minutes"]), least)
        legs = self.jobs["app-tests"]["strategy"]["matrix"]["include"]
        self.assertEqual(self.jobs["app-tests"]["timeout-minutes"], "${{ matrix.timeout }}")
        self.assertEqual([leg["leg"] for leg in legs], list(LEAST_LEG_TIMEOUT))
        for leg in legs:
            with self.subTest(leg=leg["leg"]):
                self.assertGreaterEqual(int(leg["timeout"]), LEAST_LEG_TIMEOUT[leg["leg"]])
        self.assertEqual(sorted([*LEAST_TIMEOUT, "app-tests"]), sorted(self.jobs))

    def test_the_environment_of_a_check_is_install_mise_s_alone(self):
        """A step's or a job's `env:` comes after what install-mise.sh writes to $GITHUB_ENV, so `MISE_LOCKED: "0"` on
        one step installs a tool unchecked. The two steps that need values of the matrix have those and nothing else."""
        document = gate.workflow()
        self.assertNotIn("env", document)
        self.assertEqual(document["defaults"], {"run": {"shell": "bash"}})
        keys = {"name", "id", "if", "uses", "with", "env", "run", "continue-on-error"}
        environments = {}
        for key in STEPS:
            self.assertFalse({"env", "defaults", "container", "services", "continue-on-error"} & set(self.jobs[key]), key)
            for step in self.jobs[key]["steps"]:
                self.assertLessEqual(set(step), keys, step.get("name"))
                if "env" in step:
                    environments[key, step["run"].split()[2]] = step["env"]
        platform = {"PLATFORM": "${{ matrix.platform }}"}
        lists = {"ONLY": "${{ matrix.only }}", "SKIP": "${{ matrix.skip }}"}
        self.assertEqual(environments, {("app-tests", "app:test"): {**platform, **lists},
                                        ("app-tests", "app:release"): platform})

    def test_nothing_else_changes_how_mise_installs(self):
        """No workflow names a variable of mise's, no task sets one, and mise.toml, the only configuration of mise's in
        the tree, holds tools, tasks and the two settings below: no other, and no `[env]`."""
        files = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=support.ROOT,
                               capture_output=True, text=True, check=True).stdout.splitlines()
        workflows = [name for name in files if name.startswith(".github/workflows/")]
        tasks = [name for name in files if name.startswith("mise-tasks/")]
        self.assertGreater(min(len(workflows), len(tasks)), 3)
        for name in workflows + tasks:
            with self.subTest(name=name), open(os.path.join(support.ROOT, name), encoding="utf-8") as handle:
                found = r"MISE_[A-Z_]+" if name in workflows else r"MISE_[A-Z_]+="
                self.assertEqual([line for line in handle.read().splitlines()
                                  if re.search(found, line) and not line.lstrip().startswith("#")], [])
        configurations = [name for name in files if re.search(r"(^|/)\.?(mise|rtx)(\.[^/]*)?\.toml$", name)
                          or re.search(r"(^|/)(\.?mise|\.config)/|(^|/)\.tool-versions$|(^|/)\.miserc", name)]
        self.assertEqual(configurations, ["mise.toml"])
        with open(os.path.join(support.ROOT, "mise.toml"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertEqual(set(re.findall(r"^\s*\[+([A-Za-z_-]+)", text, re.M)), {"settings", "tools", "tasks"})
        # Every install checks mise.lock and none writes it; `mise run` installs nothing. For everyone, not CI alone.
        settings = [line for line in re.search(r"^\[settings\]\n(.*?)(?=^\[)", text, re.M | re.S).group(1).splitlines()
                    if line and not line.startswith("#")]
        self.assertEqual(settings, ["locked = true", "task.run_auto_install = false"])

    def test_no_checkout_leaves_the_token_behind(self):
        """In every workflow: `actions/checkout` otherwise writes the job's token to .git/config, where whatever the job
        runs next can read it."""
        directory = os.path.join(support.ROOT, ".github", "workflows")
        checkouts = {}
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            steps = [step for job in gate.workflow(path)["jobs"].values() for step in job.get("steps", [])]
            found = [step for step in steps if "checkout" in step.get("uses", "").lower()]
            for step in found:
                with self.subTest(workflow=name, step=step.get("name", step["uses"])):
                    self.assertEqual(step.get("with", {}).get("persist-credentials"), "false")
            checkouts[name] = len(found)
        self.assertEqual(checkouts, {"ci.yml": 4, "claude-pr.yml": 1, "mac-run.yml": 1, "release.yml": 4,
                                     "screenshots.yml": 1, "security-nightly.yml": 5})

    def test_every_script_test_module_runs_in_one_job(self):
        """test:scripts takes a flag for each half. With a flag in no job a module would run nowhere, and with one in two
        jobs `scripts` could skip the module that needs a compiler and say it passed."""
        for flag, job in (("--without-compiler", "scripts"), ("--only-compiler", "linux")):
            with self.subTest(flag=flag):
                self.assertEqual([key for key in self.jobs for run in self.runs(key) if flag in run], [job])
                self.assertIn(f"mise run test:scripts {flag}", self.runs(job))
        self.assertEqual(sum("test:scripts" in run for key in self.jobs for run in self.runs(key)), 2)

    def test_which_jobs_need_a_mac(self):
        """A new job that lands on a Mac runner is a decision: these two, the plan can leave out."""
        mac = [key for key, job in self.jobs.items() if job["runs-on"] == "xcode-27"]
        self.assertEqual(mac, ["package-tests", "app-tests"])
        self.assertEqual([key for key, job in self.jobs.items() if job["runs-on"].startswith("ubuntu-")],
                         ["plan", "linux", "scripts", "required"])

    def test_the_security_suite_runs_on_both_platforms(self):
        """On Linux as a step of its own; on macOS in `mise run test`, unfiltered, which checks the same: every suite in
        the list present and no test skipped (test_package_retries.py). Some suites only an Apple platform builds, so
        without the Mac step those would run nowhere."""
        self.assertIn("mise run test:adversarial", self.runs("linux"))
        self.assertIn("mise run test --log test-output.log", self.runs("linux"))
        self.assertIn("mise run test --coverage --log test-output.log", self.runs("package-tests"))
        with open(SUITES, encoding="utf-8") as handle:
            suites = handle.read()
        self.assertIn("\ndarwin: ", suites)
        self.assertIn("\nlinux: ", suites, "and a Mac builds none of these")

    def test_the_linux_job_builds_with_the_pinned_swift(self):
        runs = self.runs("linux")
        self.assertEqual(runs[:4], [".github/scripts/install-mise.sh", "mise install swift", "mise install conda:libsqlite",
                                    "mise run ci:swift-version"])
        self.assertIn("mise run ci:swift-version", self.runs("package-tests"))
        # No other job installs it, or the script tests would find a compiler that `--without-compiler` says is not there.
        self.assertEqual([key for key in self.jobs if "mise install swift" in self.runs(key)], ["linux"])

    def test_the_nightly_fuzzes_with_coverage_on_linux(self):
        """Xcode's toolchain may have no libFuzzer runtime, and the task then falls back; swift.org's has one, so there
        `--require` makes its absence a failure. Everything the build needs is mise's."""
        jobs = gate.workflow(os.path.join(support.ROOT, ".github", "workflows", "security-nightly.yml"))["jobs"]
        self.assertEqual({key: job["runs-on"] for key, job in jobs.items() if "fuzz" in key},
                         {"fuzz": "xcode-27", "fuzz-linux": "ubuntu-24.04"})
        self.assertEqual([step["run"] for step in jobs["fuzz-linux"]["steps"] if "run" in step],
                         [".github/scripts/install-mise.sh", "mise install swift", "mise install conda:libsqlite",
                          "mise run ci:swift-version", "mise run fuzz --require --max-total-time 1800"])
        self.assertNotIn("--require", " ".join(step.get("run", "") for step in jobs["fuzz"]["steps"]))

    def test_the_nightly_runs_both_halves_of_the_long_run_with_one_seed(self):
        """The half over cryptography and SQLite on the platform whose they are; the other needs no Mac."""
        jobs = gate.workflow(os.path.join(support.ROOT, ".github", "workflows", "security-nightly.yml"))["jobs"]
        steps = {key: step for key, job in jobs.items() for step in job["steps"] if "test:long" in step.get("run", "")}
        self.assertEqual({key: (jobs[key]["runs-on"], step["run"]) for key, step in steps.items()}, {
            "long-adversarial": ("xcode-27", 'mise run test:long --without-sync --seed "$SEED"'),
            "long-sync": ("ubuntu-24.04", 'mise run test:long --only-sync --seed "$SEED"')})
        for key, limit in (("long-adversarial", "60"), ("long-sync", "90")):
            self.assertEqual(jobs[key]["timeout-minutes"], limit)
            self.assertEqual(steps[key]["env"], {"SEED": "${{ github.run_id }}"})
            self.assertNotIn("if", steps[key])
            for part in [jobs[key], *jobs[key]["steps"]]:
                self.assertNotIn("continue-on-error", part)
        self.assertEqual([step["run"] for step in jobs["long-sync"]["steps"] if "run" in step][:4],
                         [".github/scripts/install-mise.sh", "mise install swift", "mise install conda:libsqlite",
                          "mise run ci:swift-version"])

    def test_nothing_is_built_before_the_dependencies_are_audited(self):
        for job in ("linux", "package-tests"):
            steps = [step for step in self.jobs[job]["steps"] if "run" in step]
            audit = next(index for index, step in enumerate(steps) if step["run"] == "mise run audit:dependencies")
            self.assertEqual(steps[audit]["id"], "dependencies")
            for index, step in enumerate(steps):
                if re.match(r"mise run (build|test|test:adversarial|build:strict)( |$)", step["run"]):
                    with self.subTest(job=job, step=step["run"]):
                        self.assertGreater(index, audit)
                        self.assertIn("steps.dependencies.outcome == 'success'", step["if"])

    def test_a_step_that_runs_whatever_came_before_still_fails_its_job(self):
        """`!cancelled()` only decides whether a step runs. What would hide a failure is `continue-on-error`, which one
        step has: the AutoFill attempt, informational by design."""
        lenient = [step["name"] for job in self.jobs.values() for step in job["steps"] if "continue-on-error" in step]
        self.assertEqual(lenient, ["AutoFill extension UI test (best effort)"])
        for key, job in self.jobs.items():
            for step in job["steps"]:
                condition = str(step.get("if", ""))
                if key != "required" and "outcome" in condition:
                    with self.subTest(job=key, step=step.get("name")):
                        self.assertTrue(condition.startswith("${{ !cancelled() && "), condition)
                        for name in re.findall(r"steps\.([a-z]+)\.outcome", condition):
                            self.assertIn(name, [other.get("id") for other in job["steps"]])

    def test_no_script_holds_an_expression(self):
        """GitHub fills in `${{ }}` before bash sees the script, so a value there is code; values go through `env:`."""
        for key, job in self.jobs.items():
            for step in job["steps"]:
                with self.subTest(job=key, step=step.get("name")):
                    self.assertNotIn("${{", step.get("run", ""))


class ScriptTestsTaskTests(support.ScriptTestCase):
    """mise-tasks/test/scripts: which modules each of its flags runs, asked of the task itself."""

    def setUp(self):
        super().setUp()
        self.modules = sorted(name[:-3] for name in os.listdir(os.path.join(support.ROOT, "Tests", "ScriptTests"))
                              if re.fullmatch(r"test_.*\.py", name))
        for module in self.modules:
            self.write(f"Tests/ScriptTests/{module}.py", "")
        # Only what the task needs, so that `swiftc` is there when a test says so and not where the machine has one.
        for tool in ("bash", "basename", "env"):
            os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        self.install("jq", "#!/bin/sh\nexit 0\n")
        self.install("python3", '#!/bin/sh\nprintf "%s\\n" "$@" > ran\n')

    def task(self, *flags):
        """(exit status, output, the modules it had python3 run, or None if it ran nothing)."""
        with open(SCRIPTS_TASK, encoding="utf-8") as handle:
            declared = re.findall(r'^#USAGE flag "(?:-v )?(--[a-z-]+)"', handle.read(), re.M)
        for flag in flags:
            self.assertIn(flag, declared)
        if os.path.exists(self.path("ran")):
            os.remove(self.path("ran"))
        result = self.run_process([shutil.which("bash"), SCRIPTS_TASK], PATH=self.bin,
                                  **{"usage_" + flag[2:].replace("-", "_"): "true" for flag in flags})
        ran = self.read("ran").split() if os.path.exists(self.path("ran")) else None
        if ran is not None:
            self.assertEqual(ran[:2], ["-m", "unittest"])
            ran = [name for name in ran[2:] if name != "--verbose"]
        return result.returncode, result.stdout + result.stderr, ran

    def test_the_two_jobs_flags_divide_the_modules_between_them(self):
        """A module in neither half would run in no job, and nothing would say so."""
        self.install("swiftc", "#!/bin/sh\nexit 0\n")
        halves = []
        for job in ("scripts", "linux"):
            command, = [step["run"] for step in gate.workflow()["jobs"][job]["steps"] if "test:scripts" in step.get("run", "")]
            status, output, ran = self.task(*command.split()[3:])
            self.assertEqual(status, 0, output)
            halves.append(ran)
        self.assertEqual(sorted(halves[0] + halves[1]), self.modules)
        self.assertEqual(halves[1], ["test_fuzz_fallback"])
        status, output, ran = self.task()
        self.assertEqual((status, sorted(ran)), (0, self.modules), output)

    def test_flags_that_leave_nothing_to_run_are_refused(self):
        self.install("swiftc", "#!/bin/sh\nexit 0\n")
        status, output, ran = self.task("--without-compiler", "--only-compiler")
        self.assertEqual((status, ran), (2, None), output)
        self.assertIn("leave nothing to run", output)

    def test_the_compiler_s_half_needs_a_compiler(self):
        """The module skips its tests where there is none, so the task must fail first. The other half needs none."""
        status, output, ran = self.task("--only-compiler")
        self.assertEqual((status, ran), (1, None), output)
        self.assertIn("needs swiftc", output)
        self.assertEqual(self.task("--without-compiler")[0], 0)

    def test_a_renamed_compiler_module_is_noticed(self):
        os.remove(self.path("Tests/ScriptTests/test_fuzz_fallback.py"))
        self.assertEqual(self.task("--without-compiler")[::2], (1, None))


# What a pull request may change alone and leave the Mac jobs out (ci.yml's `plan`, documents_only).
DOCUMENT = re.compile(r"(^|[^a-z0-9_-])docs([^a-z0-9_-]|$)|README\.md|CLAUDE\.md", re.I)


def named_in_yaml(source):
    """The lines that name a document outside a comment: in YAML a plain value is a string too."""
    return [line for line in source.splitlines() if DOCUMENT.search(re.split(r"(?:^|\s)#", line)[0])]


def named_in_swift(source):
    """The lines whose string literals name a document. A comment starts at a `//` outside a literal; a multi-line
    literal's lines are literal from its first `\"\"\"` to its last."""
    found, multiline = [], False
    for line in source.splitlines():
        literal, quoted, position = [], multiline, 0
        while position < len(line):
            if line.startswith('"""', position):
                quoted = multiline = not multiline
                position += 3
            elif line[position] == '"' and not multiline:
                quoted, position = not quoted, position + 1
                literal.append(" ")
            elif quoted and line[position] == "\\":
                literal.append(line[position : position + 2])
                position += 2
            elif not quoted and line.startswith("//", position):
                break
            else:
                literal.append(line[position] if quoted else " ")
                position += 1
        if DOCUMENT.search("".join(literal)):
            found.append(line)
    return found


# The one string that holds the word and names no document: a line of words that many hosts hold (`docs.example.com`).
# The check stands for "nothing the Mac jobs build or run opens a document", and a word in that list opens none. A file
# and a whole line (its indentation aside), allowed once, so that every other line of that file is still refused.
WORD_LINES = (
    ("Sources/WatchwordMatching/PhishingDetector.swift",
     "developer developers digital direct docs download downloads email event events file files forum forums gateway"),
)


def documents_named(sources, allowed=WORD_LINES):
    """What is wrong in `sources`, (path, text) pairs: each line that names a document and is not allowed there, and
    each allowed line that is no longer in its file."""
    left, wrong = list(allowed), []
    for path, source in sources:
        for line in (named_in_yaml if path.endswith(".yml") else named_in_swift)(source):
            if (path, line.strip()) in left:
                left.remove((path, line.strip()))
            else:
                wrong.append(f"{path}: {line.strip()}")
    return wrong + [f"stale: {path}: {line}" for path, line in left]


class DocumentsAloneTests(unittest.TestCase):
    """A pull request that changes documents alone may leave the Mac jobs out, because nothing they build or run reads
    one. (The script tests read some, and run on every pull request, on Linux.)"""

    def test_no_swift_file_or_manifest_names_a_document_in_a_string(self):
        """A test that opens docs/ or README.md would pass on `main` and fail, on a Mac, after a change nobody ran it
        for. A citation in a message is spelt without the directory: `"10-sync-correctness.md §8"`."""
        files = [os.path.join(support.ROOT, name) for name in ("Package.swift", "Apps/project.yml", "Fuzz/Package.swift")]
        for top in ("Sources", "Tests", "Apps", "Fuzz"):
            for directory, below, names in os.walk(os.path.join(support.ROOT, top)):
                below[:] = [name for name in below if name != ".build"]
                files += [os.path.join(directory, name) for name in names if name.endswith(".swift")]
        self.assertGreater(len(files), 400)
        sources = []
        for name in files:
            with open(name, encoding="utf-8") as handle:
                sources.append((os.path.relpath(name, support.ROOT), handle.read()))
        self.assertEqual(documents_named(sources), [])

    def test_the_word_list_is_allowed_in_its_own_file_alone(self):
        (path, line), = WORD_LINES
        listed = f'let words = """\n    {line}\n    """\n'
        self.assertEqual(documents_named([(path, listed)]), [])
        stale = f"stale: {path}: {line}"
        for sources, wrong in (
            ([("Sources/Other.swift", listed)], [f"Sources/Other.swift: {line}", stale]),
            ([(path, listed), ("Tests/A.swift", listed)], [f"Tests/A.swift: {line}"]),
            ([(path, listed + 'open("docs/a.md")\n')], [f'{path}: open("docs/a.md")']),
            ([(path, listed + listed)], [f"{path}: {line}"]),
            ([(path, listed.replace(line, line + " hosting"))], [f"{path}: {line} hosting", stale]),
            ([(path, listed.replace("docs ", ""))], [stale]),
            ([(path, f"// {line}\n")], [stale]),
            ([], [stale]),
        ):
            with self.subTest(sources=sources):
                self.assertEqual(documents_named(sources), wrong)

    def test_what_counts_as_a_string_that_names_one(self):
        for line in ('let a = "docs/x.md"', 'let a = root + "/docs"', 'path("docs", "x.md")', 'let a = "README.md"',
                     'let a = "../CLAUDE.md" // why', 'f("http://x") + "docs/a.md"', 'let a = "\\"" + "docs/a.md"',
                     'let a = """\n  // docs/a.md\n  """', 'let a = "Docs/a.md"', 'let a = #"docs/a.md"#',
                     'exclude: ["readme.md"]'):
            with self.subTest(line=line):
                self.assertTrue(named_in_swift(line))
        for line in ("// docs/x.md §2", "let a = 1  // see docs/x.md", '/// "docs/x.md"', 'f("a") // docs/a.md',
                     'let a = "http://x"  // docs/a.md', 'let a = """\n  text\n  """  // docs/a.md', "docs(a)",
                     'let a = "10-sync-correctness.md §8"', 'let a = "docstring"'):
            with self.subTest(line=line):
                self.assertFalse(named_in_swift(line))
        for line, named in (("  KEY: x  # docs/a.md", False), ("# docs/a.md", False), ("  - path: ../docs", True),
                            ('  KEY: "docs/a.md"', True), ("  - README.md", True)):
            with self.subTest(line=line):
                self.assertEqual(bool(named_in_yaml(line)), named)


if __name__ == "__main__":
    unittest.main()
