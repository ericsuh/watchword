"""The smaller audit helpers: mise-tasks/test/adversarial-suites.sh, which `test` and `test:adversarial` source to
check that every adversarial area's suite ran, mise-tasks/audit/mise-pins and mise-lock, and mise-tasks/ci/swift-version.

The suite check was `grep -F <name>` anywhere in the log, so one area's name inside another's ("sync log" in "sync
log, item metadata"), in a test's display name, or on the line that says a suite was skipped all counted as that area
having run (docs/06-adversarial-review.md Z104)."""

import os
import re
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_required_checks  # noqa: E402

SUITES = os.path.join(support.ROOT, "mise-tasks", "test", "adversarial-suites.sh")
SUITE_LIST = os.path.join(support.ROOT, "mise-tasks", "test", "adversarial-suites.txt")
MISE_PINS = os.path.join(support.ROOT, "mise-tasks", "audit", "mise-pins")
MISE_LOCK = os.path.join(support.ROOT, "mise-tasks", "audit", "mise-lock")
SWIFT_VERSION = os.path.join(support.ROOT, "mise-tasks", "ci", "swift-version")


def areas():
    """[(area, the one system that can build it, or None)] as adversarial-suites.txt lists them."""
    listed = []
    with open(SUITE_LIST, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            if line and not line.startswith("#"):
                place, found, area = line.partition(": ")
                listed.append((area, {"darwin": "Darwin", "linux": "Linux"}[place]) if found else (line, None))
    return listed


def passed(area):
    return f'✔ Suite "Adversarial: {area}" passed after 0.123 seconds.'


class AdversarialSuitesTests(support.ScriptTestCase):
    def check(self, lines, system="Linux"):
        """Runs check_adversarial_suites on a log of these lines, on a machine whose `uname -s` says system."""
        self.install("uname", f"#!/bin/sh\necho {system}\n")
        log = self.write("test.log", "\n".join(lines) + "\n")
        return self.run_process(["bash", "-c", 'source "$1" && check_adversarial_suites "$2"', "check", SUITES, log])

    def full_log(self, without=(), system=None):
        """The log of a run of every suite that system can build; every suite in the list, with no system named."""
        lines = ['◇ Test run started.', '◇ Suite "Adversarial: sync log" started.']
        lines += [passed(area) for area, place in areas() if area not in without and (not system or place in (None, system))]
        return lines + ["✔ Test run with 900 tests in 30 suites passed after 9.000 seconds."]

    def test_the_list_names_real_suites(self):
        """Every listed area is the display name of a suite in the adversarial target, less its "Adversarial: "."""
        sources = ""
        directory = os.path.join(support.ROOT, "Tests", "WatchwordAdversarialTests")
        for name in sorted(os.listdir(directory)):
            if name.endswith(".swift"):
                with open(os.path.join(directory, name), encoding="utf-8") as handle:
                    sources += handle.read()
        self.assertGreater(len(areas()), 20)
        for area, _ in areas():
            with self.subTest(area=area):
                self.assertIn(f'@Suite("Adversarial: {area}"', sources)

    def test_a_log_with_every_suite_passes(self):
        result = self.check(self.full_log(), system="Darwin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("::error::", result.stdout)

    def test_linux_only_suites_are_required_on_linux_and_reported_elsewhere(self):
        """The Linux stand-ins' suites (ADR 0012, D8.1), whose files no Mac compiles."""
        linux = [area for area, place in areas() if place == "Linux"]
        self.assertIn("HTTP transport, Linux", linux)
        result = self.check(self.full_log(system="Darwin"), system="Darwin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(),
                         [f"Adversarial suite not required on Darwin (Linux only): {area}" for area in linux])
        for area in linux:
            with self.subTest(area=area):
                result = self.check(self.full_log(without=(area,), system="Linux"), system="Linux")
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"::error::Adversarial suite missing: {area}\n", result.stdout)

    def test_apple_only_suites_are_required_on_macos_and_reported_elsewhere(self):
        result = self.check(self.full_log(system="Linux"), system="Linux")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("not required on Linux (Apple platforms only): Keychain item protection", result.stdout)
        result = self.check(self.full_log(system="Linux"), system="Darwin")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::Adversarial suite missing: Keychain item protection", result.stdout)

    def test_one_area_s_name_inside_another_s_is_not_that_area(self):
        """Finding: deleting the "sync log" suite passed, because "sync log, item metadata" still ran."""
        result = self.check(self.full_log(without=("sync log",)))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("::error::"), 1, result.stdout)
        self.assertIn("::error::Adversarial suite missing: sync log\n", result.stdout)

    def test_a_skipped_started_or_failed_suite_has_not_run(self):
        for line, expected in (
            ('➜ Suite "Adversarial: crypto core" skipped.', "skipped or failed"),
            ('➜ Suite "Adversarial: crypto core" skipped: "not today"', "skipped or failed"),
            ('◇ Suite "Adversarial: crypto core" started.', "missing"),
            ('✘ Suite "Adversarial: crypto core" failed after 0.2 seconds with 1 issue.', "failed"),
        ):
            with self.subTest(line=line):
                result = self.check(self.full_log(without=("crypto core",)) + [line])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"::error::Adversarial suite {expected}: crypto core\n", result.stdout)

    def test_a_pass_beside_a_skip_or_a_failure_is_not_a_pass(self):
        """Found by the review of this change: a suite reported skipped, with a line elsewhere in the log that reads
        as its pass (a test's title with a line break in it, or a line a test printed), still counted as run."""
        skipped = '➜ Suite "Adversarial: crypto core" skipped.'
        cases = {
            "a title with a line break": [
                skipped,
                '✔ Test "a title',
                '✔ Suite "Adversarial: crypto core" passed after 0.001 seconds." passed after 0.001 seconds.',
            ],
            "a printed line": [skipped, 'Suite "Adversarial: crypto core" passed after 0.001 seconds.'],
            "a skip after the real pass": [passed("crypto core"), skipped],
            "a failure beside a pass": [
                passed("crypto core"),
                '✘ Suite "Adversarial: crypto core" failed after 0.2 seconds with 1 issue.',
            ],
            "a skip quoted in other output": [passed("crypto core"), f"note: {skipped}"],
        }
        for name, lines in cases.items():
            with self.subTest(case=name):
                result = self.check(self.full_log(without=("crypto core",)) + lines)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::Adversarial suite skipped or failed: crypto core\n", result.stdout)

    def check_with_retry(self, lines, retry_lines):
        """check_adversarial_suites with the log of the re-run of the failed tests (mise-tasks/test/rerun.sh)."""
        self.install("uname", "#!/bin/sh\necho Linux\n")
        log = self.write("test.log", "\n".join(lines) + "\n")
        retry = self.write("test.retry.log", "\n".join(retry_lines) + "\n")
        command = ["bash", "-c", 'source "$1" && check_adversarial_suites "$2" "$3"', "check", SUITES, log, retry]
        return self.run_process(command)

    FAILED = '✘ Suite "Adversarial: crypto core" failed after 0.2 seconds with 1 issue.'

    def test_a_failed_suite_fails_whatever_its_re_run_showed(self):
        """A re-run of an adversarial test is diagnosis: its pass is reported and never turns the failure green
        (CLAUDE.md, "Flaky tests are bugs")."""
        base = self.full_log(without=("crypto core",), system="Linux") + [self.FAILED]
        result = self.check_with_retry(base, ["◇ Test run started.", passed("crypto core")])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("::error::Adversarial suite failed: crypto core\n", result.stdout)
        self.assertIn("passed when re-run alone: diagnosis only", result.stdout)
        for name, retry in (
            ("no pass", ["◇ Test run started."]),
            ("failed again", [self.FAILED]),
            ("passed twice", [passed("crypto core"), passed("crypto core")]),
            ("a pass inside a title", [f'✔ Test "{passed("crypto core")}" passed after 1 seconds.']),
        ):
            with self.subTest(case=name):
                result = self.check_with_retry(base, retry)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::Adversarial suite failed: crypto core\n", result.stdout)

    def test_a_re_run_never_makes_present_a_suite_that_did_not_run_to_its_end(self):
        """The re-run selects only failed tests, so the suite's pass there says nothing about a suite the first run
        did not finish, skipped, or reported in two ways."""
        retry = [passed("crypto core")]
        for name, lines, expected in (
            ("missing", [], "missing"),
            ("started only", ['◇ Suite "Adversarial: crypto core" started.'], "missing"),
            ("skipped", ['➜ Suite "Adversarial: crypto core" skipped.'], "skipped or failed"),
            ("failed and skipped", [self.FAILED, '➜ Suite "Adversarial: crypto core" skipped.'], "skipped or failed"),
            ("failed beside a pass", [self.FAILED, passed("crypto core")], "skipped or failed"),
            ("failed twice", [self.FAILED, self.FAILED], "skipped or failed"),
            ("a failure inside a title", [f'✘ Test "{self.FAILED}" failed after 1 seconds.'], "skipped or failed"),
        ):
            with self.subTest(case=name):
                result = self.check_with_retry(self.full_log(without=("crypto core",), system="Linux") + lines, retry)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"::error::Adversarial suite {expected}: crypto core\n", result.stdout)

    def test_a_suite_reported_passed_twice_is_not_trusted(self):
        """One of the two lines is not Swift Testing's, and the check cannot tell which."""
        for extra in (passed("crypto core"), 'printed: Suite "Adversarial: crypto core" passed after 1 seconds.'):
            with self.subTest(extra=extra):
                result = self.check(self.full_log() + [extra], system="Darwin")
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::Adversarial suite reported as passed more than once: crypto core\n", result.stdout)

    def test_the_result_symbol_is_not_a_letter_in_any_locale(self):
        """Found by the review of this change: a byte-oriented awk classes the bytes of `✔` by the caller's locale,
        and in a Latin-1 locale its first byte is a letter, so every genuine pass was reported missing. The check
        reads the log as bytes whatever the locale."""
        locale = self.latin1_locale()
        if locale is None:
            self.skipTest("no Latin-1 locale here, and none could be generated")
        self.install("uname", "#!/bin/sh\necho Darwin\n")
        log = self.write("test.log", "\n".join(self.full_log()) + "\n")
        command = ["bash", "-c", 'source "$1" && check_adversarial_suites "$2"', "check", SUITES, log]
        result = self.run_process(command, **locale)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def latin1_locale(self):
        """Environment variables that select a locale in which bytes above 0x7F are letters, or None."""
        if shutil.which("localedef"):
            directory = self.path("locales")
            os.makedirs(directory, exist_ok=True)
            name = "en_US.ISO-8859-1"
            command = ["localedef", "-i", "en_US", "-f", "ISO-8859-1", os.path.join(directory, name)]
            subprocess.run(command, capture_output=True, check=False)
            if os.path.isdir(os.path.join(directory, name)):
                return {"LOCPATH": directory, "LC_ALL": name}
        if shutil.which("locale"):
            listed = subprocess.run(["locale", "-a"], capture_output=True, text=True, check=False).stdout.split()
            for name in ("en_US.ISO8859-1", "en_US.ISO-8859-1", "en_US.iso88591"):
                if name in listed:
                    return {"LC_ALL": name}
        return None

    def test_awk_is_run_in_the_c_locale_whatever_the_caller_s(self):
        """The same, where no such locale exists to try: what awk is given."""
        real = shutil.which("awk")
        self.install("awk", f'#!/bin/sh\necho "LC_ALL=$LC_ALL" >> "$AWK_LOG"\nexec {real} "$@"\n')
        self.write("awk.log", "")
        self.install("uname", "#!/bin/sh\necho Linux\n")
        log = self.write("test.log", "\n".join(self.full_log(system="Linux")) + "\n")
        command = ["bash", "-c", 'source "$1" && check_adversarial_suites "$2" && no_skipped_tests "$2"', "check", SUITES, log]
        result = self.run_process(command, LC_ALL="en_US.UTF-8", LANG="en_US.UTF-8", AWK_LOG=self.path("awk.log"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        runs = self.read("awk.log").splitlines()
        self.assertGreater(len(runs), 10)
        self.assertEqual(set(runs), {"LC_ALL=C"})

    def skipped_tests(self, lines):
        log = self.write("test.log", "\n".join(self.full_log(system="Linux") + lines) + "\n")
        return self.run_process(["bash", "-c", 'source "$1" && no_skipped_tests "$2"', "check", SUITES, log])

    def test_a_skipped_test_fails_the_adversarial_run(self):
        """A suite whose every test is disabled is still reported as passed; the tests it did not run are not."""
        for line in (
            '➜ Test "a forged segment is refused" skipped.',
            '➜ Test "a forged segment is refused" skipped: "flaky on the runner"',
            "➜ Test forgedSegment() skipped.",
            '\x1b[33m➜\x1b[0m Test forgedSegment() skipped: "later"',
        ):
            with self.subTest(line=line):
                result = self.skipped_tests([line])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::A test was skipped; ", result.stdout)
                self.assertIn("forged", result.stdout)

    def test_a_test_that_is_about_skipping_is_not_a_skipped_test(self):
        result = self.skipped_tests(
            [
                '◇ Test "An oversized item is skipped and listed; its neighbours are imported" started.',
                '✔ Test "An oversized item is skipped and listed; its neighbours are imported" passed after 1.2 seconds.',
                '✔ Test "a malformed vault entry in an archive is listed as skipped" passed after 0.8 seconds.',
                '✔ Test "an entry is listed as skipped: with its reason" passed after 0.8 seconds.',
                "the importer says: 3 entries skipped.",
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_adversarial_task_checks_for_skipped_tests(self):
        with open(os.path.join(support.ROOT, "mise-tasks", "test", "adversarial"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn('\ncheck_adversarial_suites "$log" ${retry_log:+"$retry_log"}\nno_skipped_tests "$log"\n'
                      '[ -z "$retry_log" ] || no_skipped_tests "$retry_log"\n', text)

    def test_the_name_in_a_test_s_title_or_output_is_not_the_suite(self):
        for line in (
            '✔ Test "crypto core" passed after 0.001 seconds.',
            '✔ Test "Suite "Adversarial: crypto core" passed after 0.1 seconds." passed after 0.001 seconds.',
            'note: Suite "Adversarial: crypto core" passed after 0.1 seconds.',
            '✔ Suite "Adversarial: crypto core, more" passed after 0.1 seconds.',
            '✔ Suite "Not Adversarial: crypto core" passed after 0.1 seconds.',
            '✔ Suite "Adversarial: crypto core" passed after lunch.',
        ):
            with self.subTest(line=line):
                result = self.check(self.full_log(without=("crypto core",)) + [line])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::Adversarial suite missing: crypto core\n", result.stdout)

    def test_the_line_is_recognised_as_each_toolchain_writes_it(self):
        """Swift Testing's symbol differs by platform and terminal, and a run with known issues or warnings says so
        after the time; colour codes appear when the output is a terminal."""
        for line in (
            '✔ Suite "Adversarial: crypto core" passed after 12.5 seconds.',
            '\U0010079b Suite "Adversarial: crypto core" passed after 0.004 seconds.',
            '\x1b[32m✔\x1b[0m Suite "Adversarial: crypto core" passed after 0.004 seconds.',
            '✔ Suite "Adversarial: crypto core" passed after 0.004 seconds with 1 known issue.',
            'Suite "Adversarial: crypto core" passed after 3 seconds',
        ):
            with self.subTest(line=line):
                result = self.check(self.full_log(without=("crypto core",)) + [line])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class MisePinsTests(support.ScriptTestCase):
    """audit:mise-pins compares the mise release that CI installs with the one a cloud session installs, and refuses a
    second place to configure mise."""

    def setUp(self):
        super().setUp()
        support.git(self.scratch, "init", "-q")

    def audit(self, edit_cloud=None, edit_ci=None):
        for name, edit in (("install-mise.sh", edit_ci), ("cloud-setup.sh", edit_cloud)):
            with open(os.path.join(support.ROOT, ".github", "scripts", name), encoding="utf-8") as handle:
                text = handle.read()
            self.write(os.path.join(".github", "scripts", name), edit(text) if edit else text)
        return self.run_process(["bash", MISE_PINS])

    def test_the_repository_s_two_pins_agree(self):
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("pin the same mise release", result.stdout)

    def test_a_bump_of_one_script_only_fails(self):
        result = self.audit(edit_cloud=lambda text: text.replace('readonly MISE_VERSION="', 'readonly MISE_VERSION="9', 1))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("MISE_VERSION", result.stdout)
        result = self.audit(edit_ci=lambda text: text.replace('MISE_SHA256_LINUX_X64="', 'MISE_SHA256_LINUX_X64="0', 1))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("MISE_SHA256", result.stdout)

    def test_a_pin_that_is_gone_fails(self):
        result = self.audit(edit_cloud=lambda text: text.replace("readonly MISE_SHA256=", "MISE_SHA256=", 1))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("<missing>", result.stdout)

    def test_mise_is_configured_in_mise_toml_alone(self):
        """The approver of a release reads what changed (docs/07-supply-chain.md §4.1); a second configuration under a
        name nobody knows would be the easiest line to miss."""
        def track(name):
            support.track(self.scratch, name, "")

        for name in ("mise.toml", "mise.lock", "mise-tasks/audit/mise-pins", ".github/scripts/mise-lock.py",
                     ".github/scripts/install-mise.sh", ".swift-version", "docs/premise.md"):
            track(name)
        self.write("mise.local.toml", "")  # untracked: a developer's own
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in (".mise.toml", "mise.ci.toml", "mise.local.toml", ".config/mise.toml", ".config/mise/conf.d/a.toml",
                     ".config/mise/tasks/build", "mise/config.toml", ".mise/config.toml", ".mise-tasks/build",
                     ".miserc.toml", ".tool-versions", "Apps/.tool-versions", "Sources/mise.toml",
                     "Sources/mise-tasks/build", "MISE.toml", "Mise-Tasks/build", ".Tool-Versions", "misextoml",
                     "misexlock", "mise.toml.d", "mise.lock.d", "mise-tasks.toml",
                     ".github/scripts/mise-lock.py.d", "mi\u017fe.toml"):
            with self.subTest(name=name):
                track(name)
                result = self.audit()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                shown = name if name.isascii() else '"mi\\305\\277e.toml"'
                self.assertIn("refused for their names alone, whatever they hold", result.stdout.splitlines()[0])
                self.assertEqual(result.stdout.splitlines()[1:], [shown])
                support.git(self.scratch, "update-index", "--force-remove", "--", name)

    def test_a_listing_that_fails_is_no_pass(self):
        shutil.rmtree(self.path(".git"))
        self.environment["GIT_CEILING_DIRECTORIES"] = os.path.dirname(os.path.realpath(self.scratch))
        result = self.audit()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_the_audits_gate_every_pull_request(self):
        """An audit in no job that `required` needs, or only in the nightly, would leave `Required checks` green on a
        pull request that breaks what it guards. These are steps of ci.yml's `scripts` job, on Linux, so a run that
        leaves the Mac jobs out has them too."""
        jobs = test_required_checks.workflow()["jobs"]
        steps = [step.get("run") for step in jobs["scripts"]["steps"]]
        for task in ("audit:actions", "audit:mise-pins", "audit:mise-lock", "audit:unsafe", "audit:known-flakes",
                     "test:scripts --without-compiler"):
            with self.subTest(task=task):
                self.assertEqual(steps.count(f"mise run {task}"), 1)
        linux = [step.get("run") for step in jobs["linux"]["steps"]]
        for task in ("audit:dependencies", "audit:portable-core"):
            self.assertEqual(linux.count(f"mise run {task}"), 1)
        for job in ("scripts", "linux"):
            self.assertIn(job, jobs["required"]["needs"])
            self.assertNotIn("if", jobs[job])


PIN_LINE = 'swift = { version = "6.4.0", os = ["linux"] }'
CHECKSUM = re.compile(r'(\[tools\.swift\."platforms\.linux-x64"\]\n)checksum = "blake3:[0-9a-f]{64}"\n')


class SwiftPinTestCase(support.ScriptTestCase):
    """The repository's own files, in a scratch directory, with one edited."""

    SQLITE_TEST = "Tests/SecureMemoryTests/SQLiteVersionTests.swift"
    FILES = ("mise.lock", "mise.toml", ".swift-version", SQLITE_TEST, ".github/scripts/mise-lock.py")

    def lay_out(self, **edits):
        """edits: lock, manifest, version or sqlite_test, each a function of that file's text."""
        names = {"mise.lock": "lock", "mise.toml": "manifest", ".swift-version": "version",
                 self.SQLITE_TEST: "sqlite_test"}
        for name in self.FILES:
            with open(os.path.join(support.ROOT, name), encoding="utf-8") as handle:
                text = handle.read()
            edit = edits.get(names.get(name))
            changed = edit(text) if edit else text
            self.assertTrue(edit is None or changed != text, f"the edit of {name} changes nothing")
            self.write(name, changed)

    @staticmethod
    def to(old, new):
        def edit(text):
            assert text.count(old) == 1, (old, text.count(old))
            return text.replace(old, new)

        return edit


class MiseLockTests(SwiftPinTestCase):
    """audit:mise-lock: MISE_LOCKED=1 installs an entry that has a URL and no checksum without checking it."""

    def audit(self, **edits):
        self.lay_out(**edits)
        result = self.run_process(["bash", MISE_LOCK])
        self.assertNoBytecode(self.scratch)
        return result

    def assert_found(self, text, **edits):
        result = self.audit(**edits)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertRegex(result.stdout, "::error::.*" + re.escape(text))
        self.assertIn("mise lock --platform linux-x64 swift", result.stdout)
        self.assertIn("mise lock --platform linux-x64 conda:libsqlite", result.stdout)

    def test_the_repository_s_lock_passes(self):
        result = self.audit()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("::error::", result.stdout)

    def test_a_swift_entry_that_is_only_a_url_fails(self):
        """What `mise lock` writes before anything has been installed."""
        self.assert_found("swift on linux-x64 has no blake3 checksum", lock=lambda text: CHECKSUM.sub(r"\1", text))

    def test_a_checksum_that_is_not_one_fails(self):
        for value in ("", "blake3:", "sha256:" + "0" * 64, "blake3:" + "0" * 63, "blake3:" + "0" * 65,
                      "blake3:" + "G" * 64):
            with self.subTest(value=value):
                self.assert_found("swift on linux-x64 has no blake3 checksum", lock=lambda text: CHECKSUM.sub(
                    rf'\1checksum = "{value}"\n', text))

    def test_every_other_entry_needs_its_checksum_too(self):
        with open(os.path.join(support.ROOT, "mise.lock"), encoding="utf-8") as handle:
            entries = re.findall(r'^\[tools\.(gh|xcodegen)\."platforms\.([a-z0-9-]+)"\]\n(checksum = .*\n)', handle.read(), re.M)
        self.assertGreaterEqual(len(entries), 4)
        for tool, platform, line in entries:
            header = f'[tools.{tool}."platforms.{platform}"]\n'
            with self.subTest(tool=tool, platform=platform):
                self.assert_found(f"{tool} on {platform} has no sha256 checksum", lock=self.to(header + line, header))

    def test_a_macos_entry_for_swift_fails(self):
        """The plain `mise lock` writes one, and mise would install swift.org's macOS package unverified."""
        entry = ('[tools.swift."platforms.{}"]\nchecksum = "blake3:' + "0" * 64 + '"\n'
                 'url = "https://download.swift.org/swift-6.4.0-release/x/swift.pkg"\n\n')
        for platform in ("macos-arm64", "macos-x64", "linux-arm64"):
            with self.subTest(platform=platform):
                self.assert_found(f"an entry for swift on {platform}", lock=lambda text: text.replace(
                    '[tools.swift."platforms.linux-x64"]', entry.format(platform) + '[tools.swift."platforms.linux-x64"]'))

    def test_a_lock_without_swift_fails(self):
        self.assert_found("no linux-x64 entry for swift", lock=lambda text: re.sub(
            r'\[tools\.swift\."platforms[^\[]*', "", text))

    def test_versions_that_disagree_fail(self):
        self.assert_found(".swift-version says '6.4.1'", version=lambda text: "6.4.1\n")
        self.assert_found("mise.lock has swift at 6.4.1", lock=self.to('version = "6.4.0"\nbackend = "core:swift"',
                                                                       'version = "6.4.1"\nbackend = "core:swift"'))
        self.assert_found("mise.toml's swift is 6.4.1",
                          manifest=self.to(PIN_LINE, PIN_LINE.replace("6.4.0", "6.4.1")))
        self.assert_found("is not swift.org's 6.4.0 release", lock=self.to("swift.org/swift-6.4.0-release/",
                                                                           "swift.org/swift-6.3.0-release/"))
        self.assert_found("is not swift.org's 6.4.0 release", lock=self.to("https://download.swift.org/",
                                                                           "https://downloads.example/"))

    def test_the_fallback_comment_is_for_a_fallback(self):
        result = self.audit(manifest=self.to(PIN_LINE, PIN_LINE + "  # fallback: Xcode reports 6.4.2"))
        self.assertEqual(result.returncode, 1, "one space, exactly")
        result = self.audit(manifest=self.to(PIN_LINE, PIN_LINE + " # fallback: Xcode reports 6.4.2"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_found("so it is no fallback",
                          manifest=self.to(PIN_LINE, PIN_LINE + " # fallback: Xcode reports 6.4.0"))
        self.assert_found("not a fallback for the 6.5.0",
                          manifest=self.to(PIN_LINE, PIN_LINE + " # fallback: Xcode reports 6.5.0"))

    def test_a_pin_in_any_other_form_fails(self):
        for line in ('swift = "6.4.0"', 'swift = { version = "6.4", os = ["linux"] }', 'swift = { version = "6.4.0" }',
                     'swift = { version = "6.4.0", os = ["linux", "macos"] }', "", PIN_LINE + "\n" + PIN_LINE,
                     PIN_LINE + '\n"core:swift" = "6.4.1"', PIN_LINE + "\n[tools.swift]"):
            with self.subTest(line=line):
                self.assert_found("must name swift on one line", manifest=self.to(PIN_LINE, line))

    def test_a_line_it_cannot_read_fails(self):
        for line in ("checksum = 'blake3:0'", "x = {}", 'url = """', "[[tools.swift]", "  indented = true"):
            with self.subTest(line=line):
                self.assert_found("not a line this audit can read", lock=lambda text: text + line + "\n")
        self.assert_found("a table this audit does not know", lock=lambda text: text + "[plugins.swift]\n")
        # Another conda tool, whole and with every checksum: it needs a rule in the audit first (ADR 0012, D3).
        digest = 'checksum = "sha256:' + "0" * 64 + '"\nurl = "https://conda.anaconda.org/conda-forge/linux-64/x.conda"\n'
        for table in ('[[tools."conda:jq"]]\nversion = "1.8.0"\nbackend = "conda:jq"\n',
                      '[tools."conda:jq"."platforms.linux-x64"]\n' + digest,
                      '[tools."conda:jq".options]\nchannel = "conda-forge"\n'):
            with self.subTest(table=table):
                self.assert_found("a table this audit does not know", lock=lambda text: text + table)
        self.assert_found("not a line this audit can read", lock=lambda text: CHECKSUM.sub(
            r'\1checksum = "blake3:' + "0" * 64 + r'"\nchecksum = ""\n', text))

    SQLITE_LINE = '"conda:libsqlite" = { version = "3.55.0", os = ["linux"] }'
    SQLITE_ENTRY = '[tools."conda:libsqlite"."platforms.linux-x64"]\n'

    def test_sqlite_is_pinned_once_for_linux_alone(self):
        for line in ('"conda:libsqlite" = "3.55.0"', '"conda:libsqlite" = { version = "latest", os = ["linux"] }',
                     '"conda:libsqlite" = { version = "3.55.0", os = ["linux", "macos"] }', "",
                     '"conda:libsqlite" = { version = "3.55.0", os = ["linux"], channel = "defaults" }',
                     self.SQLITE_LINE + "\n" + self.SQLITE_LINE, self.SQLITE_LINE + '\n"conda:jq" = "1.8.0"'):
            with self.subTest(line=line):
                self.assert_found("must name one conda tool", manifest=self.to(self.SQLITE_LINE, line))

    def test_the_sqlite_versions_agree(self):
        """mise.toml, mise.lock, the URL it holds, and the test that asks the library built against."""
        self.assert_found("must say `static let pinned", manifest=self.to(self.SQLITE_LINE, self.SQLITE_LINE.replace(
            "3.55.0", "3.55.1")))
        self.assert_found("must say `static let pinned", sqlite_test=self.to('pinned = "3.55.0"', 'pinned = "3.45.1"'))
        self.assert_found("must say `static let pinned", sqlite_test=self.to('static let pinned = "3.55.0"',
                                                                            'static var pinned: String { version() }'))
        self.assert_found("has conda:libsqlite at 3.54.0", lock=self.to(
            'version = "3.55.0"\nbackend = "conda:libsqlite"', 'version = "3.54.0"\nbackend = "conda:libsqlite"'))
        self.assert_found("is not conda-forge's 3.55.0", lock=self.to("/libsqlite-3.55.0-", "/libsqlite-3.54.0-"))

    def test_the_test_that_asks_for_the_version_still_asks(self):
        """It alone tells mise's library from the machine's, so its code is held line by line: a test that runs, passes
        and asks nothing would leave `required-suites.txt` satisfied."""
        expect = '#expect(rows == [[.text(Self.pinned)]], "build and test through `mise run`, which uses mise\'s SQLite")'
        for name, old, new in (
            ("no expectation", expect, "_ = rows"),
            ("another expectation", "rows == [[.text(Self.pinned)]]", "!rows.isEmpty"),
            ("another question", "SELECT sqlite_version()", "SELECT '3.55.0'"),
            ("a disabled test", '@Test("the library loaded is the one mise.lock names")',
             '@Test("the library loaded is the one mise.lock names", .disabled("later"))'),
            ("an early return", expect, "return\n            " + expect),
            ("a known issue", expect, "withKnownIssue { " + expect + " }"),
            ("another platform", "#if os(Linux)", "#if os(Windows)"),
        ):
            with self.subTest(change=name):
                self.assert_found("is not the test this audit knows", sqlite_test=self.to(old, new))
        self.lay_out(sqlite_test=self.to("    @Suite(", "    // A comment.\n\n    @Suite("))
        self.assertEqual(self.run_process(["bash", MISE_LOCK]).returncode, 0)

    def test_every_conda_entry_needs_its_checksum_and_conda_forge_s_url(self):
        with open(os.path.join(support.ROOT, "mise.lock"), encoding="utf-8") as handle:
            text = handle.read()
        packages = re.findall(r'^\[conda-packages\.linux-x64\."([^"]+)"\]\nurl = ".*"\n(checksum = .*\n)', text, re.M)
        self.assertGreaterEqual(len(packages), 1)
        for name, line in packages:
            with self.subTest(name=name):
                self.assert_found(f"conda package {name} on linux-x64 has no sha256 checksum", lock=self.to(line, ""))
                self.assert_found(f"conda package {name} is not conda-forge's", lock=self.to(
                    f"https://conda.anaconda.org/conda-forge/linux-64/{name}.conda",
                    f"https://conda.anaconda.org/other/linux-64/{name}.conda"))
        (line,) = re.findall(re.escape(self.SQLITE_ENTRY) + "(checksum = .*\n)", text)
        self.assert_found("conda:libsqlite on linux-x64 has no sha256 checksum", lock=self.to(line, ""))
        self.assert_found("is not conda-forge's 3.55.0", lock=self.to(
            "https://conda.anaconda.org/conda-forge/linux-64/libsqlite", "https://example.com/linux-64/libsqlite"))

    def test_sqlite_brings_what_it_names_and_nothing_else(self):
        extra = ('[conda-packages.linux-x64."readline-8.3-1"]\n'
                 'url = "https://conda.anaconda.org/conda-forge/linux-64/readline-8.3-1.conda"\n'
                 'checksum = "sha256:' + "0" * 64 + '"\n')
        self.assert_found("each it brings needs its own checksum", lock=lambda text: text + extra)
        self.assert_found("each it brings needs its own checksum", lock=lambda text: re.sub(
            r'\[conda-packages\.linux-x64\."libzlib[^\[]*', "", text))
        self.assert_found("each it brings needs its own checksum", lock=lambda text: re.sub(
            r'    "libzlib[^"]*",\n', "", text))
        self.assert_found("each it brings needs its own checksum", lock=lambda text: re.sub(
            r'conda_deps = \[[^\]]*\]\n', "", text))
        self.assert_found("a list that does not end", lock=lambda text: text + "conda_deps = [")

    def test_sqlite_for_another_platform_fails(self):
        """What an unlocked `mise install conda:libsqlite` leaves in the lock: every platform's build."""
        digest = 'checksum = "sha256:' + "0" * 64 + '"\n'
        for platform in ("macos-arm64", "macos-x64", "linux-arm64", "linux-x64-musl"):
            with self.subTest(platform=platform):
                self.assert_found(f"an entry for conda:libsqlite on {platform}", lock=lambda text: text +
                                  f'[tools."conda:libsqlite"."platforms.{platform}"]\n' + digest)
                self.assert_found(f"the conda package libzlib-1 for {platform}", lock=lambda text: text +
                                  f'[conda-packages.{platform}."libzlib-1"]\n' + digest)
        self.assert_found("no linux-x64 entry for conda:libsqlite", lock=self.to(
            self.SQLITE_ENTRY, self.SQLITE_ENTRY.replace("linux-x64", "linux-arm64")))

    def test_every_printed_bump_names_swift_and_linux_alone(self):
        """`mise lock` without a tool's name, or for both platforms, writes a macOS entry for swift."""
        for name in (".github/scripts/mise-lock.py", "CLAUDE.md", "docs/07-supply-chain.md",
                     "docs/adr/0012-platform-ports-and-linux-ci-guide.md"):
            with open(os.path.join(support.ROOT, name), encoding="utf-8") as handle:
                text = re.sub(r"\s+", " ", handle.read())
            with self.subTest(name=name):
                self.assertIn("mise lock --platform linux-x64 swift", text)
                self.assertNotRegex(text, r"mise lock --platform linux-x64 <tool>")

    def test_a_tool_for_one_platform_says_so_in_the_manifest(self):
        """So that `mise install` works everywhere with no MISE_DISABLE_TOOLS, a variable each place had to get right."""
        with open(os.path.join(support.ROOT, "mise.toml"), encoding="utf-8") as handle:
            self.assertRegex(handle.read(), r'(?m)^xcodegen = \{ version = "[0-9.]+", os = \["macos"\] \}$')


class SwiftVersionTests(SwiftPinTestCase):
    """ci:swift-version: Xcode's Swift on macOS, and mise's on Linux, is the release mise.toml pins."""

    APPLE = "Apple Swift version 6.4 (swiftlang-6.4.0.34.1 clang-2200.3.27.1)\nTarget: arm64-apple-macosx27.0"
    OPEN = "Swift version 6.4 (swift-6.4-RELEASE)\nTarget: x86_64-unknown-linux-gnu"

    def version(self, system, banner, listed="gh  2.92.0", installed="bin/swift", **edits):
        """`installed` is where mise says its swift is, from the scratch directory; None: it has none."""
        self.lay_out(**edits)
        self.install("uname", f"#!/bin/sh\necho {system}\n")
        self.write("banner", banner + "\n")
        self.write("listed", listed + "\n")
        self.install("swift", f"#!/bin/sh\ncat {self.path('banner')}\n")
        which = f"echo {self.path(installed)}" if installed else "exit 1"
        self.install("mise", f"""#!/bin/sh
case "$*" in
  "ls --current") cat {self.path("listed")} ;;
  "which swift") {which} ;;
  *) echo "unexpected: mise $*" >&2; exit 64 ;;
esac
""")
        result = self.run_process(["bash", SWIFT_VERSION])
        return result.returncode, result.stdout + result.stderr

    def test_the_pin_s_release_passes_on_each_platform(self):
        for system, banner in (("Darwin", self.APPLE), ("Linux", self.OPEN),
                               ("Linux", "Swift version 6.4.0 (swift-6.4.0-RELEASE)")):
            with self.subTest(system=system, banner=banner):
                status, output = self.version(system, banner)
                self.assertEqual(status, 0, output)

    def test_any_other_release_fails(self):
        for system, banner in (
            ("Darwin", self.APPLE.replace("6.4 (", "6.4.1 (").replace("6.4.0.34", "6.4.1.34")),
            ("Darwin", self.APPLE.replace("6.4", "6.5")),
            ("Linux", self.OPEN.replace("6.4", "6.4.1")),
            ("Linux", self.OPEN.replace("6.4", "6.3")),
            # The number that says less must agree with the one that says all.
            ("Darwin", self.APPLE.replace("version 6.4 ", "version 6.5 ")),
            ("Darwin", self.APPLE.replace("6.4.0.34", "6.4.1.34")),
            ("Linux", self.OPEN.replace("version 6.4 ", "version 6.4.1 ")),
            # A development snapshot, the other platform's compiler, nothing.
            ("Linux", "Swift version 6.4-dev (LLVM 0, Swift 1)"),
            ("Linux", self.APPLE), ("Darwin", self.OPEN), ("Linux", ""),
        ):
            with self.subTest(system=system, banner=banner):
                status, output = self.version(system, banner)
                self.assertEqual(status, 1, output)
                self.assertIn("::error::", output)

    def test_a_fallback_holds_xcode_to_what_its_comment_records(self):
        edit = self.to(PIN_LINE, PIN_LINE + " # fallback: Xcode reports 6.4.2")
        newer = self.APPLE.replace("6.4 (", "6.4.2 (").replace("6.4.0.34", "6.4.2.34")
        self.assertEqual(self.version("Darwin", newer, manifest=edit)[0], 0)
        self.assertEqual(self.version("Darwin", self.APPLE, manifest=edit)[0], 1)
        self.assertEqual(self.version("Linux", self.OPEN, manifest=edit)[0], 0)

    def test_on_linux_the_compiler_is_mise_s_own(self):
        """A runner's image, or a session's old snapshot, may carry a Swift of the pinned release that nothing checked
        against mise.lock."""
        self.write("installs/swift", "")
        for installed in ("installs/swift", None):
            with self.subTest(installed=installed):
                status, output = self.version("Linux", self.OPEN, installed=installed)
                self.assertEqual(status, 1, output)
                self.assertIn("mise's is" if installed else "mise has no swift installed", output)
        status, output = self.version("Linux", self.OPEN)
        self.assertEqual(status, 0, output)
        self.assertIn("mise's own", output)

    def test_a_swift_of_mise_s_own_on_a_mac_fails(self):
        for line in ("swift  6.4.0  ~/mise.toml  6.4.0", "core:swift  6.4.0", "swift"):
            with self.subTest(line=line):
                status, output = self.version("Darwin", self.APPLE, listed="gh  2.92.0\n" + line)
                self.assertEqual(status, 1, output)
                self.assertIn("mise lists a swift on macOS", output)
        self.assertEqual(self.version("Darwin", self.APPLE, listed="swiftformat  1.0.0")[0], 0)


if __name__ == "__main__":
    unittest.main()
