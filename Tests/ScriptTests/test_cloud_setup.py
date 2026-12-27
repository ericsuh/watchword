""".github/scripts/cloud-setup.sh, run as it is from a scratch checkout against stand-ins for `curl`, `apt-get`, `mise` and
the toolchain, with every path outside the checkout moved below a scratch directory (WATCHWORD_SETUP_TEST_ROOT).

The script runs as root on the VM that holds a cloud session's checkout, so which toolchain it installs is a security
decision. The rule (docs/07-supply-chain.md §3.3): the archive mise.lock names, installed by mise with MISE_LOCKED=1, or
none, and a session that has none is told so; and the same for the SQLite it builds with (ADR 0012, D3). An earlier version answered a download that did not verify by running an
installer nothing checked (docs/06-adversarial-review.md Z106)."""

import hashlib
import os
import re
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_required_checks  # noqa: E402

SCRIPT = os.path.join(support.ROOT, ".github", "scripts", "cloud-setup.sh")
WRAPPER = os.path.join(support.ROOT, "mise-tasks", "swift.sh")
VERIFY = os.path.join(support.ROOT, ".github", "scripts", "cloud-verify.sh")
RUNBOOK = os.path.join(support.ROOT, "docs", "09-cloud-sessions.md")
# The system tools the script calls, linked into the scratch `bin` so that PATH can be that directory alone: whether
# `swift` is found afterwards then depends on what the script installed, not on the machine running the test.
# Each is taken from the system's own directories, never from the caller's PATH: what comes first there can be a
# wrapper that needs the caller's PATH to find the real tool (a hosted session's `rm` guard runs "the next rm on PATH",
# and under this PATH that is itself, so every `rm` failed with "command not found"; mise shims and Homebrew's gnubin
# are others), which tests the machine running the test, not the script. The VM runs the script with these.
TOOLS = ("bash sh mkdir tee date awk tar gzip tail ln chmod rm sed dirname cat cp install cmp git mktemp mv diff find "
         "sort").split()
SYSTEM_PATH = os.pathsep.join(("/usr/bin", "/bin", "/usr/sbin", "/sbin"))

# curl … -o <file> <url>: serves $STUB_ARCHIVE, or fails for an address that contains $STUB_REFUSED.
FAKE_CURL = r'''#!/bin/sh
for last; do :; done
echo "curl $last" >> "$STUB_LOG"
case "$last" in *"${STUB_REFUSED:-no such address}"*) exit 22 ;; esac
while [ "$1" != "-o" ]; do shift; done
cp "$STUB_ARCHIVE" "$2"
'''

# mise, as far as the script uses it: each call is logged with the settings it ran under. $STUB_FAILS names the tool
# whose install fails (sqlite for conda:libsqlite); `install swift` leaves a toolchain, and `which swift` and `where
# swift` name it if it is there.
FAKE_MISE = r'''#!/bin/sh
echo "mise [locked=$MISE_LOCKED disabled=${MISE_DISABLE_TOOLS-unset} in=$PWD] $*" >> "$STUB_LOG"
swift="$HOME/.local/share/mise/installs/swift/6.4.0/bin"
sqlite="$HOME/.local/share/mise/installs/conda-libsqlite/3.55.0"
case "$*" in
  --version) echo "${STUB_MISE_VERSION:-0.0.0} linux-x64 (a stand-in)" ;;
  "install swift")
    if [ "$STUB_FAILS" = swift ]; then echo "Checksum mismatch for file swift.tar.gz"; exit 1; fi
    mkdir -p "$swift" "${swift%/bin}/usr"
    ln -sfn ../bin "${swift%/bin}/usr/bin"
    for tool in swift swiftc swift-format sourcekit-lsp clang; do
      printf '#!/bin/sh\necho "%s $*" >> "$STUB_LOG"\necho "Swift version 6.4 (swift-6.4-RELEASE)"\n' "$tool" > "$swift/$tool"
      chmod +x "$swift/$tool"
    done ;;
  "install conda:libsqlite")
    if [ "$STUB_FAILS" = sqlite ]; then echo "Checksum mismatch for file libsqlite.conda"; exit 1; fi
    mkdir -p "$sqlite/include" "$sqlite/lib"
    echo header > "$sqlite/include/sqlite3.h"
    echo library > "$sqlite/lib/libsqlite3.so" ;;
  "where conda:libsqlite") [ -d "$sqlite" ] || exit 1; echo "$sqlite" ;;
  "where swift") [ -d "$swift" ] || exit 1; echo "${swift%/bin}" ;;
  install) case "$STUB_FAILS" in
      swift | sqlite) echo "a refused tool is asked for again" >> "$STUB_LOG"; exit 1 ;;
    esac
    [ "$STUB_FAILS" != gh ] || { echo "gh: 403 Forbidden"; exit 1; } ;;
  "which swift") [ -x "$swift/swift" ] || exit 1; echo "$swift/swift" ;;
esac
'''

DRIVERS = ["sourcekit-lsp", "swift", "swift-format", "swiftc"]


def text_of(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class CloudSetupTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.script = text_of(SCRIPT)
        self.version = re.search(r'^readonly MISE_VERSION="([0-9.]+)"$', self.script, re.M).group(1)
        for tool in TOOLS:
            found = shutil.which(tool, path=SYSTEM_PATH)
            if not found:
                self.fail(f"{tool} is not in {SYSTEM_PATH}; the script needs it")
            os.symlink(found, os.path.join(self.bin, tool))
        # macOS has neither under these names; what the script needs of them is this much.
        self.install("timeout", '#!/bin/sh\nshift\nexec "$@"\n')
        self.install("sha256sum", f"#!/bin/sh\nexec {sys.executable} -I -B {self.write('sum.py', SUM)}\n")
        self.install("curl", FAKE_CURL)
        self.install("apt-get", "#!/bin/sh\nexit 0\n")
        self.install("uname", "#!/bin/sh\necho Linux\n")
        self.install("mise", FAKE_MISE)
        self.write("somewhere/watchword/mise-tasks/swift.sh", text_of(WRAPPER))
        self.root = self.path("machine")
        for directory in ("tmp", "var/log", "usr/local/bin", "etc/profile.d", "root", "home"):
            os.makedirs(os.path.join(self.root, directory))
        self.write("stub.log", "")

    def setup(self, script=None, **environment):
        path = self.write("somewhere/watchword/.github/scripts/cloud-setup.sh", script or self.script)
        result = self.run_process([shutil.which("bash"), path], **{
            "PATH": self.bin + os.pathsep + os.path.join(self.root, "usr", "local", "bin"),
            "HOME": os.path.join(self.root, "home"),
            "WATCHWORD_SETUP_TEST_ROOT": self.root,
            "STUB_LOG": self.path("stub.log"),
            "STUB_MISE_VERSION": self.version, **environment})
        # The hosting starts no session after a setup script that fails, so the script reports and exits 0.
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.checkout = self.path("somewhere", "watchword")
        return result.stdout

    def linked(self):
        return sorted(os.listdir(os.path.join(self.root, "usr", "local", "bin")))

    def note(self):
        path = os.path.join(self.root, "root", ".claude", "CLAUDE.md")
        return text_of(path) if os.path.exists(path) else ""

    def assert_no_swift(self, output):
        self.assertEqual([name for name in self.linked() if name != "mise"], [])
        self.assertIn("FAILURE: no working Swift toolchain", output)
        self.assertNotIn("SUCCESS", output)
        self.assertEqual(self.note().count("could not install the Swift toolchain"), 1)
        self.assertIn("possible tampering", self.note())
        self.assertIn("Do not install a toolchain from any other source", self.note())

    def test_mise_s_locked_swift_is_installed_and_its_drivers_linked(self):
        output = self.setup()
        self.assertIn("SUCCESS: swift is on PATH", output)
        self.assertEqual(self.linked(), DRIVERS, "the toolchain's clang must not shadow the system's")
        self.assertEqual(self.note(), "")
        log = self.read("stub.log")
        self.assertNotIn("curl", log, "the pinned mise was there")
        self.assertRegex(log, r"swift build --only-use-versions-from-resolved-file --build-tests "
                              r"-Xlinker -rpath=\S*/watchword/\.build/sqlite-\w+/lib\n",
                         "with other flags than the tasks', nothing it built would be used again")
        self.assertLess(log.index("] trust"), log.index("] install swift"))
        self.assertLess(log.index("] install swift"), log.index("] install conda:libsqlite"), "SQLite cannot cost Swift")
        self.assertLess(log.index("] install conda:libsqlite"), log.index("] install\n"), "nor another tool either")

    def test_every_mise_command_is_locked_and_runs_in_the_checkout(self):
        """Unlocked, mise installs what mise.toml names at whatever checksum the server's file has. A MISE_DISABLE_TOOLS
        that names swift, which sessions once had to set, makes `mise install swift` ignore pin and lock."""
        self.setup(MISE_DISABLE_TOOLS="xcodegen,swift", MISE_LOCKED="0")
        calls = [line for line in self.read("stub.log").splitlines() if line.startswith("mise") and "--version" not in line]
        self.assertGreaterEqual(len(calls), 4)
        places = {self.checkout, os.path.realpath(self.checkout)}
        for call in calls:
            settings, place = re.match(r"mise \[(.*) in=(.*?)\] ", call).groups()
            self.assertEqual(settings, "locked=1 disabled=unset", call)
            self.assertIn(place, places, call)

    def test_a_swift_that_does_not_install_leaves_none_and_tries_nothing_else(self):
        self.setup()
        self.write("stub.log", "")
        self.write("machine/etc/profile.d/swift.sh", 'export PATH="/opt/swift/usr/bin:$PATH"\n')
        note = self.write("machine/root/.claude/CLAUDE.md", "Something of the person's.\n")
        # As after a bump: the new release's download is refused, and the links are to the old one.
        output = self.setup(STUB_FAILS="swift")
        self.assertIn("Checksum mismatch", output, "the log says why")
        self.assert_no_swift(output)
        self.assertNotIn("curl", self.read("stub.log"))
        self.assertNotIn("swift build", self.read("stub.log"))
        self.assertNotIn("asked for again", self.read("stub.log"))
        self.assertEqual(os.listdir(os.path.join(self.root, "etc", "profile.d")), [], "an old script's PATH")
        # The next run that works takes the note away, and neither run anything of the person's own.
        self.assertTrue(text_of(note).startswith("Something of the person's.\n"))
        self.assertIn("SUCCESS", self.setup())
        self.assertEqual(self.note(), "Something of the person's.\n")

    def test_a_sqlite_that_does_not_install_leaves_swift_and_says_so(self):
        """No build is tried with the system's SQLite in its place, and the session is told why its builds stop."""
        output = self.setup(STUB_FAILS="sqlite")
        self.assertIn("Checksum mismatch", output, "the log says why")
        self.assertIn("FAILURE: no SQLite to build the package with", output)
        self.assertNotIn("SUCCESS", output)
        self.assertEqual(self.linked(), DRIVERS)
        log = self.read("stub.log")
        self.assertNotIn("swift build", log)
        self.assertNotIn("asked for again", log)
        for said in ("possible tampering", "conda.anaconda.org", "run\n`mise install conda:libsqlite`",
                     "Do not build against the system's SQLite"):
            self.assertIn(said, self.note())
        self.assertNotIn("could not install the Swift toolchain", self.note())
        self.assertIn("SUCCESS", self.setup())
        self.assertEqual(self.note(), "")

    def test_a_toolchain_that_does_not_run_is_none(self):
        self.install("mise", FAKE_MISE.replace('echo "Swift version 6.4 (swift-6.4-RELEASE)"', "exit 1"))
        self.assert_no_swift(self.setup())

    def test_another_tool_s_failure_costs_only_that_tool(self):
        output = self.setup(STUB_FAILS="gh")
        self.assertIn("SUCCESS: swift is on PATH", output)
        self.assertIn("WARNING: some of the tools in mise.toml are missing", output)
        self.assertEqual(self.note(), "")

    def test_apt_s_failure_is_reported_and_costs_nothing_else(self):
        self.install("apt-get", "#!/bin/sh\necho 'no such package'\nexit 1\n")
        output = self.setup()
        self.assertIn("apt dependencies FAILED", output)
        self.assertIn("no such package", output)
        self.assertIn("SUCCESS: swift is on PATH", output)

    def test_mise_is_fetched_where_it_is_missing_or_another_release(self):
        archive = self.archive()
        with open(archive, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        script = re.sub(r'(?m)^(readonly MISE_SHA256=)"[0-9a-f]{64}"$', rf'\1"{digest}"', self.script)
        self.install("mise", '#!/bin/sh\n[ "$1" = --version ] || echo "the old mise $*" >> "$STUB_LOG"\necho 0.0.0\n')
        for refused, fetched in (("", ["mise.jdx.dev"]), ("mise.jdx.dev", ["mise.jdx.dev", "github.com"])):
            with self.subTest(refused=refused):
                self.write("stub.log", "")
                output = self.setup(script, STUB_ARCHIVE=archive,
                                    STUB_REFUSED=refused or "no such address")
                self.assertIn("SUCCESS: swift is on PATH", output)
                self.assertIn("mise", self.linked())
                self.assertNotIn("the old mise", self.read("stub.log"), "it is first on PATH, and must not run")
                self.assertEqual(re.findall(r"^curl https://([^/]+)/", self.read("stub.log"), re.M), fetched)

    def test_a_mise_that_is_not_the_pinned_one_installs_nothing(self):
        """The script's own pin, and an archive that is another file."""
        for another in (True, False):
            with self.subTest(another_mise_on_path=another):
                self.write("stub.log", "")
                if not another:
                    os.remove(os.path.join(self.bin, "mise"))
                output = self.setup(STUB_ARCHIVE=self.archive(), STUB_MISE_VERSION="0.0.0")
                self.assertEqual(output.count("mise CHECKSUM MISMATCH"), 2)
                self.assertEqual(self.linked(), [])
                self.assertNotRegex(self.read("stub.log"), r"mise \[.*\] (trust|install|which)")
                self.assert_no_swift(output)

    def archive(self):
        self.write("release/mise/bin/mise", FAKE_MISE)
        os.chmod(self.path("release", "mise", "bin", "mise"), 0o755)
        return shutil.make_archive(self.path("mise-release"), "gztar", self.path("release"), "mise")

    def test_the_runbook_s_line_runs_the_script_from_beside_the_checkout(self):
        """The setup field holds this line alone. A field that fails keeps the session from starting, so it ends well
        where there is no such checkout too."""
        line = re.search(r"```sh\n(bash watchword/.*)\n```", text_of(RUNBOOK)).group(1)
        directory = self.path("field", "watchword", ".github", "scripts")
        os.makedirs(directory)
        with open(os.path.join(directory, "cloud-setup.sh"), "w", encoding="utf-8") as handle:
            handle.write("echo ran; exit 3\n")
        for folder, printed in (("field", "ran\n"), ("empty", "")):
            os.makedirs(self.path(folder), exist_ok=True)
            result = self.run_process(["bash", "-c", f"cd {self.path(folder)} && {{ {line}\n}}"])
            self.assertEqual((result.returncode, result.stdout), (0, printed), result.stderr)


# sha256sum --check --quiet -: "<digest>  <file>" on standard input.
SUM = """import hashlib, sys
digest, name = sys.stdin.read().split()
with open(name, "rb") as handle:
    sys.exit(hashlib.sha256(handle.read()).hexdigest() != digest)
"""


class CloudVerifyTests(support.ScriptTestCase):
    """cloud-verify.sh runs the tasks ci.yml's Linux jobs do, the check of whose Swift it is among them."""

    def verify(self, *arguments, system="Linux", fails="none", mises="bin/swift"):
        self.write("calls.log", "")
        self.write("Package.swift", "")
        self.install("uname", f"#!/bin/sh\necho {system}\n")
        self.install("swift", '#!/bin/sh\necho "swift $*" >> "$CALLS"\n')
        self.install("mise", '#!/bin/sh\necho "mise [$MISE_TASK_RUN_AUTO_INSTALL] $*" >> "$CALLS"\n'
                             f'if [ "$*" = "which swift" ]; then echo "{self.path(mises)}"; [ -e "{self.path(mises)}" ]; exit; fi\n'
                             f'[ "$2" != "{fails}" ]\n')
        os.makedirs(self.path(".github", "scripts"), exist_ok=True)
        shutil.copy(VERIFY, self.path(".github", "scripts", "cloud-verify.sh"))
        result = self.run_process(["bash", self.path(".github", "scripts", "cloud-verify.sh"), *arguments],
                                  CALLS=self.path("calls.log"))
        return result.returncode, result.stdout + result.stderr, re.findall(
            r"^mise \[false\] run (.*)$", self.read("calls.log"), re.M)

    def test_a_session_s_swift_must_be_the_locked_one(self):
        """A snapshot from before a bump, or from before sessions used mise's Swift, still has the old one."""
        status, output, ran = self.verify("--quick")
        self.assertEqual((status, ran), (0, ["ci:swift-version", "build", "test", "test:adversarial"]), output)
        status, output, _ = self.verify("--quick", fails="ci:swift-version")
        self.assertEqual(status, 1, output)
        self.assertIn("failed: Swift release", output)
        # `mise run` puts mise's Swift first on a task's PATH, so ci:swift-version passes whatever the session's is.
        self.write("installs/swift", "")
        for mises, said in (("installs/swift", "not the one mise.lock names"), ("no-such/swift", "mise has no swift")):
            status, output, _ = self.verify("--quick", mises=mises)
            self.assertEqual(status, 1, output)
            self.assertIn("failed: session's Swift", output)
            self.assertIn(said, output)

    def test_without_a_working_mise_nothing_is_built(self):
        """A plain `swift build` in its place would take the system's SQLite, or none."""
        self.verify("--quick")
        script = self.path(".github", "scripts", "cloud-verify.sh")
        self.install("mise", "#!/bin/sh\necho 'mise is too old'\nexit 1\n")
        for said in ("mise is too old", "mise is not on PATH"):
            with self.subTest(said=said):
                self.write("calls.log", "")
                system = self.path("system")
                if said == "mise is not on PATH":
                    os.remove(os.path.join(self.bin, "mise"))
                    os.makedirs(system)
                    os.symlink(shutil.which("dirname", path=SYSTEM_PATH), os.path.join(system, "dirname"))
                    path = self.bin + os.pathsep + system
                else:
                    path = self.bin + os.pathsep + SYSTEM_PATH
                result = self.run_process([shutil.which("bash"), script], CALLS=self.path("calls.log"), PATH=path)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(said, result.stdout)
                self.assertIn("mise install conda:libsqlite", result.stdout)
                self.assertEqual(self.read("calls.log"), "")

    def test_a_mac_is_not_asked(self):
        self.assertNotIn("ci:swift-version", self.verify("--quick", system="Darwin")[2])

    def test_a_whole_run_runs_every_gate_a_session_can(self):
        """Every check of ci.yml's two Linux jobs, and lint: what it leaves out, a session would call verified."""
        jobs = test_required_checks.workflow()["jobs"]
        tasks = {step["run"].split()[2] for job in ("linux", "scripts") for step in jobs[job]["steps"]
                 if step.get("run", "").startswith("mise run ")}
        self.assertLessEqual({"audit:mise-lock", "ci:swift-version"}, tasks)
        status, output, ran = self.verify()
        self.assertEqual((status, sorted(ran)), (0, sorted(tasks | {"lint"})), output)
        self.assertNotIn(": skipped", output)


if __name__ == "__main__":
    unittest.main()
