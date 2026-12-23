"""install-mise.sh, run as it is against a stand-in `curl` that hands it a tarball. Every tool a CI job installs comes
through this script, the Linux compiler included, so two things are held here: a tarball that is not the pinned one is
refused before anything of it is unpacked, and what the script tells the rest of the job is exactly the settings that
make mise check what it installs (docs/07-supply-chain.md §3.3)."""

import hashlib
import io
import json
import os
import re
import sys
import tarfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

SCRIPT = os.path.join(support.ROOT, ".github", "scripts", "install-mise.sh")
# What `uname -s` and `uname -m` say, the platform's name in mise's releases, and the pin that is for it.
PLATFORMS = {"linux-x64": ("Linux", "x86_64", "MISE_SHA256_LINUX_X64"),
             "macos-arm64": ("Darwin", "arm64", "MISE_SHA256_MACOS_ARM64")}
FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, shutil, sys
arguments = sys.argv[1:]
with open(os.environ["CALLS"], "a", encoding="utf-8") as log:
    log.write(json.dumps(arguments) + "\n")
if os.environ.get("CURL_FAILS"):
    sys.exit(22)
shutil.copy(os.environ["TARBALL"], arguments[arguments.index("--output") + 1])
'''


def tarball():
    """A release as mise packs one, as far as the script looks, with a file beside the one it takes."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as archive:
        for name in ("mise/bin/mise", "mise/README.md"):
            body = f"stand-in for {name}\n".encode()
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(body), 0o755
            archive.addfile(entry, io.BytesIO(body))
    return packed.getvalue()


class InstallMiseTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("curl", FAKE_CURL)
        self.tarball = tarball()
        with open(SCRIPT, encoding="utf-8") as handle:
            self.text = handle.read()

    def pinned_to(self, pin, digest):
        """The script with one pin replaced and nothing else."""
        changed, count = re.subn(rf'^(readonly {pin}=)"[0-9a-f]{{64}}"$', rf'\1"{digest}"', self.text, flags=re.M)
        self.assertEqual(count, 1, pin)
        return changed

    def run_script(self, platform, text, **environment):
        system, machine, _ = PLATFORMS[platform]
        self.install("uname", f'#!/bin/sh\ncase "$1" in -s) echo {system} ;; -m) echo {machine} ;; *) exit 1 ;; esac\n')
        temporary = self.path(platform)
        os.makedirs(temporary, exist_ok=True)
        for name in ("calls.jsonl", "path.txt", "env.txt"):
            self.write(name, "")
        return temporary, self.run_process(
            ["bash", self.write("install-mise.sh", text)], CALLS=self.path("calls.jsonl"), RUNNER_TEMP=temporary,
            TARBALL=self.write("release.tar.gz", self.tarball), GITHUB_PATH=self.path("path.txt"),
            GITHUB_ENV=self.path("env.txt"), GITHUB_WORKSPACE="/work/watchword", **environment)

    def test_the_pinned_tarball_is_installed_and_the_settings_are_these(self):
        """The settings as a whole: each is one the jobs rest on, `MISE_LOCKED=1` before all, and one more could undo it."""
        settings = ["MISE_LOCKED=1", "MISE_YES=1", "MISE_USE_VERSIONS_HOST=0", "MISE_TASK_RUN_AUTO_INSTALL=0",
                    "MISE_TRUSTED_CONFIG_PATHS=/work/watchword"]
        for platform, (_, _, pin) in PLATFORMS.items():
            with self.subTest(platform=platform):
                text = self.pinned_to(pin, hashlib.sha256(self.tarball).hexdigest())
                temporary, result = self.run_script(platform, text)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.read(platform, "mise", "bin", "mise"), "stand-in for mise/bin/mise\n")
                self.assertEqual(os.listdir(os.path.join(temporary, "mise")), ["bin"])
                self.assertEqual(self.read("path.txt"), f"{temporary}/mise/bin\n")
                # Not `swift`: ci.yml's `linux` job builds with mise's, where a cloud session has its own.
                disabled = ["MISE_DISABLE_TOOLS=xcodegen"] if platform == "linux-x64" else []
                self.assertEqual(self.read("env.txt").splitlines(), settings + disabled)

    def test_a_tarball_that_is_not_the_pinned_one_is_refused_before_it_is_unpacked(self):
        """Another file than the script's own pins name, and one that the other platform's pin names."""
        for platform, (_, _, pin) in PLATFORMS.items():
            (other,) = [entry[2] for name, entry in PLATFORMS.items() if name != platform]
            for label, text in (("the pins as they are", self.text),
                                ("the other platform's", self.pinned_to(other, hashlib.sha256(self.tarball).hexdigest()))):
                with self.subTest(platform=platform, case=label):
                    temporary, result = self.run_script(platform, text)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertEqual(os.listdir(temporary), ["mise.tar.gz"])
                    self.assertEqual(self.read("path.txt") + self.read("env.txt"), "")
                    self.assertNotIn("Installed", result.stdout)

    def test_the_release_is_fetched_over_https_and_a_failed_fetch_ends_it(self):
        (version,) = re.findall(r'^readonly MISE_VERSION="([0-9.]+)"$', self.text, re.M)
        for platform in PLATFORMS:
            with self.subTest(platform=platform):
                temporary, result = self.run_script(platform, self.text, CURL_FAILS="1")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.read("path.txt") + self.read("env.txt"), "")
                self.assertEqual(self.read("calls.jsonl").count("\n"), 1)
                self.assertEqual(json.loads(self.read("calls.jsonl")), [
                    "--fail", "--silent", "--show-error", "--location", "--proto", "=https", "--tlsv1.2", "--output",
                    f"{temporary}/mise.tar.gz",
                    f"https://github.com/jdx/mise/releases/download/v{version}/mise-v{version}-{platform}.tar.gz"])

    def test_a_platform_without_a_pin_is_refused(self):
        self.install("uname", "#!/bin/sh\necho Other\n")
        result = self.run_process(["bash", SCRIPT], CALLS=self.path("calls.jsonl"), RUNNER_TEMP=self.scratch)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No pinned mise build for Other-Other", result.stdout)
        self.assertFalse(os.path.exists(self.path("calls.jsonl")))


if __name__ == "__main__":
    unittest.main()
