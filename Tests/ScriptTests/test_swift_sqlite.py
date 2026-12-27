"""mise-tasks/swift.sh, the one way this repository's scripts build and test the package: with mise.lock's SQLite on Linux,
the SDK's on macOS, and never another found in its place (ADR 0012, D3). Run as it is in a scratch checkout, with
stand-ins for `mise`, `uname` and `swift`."""

import os
import re
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

WRAPPER = os.path.join("mise-tasks", "swift.sh")
PINNED = "--only-use-versions-from-resolved-file"
FAKE_SWIFT = r'''#!/bin/sh
{ echo "$PKG_CONFIG_PATH"; for word; do echo "$word"; done; } > "$STUB_HOME/swift.log"
exit "${STUB_STATUS:-0}"
'''
FAKE_MISE = r'''#!/bin/sh
echo "$PWD: $*" >> "$STUB_HOME/mise.log"
[ -z "$MISE_SAYS" ] || echo "mise $MISE_SAYS" >&2
[ "$MISE_FAILS" != 1 ] || exit 1
case "$*" in
  "where conda:libsqlite") place=installed name=conda:libsqlite@3.55.0 ;;
  "where swift") place=toolchain name=swift@6.4.0 ;;
  *) echo "mise ERROR unexpected argument" >&2; exit 2 ;;
esac
[ -d "$STUB_HOME/$place" ] || { echo "mise ERROR $name not installed" >&2; exit 1; }
echo "$STUB_HOME/$place"
'''


class SwiftWrapperTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("swift", FAKE_SWIFT.replace("swift.log", "other-swift.log"))
        self.write("toolchain/usr/bin/swift", FAKE_SWIFT)
        os.chmod(self.path("toolchain", "usr", "bin", "swift"), 0o755)
        self.install("mise", FAKE_MISE)
        self.check_out("checkout")
        self.write("installed/include/sqlite3.h", "the header\n")
        self.write("installed/include/zlib.h", "another package's header\n")
        self.write("installed/lib/libsqlite3.so.3.55.0", "the library\n")
        self.write("installed/lib/libgcc_s.so.1", "another package's library\n")
        for name in ("libsqlite3.so", "libsqlite3.so.0"):
            os.symlink("libsqlite3.so.3.55.0", self.path("installed", "lib", name))

    def check_out(self, name):
        os.makedirs(self.path(name, "mise-tasks"))
        shutil.copy(os.path.join(support.ROOT, WRAPPER), self.path(name, WRAPPER))

    def swift(self, *arguments, system="Linux", checkout="checkout", **environment):
        self.install("uname", f"#!/bin/sh\necho {system}\n")
        if system != "Linux":
            self.install("swift", FAKE_SWIFT)
        if os.path.exists(self.path("swift.log")):
            os.remove(self.path("swift.log"))
        return self.run_process(["bash", self.path(checkout, WRAPPER), *arguments], STUB_HOME=self.scratch,
                                PKG_CONFIG_PATH="/the/caller/s", **environment)

    def called(self):
        """(PKG_CONFIG_PATH, arguments) of the one `swift` call."""
        path, *arguments = self.read("swift.log").splitlines()
        return path, arguments

    def assert_stops(self, result, expected):
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)
        self.assertFalse(os.path.exists(self.path("swift.log")), "swift ran")
        self.assertFalse(os.path.exists(self.path("other-swift.log")), "another swift ran")

    def test_linux_builds_with_a_directory_of_the_library_s_own(self):
        """The conda directory also holds GCC's runtime and zlib, which must reach neither compiler nor loader."""
        result = self.swift("build", "--build-tests", "-j", "2")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        directory, arguments = self.called()
        self.assertTrue(directory.startswith(os.path.realpath(self.path("checkout", ".build")) + "/sqlite-"), directory)
        self.assertEqual(arguments, ["build", PINNED, "--build-tests", "-j", "2", "-Xlinker",
                                     f"-rpath={directory}/lib"])
        held = sorted(os.path.relpath(os.path.join(where, name), directory)
                      for where, _, names in os.walk(directory) for name in names)
        self.assertEqual(held, ["include/sqlite3.h", "lib/libsqlite3.so", "lib/libsqlite3.so.0",
                                "lib/libsqlite3.so.3.55.0", "sqlite3.pc"])
        with open(os.path.join(directory, "sqlite3.pc"), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        self.assertIn(f"Libs: -L{directory}/lib -lsqlite3", lines)
        self.assertIn(f"Cflags: -I{directory}/include", lines)
        self.assertEqual([name for name in os.listdir(self.path("checkout", ".build")) if "new" in name], [])

    def test_the_directory_stays_until_the_library_changes(self):
        """Its path is in every compile command, so another one builds the package again."""
        self.swift("build")
        first, _ = self.called()
        stamp = os.stat(os.path.join(first, "sqlite3.pc")).st_mtime_ns
        self.swift("test", "--filter", "A b")
        second, arguments = self.called()
        self.assertEqual((second, arguments[:4]), (first, ["test", PINNED, "--filter", "A b"]))
        self.assertEqual(os.stat(os.path.join(first, "sqlite3.pc")).st_mtime_ns, stamp)
        self.write("installed/lib/libsqlite3.so.3.55.0", "another library\n")
        self.swift("build")
        self.assertNotEqual(self.called()[0], first)

    def test_without_the_library_it_stops_and_names_the_command(self):
        shutil.rmtree(self.path("installed"))
        result = self.swift("build")
        self.assert_stops(result, "is not installed here. Run: mise install conda:libsqlite\n")
        self.assertIn("::error::", result.stderr)
        self.assertIn("mise ERROR conda:libsqlite@3.55.0 not installed", result.stderr)

    def test_the_compiler_is_mise_s_or_none(self):
        """The first `swift` on PATH here is another."""
        self.assertEqual(self.swift("build").returncode, 0)
        self.assertFalse(os.path.exists(self.path("other-swift.log")))
        os.remove(self.path("toolchain", "usr", "bin", "swift"))
        self.assert_stops(self.swift("build"), "/usr/bin/swift. Run: mise install --force swift\n")
        shutil.rmtree(self.path("toolchain"))
        self.assert_stops(self.swift("build"), "The Swift that mise.lock names is not installed here. Run: mise install swift\n")

    def test_an_installation_without_the_header_or_the_library_is_named(self):
        for name in ("lib/libsqlite3.so", "include/sqlite3.h"):
            with self.subTest(missing=name):
                os.rename(self.path("installed", name), self.path("aside"))
                result = self.swift("build")
                self.assert_stops(result, f"::error::{self.path('installed')} has no {name}")
                self.assertIn("Run: mise install --force conda:libsqlite", result.stderr)
                self.assertNotIn("is not installed", result.stderr)
                self.assertFalse(os.path.exists(self.path("checkout", ".build")))
                os.rename(self.path("aside"), self.path("installed", name))

    def test_what_mise_says_beside_the_path_is_shown_and_is_no_part_of_it(self):
        """An unknown setting in a person's own configuration is a warning on stderr, and mise still answers."""
        self.swift("build")
        quiet, _ = self.called()
        result = self.swift("build", MISE_SAYS="WARN unknown field in ~/.config/mise/config.toml")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.called()[0], quiet)
        self.assertIn("mise WARN unknown field", result.stderr)

    def test_a_mise_that_cannot_answer_is_not_a_missing_library(self):
        result = self.swift("build", MISE_FAILS="1", MISE_SAYS="ERROR Config files in ~/watchword/mise.toml are not trusted.")
        self.assert_stops(result, "::error::mise cannot say where the Swift that mise.lock names is; its error is above")
        self.assertIn("are not trusted", result.stderr)
        self.assertNotIn("mise install", result.stderr)

    def test_a_checkout_whose_path_pkg_config_would_split_or_expand_is_refused(self):
        for name in ("a checkout", "it's", "check#out", "check$out", "a:b", "tab\there"):
            with self.subTest(name=name):
                self.check_out(name)
                self.assert_stops(self.swift("build", checkout=name), "SQLite's directory cannot be named to the compiler")
                self.assertFalse(os.path.exists(self.path(name, ".build")))
        self.check_out("über-check.out_2+a")
        self.assertEqual(self.swift("build", checkout="über-check.out_2+a").returncode, 0)

    def test_mise_is_asked_about_this_checkout_wherever_it_is_called_from(self):
        self.swift("build")
        checkout = os.path.realpath(self.path("checkout"))
        self.assertEqual(self.read("mise.log"), f"{checkout}: where swift\n{checkout}: where conda:libsqlite\n")

    def test_a_directory_that_was_changed_is_refused(self):
        self.swift("build")
        directory, _ = self.called()
        for name in ("include/sqlite3.h", "lib/libsqlite3.so.3.55.0", "sqlite3.pc"):
            with self.subTest(name=name):
                with open(os.path.join(directory, name), encoding="utf-8") as handle:
                    text = handle.read()
                with open(os.path.join(directory, name), "w", encoding="utf-8") as handle:
                    handle.write("something else\n")
                self.assert_stops(self.swift("build"), "is not the installed library. Run: mise run clean")
                with open(os.path.join(directory, name), "w", encoding="utf-8") as handle:
                    handle.write(text)

        self.write("other.so", "not the library\n")
        for name in ("libsqlite3.so", "libsqlite3.so.0"):
            with self.subTest(name=name, change="points elsewhere"):
                link = os.path.join(directory, "lib", name)
                os.remove(link)
                os.symlink(self.path("other.so"), link)
                self.assert_stops(self.swift("build"), "is not the installed library. Run: mise run clean")
                os.remove(link)
                self.assert_stops(self.swift("build"), "is not the installed library. Run: mise run clean")
                os.symlink("libsqlite3.so.3.55.0", link)
        self.assertEqual(self.swift("build").returncode, 0)

    def test_a_directory_with_something_more_in_it_is_refused(self):
        """The compiler and the loader look there first, for every header and library."""
        self.swift("build")
        directory, _ = self.called()
        for name in ("lib/libstdc++.so.6", "lib/libsqlite3.so.0.1", "include/stdio.h", ".hidden"):
            with self.subTest(name=name):
                self.write(os.path.join(directory, name), "planted\n")
                result = self.swift("build")
                self.assert_stops(result, "is not the installed library. Run: mise run clean")
                self.assertIn(name, result.stderr)
                os.remove(os.path.join(directory, name))
        os.symlink("/usr/include", os.path.join(directory, "include", "sys"))
        self.assert_stops(self.swift("build"), "is not the installed library. Run: mise run clean")
        os.remove(os.path.join(directory, "include", "sys"))
        # What a task that came second put inside it, before removing it (the race below).
        self.write(os.path.join(directory, "sqlite-new.Ab12Cd", "include", "sqlite3.h"), "the header\n")
        self.assertEqual(self.swift("build").returncode, 0)

    def test_a_task_that_loses_the_race_leaves_nothing_behind(self):
        """Another task's directory appears between the look and the rename, so `mv` puts this one inside it."""
        self.install("mv", '#!/bin/sh\nPATH="${PATH#*:}"\n[ -d "$2" ] || cp -R "$1" "$2"\nexec mv "$1" "$2"\n')
        result = self.swift("build")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        directory, _ = self.called()
        self.assertEqual(sorted(os.listdir(directory)), ["include", "lib", "sqlite3.pc"])
        self.assertEqual(os.listdir(os.path.dirname(directory)), [os.path.basename(directory)])

    def test_a_mac_s_build_is_left_as_it_is(self):
        """The SDK's SQLite and no flag for it. SwiftPM still reads the sqlite3.pc of a target no Apple platform uses;
        the one it finds names a library that does not exist, so one that did reach the linker would not link."""
        result = self.swift("test", "--parallel", system="Darwin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        directory, arguments = self.called()
        self.assertEqual(arguments, ["test", PINNED, "--parallel"])
        self.assertEqual(os.listdir(directory), ["sqlite3.pc"])
        with open(os.path.join(directory, "sqlite3.pc"), encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("-lwatchword-csqlite-is-for-linux\n", text)
        self.assertNotIn("-lsqlite3", text)
        self.assertFalse(os.path.exists(self.path("mise.log")), "a Mac needs no SQLite of mise's")

    def test_a_mac_s_file_is_replaced_whole(self):
        """Written in place, it is empty for a moment, and a task that starts then would read it so."""
        self.swift("build", system="Darwin")
        name = os.path.join(self.called()[0], "sqlite3.pc")
        with open(name, encoding="utf-8") as earlier:
            self.swift("build", system="Darwin")
            self.assertNotEqual(os.stat(name).st_ino, os.fstat(earlier.fileno()).st_ino)
            self.assertIn("-lwatchword-csqlite-is-for-linux\n", earlier.read())
        self.assertEqual(os.listdir(os.path.dirname(name)), ["sqlite3.pc"])

    def test_anything_else_is_refused(self):
        self.assert_stops(self.swift("build", system="FreeBSD"), "No SQLite is chosen for FreeBSD")
        for arguments in ((), ("run",), ("package", "clean")):
            self.assert_stops(self.swift(*arguments), "usage:")

    def test_swift_s_status_is_the_script_s(self):
        self.assertEqual(self.swift("test", STUB_STATUS="7").returncode, 7)


class EveryCallerTests(unittest.TestCase):
    """A script that builds with `swift` itself would find no SQLite on Linux, or the machine's."""

    BUILD = re.compile(r"""(?<![A-Za-z0-9_.-])swift["']?(?:\s+|,\s*["'])(?:build|test|run)\b(?!-| exited)""")
    # What a line may say of them: prose in backticks, a workflow input's description, and the wrapper by a variable.
    PROSE = re.compile(r"""`[^`]*`|\\`.*?\\`|^\s*description: .*|\bbash "\$swift\"""")

    def scripts(self):
        for top in (".github", "mise-tasks"):
            for where, _, names in os.walk(os.path.join(support.ROOT, top)):
                for name in names:
                    if "__pycache__" not in where and not name.endswith((".pyc", ".md")):
                        yield os.path.join(where, name)
        yield os.path.join(support.ROOT, "mise.toml")

    def found(self, text):
        """The lines of code, comments and quoted prose aside, that run `swift build`, `test` or `run`."""
        lines, docstring = [], False
        for line in text.splitlines():
            marks = line.count('\"\"\"')
            code = not docstring and not marks and not line.lstrip().startswith("#")
            docstring ^= marks % 2 == 1
            if code and self.BUILD.search(self.PROSE.sub("", line)):
                lines.append(line.strip())
        return lines

    def test_what_counts_as_a_build(self):
        for line in ("swift build", "  swift test --parallel", "run x swift build -c release", '"$BIN/swift" build', '"$swift" test',
                     '["swift", "test", "--skip-build"]', "/usr/bin/swift build", "timeout 5 swift run Tool"):
            self.assertEqual(self.found(line), [line.strip()], line)
        for line in ("# swift build", 'bash "$here/../swift.sh" build', "swift package dump-package", "swift --version",
                     "swift format lint", 'bash "$swift" build', 'echo "`swift build` failed"', "description = 'x'"):
            self.assertEqual(self.found(line), [], line)

    def test_every_script_goes_through_the_wrapper(self):
        callers = 0
        for path in self.scripts():
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            callers += "swift.sh" in text
            if not path.endswith(os.path.join("mise-tasks", "swift.sh")):
                with self.subTest(path=os.path.relpath(path, support.ROOT)):
                    self.assertEqual(self.found(text), [])
        self.assertGreaterEqual(callers, 7)

    def test_it_is_not_a_task(self):
        self.assertFalse(os.access(os.path.join(support.ROOT, WRAPPER), os.X_OK), "mise runs executable files")


if __name__ == "__main__":
    unittest.main()
