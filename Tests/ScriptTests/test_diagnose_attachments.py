"""mise-tasks/app/diagnose-attachments.py against made-up `xcresulttool export attachments` directories.

What is at stake: when a UI test fails in CI, the element tree its helpers attach is the only account of why, and the
job log is the only place a reader without Xcode can see it. The helper must print every text attachment, skip
pictures, stay within its caps, and take nothing in the export on trust (it is a test run's output)."""

import gzip
import json
import os
import subprocess
import sys
import types
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

HELPER = os.path.join(support.ROOT, "mise-tasks", "app", "diagnose-attachments.py")
SPINDUMP_ROWS = 600


class DiagnoseAttachmentsTests(unittest.TestCase):
    def setUp(self):
        self.export = support.linked_scratch(self.addCleanup, "watchword-script-test-attachments-")

    def write(self, name, data):
        with open(os.path.join(self.export, name), "wb") as handle:
            handle.write(data)

    def manifest(self, attachments, test="VaultSharingTests/testCreateRenameShareAndInvite()"):
        with open(os.path.join(self.export, "manifest.json"), "w", encoding="utf-8") as handle:
            json.dump([{"testIdentifier": test, "attachments": attachments}], handle)

    def run_helper(self):
        result = subprocess.run(
            [sys.executable, "-I", HELPER, self.export, "macOS"], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_text_attachments_are_printed_and_pictures_skipped(self):
        self.write("tree.txt", b"=== UI-test diagnostics: reveal vaults.add\ntarget vaults.add: frame {{1, 2}, {3, 4}}\n")
        self.write("screen.png", support.png(2, 2, lambda x, y: (x, y, 0)))
        self.manifest(
            [
                {"exportedFileName": "tree.txt", "suggestedHumanReadableName": "element tree: reveal vaults.add.txt"},
                {"exportedFileName": "screen.png", "suggestedHumanReadableName": "screen: reveal vaults.add.png"},
            ]
        )
        output = self.run_helper()
        self.assertIn("::group::macOS: VaultSharingTests/testCreateRenameShareAndInvite(): element tree", output)
        self.assertIn("target vaults.add: frame {{1, 2}, {3, 4}}", output)
        self.assertNotIn("PNG", output)
        self.assertIn("macOS: 1 picture(s) not shown (screenshots: the result bundle holds them)", output)

    def test_one_long_attachment_is_cut(self):
        self.write("tree.txt", "".join(f"line {n}\n" for n in range(1000)).encode())
        self.manifest([{"exportedFileName": "tree.txt", "suggestedHumanReadableName": "element tree.txt"}])
        output = self.run_helper()
        self.assertIn("line 299\n", output)
        self.assertNotIn("line 300\n", output)

    def test_names_outside_the_export_are_skipped_and_missing_files_named(self):
        outside = os.path.join(os.path.dirname(self.export), "outside.txt")
        with open(outside, "w", encoding="utf-8") as handle:
            handle.write("outside the export\n")
        self.addCleanup(os.remove, outside)
        self.manifest(
            [
                {"exportedFileName": "../outside.txt", "suggestedHumanReadableName": "escape.txt"},
                {"exportedFileName": "missing.txt", "suggestedHumanReadableName": "missing.txt"},
            ]
        )
        output = self.run_helper()
        self.assertNotIn("outside the export", output)
        self.assertIn("macOS: 1 manifest entry not in the expected form, skipped", output)
        self.assertIn("attachment missing.txt is listed, but its file is missing or not a plain file", output)
        self.assertIn("no attachment printed; each one listed is named or counted above", output)
        self.assertNotIn("lists no attachments", output)

    def spindump(self, filler=80000, app=True):
        # The header of macOS's spindump: a `Date/Time:` line first, then `Steps:` (the sample count) before the first
        # `Process:` line, which is what the helper recognises a spindump by.
        lines = ["Date/Time:        2026-12-08 06:05:08.123 +0000", "End time:         2026-12-08 06:05:18.130 +0000"]
        lines += ["OS Version:       macOS 27.0 (Build 27A100)", "Architecture:     arm64e", "Report Version:   60", ""]
        lines += ["Command:          spindump", "Path:             /usr/sbin/spindump", ""]
        lines += ["Duration:         10.01s", "Steps:            1001 (10ms sampling interval)", ""]
        lines += ["Process:          SpringBoard [101]", "  Thread 0x1    1001 samples"]
        lines += ["  1001  springboard_frame", ""]
        if app:
            lines += ["Process:          Watchword [29844]"]
            lines += ['  Thread 0x2    DispatchQueue "com.apple.main-thread"(1)']
            lines += [f"  1001  app_frame_{n}" for n in range(SPINDUMP_ROWS)]
        lines += ["", "Process:          WatchwordUITests-Runner [9767]", "  1001  runner_frame", ""]
        # Large enough that the whole is never printed as text.
        lines += [f"Process:          filler{n} [{n}]\n  frame" for n in range(filler)]
        return ("\n".join(lines) + "\n").encode()

    def test_a_spindump_prints_the_app_processes_only(self):
        self.write("spindump.txt", self.spindump())
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn(": spindump.txt: Process:          Watchword [29844]", output)
        self.assertIn('DispatchQueue "com.apple.main-thread"', output)
        self.assertIn("app_frame_398\n", output)
        self.assertNotIn("app_frame_399\n", output)
        self.assertNotIn("springboard_frame", output)
        self.assertNotIn("runner_frame", output)
        self.assertNotIn("filler", output)

    def test_a_small_spindump_that_is_text_prints_the_app_processes_only(self):
        self.write("spindump.txt", self.spindump(filler=0))
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn(": spindump.txt: Process:          Watchword [29844]", output)
        self.assertIn("app_frame_0\n", output)
        self.assertNotIn("Date/Time", output)
        self.assertNotIn("springboard_frame", output)
        self.assertNotIn("runner_frame", output)

    def test_a_compressed_spindump_is_read_too(self):
        self.write("spindump.gz", gzip.compress(self.spindump()))
        self.manifest([{"exportedFileName": "spindump.gz", "suggestedHumanReadableName": "spindump"}])
        self.assertIn("app_frame_0\n", self.run_helper())

    def test_a_small_spindump_with_no_app_process_is_named_not_printed(self):
        # Taken after the app had gone: its text is the header and other processes, which say nothing of the app.
        self.write("spindump.txt", self.spindump(filler=0, app=False))
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn("attachment spindump.txt (", output)
        self.assertIn("is a spindump with no process of the app under test in it; not shown", output)
        self.assertIn("no attachment printed; each one listed is named or counted above", output)
        self.assertNotIn("lists no attachments", output)
        self.assertNotIn("Date/Time", output)
        self.assertNotIn("springboard_frame", output)
        self.assertNotIn("runner_frame", output)

    def test_a_crash_report_naming_the_app_is_printed_as_text_from_its_first_line(self):
        # A legacy-format crash report names its process on its fourth line, before its `Date/Time:`, and has no
        # `Steps:`: it is no spindump, and is printed whole, from its first line.
        report = [
            "Incident Identifier: 3F0E4B6C-0000-4000-8000-000000000001",
            "CrashReporter Key:   0123456789abcdef",
            "Hardware Model:      iPhone17,1",
            "Process:               Watchword [29844]",
            "Path:                  /private/var/containers/Bundle/Application/Watchword.app/Watchword",
            "Identifier:            app.watchword",
            "Date/Time:             2026-12-08 06:05:08.123 +0000",
            "Report Version:        104",
            "",
            "Exception Type:  EXC_CRASH (SIGABRT)",
            "Thread 0 Crashed:",
            "0   libsystem_kernel.dylib  0x1 __pthread_kill + 8",
        ]
        self.write("crash.txt", ("\n".join(report) + "\n").encode())
        self.manifest([{"exportedFileName": "crash.txt", "suggestedHumanReadableName": "crash report.txt"}])
        output = self.run_helper()
        self.assertIn(": crash report.txt (12 lines, first 12 shown)", output)
        for line in report:
            self.assertIn(line + "\n", output)
        self.assertNotIn("spindump", output)

    def test_a_log_with_a_date_and_process_lines_but_no_steps_is_printed_as_text(self):
        # `Date/Time:` alone is no spindump's header: a log that quotes one and a `Process:` line is printed whole.
        log = ["UI-test note: a query stalled", "Date/Time:        2026-12-08 06:05:08 +0000"]
        log += ["Process:          Watchword [29844]", "  1001  app_frame_0", "UI-test note: the step failed"]
        self.write("log.txt", ("\n".join(log) + "\n").encode())
        self.manifest([{"exportedFileName": "log.txt", "suggestedHumanReadableName": "runner log.txt"}])
        output = self.run_helper()
        self.assertIn(": runner log.txt (5 lines, first 5 shown)", output)
        self.assertIn("UI-test note: a query stalled\n", output)

    def test_a_corrupt_compressed_attachment_is_named_and_the_rest_still_printed(self):
        # Damaged deflate data raises zlib.error, which once stopped the helper and every attachment after it.
        corrupt = bytearray(gzip.compress(self.spindump()))
        corrupt[10:20] = b"\xff" * 10
        with self.assertRaises(zlib.error):
            gzip.decompress(bytes(corrupt))
        self.write("spindump.gz", bytes(corrupt))
        self.write("tree.txt", b"target vaults.add: frame {{1, 2}, {3, 4}}\n")
        self.manifest(
            [
                {"exportedFileName": "spindump.gz", "suggestedHumanReadableName": "spindump"},
                {"exportedFileName": "tree.txt", "suggestedHumanReadableName": "element tree.txt"},
            ]
        )
        output = self.run_helper()
        self.assertIn(f"attachment spindump ({len(corrupt)} bytes) not shown: not text", output)
        self.assertIn("target vaults.add: frame {{1, 2}, {3, 4}}", output)

    def test_a_truncated_compressed_spindump_prints_what_was_read(self):
        # A gzip cut short raises EOFError at its end, after the app's process has been read: that stands.
        whole = gzip.compress(self.spindump())
        self.write("spindump.gz", whole[: len(whole) // 2])
        self.manifest([{"exportedFileName": "spindump.gz", "suggestedHumanReadableName": "spindump"}])
        output = self.run_helper()
        self.assertIn(": spindump: Process:          Watchword [29844] (first 400 lines)", output)
        self.assertIn("app_frame_0\n", output)
        self.assertIn("app_frame_398\n", output)
        self.assertIn("the spindump ends early or is damaged; nothing after that point was read", output)
        self.assertNotIn("springboard_frame", output)

    def test_a_spindump_cut_short_before_the_app_process_says_so_once(self):
        # The header is read, then the stream ends inside the filler, before the app's process.
        tail = '\nProcess:          Watchword [29844]\n  1001  app_frame_late\n'.encode()
        whole = gzip.compress(self.spindump(app=False) + tail)
        self.write("spindump.gz", whole[: len(whole) // 2])
        self.manifest([{"exportedFileName": "spindump.gz", "suggestedHumanReadableName": "spindump"}])
        output = self.run_helper()
        self.assertIn("ends early or is damaged before any process of the app was read; not shown", output)
        self.assertNotIn("no process of the app under test in it", output)
        self.assertNotIn("nothing after that point was read", output)
        self.assertNotIn("app_frame_late", output)
        self.assertIn("macOS: no attachment printed; each one listed is named or counted above", output)
        self.assertNotIn("lists no attachments", output)

    def test_app_processes_past_the_line_budget_are_counted_in_a_warning(self):
        lines = ["Date/Time:        2026-12-08 06:05:08.123 +0000", "Steps:            1001", ""]
        for n in range(9):
            lines += [f"Process:          Watchword [{100 + n}]"]
            lines += [f"  1001  frame_{n}_{k}" for k in range(SPINDUMP_ROWS)]
        self.write("spindump.txt", ("\n".join(lines) + "\n").encode())
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn("Process:          Watchword [107] (first 200 lines)", output)
        self.assertNotIn("frame_8_0\n", output)
        self.assertIn("::warning::", output)
        self.assertIn("1 more process(es) of the app not shown (over 3000 lines)", output)

    def budget_filling_spindump(self):
        # Eight processes of the app: seven of SPINDUMP_LINES and the eighth cut to 200, exactly TOTAL lines.
        lines = ["Date/Time:        2026-12-08 06:05:08.123 +0000", "Steps:            1001", ""]
        for n in range(8):
            lines += [f"Process:          Watchword [{100 + n}]"]
            lines += [f"  1001  frame_{n}_{k}" for k in range(SPINDUMP_ROWS)]
        return ("\n".join(lines) + "\n").encode()

    def test_a_picture_after_the_line_budget_is_spent_is_counted_as_a_picture(self):
        # XCUITest's failure screenshot after a spindump that used every line: counted as a picture, wherever it comes,
        # and not as an attachment the budget left unshown.
        self.write("spindump.txt", self.budget_filling_spindump())
        self.write("screen.png", support.png(2, 2, lambda x, y: (x, y, 0)))
        self.manifest(
            [
                {"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"},
                {"exportedFileName": "screen.png", "suggestedHumanReadableName": "kXCTAttachmentLegacyScreenImage.png"},
            ]
        )
        output = self.run_helper()
        self.assertIn("Process:          Watchword [107] (first 200 lines)", output)
        self.assertIn("macOS: 1 picture(s) not shown (screenshots: the result bundle holds them)", output)
        self.assertNotIn("::warning::", output)
        self.assertNotIn("more attachment(s)", output)

    def test_attachments_after_the_line_budget_is_spent_are_counted_once(self):
        self.write("spindump.txt", self.budget_filling_spindump())
        self.write("tree.txt", b"late tree line\n")
        self.write("video.mp4", b"\0" * 1000)
        self.write("screen.png", support.png(2, 2, lambda x, y: (x, y, 0)))
        self.manifest(
            [
                {"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"},
                {"exportedFileName": "tree.txt", "suggestedHumanReadableName": "element tree.txt"},
                {"exportedFileName": "screen.png", "suggestedHumanReadableName": "screen.png"},
                {"exportedFileName": "video.mp4", "suggestedHumanReadableName": "screen recording.mp4"},
            ]
        )
        output = self.run_helper()
        self.assertEqual(output.count("::warning::"), 1, output[-2000:])
        self.assertIn("::warning::macOS: 2 more attachment(s) not shown (over 3000 lines)", output)
        self.assertNotIn("late tree line", output)
        self.assertNotIn("screen recording.mp4", output)
        last = output.rstrip("\n").splitlines()[-1]
        self.assertEqual(last, "::warning::macOS: 2 more attachment(s) not shown (over 3000 lines)")

    def test_a_missing_file_after_the_line_budget_is_spent_is_not_counted(self):
        self.write("spindump.txt", self.budget_filling_spindump())
        self.manifest(
            [
                {"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"},
                {"exportedFileName": "missing.txt", "suggestedHumanReadableName": "missing.txt"},
            ]
        )
        output = self.run_helper()
        self.assertNotIn("::warning::", output)
        self.assertNotIn("more attachment(s)", output)
        self.assertIn("attachment missing.txt is listed, but its file is missing or not a plain file", output)

    def test_a_picture_is_known_by_its_bytes_whatever_its_names(self):
        # The repository's own failure screenshot is named "screen: <reason>", with no extension.
        self.write("screen_1", support.png(2, 2, lambda x, y: (x, y, 0)))
        self.manifest([{"exportedFileName": "screen_1", "suggestedHumanReadableName": "screen: reveal vaults.add"}])
        output = self.run_helper()
        self.assertNotIn("screen: reveal vaults.add", output)
        self.assertIn("macOS: 1 picture(s) not shown (screenshots: the result bundle holds them)", output)

    def test_a_text_named_attachment_holding_a_nul_is_named_not_printed(self):
        self.write("tree.txt", b"tree\0line\n")
        self.manifest([{"exportedFileName": "tree.txt", "suggestedHumanReadableName": "element tree.txt"}])
        output = self.run_helper()
        self.assertIn("attachment element tree.txt (10 bytes) not shown: not text", output)

    def test_a_text_attachment_over_the_size_limit_is_named(self):
        self.write("log.txt", b"a line of log\n" * ((3 << 20) // 14))
        self.manifest([{"exportedFileName": "log.txt", "suggestedHumanReadableName": "log.txt"}])
        output = self.run_helper()
        self.assertIn("attachment log.txt (", output)
        self.assertIn("not shown: too large", output)
        self.assertIn("no attachment printed; each one listed is named or counted above", output)
        self.assertNotIn("lists no attachments", output)
        self.assertNotIn("a line of log", output)

    def test_an_attachment_that_is_not_text_is_named(self):
        self.write("video.mp4", b"\0" * 1000)
        self.manifest([{"exportedFileName": "video.mp4", "suggestedHumanReadableName": "screen recording.mp4"}])
        output = self.run_helper()
        self.assertIn("attachment screen recording.mp4 (1000 bytes) not shown", output)
        self.assertIn("no attachment printed; each one listed is named or counted above", output)

    def test_an_unreadable_manifest_is_a_warning_not_an_absence(self):
        self.write("manifest.json", b"{not json")
        output = self.run_helper()
        self.assertIn("::warning::macOS: manifest.json could not be read; no attachment was looked at", output)
        self.assertNotIn("lists no attachments", output)

    def test_a_manifest_that_is_not_a_list_is_a_warning(self):
        self.write("manifest.json", json.dumps({"tests": []}).encode())
        output = self.run_helper()
        self.assertIn("::warning::macOS: manifest.json is not a list of tests; no attachment was looked at", output)
        self.assertNotIn("lists no attachments", output)

    def test_attachments_that_are_not_a_list_are_skipped_and_the_rest_printed(self):
        self.write("tree.txt", b"tree line\n")
        manifest = [
            {"testIdentifier": "A/testOne()", "attachments": 5},
            {"testIdentifier": "B/testTwo()", "attachments": [{"exportedFileName": "tree.txt"}]},
        ]
        self.write("manifest.json", json.dumps(manifest).encode())
        output = self.run_helper()
        self.assertIn("macOS: 1 manifest entry not in the expected form, skipped", output)
        self.assertIn("tree line\n", output)
        self.assertNotIn("Traceback", output)

    def test_an_unexpected_error_ends_in_a_warning_and_success(self):
        # The error is injected, not provoked by an input: which inputs raise something the helper does not expect
        # changes with Python and the machine (3.14 and later bound recursion by the stack they have, so JSON nested
        # 100,000 deep is a RecursionError under a small stack and an ordinary ValueError under a larger one). The
        # helper runs as the script it is, with a json.load that raises.
        self.manifest([])
        wrapper = (
            "import json, runpy, sys\n"
            "def load(handle):\n"
            "    raise LookupError('injected')\n"
            "json.load = load\n"
            "sys.argv = sys.argv[1:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", wrapper, HELPER, self.export, "macOS"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout, "::warning::macOS: the attachment helper stopped on an unexpected LookupError\n"
        )

    def test_a_deeply_nested_manifest_ends_in_a_warning_and_success(self):
        # Whichever error this Python raises for it, the step ends in one warning.
        self.write("manifest.json", b"[" * 100000)
        output = self.run_helper()
        self.assertRegex(output, r"\A::warning::macOS: [^\n]+\n\Z")

    def test_jpeg_and_heic_pictures_are_skipped_whatever_their_names(self):
        self.write("photo.bin", b"\xff\xd8\xff\xe0" + b"\0" * 64)
        self.write("image.bin", b"\0\0\0\x18ftypheic" + b"\0" * 64)
        self.manifest(
            [
                {"exportedFileName": "photo.bin", "suggestedHumanReadableName": "photo"},
                {"exportedFileName": "image.bin", "suggestedHumanReadableName": "image"},
            ]
        )
        output = self.run_helper()
        self.assertNotIn("attachment photo", output)
        self.assertNotIn("attachment image", output)
        self.assertIn("macOS: 2 picture(s) not shown", output)

    def test_text_that_reads_like_a_heif_header_after_two_letters_is_printed(self):
        # A HEIF picture begins with its box size, whose first two bytes are NUL; text cannot, so text holding "ftyp"
        # and a brand at the same offsets is still text.
        self.write("notes.txt", b"abcdftypheic is the brand of a HEIC picture\n")
        self.manifest([{"exportedFileName": "notes.txt", "suggestedHumanReadableName": "notes.txt"}])
        output = self.run_helper()
        self.assertIn("abcdftypheic is the brand of a HEIC picture", output)
        self.assertNotIn("picture(s) not shown", output)

    def test_a_spindump_header_is_read_within_its_first_lines_only(self):
        # HEADER_LINES lines before the first `Process:` line are a header; one more and the file is read as text.
        def dump(header_lines):
            lines = ["Date/Time:        2026-12-08 06:05:08.123 +0000", "Steps:            1001"]
            lines += [f"Note:             {n}" for n in range(header_lines - len(lines))]
            lines += ["Process:          Watchword [29844]", "  1001  app_frame_0", ""]
            return ("\n".join(lines) + "\n").encode()

        self.write("spindump.txt", dump(200))
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn(": spindump.txt: Process:          Watchword [29844]", output)
        self.assertNotIn("Note:", output)
        self.write("spindump.txt", dump(201))
        output = self.run_helper()
        self.assertNotIn(": spindump.txt: Process:          Watchword [29844]", output)
        self.assertIn("Note:             0", output)

    def test_a_link_in_the_export_is_never_followed(self):
        # The export is a test run's output: a link in it to a file outside must not bring that file into the log.
        outside = os.path.join(os.path.dirname(self.export), "secret-outside.txt")
        with open(outside, "w", encoding="utf-8") as handle:
            handle.write("text outside the export\n")
        self.addCleanup(os.remove, outside)
        os.symlink(outside, os.path.join(self.export, "tree.txt"))
        self.manifest([{"exportedFileName": "tree.txt", "suggestedHumanReadableName": "element tree.txt"}])
        output = self.run_helper()
        self.assertNotIn("text outside the export", output)
        self.assertIn("attachment element tree.txt is listed, but its file is missing or not a plain file", output)
        # Named, so counted: the closing line must not then say the manifest lists none (review of PR #33, r17, L3).
        self.assertIn("macOS: no attachment printed; each one listed is named or counted above", output)
        self.assertNotIn("lists no attachments", output)

    def test_null_attachments_are_none_not_a_skipped_entry(self):
        self.write("manifest.json", json.dumps([{"testIdentifier": "A/testOne()", "attachments": None}]).encode())
        output = self.run_helper()
        self.assertNotIn("not in the expected form", output)
        self.assertIn("macOS: the manifest lists no attachments", output)

    def test_an_empty_manifest_lists_no_attachments(self):
        self.write("manifest.json", b"[]")
        output = self.run_helper()
        self.assertEqual(output, "macOS: the manifest lists no attachments\n")

    def test_only_pictures_are_counted_and_the_closing_line_says_so(self):
        self.write("screen.png", support.png(2, 2, lambda x, y: (x, y, 0)))
        self.manifest([{"exportedFileName": "screen.png", "suggestedHumanReadableName": "screen.png"}])
        output = self.run_helper()
        self.assertIn("macOS: 1 picture(s) not shown", output)
        self.assertIn("no attachment printed; each one listed is named or counted above", output)
        self.assertNotIn("lists no attachments", output)

    def test_a_file_that_cannot_be_read_says_so(self):
        # As root a mode cannot make a file unreadable, so the helper's own open is made to fail. Its source is run
        # into a fresh module, not imported, so no bytecode is written beside the task's scripts.
        helper = types.ModuleType("diagnose_attachments")
        with open(HELPER, encoding="utf-8") as handle:
            exec(compile(handle.read(), HELPER, "exec"), helper.__dict__)
        self.write("tree.txt", b"tree line\n")

        def refuse(*arguments, **keywords):
            raise PermissionError("refused")

        helper.open = refuse
        self.assertEqual(helper.read_text(os.path.join(self.export, "tree.txt")), (None, "could not be read"))

    def test_text_whose_name_ends_like_a_picture_is_printed(self):
        self.write("notes.png", b"hello from a text file\n")
        self.manifest([{"exportedFileName": "notes.png", "suggestedHumanReadableName": "notes.png"}])
        self.assertIn("hello from a text file\n", self.run_helper())


if __name__ == "__main__":
    unittest.main()
