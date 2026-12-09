"""mise-tasks/app/diagnose-attachments.py against made-up `xcresulttool export attachments` directories.

What is at stake: when a UI test fails in CI, the element tree its helpers attach is the only account of why, and the
job log is the only place a reader without Xcode can see it. The helper must print every text attachment, skip
pictures, stay within its caps, and take nothing in the export on trust (it is a test run's output)."""

import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

HELPER = os.path.join(support.ROOT, "mise-tasks", "app", "diagnose-attachments.py")
SPINDUMP_ROWS = 600


class DiagnoseAttachmentsTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.export = self.directory.name

    def tearDown(self):
        self.directory.cleanup()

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

    def test_one_long_attachment_is_cut(self):
        self.write("tree.txt", "".join(f"line {n}\n" for n in range(1000)).encode())
        self.manifest([{"exportedFileName": "tree.txt", "suggestedHumanReadableName": "element tree.txt"}])
        output = self.run_helper()
        self.assertIn("line 299\n", output)
        self.assertNotIn("line 300\n", output)

    def test_names_outside_the_export_and_missing_files_are_ignored(self):
        outside = os.path.join(os.path.dirname(self.export), "outside.txt")
        self.manifest(
            [
                {"exportedFileName": "../outside.txt", "suggestedHumanReadableName": "escape.txt"},
                {"exportedFileName": "missing.txt", "suggestedHumanReadableName": "missing.txt"},
            ]
        )
        self.assertFalse(os.path.exists(outside))
        self.assertIn("no text attachments", self.run_helper())

    def spindump(self):
        lines = ["Date/Time:        2026-12-08 06:05:08 +0000", "Hardware model:   VirtualMac2,1", ""]
        lines += ["Process:          SpringBoard [101]", "CPU Time:         2.500s", "  Thread 0x1    1001 samples"]
        lines += ["  1001  springboard_frame", ""]
        lines += ["Process:          mediaanalysisd [55]", "CPU Time:         9.000s", "  1001  analysis_frame", ""]
        lines += ["Process:          testmanagerd [77]", "CPU Time:         0.100s"]
        lines += [f"  1001  testmanagerd_frame_{n}" for n in range(200)]
        lines += ["", "Process:          Watchword [29844]", "CPU Time:         0.564s"]
        lines += ["  Thread 0x2    DispatchQueue \"com.apple.main-thread\"(1)"]
        lines += [f"  1001  app_frame_{n}" for n in range(SPINDUMP_ROWS)]
        lines += ["", "Process:          WatchwordUITests-Runner [9767]", "  1001  runner_frame", ""]
        # Large enough that the whole is never printed as text.
        lines += [f"Process:          filler{n} [{n}]\n  frame" for n in range(80000)]
        return ("\n".join(lines) + "\n").encode()

    def test_a_spindump_prints_the_processes_a_stall_can_sit_in(self):
        self.write("spindump.txt", self.spindump())
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn(": spindump.txt: Process:          Watchword [29844]", output)
        self.assertIn('DispatchQueue "com.apple.main-thread"', output)
        self.assertIn("app_frame_397\n", output)
        self.assertNotIn("app_frame_398\n", output)
        # The runner, SpringBoard and testmanagerd too, each to its own cap; no other process's frames.
        self.assertIn("runner_frame", output)
        self.assertIn("springboard_frame", output)
        self.assertIn("testmanagerd_frame_118\n", output)
        self.assertNotIn("testmanagerd_frame_119\n", output)
        self.assertNotIn("analysis_frame", output)
        self.assertNotIn("filler", output)

    def test_a_spindump_s_header_and_its_busiest_processes_are_printed(self):
        self.write("spindump.txt", self.spindump())
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn("Hardware model:   VirtualMac2,1", output)
        start = output.index("processes with most CPU")
        table = output[start:output.index("::endgroup::", start)]
        busiest = [line.split("s  ", 1)[1] for line in table.splitlines() if line.strip()[:1].isdigit()]
        self.assertEqual(busiest[:4], ["Process:          mediaanalysisd [55]", "Process:          SpringBoard [101]",
                                       "Process:          Watchword [29844]", "Process:          testmanagerd [77]"])

    def test_a_spindump_with_none_of_the_named_processes_still_counts_as_shown(self):
        """Its header and CPU table are printed, so the log may not then say there were no text attachments (round 4
        reused the attachment count as a line count, and left it at 0 here)."""
        lines = ["Date/Time:        2026-12-08 06:05:08 +0000", "Hardware model:   VirtualMac2,1", ""]
        lines += ["Process:          mediaanalysisd [55]", "CPU Time:         9.000s", "  1001  analysis_frame", ""]
        lines += [f"Process:          filler{n} [{n}]\n  frame" for n in range(80000)]
        self.write("spindump.txt", ("\n".join(lines) + "\n").encode())
        self.manifest([{"exportedFileName": "spindump.txt", "suggestedHumanReadableName": "spindump.txt"}])
        output = self.run_helper()
        self.assertIn("Hardware model:   VirtualMac2,1", output)
        self.assertNotIn("no text attachments", output)

    def test_a_compressed_spindump_is_read_too(self):
        self.write("spindump.gz", gzip.compress(self.spindump()))
        self.manifest([{"exportedFileName": "spindump.gz", "suggestedHumanReadableName": "spindump"}])
        self.assertIn("app_frame_0\n", self.run_helper())

    def test_a_large_attachment_that_is_no_spindump_is_named(self):
        self.write("video.mp4", b"\0" * 1000)
        self.manifest([{"exportedFileName": "video.mp4", "suggestedHumanReadableName": "screen recording.mp4"}])
        output = self.run_helper()
        self.assertIn("attachment screen recording.mp4 (1000 bytes) not shown", output)
        self.assertIn("no text attachments", output)

    def test_an_unreadable_manifest_prints_nothing_and_succeeds(self):
        self.write("manifest.json", b"{not json")
        self.assertIn("no text attachments", self.run_helper())


if __name__ == "__main__":
    unittest.main()
