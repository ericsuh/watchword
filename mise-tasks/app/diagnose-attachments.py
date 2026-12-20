"""Prints the text attachments `xcresulttool export attachments` wrote, for app:diagnose (data, not a task).

Usage: python3 -I diagnose-attachments.py <export directory> <bundle name>

Reads the export's manifest.json and prints every attachment that is text (a .txt name, or bytes that decode as
UTF-8 without NUL), one GitHub Actions group each, under its test's name. Each is cut to PER_ATTACHMENT lines and
the whole to TOTAL lines, so a runaway tree cannot bury the rest of the log. Never fails: the job has already failed.

A spindump (XCUITest takes one when a UI query times out, docs/04-test-plan.md §5), of any size, is never printed
whole: of it, only the processes of the app under test are printed (`Process:` blocks whose name starts with
"Watchword", the UI-test runner aside), SPINDUMP_LINES lines each, since what the app's main thread was doing is what
says why it did not answer the query. Any other attachment too large or not text is named with its size, so a reader
knows it is there.
"""

import gzip
import json
import os
import re
import sys

PER_ATTACHMENT = 300
TOTAL = 3000
MAX_BYTES = 2 << 20
SPINDUMP_LINES = 400
SPINDUMP_MAX_BYTES = 256 << 20
PROCESS = re.compile(r"^Process:\s+(\S.*?)\s+\[\d+\]")


def text_of(path):
    """The file's text, or None if it is not text (an image, a binary) or too large to be worth reading."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def app_processes(path):
    """[(process line, [lines])] of a spindump's app processes, each cut to SPINDUMP_LINES; [] if it is not one."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > SPINDUMP_MAX_BYTES:
            return []
        with open(path, "rb") as probe:
            compressed = probe.read(2) == b"\x1f\x8b"
        opener = gzip.open if compressed else open
        found = []
        current = None
        with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.rstrip("\n")
                match = PROCESS.match(line)
                if match:
                    name = match.group(1)
                    keep = name.startswith("Watchword") and not name.endswith("-Runner")
                    current = (line, []) if keep else None
                    if current:
                        found.append(current)
                elif current is not None and len(current[1]) < SPINDUMP_LINES:
                    current[1].append(line)
        return found
    except (OSError, EOFError, ValueError):
        return []


def entries(export_dir):
    """[(test name, attachment name, path)] from the manifest, keeping only plain files inside export_dir."""
    try:
        with open(os.path.join(export_dir, "manifest.json"), encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, ValueError):
        return []
    found = []
    for test in manifest if isinstance(manifest, list) else []:
        if not isinstance(test, dict):
            continue
        test_name = test.get("testIdentifier") or test.get("testName") or "a test"
        for attachment in test.get("attachments", []) or []:
            if not isinstance(attachment, dict):
                continue
            exported = attachment.get("exportedFileName")
            if not isinstance(exported, str) or os.path.basename(exported) != exported or exported in ("", ".", ".."):
                continue
            name = attachment.get("suggestedHumanReadableName") or exported
            found.append((str(test_name), str(name), os.path.join(export_dir, exported)))
    return found


def main(arguments):
    if len(arguments) != 2:
        print("usage: diagnose-attachments.py <export directory> <bundle name>")
        return 0
    export_dir, bundle = arguments
    printed = 0
    shown = 0
    for test_name, name, path in entries(export_dir):
        if printed >= TOTAL:
            print(f"::warning::{bundle}: more text attachments not shown (over {TOTAL} lines)")
            break
        if name.lower().endswith((".png", ".jpg", ".jpeg", ".heic")):
            continue
        # A spindump first, whatever its size: a small one is text too, and its first lines are its header and other
        # processes, not the app's thread.
        processes = app_processes(path)
        text = None if processes else text_of(path)
        if processes or text is None:
            for process, lines in processes:
                budget = min(SPINDUMP_LINES, TOTAL - printed)
                if budget <= 0:
                    break
                print(f"::group::{bundle}: {test_name}: {name}: {process.strip()} (first {min(budget, len(lines))} lines)")
                for line in lines[:budget]:
                    print(line)
                print("::endgroup::")
                printed += min(budget, len(lines))
                shown += 1
            if not processes and os.path.isfile(path) and not os.path.islink(path):
                size = os.path.getsize(path)
                print(f"{bundle}: {test_name}: attachment {name} ({size} bytes) not shown: not text, or too large")
            continue
        lines = text.splitlines()
        budget = min(PER_ATTACHMENT, TOTAL - printed)
        print(f"::group::{bundle}: {test_name}: {name} ({len(lines)} lines, first {min(budget, len(lines))} shown)")
        for line in lines[:budget]:
            print(line)
        print("::endgroup::")
        printed += min(budget, len(lines))
        shown += 1
    if shown == 0:
        print(f"{bundle}: no text attachments in the failed tests")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
