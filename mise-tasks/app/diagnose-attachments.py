"""Prints the text attachments `xcresulttool export attachments` wrote, for app:diagnose (data, not a task).

Usage: python3 -I diagnose-attachments.py <export directory> <bundle name>

Reads the export's manifest.json and prints every attachment that is text (a .txt name, or bytes that decode as
UTF-8 without NUL), one GitHub Actions group each, under its test's name. Each is cut to PER_ATTACHMENT lines and
the whole to TOTAL lines, so a runaway tree cannot bury the rest of the log. Never fails: the job has already failed.

A spindump (XCUITest takes one when a UI query times out, docs/04-test-plan.md §5) is too large to print whole. Of
it are printed: its header (the host's load, memory and the sampling window, HEADER_LINES), a table of the
CPU_TABLE processes with the most CPU time in it (what used the host's CPU then), and the blocks of the processes a
stall can sit in, each cut to its own number of lines: the app under test (`Process:` names starting with "Watchword", the
UI-test runner aside; what its main thread was doing says why it did not answer), the UI-test runner (whose waiter
did not return), SpringBoard and backboardd (which deliver its events and alerts) and testmanagerd (which carries the
query). Any other attachment too large or not text is named with its size, so a reader knows it is there.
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
HEADER_LINES = 45
CPU_TABLE = 15
PROCESS = re.compile(r"^Process:\s+(\S.*?)\s+\[\d+\]")
CPU_TIME = re.compile(r"^CPU Time:\s+([0-9.]+)s")


def spindump_lines(name):
    """How many lines of this process's block to print, or 0 to leave it out."""
    if name.startswith("Watchword"):
        return 200 if name.endswith("-Runner") else SPINDUMP_LINES
    return {"SpringBoard": 150, "backboardd": 120, "testmanagerd": 120}.get(name, 0)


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


def spindump(path):
    """(header lines, [(process line, [lines])] of the processes kept, [(cpu seconds, process line)]) of a spindump,
    or None if it is not one."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > SPINDUMP_MAX_BYTES:
            return None
        with open(path, "rb") as probe:
            compressed = probe.read(2) == b"\x1f\x8b"
        opener = gzip.open if compressed else open
        header = []
        found = []
        cpu = []
        current = None
        limit = 0
        process = None
        with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.rstrip("\n")
                match = PROCESS.match(line)
                if match:
                    process = line.strip()
                    limit = spindump_lines(match.group(1))
                    current = (line, []) if limit else None
                    if current:
                        found.append(current)
                    continue
                if process is None:
                    if len(header) < HEADER_LINES:
                        header.append(line)
                    continue
                time = CPU_TIME.match(line)
                if time:
                    cpu.append((float(time.group(1)), process))
                if current is not None and len(current[1]) < limit:
                    current[1].append(line)
        if process is None:
            return None
        cpu.sort(key=lambda entry: -entry[0])
        return header, found, cpu[:CPU_TABLE]
    except (OSError, EOFError, ValueError):
        return None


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
        text = text_of(path)
        if text is None:
            parsed = spindump(path)
            processes = parsed[1] if parsed else []
            if parsed:
                header, _, cpu = parsed
                print(f"::group::{bundle}: {test_name}: {name}: header, and the {len(cpu)} processes with most CPU")
                for line in header:
                    print(line)
                for seconds, process in cpu:
                    print(f"{seconds:10.3f}s  {process}")
                print("::endgroup::")
                printed += len(header) + len(cpu)
                shown += 1
            for process, lines in processes:
                budget = min(SPINDUMP_LINES, TOTAL - printed)
                if budget <= 0:
                    break
                count = min(budget, len(lines))
                print(f"::group::{bundle}: {test_name}: {name}: {process.strip()} (first {count} lines)")
                for line in lines[:count]:
                    print(line)
                print("::endgroup::")
                printed += count
                shown += 1
            if not parsed and os.path.isfile(path) and not os.path.islink(path):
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
