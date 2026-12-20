"""Prints the text attachments `xcresulttool export attachments` wrote, for app:diagnose (data, not a task).

Usage: python3 -I diagnose-attachments.py <export directory> <bundle name>

Reads the export's manifest.json and prints every attachment that is text (at most MAX_BYTES, decoding as UTF-8 with
no NUL, whatever its name), one GitHub Actions group each, under its test's name. Each is cut to PER_ATTACHMENT lines
(a spindump to SPINDUMP_LINES for each process of the app, below) and the whole to TOTAL lines, so a runaway tree
cannot bury the rest of the log. Never fails: the job has already failed.

A spindump (XCUITest attaches one when a UI query times out; docs/04-test-plan.md §5, the diagnose step), of any size up
to SPINDUMP_MAX_BYTES, is never printed whole (a larger one is read as any other attachment: named as too large): of it,
only the processes of the app under test are printed (`Process:` blocks whose name starts with "Watchword", the UI-test
runner aside), SPINDUMP_LINES lines each, since what the app's main thread was doing is what says why it did not answer
the query. A spindump with no such process (one taken after the app had gone), small or large, prints one line saying
so, with its size, and none of its text. A spindump that ends early or is damaged (a truncated or corrupt gzip) prints
the app's processes read before that, and a line saying it was cut short (or, with none read, one line saying that and
nothing more). App processes past the TOTAL lines are counted in a warning.

Where nothing was printed, a last line says how many attachments were named and not shown, or, with none named either,
that the failed tests had no text attachments.

A file is a spindump only by its header, the lines before its first `Process:` line, within its first HEADER_LINES
lines: that header must hold a `Date/Time:` line and a `Steps:` line (spindump's sample count). The form is that of
macOS's spindump; no XCUITest attachment has yet been read against it, so a spindump in another form is read as any
other attachment (printed from its first line if small enough and text, else named with its size). A crash report
names its process (its fourth line) before its `Date/Time:` line and has no `Steps:`, and a log that quotes a
`Process:` line has neither, so both are read as text, from their first line, as before spindumps were read. Any
other attachment too large or not text is named with its size, so a reader knows it is there. Pictures (by the ending
of the name shown or of the exported file's name: .png, .jpg, .jpeg, .heic) are skipped, never named or counted, and so
is an entry whose file is missing or not a plain file. Once TOTAL lines are printed, no further attachment is read:
those left, pictures and missing files aside, are counted in one warning at the end.
"""

import gzip
import json
import os
import re
import sys
import zlib

PER_ATTACHMENT = 300
TOTAL = 3000
MAX_BYTES = 2 << 20
SPINDUMP_LINES = 400
SPINDUMP_MAX_BYTES = 256 << 20
HEADER_LINES = 200
PROCESS = re.compile(r"^Process:\s+(\S.*?)\s+\[\d+\]")
HEADER_FIELD = re.compile(r"^(Date/Time|Steps):\s")
PICTURES = (".png", ".jpg", ".jpeg", ".heic")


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


def spindump_of(path):
    """(processes, cut short) if the file is a spindump, else None.

    processes is [(process line, [lines])] of the app's processes, each cut to SPINDUMP_LINES; cut short says the file
    ended early or was damaged (a truncated or corrupt gzip) after its header, in which case processes holds what was
    read before that. A file that cannot be opened, or fails before its header is recognised, is no spindump here.
    """
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > SPINDUMP_MAX_BYTES:
            return None
        with open(path, "rb") as probe:
            compressed = probe.read(2) == b"\x1f\x8b"
        opener = gzip.open if compressed else open
        handle = opener(path, "rt", encoding="utf-8", errors="replace")
    except OSError:
        return None
    found = []
    header = set()
    recognised = False
    current = None
    try:
        with handle:
            for number, line in enumerate(handle):
                line = line.rstrip("\n")
                match = PROCESS.match(line)
                if not recognised:
                    if match is None:
                        if number >= HEADER_LINES:
                            return None
                        field = HEADER_FIELD.match(line)
                        if field:
                            header.add(field.group(1))
                        continue
                    if header != {"Date/Time", "Steps"}:
                        return None
                    recognised = True
                if match:
                    name = match.group(1)
                    keep = name.startswith("Watchword") and not name.endswith("-Runner")
                    current = (line, []) if keep else None
                    if current:
                        found.append(current)
                elif current is not None and len(current[1]) < SPINDUMP_LINES:
                    current[1].append(line)
    except (OSError, EOFError, ValueError, zlib.error):
        # gzip raises EOFError for a stream cut short, zlib.error for damaged deflate data and OSError (BadGzipFile)
        # for a bad header or checksum: what was read before it stands, once the header was a spindump's.
        return (found, True) if recognised else None
    return (found, False) if recognised else None


def size_of(path):
    """The file's size in bytes, or None for a link or anything that is not a plain file."""
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        return os.path.getsize(path)
    except OSError:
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
    named = 0
    unread = 0
    for test_name, name, path in entries(export_dir):
        if name.lower().endswith(PICTURES) or os.path.basename(path).lower().endswith(PICTURES):
            continue
        if printed >= TOTAL:
            # Only what could have been read counts: a missing file or a link prints nothing within the budget either.
            if size_of(path) is not None:
                unread += 1
            continue
        # A spindump first, whatever its size: a small one is text too, and its first lines are its header and other
        # processes, not the app's thread.
        spindump = spindump_of(path)
        if spindump is not None:
            processes, cut_short = spindump
            unprinted = 0
            for process, lines in processes:
                budget = min(SPINDUMP_LINES, TOTAL - printed)
                if budget <= 0:
                    unprinted += 1
                    continue
                shown_lines = min(budget, len(lines))
                print(f"::group::{bundle}: {test_name}: {name}: {process.strip()} (first {shown_lines} lines)")
                for line in lines[:budget]:
                    print(line)
                print("::endgroup::")
                printed += shown_lines
                shown += 1
            about = f"{bundle}: {test_name}: attachment {name} ({size_of(path)} bytes)"
            if unprinted:
                print(f"::warning::{about}: {unprinted} more process(es) of the app not shown (over {TOTAL} lines)")
            if not processes and cut_short:
                print(f"{about} is a spindump that ends early or is damaged before any process of the app was read;"
                      " not shown")
                named += 1
            elif not processes:
                print(f"{about} is a spindump with no process of the app under test in it; not shown")
                named += 1
            elif cut_short:
                print(f"{about}: the spindump ends early or is damaged; nothing after that point was read")
            continue
        text = text_of(path)
        if text is None:
            size = size_of(path)
            if size is not None:
                print(f"{bundle}: {test_name}: attachment {name} ({size} bytes) not shown: not text, or too large")
                named += 1
            continue
        lines = text.splitlines()
        budget = min(PER_ATTACHMENT, TOTAL - printed)
        print(f"::group::{bundle}: {test_name}: {name} ({len(lines)} lines, first {min(budget, len(lines))} shown)")
        for line in lines[:budget]:
            print(line)
        print("::endgroup::")
        printed += min(budget, len(lines))
        shown += 1
    if unread:
        print(f"::warning::{bundle}: {unread} more attachment(s) not read (over {TOTAL} lines)")
    if shown == 0 and named:
        print(f"{bundle}: nothing of the failed tests' attachments printed; {named} named above, not shown")
    elif shown == 0:
        print(f"{bundle}: no text attachments in the failed tests")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
