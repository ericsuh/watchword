"""Prints the text attachments `xcresulttool export attachments` wrote, for app:diagnose (data, not a task).

Usage: python3 -I diagnose-attachments.py <export directory> <bundle name>

Reads the export's manifest.json and, for each attachment it lists, in order, prints the attachment if it is text (a
plain file of at most MAX_BYTES whose bytes decode as UTF-8 with no NUL, whatever its name), one GitHub Actions group
each, under its test's name, cut to PER_ATTACHMENT lines; the whole is cut to TOTAL lines, so a runaway tree cannot bury
the rest of the log. Never fails: the job has already failed, so an unexpected error ends in a warning and exit 0.

Each attachment the manifest lists is accounted for, by a line of its own or in a count:
- an entry whose file is missing, a link or not a plain file gets a line saying so, budget or not (it reads nothing,
  and a link is never followed, so nothing in the export can point outside it);
- a picture (PNG, JPEG or HEIC by its first bytes, whatever its name; no text begins with those bytes) is not printed
  but counted, in one line at the end: XCUITest attaches its failure screenshots, and a log cannot show them;
- a spindump is read as below, text is printed, and anything else is named with its size and why it is not shown
  (not text, over MAX_BYTES, or a file that could not be read);
- once TOTAL lines are printed, only a file's first bytes are read, to tell a picture: the plain files left that are
  not pictures are counted in one warning.
An entry not in the expected form (a test or attachment that is not an object, attachments that are not a list, a file
name missing or with a path in it) is counted in one line, and a manifest that cannot be read, or is not a list of
tests, gets one warning and nothing else.

A spindump (XCUITest attaches one when a UI query times out; docs/04-test-plan.md §5, the diagnose step), of any size up
to SPINDUMP_MAX_BYTES, is never printed whole (a larger one is read as any other attachment: named as too large): of it,
only the processes of the app under test are printed (`Process:` blocks whose name starts with "Watchword", the UI-test
runner aside), SPINDUMP_LINES lines each, since what the app's main thread was doing is what says why it did not answer
the query. A spindump with no such process (one taken after the app had gone), small or large, prints one line saying
so, with its size, and none of its text. A spindump that ends early or is damaged (a truncated or corrupt gzip) prints
the app's processes read before that, and a line saying it was cut short (or, with none read, one line saying that and
nothing more). App processes past the TOTAL lines are counted in a warning.

Where nothing was printed, a last line says that every attachment listed is named or counted above, or, where the
manifest listed none (and skipped none), that it lists no attachments.

A file is a spindump only by its header, the lines before its first `Process:` line, within its first HEADER_LINES
lines: that header must hold a `Date/Time:` line and a `Steps:` line (spindump's sample count). The form is that of
macOS's spindump; no XCUITest attachment has yet been read against it, so a spindump in another form is read as any
other attachment (printed from its first line if small enough and text, else named with its size). A crash report
names its process (its fourth line) before its `Date/Time:` line and has no `Steps:`, and a log that quotes a
`Process:` line has neither, so both are read as text, from their first line, as before spindumps were read.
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
HEIF_BRANDS = (b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"mif1", b"msf1")


def read_text(path):
    """(the file's text, None), or (None, why not): "not a plain file", "too large", "could not be read" or "not text".
    """
    size = size_of(path)
    if size is None:
        return None, "not a plain file"
    if size > MAX_BYTES:
        return None, "too large"
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError:
        return None, "could not be read"
    if len(data) > MAX_BYTES:
        return None, "too large"
    if b"\0" in data:
        return None, "not text"
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "not text"


def spindump_of(path):
    """(processes, cut short) if the file is a spindump, else None.

    processes is [(process line, [lines])] of the app's processes, each cut to SPINDUMP_LINES; cut short says the file
    ended early or was damaged (a truncated or corrupt gzip) after its header, in which case processes holds what was
    read before that. A file that cannot be opened, or fails before its header is recognised, is no spindump here.
    """
    size = size_of(path)
    if size is None or size > SPINDUMP_MAX_BYTES:
        return None
    try:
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
    """The file's size in bytes, or None for a link or anything that is not a plain file.

    The one test of a link: every reader asks it first, so nothing in the export can point outside it.
    """
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        return os.path.getsize(path)
    except OSError:
        return None


def is_picture(path):
    """Whether path is a plain file that begins as a PNG, a JPEG or a HEIC/HEIF picture does.

    No UTF-8 text begins with PNG's 0x89 or JPEG's 0xFF, and a HEIF picture is taken only with its first two bytes
    NUL (the high bytes of its first box's size, which is small), which no text holds, so no text is a picture.
    """
    if size_of(path) is None:
        return False
    try:
        with open(path, "rb") as handle:
            head = handle.read(12)
    except OSError:
        return False
    return (
        head.startswith(b"\x89PNG\r\n\x1a\n")
        or head.startswith(b"\xff\xd8\xff")
        or (head[:2] == b"\0\0" and head[4:8] == b"ftyp" and head[8:12] in HEIF_BRANDS)
    )


def entries(export_dir):
    """([(test name, attachment name, path)], entries skipped, problem) from the manifest.

    path is inside export_dir by construction (a file name with no path in it), and may name nothing; the caller checks.
    problem is None, or says why the manifest gave nothing at all.
    """
    try:
        with open(os.path.join(export_dir, "manifest.json"), encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, ValueError):
        return [], 0, "manifest.json could not be read"
    if not isinstance(manifest, list):
        return [], 0, "manifest.json is not a list of tests"
    found = []
    skipped = 0
    for test in manifest:
        if not isinstance(test, dict):
            skipped += 1
            continue
        test_name = test.get("testIdentifier") or test.get("testName") or "a test"
        attachments = test.get("attachments", [])
        if attachments is None:
            attachments = []
        if not isinstance(attachments, list):
            skipped += 1
            continue
        for attachment in attachments:
            if not isinstance(attachment, dict):
                skipped += 1
                continue
            exported = attachment.get("exportedFileName")
            if not isinstance(exported, str) or os.path.basename(exported) != exported or exported in ("", ".", ".."):
                skipped += 1
                continue
            name = attachment.get("suggestedHumanReadableName") or exported
            found.append((str(test_name), str(name), os.path.join(export_dir, exported)))
    return found, skipped, None


def main(arguments):
    if len(arguments) != 2:
        print("usage: diagnose-attachments.py <export directory> <bundle name>")
        return 0
    export_dir, bundle = arguments
    try:
        return report(export_dir, bundle)
    except Exception as error:  # noqa: BLE001 - never fail the step: the job has already failed.
        print(f"::warning::{bundle}: the attachment helper stopped on an unexpected {type(error).__name__}")
        return 0


def report(export_dir, bundle):
    found, skipped, problem = entries(export_dir)
    if problem is not None:
        print(f"::warning::{bundle}: {problem}; no attachment was looked at")
        return 0
    if skipped:
        print(f"{bundle}: {skipped} manifest entr{'y' if skipped == 1 else 'ies'} not in the expected form, skipped")
    printed = 0
    shown = 0
    named = 0
    unread = 0
    pictures = 0
    for test_name, name, path in found:
        size = size_of(path)
        if size is None:
            print(f"{bundle}: {test_name}: attachment {name} is listed, but its file is missing or not a plain file;"
                  " not shown")
            named += 1
            continue
        if is_picture(path):
            pictures += 1
            continue
        if printed >= TOTAL:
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
            about = f"{bundle}: {test_name}: attachment {name} ({size} bytes)"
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
        text, why_not = read_text(path)
        if text is None:
            print(f"{bundle}: {test_name}: attachment {name} ({size} bytes) not shown: {why_not}")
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
    if pictures:
        print(f"{bundle}: {pictures} picture(s) not shown (screenshots: the result bundle holds them)")
    if unread:
        print(f"::warning::{bundle}: {unread} more attachment(s) not shown (over {TOTAL} lines)")
    if shown == 0 and not (named or skipped or pictures):
        print(f"{bundle}: the manifest lists no attachments")
    elif shown == 0:
        print(f"{bundle}: no attachment printed; each one listed is named or counted above")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
