"""The known-flakes list (mise-tasks/test/known-flakes.txt): the tests whose retried pass may leave a run green, each
with the branch or issue fixing its root cause. Loaded by file path by rerun.py and app/flaky-tests.py, which run under
`python3 -I`; not a task (mise runs only executable files).

The rule (CLAUDE.md, "Flaky tests are bugs"): a test that passed only on its retry fails the run unless this list
names it, and an adversarial (security) test never qualifies: a nondeterministic failure there may be the violation
the test exists to catch. The list is parsed strictly, and anything wrong with it is an error, never an empty list.
Standard library only; Python 3.9.
"""

import os
import re

ADVERSARIAL_MODULE = "WatchwordAdversarialTests"
MAX_BYTES = 1 << 20
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*(/[A-Za-z_][A-Za-z0-9_]*(\((?:[A-Za-z0-9_]*:)*\))?)+$")
ROOT_CAUSE = re.compile(
    r"^(#[0-9]{1,9}|https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(issues|pull)/[0-9]{1,9}"
    r"|[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)+)$")


class ListError(Exception):
    """The list cannot be read or is malformed."""


def is_adversarial(identifier):
    """Whether a test identifier (`Module.Type/test()`, or an app's `Bundle/Class/test()`) is in the security suite."""
    return re.split(r"[./]", identifier, maxsplit=1)[0] == ADVERSARIAL_MODULE


def load(path):
    """{identifier: root cause} from the list, or ListError naming the line that is wrong."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            raise ListError(f"{path} is not a readable file")
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise ListError(f"{path} cannot be read: {error}")
    entries = {}
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        fields = text.split()
        where = f"{path}:{number}"
        if len(fields) != 2:
            raise ListError(f"{where}: expected `<test identifier> <root-cause branch or issue>`, not {text!r}")
        identifier, cause = fields
        if not IDENTIFIER.match(identifier):
            raise ListError(f"{where}: {identifier!r} is not a test identifier (`Module.Type/test()`)")
        if is_adversarial(identifier):
            raise ListError(f"{where}: {identifier} is an adversarial (security) test, which a retry never passes")
        if not ROOT_CAUSE.match(cause):
            raise ListError(f"{where}: {cause!r} is not a branch (`claude/flake-…`), `#<issue>` or an issue URL")
        if identifier in entries:
            raise ListError(f"{where}: {identifier} is listed twice")
        entries[identifier] = cause
    return entries


def root_cause(entries, identifier):
    """The listed root cause of a test, or None. An identifier matches an entry equal to it, or one it is the end of
    after a `/` (xcodebuild's newer lines name `Class/test()` without the bundle)."""
    if identifier in entries:
        return entries[identifier]
    for entry, cause in entries.items():
        if entry.endswith("/" + identifier):
            return cause
    return None
