"""The known-flakes list (mise-tasks/test/known-flakes.txt): the tests whose retried pass may leave a run green, each
with the branch or issue fixing its root cause and the date it was added. Loaded by file path by rerun.py,
app/flaky-tests.py and mutate.py, which run under `python3 -I`; not a task (mise runs only executable files). Run as a
script, it is the audit `mise run audit:known-flakes`:

    python3 -I known_flakes.py check <known-flakes.txt>

The rule (CLAUDE.md, "Flaky tests are bugs"): a test that passed only on its retry fails the run unless this list
names it, and an adversarial (security) test never qualifies: a nondeterministic failure there may be the violation
the test exists to catch. An entry counts for MAX_AGE_DAYS (14) from the later of its `added=` and `renewed=` dates,
UTC: after that a retried pass of its test fails the run, and `check` fails, saying to fix the root cause or renew the
entry with a reason. Dates, not a look at the root-cause branch: the check stays offline (no network, token or third
party in a gate), and a renewal is a reviewed line with its reason. The list is parsed strictly, and anything wrong
with it is an error, never an empty list. Standard library only; Python 3.9.
"""

import collections
import datetime
import os
import re
import sys

ADVERSARIAL_MODULE = "WatchwordAdversarialTests"
MAX_BYTES = 1 << 20
MAX_AGE_DAYS = 14
MAX_REASON = 300
IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*(/[A-Za-z_][A-Za-z0-9_]*(\((?:[A-Za-z0-9_]*:)*\))?)+$")
ROOT_CAUSE = re.compile(
    r"^(#[0-9]{1,9}|https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(issues|pull)/[0-9]{1,9}"
    r"|[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)+)$")
DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
FORMAT = ("`<test identifier> <root-cause branch or issue> added=YYYY-MM-DD`, optionally followed by "
          "`renewed=YYYY-MM-DD <reason>`")

Entry = collections.namedtuple("Entry", "cause added renewed reason")


class ListError(Exception):
    """The list cannot be read or is malformed."""


def today():
    """Today's date in UTC: the same everywhere a run happens."""
    return datetime.datetime.now(datetime.timezone.utc).date()


def is_adversarial(identifier):
    """Whether a test identifier (`Module.Type/test()`, or an app's `Bundle/Class/test()`) is in the security suite."""
    return re.split(r"[./]", identifier, maxsplit=1)[0] == ADVERSARIAL_MODULE


def parse_date(text, key, where, now):
    if not text.startswith(key + "=") or not DATE.match(text[len(key) + 1:]):
        raise ListError(f"{where}: expected `{key}=YYYY-MM-DD`, not {text!r}")
    try:
        date = datetime.date.fromisoformat(text[len(key) + 1:])
    except ValueError:
        raise ListError(f"{where}: {text!r} is not a date")
    if date > now + datetime.timedelta(days=1):
        raise ListError(f"{where}: {text} is in the future")
    return date


def load(path, now=None):
    """{identifier: Entry} from the list, or ListError naming the line that is wrong."""
    now = now or today()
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
        fields = text.split(None, 4)
        where = f"{path}:{number}"
        if len(fields) not in (3, 5):
            raise ListError(f"{where}: expected {FORMAT}, not {text!r}")
        identifier, cause = fields[0], fields[1]
        if not IDENTIFIER.match(identifier):
            raise ListError(f"{where}: {identifier!r} is not a test identifier (`Module.Type/test()`)")
        if is_adversarial(identifier):
            raise ListError(f"{where}: {identifier} is an adversarial (security) test, which a retry never passes")
        if not ROOT_CAUSE.match(cause):
            raise ListError(f"{where}: {cause!r} is not a branch (`claude/flake-…`), `#<issue>` or an issue URL")
        added = parse_date(fields[2], "added", where, now)
        renewed, reason = None, None
        if len(fields) == 5:
            renewed = parse_date(fields[3], "renewed", where, now)
            reason = fields[4].strip()
            if renewed < added:
                raise ListError(f"{where}: renewed before it was added")
            if len(reason) > MAX_REASON or re.search(r"[\x00-\x1f\x7f]", reason):
                raise ListError(f"{where}: a renewal's reason is one line of at most {MAX_REASON} characters")
        if identifier in entries:
            raise ListError(f"{where}: {identifier} is listed twice")
        entries[identifier] = Entry(cause, added, renewed, reason)
    return entries


def find(entries, identifier):
    """The listed entry of a test, or None. An identifier matches an entry equal to it, or one it is the end of after a
    `/` (xcodebuild's newer lines name `Class/test()` without the bundle)."""
    if identifier in entries:
        return entries[identifier]
    for name, entry in entries.items():
        if name.endswith("/" + identifier):
            return entry
    return None


def age(entry, now=None):
    """Days since the entry was added or last renewed."""
    return ((now or today()) - (entry.renewed or entry.added)).days


def expired(entry, now=None):
    return age(entry, now) > MAX_AGE_DAYS


def expiry_message(identifier, entry, now=None):
    """What to do about an expired entry: fix the root cause, or renew it with a reason."""
    since = f"renewed {entry.renewed}" if entry.renewed else f"added {entry.added}"
    return (f"{identifier}: its known-flakes entry is {age(entry, now)} days old ({since}), past the "
            f"{MAX_AGE_DAYS}-day limit. Fix the root cause ({entry.cause}) and remove the line, or renew it: "
            f"append `renewed={(now or today()).isoformat()} <why it is not fixed yet>`")


def check(path, now=None):
    """The audit: 0 if the list parses and no entry has expired, 1 otherwise, with an `::error::` for each."""
    now = now or today()
    try:
        entries = load(path, now)
    except ListError as error:
        print(f"::error::{error}")
        return 1
    stale = [(identifier, entry) for identifier, entry in sorted(entries.items()) if expired(entry, now)]
    for identifier, entry in stale:
        print(f"::error title=Known flake expired::{expiry_message(identifier, entry, now)}")
    if not stale:
        print(f"{path}: {len(entries)} entries, none older than {MAX_AGE_DAYS} days")
    return 1 if stale else 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "check":
        print("usage: python3 -I known_flakes.py check <known-flakes.txt>", file=sys.stderr)
        sys.exit(2)
    sys.exit(check(sys.argv[2]))
