"""mise.lock and the Swift pin, read for two tasks (ADR 0012, D5; docs/07-supply-chain.md §3.3).

    mise-lock.py audit    `mise run audit:mise-lock`: run in the repository's root; every finding, a line each
    mise-lock.py pin      `mise run ci:swift-version`: "<version> <the version a fallback comment records, or ->"

Why the audit exists: under MISE_LOCKED=1 mise refuses a tool the lock has no entry for (where mise.toml names the tool
and MISE_DISABLE_TOOLS does not), but installs one whose entry has a URL and no checksum without checking the download
against anything. swift.org publishes no checksum, so `mise lock` writes such an entry for Swift, and only the first
install adds the BLAKE3 digest. So an entry without its checksum fails here. So does an entry for macOS of a tool that
is for Linux alone, which the plain `mise lock` command writes: mise would install swift.org's macOS package with no
signature check.

Python 3.9 (Xcode's `python3`) has no TOML reader, so the lock file is read by the few forms mise writes, one line at a
time, and a line in any other form is a finding: what this cannot read it does not pass."""

import re
import sys

PLATFORM = "linux-x64"
LINUX_ONLY = ("swift",)
COMMANDS = """To write an entry again, one tool at a time (docs/07-supply-chain.md §3.3):
  gh         mise lock --platform macos-arm64,linux-x64 gh
  xcodegen   mise lock --platform macos-arm64,linux-x64 xcodegen                (on a Mac)
  swift      MISE_DISABLE_TOOLS=xcodegen mise lock --platform linux-x64 swift   (on Linux x86_64)
             MISE_DISABLE_TOOLS=xcodegen mise install swift
The last adds swift's checksum, which is committed only once it equals the BLAKE3 digest of a download checked against
Swift's signing key. For a tool mise does not list on the machine (a Mac's on Linux, Linux's on a Mac, one that
MISE_DISABLE_TOOLS names) `mise lock` writes nothing and still exits 0. A cloud session's own MISE_DISABLE_TOOLS names
swift, and with that `mise install swift` installs the newest release, whatever the pin and the lock say."""

VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"
PIN = re.compile(
    rf'^swift = \{{ version = "({VERSION})", os = \["linux"\] \}}(?: # fallback: Xcode reports ({VERSION}))?$')
SEGMENT = r'(?:[A-Za-z0-9_-]+|"[^"\\]*")'
HEADER = re.compile(rf"^(\[\[|\[)({SEGMENT}(?:\.{SEGMENT})*)(\]\]|\])$")
PAIR = re.compile(rf'^({SEGMENT}) = (?:"([^"\\]*)"|[0-9]+|true|false|\[(?:"[^"\\]*"(?:, "[^"\\]*")*)?\])$')


class Unreadable(Exception):
    pass


def read(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as error:
        raise Unreadable(f"{path} cannot be read: {error}")


def swift_pin(text):
    """(version, the version the fallback comment records or None) from mise.toml's text."""
    named = [line for line in text.split("\n")
             if re.match(r"""\s*(?:\[+\s*tools\s*\.\s*)?["']?(?:core:)?swift["']?\s*[=.\]]""", line)]
    match = PIN.match(named[0]) if len(named) == 1 else None
    if match is None:
        raise Unreadable('mise.toml must name swift on one line, as `swift = { version = "<major.minor.patch>", os = '
                         '["linux"] }`, with nothing after it but `# fallback: Xcode reports <major.minor.patch>`')
    return match.group(1), match.group(2)


def tables(text):
    """[(names of the table's header, {key: string value, or None for a value that is no string})] in order."""
    found = [((), {})]
    for number, line in enumerate(text.split("\n"), 1):
        if not line or line.startswith("#"):
            continue
        header, pair = HEADER.match(line), PAIR.match(line)
        if header and len(header.group(1)) == len(header.group(3)):
            found.append((tuple(name.strip('"') for name in re.findall(SEGMENT, header.group(2))), {}))
        elif pair and pair.group(1).strip('"') not in found[-1][1]:
            found[-1][1][pair.group(1).strip('"')] = pair.group(2)
        else:
            raise Unreadable(f"mise.lock:{number}: not a line this audit can read")
    return found


def locked(text):
    """([(tool, version)], [(tool, platform, entry)]). A table of any other kind is refused, and so is a conda tool,
    whose packages have tables of their own: it needs its rule here before the lock may hold one."""
    tools, entries = [], []
    for names, values in tables(text):
        conda = len(names) > 1 and names[1].startswith("conda:")
        if names[:1] == ("tools",) and len(names) == 2 and not conda:
            tools.append((names[1], values.get("version")))
        elif names[:1] == ("tools",) and len(names) == 3 and names[2].startswith("platforms."):
            entries.append((names[1], names[2][len("platforms."):], values))
        elif names and not (len(names) == 3 and names[0] == "tools" and names[2] == "options"):
            raise Unreadable(f"mise.lock: a table this audit does not know: {'.'.join(names)}")
    return tools, entries


def findings(lock, manifest, swift_version):
    pin, fallback = swift_pin(manifest)
    if swift_version != pin + "\n":
        yield (f".swift-version says {swift_version.strip()!r} and mise.toml's swift is {pin}: cloud sessions and CI's "
               "Linux job build with the same release")
    if fallback is not None and fallback.split(".")[:2] != pin.split(".")[:2]:
        yield f"mise.toml's swift is {pin}, which is not a fallback for the {fallback} its comment says Xcode reports"
    if fallback == pin:
        yield f"mise.toml's swift is the {pin} Xcode reports, so it is no fallback: remove the comment"
    tools, entries = locked(lock)
    versions = [version for tool, version in tools if tool == "swift"]
    if versions != [pin]:
        yield f"mise.lock has swift at {', '.join(map(str, versions)) or 'no version'}, and mise.toml's is {pin}"
    if ("swift", PLATFORM) not in [(tool, platform) for tool, platform, _ in entries]:
        yield f"mise.lock has no {PLATFORM} entry for swift"
    for tool, platform, values in entries:
        if tool in LINUX_ONLY and platform != PLATFORM:
            yield f"mise.lock has an entry for {tool} on {platform}: it is for {PLATFORM} alone"
        kind = "blake3" if tool == "swift" else "sha256"
        if not re.fullmatch(rf"{kind}:[0-9a-f]{{64}}", values.get("checksum") or ""):
            yield (f"mise.lock's entry for {tool} on {platform} has no {kind} checksum: MISE_LOCKED=1 would install "
                   "whatever its URL serves")
        if tool == "swift" and not (values.get("url") or "").startswith(
                f"https://download.swift.org/swift-{pin}-release/"):
            yield f"mise.lock's entry for swift on {platform} is not swift.org's {pin} release"


def main(arguments):
    try:
        if arguments == ["pin"]:
            version, fallback = swift_pin(read("mise.toml"))
            print(version, fallback or "-")
            return 0
        if arguments != ["audit"]:
            sys.stderr.write("usage: mise-lock.py audit|pin\n")
            return 2
        found = list(findings(read("mise.lock"), read("mise.toml"), read(".swift-version")))
    except Unreadable as error:
        found = [str(error)]
    for finding in found:
        print(f"::error::{finding}")
    if found and arguments == ["audit"]:
        print(COMMANDS)
    elif arguments == ["audit"]:
        print("Every mise.lock entry has its checksum, Swift's is for Linux alone, and the Swift versions agree.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
