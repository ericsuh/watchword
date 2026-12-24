"""mise.lock and the Swift pin, read for two tasks (ADR 0012, D5; docs/07-supply-chain.md §3.3).

    mise-lock.py audit    `mise run audit:mise-lock`: run in the repository's root; every finding, a line each
    mise-lock.py pin      `mise run ci:swift-version`: "<version> <the version a fallback comment records, or ->"

Why the audit exists: under MISE_LOCKED=1 mise refuses a tool that mise.toml names and the lock does not, but installs
one whose entry has a URL and no checksum, or none for this platform, without checking the download against anything
here. swift.org publishes no checksum, so `mise lock` writes such an entry for Swift, and the BLAKE3 digest of a
verified download is put in by hand. So an entry without its checksum fails here. So does an entry for macOS of a tool that
is for Linux alone, which the plain `mise lock` command writes: mise would install swift.org's macOS package with no
signature check.

One conda tool is allowed, the SQLite the package is built with on Linux (ADR 0012, D3), for linux-x64 alone: a conda
package brings others with it, each a table of its own, so those are checked one by one too, and nothing is held that it
does not name. An unlocked `mise install conda:libsqlite` writes every platform's; that is a finding.

Python 3.9 (Xcode's `python3`) has no TOML reader, so the lock file is read by the few forms mise writes, one line at a
time, and a line in any other form is a finding: what this cannot read it does not pass."""

import re
import sys

PLATFORM = "linux-x64"
SQLITE = "conda:libsqlite"
LINUX_ONLY = ("swift", SQLITE)
CONDA_FORGE = "https://conda.anaconda.org/conda-forge/linux-64/"
SCRIPT = ".github/scripts/mise-lock.py"
SQLITE_TEST = "Tests/SecureMemoryTests/SQLiteVersionTests.swift"
# That file, comments and layout aside. Written out so that a test which still passes and no longer asks is a finding.
SQLITE_TEST_CODE = """
#if os(Linux)
    import SecureMemory
    import Testing
    @Suite("SQLite version")
    struct SQLiteVersionTests {
        static let pinned = "VERSION"
        @Test("the library loaded is the one mise.lock names")
        func loadedLibrary() throws {
            let rows = try SQLiteConnection(path: ":memory:").query("SELECT sqlite_version()")
            #expect(rows == [[.text(Self.pinned)]], "build and test through `mise run`, which uses mise's SQLite")
        }
    }
#endif
"""
COMMANDS = """To write an entry again, one tool at a time (docs/07-supply-chain.md §3.3):
  gh         mise lock --platform macos-arm64,linux-x64 gh
  xcodegen   mise lock --platform macos-arm64,linux-x64 xcodegen                (on a Mac)
  swift      mise lock --platform linux-x64 swift, then its checksum by hand    (on Linux x86_64)
  SQLite     mise lock --platform linux-x64 conda:libsqlite                     (on Linux x86_64)
Swift's checksum is the BLAKE3 digest of a download checked against Swift's signing key; `mise install --force swift`
then checks its own download against it. For a tool mise does not list on the machine (a Mac's on Linux, Linux's on a
Mac) `mise lock` writes nothing and still exits 0."""

VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"
PIN = re.compile(
    rf'^swift = \{{ version = "({VERSION})", os = \["linux"\] \}}(?: # fallback: Xcode reports ({VERSION}))?$')
SQLITE_PIN = re.compile(rf'^"conda:libsqlite" = \{{ version = "({VERSION})", os = \["linux"\] \}}$')
SEGMENT = r'(?:[A-Za-z0-9_-]+|"[^"\\]*")'
HEADER = re.compile(rf"^(\[\[|\[)({SEGMENT}(?:\.{SEGMENT})*)(\]\]|\])$")
PAIR = re.compile(rf'^({SEGMENT}) = (?:"([^"\\]*)"|[0-9]+|true|false|\[(?:"[^"\\]*"(?:, "[^"\\]*")*)?\])$')

# mise writes a list of one on the key's line and a longer one a name to a line.
NAMES = re.compile(r'^\[(?:"[^"\\]*"(?:, "[^"\\]*")*)?\]$')
ONE_NAME = re.compile(r'^    ("[^"\\]*"),$')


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


def sqlite_pin(manifest, test):
    """The SQLite version mise.toml pins, which the test that asks the library for its version must name too, and ask."""
    named = [line for line in manifest.split("\n") if "conda:" in line and not line.lstrip().startswith("#")]
    match = SQLITE_PIN.match(named[0]) if len(named) == 1 else None
    if match is None:
        raise Unreadable('mise.toml must name one conda tool, on one line: `"conda:libsqlite" = { version = '
                         '"<major.minor.patch>", os = ["linux"] }`')
    if re.findall(r'static let pinned = "([^"]*)"', test) != [match.group(1)]:
        raise Unreadable(f"{SQLITE_TEST} must say `static let pinned = \"{match.group(1)}\"`, mise.toml's version")
    code = [line.strip() for line in test.split("\n") if line.strip() and not line.strip().startswith("//")]
    if code != [line.strip() for line in SQLITE_TEST_CODE.replace("VERSION", match.group(1)).strip().split("\n")]:
        raise Unreadable(f"{SQLITE_TEST} is not the test this audit knows (SQLITE_TEST_CODE in {SCRIPT}): it alone "
                         "tells mise's library from the machine's, so a change to its code is made in both")
    return match.group(1)


def joined(text):
    """(number, line) for each line, with a `conda_deps` list that mise wrote over several put on one."""
    names, start = None, 0
    for number, line in enumerate(text.split("\n"), 1):
        if names is None and line == "conda_deps = [":
            names, start = [], number
        elif names is None:
            yield number, line
        elif line == "]":
            yield start, f"conda_deps = [{', '.join(names)}]"
            names = None
        elif ONE_NAME.match(line):
            names.append(ONE_NAME.match(line).group(1))
        else:
            raise Unreadable(f"mise.lock:{number}: not a line this audit can read")
    if names is not None:
        raise Unreadable(f"mise.lock:{start}: a list that does not end")


def tables(text):
    """[(names of the table's header, {key: string value, `conda_deps`' names, or None for any other})] in order."""
    found = [((), {})]
    for number, line in joined(text):
        if not line or line.startswith("#"):
            continue
        header, pair = HEADER.match(line), PAIR.match(line)
        if header and len(header.group(1)) == len(header.group(3)):
            found.append((tuple(name.strip('"') for name in re.findall(SEGMENT, header.group(2))), {}))
        elif pair and pair.group(1).strip('"') not in found[-1][1]:
            key, value = pair.group(1).strip('"'), line.split(" = ", 1)[1]
            found[-1][1][key] = (re.findall(r'"([^"]*)"', value) if key == "conda_deps" and NAMES.match(value)
                                 else pair.group(2))
        else:
            raise Unreadable(f"mise.lock:{number}: not a line this audit can read")
    return found


def locked(text):
    """([(tool, version)], [(tool, platform, entry)], [(platform, conda package, entry)]). A table of any other kind is
    refused, and so is another conda tool: it needs its rule here before the lock may hold one."""
    tools, entries, packages = [], [], []
    for names, values in tables(text):
        other_conda = len(names) > 1 and names[1].startswith("conda:") and names[1] != SQLITE
        if names[:1] == ("tools",) and len(names) == 2 and not other_conda:
            tools.append((names[1], values.get("version")))
        elif names[:1] == ("tools",) and len(names) == 3 and names[2].startswith("platforms.") and not other_conda:
            entries.append((names[1], names[2][len("platforms."):], values))
        elif len(names) == 3 and names[0] == "conda-packages":
            packages.append((names[1], names[2], values))
        elif names and not (len(names) == 3 and names[0] == "tools" and names[2] == "options" and not other_conda):
            raise Unreadable(f"mise.lock: a table this audit does not know: {'.'.join(names)}")
    return tools, entries, packages


def sqlite_findings(pin, tools, entries, packages):
    versions = [version for tool, version in tools if tool == SQLITE]
    if versions != [pin]:
        yield f"mise.lock has {SQLITE} at {', '.join(map(str, versions)) or 'no version'}, and mise.toml's is {pin}"
    here = [values for tool, platform, values in entries if (tool, platform) == (SQLITE, PLATFORM)]
    if len(here) != 1:
        yield f"mise.lock has no {PLATFORM} entry for {SQLITE}"
        return
    build = re.escape(f"{CONDA_FORGE}libsqlite-{pin}-") + r"[A-Za-z0-9_]+\.conda"
    if not re.fullmatch(build, here[0].get("url") or ""):
        yield f"mise.lock's entry for {SQLITE} is not conda-forge's {pin}"
    needed = here[0].get("conda_deps")
    held = [name for platform, name, _ in packages if platform == PLATFORM]
    if needed is None or sorted(needed) != sorted(held):
        yield (f"mise.lock holds the conda packages {sorted(held)}, and {SQLITE} names {sorted(needed or [])}: each it "
               "brings needs its own checksum here, and nothing else is brought")
    for platform, name, values in packages:
        if platform != PLATFORM:
            yield f"mise.lock has the conda package {name} for {platform}: SQLite is for {PLATFORM} alone"
        elif values.get("url") != f"{CONDA_FORGE}{name}.conda":
            yield f"mise.lock's entry for the conda package {name} is not conda-forge's"
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", values.get("checksum") or ""):
            yield f"mise.lock's entry for the conda package {name} on {platform} has no sha256 checksum"


def findings(lock, manifest, swift_version, sqlite_test):
    pin, fallback = swift_pin(manifest)
    if swift_version != pin + "\n":
        yield (f".swift-version says {swift_version.strip()!r} and mise.toml's swift is {pin}: a tool that "
               "reads the file would build with another release")
    if fallback is not None and fallback.split(".")[:2] != pin.split(".")[:2]:
        yield f"mise.toml's swift is {pin}, which is not a fallback for the {fallback} its comment says Xcode reports"
    if fallback == pin:
        yield f"mise.toml's swift is the {pin} Xcode reports, so it is no fallback: remove the comment"
    tools, entries, packages = locked(lock)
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
    yield from sqlite_findings(sqlite_pin(manifest, sqlite_test), tools, entries, packages)


def main(arguments):
    try:
        if arguments == ["pin"]:
            version, fallback = swift_pin(read("mise.toml"))
            print(version, fallback or "-")
            return 0
        if arguments != ["audit"]:
            sys.stderr.write("usage: mise-lock.py audit|pin\n")
            return 2
        found = list(findings(read("mise.lock"), read("mise.toml"), read(".swift-version"),
                              read(SQLITE_TEST)))
    except Unreadable as error:
        found = [str(error)]
    for finding in found:
        print(f"::error::{finding}")
    if found and arguments == ["audit"]:
        print(COMMANDS)
    elif arguments == ["audit"]:
        print("Every mise.lock entry has its checksum, Swift's and SQLite's are for Linux alone, and their versions "
              "agree.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
