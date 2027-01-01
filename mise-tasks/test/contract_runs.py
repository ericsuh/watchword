"""Holds the contract runs to contract-runs.txt (ADR 0012, D2), for `mise run test`'s unfiltered run and for
`mise run app:test-keychain` (not a task itself: mise runs only executable files).

    python3 -I -B contract_runs.py --log <the run's output> --list <contract-runs.txt> --root <checkout>
                                   --platform <uname -s, or keychain-host>

Three things must agree, and any difference is an error (exit 1):

- the conformers: every class, struct, actor or enum in Sources/ or Apps/ that declares itself to conform to a port with
  a contract (`enum <Port>Contract` in a test-support module, whose obligations are the functions its `findings` calls),
  directly or through another type or protocol;
- the list, which says for each where its contract runs or why it does not;
- the output, where a run prints `contract-ran: <Port> <Implementation>` when it begins, and `contract-declared: ...`
  for an obligation it does not check or cannot meet (`ContractRun` and `ContractDeclaration`).

The signed Keychain host is not `swift test`: an implementation has one entry for the one and may have another for the
other (`keychain-host:`, `run` alone). Each output is held to its own entries; the list is checked whole with either.

What it cannot see: a conformance a macro writes, and a run that prints the line and then checks nothing (each contract
has a test over transports that break it). A type that conforms in a test target is that target's own double and is not
looked for. What it can see and not name for certain (a condition, a type's name, a string) it refuses.
Standard library only; Python 3.9.
"""

import argparse
import collections
import os
import re
import sys

MAX_LOG_BYTES = 256 << 20
COLOUR = re.compile(r"\x1b\[[0-9;]*m")
NAME = r"[A-Za-z_][A-Za-z0-9_]*"
EVIDENCE = re.compile(rf"contract-ran: ({NAME}) ({NAME})")
DECLARED = re.compile(rf"contract-declared: ({NAME}) ({NAME}) ({NAME}) (unmet|manual): (\S(?:.*\S)?)")
ENTRY = re.compile(rf"([a-z-]+): (?:run ({NAME}) ({NAME})|exempt ({NAME}) ({NAME}): (\S(?:.*\S)?)|(contract-declared: .*))")

# Where `swift test` builds: a type compiles on a subset of these.
EVERYWHERE = frozenset(("darwin", "linux"))
LOCATIONS = {"any": EVERYWHERE, "darwin": frozenset(("darwin",)), "linux": frozenset(("linux",))}
# A run that is not `swift test`'s, and where a type it runs must compile.
HOSTS = {"keychain-host": "darwin"}
# What a condition of a `#if` says of `swift test`, a debug build. Another is refused, not guessed at.
CONDITIONS = {"DEBUG": EVERYWHERE, "os(Linux)": LOCATIONS["linux"], "os(macOS)": LOCATIONS["darwin"]}
CONDITIONS.update({f"canImport({module})": LOCATIONS["darwin"] for module in (
    "CloudKit", "CommonCrypto", "CoreGraphics", "CoreImage", "CoreText", "Darwin", "LocalAuthentication", "PDFKit",
    "Security")})

# Comments and strings, so that what they say is no declaration. A newline ends a string of one line, whatever it was.
NOT_CODE = re.compile(r'//[^\n]*|/\*.*?\*/|(#+)"""[ \t]*\n.*?"""\1|(#+)"[^\n]*?"\2|"""[ \t]*\n(?:\\.|[^\\])*?"""'
                      r'|"(?:\\.|[^"\\\n])*"', re.S)
QUOTED = re.compile(r"`([^`\n]*)`")
DECLARATION = re.compile(r"\b(class|struct|actor|enum|extension|protocol)\s+(?=[^\s:{=])")
TYPE = re.compile(rf"{NAME}(?:\s*\.\s*{NAME})*")
# What follows such a word where it declares no type: `class` as a member's modifier (`class var`, `class private(set)
# var`), or a name that is no keyword there (`case owner, actor`) at the end of the line above a member.
MEMBER = re.compile(r"(?:[a-z]+(?:\([a-z]+\))?\s+)*(?:var|func|let|subscript)\b(?=\s*\S)")
SELF = re.compile(r"\bSelf\s*:([^,]*)")
ALIAS = re.compile(rf"\btypealias\s+([^\s:<=]+)[^=\n]*=\s*([^\n]*(?:&\s*\n[^\n]*|\n\s*&[^\n]*)*)")
DIRECTIVE = re.compile(r"^[ \t]*#(if|elseif|else|endif)\b([^\n]*)", re.M)

Declaration = collections.namedtuple("Declaration", "kind type clause here position")
Conformer = collections.namedtuple("Conformer", "port name path locations")


class Unreadable(Exception):
    """The list, the sources or the output cannot be relied on."""


def command_data(text):
    """Text as the data of a workflow command, which ends at a newline."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def swift_files(root):
    """[(path from the root, text)] of every Swift file in Sources/ and Apps/."""
    found = []
    for top in ("Sources", "Apps"):
        directory = os.path.join(root, top)
        if not os.path.isdir(directory):
            raise Unreadable(f"there is no {top}/ under {root}")
        for where, _, names in os.walk(directory):
            for name in names:
                if name.endswith(".swift"):
                    path = os.path.join(where, name)
                    with open(path, encoding="utf-8") as handle:
                        found.append((os.path.relpath(path, root), handle.read()))
    return sorted(found)


def without_generics(text):
    """Text without what is in angle brackets."""
    depth, kept = 0, []
    for character in text.replace("->", "  "):
        depth += character == "<"
        if depth == 0:
            kept.append(character)
        depth -= character == ">" and depth > 0
    return "".join(kept)


def named(clause):
    """The last component of each type an inheritance clause, or a composition, names."""
    for part in re.split(r"[,&]", without_generics(clause)):
        words = re.findall(rf"@?{NAME}(?:\s*\.\s*{NAME})*", part)
        if words:
            yield re.split(r"\s*\.\s*", words[-1])[-1]


def split_clause(text):
    """(what a declaration declares, its inheritance clause or None), from the text before its brace: at the first colon
    that is not in brackets."""
    depth = 0
    for position, character in enumerate(text):
        depth += (character in "[(") - (character in "])")
        if character == ":" and depth == 0:
            return text[:position].strip(), text[position + 1:]
    return text.strip(), None


def platforms(condition):
    """Where `swift test` compiles what is under the condition, or None for one this does not know."""
    found = frozenset()
    for alternative in condition.split("||"):
        every = EVERYWHERE
        for part in alternative.split("&&"):
            part = part.strip()
            known = CONDITIONS.get(part.lstrip("!").strip())
            if known is None:
                return None
            every &= EVERYWHERE - known if part.startswith("!") else known
        found |= every
    return found


def conditions(code):
    """[(position, where the code after it compiles, or the condition not known)], in order."""
    found, stack = [(0, EVERYWHERE)], []
    for match in DIRECTIVE.finditer(code):
        word, condition = match.group(1), match.group(2).strip()
        if word != "if" and not stack:
            raise Unreadable(f"an #{word} has no #if")
        if word == "endif":
            stack.pop()
        else:
            holds = EVERYWHERE if word == "else" else platforms(condition)
            before = EVERYWHERE if word == "if" else stack.pop()[1]
            if holds is None or before is None:
                stack.append((condition or "#else", None))
            else:
                stack.append((holds & before, before - holds))
        here = EVERYWHERE
        for each, _ in stack:
            if isinstance(each, str):
                here = each
                break
            here &= each
        found.append((match.end(), here))
    if stack:
        raise Unreadable("an #if does not end")
    return found


def unquoted(match):
    """A name without its back-ticks, as Swift prints it."""
    if not re.fullmatch(NAME, match.group(1)):
        raise Unreadable(f"it cannot read the name {match.group()}")
    return match.group(1)


def code_of(text):
    """A file's text without its comments, strings and back-ticks."""
    code = NOT_CODE.sub(lambda match: "\n" * match.group().count("\n") or " ", text)
    if '"' in code:
        raise Unreadable("it has a string this check cannot read")
    return QUOTED.sub(unquoted, code)


def declarations(text):
    """[Declaration] of one file, type aliases included."""
    code = code_of(text)
    places = conditions(code)
    found = []
    for match in DECLARATION.finditer(code):
        kind = match.group(1)
        head, *where = re.split(r"\bwhere\b", without_generics(code[match.end():].split("{", 1)[0]), maxsplit=1)
        declared, clause = split_clause(head)
        types = set(named(clause or ""))
        if kind == "protocol":
            types.update(name for each in SELF.findall("".join(where)) for name in named(each))
        if types and not MEMBER.match(declared):
            here = [place for position, place in places if position <= match.start()][-1]
            found.append(Declaration(kind, re.sub(r"\s", "", declared), types, here, match.start()))
    for match in ALIAS.finditer(code):
        if not re.match(r"(any|some)\b", match.group(2)):
            found.append(Declaration("typealias", match.group(1), set(named(match.group(2))), EVERYWHERE, match.start()))
    return found


def contracts(files):
    """{port: the names of its contract's obligations}, from the test-support modules."""
    found = {}
    for path, text in files:
        if path.split(os.sep)[1].endswith("TestSupport") and "Contract" in text:
            for port, body in re.findall(rf"\benum ({NAME})Contract\b(.*?)(?=\benum {NAME}Contract\b|\Z)",
                                         NOT_CODE.sub(" ", text), re.S):
                run = re.search(r"\bfunc findings\b.*?(?=\bfunc\b|\Z)", body, re.S)
                called = set(re.findall(rf"\b({NAME})\(", run.group())) if run else set()
                found[port] = called & set(re.findall(rf"\bfunc ({NAME})", body)) - {"findings"}
                if not found[port]:
                    raise Unreadable(f"{path}: {port}Contract has no `findings` that calls its obligations")
    if not found:
        raise Unreadable("no test-support module declares a contract")
    return found


def conformers(files, port):
    """Every type that conforms to the port, wherever it says so."""
    parsed, names, found, said = {}, {port}, {}, {}
    while True:
        looking = re.compile(r"\b(?:" + "|".join(sorted(names)) + r")\b")
        known = set(names)
        for path, text in files:
            if path not in parsed and looking.search(text):
                try:
                    parsed[path] = declarations(text)
                except Unreadable as error:
                    raise Unreadable(f"{path}: {error}")
            for each in parsed.get(path, ()):
                if not each.clause & known:
                    continue
                if not TYPE.fullmatch(each.type):
                    raise Unreadable(f"{path}: `{each.kind} {each.type}` conforms to {port}, and this check reads a "
                                     "type only by a name of ASCII letters, digits and underscores")
                name = each.type.split(".")[-1]
                names.add(name)
                if each.kind in ("protocol", "typealias"):
                    continue
                conformer = Conformer(port, name, path, location(path, name, each.here))
                # One type is declared once, and named alike by the extensions that say more of it.
                places = said.setdefault(name, {})
                places[path, each.position] = each
                if (found.setdefault(name, conformer) != conformer or len({each.type for each in places.values()}) > 1
                        or sum(each.kind != "extension" for each in places.values()) > 1):
                    raise Unreadable(f"two types named {name}, or one type named in two ways or two files, conform to "
                                     f"{port} ({found[name].path}, {path}), and the output names a type alone")
        if names == known:
            return found


def location(path, name, here):
    """The word for where a conformer compiles."""
    parts = path.split(os.sep)
    if parts[0] == "Apps":
        return "app"
    if isinstance(here, str):
        raise Unreadable(f"{path}: {name} is under a condition this check does not know: {here}")
    for word, where in LOCATIONS.items():
        if where == here:
            return word
    raise Unreadable(f"{path}: {name} compiles in no `swift test`")


def read_list(path):
    """{host, or None for `swift test`: ({(port, name): (location, whether it runs)}, {declaration line: location})}."""
    try:
        with open(path, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines() if line and not line.startswith("#")]
    except (OSError, UnicodeDecodeError) as error:
        raise Unreadable(f"it cannot be read: {error}")
    spaces = {host: ({}, {}, set()) for host in (None, *HOSTS)}
    for line in lines:
        match = ENTRY.fullmatch(line)
        declaration = match and match.group(7) and DECLARED.fullmatch(match.group(7))
        if match is None or (match.group(7) and declaration is None):
            raise Unreadable(f"this line is in no form it can have: {line}")
        where = match.group(1)
        if where not in LOCATIONS and where not in HOSTS and where != "app":
            raise Unreadable(f"nothing checks a run at `{where}:`: {line}")
        if where in HOSTS and match.group(4):
            raise Unreadable(f"`{where}:` is for runs, and a type that is not run there has no entry: {line}")
        entries, declared, obligations = spaces[where if where in HOSTS else None]
        if declaration:
            key, seen = declaration.group(1, 2, 3), obligations
        else:
            key, seen = match.group(2, 3) if match.group(2) else match.group(4, 5), entries
        if key in seen:
            raise Unreadable(f"it lists {' '.join(key)} twice")
        if declaration:
            obligations.add(key)
            declared[match.group(7)] = where
        else:
            entries[key] = (where, match.group(2) is not None)
    return {host: (entries, declared) for host, (entries, declared, _) in spaces.items()}


def read_output(path):
    """({(port, name)} that ran, {declaration lines}), from the console."""
    if not os.path.isfile(path) or os.path.getsize(path) > MAX_LOG_BYTES:
        raise Unreadable(f"{path} cannot be read")
    ran, declared = set(), set()
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = COLOUR.sub("", line).rstrip("\r\n")
            if "contract-ran:" not in line and "contract-declared:" not in line:
                continue
            match = EVIDENCE.fullmatch(line)
            if match:
                ran.add(match.group(1, 2))
            elif DECLARED.fullmatch(line):
                declared.add(line)
            else:
                raise Unreadable(f"the output has a contract's line that is not whole: {line}")
    return ran, declared


def listing_problems(root, files, ports, spaces):
    """What is wrong with the list, whatever ran."""
    entries, declared = spaces[None]
    for port in sorted(ports):
        found = conformers(files, port)
        if not found:
            yield f"nothing in Sources/ or Apps/ conforms to {port}, which has a contract"
        for name, conformer in sorted(found.items()):
            entry = entries.get((port, name))
            if entry is None:
                yield (f"{name} ({conformer.path}) conforms to {port} and has no entry: run {port}Contract over it and "
                       f"add `{conformer.locations}: run {port} {name}`, or `exempt` with the reason")
            elif entry[0] != conformer.locations:
                yield f"{port} {name} is listed at `{entry[0]}:` and compiles at `{conformer.locations}:`"
            elif entry == ("app", True):
                yield f"{port} {name} is listed as run at `app:`, where nothing checks a run"
        for listed_port, name in sorted(entries):
            if listed_port == port and name not in found:
                yield f"{port} {name} is listed, and no such type in Sources/ or Apps/ conforms to {port}"
    for port, name in sorted(entries):
        if port not in ports:
            yield f"{port} {name} is listed, and {port} has no contract"
    for line, where in declared.items():
        entry = entries.get(DECLARED.fullmatch(line).group(1, 2), (None, False))
        there = entry[1] and LOCATIONS.get(where, frozenset("?")) <= LOCATIONS.get(entry[0], frozenset())
        yield from declaration_problems(root, ports, line, there)
    for host, place in HOSTS.items():
        hosted, declared = spaces[host]
        for port, name in sorted(hosted):
            where = entries.get((port, name), (None, False))[0]
            if not LOCATIONS[place] <= LOCATIONS.get(where, frozenset()):
                yield f"{port} {name} is listed at `{host}:`, and has no entry for `{place}:`, where it must compile"
        for line in declared:
            yield from declaration_problems(root, ports, line, DECLARED.fullmatch(line).group(1, 2) in hosted)


def declaration_problems(root, ports, line, there):
    """What is wrong with one declaration, given whether its contract is listed as run there."""
    port, name, obligation, kind, text = DECLARED.fullmatch(line).groups()
    if not there:
        yield f"it declares an obligation of {port} {name}, which has no `run` entry there: {line}"
    elif obligation not in ports.get(port, ()):
        yield f"{port}Contract has no obligation {obligation}: {line}"
    elif kind == "manual" and not os.path.isfile(os.path.join(root, "docs", "manual-tests", text + ".md")):
        yield f"docs/manual-tests/ has no case {text}: {line}"


def run_problems(entries, declared, ran, printed, platform):
    """What is wrong with what ran on this platform, or in this host."""
    here = {platform} if platform in HOSTS else {word for word, where in LOCATIONS.items() if platform in where}
    for (port, name), (where, runs) in sorted(entries.items()):
        if where in here and runs and (port, name) not in ran:
            yield f"{port}Contract did not run over {name}, which `{where}:` requires"
    for port, name in sorted(ran):
        where, runs = entries.get((port, name), (None, False))
        if where is None:
            yield f"{port}Contract ran over {name}, which has no entry"
        elif where not in here or not runs:
            yield f"{port}Contract ran over {name}, which is listed as {'run' if runs else 'exempt'} at `{where}:`"
    expected = {line for line, where in declared.items() if where in here}
    for line in sorted(expected - printed):
        yield f"no run declared this, which is listed: {line}"
    for line in sorted(printed - expected):
        yield f"a run declared this, which is not listed on {platform}: {line}"


def main():
    parser = argparse.ArgumentParser()
    for option in ("log", "list", "root", "platform"):
        parser.add_argument("--" + option, required=True)
    arguments = parser.parse_args()
    platform = arguments.platform.lower()
    try:
        if platform not in EVERYWHERE and platform not in HOSTS:
            raise Unreadable(f"it knows no platform {platform}")
        spaces = read_list(arguments.list)
        files = swift_files(arguments.root)
        problems = list(listing_problems(arguments.root, files, contracts(files), spaces))
        ran, printed = read_output(arguments.log)
        problems += run_problems(*spaces[platform if platform in HOSTS else None], ran, printed, platform)
    except (Unreadable, OSError, UnicodeDecodeError) as error:
        problems = [str(error)]
    for problem in problems:
        print(f"::error::contract-runs.txt: {command_data(problem)}")
    if not problems:
        print(f"Every contract run {platform} requires ran ({len(ran)}; obligations declared: {len(printed)}).")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
