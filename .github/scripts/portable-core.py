"""Holds the sources to ADR 0012's rules for the core (D1, D8.1, D8.6), for assert-portable-core.sh, which hands it the
package's manifest:

    swift package dump-package | python3 -I -B portable-core.py [--root <checkout>] [--allowlist <file>]

The rule: a core source file names no platform, takes no effect except through a port, and imports only what its target
declares and the primitives. Each exception is a line of portable-core-allowlist.txt with its reason. Every directory
that holds Swift has a class in `CLASSES` or `APP_CLASSES`, which says what is checked there:

  core       no conditional but a listed `#if DEBUG`, with no `#else`; plain imports of declared dependencies,
             Foundation and Observation; no effect and no system binding by name; the system's clocks, identifiers,
             randomness and waiting, casts to an existential, reflection and what Foundation decides by its own
             tables or locale only on listed lines
  service    no conditional but a listed `#if DEBUG`, with no `#else`; plain imports, of declared package modules
  linux      as `service`, and a listed whole-file `#if os(Linux)`
  primitive  SecureMemory: every conditional listed; plain imports, of declared package modules
  test       a listed `#if DEBUG`, whole-file guard, or StubURLProtocol.swift's import shim; package modules declared
  unscanned  Apple's side: any conditional and any import
  app        an app's or an extension's sources: no service constructed but by the production composition, and no file
             that imports no framework of the platform's, unless it is listed (such a file belongs in the core)
  app-test   the UI tests, and the Keychain contract's driver: any

It reads tokens, not lines: what a comment or a string says is not code, what a string interpolates is, and a name
written over two lines is one name. Text it cannot read for certain is refused, not guessed at. It is a tripwire and
not a proof: an effect it has no name for, a cast to a protocol named without `any`, the pattern
`case let e as any P`, a convenience overload that draws its own randomness, and whether a reason is a good one are for
review. Standard library only; Python 3.9.
"""

import argparse
import collections
import difflib
import functools
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ALLOWLIST = ".github/scripts/portable-core-allowlist.txt"
SPEC = "Apps/project.yml"

CORE = ("WatchwordModel", "WatchwordMatching", "WatchwordGenerator", "WatchwordEnvelope", "WatchwordCrypto",
        "WatchwordStore", "WatchwordSync", "WatchwordSharing", "WatchwordHygiene", "WatchwordInterchange",
        "WatchwordAutoFill", "WatchwordKit", "WatchwordPresentation")
# A target's directory and its class. A new target is refused until it is here.
CLASSES = {f"Sources/{name}": "core" for name in CORE}
CLASSES.update({f"Tests/{name}Tests": "test" for name in CORE})
CLASSES.update({
    "Sources/WatchwordCommonServices": "service",
    "Sources/WatchwordLinuxServices": "linux",
    "Sources/SecureMemory": "primitive",
    "Sources/WatchwordTestSupport": "test",
    "Sources/WatchwordCommonServicesTestSupport": "test",
    "Tests/WatchwordCommonServicesTests": "test",
    "Tests/WatchwordLinuxServicesTests": "test",
    "Tests/SecureMemoryTests": "test",
    "Tests/WatchwordAdversarialTests": "test",
    "Sources/WatchwordAppleServices": "unscanned",
    "Sources/WatchwordAppleServicesTestSupport": "unscanned",
    "Tests/WatchwordAppleServicesTests": "unscanned",
    "Sources/CSQLite": "unscanned",
})
# The directories of Apps/, whose targets are in project.yml.
APP_CLASSES = {
    "Apps/Shared": "app",
    "Apps/iOS": "app",
    "Apps/macOS": "app",
    "Apps/AutoFill": "app",
    "Apps/AutoFillUI": "app",
    "Apps/KeychainHost": "app",
    "Apps/KeychainContractTests": "app-test",
    "Apps/UITests": "app-test",
}
SERVICES = ("Sources/WatchwordAppleServices", "Sources/WatchwordCommonServices", "Sources/WatchwordLinuxServices")
IMPORT_SHIM = "Sources/WatchwordTestSupport/StubURLProtocol.swift"

# What a core file may import besides its target's dependencies: the toolchain's own modules, the same source on every
# platform (D8.2).
CORE_SYSTEM_MODULES = {"Foundation", "Observation"}

BINDINGS = {"SQLiteConnection", "SQLiteValue", "KeychainBridge", "LocalAuthenticationBridge", "CoreGraphicsBridge"}
# Names no core file may hold, whatever it does with them.
EFFECTS = {
    "FileManager", "FileHandle", "FileWrapper", "InputStream", "OutputStream", "Pipe", "Process", "ProcessInfo",
    "CommandLine", "Bundle", "UserDefaults", "NotificationCenter", "DistributedNotificationCenter",
    "URLSession", "URLSessionConfiguration", "URLSessionTask", "URLSessionDataTask", "URLSessionDelegate", "URLRequest",
    "URLCache", "URLProtocol", "HTTPCookieStorage", "NSURLConnection",
    "Thread", "Timer", "RunLoop", "OperationQueue", "NSLock", "NSRecursiveLock", "NSCondition",
    "DispatchQueue", "DispatchGroup", "DispatchSemaphore", "DispatchSource", "DispatchTime", "DispatchWallTime",
    "getenv", "setenv", "fopen", "NSLog", "print", "debugPrint", "readLine", "NSHomeDirectory", "NSTemporaryDirectory",
    "WritingOptions", "ReadingOptions", "contentsOfFile", "contentsOfDirectory", "resourceValues", "fileURLWithPath",
    "checkResourceIsReachable", "resolvingSymlinksInPath", "homeDirectory", "temporaryDirectory", "NSFileManager",
    "O_RDONLY", "O_WRONLY", "O_RDWR",  # C's `open`, whose own name is the core's too
    "NSClassFromString", "NSSelectorFromString", "objc", "JSONSerialization", "NSRegularExpression", "NSPredicate",
}
READERS = {"Data", "NSData", "String", "NSString", "Array", "NSArray", "Dictionary", "NSDictionary"}

# The system's clocks, identifiers, randomness and waiting: as a default argument or a convenience form, on a listed
# line. The names of the core's own forms of them are here too, or a call of one would be a way round.
SOURCES = {
    "SystemRandomNumberGenerator", "ContinuousClock", "SuspendingClock", "timeIntervalSinceNow", "NSDate", "NSUUID",
    "CFAbsoluteTimeGetCurrent", "mach_absolute_time", "mach_continuous_time", "clock_gettime", "gettimeofday",
    "arc4random", "arc4random_uniform", "arc4random_buf", "getentropy", "getrandom", "SecRandomCopyBytes",
    "usleep", "nanosleep", "SystemWallClock", "SystemAutoFillClock", "standardDeadline",
}
DRAWN = {"UUID", "Date"}
# Drawn from the system's generator unless `using:` names another.
RANDOM = {"random", "randomElement", "shuffled", "shuffle"}
# What Foundation decides by the platform's tables or the person's locale (D8.6 #9).
VARIES = {
    "whitespaces", "whitespacesAndNewlines", "newlines", "CharacterSet", "Locale", "TimeZone", "Calendar",
    "DateFormatter", "ISO8601DateFormatter", "NumberFormatter", "folding", "CocoaError", "trimmingCharacters",
    "NSLocalizedString", "capitalized",
    "decomposedStringWithCompatibilityMapping", "precomposedStringWithCompatibilityMapping",
    "decomposedStringWithCanonicalMapping", "precomposedStringWithCanonicalMapping",
}
# The other sets of `CharacterSet`, which are that only where they are written without a receiver: `.letters`. Not
# `.symbols`, which is a class of characters of the password generator's.
CHARACTER_SETS = {
    "alphanumerics", "capitalizedLetters", "controlCharacters", "decimalDigits", "decomposables", "illegalCharacters",
    "letters", "lowercaseLetters", "nonBaseCharacters", "punctuationCharacters", "uppercaseLetters",
    "urlFragmentAllowed", "urlHostAllowed", "urlPasswordAllowed", "urlPathAllowed", "urlQueryAllowed", "urlUserAllowed",
}
# What an app's source may import and still need nothing of an app: on its own, none of them is a reason to be there.
NO_FRAMEWORK = CORE_SYSTEM_MODULES | {"Combine", "Dispatch", "os"}

# What each rule says of a line, and what to do about it.
CONDITIONAL = ("a platform or build conditional", "Put the platform's part in a service module behind a port (D8.1).")
EFFECT = ("an effect by name", "Take it through a port, passed as an argument (D8.3). No line may be listed for it.")
BINDING = ("a binding of SecureMemory's", "Only a service names one (D1). No line may be listed for it.")
SOURCE = ("the system's clock, identifier, randomness or waiting",
          "Take the clock, the generator, the identifier or the sleep as a parameter (D8.3).")
UNTOLD = ("an initialiser of a type that is not named, which can be a time or an identifier",
          "This cannot tell which: write the type's name. No line may be listed.")
CAST = ("a cast to an existential", "Ask the port for what it can do, not the value for what it is (D8.6 #9).")
REFLECTION = ("reflection", "Name what is needed in the type (D8.6 #9). A `customMirror` that redacts is allowed.")
VARYING = ("what Foundation decides by the platform's tables or the person's locale",
           "Use a fixed rule, as `EnteredText.trimmed` does for white space (D8.6 #9).")
ALIAS = ("another name for one of the above", "Use the name itself, so that every use is seen. No line may be listed.")
CONSTRUCTION = ("a service constructed in an app", "Take it from `ProductionComposition` (D2). No line may be listed.")
PLAIN_FILE = ("an app source that imports no framework of the platform's",
              "Code that needs none belongs in a core module, where Linux tests it (D8.4).")

# kind: name, quoted (in back-ticks), number, string, mark. start and end: where it is in the text.
Token = collections.namedtuple("Token", "kind text line start end")
Finding = collections.namedtuple("Finding", "path line text rule listable")
Entry = collections.namedtuple("Entry", "path text count reason line")


class Unreadable(Exception):
    """Something this cannot read for certain; `line` is where, if it is known."""

    def __init__(self, message, line=None):
        super().__init__(message)
        self.line = line


# MARK: Swift's tokens

SCAN = re.compile(
    r"(?P<space>[ \t\n\f\v]+)"
    r"|(?P<line_comment>//[^\n]*)"
    r"|(?P<block_comment>/\*)"
    r'|(?P<string>\#*")'
    r"|(?P<regex>\#+/)"
    r"|(?P<quoted>`[^`\n]+`)"
    r"|(?P<number>[0-9][0-9A-Za-z_]*(?:\.[0-9][0-9A-Za-z_]*)?)"
    r"|(?P<name>\$?[^\W\d]\w*|\$\d+)"
    r"|(?P<mark>.)", re.S)
COMMENT_EDGE = re.compile(r"/\*|\*/")
# A regular expression literal of one line. One with a quotation mark in it could hide code, so it is no match.
REGEX = re.compile(r'/(?:\\[^\n"]|[^/\\\n"])+/')
# What a `/` begins an operand behind; and behind which it can be the operator's as well as an operand's, by the
# operators there are.
BEFORE_OPERAND = set("([{,;:")
OPERATOR = set("=!&|?+-*%<>~^")


def tokens_of(text):
    """The tokens of a Swift file, comments left out; those of what a string interpolates follow the string's own."""
    if "\r" in text or "\0" in text:
        raise Unreadable("a carriage return or a NUL: what is a line here may not be one to Swift")
    found = []
    line = 1

    def block_comment(position):
        nonlocal line
        depth, start = 1, line
        while depth:
            edge = COMMENT_EDGE.search(text, position)
            if edge is None:
                raise Unreadable("a block comment that does not end", start)
            line += text.count("\n", position, edge.end())
            depth += 1 if edge.group() == "/*" else -1
            position = edge.end()
        return position

    def string(position, opening):
        nonlocal line
        start = line
        hashes = opening[:-1]
        long = text.startswith('""', position) and not text.startswith('""' + hashes, position) or (
            not hashes and text.startswith('""', position))
        if not hashes and text.startswith('"', position) and not long:
            return position + 1  # an empty string
        if hashes and text.startswith('""', position):
            long = True
        if long:
            position += 2
            end_of_line = text.find("\n", position)
            if end_of_line < 0 or text[position:end_of_line].strip(" \t"):
                raise Unreadable("a string that opens with three quotes and goes on in the same line", start)
        closing = ('"""' if long else '"') + hashes
        escape = "\\" + hashes
        while True:
            if position >= len(text):
                raise Unreadable("a string that does not end", start)
            if text.startswith(closing, position):
                return position + len(closing)
            if text.startswith(escape, position):
                position += len(escape)
                if text.startswith("(", position):
                    position = code(position + 1, ")")
                    continue
            if position < len(text) and text[position] == "\n":
                if not long:
                    raise Unreadable("a string that does not end in its line", start)
                line += 1
            position += 1

    def code(position, closing=None):
        """Reads code from position to the end, or past the parenthesis that ends an interpolation."""
        nonlocal line
        depth, start = 0, line
        while position < len(text):
            match = SCAN.match(text, position)
            kind, piece = match.lastgroup, match.group()
            if kind == "block_comment":
                position = block_comment(match.end())
                continue
            if kind == "string":
                index = len(found)
                found.append(Token("string", '"', line, position, position))
                start_of_string, position = position, string(match.end(), piece)
                found[index] = found[index]._replace(start=start_of_string, end=position)
                continue
            if kind == "regex":
                raise Unreadable("a regular expression literal, whose text this does not tell from code", line)
            if kind == "quoted":
                found.append(Token("quoted", piece[1:-1], line, position, match.end()))
            elif kind in ("name", "number"):
                found.append(Token(kind, piece, line, position, match.end()))
            elif kind == "mark":
                if piece == "/" and match.end() < len(text) and text[match.end()] not in " \t\n),=":
                    before = text[position - 1] if position else "\n"
                    if before in OPERATOR:
                        raise Unreadable("a `/` right behind an operator's mark: a regular expression or a longer "
                                         "operator, this cannot tell. A space between them settles it", line)
                    if before in " \t\n" or before in BEFORE_OPERAND:
                        literal = REGEX.match(text, position)
                        if literal is None:
                            raise Unreadable("a `/` that may begin a regular expression, and no plain one: where one "
                                             "with a quotation mark or no end stops, this cannot tell", line)
                        found.append(Token("string", "/", line, position, literal.end()))
                        position = literal.end()
                        continue
                if closing and piece == "(":
                    depth += 1
                elif closing and piece == ")":
                    if depth == 0:
                        return match.end()
                    depth -= 1
                found.append(Token("mark", piece, line, position, match.end()))
            line += piece.count("\n")
            position = match.end()
        if closing:
            raise Unreadable("an interpolation that does not end", start)
        return position

    code(0)
    return found


class Source:
    """A Swift file: its lines, and its tokens."""

    def __init__(self, path, text):
        self.path = path
        self.lines = text.split("\n")
        try:
            self.tokens = tokens_of(text)
        except Unreadable as problem:
            raise Unreadable(f"{path}: {problem}", problem.line)

    def text(self, first, last=None):
        """The whole lines from token `first` to token `last`, as one."""
        start = self.tokens[first].line
        end = self.tokens[first if last is None else last].line
        return " ".join(line.strip() for line in self.lines[start - 1:end])

    def is_(self, index, *texts):
        """Whether the tokens from index on read as texts. A name in back-ticks is that name; a string is never one."""
        if index < 0 or index + len(texts) > len(self.tokens):
            return False
        return all(token.kind != "string" and token.text == text
                   for token, text in zip(self.tokens[index:index + len(texts)], texts))

    def touches(self, index):
        """Whether nothing is between the token at index and the one before it."""
        return index >= 1 and self.tokens[index - 1].end == self.tokens[index].start

    def open(self, index):
        """The index of the bracket that the one at index closes (0, if none is)."""
        depth = 0
        for position in range(index, -1, -1):
            token = self.tokens[position]
            if token.kind == "mark":
                depth += (token.text in ")]}") - (token.text in "([{")
                if depth == 0:
                    return position
        return 0

    def close(self, index):
        """The index of the bracket that closes the one at index (the last token, if none does)."""
        depth = 0
        for position in range(index, len(self.tokens)):
            token = self.tokens[position]
            if token.kind == "mark":
                depth += (token.text in "([{") - (token.text in ")]}")
                if depth == 0:
                    return position
        return len(self.tokens) - 1


# MARK: The rules

def conditionals(source, kind):
    """The `#if`s and availability checks, each listable only in a form its class may have."""
    for index, token in enumerate(source.tokens):
        after = source.tokens[index + 1].text if index + 1 < len(source.tokens) else ""
        if token.kind != "mark" or token.text not in "#@":
            continue
        if token.text == "@":
            if after != "available" or source.is_(index + 2, "(", "*"):
                continue
            yield finding(source, index, CONDITIONAL, listable=kind == "primitive")
        elif after in ("if", "elseif", "available", "unavailable"):
            yield finding(source, index, CONDITIONAL, listable=permitted(source, index, kind))
        elif after == "else" and kind in ("core", "service", "linux"):
            yield finding(source, index, CONDITIONAL, listable=False)  # what only a Release build has


def permitted(source, index, kind):
    text = source.text(index)
    if kind == "primitive" or text == "#if DEBUG":
        return True
    if kind == "linux":
        return text == "#if os(Linux)" and guards_the_file(source, index)
    if kind == "test":
        return (source.path == IMPORT_SHIM and is_import_shim(source, index)) or (
            re.fullmatch(r"#if (?:os\(Linux\)|canImport\([A-Za-z0-9_]+\))", text) is not None
            and guards_the_file(source, index))
    return False


def guards_the_file(source, index):
    """Whether the `#if` at index begins the file's first line and its own `#endif` ends the file, with no `#else`."""
    if source.tokens[index].line != 1 or index != 0:
        return False
    depth = 0
    for position in range(index, len(source.tokens) - 1):
        if not (source.tokens[position].kind == "mark" and source.tokens[position].text == "#"):
            continue
        word = source.tokens[position + 1].text
        depth += (word == "if") - (word == "endif")
        if depth == 1 and word in ("else", "elseif"):
            return False
        if depth == 0:
            return position + 2 == len(source.tokens)
    return False


def is_import_shim(source, index):
    return source.is_(index, "#", "if", "canImport", "(", "FoundationNetworking", ")", "import", "FoundationNetworking",
                      "#", "endif")


def imports(source, kind, declared, package_modules):
    """Problems with imports, which no line can be listed for, as (token index, message)."""
    tokens = source.tokens
    for index, token in enumerate(tokens):
        if token.kind != "name" or token.text != "import" or source.is_(index - 1, "."):
            continue
        attributes, first = [], index
        while True:  # what is written before it: `@testable`, `@_spi(Name)`, `public`
            if first >= 2 and source.is_(first - 2, "@"):
                attributes.append("@" + tokens[first - 1].text)
                first -= 2
            elif first >= 1 and tokens[first - 1].text in ("public", "package", "internal", "fileprivate", "private"):
                attributes.append(tokens[first - 1].text)
                first -= 1
            elif source.is_(first - 1, ")") and source.is_(source.open(first - 1) - 2, "@"):
                first = source.open(first - 1) - 2
                attributes.append("@" + tokens[first + 1].text)
            else:
                break
        rest = [other for other in tokens[index + 1:index + 12] if other.line == token.line]
        words = [other.text for other in rest]
        scoped = bool(words) and words[0] in ("struct", "class", "enum", "protocol", "typealias", "func", "var", "let")
        module = words[1 if scoped else 0] if len(words) > scoped else ""
        alone = len(words) == 1 and (first == 0 or tokens[first - 1].line != token.line)
        plain = alone and not attributes and not scoped
        if kind == "test":
            if "@_exported" in attributes or "public" in attributes:
                yield index, "an import that hands the module on to every importer"
        elif not plain:
            yield index, "an import may be only `import <Module>`, on a line of its own"
        if not module:
            yield index, "an import of a module this cannot name"
        elif module in package_modules:
            if module not in declared:
                yield index, (f"{module} is not a dependency its target declares in Package.swift: it builds only "
                              "where something else built it first")
        elif kind == "core" and module not in CORE_SYSTEM_MODULES:
            yield index, (f"the core may not import {module}: only its target's dependencies and "
                          f"{' and '.join(sorted(CORE_SYSTEM_MODULES))} (D8.2)")


def finding(source, first, rule, listable=True, last=None):
    return Finding(source.path, source.tokens[first].line, source.text(first, last), rule, listable)


# Names after which a dot begins an expression.
BEFORE_EXPRESSION = {"return", "in", "case", "else", "try", "await", "is", "as", "if", "guard", "while", "where",
                     "throw", "yield", "switch", "then"}


def is_member(source, index):
    """Whether the token at index comes after a dot that has something before it: `x.now`, and not `= .now`.

    A `?`, `!` or `>` is the end of that something only where it touches both sides (`x?.now`, and not `x ?? .now`), and
    a `}` where it touches the dot."""
    if not source.is_(index - 1, ".") or index < 2:
        return False
    at = index - 2
    before = source.tokens[at]
    if before.kind != "mark":
        return before.kind in ("quoted", "string") or before.kind == "name" and before.text not in BEFORE_EXPRESSION
    if before.text in ")]":
        return True
    if before.text == "}":
        return source.touches(index - 1)
    if before.text not in "?!>" or not source.touches(index - 1):
        return False
    while at and source.tokens[at].kind == "mark" and source.tokens[at].text in "?!>":
        if not source.touches(at):
            return False
        at -= 1
    return True


def has_label(source, index, label):
    """Whether the call whose parenthesis is at index has an argument with that label."""
    return source.is_(index, "(") and any(source.is_(at, label, ":") for at in range(index, source.close(index)))


def declared_or_member(source, index):
    return source.is_(index - 1, ".") or source.is_(index - 1, "func")


def is_the_system_s_sleep(source, index):
    """`Task.sleep`, called or handed on, or C's `sleep(1)`. A wait that was passed in is awaited: `await sleep(…)`,
    `clock.sleep(…)`."""
    if source.is_(index - 1, "."):
        return source.is_(index - 2, "Task") or source.is_(index - 2, ">")
    return source.is_(index + 1, "(") and not declared_or_member(source, index) and not source.is_(index - 1, "await")


def core_names(source):
    """What a core file names that the rules refuse, or admit on a listed line."""
    tokens, redacting = source.tokens, set()
    for index, token in enumerate(tokens):
        if source.is_(index, "var", "customMirror", ":", "Mirror", "{", "Mirror", "(", "self", ","):
            redacting.update((index + 3, index + 5))
    for index, token in enumerate(tokens):
        if token.kind not in ("name", "quoted"):
            continue
        name, follows = token.text, tokens[index + 1].text if index + 1 < len(tokens) else ""
        if token.kind == "name" and name == "typealias" and source.is_(index + 2, "="):
            at = index + 3
            while source.is_(at + 1, "."):
                at += 2
            if at < len(tokens) and tokens[at].text in DRAWN | READERS | {"Task"} and not source.is_(at + 1, "<"):
                yield finding(source, index, ALIAS, listable=False, last=at)
        if name in EFFECTS:
            yield finding(source, index, EFFECT, listable=False)
        elif name in BINDINGS:
            yield finding(source, index, BINDING, listable=False)
        elif name in SOURCES:
            yield finding(source, index, SOURCE)
        elif name in VARIES or name.startswith("localized") or name == "formatted" and follows == "(" \
                or name in ("uppercased", "lowercased") and source.is_(index + 1, "(", "with", ":") \
                or name in CHARACTER_SETS and source.is_(index - 1, ".") and not is_member(source, index):
            yield finding(source, index, VARYING)
        elif name == "write" and source.is_(index - 1, ".") and (
                source.is_(index + 1, "(", "to", ":") or source.is_(index + 1, "(", "toFile", ":")):
            yield finding(source, index, EFFECT, listable=False, last=index + 2)
        elif name == "time" and (source.is_(index + 1, "(", "nil", ")") or source.is_(index + 1, "(", "&")) \
                and not declared_or_member(source, index):
            yield finding(source, index, SOURCE)
        elif name == "Mirror" and index not in redacting:
            yield finding(source, index, REFLECTION)
        elif name in READERS | DRAWN | {"init"} or name in ("Task", "Self"):
            called = index + 1  # past `.init`
            if source.is_(index + 1, ".", "init"):
                called = index + 3
            if name in READERS and source.is_(called, "(", "contentsOf"):
                yield finding(source, index, EFFECT, listable=False, last=called + 1)
            elif name == "String" and (source.is_(called, "(", "describing") or source.is_(called, "(", "reflecting")):
                yield finding(source, index, REFLECTION, last=called + 1)
            elif name in DRAWN and source.is_(called, "(", ")"):
                yield finding(source, index, SOURCE, last=called + 1)
            elif name in DRAWN and called == index + 3 and not (
                    source.is_(called, "(") and source.is_(called + 2, ":")):
                yield finding(source, index, SOURCE, last=called - 1)  # `UUID.init`, handed on as a function
            elif name == "Date" and (source.is_(index + 1, ".", "now")
                                     or source.is_(index + 1, ".", "timeIntervalSinceReferenceDate")):
                yield finding(source, index, SOURCE, last=index + 2)
            elif name == "Self" and source.is_(index + 1, ".", "systemSleep"):
                yield finding(source, index, SOURCE, last=index + 2)
            elif name == "init" and source.is_(index - 1, ".") and not is_member(source, index):
                if source.is_(index + 1, "(", ")"):
                    yield finding(source, index, UNTOLD, listable=False, last=index + 2)  # `let now: Date = .init()`
                elif source.is_(index + 1, "(", "contentsOf"):
                    yield finding(source, index, EFFECT, listable=False, last=index + 2)
        elif name == "sleep" and is_the_system_s_sleep(source, index):
            yield finding(source, index - 2 if source.is_(index - 1, ".") else index, SOURCE, last=index)
        elif name in ("now", "continuous", "suspending") and source.is_(index - 1, ".") \
                and not is_member(source, index):
            yield finding(source, index, SOURCE)  # `let now: Date = .now`, `clock: .continuous`
        elif name in RANDOM and source.is_(index - 1, ".") and (name != "random" or follows == "("):
            if not has_label(source, index + 1, "using"):
                yield finding(source, index, SOURCE, last=source.close(index + 1) if follows == "(" else index)
        elif name in ("as", "is") and token.kind == "name":
            at = index + 1
            if name == "as":
                if follows not in ("?", "!"):
                    continue
                at += 1
            while source.is_(at, "("):
                at += 1
            if source.is_(at, "any"):
                yield finding(source, index, CAST, last=at)


def services_of(sources):
    """The types the service modules declare at the top level of a file for others to use."""
    names = set()
    for source in sources:
        depth = 0
        for index, token in enumerate(source.tokens):
            if token.kind == "mark":
                depth += (token.text in "([{") - (token.text in ")]}")
            elif depth == 0 and token.text in ("struct", "class", "actor", "enum") and index + 1 < len(source.tokens):
                before = [other.text for other in source.tokens[max(0, index - 4):index]]
                if {"public", "package", "open"} & set(before):
                    names.add(source.tokens[index + 1].text)
    return names


def app_names(source, services):
    """A service constructed, or named where something else could construct it, and the composition's test entry."""
    for index, token in enumerate(source.tokens):
        if token.kind not in ("name", "quoted"):
            continue
        if token.text in services:
            member = source.is_(index + 1, ".") and not source.is_(index + 1, ".", "init")
            if not member:
                yield finding(source, index, CONSTRUCTION, listable=False)
        elif token.text == "services" and source.is_(index + 1, "("):
            end = source.close(index + 1)
            if any(source.is_(at, "keychain", ":") for at in range(index, end)):
                yield finding(source, index, CONSTRUCTION, listable=False, last=end)


def imports_a_framework(source, package_modules):
    return any(token.kind == "name" and token.text == "import" and index + 1 < len(source.tokens)
               and source.tokens[index + 1].text not in package_modules | NO_FRAMEWORK
               for index, token in enumerate(source.tokens))


# MARK: The allowlist

BECAUSE = re.compile(r"because: (\S.*)")
MORE = re.compile(r"         (\S.*)")
LISTED = re.compile(r"  ([A-Za-z0-9_+./-]+\.swift): (?:([1-9][0-9]*)x (\S.*)|(file))")


def read_allowlist(path):
    """[Entry] of the file: under a `because:` and its reason, each entry's file, how often, and the line's text."""
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().split("\n")
    except (OSError, UnicodeDecodeError) as problem:
        raise Unreadable(f"{path} could not be read ({problem})")
    entries, reason, open_ = [], None, False
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.startswith("#"):
            open_ = False
            continue
        because, more, listed = BECAUSE.fullmatch(line), MORE.fullmatch(line), LISTED.fullmatch(line)
        if because:
            reason, open_ = because.group(1), True
        elif more and open_:
            reason += " " + more.group(1)
        elif listed:
            open_ = False
            if reason is None:
                raise Unreadable("an entry before any `because:`: each needs its reason", number)
            name, count, text, whole = listed.groups()
            entries.append(Entry(name, "" if whole else text, 1 if whole else int(count), reason, number))
        else:
            raise Unreadable("not a line this can read: `because: <reason>`, a reason's next line (nine spaces), "
                             "`  <file>: <n>x <the line's text>` or `  <file>: file`", number)
    seen = {}
    for entry in entries:
        first = seen.setdefault((entry.path, entry.text), entry)
        if first is not entry:
            raise Unreadable(f"{entry.path}: `{entry.text or 'file'}` is listed on line {first.line} already: "
                             "one entry, with how often the line is there", entry.line)
    return entries


def as_entry(path, text, count):
    """What the allowlist says of a line, without the two spaces before it."""
    return f"{path}: file" if not text else f"{path}: {count}x {text}"


def compare(findings, entries, sources):
    """Problems, as (file, line, message): what is not listed, and what is listed and not so."""
    problems, there = [], {}
    listed = {(entry.path, entry.text): entry for entry in entries}
    for found in findings:
        if not found.listable:
            why, fix = found.rule
            problem = (found.path, found.line, f"{why}: `{found.text}`. {fix}")
            if problem not in problems:
                problems.append(problem)
            continue
        group = there.setdefault((found.path, found.text), [])
        if all(other.line != found.line for other in group):
            group.append(found)
    unlisted = [group for key, group in there.items() if key not in listed]
    unused = [entry for key, entry in listed.items() if key not in there]
    for key, entry in listed.items():
        group = there.get(key, ())
        count = len(group)
        if not count or count == entry.count:
            continue
        where = ", ".join(str(found.line) for found in group)
        change = as_entry(entry.path, entry.text, count)
        message = f"`{entry.text}` is listed {entry.count}x and is there {count}x (line {where}). "
        message += (f"One of them is new: take it out, or change {ALLOWLIST}:{entry.line} to `{change}` if its reason "
                    "holds for each." if count > entry.count else
                    f"Change {ALLOWLIST}:{entry.line} to `{change}`, so that another cannot come back unseen.")
        problems.append((group[-1].path, group[-1].line, message))
    for group in unlisted:
        found, count = group[0], len(group)
        why, fix = found.rule
        shown = f": `{found.text}`" if found.text else ""
        message = f"{why}{shown}. {fix} "
        moved = next((entry for entry in unused if found.text and entry.text == found.text), None)
        near = None if moved or not found.text else max(
            (entry for entry in unused if entry.path == found.path and entry.text
             and difflib.SequenceMatcher(None, entry.text, found.text).ratio() > 0.6),
            key=lambda entry: difflib.SequenceMatcher(None, entry.text, found.text).ratio(), default=None)
        also = next((entry for entry in entries
                     if entry.text == found.text and (entry.path, entry.text) in there), None)
        change = as_entry(found.path, found.text, count)
        if moved:
            unused.remove(moved)
            message += (f"{ALLOWLIST}:{moved.line} lists this line for {moved.path}, which does not have it any more: "
                        f"if it moved, change that entry to `{change}`.")
        elif near:
            unused.remove(near)
            message += (f"{ALLOWLIST}:{near.line} lists `{near.text}`, which this file does not have any more: "
                        f"if this is that line, reworded, change the entry to `{change}`.")
        elif found.text and also:
            message += (f"{ALLOWLIST}:{also.line} lists the same line for {also.path}, which still has it: take one of "
                        f"them out, or add `  {change}` below that entry if its reason holds here too.")
        else:
            message += f"If it has to stay, add `  {change}` to {ALLOWLIST} under a `because:` that says why."
        lines = [other.line for other in group]
        if count > 1:
            message += f" It is there {count} times (lines {', '.join(map(str, lines))})."
        problems.append((found.path, found.line, message))
    for entry in unused:
        if entry.path not in sources:
            gone = f"{entry.path} is no file this reads"
        elif not entry.text:
            gone = f"{entry.path} imports a framework of the platform's now"
        elif any(entry.text == line.strip() for line in sources[entry.path].lines):
            gone = f"nothing in `{entry.text}` in {entry.path} needs an entry"
        else:
            gone = f"{entry.path} has no line `{entry.text}` any more"
        problems.append((ALLOWLIST, entry.line, f"{gone}: take the entry out."))
    return problems


# MARK: What is read

def swift_files(root, directory):
    found = []
    for where, folders, names in os.walk(os.path.join(root, directory)):
        folders.sort()
        for name in sorted(names):
            if name.endswith(".swift"):
                found.append(os.path.relpath(os.path.join(where, name), root))
    return found


def load(root, path):
    try:
        with open(os.path.join(root, path), encoding="utf-8", newline="") as handle:
            return Source(path, handle.read())
    except (OSError, UnicodeDecodeError) as problem:
        raise Unreadable(f"{path} could not be read ({problem})")


def targets_of(manifest):
    """{directory: the modules its target declares}, from `swift package dump-package`."""
    found = {}
    for target in manifest["targets"]:
        if target.get("path") is not None:
            raise Unreadable(f"{target['name']}: a target with a path of its own, which assert-no-dependencies.sh "
                             "refuses")
        directory = ("Tests/" if target["type"] == "test" else "Sources/") + target["name"]
        found[directory] = {next(iter(dependency.values()))[0] for dependency in target["dependencies"]}
    if not found:
        raise Unreadable("the manifest has no targets")
    return found


def directory_problems(root, targets):
    """Directories with no class, classes with no directory, and Swift that no target of the package has."""
    problems = []
    script = ".github/scripts/portable-core.py"
    for directory in sorted(targets):
        if directory not in CLASSES:
            problems.append(("Package.swift", None, f"{directory} has no class: say in `CLASSES` in {script} what is "
                             "checked there. A module that needs no platform is `core` (ADR 0012, D1)."))
        elif directory != "Sources/CSQLite" and not swift_files(root, directory):
            problems.append(("Package.swift", None, f"{directory} holds no Swift file, so nothing of it is checked."))
    for directory in sorted(set(CLASSES) - set(targets)):
        problems.append((script, None, f"{directory} is in `CLASSES` and is no target of Package.swift."))
    for top, known in (("Sources", targets), ("Tests", targets), ("Apps", APP_CLASSES)):
        strays = sorted({path for path in swift_files(root, top) if "/".join(path.split("/")[:2]) not in known})
        for directory in sorted({"/".join(path.split("/")[:2]) for path in strays}):
            if top == "Apps":
                problems.append((SPEC, None, f"{directory} has no class: say in `APP_CLASSES` in {script} what is "
                                 "checked there."))
            else:
                problems.append((None, None, f"{directory} holds Swift and is no target's directory."))
    return problems


@functools.lru_cache(maxsize=None)
def yaml_audit():
    specification = importlib.util.spec_from_file_location("yaml_audit", os.path.join(HERE, "yaml-audit.py"))
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def app_problems(root):
    """The source paths of the Xcode project's targets, each in a directory of the class its target may build."""
    reader = yaml_audit()
    try:
        spec = reader.load(os.path.join(root, SPEC))
    except (reader.Refused, OSError, UnicodeDecodeError) as problem:
        raise Unreadable(f"{SPEC} could not be read ({problem})")
    problems, templates = [], spec.get("targetTemplates") or {}
    targets = dict(spec.get("targets") or {})
    if not targets:
        raise Unreadable(f"{SPEC} has no targets")
    for name, target in list(targets.items()) + list(templates.items()):
        is_test = str(target.get("type") or "").startswith("bundle.")
        for item in target.get("sources") or []:
            path = item if isinstance(item, str) else item.get("path")
            place = os.path.normpath(os.path.join("Apps", str(path)))
            directory = "/".join(place.split("/")[:2])
            kind = APP_CLASSES.get(directory) or (CLASSES.get(directory) if is_test else None)
            if kind is None:
                problems.append((SPEC, None, f"{name} builds {place}, which has no class an app's target may build "
                                 "(`APP_CLASSES` in .github/scripts/portable-core.py)."))
            elif not is_test and kind != "app":
                problems.append((SPEC, None, f"{name} builds {place}, whose class is `{kind}`: nothing checks it as an "
                                 "app's source."))
    return problems


def check(root, manifest, allowlist):
    """(problems, a summary) of the checkout at root."""
    targets = targets_of(manifest)
    problems = directory_problems(root, targets) + app_problems(root)
    entries = read_allowlist(allowlist)
    package_modules = {directory.split("/")[1] for directory in targets} | set().union(*targets.values())
    sources, findings, counts = {}, [], collections.Counter()

    def read(path):
        if path not in sources:
            sources[path] = load(root, path)
        return sources[path]

    for directory, kind in sorted(CLASSES.items()):
        if kind == "unscanned" or directory not in targets:
            continue
        for path in swift_files(root, directory):
            try:
                source = read(path)
            except Unreadable as problem:
                problems.append((path, problem.line, str(problem)))
                continue
            counts[kind] += 1
            findings += conditionals(source, kind)
            problems += [(path, source.tokens[index].line, message)
                         for index, message in imports(source, kind, targets[directory], package_modules)]
            if kind == "core":
                findings += core_names(source)
    try:
        services = services_of([read(path) for directory in SERVICES for path in swift_files(root, directory)])
    except Unreadable as problem:  # one of them is among the problems already, unless it is Apple's side
        raise Unreadable(str(problem))
    if not services:
        raise Unreadable("the service modules export no type: nothing in Apps/ could be checked against them")
    for directory, kind in sorted(APP_CLASSES.items()):
        for path in swift_files(root, directory) if kind == "app" else ():
            try:
                source = read(path)
            except Unreadable as problem:
                problems.append((path, problem.line, str(problem)))
                continue
            counts[kind] += 1
            findings += app_names(source, services)
            if not imports_a_framework(source, package_modules):
                findings.append(Finding(path, 1, "", PLAIN_FILE, True))
    for kind in ("core", "service", "linux", "primitive", "test", "app"):
        if not counts[kind]:
            raise Unreadable(f"no source of class `{kind}` was read")
    problems += compare(findings, entries, sources)
    return problems, (f"{counts['core']} core sources name no platform and no effect, and import only what they "
                      f"declare; {sum(counts.values()) - counts['core']} others keep to the rules of their class; "
                      f"{len(entries)} entries in {ALLOWLIST} hold.")


def annotation(path, line, message):
    where = f" file={path}" + (f",line={line}" if line else "") if path else ""
    return f"::error{where}::" + message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--allowlist")
    options = parser.parse_args()
    allowlist = options.allowlist or os.path.join(options.root, ALLOWLIST)
    try:
        try:
            manifest = json.load(sys.stdin)
            targets_of(manifest)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, StopIteration) as problem:
            raise Unreadable(f"what `swift package dump-package` printed could not be read ({type(problem).__name__}: "
                             f"{problem})")
        problems, summary = check(options.root, manifest, allowlist)
    except Unreadable as problem:
        print(annotation(ALLOWLIST if problem.line else None, problem.line, str(problem)))
        return 1
    for path, line, message in problems:
        place = f"{path}:{line}: " if path and line else f"{path}: " if path else ""
        print(annotation(path, line, place + message))
    if problems:
        print(f"{len(problems)} problem(s). The rules are ADR 0012's D8 "
              "(docs/adr/0012-platform-ports-and-linux-ci-guide.md).")
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
