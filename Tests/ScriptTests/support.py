"""What the script tests share: the repository's paths, made-up pictures and exports, stand-ins for the tools the
scripts call (`gh`, `sips`, `mise`, `xcrun`, `xcodebuild`), and git repositories that stand in for the packages an app
build fetches, so everything runs on any machine with python3, bash, git and jq."""

import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "screenshots.yml")
INDEX_HELPER = os.path.join(ROOT, "mise-tasks", "app", "screenshots-index.py")
TASK = os.path.join(ROOT, "mise-tasks", "app", "screenshots")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
# In place of mise-tasks/swift.sh (task_with_plain_swift).
PLAIN_SWIFT = 'exec swift "$@"\n'


def png(width, height, pixel):
    """An 8-bit RGB PNG whose pixel at (x, y) is pixel(x, y), written the simplest way a PNG can be."""

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    rows = b"".join(b"\x00" + b"".join(bytes(pixel(x, y)) for x in range(width)) for y in range(height))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return PNG_SIGNATURE + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def decode_png(data):
    """(width, height, rows of RGB bytes) of a PNG written as `png` writes one: 8-bit RGB, no filtering."""
    assert data[:8] == PNG_SIGNATURE, "not a PNG"
    position, width, height, packed = 8, 0, 0, b""
    while position < len(data):
        (length,) = struct.unpack_from(">I", data, position)
        kind, body = data[position + 4 : position + 8], data[position + 8 : position + 8 + length]
        (checksum,) = struct.unpack_from(">I", data, position + 8 + length)
        assert checksum == zlib.crc32(kind + body), f"bad checksum in {kind}"
        if kind == b"IHDR":
            width, height, depth, colour, _, _, interlace = struct.unpack(">IIBBBBB", body)
            assert (depth, colour, interlace) == (8, 2, 0), "not 8-bit RGB"
        elif kind == b"IDAT":
            packed += body
        position += 12 + length
    raw = zlib.decompress(packed)
    stride = 1 + width * 3
    assert len(raw) == stride * height, "the pixel data is not the size the header says"
    rows = []
    for y in range(height):
        assert raw[y * stride] == 0, "a filtered row"
        rows.append(raw[y * stride + 1 : (y + 1) * stride])
    return width, height, rows


def screen(width=60, height=120, shade=0, dark=False):
    """A picture with something drawn in it, so a thumbnail of it is not one flat colour: light like a light
    interface, or dark like a dark one. Its top left pixel is (base + shade, base, base)."""
    base = 10 if dark else 200
    return png(width, height, lambda x, y: (base + (x + shade) % 50, base + y % 50, base))


def blank(width=60, height=120):
    return png(width, height, lambda x, y: (255, 255, 255))


# `sips -s format bmp -z <height> <width> <source> --out <target>`, as screenshots-index.py calls it: resamples a
# PNG written by `png` above (nearest pixel) into a bottom-up 24-bit BMP.
FAKE_SIPS = r'''#!/usr/bin/env python3
import struct, sys, zlib
arguments = sys.argv[1:]
assert arguments[:3] == ["-s", "format", "bmp"] and arguments[3] == "-z" and arguments[7] == "--out", arguments
height, width, source, target = int(arguments[4]), int(arguments[5]), arguments[6], arguments[8]
data = open(source, "rb").read()
if data[:8] != b"\x89PNG\r\n\x1a\n":
    sys.exit(1)
position, packed = 8, b""
while position < len(data):
    (length,) = struct.unpack_from(">I", data, position)
    kind, body = data[position + 4 : position + 8], data[position + 8 : position + 8 + length]
    if kind == b"IHDR":
        source_width, source_height = struct.unpack_from(">II", body)
    elif kind == b"IDAT":
        packed += body
    position += 12 + length
raw = zlib.decompress(packed)
stride = 1 + source_width * 3
padding = b"\x00" * (-(width * 3) % 4)
rows = []
for y in range(height - 1, -1, -1):
    start = (y * source_height // height) * stride + 1
    row = b""
    for x in range(width):
        offset = start + (x * source_width // width) * 3
        red, green, blue = raw[offset : offset + 3]
        row += bytes((blue, green, red))
    rows.append(row + padding)
pixels = b"".join(rows)
header = b"BM" + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
header += struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
open(target, "wb").write(header + pixels)
'''

# `gh api [--paginate [--slurp]] [--method M] <path> [-F body=@file] [-f key=value]... [--jq expression]`: answers from
# $GH_STUB/responses.json (path -> JSON, or a list of pages, which --slurp prints as one array), applies --jq with the
# real jq, and records every call in $GH_STUB/calls.jsonl. As in gh, a field without `--method` makes the request a POST, and `-f` fields of a GET are its
# query string (form-encoded, in the order given), which is how the path is looked up and recorded.
FAKE_GH = r'''#!/usr/bin/env python3
import json, os, subprocess, sys, urllib.parse
home = os.environ["GH_STUB"]
arguments = sys.argv[1:]
if arguments[:2] == ["release", "create"]:
    with open(os.path.join(home, "calls.jsonl"), "a", encoding="utf-8") as log:
        log.write(json.dumps({"method": "RELEASE", "path": arguments[2], "body": arguments[3:], "paginate": False}) + "\n")
    sys.exit(int(os.environ.get("GH_RELEASE_EXIT", "0")))
assert arguments[0] == "api", arguments
method, path, expression, body, paginate, slurp, rest = None, None, None, None, False, False, arguments[1:]
fields = []
while rest:
    word = rest.pop(0)
    if word == "--paginate":
        paginate = True
    elif word == "--slurp":
        slurp = True
    elif word == "--method":
        method = rest.pop(0)
    elif word == "-f":
        key, equals, value = rest.pop(0).partition("=")
        assert key and equals, arguments
        fields.append((key, value))
    elif word == "--jq":
        expression = rest.pop(0)
    elif word == "-F":
        field = rest.pop(0)
        assert field.startswith("body=@"), field
        body = open(field[len("body=@"):], encoding="utf-8").read()
    else:
        assert path is None and not word.startswith("-"), arguments
        path = word
assert not slurp or (paginate and expression is None), "gh takes --slurp only with --paginate and without --jq"
if method is None:
    method = "POST" if fields or body is not None else "GET"
if fields and method == "GET":
    path += ("&" if "?" in path else "?") + urllib.parse.urlencode(fields)
with open(os.path.join(home, "calls.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps({"method": method, "path": path, "body": body, "paginate": paginate}) + "\n")
responses = json.load(open(os.path.join(home, "responses.json"), encoding="utf-8"))
if method != "GET":
    answer = [{"html_url": "https://github.test/comment"}]
elif path not in responses:
    sys.stderr.write(f"gh: no such thing as {path} (HTTP 404)\n")
    sys.exit(1)
else:
    answer = responses[path] if isinstance(responses[path], list) and paginate else [responses[path]]
text = json.dumps(answer) if slurp else "".join(json.dumps(page) for page in answer)
if expression is None:
    sys.stdout.write(text)
else:
    sys.exit(subprocess.run(["jq", "-r", expression], input=text, text=True).returncode)
'''


# `curl … -w '%{redirect_url}' … <address>`, as screenshots.yml's comment job asks where an artifact is served from:
# prints what $GH_STUB/redirects.json has for the address, follows nothing, and records the call.
FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys
home = os.environ["GH_STUB"]
arguments = sys.argv[1:]
assert "%{redirect_url}" in arguments and "-L" not in arguments and "--location" not in arguments, arguments
address = arguments[-1]
with open(os.path.join(home, "calls.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps({"method": "REDIRECT", "path": address, "body": None, "paginate": False}) + "\n")
redirects = json.load(open(os.path.join(home, "redirects.json"), encoding="utf-8"))
if address not in redirects:
    sys.exit(22)
sys.stdout.write(redirects[address])
'''


def workflow_script(step_name, workflow=WORKFLOW):
    """The `run: |` block of the step so named in a workflow (screenshots.yml unless another is given), as the runner
    would hand it to bash."""
    with open(workflow, encoding="utf-8") as handle:
        lines = handle.read().split("\n")
    start = next(index for index, line in enumerate(lines) if line.strip() == f"- name: {step_name}")
    run = next(index for index in range(start, len(lines)) if lines[index].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    body = []
    for line in lines[run + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


def linked_scratch(add_cleanup, prefix):
    """A new temporary directory, named through a symbolic link to it, both removed when the test (or class) ends.
    On macOS $TMPDIR is under /var, a link to /private/var, so a path a test builds and the same path resolved differ;
    on Linux they did not, and two tests that compared one with the other passed here and failed on a Mac (PR #26).
    The link gives every machine the Mac's case. The rule it holds the tests to: a script compares paths only after
    resolving them (realpath), and a test expects a path in the form the script means it, the one it was given or the
    resolved one, never whichever its own temporary directory happens to be. add_cleanup is a test's addCleanup, or a
    class's addClassCleanup."""
    real = tempfile.mkdtemp(prefix=prefix)
    add_cleanup(shutil.rmtree, real, ignore_errors=True)
    link = real + "-link"
    os.symlink(real, link)
    add_cleanup(os.unlink, link)
    return link


class ScriptTestCase(unittest.TestCase):
    """A scratch directory with a `bin` of stand-in tools that comes first on PATH."""

    def setUp(self):
        self.scratch = linked_scratch(self.addCleanup, "watchword-script-test-")
        self.bin = os.path.join(self.scratch, "bin")
        os.mkdir(self.bin)
        self.environment = {
            "PATH": self.bin + os.pathsep + os.environ["PATH"],
            "HOME": self.scratch,
            "LC_ALL": "C",
        }
        # What macOS's `python3` and other Xcode-provided tools need to find themselves.
        for name in ("DEVELOPER_DIR", "TMPDIR"):
            if name in os.environ:
                self.environment[name] = os.environ[name]

    def path(self, *parts):
        return os.path.join(self.scratch, *parts)

    def copy_of_tasks(self, *directories):
        """Copies mise-tasks/<directory> for each directory into the scratch directory, for a test that must see
        what a run leaves beside the scripts (the real tree's __pycache__ may already hold what this run would
        write)."""
        for directory in directories:
            shutil.copytree(os.path.join(ROOT, "mise-tasks", directory), self.path("mise-tasks", directory),
                            ignore=shutil.ignore_patterns("__pycache__"))
        return self.path("mise-tasks")

    def task_with_plain_swift(self, name):
        """The path of a scratch copy of the task mise-tasks/<name>, with the files beside it, whose swift.sh hands its
        arguments to the `swift` on PATH: for what a task does with swift's answers. test_swift_sqlite.py has the real
        one, and checks that every task calls it."""
        directory = os.path.dirname(name)
        if not directory:
            os.makedirs(self.path("mise-tasks"), exist_ok=True)
            shutil.copy(os.path.join(ROOT, "mise-tasks", name), self.path("mise-tasks"))
        elif not os.path.exists(self.path("mise-tasks", directory)):
            self.copy_of_tasks(directory)
        self.write(os.path.join("mise-tasks", "swift.sh"), PLAIN_SWIFT)
        return self.path("mise-tasks", name)

    def assertNoBytecode(self, root):
        """Under `python3 -I`, PYTHONDONTWRITEBYTECODE is ignored (-I implies -E): a task that loads a module by path
        must pass -B, or the import writes __pycache__ beside the scripts (merge-gate review of PR #26, round 3)."""
        written = [os.path.join(where, name) for where, names, _ in os.walk(root) for name in names
                   if name == "__pycache__"]
        self.assertEqual(written, [], "a task wrote bytecode beside its scripts")

    def install(self, name, text):
        """Puts an executable stand-in called name on PATH."""
        target = os.path.join(self.bin, name)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(text.replace("#!/usr/bin/env python3", "#!" + sys.executable, 1))
        os.chmod(target, os.stat(target).st_mode | stat.S_IXUSR)
        return target

    def write(self, relative, data):
        target = self.path(relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb" if isinstance(data, bytes) else "w") as handle:
            handle.write(data)
        return target

    def read(self, *parts):
        with open(self.path(*parts), encoding="utf-8") as handle:
            return handle.read()

    def export(self, name, attachments):
        """A directory as `xcresulttool export attachments` writes one. attachments: [(label, extension, bytes)],
        in the order they were attached."""
        directory = self.path(name)
        os.makedirs(directory)
        listed = []
        for number, (label, extension, data) in enumerate(attachments):
            unique = f"00000000-0000-0000-0000-{number:012d}"
            exported = f"{unique}{extension}"
            with open(os.path.join(directory, exported), "wb") as handle:
                handle.write(data)
            listed.append(
                {
                    "exportedFileName": exported,
                    "suggestedHumanReadableName": f"{label}_0_{unique}{extension}",
                    "timestamp": 1000.0 + number,
                }
            )
        with open(os.path.join(directory, "manifest.json"), "w", encoding="utf-8") as handle:
            json.dump([{"testIdentifier": "ScreenshotTourTests/testTour()", "attachments": listed}], handle)
        return directory

    def run_process(self, command, **environment):
        return subprocess.run(
            command,
            cwd=self.scratch,
            env={**self.environment, **environment},
            capture_output=True,
            text=True,
            check=False,
        )


def index_attachment(*screens):
    """The tour's `screens-index` attachment for screens [(name, caption)]."""
    return ("screens-index", ".txt", "".join(f"{name}\t{caption}\n" for name, caption in screens).encode())


# xcodebuild, as the app tasks call it. Appends its arguments to $STUB_LOG. Where Xcode would check packages out, it
# does, with real git: under the directory given by `-clonedSourcePackagesDirPath`, or under its own DerivedData in
# $HOME when it is given none. `-resolvePackageDependencies` lays out $STUB_CHECKOUTS, and any other call lays out
# $STUB_REBUILT (if set), as a build that resolved again would. Each is JSON, {package: how}: {"repository", "commit"}
# is a clone checked out at that commit, with "edit" (a tracked file changed) or "add" (a file added) if given;
# {"plain": true} is a directory that is no working copy; {"link": path} is a symbolic link. It records what it did in
# workspace-state.json, as Xcode does. A call with `-derivedDataPath` also lays down the products $STUB_PRODUCTS
# describes ({"ios" | "macos": {path under Build/Products: contents}}), and one with `-archivePath` those $STUB_ARCHIVE
# describes, {path in the archive's Products/Applications: contents}. A test run prints the file $STUB_OUTPUT names,
# as xcodebuild prints its tests' results. Exits as $STUB_RESOLVE_EXIT or $STUB_EXIT say.
FAKE_XCODEBUILD = r'''#!/usr/bin/env python3
import json, os, shutil, subprocess, sys
arguments = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(arguments) + "\n")
resolving = "-resolvePackageDependencies" in arguments
if "-clonedSourcePackagesDirPath" in arguments:
    packages = arguments[arguments.index("-clonedSourcePackagesDirPath") + 1]
else:
    derived = os.path.join(os.environ["HOME"], "Library", "Developer", "Xcode", "DerivedData")
    packages = os.path.join(derived, "Watchword-stand-in", "SourcePackages")
plan = os.environ.get("STUB_CHECKOUTS" if resolving else "STUB_REBUILT", "")
if plan:
    checkouts = os.path.join(packages, "checkouts")
    if os.path.isdir(checkouts):
        for name in os.listdir(checkouts):
            path = os.path.join(checkouts, name)
            if os.path.islink(path):
                os.remove(path)
            elif os.path.isdir(path):
                shutil.rmtree(path)
    os.makedirs(checkouts, exist_ok=True)
    recorded = []
    for name, how in sorted(json.loads(plan).items()):
        target = os.path.join(checkouts, name)
        if how.get("plain"):
            os.makedirs(target)
            with open(os.path.join(target, "Sources.swift"), "w", encoding="utf-8") as handle:
                handle.write("// from nowhere in particular\n")
        elif how.get("link"):
            os.symlink(how["link"], target)
        else:
            subprocess.run(["git", "clone", "-q", how["repository"], target], check=True)
            subprocess.run(["git", "-C", target, "checkout", "-q", "--detach", how["commit"]], check=True)
            if how.get("edit"):
                with open(os.path.join(target, "Sources.swift"), "a", encoding="utf-8") as handle:
                    handle.write(how["edit"])
            if how.get("add"):
                with open(os.path.join(target, how["add"]), "w", encoding="utf-8") as handle:
                    handle.write("// added after the checkout\n")
        state = {"name": "sourceControlCheckout", "checkoutState": {"revision": how.get("commit")}}
        reference = {"identity": name, "kind": "remoteSourceControl", "location": how.get("repository")}
        recorded.append({"packageRef": reference, "state": state, "subpath": name})
    with open(os.path.join(packages, "workspace-state.json"), "w", encoding="utf-8") as handle:
        json.dump({"object": {"artifacts": [], "dependencies": recorded}, "version": 7}, handle)
if resolving:
    sys.exit(int(os.environ.get("STUB_RESOLVE_EXIT", "0")))
if os.environ.get("STUB_OUTPUT") and arguments[0] != "build-for-testing":
    with open(os.environ["STUB_OUTPUT"], encoding="utf-8") as handle:
        sys.stdout.write(handle.read())
if "-derivedDataPath" in arguments and os.environ.get("STUB_PRODUCTS"):
    root = os.path.join(arguments[arguments.index("-derivedDataPath") + 1], "Build", "Products")
    platform = "ios" if "Watchword-iOS" in arguments else "macos"
    for relative, contents in json.loads(os.environ["STUB_PRODUCTS"])[platform].items():
        target = os.path.join(root, relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(contents.encode("latin-1"))
if "-archivePath" in arguments:
    root = os.path.join(arguments[arguments.index("-archivePath") + 1], "Products", "Applications")
    for relative, contents in json.loads(os.environ["STUB_ARCHIVE"]).items():
        target = os.path.join(root, relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(contents.encode("latin-1"))
if arguments[0] in ("test", "test-without-building") and os.environ.get("STUB_TEST_EXIT"):
    sys.exit(int(os.environ["STUB_TEST_EXIT"]))  # the tests fail, the build (build-for-testing) does not
sys.exit(int(os.environ.get("STUB_EXIT", "0")))
'''


# What a Mac's `lipo` and `otool` say of a binary, which in the tests is Mach-O's first bytes and then text: one holding
# SQLITE_MARK loads an SQLite, one holding DAMAGED_MARK cannot be read, and universal() joins one for each architecture.
SQLITE_MARK = "sqlite3_open_v2"
DAMAGED_MARK = "a damaged binary"
SYSTEM_SQLITE = "/usr/lib/libsqlite3.dylib"
THIN = b"\xcf\xfa\xed\xfe"
CPU = {"arm64": 0x0100000C, "x86_64": 0x01000007}


def universal(**slices):
    '''A universal binary: universal(x86_64=…, arm64=…), each the text of a binary with one architecture.'''
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    offset, bodies = 8 + 20 * len(slices), b""
    for name, text in slices.items():
        body = THIN + struct.pack("<I", CPU[name]) + text.encode("latin-1")
        header += struct.pack(">IIIII", CPU[name], 0, offset + len(bodies), len(body), 0)
        bodies += body
    return (header + bodies).decode("latin-1")


# The SQLite a binary loads is $STUB_SQLITE, and in an Intel one $STUB_INTEL_SQLITE: the system's by default, "none" for
# no such library, "nothing" for no library at all, "odd" for a line that names none. Of a universal binary `otool`
# shows the arm64 half, whatever it is told, as LLVM's does on such a Mac. $STUB_LIPO makes lipo leave an architecture
# out ("one"), name one twice ("twice"), take out the wrong one ("wrong") or read nothing ("fails").
FAKE_BINARY_TOOL = rf'''#!/usr/bin/env python3
import os, struct, sys
tool, arguments = os.path.basename(sys.argv[0]), sys.argv[1:]
lie = os.environ.get("STUB_LIPO")
path = arguments[0] if "-thin" in arguments else arguments[-1]
with open(path, "rb") as handle:
    data = handle.read()
names = {{number: name for name, number in {CPU!r}.items()}}
if data[:4] == b"\xca\xfe\xba\xbe":
    slices = {{}}
    for entry in range(struct.unpack(">I", data[4:8])[0]):
        cpu, _, offset, size, _ = struct.unpack(">IIIII", data[8 + 20 * entry:28 + 20 * entry])
        slices[names[cpu]] = data[offset:offset + size]
elif data[:4] == {THIN!r}:
    slices = {{names.get(struct.unpack("<I", (data[4:8] + bytes(4))[:4])[0], "arm64"): data}}
elif tool == "otool":
    print(path + ": is not an object file")
    sys.exit(0)
else:
    sys.exit("fatal error: lipo: can't figure out the architecture type of: " + path)
if tool == "lipo" and "-thin" in arguments:
    wanted = arguments[arguments.index("-thin") + 1]
    if len(slices) == 1 and data[:4] == {THIN!r}:
        sys.exit("fatal error: lipo: input file (" + path + ") must be a fat file when the -thin option is specified")
    with open(arguments[arguments.index("-output") + 1], "wb") as handle:
        handle.write(slices["arm64" if lie == "wrong" else wanted])
elif tool == "lipo":
    assert arguments[0] == "-archs"
    if lie == "fails":
        sys.exit("fatal error: lipo: truncated or malformed object: " + path)
    shown = list(slices)
    if len(shown) > 1:
        shown = {{"one": ["arm64"], "twice": ["arm64", "arm64"]}}.get(lie, shown)
    print(" ".join(shown) + " ")
else:
    assert "-L" in arguments
    shown = "arm64" if "arm64" in slices else list(slices)[0]
    library = os.environ.get("STUB_SQLITE" if shown == "arm64" else "STUB_INTEL_SQLITE") or "{SYSTEM_SQLITE}"
    print(path + ":")
    if library != "nothing":
        print("\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1356.0.0)")
    if library == "odd":
        print("\tBad offset (99) for name of LC_LOAD_DYLIB command 3")
    if b"{DAMAGED_MARK}" in slices[shown]:
        sys.exit("error: '" + path + "': truncated or malformed object")
    if library not in ("none", "nothing", "odd") and b"{SQLITE_MARK}" in slices[shown]:
        print("\t" + library + " (compatibility version 9.0.0, current version 382.0.0)")
'''


def git(directory, *arguments):
    """Runs git in directory as nobody in particular, with no configuration but its own, and returns what it printed."""
    environment = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Script Tests",
        "GIT_AUTHOR_EMAIL": "tests@example.invalid",
        "GIT_COMMITTER_NAME": "Script Tests",
        "GIT_COMMITTER_EMAIL": "tests@example.invalid",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    done = subprocess.run(
        ["git", "-C", directory, *arguments], env=environment, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def track(directory, path, content):
    """Puts a file into the index of a repository and not on the disk. There, a Mac takes `MISE.toml` for mise.toml, and
    `git add` with it."""
    data = content.encode() if isinstance(content, str) else content
    blob = subprocess.run(["git", "-C", directory, "hash-object", "-w", "--stdin"], input=data, capture_output=True,
                          check=True).stdout.decode().strip()
    git(directory, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")


class PackageSources:
    """Git repositories that stand in for the packages an app build fetches: swift-crypto and swift-asn1, each with
    the commit that is pinned and a later one (a moved tag, a newer release), and a package nobody allowed."""

    def __init__(self, directory):
        self.repositories, self.commits = {}, {}
        for name, versions in (("swift-crypto", 2), ("swift-asn1", 2), ("swift-extra", 1)):
            path = os.path.join(directory, name)
            os.makedirs(path)
            git(path, "init", "-q")
            self.repositories[name], self.commits[name] = path, []
            for version in range(versions):
                with open(os.path.join(path, "Sources.swift"), "w", encoding="utf-8") as handle:
                    handle.write(f"// {name}, version {version}\n")
                git(path, "add", "Sources.swift")
                git(path, "commit", "-q", "-m", f"{name} {version}")
                self.commits[name].append(git(path, "rev-parse", "HEAD"))

    def pins(self):
        """ALLOWED_PINS for these repositories: the first commit of each of the two allowed packages."""
        return " ".join(f"{name}={self.commits[name][0]}" for name in ("swift-crypto", "swift-asn1"))

    def at(self, name, version=0, **more):
        return {"repository": self.repositories[name], "commit": self.commits[name][version], **more}

    def plan(self, **changes):
        """What xcodebuild checks out, as JSON for the stand-in: the pinned commits, with changes laid over them
        (keyed swift_crypto, swift_asn1, swift_extra; None leaves a package out)."""
        packages = {"swift-crypto": self.at("swift-crypto"), "swift-asn1": self.at("swift-asn1")}
        for key, how in changes.items():
            name = key.replace("_", "-")
            if how is None:
                del packages[name]
            else:
                packages[name] = how
        return json.dumps(packages)


def pinned_tripwire(case, sources):
    """A copy of assert-no-dependencies.sh under the test's scratch directory, the same in every line but the one
    that names the allowed commits, which names the stand-in repositories' instead (a real commit ID cannot be given
    to a made-up repository). Returns its path."""
    with open(os.path.join(ROOT, ".github", "scripts", "assert-no-dependencies.sh"), encoding="utf-8") as handle:
        text = handle.read()
    pattern = re.compile(r'^export ALLOWED_PINS="swift-crypto=[0-9a-f]{40} swift-asn1=[0-9a-f]{40}"$', re.MULTILINE)
    case.assertEqual(len(pattern.findall(text)), 1, "the script names its allowed commits on one line, in one form")
    target = case.write(os.path.join(".github", "scripts", "assert-no-dependencies.sh"), pattern.sub(
        f'export ALLOWED_PINS="{sources.pins()}"', text))
    os.chmod(target, 0o755)
    return target
