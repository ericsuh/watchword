"""What the AutoFill extension's own sources may name (docs/02-architecture.md §9.3).

They are compiled only on a Mac, and a compiler would accept every one of these mistakes: the package's products are
linked whole, so a session, a store, a network client or a log is one line away. The extension is an adapter in front of
`AutoFillRequestModel`, which holds what it may answer; this keeps it one. `yaml-audit.py` holds which files and products
the targets are made of."""

import importlib.util
import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

APPS = os.path.join(support.ROOT, "Apps")
AUDIT = os.path.join(support.ROOT, ".github", "scripts", "yaml-audit.py")
CONTROLLER = os.path.join("AutoFill", "CredentialProviderViewController.swift")
IDENTIFIERS = os.path.join("Shared", "AccessibilityID.swift")
IMPORTS = {
    "AppKit", "AuthenticationServices", "SwiftUI", "UIKit",
    "WatchwordAppleServices", "WatchwordAutoFill", "WatchwordMatching", "WatchwordPresentation",
}
# A file the apps and the UI tests compile too, which needs nothing else.
IMPORTS_OF = {IDENTIFIERS: {"Foundation"}}
# Sessions, stores and Keychains of its own; the network; anywhere a login could be left behind; a way to a page. Such a
# list cannot be complete: SwiftUI, AppKit and UIKit have other ways to a file, a page or a server. It catches the usual
# mistakes; the short list of imports narrows the rest, and whoever reviews a change here reads for them.
NAMES = re.compile(
    r"\b(VaultSession|\w*RecordStore|\w*KeychainStore|\w*URLSession\w*|\w*HTTPClient|\w*HTTPTransport|NW[A-Z]\w+|Logger|NSLog|os_log|print"
    r"|debugPrint|dump|UserDefaults|FileManager|UIPasteboard|NSPasteboard|openURL|Link|AsyncImage|FileHandle|OSLog"
    r"|contentsOf|contentsOfFile|open(?=\())\b")


def load_spec(path):
    found = importlib.util.spec_from_file_location("yaml_audit", AUDIT)
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module.load(path)


def sources(apps):
    """{path: text} of every Swift file an app extension of `apps`/project.yml compiles, wherever a source leads:
    XcodeGen takes a folder with everything below it. The spec's own list, so there is no second one to forget."""
    found = {}
    for target in load_spec(os.path.join(apps, "project.yml"))["targets"].values():
        if target.get("type") != "app-extension":
            continue
        for source in target["sources"]:
            path = source if isinstance(source, str) else source["path"]
            for pattern in [] if isinstance(source, str) else source.get("excludes", []):
                assert pattern in ("*.plist", "*.entitlements"), f"{path} leaves out {pattern}"
            files = [path] if path.endswith(".swift") else [
                os.path.relpath(os.path.join(directory, name), apps)
                for directory, _, names in os.walk(os.path.join(apps, path)) for name in names]
            assert files, f"{path} holds nothing"
            for name in files:
                if name.endswith(".swift"):
                    with open(os.path.join(apps, name), encoding="utf-8") as handle:
                        found[name] = handle.read()
    return found


def code(text):
    """The lines of a Swift file without its comments. The sources hold no block comments (swift-format) and no string
    with `//` in it, which the test checks."""
    return [line.split("//")[0].rstrip() for line in text.splitlines()]


def problems(text, imports=IMPORTS):
    found = []
    if re.search(r"/\*|\"[^\"\n]*//", text):
        found.append("a block comment, or // in a string")
    for line in code(text):
        # Of a string only what is written into it with \( ) is code.
        line = re.sub(r'"[^"\\]*(\\\([^"]*\))?[^"\\]*"', r'"\1"', line)
        if re.search(r"\bimport\b", line):
            match = re.fullmatch(r"\s*import (\w+)", line)
            if not match or match.group(1) not in imports:
                found.append(f"import: {line.strip()}")
        for name in NAMES.findall(line):
            found.append(f"name: {name}")
    return found


def check(apps):
    """What is wrong with the extension's sources, each with its file."""
    every = sources(apps)
    found = [f"{name}: {problem}" for name, text in sorted(every.items())
             for problem in problems(text, IMPORTS_OF.get(name, IMPORTS))]
    # One completion and one cancellation, both in the function the model's one reply reaches.
    controller = "\n".join(code(every.get(CONTROLLER, "")))
    body = controller.partition("private func answer(")[2].partition("\n    }\n")[0]
    for call in ("completeRequest(", "cancelRequest("):
        count = sum(line.count(call) for text in every.values() for line in code(text))
        if count != 1 or body.count(call) != 1:
            found.append(f"{call} is written {count} times, {body.count(call)} of them in answer")
    return found


class ExtensionSourceTests(unittest.TestCase):
    def test_the_extension_names_nothing_beyond_its_list(self):
        self.assertEqual(check(APPS), [])

    def test_every_file_it_compiles_is_read(self):
        names = sources(APPS)
        for name in (CONTROLLER, os.path.join("AutoFillUI", "AutoFillRequestView.swift"), IDENTIFIERS):
            self.assertIn(name, names)

    def test_a_file_is_found_wherever_the_spec_leads(self):
        """A folder below a source, the file shared with the app, and a source the spec gains later."""
        mistakes = (
            ("import WatchwordKit", "import: import WatchwordKit"), ("import Network", "import: import Network"),
            ("func a() { print(1) }", "name: print"), ("let a = URLSession.shared", "name: URLSession"),
            ("func a() { context.completeRequest(withSelectedCredential: a) }", "completeRequest( is written 2 times"),
            ("func a() { context.cancelRequest(withError: a) }", "cancelRequest( is written 2 times"),
        )
        places = (
            os.path.join("AutoFill", "More", "Deeper", "Extra.swift"), os.path.join("AutoFillUI", "More", "Extra.swift"),
            IDENTIFIERS, os.path.join("Later", "Extra.swift"),
        )
        for place in places:
            for line, expected in mistakes:
                with self.subTest(place=place, line=line), tempfile.TemporaryDirectory() as directory:
                    apps = os.path.join(directory, "Apps")
                    shutil.copytree(APPS, apps, ignore=shutil.ignore_patterns("*.xcodeproj", "UITests"))
                    if place.startswith("Later"):
                        spec = os.path.join(apps, "project.yml")
                        with open(spec, encoding="utf-8") as handle:
                            text = handle.read()
                        head, extension, rest = text.partition("  AutoFillExtension-iOS:\n")
                        rest = rest.replace("    sources:\n", "    sources:\n      - Later\n", 1)
                        changed = head + extension + rest
                        self.assertNotEqual(changed, text)
                        with open(spec, "w", encoding="utf-8") as handle:
                            handle.write(changed)
                    path = os.path.join(apps, place)
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "a", encoding="utf-8") as handle:
                        handle.write(f"\n{line}\n")
                    self.assertTrue(any(expected in problem for problem in check(apps)), check(apps))

    def test_only_the_shared_file_may_import_foundation(self):
        self.assertEqual(problems("import Foundation", IMPORTS_OF[IDENTIFIERS]), [])
        self.assertNotEqual(problems("import Foundation"), [])
        self.assertNotEqual(problems("import SwiftUI", IMPORTS_OF[IDENTIFIERS]), [])

    def test_the_check_sees_what_it_is_for(self):
        for line, expected in (
            ("import WatchwordKit", "import: import WatchwordKit"),
            ("    @testable import WatchwordAppleServices", "import: @testable import WatchwordAppleServices"),
            ("import class Foundation.URLSession", "import: import class Foundation.URLSession"),
            ("let session = VaultSession(store: store)", "name: VaultSession"),
            ("print(credential.password)", "name: print"),
            ("URLSession.shared.dataTask(with: url)", "name: URLSession"),
            ("let store = try SQLiteRecordStore(url: url)", "name: SQLiteRecordStore"),
            ("AsyncImage(url: icon)", "name: AsyncImage"),
            ("let handle = FileHandle.standardError", "name: FileHandle"),
            ("let text = try String(contentsOf: url, encoding: .utf8)", "name: contentsOf"),
            ("let text = try String(contentsOfFile: path, encoding: .utf8)", "name: contentsOfFile"),
            ("let log = OSLog(subsystem: name, category: name)", "name: OSLog"),
            ("extensionContext.open(url)", "name: open"),
        ):
            with self.subTest(line=line):
                self.assertIn(expected, problems(line))
        self.assertEqual(problems("let model = AutoFillRequestModel(openVault: { try open })"), [])
        self.assertIn("name: print", problems('let a = "\\(print(1))"'))
        self.assertEqual(problems('func a(_ b: Int) -> String { "settings.import.\\(b)" }'), [])
        self.assertEqual(problems("/// `VaultSession` is not named in code\nimport SwiftUI"), [])


if __name__ == "__main__":
    unittest.main()
