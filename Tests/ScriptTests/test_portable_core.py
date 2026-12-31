""".github/scripts/assert-portable-core.sh (`mise run audit:portable-core`) and its reader, portable-core.py: what a core
source may name and import (ADR 0012, D1 and D8). The cases run over a small checkout that has a directory of every
class, so each finding is the case's own. The audit itself, in ci.yml's `linux` job, is what reads this repository."""

import importlib.util
import json
import os
import re
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

SCRIPTS = os.path.join(support.ROOT, ".github", "scripts")
SCRIPT = os.path.join(SCRIPTS, "assert-portable-core.sh")
CORE_FILE = "Sources/WatchwordKit/Case.swift"
TEST_FILE = "Tests/WatchwordKitTests/Case.swift"
FAKE_SWIFT = r"""#!/usr/bin/env python3
import os, sys
assert sys.argv[1:] == ["package", "dump-package"], sys.argv
sys.stdout.write(open(os.environ["STUB_MANIFEST"], encoding="utf-8").read())
sys.exit(int(os.environ.get("STUB_STATUS", "0")))
"""
SPEC = """name: Watchword
targets:
  Watchword-iOS:
    type: application
    sources:
      - path: Shared
      - path: iOS
  WatchwordUITests:
    type: bundle.ui-testing
    sources:
      - path: UITests
      - path: Shared/AccessibilityID.swift
"""


def load(name):
    specification = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(SCRIPTS, name + ".py"))
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


core = load("portable-core")


class PortableCoreTestCase(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.manifest = {"targets": []}
        for directory in core.CLASSES:
            top, name = directory.split("/")
            depends = ["WatchwordModel", "SecureMemory"] if name != "WatchwordModel" else []
            self.manifest["targets"].append({
                "name": name, "type": "test" if top == "Tests" else "regular",
                "dependencies": [{"byName": [other, None]} for other in depends]})
            self.write(f"{directory}/Sound.swift", "import Foundation\n\nstruct Sound {}\n")
        self.write("Sources/WatchwordCommonServices/Store.swift", "public actor SQLiteRecordStore {}\n")
        for directory in core.APP_CLASSES:
            self.write(f"{directory}/Screen.swift", "import SwiftUI\n")
        self.write("Apps/project.yml", SPEC)

    def problems(self, files=None, allowlist=""):
        """The (file, line, message) of each problem, with files written into the checkout first."""
        for path, text in (files or {}).items():
            self.write(path, text)
        if allowlist and not allowlist.startswith("because:"):
            allowlist = "because: a test\n" + allowlist
        return core.check(self.scratch, self.manifest, self.write("allowlist.txt", allowlist))[0]

    def of(self, text, path=CORE_FILE, allowlist=""):
        """The messages for one file's text."""
        return [message for _, _, message in self.problems({path: text}, allowlist)]

    def assertRefused(self, text, said, path=CORE_FILE, listable=False):
        """That text is refused, for what `said` says, once; and that listing the line helps only if listable."""
        found = self.of(text, path)
        self.assertEqual(len(found), 1, found)
        self.assertIn(said, found[0])
        entry = re.search(r"`  (\S+\.swift: 1x .*?)` (?:to|below)", found[0])
        self.assertEqual(entry is not None, listable, found[0])
        if listable:
            self.assertEqual(self.of(text, path, f"  {entry.group(1)}\n"), [])


class NamesTests(PortableCoreTestCase):
    def test_the_small_checkout_has_no_problem(self):
        self.assertEqual(self.problems(), [])

    def test_an_effect_by_name_is_refused_wherever_it_stands(self):
        for text in ("let store = FileManager.default\n", "func f(_ session: URLSession) {}\n", "print(1)\n",
                     "let data = try Data(contentsOf: url)\n", "let data = try Data.init(contentsOf: url)\n",
                     "let s = try String(\n    contentsOf: url)\n", "typealias Files = FileManager\n",
                     "let f = Foundation.FileManager.default\n", "let f = `FileManager`.default\n",
                     "extension FileManager {}\n", "let q = DispatchQueue\n    .main\n", 'let e = getenv("HOME")\n',
                     "try data.write(to: url, options: Data.WritingOptions.atomic)\n",
                     "struct S<T: URLSessionDelegate> {}\n", 'let t = "\\(ProcessInfo.processInfo)"\n',
                     'let t = #"\\#(Bundle.main)"#\n', 'let t = """\n    \\(Bundle.main)\n    """\n',
                     "let a = 1 /* one */; let b = Bundle.main\n", "try data.write(to: url)\n",
                     'try text.write(to: url, atomically: true, encoding: .utf8)\n',
                     "try text\n    .write(\n        to: url)\n",
                     'try text.write(toFile: "a", atomically: true, encoding: .utf8)\n',
                     "let data: Data = try .init(contentsOf: url)\n", "let list = NSDictionary(contentsOf: url)\n",
                     "let list = NSArray(contentsOf: url)\n", "let files = NSFileManager.default\n",
                     'let file = fopen("a", "r")\n', 'let file = open("a", O_RDONLY)\n',
                     "let url = URL(fileURLWithPath: path)\n", "class C { @objc func f() {} }\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "an effect by name")
        for text in ("writer.write(value)\n", "write(to: log)\n", "func write(to log: Log) {}\n", "let object = try await open(staged)\n",
                     "let all = Array(rows)\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(text), [])

    def test_two_of_one_line_are_one_finding(self):
        self.assertRefused("let a = FileManager.default, b = FileManager.default\n", "an effect by name")
        self.assertRefused("let now = Date(), id = UUID()\n", "the system's clock", listable=True)

    def test_a_binding_of_secure_memory_s_is_refused(self):
        for name in core.BINDINGS:
            with self.subTest(name=name):
                self.assertRefused(f"let binding = {name}.self\n", "a binding of SecureMemory's")

    def test_the_system_s_clock_identifiers_randomness_and_waiting_need_a_listed_line(self):
        for text in ("let now = Date()\n", "let now = Date.now\n", "let now = Date\n    .now\n", "let now: Date = .now\n",
                     "let now = Foundation.Date()\n", "let now = Date.init()\n",
                     "let now = `Date`()\n", "let id = UUID()\n", "let make = UUID.init\n",
                     "let now = given ?? .now\n", "f { 1 } .now\n", "guard expiry > .now else { return }\n",
                     "let at = flag ? .now : given\n", "let at = flag ?.now : given\n", "let at = flag? .now : given\n",
                     "let on = !.now\n", "return .now\n",
                     "let at = Date.timeIntervalSinceReferenceDate\n", "let now = NSDate()\n", "let id = NSUUID()\n",
                     "let now = time(nil)\n", "let now = time(&raw)\n", "gettimeofday(&now, nil)\n",
                     "clock_gettime(CLOCK_REALTIME, &now)\n", "let one = arc4random()\n",
                     "let one = arc4random_uniform(6)\n", "wait(clock: .continuous)\n", "wait(clock: .suspending)\n",
                     "sleep(1)\n", "usleep(1)\n", "nanosleep(&pause, nil)\n", "let wait = Task.sleep\n",
                     "try await Task<Never, Never>.sleep(nanoseconds: 1)\n",
                     "var generator = SystemRandomNumberGenerator()\n", "let clock = ContinuousClock()\n",
                     "let clock: any WallClock = SystemWallClock()\n", "try await Task.sleep(for: .seconds(1))\n",
                     "let one = Int.random(in: 0..<9)\n",
                     "let one = list.randomElement()\n", "let mixed = list.shuffled()\n", "list.shuffle()\n",
                     "let draw = list.randomElement\n",
                     "let past = date.timeIntervalSinceNow\n", "self.sleep = sleep ?? Self.systemSleep(now: now)\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "the system's clock, identifier, randomness or waiting", listable=True)

    def test_an_initialiser_of_a_type_not_named_is_refused_and_says_to_name_it(self):
        for text in ("let now: Date = .init()\n", "call(id: .init())\n", "let now = given ?? .init()\n",
                     "let now = flag ? .init() : given\n", "return .init()\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "This cannot tell which: write the type's name")
        self.assertEqual(self.of("let sound: Sound = .init(loud: true)\n"), [])

    def test_a_dot_with_something_before_it_is_a_member(self):
        for text in ("let at = x?.now\n", "let at = x!.now\n", "let at = Foo<T>.now\n", "let at = x?!.now\n",
                     "let at = Foo<Bar<T>>.now\n", "let at = { clock }.now\n", "let at = clocks[0].now\n",
                     "let at = clock().now\n", "let at = `in`.now\n", 'let at = "a".now\n', "let s = Foo<T>.init()\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(text), [])

    def test_what_comes_from_the_caller_is_no_finding(self):
        for text in ("let one = list.randomElement(using: &generator)\n",
                     "let mixed = list.shuffled(using: &generator)\n",
                     "list.shuffle(using: &generator)\n", "try await clock.sleep(until: later)\n",
                     "try await sleep(.seconds(1))\n", "let time = time(of: item)\n",
                     "func sleep(_ pause: Duration) {}\n", "self.random = random\n",
                     "let at = Date(timeIntervalSince1970: 0)\n", 'let id = UUID(uuidString: "")\n',
                     "let make = Date.init(timeIntervalSince1970:)\n", "let ids = texts.compactMap(UUID.init(uuidString:))\n",
                     "let one = Int.random(in: 0..<9, using: &generator)\n", "try await self.sleep(.seconds(1))\n",
                     "let now = clock.now\n", "let now = clock\n    .now\n", "let now = await self.clock.now()\n", "self.init()\n", "super.init()\n",
                     "let sound = Sound.init()\n", "let when: Date? = nil\n", "let kind = UUID.self\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(text), [])

    def test_a_cast_to_an_existential_needs_a_listed_line(self):
        for text in ("if error is any StorageFailure {}\n", "let store = port as? any DeletingStore\n",
                     "let store = port as! any DeletingStore\n", "let store = port as? (any DeletingStore)\n",
                     "switch error {\ncase is any StorageFailure: break\ndefault: break\n}\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "a cast to an existential", listable=True)
        for text in ("let port = store as any RecordStore\n", "if error is CancellationError {}\n",
                     "if let error = error as? VaultError {}\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(text), [])

    def test_reflection_needs_a_listed_line_and_a_mirror_that_redacts_does_not(self):
        for text in ("let name = String(describing: value)\n", "let name = String(reflecting: value)\n",
                     "let name = String.init(\n    describing: value)\n", "let mirror = Mirror(reflecting: value)\n",
                     "public var customMirror: Mirror { Mirror(reflecting: value) }\n"):
            with self.subTest(text=text):
                found = self.of(text)
                self.assertTrue(found and all("reflection" in message for message in found), found)
        self.assertEqual(self.of("var customMirror: Mirror { Mirror(self, children: [:]) }\n"), [])

    def test_what_foundation_decides_by_table_or_locale_needs_a_listed_line(self):
        for text in ("let t = text.trimmingCharacters(in: .whitespacesAndNewlines)\n",
                     "let t = text.trimmingCharacters(in: .whitespaces)\n", "let t = date.formatted()\n",
                     "let t = a.localizedStandardCompare(b)\n", "let t = text.localizedLowercase\n",
                     "let t = text.folding(options: [], locale: nil)\n", "let f = DateFormatter()\n",
                     "let t = text.decomposedStringWithCompatibilityMapping\n", "throw CocoaError(.fileNoSuchFile)\n",
                     'let t = text.trimmingCharacters(in: spaces)\n', 'let s = CharacterSet(charactersIn: " ")\n',
                     "let day = Calendar(identifier: .gregorian)\n", "let s = all.union(.newlines)\n",
                     "let s = all.union(.alphanumerics)\n", "let s = all.union(.urlQueryAllowed)\n",
                     'let t = NSLocalizedString("a", comment: "")\n', "let t = text.capitalized\n",
                     "let t = text.uppercased(with: locale)\n", "let t = text.lowercased(with: locale)\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "what Foundation decides by the platform's tables", listable=True)
        for text in ("let shown = secretKey.formatted\n", "let t = text.lowercased()\n", "let n = table.letters\n",
                     "let c: CharacterClasses = [.symbols]\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(text), [], "the core's own")

    def test_another_name_for_one_of_them_is_refused(self):
        for text in ("typealias Moment = Date\n", "typealias ID = Foundation.UUID\n", "typealias Job = Task\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "another name for one of the above")
        for text in ("typealias Now = @Sendable () -> Date\n", "typealias Pair = (UUID, Date)\n",
                     "typealias Job = Task<Void, Never>\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(text), [])

    def test_what_a_comment_or_a_string_says_is_no_code(self):
        for text in ("// FileManager and Date()\n", "/// `print`\n", "/* FileManager */\n",
                     "/* /* nested */ FileManager */\n", 'let t = "FileManager Date()"\n', 'let t = "\\"FileManager"\n',
                     'let t = #"a "quoted" \\(FileManager) name"#\n', 'let t = """\n    FileManager "x" Date()\n    """\n',
                     'let t = "//"; let u = "/*"\n', 'let t = ""\n', 'let t = #""#\n',
                     'let t = "\\(name)FileManager"\n', 'let t = "\\(call("FileManager"))"\n', "let r = /FileManager/\n",
                     "f(/FileManager/, [/Bundle/])\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(text), [])

    def test_code_right_behind_a_comment_or_a_string_is_read(self):
        for text in ("/* a */ FileManager.default\n", "/* /* a */ */ FileManager.default\n",
                     'f("/*"); FileManager.default; f("*/")\n', 'f("//"); FileManager.default\n',
                     'f(#"\\"#); FileManager.default; f("")\n', 'f(""); FileManager.default; f("")\n',
                     'f("""\n    " \\""" /*\n    """); FileManager.default\n', "let r = /a\\/b/; FileManager.default\n",
                     "let half = a / b; FileManager.default; let c = d / e\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "an effect by name")

    def test_text_this_cannot_read_for_certain_is_refused(self):
        for text, said in (("let a = 1\r\n", "a carriage return"), ("let a = \0\n", "a NUL"),
                           ("/* open\n", "a block comment that does not end"), ('let t = "open\n', "does not end in its line"),
                           ('let t = """\nopen\n', "a string that does not end"), ('let t = "\\(open\n', "does not end"),
                           ("let r = #/FileManager/#\n", "a regular expression literal"),
                           ('let r = /"/\n', "may begin a regular expression"),
                           ("let r = a>/b; FileManager.default; c/d\n", "right behind an operator's mark"),
                           ("let r = !/a/\n", "right behind an operator's mark")):
            with self.subTest(text=text):
                found = self.of(text)
                self.assertTrue(len(found) == 1 and said in found[0] and CORE_FILE in found[0], found)

    def test_only_a_core_source_is_held_to_the_names(self):
        for path in (TEST_FILE, "Sources/WatchwordCommonServices/Case.swift", "Sources/SecureMemory/Case.swift",
                     "Sources/WatchwordAppleServices/Case.swift", "Sources/WatchwordTestSupport/Case.swift"):
            with self.subTest(path=path):
                self.assertEqual(self.of("let now = Date(), files = FileManager.default\n", path), [])
                os.remove(self.path(path))


class ConditionalTests(PortableCoreTestCase):
    def test_a_core_source_or_a_service_may_have_only_a_listed_debug_part(self):
        for path in (CORE_FILE, "Sources/WatchwordCommonServices/Case.swift"):
            for line in ("#if os(Linux)", "#if canImport(Darwin)", "#if !DEBUG", "#if DEBUG && os(iOS)", "# if os(iOS)",
                         "#if swift(>=6.4)", "#if targetEnvironment(simulator)", "#if DEBUG // on a Mac"):
                with self.subTest(path=path, line=line):
                    self.assertRefused(f"import Foundation\n{line}\n#endif\n", "a platform or build conditional", path)
            self.assertRefused("import Foundation\n#if DEBUG\n#endif\n", "a platform or build conditional", path, True)
            self.assertRefused("@available(macOS 15, *)\nstruct S {}\n", "a platform or build conditional", path)
            self.assertRefused("if #available(iOS 18, *) {}\n", "a platform or build conditional", path)
            self.assertRefused("if #unavailable(iOS 18) {}\n", "a platform or build conditional", path)
            self.assertEqual(self.of("@available(*, unavailable)\nstruct S {}\n", path), [])
            os.remove(self.path(path))

    def test_a_second_part_of_a_listed_one_is_a_finding_of_its_own(self):
        text = "#if DEBUG\n#elseif os(Linux)\n#endif\n"
        self.assertIn("#elseif os(Linux)", self.of(text, allowlist=f"  {CORE_FILE}: 1x #if DEBUG\n")[0])

    def test_the_other_half_of_a_listed_one_is_refused(self):
        """It is the code that only a Release build has, which no test runs."""
        for module in ("Kit", "CommonServices", "LinuxServices"):
            path = f"Sources/Watchword{module}/Case.swift"
            with self.subTest(path=path):
                text, allowed = "import Foundation\n#if DEBUG\n#else\n#endif\n", f"  {path}: 1x #if DEBUG\n"
                self.assertEqual(self.of(text.replace("#else\n", ""), path, allowed), [])
                found = self.of(text, path, allowed)
                self.assertTrue(len(found) == 1 and "a platform or build conditional: `#else`" in found[0], found)
                found = self.of(text, path, allowed + f"  {path}: 1x #else\n")
                self.assertEqual(len(found), 2, "listing it admits nothing")
            os.remove(self.path(path))
        path = "Sources/SecureMemory/Case.swift"
        self.assertEqual(self.of("#if canImport(CommonCrypto)\n#else\n#endif\n", path,
                                 f"  {path}: 1x #if canImport(CommonCrypto)\n"), [])

    def test_every_conditional_of_the_primitive_is_listed(self):
        path = "Sources/SecureMemory/Case.swift"
        self.assertRefused("import Foundation\n#if canImport(CommonCrypto)\n#endif\n", "conditional", path, True)

    def test_a_test_may_be_guarded_whole(self):
        for path in (TEST_FILE, "Sources/WatchwordTestSupport/Case.swift"):
            for guard in ("#if os(Linux)", "#if canImport(Darwin)", "#if canImport(CloudKit)"):
                with self.subTest(path=path, guard=guard):
                    self.assertRefused(f"{guard}\n    import Foundation\n    #if DEBUG\n    #endif\n#endif\n".replace(
                        "    #if DEBUG\n    #endif\n", ""), "conditional", path, True)
            for text in ("import Foundation\n#if os(Linux)\n#endif\n", "#if os(Linux)\n#endif\nimport Foundation\n",
                         "#if os(Linux)\n#else\n#endif\n", "#if os(macOS)\nimport Foundation\n#endif\n",
                         "// first\n#if os(Linux)\n#endif\n"):
                with self.subTest(path=path, text=text):
                    self.assertRefused(text, "conditional", path)
            os.remove(self.path(path))

    def test_a_linux_service_may_be_guarded_whole_and_no_other_may(self):
        text = "#if os(Linux)\n    import Foundation\n#endif\n"
        self.assertRefused(text, "conditional", "Sources/WatchwordLinuxServices/Case.swift", True)
        self.write("Sources/WatchwordLinuxServices/Case.swift", "")
        self.assertRefused(text, "conditional", "Sources/WatchwordCommonServices/Case.swift")
        self.write("Sources/WatchwordCommonServices/Case.swift", "")
        for changed in (text.replace("os(Linux)", "canImport(Darwin)"), "import Foundation\n" + text):
            self.assertRefused(changed, "conditional", "Sources/WatchwordLinuxServices/Case.swift")

    def test_the_import_shim_is_one_file_s(self):
        text = ("import Foundation\n\n#if canImport(FoundationNetworking)\n    import FoundationNetworking\n#endif\n")
        self.assertRefused(text, "conditional", core.IMPORT_SHIM, True)
        self.write(core.IMPORT_SHIM, "")
        self.assertRefused(text, "conditional", TEST_FILE)
        self.write(TEST_FILE, "")
        self.assertRefused(text.replace("#endif", "    let more = 1\n#endif"), "conditional", core.IMPORT_SHIM)

    def test_apple_s_side_is_not_scanned(self):
        self.assertEqual(self.of("#if os(iOS)\nimport UIKit\n#endif\n", "Sources/WatchwordAppleServices/Case.swift"), [])


class ImportTests(PortableCoreTestCase):
    def test_a_core_source_imports_what_its_target_declares_and_two_modules_of_the_toolchain(self):
        self.assertEqual(self.of("import Foundation\nimport Observation\nimport SecureMemory\nimport WatchwordModel\n"), [])
        self.assertRefused("import WatchwordStore\n", "WatchwordStore is not a dependency its target declares")
        for name in ("Darwin", "Glibc", "Security", "CryptoKit", "SQLite3", "Combine", "os", "FoundationNetworking"):
            with self.subTest(name=name):
                self.assertRefused(f"import {name}\n", f"the core may not import {name}")

    def test_an_import_is_plain_and_alone(self):
        for text in ("@_exported import Foundation\n", "@testable import WatchwordModel\n", "public import Foundation\n",
                     "@_spi(Hidden) import WatchwordModel\n", "@preconcurrency import WatchwordModel\n",
                     "import struct Foundation.URL\n", "import WatchwordModel.Item\n", "import Foundation; let a = 1\n",
                     "let a = 1; import Foundation\n", "@_spi(Hidden)\nimport WatchwordModel\n"):
            with self.subTest(text=text):
                self.assertRefused(text, "an import may be only `import <Module>`")

    def test_a_scoped_or_attributed_import_is_still_one_of_the_module(self):
        for text in ("import struct WatchwordStore.StoredRecord\n", "@_spi(Hidden) import WatchwordStore\n",
                     "import `WatchwordStore`\n"):
            with self.subTest(text=text):
                self.assertIn("WatchwordStore is not a dependency", " ".join(self.of(text)))

    def test_a_test_or_a_service_declares_the_package_modules_it_imports(self):
        for path in (TEST_FILE, "Sources/WatchwordCommonServices/Case.swift"):
            self.assertRefused("import WatchwordStore\n", "WatchwordStore is not a dependency", path)
            self.assertEqual(self.of("import WatchwordModel\nimport Dispatch\n", path), [])
            os.remove(self.path(path))
        self.assertEqual(self.of("@testable import WatchwordModel\n@_spi(Testing) import SecureMemory\n", TEST_FILE), [])
        self.assertRefused("@testable import WatchwordStore\n", "WatchwordStore is not a dependency", TEST_FILE)
        for text in ("@_exported import Foundation\n", "public import Foundation\n"):
            self.assertRefused(text, "hands the module on", TEST_FILE)

    def test_a_product_of_another_package_is_declared_too(self):
        target = next(target for target in self.manifest["targets"] if target["name"] == "WatchwordKit")
        self.assertRefused("import Crypto\n", "the core may not import Crypto")
        target["dependencies"].append({"product": ["Crypto", "swift-crypto", None, None]})
        self.assertEqual(self.of("import Crypto\n"), [])
        self.assertRefused("import Crypto\n", "Crypto is not a dependency", "Sources/WatchwordSync/Case.swift")


class DirectoryTests(PortableCoreTestCase):
    def test_the_core_is_the_one_assert_no_dependencies_has(self):
        with open(os.path.join(SCRIPTS, "assert-no-dependencies.sh"), encoding="utf-8") as handle:
            listed = re.search(r"^core = \{([^}]*)\}", handle.read(), re.M).group(1)
        self.assertEqual(set(re.findall(r'"(\w+)"', listed)), set(core.CORE))

    def test_a_target_without_a_class_is_refused(self):
        self.manifest["targets"].append({"name": "WatchwordNew", "type": "regular", "dependencies": []})
        self.write("Sources/WatchwordNew/New.swift", "")
        self.assertIn("Sources/WatchwordNew has no class: say in `CLASSES`", self.problems()[0][2])

    def test_a_class_without_a_target_is_refused(self):
        self.manifest["targets"] = [target for target in self.manifest["targets"] if target["name"] != "WatchwordKit"]
        messages = [message for _, _, message in self.problems()]
        self.assertIn("Sources/WatchwordKit is in `CLASSES` and is no target of Package.swift.", messages)
        self.assertIn("Sources/WatchwordKit holds Swift and is no target's directory.", messages)

    def test_a_target_whose_directory_holds_nothing_is_refused(self):
        shutil.rmtree(self.path("Sources/WatchwordSync"))
        self.assertIn("Sources/WatchwordSync holds no Swift file", self.problems()[0][2])

    def test_swift_in_no_target_s_directory_is_refused(self):
        for path in ("Sources/Stray.swift", "Tests/Loose/More/Stray.swift"):
            with self.subTest(path=path):
                self.assertIn("holds Swift and is no target's directory", self.problems({path: ""})[0][2])
                os.remove(self.path(path))

    def test_a_file_in_a_folder_of_a_target_is_read(self):
        self.assertRefused("let files = FileManager.default\n", "an effect", "Sources/WatchwordKit/Deep/Er/Case.swift")

    def test_a_checkout_with_nothing_of_a_class_is_refused(self):
        """A reader that finds nothing to read has found nothing wrong."""
        self.write("Sources/WatchwordCommonServices/Store.swift", "actor SQLiteRecordStore {}\n")
        with self.assertRaisesRegex(core.Unreadable, "the service modules export no type"):
            self.problems()
        self.write("Sources/WatchwordCommonServices/Store.swift", "public actor SQLiteRecordStore {}\n")
        for directory in core.APP_CLASSES:
            shutil.rmtree(self.path(directory))
        with self.assertRaisesRegex(core.Unreadable, "no source of class `app` was read"):
            self.problems()
        self.manifest["targets"] = []
        with self.assertRaisesRegex(core.Unreadable, "the manifest has no targets"):
            self.problems()

    def test_a_target_with_a_path_of_its_own_is_refused(self):
        self.manifest["targets"][0]["path"] = "Elsewhere"
        with self.assertRaisesRegex(core.Unreadable, "a path of its own"):
            self.problems()


class AppTests(PortableCoreTestCase):
    def spec(self, target):
        return [message for _, _, message in self.problems({"Apps/project.yml": SPEC + target})]

    def test_a_directory_of_apps_without_a_class_is_refused(self):
        found = self.problems({"Apps/Watch/Screen.swift": "import SwiftUI\n"})
        self.assertIn("Apps/Watch has no class: say in `APP_CLASSES`", found[0][2])

    def test_every_source_path_of_the_project_is_in_a_class_its_target_may_build(self):
        target = "  Extra:\n    type: {}\n    sources:\n      - path: {}\n"
        for kind, path, said in (
                ("application", "Watch", "Extra builds Apps/Watch, which has no class"),
                ("application", "../Sources/WatchwordKit", "Extra builds Sources/WatchwordKit, which has no class"),
                ("application", "../Elsewhere", "Extra builds Elsewhere, which has no class"),
                ("application", ".", "Extra builds Apps, which has no class"),
                ("app-extension", "UITests", "Extra builds Apps/UITests, whose class is `app-test`")):
            with self.subTest(path=path):
                found = self.spec(target.format(kind, path))
                self.assertTrue(len(found) == 1 and said in found[0], found)
        for kind, path in (("application", "Shared"), ("app-extension", "AutoFill/More"),
                           ("bundle.unit-test", "../Tests/WatchwordAppleServicesTests")):
            with self.subTest(path=path):
                self.assertEqual(self.spec(target.format(kind, path)), [])

    def test_a_short_source_and_a_template_s_are_read_too(self):
        self.assertIn("Extra builds Apps/Watch", self.spec("  Extra:\n    type: application\n    sources: [Watch]\n")[0])
        self.assertIn("Base builds Apps/Watch", self.spec(
            "targetTemplates:\n  Base:\n    sources:\n      - path: Watch\n")[0])

    def test_a_project_that_cannot_be_read_or_names_no_target_is_refused(self):
        for text, said in (("targets: {a: 1}\n", "could not be read"), ("name: Watchword\n", "has no targets")):
            with self.subTest(text=text), self.assertRaisesRegex(core.Unreadable, said):
                self.problems({"Apps/project.yml": text})

    def test_an_app_source_that_names_no_framework_belongs_in_the_core_or_on_the_list(self):
        path = "Apps/Shared/Rule.swift"
        for text in ("import Foundation\nimport WatchwordKit\n\nenum Rule {}\n",
                     "import Dispatch\nimport os\nimport Combine\n", "import Observation\n", "enum Rule {}\n"):
            found = self.of(text, path)
            self.assertTrue(len(found) == 1 and "imports no framework of the platform's" in found[0], found)
            self.assertIn(f"add `  {path}: file` to", found[0])
        self.assertEqual(self.of(text, path, f"  {path}: file\n"), [])
        self.assertIn("imports a framework of the platform's now: take the entry out",
                      self.of("import SwiftUI\n", path, f"  {path}: file\n")[0])
        self.assertEqual(self.of("enum Rule {}\n", "Apps/UITests/Rule.swift"), self.problems({path: "import SwiftUI\n"}))

    def test_an_app_constructs_no_service(self):
        path = "Apps/iOS/Case.swift"
        for text in ("let store = SQLiteRecordStore()\n", "let store = `SQLiteRecordStore`()\n",
                     "let store = SQLiteRecordStore.init()\n",
                     "let store: SQLiteRecordStore? = nil\n",
                     "let ports = try ProductionComposition.services(\n    container: url, keychain: keychain)\n"):
            with self.subTest(text=text):
                found = self.of("import SwiftUI\n" + text, path)
                self.assertTrue(len(found) == 1 and "a service constructed in an app" in found[0], found)
        for text in ("let limit = SQLiteRecordStore.maximum\n", "let ports = try ProductionComposition.services(for: url)\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of("import SwiftUI\n" + text, path), [])


class AllowlistTests(PortableCoreTestCase):
    LINE = "id: UUID = UUID(),"
    OTHER = "Sources/WatchwordSync/Other.swift"

    def text(self, count=1, line=LINE):
        return "import Foundation\n" + f"    {line}\n" * count

    def one(self, files, allowlist):
        found = self.problems(files, allowlist)
        self.assertEqual(len(found), 1, found)
        return found[0]

    def test_a_line_not_listed_says_what_to_write_and_where(self):
        path, line, message = self.one({CORE_FILE: self.text()}, "")
        self.assertEqual((path, line), (CORE_FILE, 2))
        self.assertIn(f"If it has to stay, add `  {CORE_FILE}: 1x {self.LINE}` to {core.ALLOWLIST} under a `because:`", message)
        self.assertEqual(self.problems({CORE_FILE: self.text(3)}, f"  {CORE_FILE}: 3x {self.LINE}\n"), [])

    def test_a_line_that_moved_names_its_entry_and_the_new_one(self):
        entry = f"  {self.OTHER}: 1x {self.LINE}\n"
        path, line, message = self.one({CORE_FILE: self.text(), self.OTHER: ""}, entry)
        self.assertEqual((path, line), (CORE_FILE, 2))
        self.assertIn(f"{core.ALLOWLIST}:2 lists this line for {self.OTHER}, which does not have it any more: if it moved, "
                      f"change that entry to `{CORE_FILE}: 1x {self.LINE}`.", message)
        os.remove(self.path(self.OTHER))
        self.assertEqual(self.one({}, entry)[2], message, "the file it was in may be gone")

    def test_a_line_that_was_copied_within_its_file_says_where_both_are(self):
        path, line, message = self.one({CORE_FILE: self.text(2)}, f"  {CORE_FILE}: 1x {self.LINE}\n")
        self.assertEqual((path, line), (CORE_FILE, 3))
        self.assertIn(f"`{self.LINE}` is listed 1x and is there 2x (line 2, 3). One of them is new: take it out, or change "
                      f"{core.ALLOWLIST}:2 to `{CORE_FILE}: 2x {self.LINE}` if its reason holds for each.", message)

    def test_a_line_that_was_copied_to_another_file_names_the_entry_of_the_first(self):
        path, _, message = self.one({CORE_FILE: self.text(), self.OTHER: self.text()}, f"  {self.OTHER}: 1x {self.LINE}\n")
        self.assertEqual(path, CORE_FILE)
        self.assertIn(f"{core.ALLOWLIST}:2 lists the same line for {self.OTHER}, which still has it: take one of them out, or "
                      f"add `  {CORE_FILE}: 1x {self.LINE}` below that entry if its reason holds here too.", message)

    def test_a_line_that_moved_to_two_files_is_not_said_to_be_where_it_was(self):
        third = "Sources/WatchwordStore/Third.swift"
        found = self.problems({CORE_FILE: self.text(), third: self.text(), self.OTHER: ""},
                              f"  {self.OTHER}: 1x {self.LINE}\n")
        self.assertEqual([path for path, _, _ in found], [CORE_FILE, third])
        self.assertIn("if it moved, change that entry", found[0][2])
        self.assertIn("If it has to stay, add", found[1][2])

    def test_a_line_there_less_often_than_listed(self):
        self.assertIn(f"is listed 3x and is there 2x (line 2, 3). Change {core.ALLOWLIST}:2 to "
                      f"`{CORE_FILE}: 2x {self.LINE}`, so that another cannot come back unseen.",
                      self.one({CORE_FILE: self.text(2)}, f"  {CORE_FILE}: 3x {self.LINE}\n")[2])

    def test_a_line_reworded_names_the_entry_it_had(self):
        message = self.one({CORE_FILE: self.text(line="id: UUID = UUID(), name: String,")},
                           f"  {CORE_FILE}: 1x {self.LINE}\n")[2]
        self.assertIn(f"{core.ALLOWLIST}:2 lists `{self.LINE}`, which this file does not have any more: if this is that line, "
                      "reworded, change the entry to", message)

    def test_an_entry_with_nothing_left_to_admit_is_refused_at_its_own_line(self):
        entry = f"  {CORE_FILE}: 1x {self.LINE}\n"
        for files, said in (({CORE_FILE: ""}, f"has no line `{self.LINE}` any more: take the entry out."),
                            ({CORE_FILE: self.text(line="let a = 1")}, "any more: take the entry out.")):
            path, line, message = self.one(files, entry)
            self.assertEqual((path, line), (core.ALLOWLIST, 2))
            self.assertIn(said, message)
        self.assertIn("needs an entry: take the entry out", self.one(
            {CORE_FILE: "import Foundation\n"}, f"  {CORE_FILE}: 1x import Foundation\n")[2])
        os.remove(self.path(CORE_FILE))
        self.assertIn("is no file this reads: take the entry out", self.one({}, entry)[2])

    def test_a_refusal_no_line_may_be_listed_for_stays_one(self):
        text = "let files = FileManager.default"
        found = self.problems({CORE_FILE: text + "\n"}, f"  {CORE_FILE}: 1x {text}\n")
        self.assertEqual([message.split(":")[0] for _, _, message in found], ["an effect by name", "nothing in `let files = "
                         f"FileManager.default` in {CORE_FILE} needs an entry"])

    def test_the_form_of_the_file(self):
        reason = "because: why\n         and more\n"
        entry = f"  {CORE_FILE}: 1x {self.LINE}\n"
        self.assertEqual(self.problems({CORE_FILE: self.text()}, "because: one\n\n# note\n" + entry), [])
        self.assertEqual(core.read_allowlist(self.write("list.txt", reason + entry))[0].reason, "why and more")
        for text, said in ((entry, "an entry before any `because:`"), (reason + entry + entry, "is listed on line 3 already"),
                           (reason + entry.replace("1x", "0x"), "not a line this can read"),
                           (reason + entry.replace("1x ", ""), "not a line this can read"),
                           (reason + "Kit: 1x a\n", "not a line this can read"), ("because:\n", "not a line this can read"),
                           (reason + "\n         more\n", "not a line this can read")):
            with self.subTest(text=text), self.assertRaisesRegex(core.Unreadable, re.escape(said)):
                core.read_allowlist(self.write("list.txt", text))

    def test_every_reason_here_says_something(self):
        for entry in core.read_allowlist(os.path.join(support.ROOT, core.ALLOWLIST)):
            self.assertGreater(len(entry.reason.split()), 4, entry)


class ScriptTests(PortableCoreTestCase):
    def setUp(self):
        super().setUp()
        self.install("swift", FAKE_SWIFT)
        for name in ("assert-portable-core.sh", "portable-core.py", "yaml-audit.py"):
            os.makedirs(self.path(".github", "scripts"), exist_ok=True)
            shutil.copy(os.path.join(SCRIPTS, name), self.path(".github", "scripts", name))
        self.write(core.ALLOWLIST, "")

    def script(self, manifest=None, **environment):
        self.write("manifest.json", json.dumps(self.manifest) if manifest is None else manifest)
        result = self.run_process(["bash", self.path(".github", "scripts", "assert-portable-core.sh")],
                                  STUB_MANIFEST=self.path("manifest.json"), **environment)
        return result.returncode, result.stdout + result.stderr

    def test_a_sound_checkout_passes_and_says_what_was_read(self):
        status, output = self.script()
        self.assertEqual(status, 0, output)
        self.assertRegex(output, r"^13 core sources name no platform and no effect")
        self.assertNoBytecode(self.path(".github"))

    def test_a_finding_is_an_annotation_on_its_line_and_fails(self):
        self.write(CORE_FILE, "import Foundation\n\nlet files = FileManager.default // 100%\n")
        status, output = self.script()
        self.assertEqual(status, 1, output)
        self.assertIn(f"::error file={CORE_FILE},line=3::{CORE_FILE}:3: an effect by name", output)
        self.assertIn("100%25", output)
        self.assertIn("1 problem(s)", output)

    def test_an_allowlist_that_is_missing_or_cannot_be_read_fails(self):
        self.write(core.ALLOWLIST, "what\n")
        status, output = self.script()
        self.assertEqual(status, 1, output)
        self.assertIn(f"::error file={core.ALLOWLIST},line=1::not a line this can read", output)
        os.remove(self.path(core.ALLOWLIST))
        status, output = self.script()
        self.assertTrue(status == 1 and "could not be read" in output, output)

    def test_a_manifest_that_is_missing_or_cannot_be_read_fails(self):
        for manifest in ("", "[]", "{}", '{"targets": []}', '{"targets": [{"name": "WatchwordKit"}]}'):
            with self.subTest(manifest=manifest):
                status, output = self.script(manifest)
                self.assertTrue(status == 1 and "::error" in output, output)
        status, output = self.script(STUB_STATUS="1")
        self.assertTrue(status == 1 and "dump-package` failed, so no source was checked" in output, output)

    def test_a_source_that_is_no_utf8_fails(self):
        self.write(CORE_FILE, b"let a = \xff\n")
        status, output = self.script()
        self.assertTrue(status == 1 and f"{CORE_FILE} could not be read" in output, output)

if __name__ == "__main__":
    unittest.main()
