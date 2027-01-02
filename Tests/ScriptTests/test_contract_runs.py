"""mise-tasks/test/contract_runs.py: `test`, and `app:test-keychain` for the signed host, hold the contract runs in its output, contract-runs.txt and the conformers in
Sources/ and Apps/ to each other (ADR 0012, D2), so a run that stops happening fails."""

import os
import re
import sys
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

SCRIPT = os.path.join(support.ROOT, "mise-tasks", "test", "contract_runs.py")
LIST = os.path.join(support.ROOT, "mise-tasks", "test", "contract-runs.txt")


def printed(platform, listing=LIST):
    """What a whole run on "linux", on "darwin" or in "keychain-host" prints of its contracts, as the list has it."""
    with open(listing, encoding="utf-8") as handle:
        lines = [line.partition(": ") for line in handle.read().splitlines() if line and not line.startswith("#")]
    found = [entry.replace("run ", "contract-ran: ", 1) for place, _, entry in lines
             if place in ((platform,) if platform == "keychain-host" else ("any", platform)) and not entry.startswith("exempt ")]
    return "".join(line + "\n" for line in found)


class ContractRunsTestCase(support.ScriptTestCase):
    """A made-up checkout: a port, its contract, and a conformer of each sort."""

    CONTRACT = """
        import WatchwordSync
        public enum ThingContract {
            static func violations() { findings() }
            static func findings() {
                roundTrip(make())
                Self.copies(make())
            }
            // func commented() {}, which findings() does not call
            static func roundTrip() {}
            static func copies() { helper() }
            static func helper() {}
        }
        """
    LISTING = ["any: run Thing Memory", "any: exempt Thing Double: it breaks things", "darwin: run Thing Cloud",
               "darwin: contract-declared: Thing Cloud copies unmet: one record: no copies",
               "linux: run Thing Stand"]

    def setUp(self):
        super().setUp()
        self.write("docs/manual-tests/copies-by-hand.md", "")
        self.write("Apps/Shared/View.swift", "struct View {}\n")
        self.source("WatchwordSync/Thing.swift", """
            public protocol Thing: Sendable {}
            extension Thing { func help() {} }
            // struct Commented: Thing {}
            let text = "struct Quoted: Thing {"
            public struct Uses<T: Thing>: Sendable where T: Thing {}
            func take(_ thing: any Thing) {}
            """)
        self.source("WatchwordSync/Memory.swift", "public actor Memory: Thing {}\n")
        self.source("WatchwordTestSupport/ThingContract.swift", self.CONTRACT)
        self.source("WatchwordTestSupport/Double.swift", "struct Double: Thing {}\n")
        self.source("WatchwordAppleServices/Cloud.swift", """
            #if canImport(CloudKit)
                public final class Cloud<Database: Sendable>: Sendable,
                    Thing
                {}
            #endif
            """)
        self.source("WatchwordCommonServices/Stand.swift", "#if os(Linux)\n    struct Stand: Thing {}\n#endif\n")
        self.listing = list(self.LISTING)

    def source(self, path, text):
        self.write("Sources/" + path, textwrap.dedent(text))

    def check(self, output=None, platform="Linux"):
        self.write("contract-runs.txt", "# a comment\n\n" + "".join(line + "\n" for line in self.listing))
        self.write("log", printed(platform.lower(), self.path("contract-runs.txt")) if output is None else output)
        return self.run_process([sys.executable, "-I", "-B", SCRIPT, "--log", self.path("log"), "--root", self.scratch,
                                 "--list", self.path("contract-runs.txt"), "--platform", platform])

    def assert_agrees(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("::error", result.stdout)

    def assert_refused(self, result, *reasons):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        errors = [line for line in result.stdout.splitlines() if line.startswith("::error::contract-runs.txt: ")]
        self.assertEqual(len(errors), len(reasons), result.stdout)
        for error, reason in zip(errors, reasons):
            self.assertIn(reason, error)


class RunTests(ContractRunsTestCase):
    def test_a_whole_run_agrees_on_either_platform(self):
        result = self.check()
        self.assert_agrees(result)
        self.assertIn("Every contract run linux requires ran (2; obligations declared: 0).", result.stdout)
        result = self.check(platform="Darwin")
        self.assert_agrees(result)
        self.assertIn("Every contract run darwin requires ran (2; obligations declared: 1).", result.stdout)

    def test_a_run_that_did_not_happen_is_missed(self):
        """Removed, disabled, skipped or compiled out: all are no line. So is one that began too early to say."""
        for platform, name, where in (("Linux", "Memory", "any"), ("Darwin", "Memory", "any"), ("Darwin", "Cloud", "darwin"),
                                      ("Linux", "Stand", "linux")):
            with self.subTest(platform=platform, name=name):
                output = "".join(line for line in printed(platform.lower(), self.whole()).splitlines(True)
                                 if line != f"contract-ran: Thing {name}\n")
                self.assert_refused(self.check(output, platform),
                                    f"ThingContract did not run over {name}, which `{where}:` requires")

    def whole(self):
        self.write("whole.txt", "\n".join(self.LISTING))
        return self.path("whole.txt")

    def test_a_run_over_a_type_by_another_name_is_a_run_missed_and_one_unlisted(self):
        self.assert_refused(self.check("contract-ran: Thing Memories\ncontract-ran: Thing Stand\n"),
                            "did not run over Memory", "ran over Memories, which has no entry")

    def test_a_run_of_what_is_listed_as_not_run_is_refused(self):
        ran = printed("linux", self.whole())
        self.assert_refused(self.check(ran + "contract-ran: Thing Double\n"), "ran over Double, which is listed as exempt")
        self.assert_refused(self.check(ran + "contract-ran: Thing Cloud\n"), "ran over Cloud, which is listed as run at `darwin:`")

    def test_a_run_may_happen_twice_and_in_colour(self):
        ran = printed("linux", self.whole())
        self.assert_agrees(self.check(ran + "\x1b[32mcontract-ran: Thing Memory\x1b[0m\n"))

    def test_the_declarations_are_the_listed_ones(self):
        ran = "contract-ran: Thing Memory\ncontract-ran: Thing Cloud\n"
        listed = "contract-declared: Thing Cloud copies unmet: one record: no copies\n"
        other = "contract-declared: Thing Cloud copies unmet: another reason\n"
        self.assert_refused(self.check(ran, "Darwin"), "no run declared this, which is listed: " + listed.strip())
        self.assert_refused(self.check(ran + other, "Darwin"), "no run declared this", "not listed on darwin: " + other.strip())
        self.assert_refused(self.check(ran.replace("Cloud", "Stand") + listed), "not listed on linux: " + listed.strip())

    def test_a_line_behind_one_that_was_cut_short_is_read_since_it_begins_with_a_line_break(self):
        cut = '◇ Test case passing 1 argument line → "'
        rest = printed("linux", self.whole()).splitlines(True)
        self.assert_agrees(self.check("".join(cut + "\n" + line for line in rest)))
        self.assert_refused(self.check("".join(cut + line for line in rest)), "a contract's line that is not whole")

    def test_a_line_that_is_not_whole_is_refused(self):
        ran = printed("linux", self.whole())
        for line in ("contract-ran: Thing\n", "contract-ran: Thing A.Memory\n", "contract-ran: Thing Memory twice\n",
                     "◇ Test contract-ran: Thing Memory\n", "contract-ran: Thing Memory ◇ Test started.\n",
                     "contract-declared: Thing Cloud copies unmet:\n", "contract-declared: Thing Cloud copies met: yes\n"):
            with self.subTest(line=line):
                self.assert_refused(self.check(ran + line), "a contract's line that is not whole")

    def test_an_output_or_a_platform_it_cannot_read_is_refused(self):
        self.assert_refused(self.check(platform="Windows"), "it knows no platform windows")
        os.remove(self.path("log"))
        result = self.run_process([sys.executable, "-I", "-B", SCRIPT, "--log", self.path("log"), "--root", self.scratch,
                                   "--list", self.path("contract-runs.txt"), "--platform", "Linux"])
        self.assert_refused(result, "cannot be read")


class ListTests(ContractRunsTestCase):
    def test_a_conformer_with_no_entry_is_refused_however_it_conforms(self):
        for text in ("struct New: Thing {}", "final class New: Sendable, Thing {}", "public actor New: WatchwordSync.Thing {}",
                     "struct New {}\nextension New: @unchecked Sendable, Thing {}", "enum New: Thing & Sendable {}",
                     "struct Outer { struct New<T: Hashable>: Thing where T: Sendable {} }",
                     "protocol Finer: Thing {}\nstruct New: Finer {}", "typealias Both = Sendable & Thing\nstruct New: Both {}",
                     "#if DEBUG\nstruct New:\n    // why\n    Thing\n{}\n#endif", "@MainActor struct New: @preconcurrency Thing {}",
                     "#if os(Linux)\n#else\n#endif\nstruct New: Thing {}",
                     "#if !os(Linux) || os(Linux)\nstruct New: Thing {}\n#endif",
                     "protocol Finer where Self: Thing {}\nstruct New: Finer {}",
                     "protocol Finer: Sendable\nwhere Element == Int, Self : Hashable & Thing {}\nstruct New: Finer {}",
                     "struct `New`: `Thing` {}", "enum Outer<T> {}\nextension Outer<Int>.New: Thing {}",
                     'let a = """\n  \\""" "\n  """\nstruct New: Thing {}\nlet b = """\n  """',
                     'let a = #"""#\nstruct New: Thing {}\nlet b = #"""#',
                     'let a = #"""\n  \\""" """\n  """#\nstruct New: Thing {}\nlet b = """\n  """',
                     "struct New: Thing {}\nprotocol Finer: Thing {}\nextension New: Finer {}"):
            with self.subTest(text=text):
                self.source("WatchwordKit/New.swift", text)
                self.assert_refused(self.check(), "New (Sources/WatchwordKit/New.swift) conforms to Thing and has no entry: "
                                                  "run ThingContract over it and add `any: run Thing New`")

    def test_a_subclass_of_a_conformer_is_one(self):
        self.source("WatchwordKit/New.swift", "class Base: Thing {}\nclass New: Base {}\n")
        self.listing.append("any: run Thing Base")
        self.assert_refused(self.check(), "New (Sources/WatchwordKit/New.swift) conforms to Thing")

    def test_an_entry_for_a_type_that_does_not_conform_is_refused(self):
        self.source("WatchwordSync/Memory.swift", "public actor Memoria: Thing {}\n")
        self.assert_refused(self.check(), "Memoria (Sources/WatchwordSync/Memory.swift) conforms to Thing and has no entry",
                            "Thing Memory is listed, and no such type")
        self.source("WatchwordSync/Memory.swift", "")
        self.assert_refused(self.check(), "Thing Memory is listed, and no such type")

    def test_an_entry_is_for_where_the_type_compiles(self):
        for old, new, where in (("any: run Thing Memory", "linux: run Thing Memory", "`linux:` and compiles at `any:`"),
                                ("darwin: run Thing Cloud", "any: run Thing Cloud", "`any:` and compiles at `darwin:`"),
                                ("linux: run Thing Stand", "any: run Thing Stand", "`any:` and compiles at `linux:`")):
            with self.subTest(entry=new):
                self.listing = [new if line == old else line for line in self.LISTING]
                self.assert_refused(self.check(), where)

    def test_a_guard_moves_a_type_and_so_its_entry(self):
        """The mistake the locations are for: `canImport(Darwin)` where every platform was meant."""
        self.source("WatchwordSync/Memory.swift", "#if canImport(Darwin)\npublic actor Memory: Thing {}\n#endif\n")
        self.assert_refused(self.check(), "Thing Memory is listed at `any:` and compiles at `darwin:`")
        self.source("WatchwordSync/Memory.swift", "#if canImport(Darwin)\n#else\npublic actor Memory: Thing {}\n#endif\n")
        self.assert_refused(self.check(), "Thing Memory is listed at `any:` and compiles at `linux:`")

    def test_a_condition_it_does_not_know_is_refused(self):
        for condition in ("os(iOS)", "canImport(FoundationNetworking)", "(DEBUG)", "compiler(>=6.4)", "os(Linux) && SOME"):
            with self.subTest(condition=condition):
                self.source("WatchwordSync/Memory.swift", f"#if {condition}\nactor Memory: Thing {{}}\n#endif\n")
                self.assert_refused(self.check(), f"Memory is under a condition this check does not know: {condition}")
        self.source("WatchwordSync/Memory.swift", "#if os(iOS)\n#else\nactor Memory: Thing {}\n#endif\n")
        self.assert_refused(self.check(), "a condition this check does not know")
        for text in ("#if !DEBUG\nactor Memory: Thing {}\n#endif\n",
                     "#if os(Linux)\n#if canImport(Darwin)\nactor Memory: Thing {}\n#endif\n#endif\n"):
            self.source("WatchwordSync/Memory.swift", text)
            self.assert_refused(self.check(), "Memory compiles in no `swift test`")

    def test_a_conformer_in_the_app_is_listed_as_not_run_there(self):
        """No app test checks a contract's run, so an entry that says one happens would be believed for nothing."""
        self.write("Apps/Shared/New.swift", "#if os(iOS)\nstruct New: Thing {}\n#endif\n")
        self.assert_refused(self.check(), "add `app: run Thing New`, or `exempt` with the reason")
        self.listing.append("app: run Thing New")
        self.assert_refused(self.check(), "is listed as run at `app:`, where nothing checks a run")
        self.listing[-1] = "app: exempt Thing New: a double of the UI tests"
        self.assert_agrees(self.check())

    def test_two_conformers_of_one_name_are_refused(self):
        for text in ("struct Memory: Thing {}\n", "struct Memory {}\nextension Memory: Thing {}\n"):
            with self.subTest(text=text):
                self.source("WatchwordKit/Other.swift", text)
                self.assert_refused(self.check(), "two types named Memory, or one type named in two ways or two files, "
                                                  "conform to Thing")

    def test_two_conformers_of_one_name_in_one_file_are_refused(self):
        self.listing.append("any: run Thing New")
        for text in ("enum A { struct New: Thing {} }\nenum B { struct New: Thing {} }",
                     "enum A { struct New {} }\nenum B { struct New {} }\nextension A.New: Thing {}\nextension B.New: Thing {}",
                     "enum A { struct New: Thing {} }\nenum B { struct New {} }\nextension B.New: Thing {}"):
            with self.subTest(text=text):
                self.source("WatchwordKit/New.swift", text)
                self.assert_refused(self.check(), "two types named New, or one type named in two ways or two files, "
                                                  "conform to Thing")

    def test_one_type_named_in_two_ways_or_two_files_is_refused_in_those_words(self):
        self.listing.append("any: run Thing New")
        nested = "protocol Finer: Thing {}\nenum Outer { struct New: Thing {} }\n"
        self.source("WatchwordKit/New.swift", nested)
        self.assertEqual(self.check().returncode, 0)
        for path, text in (("New", nested + "extension Outer.New: Finer {}"),
                           ("Other", "extension New: Finer {}")):
            with self.subTest(path=path):
                self.source(f"WatchwordKit/{path}.swift", text)
                self.assert_refused(self.check(), "or one type named in two ways or two files, conform to Thing")
                self.source("WatchwordKit/New.swift", "protocol Finer: Thing {}\nstruct New: Thing {}\n")

    def test_what_it_cannot_name_or_read_is_refused(self):
        for text, reason in (("extension [UInt8]: Thing {}", "`extension [UInt8]` conforms to Thing"),
                             ("extension [String: Int]: Sendable, Thing {}", "`extension [String:Int]` conforms to Thing"),
                             ("extension Int?: Thing {}", "`extension Int?` conforms to Thing"),
                             ("struct Café: Thing {}", "`struct Café` conforms to Thing"),
                             ("final class Ünal<T>: Sendable, Thing {}", "`class Ünal` conforms to Thing"),
                             ("protocol é: Thing {}", "`protocol é` conforms to Thing"),
                             ("typealias Café = Sendable & Thing", "`typealias Café` conforms to Thing"),
                             ("struct `a name`: Thing {}", "it cannot read the name `a name`"),
                             ('let a: Thing = """\n  never closed\n', "it has a string this check cannot read")):
            with self.subTest(text=text):
                self.source("WatchwordKit/New.swift", text)
                self.assert_refused(self.check(), "Sources/WatchwordKit/New.swift: " + reason)

    def test_a_class_member_of_the_ports_type_is_no_conformer(self):
        self.source("WatchwordKit/New.swift", """class Maker {
            class var one: Thing { make() }
            class private(set) var two: Thing { didSet {} }
            override class func make(_ from: Thing) -> [String: Thing] { [:] }
            class func variadic() -> Thing { one }
            class subscript(at: Int) -> Thing { one }
            class final override var café: any Sendable & Thing { one }
        }
        enum Role {
            case owner, actor
            var one: Thing { make() }
        }
        func made() -> Int {
            let actor = Role.owner
            var two: Thing { make() }
            return 2
        }
        """)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout)
        # A type whose name begins like a member's keyword, or is one, is a type.
        for name in "variable", "`func`":
            with self.subTest(name=name):
                self.source("WatchwordKit/New.swift", f"class {name}: Thing {{}}\n")
                self.assert_refused(
                    self.check(),
                    f"{name.strip('`')} (Sources/WatchwordKit/New.swift) conforms to Thing and has no entry")

    def test_an_unguarded_type_of_the_apple_services_compiles_everywhere(self):
        """`swift test` builds the module on Linux too, so its files' own guards are all that keeps a type out there."""
        self.source("WatchwordAppleServices/Cloud.swift", "final class Cloud: Thing {}\n")
        self.assert_refused(self.check(), "Thing Cloud is listed at `darwin:` and compiles at `any:`")

    def test_a_line_twice_or_in_no_known_form_is_refused(self):
        for line, reason in (
            ("any: run Thing Memory", "lists Thing Memory twice"),
            ("darwin: exempt Thing Memory: why", "lists Thing Memory twice"),
            ("darwin: contract-declared: Thing Cloud copies unmet: another reason", "lists Thing Cloud copies twice"),
            ("run Thing Memory", "in no form"), ("any: run Thing Me.mory", "in no form"), ("any: run Thing", "in no form"),
            ("any: exempt Thing Double2", "in no form"), ("any: exempt Thing Double2: ", "in no form"),
            ("darwin: contract-declared: Thing Cloud roundTrip partly: why", "in no form"),
            ("keychain-host: run Thing Cloud\nkeychain-host: run Thing Cloud", "lists Thing Cloud twice"),
            ("keychain-host: exempt Thing Cloud: why", "`keychain-host:` is for runs"),
            ("macos: run Thing Other", "nothing checks a run at `macos:`"),
        ):
            with self.subTest(line=line):
                self.listing = self.LISTING + [line]
                self.assert_refused(self.check(), reason)

    def test_a_declaration_is_of_an_obligation_of_a_run(self):
        for line, reason in (
            ("darwin: contract-declared: Thing Cloud nothing unmet: why", "ThingContract has no obligation nothing"),
            ("darwin: contract-declared: Thing Cloud violations unmet: why", "ThingContract has no obligation violations"),
            ("darwin: contract-declared: Thing Cloud findings unmet: why", "ThingContract has no obligation findings"),
            ("darwin: contract-declared: Thing Cloud helper unmet: why", "ThingContract has no obligation helper"),
            ("darwin: contract-declared: Thing Cloud commented unmet: why", "ThingContract has no obligation commented"),
            ("any: contract-declared: Thing Double copies unmet: why", "of Thing Double, which has no `run` entry there"),
            ("any: contract-declared: Thing Stand copies unmet: why", "of Thing Stand, which has no `run` entry there"),
            ("app: contract-declared: Thing Memory copies unmet: why", "of Thing Memory, which has no `run` entry there"),
            ("darwin: contract-declared: Thing Cloud roundTrip manual: nowhere", "has no case nowhere"),
        ):
            with self.subTest(line=line):
                self.listing = self.LISTING + [line]
                self.assert_refused(self.check(), reason)
        self.listing = self.LISTING + ["linux: contract-declared: Thing Memory copies manual: copies-by-hand"]
        self.assert_agrees(self.check())

    def test_a_contract_gone_or_new_changes_what_is_asked(self):
        self.source("WatchwordTestSupport/OtherContract.swift", "public enum OtherContract {}\n")
        self.assert_refused(self.check(), "OtherContract has no `findings` that calls its obligations")
        self.source("WatchwordTestSupport/OtherContract.swift", self.CONTRACT.replace("Thing", "Other"))
        self.assert_refused(self.check(), "nothing in Sources/ or Apps/ conforms to Other, which has a contract")
        self.source("WatchwordTestSupport/OtherContract.swift", "")
        self.listing.append("any: run Another Memory")
        self.assert_refused(self.check("contract-ran: Thing Memory\ncontract-ran: Thing Stand\n"
                                       "contract-ran: Another Memory\n"),
                            "Another Memory is listed, and Another has no contract")
        self.source("WatchwordTestSupport/ThingContract.swift", "")
        self.assert_refused(self.check(), "no test-support module declares a contract")


class KeychainHostTests(ContractRunsTestCase):
    """What only a signed process can run (`app:test-keychain`), beside what `swift test` runs of the same type."""

    HOSTED = ["keychain-host: run Thing Cloud", "keychain-host: contract-declared: Thing Cloud roundTrip manual: copies-by-hand"]

    def setUp(self):
        super().setUp()
        self.listing = [line for line in self.LISTING if "Cloud" not in line] + [
            "darwin: exempt Thing Cloud: it needs a signed process"] + self.HOSTED

    def host(self, output=None):
        return self.check(output, platform="keychain-host")

    def test_each_run_answers_for_its_own_entries(self):
        for platform in "Linux", "Darwin", "keychain-host":
            with self.subTest(platform=platform):
                self.assert_agrees(self.check(platform=platform))
        # One that `swift test` runs as well has an entry, and its declarations, in both.
        self.listing = self.LISTING + self.HOSTED
        self.assert_agrees(self.check(platform="Darwin"))
        self.assert_agrees(self.host())

    def test_the_host_s_lines_are_asked_of_the_host_alone(self):
        ran, declared = "contract-ran: Thing Cloud\n", "contract-declared: Thing Cloud roundTrip manual: copies-by-hand\n"
        self.assert_refused(self.host(declared), "ThingContract did not run over Cloud, which `keychain-host:` requires")
        self.assert_refused(self.host(""), "ThingContract did not run over Cloud", "no run declared this")
        self.assert_refused(self.host(ran), "no run declared this, which is listed: " + declared.strip())
        self.assert_refused(self.host(ran + declared + "contract-declared: Thing Cloud copies unmet: why\n"),
                            "a run declared this, which is not listed on keychain-host: ")
        self.assert_refused(self.host(ran + declared + "contract-ran: Thing Memory\n"),
                            "ThingContract ran over Memory, which has no entry")
        # And the other way: a run of `swift test` that took the host's place.
        whole = printed("darwin", self.path("contract-runs.txt"))
        self.assert_refused(self.check(whole + ran + declared, "Darwin"), "ran over Cloud, which is listed as exempt at `darwin:`",
                            "a run declared this, which is not listed on darwin: ")

    def test_its_entries_are_checked_with_the_rest_wherever_the_list_is(self):
        for line, reason in (
            ("keychain-host: run Thing Gone", "Thing Gone is listed at `keychain-host:`, and has no entry for `darwin:`"),
            ("keychain-host: run Thing Stand", "Thing Stand is listed at `keychain-host:`, and has no entry for `darwin:`"),
            ("keychain-host: contract-declared: Thing Memory copies unmet: why", "has no `run` entry there"),
            ("keychain-host: contract-declared: Thing Cloud copies manual: nowhere", "has no case nowhere"),
            ("keychain-host: contract-declared: Thing Cloud nothing unmet: why", "ThingContract has no obligation nothing"),
        ):
            for platform in "Linux", "keychain-host":
                with self.subTest(line=line, platform=platform):
                    self.listing.append(line)
                    self.assert_refused(self.check(platform=platform), reason)
                    self.listing.pop()


class ListedRunsTests(support.ScriptTestCase):
    """The list as it is, over the sources as they are: the pull request that adds an implementation is told on any
    machine, for both platforms, before a run."""

    def test_every_conformer_is_listed(self):
        for platform in ("Linux", "Darwin", "keychain-host"):
            with self.subTest(platform=platform):
                self.write("log", printed(platform.lower()))
                result = self.run_process([sys.executable, "-I", "-B", SCRIPT, "--log", self.path("log"), "--list", LIST,
                                           "--root", support.ROOT, "--platform", platform])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_no_contract_run_has_a_condition(self):
        """`.enabled(if:)` would let one be skipped (ADR 0012, D2, "No environment skipping"). The run over the real
        CloudKit has one, so it asks the contract's `findings`, which print no line that could stand for an entry."""
        gated = []
        places = [place for top in ("Tests", "Apps") for place in os.walk(os.path.join(support.ROOT, top))]
        for where, _, names in places:
            for name in names:
                if name.endswith(".swift"):
                    with open(os.path.join(where, name), encoding="utf-8") as handle:
                        text = handle.read()
                    for test in re.split(r"(?m)^\s*@Test\b", text)[1:]:
                        if "Contract.violations(" in test and re.search(r"\.enabled\(|\.disabled\(", test):
                            gated.append(re.search(r"\bfunc (\w+)", test).group(1))
        self.assertEqual(gated, [])

    def test_every_test_of_the_signed_host_needs_the_entitlement(self):
        """The suite's initialiser asks, which Swift Testing runs before each test: a host signed without it fails them
        all, and none can be skipped."""
        directory = os.path.join(support.ROOT, "Apps", "KeychainContractTests")
        names = sorted(os.listdir(directory))
        self.assertEqual(names, ["SystemKeychainStoreContractTests.swift"])
        with open(os.path.join(directory, names[0]), encoding="utf-8") as handle:
            text = handle.read()
        self.assertEqual(text.count("@Suite("), 1)
        self.assertRegex(text, r"\n    init\(\) throws \{\n        try #require\(Self\.isEntitled, ")
        self.assertNotRegex(text, r"\.enabled\(|\.disabled\(|Test\.cancel|ProcessInfo|(?m:^\s*#if)")

    def test_what_the_signed_host_compiles_again_needs_no_package(self):
        """Only a Mac compiles that bundle, so what would stop it is read here: outside the package `package` is an
        error, and the bundle links three of its modules (Apps/project.yml)."""
        for name in "KeychainStoreContract.swift", "ContractDeclaration.swift":
            with self.subTest(file=name):
                path = os.path.join(support.ROOT, "Sources", "WatchwordTestSupport", name)
                with open(path, encoding="utf-8") as handle:
                    code = re.sub(r"//[^\n]*", "", handle.read())
                self.assertNotRegex(code, r"\bpackage\b")
                self.assertLessEqual(set(re.findall(r"(?m)^\s*import (\w+)", code)),
                                     {"Foundation", "SecureMemory", "WatchwordKit"})


if __name__ == "__main__":
    unittest.main()
