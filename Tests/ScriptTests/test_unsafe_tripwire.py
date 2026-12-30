""".github/scripts/assert-unsafe-confined.sh (`mise run audit:unsafe`), its test-hook check: the `package` members that
let a test play an adversary or leave a check out (`playModifiedClient` and the state it sets, `enrol(…,
assigningDeviceID:)`, `MemberKeyCheck.unchecked(in:)` and `MemberKeyCheck`'s initialiser) are visible to every target
of the package, so the compiler would let a shipped one call them. The script allows each on the lines that define or
apply it, matched whole and counted, and under Sources/WatchwordTestSupport only (review of round 7,
docs/06-adversarial-review.md Z168; the evasions of round 8, Z172; a copy of an allowed line, round 9, Z178). Two more
are steps of production a test calls by itself (`writeExclusively`, `observingBuffer`), whose production call has to be
there, as have the lines that create a file with the class the file-attribute policy answered. And its
one exception to "only Swift files under Sources/", the module that names SQLite's C API on Linux (ADR 0012, D3). Run
as it is, in a scratch tree of Swift files, and once on the repository as it stands."""

import os
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

SCRIPT = os.path.join(support.ROOT, ".github", "scripts", "assert-unsafe-confined.sh")

# The defining and applying lines the script allows, each in its own file, as the repository holds them.
DEFINITIONS = {
    "Sources/WatchwordKit/VaultSession.swift": (
        "public actor VaultSession {\n"
        "    /// For tests (`playModifiedClient()`).\n"
        "    var playsModifiedClient = false\n"
        "    var awayWorkHook: AwayWorkHook?\n"
        "    var derivedKeyProbe: (@Sendable (AwayWork, @escaping @Sendable () -> Bool) -> Void)?\n"
        "    func derive() {\n"
        "        derivedKeyProbe?(step) { made.key.isZeroised }\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordKit/VaultSession+Interchange.swift": (
        "extension VaultSession {\n"
        "    func awayFromSession() async {\n"
        "        let outcome = await runAwayFromSession(step, hook: awayWorkHook) { Result { try work() } }\n"
        "    }\n"
        "    func setAwayWorkHook(_ hook: AwayWorkHook?) {\n"
        "        awayWorkHook = hook\n"
        "    }\n"
        "    func setDerivedKeyProbe(_ probe: (@Sendable (AwayWork, @escaping @Sendable () -> Bool) -> Void)?) {\n"
        "        derivedKeyProbe = probe\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordKit/VaultSession+Sharing.swift": (
        "extension VaultSession {\n"
        "    func thisDeviceCommits() -> Bool {\n"
        "        if playsModifiedClient { return true }\n"
        "        return false\n"
        "    }\n"
        "    package func playModifiedClient(_ playing: Bool = true) {\n"
        "        playsModifiedClient = playing\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordKit/VaultSession+Sync.swift": (
        "extension VaultSession {\n"
        "    func verifyOwn(_ location: Location) -> Bool {\n"
        "        if sharing.vaults[location.vaultID] != nil, !playsModifiedClient,\n"
        "            true\n"
        "        { return false }\n"
        "        return true\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordKit/VaultSession+Account.swift": (
        "extension VaultSession {\n"
        "    public func enrol(as identity: DeviceIdentity?) async throws {\n"
        "        try await enrol(\n"
        "            password: password, secretKey: secretKey, accountID: accountID, assigningDeviceID: identity?.id)\n"
        "    }\n"
        "    package func enrol(password: String, secretKey text: String, accountID: UUID?, assigningDeviceID: UUID?)\n"
        "        async throws\n"
        "    {\n"
        "        if let assigningDeviceID {\n"
        "            deviceID = assigningDeviceID\n"
        "        }\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordSharing/MemberKeyCheck.swift": (
        "extension MemberKeyCheck {\n"
        "    package static func unchecked(in ledger: MembershipLedger) -> MemberKeyCheck {\n"
        "        MemberKeyCheck(vaultID: ledger.vaultID, head: ledger.state.hash, substituted: [], unverified: [])\n"
        "    }\n"
        "    static func check(_ ledger: MembershipLedger) -> MemberKeyCheck {\n"
        "        return MemberKeyCheck(\n"
        "            vaultID: ledger.vaultID, head: ledger.state.hash, substituted: [], unverified: [])\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordCommonServices/FileStagingFiles.swift": (
        "package struct FileStagingFiles: StagingFiles {\n"
        "    package func stage(_ contents: SecureBytes, purpose: StagingPurpose, named filename: String) throws -> URL {\n"
        "        do {\n"
        "            try writeExclusively(contents, to: file, purpose: purpose)\n"
        "        }\n"
        "    }\n"
        "    package func writeExclusively(_ contents: SecureBytes, to url: URL, purpose: StagingPurpose) throws {\n"
        "        let options = attributes.creationOptions(for: url, purpose: Self.filePurpose(purpose)).writing\n"
        "        try contents.withMutableDataCopy {"
        " try $0.write(to: url, options: options.union(.withoutOverwriting)) }\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordCommonServices/FileDeviceLocalStore.swift": (
        "public actor FileDeviceLocalStore: DeviceLocalStore {\n"
        "    public func write(_ bytes: [UInt8], as name: UUID) async throws {\n"
        "        let options = attributes.creationOptions(for: temporary, purpose: .deviceLocal)\n"
        "        try Data(bytes).write(to: temporary, options: options.writing.union(.withoutOverwriting))\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordAppleServices/EmergencyKitDocument.swift": (
        "public enum EmergencyKitDocument {\n"
        "    public static func pdf(for kit: EmergencyKit) throws -> SecureBytes {\n"
        "        try pdf(for: kit, observingBuffer: { _ in })\n"
        "    }\n"
        "    package static func pdf(\n"
        "        for kit: EmergencyKit, observingBuffer observe: (NSMutableData) -> Void\n"
        "    ) throws -> SecureBytes {\n"
        "    }\n"
        "}\n"
    ),
    "Sources/WatchwordTestSupport/Fixtures.swift": (
        "func fixture(_ session: VaultSession, ledger: MembershipLedger) async throws {\n"
        "    await session.playModifiedClient()\n"
        "    try await session.enrol(password: \"\", secretKey: \"\", accountID: nil, assigningDeviceID: UUID())\n"
        "    _ = MemberKeyCheck\n"
        "        .unchecked(in: ledger)\n"
        "}\n"
    ),
}

CALLS = {
    "playModifiedClient": "        await session.playModifiedClient()\n",
    "playsModifiedClient": "        session.playsModifiedClient = true\n",
    "assigningDeviceID": "        try await session.enrol(assigningDeviceID: named)\n",
    "awayWorkHook": "        session.awayWorkHook = { _, _ in }\n",
    "setAwayWorkHook": "        await session.setAwayWorkHook { _, _ in }\n",
    "derivedKeyProbe": "        session.derivedKeyProbe = { _, _ in }\n",
    "setDerivedKeyProbe": "        await session.setDerivedKeyProbe { _, _ in }\n",
    "unchecked(in:)": "        let check = MemberKeyCheck.unchecked( in : ledger)\n",
    "writeExclusively": "        try staging.writeExclusively(contents, to: url, purpose: .export)\n",
    "observingBuffer": "        let page = try EmergencyKitDocument.pdf(for: kit, observingBuffer: { kept = $0 })\n",
    "MemberKeyCheck.init": "        let check = MemberKeyCheck(vaultID: id, head: head, substituted: [], unverified: [])\n",
}

# Ways round the patterns of round 7 (review of round 8): each is refused at the line given.
EVASIONS = {
    "the call split over lines": ("        let check = MemberKeyCheck\n            .unchecked(in: ledger)\n", 3),
    "the argument on the next line": ("        let check = MemberKeyCheck.unchecked(\n            in: ledger)\n", 2),
    "a backticked name": ("        let check = MemberKeyCheck.`unchecked`(in: ledger)\n", 2),
    "a backticked hook": ("        await session.`playModifiedClient`()\n", 2),
    "an unapplied reference": ("        let make = MemberKeyCheck.unchecked\n", 2),
    "an unapplied reference by implicit member": ("        let make: (MembershipLedger) -> MemberKeyCheck = .unchecked\n", 2),
    "a bare call in an extension": ("        unchecked(in: ledger)\n", 2),
    "the initialiser by name": ("        let check = MemberKeyCheck.init(vaultID: id, head: h, substituted: [], unverified: [])\n", 2),
    "the initialiser unapplied": ("        let make = MemberKeyCheck.init\n", 2),
}


class TripwireTestCase(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        for directory in ("Sources", "Tests", "Apps"):
            os.makedirs(self.path(directory), exist_ok=True)
        for relative, text in DEFINITIONS.items():
            self.write(relative, text)
        support.git(self.scratch, "init", "-q")

    def run_script(self):
        return self.run_process(["bash", SCRIPT])

    def assert_passes(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("test hooks only in tests", result.stdout)


class TestHookTripwireTests(TripwireTestCase):
    def assert_refused(self, expected):
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("A test hook (", result.stdout)
        self.assertIn(expected, result.stdout)

    def assert_foreign(self, line):
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        lines = result.stdout.splitlines()  # a C file is refused by its name too, before this
        refusal = "::error::Only .swift files, project.yml and the app icon's pictures may be committed under Apps/:"
        self.assertIn(refusal, lines)
        self.assertEqual(lines[lines.index(refusal) + 1], line)

    def caller(self, call):
        return "func caller() async throws {\n" + call + "}\n"

    def test_the_definitions_and_test_support_pass(self):
        self.assert_passes()

    def test_the_repository_as_it_stands_passes(self):
        result = subprocess.run(
            ["bash", SCRIPT], cwd=support.ROOT, capture_output=True, text=True, check=False,
            env={**os.environ, "LC_ALL": "C"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_each_hook_in_a_shipped_target_is_refused(self):
        for name, call in CALLS.items():
            with self.subTest(hook=name):
                target = self.write("Sources/WatchwordAppleServices/Adapter.swift", self.caller(call))
                self.assert_refused("Sources/WatchwordAppleServices/Adapter.swift:2:")
                os.remove(target)

    def test_a_hook_in_another_file_of_its_own_module_is_refused(self):
        self.write("Sources/WatchwordKit/VaultSession+Vaults.swift", self.caller(CALLS["playModifiedClient"]))
        self.assert_refused("Sources/WatchwordKit/VaultSession+Vaults.swift:2:")

    def test_a_new_line_in_a_defining_file_is_refused(self):
        # The file that defines a hook is not allowed as a whole: only the lines that define or apply it.
        for relative, line, hook in (
            ("Sources/WatchwordKit/VaultSession+Sharing.swift", "playsModifiedClient = true", "playsModifiedClient"),
            ("Sources/WatchwordKit/VaultSession+Sync.swift", "await playModifiedClient()", "playModifiedClient"),
            ("Sources/WatchwordKit/VaultSession+Interchange.swift", "setAwayWorkHook { _, _ in }", "awayWorkHook"),
            ("Sources/WatchwordSharing/MemberKeyCheck.swift", "let check = Self.unchecked(in: ledger)",
             "MemberKeyCheck.unchecked"),
            ("Sources/WatchwordSharing/MemberKeyCheck.swift",
             "MemberKeyCheck(vaultID: other, head: head, substituted: [], unverified: [])", "MemberKeyCheck.init"),
        ):
            with self.subTest(file=relative, hook=hook):
                original = DEFINITIONS[relative]
                self.write(relative, original + "func added() {\n    " + line + "\n}\n")
                try:
                    self.assert_refused("(" + hook + ")")
                    self.assert_refused(relative + ":" + str(original.count("\n") + 2) + ":")
                finally:
                    self.write(relative, original)

    def test_a_copy_of_an_allowed_line_in_its_file_is_refused(self):
        # Each allowed line is counted (review of round 9, Z178): a copy of it elsewhere in the defining file is a new
        # use of the hook, whatever its text.
        for relative, line, hook in (
            ("Sources/WatchwordKit/VaultSession+Sharing.swift", "playsModifiedClient = playing", "playsModifiedClient"),
            ("Sources/WatchwordKit/VaultSession+Sync.swift",
             "if sharing.vaults[location.vaultID] != nil, !playsModifiedClient,", "playsModifiedClient"),
            ("Sources/WatchwordKit/VaultSession+Account.swift", "deviceID = assigningDeviceID", "assigningDeviceID"),
            ("Sources/WatchwordSharing/MemberKeyCheck.swift", "return MemberKeyCheck(", "MemberKeyCheck.init"),
        ):
            with self.subTest(file=relative, hook=hook):
                original = DEFINITIONS[relative]
                self.write(relative, original + "func added() {\n    " + line + "\n}\n")
                try:
                    self.assert_refused("(" + hook + ")")
                    self.assert_refused(relative + ":" + str(original.count("\n") + 2) + ":")
                finally:
                    self.write(relative, original)

    def test_a_line_whose_loss_no_test_would_see_has_to_be_there(self):
        # The tests of the exclusive write and of the wiped buffer call the hook directly, so they would all pass if
        # production wrote, or drew, some other way. And a file created without the class the policy answered looks
        # the same to every test: Linux has no classes, and a runner's Mac reports one for every file.
        staging = "Sources/WatchwordCommonServices/FileStagingFiles.swift"
        device_local = "Sources/WatchwordCommonServices/FileDeviceLocalStore.swift"
        for relative, call, other in (
            (staging, "let options = attributes.creationOptions(for: url, purpose: Self.filePurpose(purpose)).writing",
             "let options: Data.WritingOptions = []"),
            (staging,
             "try contents.withMutableDataCopy { try $0.write(to: url, options: options.union(.withoutOverwriting)) }",
             "try contents.withMutableDataCopy { try $0.write(to: url, options: .withoutOverwriting) }"),
            (device_local, "let options = attributes.creationOptions(for: temporary, purpose: .deviceLocal)",
             "let options = FileCreationOptions(writing: [], directoryAttributes: [:])"),
            (device_local,
             "try Data(bytes).write(to: temporary, options: options.writing.union(.withoutOverwriting))",
             "try Data(bytes).write(to: temporary, options: .withoutOverwriting)"),
            ("Sources/WatchwordCommonServices/FileStagingFiles.swift",
             "try writeExclusively(contents, to: file, purpose: purpose)",
             "try Data(contents).write(to: file)"),
            ("Sources/WatchwordAppleServices/EmergencyKitDocument.swift",
             "try pdf(for: kit, observingBuffer: { _ in })", "SecureBytes(copying: try render(kit) as Data)"),
        ):
            original = DEFINITIONS[relative]
            for name, text in (("gone", original.replace(call, other)),
                               ("a comment", original.replace(call, "// " + call)),
                               ("changed", original.replace(call, call + " // nothing")),
                               ("twice", original.replace(call, call + "\n" + call)),
                               ("the file gone", None)):
                with self.subTest(file=relative, call=name):
                    if text is None:
                        os.remove(self.path(relative))
                    else:
                        self.assertNotEqual(text, original)
                        self.write(relative, text)
                    result = self.run_script()
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("::error::Production has to have this line, 1 time(s), and has it %d time(s)"
                                  % (2 if name == "twice" else 0), result.stdout)
                    self.assertIn(relative + ": " + call, result.stdout)
                    self.write(relative, original)
            self.assert_passes()

    def test_each_evasion_is_refused(self):
        for name, (call, line) in EVASIONS.items():
            with self.subTest(evasion=name):
                target = self.write("Sources/WatchwordSharing/Rotation.swift", self.caller(call))
                self.assert_refused("Sources/WatchwordSharing/Rotation.swift:" + str(line) + ":")
                os.remove(target)

    def test_other_uses_of_the_word_unchecked_pass(self):
        self.write(
            "Sources/WatchwordSharing/Membership.swift",
            "public struct WriteCut {\n"
            "    public static let nothing = WriteCut(unchecked: [])\n"
            "    init(unchecked bytes: [UInt8]) {}\n"
            "}\n"
            "func hosts(_ concern: Concern) -> [String] {\n"
            "    var unchecked: [String] = []\n"
            "    if !concern.uncheckedHosts.isEmpty { unchecked.append(\"host\") }\n"
            "    return unchecked\n"
            "}\n",
        )
        self.write("Sources/SecureMemory/Buffer.swift", "final class Buffer: @unchecked Sendable {}\n")
        self.assert_passes()

    def test_a_hook_in_the_apps_is_refused(self):
        self.write("Apps/Shared/Settings.swift", self.caller(CALLS["assigningDeviceID"]))
        self.assert_refused("Apps/Shared/Settings.swift:2:")

    def test_only_swift_the_spec_and_the_app_icon_are_committed_under_apps(self):
        """XcodeGen compiles what it finds under Apps/, so a file nothing scans is refused. The icon's pictures are
        data, and nothing else comes in beside them, under another name or in another place."""
        catalogue = "Apps/Shared/Assets.xcassets"
        icon = f"{catalogue}/AppIcon.appiconset"
        for allowed in ("Apps/project.yml", "Apps/Shared/View.swift", f"{catalogue}/Contents.json",
                        f"{icon}/Contents.json"):
            self.write(allowed, "")
        for pixels in (16, 32, 64, 128, 256, 512, 1024):
            self.write(f"{icon}/icon-{pixels}.png", support.PNG_SIGNATURE + b"and the rest")
        support.git(self.scratch, "add", "Apps")
        self.assert_passes()
        for foreign in ("Apps/Shared/code.c", "Apps/Shared/Contents.json", "Apps/Shared/picture.png",
                        f"{catalogue}/code.m", f"{catalogue}/picture.png", f"{catalogue}/Other.dataset/Contents.json",
                        f"{icon}/code.c", f"{icon}/icon-16.png.c", f"{icon}/icon-48.png", f"{icon}/icon-.png",
                        f"{icon}/icon-116.png",
                        f"{icon}/deeper/icon-16.png", f"{icon}/icon-16xpng", f"{icon}/ContentsXjson",
                        f"{icon}/icon-16.PNG", f"{catalogue}/ContentsXjson", f"{icon}/Contents.json.c",
                        f"{catalogue}/AppIconXappiconset/icon-16.png", f"{catalogue}/AppIconXappiconset/Contents.json",
                        "Apps/Shared/AssetsXxcassets/Contents.json", f"Apps/iOS/{icon}/icon-16.png",
                        "Apps/Shared/AssetsXxcassets/AppIcon.appiconset/icon-16.png", f"Apps/iOS/{icon}/Contents.json",
                        "Apps/Shared/Assets.xcassets.c", "Apps/Shared/project.yml", "Apps/project.yml.c",
                        "Apps/Shared/codexswift", "Apps/Shared/View.swift.c"):
            with self.subTest(foreign=foreign):
                support.track(self.scratch, foreign, "")
                self.assert_foreign(foreign)
                support.git(self.scratch, "rm", "-q", "-f", foreign)

    def test_a_file_under_apps_is_a_plain_one_and_a_picture_is_a_picture(self):
        """A link or a submodule can be called View.swift, and nothing here reads what it stands for."""
        picture = "Apps/Shared/Assets.xcassets/AppIcon.appiconset/icon-16.png"
        self.write("Apps/Shared/View.swift", "")
        self.write(picture, support.PNG_SIGNATURE)
        support.git(self.scratch, "add", "Apps")
        self.assert_passes()
        for path in ("Apps/Shared/View.swift", picture):
            blob = support.git(self.scratch, "rev-parse", f":{path}")
            for mode, thing in (("100755", blob), ("120000", blob), ("160000", "1" * 40)):
                with self.subTest(mode=mode, path=path):
                    support.git(self.scratch, "update-index", "--cacheinfo", f"{mode},{thing},{path}")
                    self.assert_foreign(f"{path} (mode {mode}, not a plain file)")
                    support.git(self.scratch, "update-index", "--cacheinfo", f"100644,{blob},{path}")
        for data in (b"", b"MZ", support.PNG_SIGNATURE[:7], b"\x00" + support.PNG_SIGNATURE):
            with self.subTest(data=data):
                support.track(self.scratch, picture, data)
                self.assert_foreign(f"{picture} (not a PNG)")
        support.track(self.scratch, picture, support.PNG_SIGNATURE)
        self.write(picture, "not what is committed")
        self.assert_passes()

    def test_no_link_or_submodule_is_committed_anywhere(self):
        """The approver of a release reads what changed outside docs/ line by line (docs/07-supply-chain.md §4.1). With
        mise.toml a link to a file in docs/, a change of the build would be there."""
        self.write("mise.toml", "")
        support.git(self.scratch, "add", "mise.toml")
        self.assert_passes()
        blob = support.git(self.scratch, "rev-parse", ":mise.toml")
        for mode, thing in (("120000", blob), ("160000", "1" * 40)):
            for path in ("mise.toml", "docs/deep/link", ".github/link"):
                with self.subTest(mode=mode, path=path):
                    support.git(self.scratch, "update-index", "--add", "--cacheinfo", f"{mode},{thing},{path}")
                    result = self.run_script()
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertEqual(result.stdout.splitlines()[:2], [
                        "::error::Symbolic links and submodules may not be committed:", f"{mode} {thing} 0\t{path}"])
                    support.git(self.scratch, "rm", "-q", "-f", "--cached", path)
        shutil.rmtree(self.path(".git"))
        self.environment["GIT_CEILING_DIRECTORIES"] = os.path.dirname(os.path.realpath(self.scratch))
        self.assertNotEqual(self.run_script().returncode, 0)  # a listing that fails is no pass

    def test_no_two_paths_differ_in_capitals_alone(self):
        """A Mac's disk takes both for one: Swift in `apps/Shared/`, which is not scanned for unsafe code, would be
        built with `Apps/Shared/`, and `package.swift` could stand in for Package.swift."""
        for path in ("Package.swift", "Apps/Shared/View.swift", "Sources/A/File.swift", "Sources/B/file.swift"):
            support.track(self.scratch, path, "")
        self.assert_passes()
        for path, beside in (("apps/Shared/x.swift", "Apps"), ("package.swift", "Package.swift"),
                             ("Sources/A/file.swift", "Sources/A/File.swift"),
                             ("Apps/shared/New.swift", "Apps/Shared")):
            with self.subTest(path=path):
                support.track(self.scratch, path, "")
                result = self.run_script()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(result.stdout.splitlines(), [
                    "::error::These paths are one with another on a Mac's disk, which ignores capitals:",
                    f"{path} (beside {beside})"])
                support.git(self.scratch, "rm", "-q", "-f", path)

    def test_a_hook_named_in_a_comment_or_inside_a_longer_name_passes(self):
        self.write(
            "Sources/WatchwordPresentation/Model.swift",
            "/// Tests call `playModifiedClient()` and `MemberKeyCheck.unchecked(in:)`; nothing here does.\n"
            "    // enrol(assigningDeviceID:) is for tests.\n"
            "let replayModifiedClientCount = 0\n"
            "let assigningDeviceIDs: [UUID] = []\n",
        )
        self.assert_passes()


class CancelledTestTests(TripwireTestCase):
    """A test that cancels itself is a passing test in the xUnit file, so a suite of them would count as run."""

    def test_a_test_that_can_cancel_itself_is_refused(self):
        for text in ('try Test.cancel("later")', "try Test .cancel()", "try Testing.Test. cancel()",
                     "try `Test`.`cancel`()", "try Test\n    .cancel()", "try Test.\n    cancel()", "let later = Test.cancel",
                     "withUnsafeCurrentTask { $0?.cancel() }"):
            for name in ("Tests/ATests/A.swift", "Sources/WatchwordTestSupport/A.swift"):
                with self.subTest(text=text, name=name):
                    self.setUp()
                    self.write(name, f"import Testing\n{text}\n")
                    result = self.run_script()
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn("A test may not cancel itself", result.stdout)

    def test_cancelling_anything_else_passes(self):
        self.write("Tests/ATests/A.swift", "// never Test.cancel\n@Test\nfunc a() async {\n    task.cancel()\n"
                   "    myTest.cancel()\n    Test.cancelled = 1\n    #expect(throws: LockTest.self) {}\n}\n")
        self.assert_passes()


class SQLiteModuleTests(TripwireTestCase):
    """Sources/CSQLite is the one place under Sources/ for a file that is not Swift: two files, byte for byte, and only
    SQLiteConnection.swift names what they import."""

    MODULE = os.path.join("Sources", "CSQLite")
    CONNECTION = "Sources/SecureMemory/SQLiteConnection.swift"
    IMPORTS = "#if canImport(SQLite3)\n    import SQLite3\n#else\n    import CSQLite\n#endif\n"

    def setUp(self):
        super().setUp()
        shutil.copytree(os.path.join(support.ROOT, self.MODULE), self.path(self.MODULE))
        self.write(self.CONNECTION, self.IMPORTS)

    def assert_refused(self, expected):
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout)

    def test_the_module_as_the_repository_has_it_passes(self):
        self.assert_passes()

    def test_another_file_that_is_not_swift_is_refused(self):
        for name in ("Sources/CSQLite2/shim.h", "Sources/SecureMemory/shim.h", "Sources/WatchwordStore/CSQLite/shim.h"):
            with self.subTest(name=name):
                self.setUp()
                self.write(name, "#include <sqlite3.h>\n")
                self.assert_refused("Only .swift files may live under Sources/")

    def test_anything_beside_the_two_files_is_refused(self):
        for name in ("extra.c", "extra.h", "Extra.swift", os.path.join("include", "sqlite3.h"), ".hidden"):
            with self.subTest(name=name):
                self.setUp()
                self.write(os.path.join(self.MODULE, name), "\n")
                self.assert_refused("holds module.modulemap and shim.h and nothing else")
        self.setUp()
        os.remove(self.path(self.MODULE, "shim.h"))
        self.assert_refused("holds module.modulemap and shim.h and nothing else")

    def test_either_file_changed_is_refused(self):
        for name, addition in (("shim.h", "static inline int peek(int *p) { return *p; }\n"), ("shim.h", "\n"),
                               ("module.modulemap", 'module Other { header "/usr/include/string.h" }\n')):
            with self.subTest(name=name, addition=addition):
                self.setUp()
                with open(self.path(self.MODULE, name), "a", encoding="utf-8") as handle:
                    handle.write(addition)
                self.assert_refused(f"Sources/CSQLite/{name} is not the one this script allows")

    def test_a_link_in_its_place_is_refused(self):
        os.rename(self.path(self.MODULE, "shim.h"), self.path("shim.h"))
        os.symlink(self.path("shim.h"), self.path(self.MODULE, "shim.h"))
        self.assert_refused("Symlinks under Sources/")

    def test_the_c_api_named_anywhere_else_is_refused(self):
        for line in ("import CSQLite", "import SQLite3", "    @preconcurrency internal import SQLite3",
                     "import func SQLite3.sqlite3_open", "import `CSQLite`", "import\nSQLite3",
                     "#if canImport(SQLite3)", "let open = CSQLite.sqlite3_open"):
            for name in ("Sources/WatchwordStore/Store.swift", "Sources/SecureMemory/Other.swift", "Apps/Shared/App.swift",
                         "Fuzz/Sources/WatchwordFuzz/Target.swift", "Sources/Other/SQLiteConnection.swift",
                         "Tests/WatchwordStoreTests/StoreTests.swift"):
                with self.subTest(line=line, name=name):
                    self.setUp()
                    self.write(name, line + "\n")
                    self.assert_refused("SQLite's C API may")

    def test_its_own_file_imports_it_and_no_more(self):
        """`@_exported` hands the C API to every module that imports SecureMemory, none of which then names it."""
        for old, new in (
            ("    import CSQLite", "    @_exported import CSQLite"),
            ("    import SQLite3", "    @_exported import SQLite3"),
            ("    import CSQLite", "    public import CSQLite"),
            ("    import CSQLite", "    import CSQLite; import Other"),
            ("    import CSQLite", "    import CSQLite\n    import CSQLite"),
            ("    import CSQLite", "    import CSQLite\n    let open = CSQLite.sqlite3_open"),
            ("    import CSQLite", "    import Foundation"),
        ):
            with self.subTest(new=new):
                self.setUp()
                self.write(self.CONNECTION, self.IMPORTS.replace(old, new))
                self.assert_refused("Sources/SecureMemory/SQLiteConnection.swift names SQLite's C API on these lines")

    def test_a_comment_line_that_is_the_end_of_a_string_is_code(self):
        """Inside a multi-line string `//` begins no comment, so the line can close the string and go on."""
        for line in ('let a = """\n    // """; import SQLite3', 'let a = """\n    // \\(CSQLite.sqlite3_open)\n    """',
                     'let a = #"""\n    // """#; import SQLite3'):
            with self.subTest(line=line):
                self.write("Sources/WatchwordStore/Store.swift", line + "\n")
                self.assert_refused("SQLite's C API may")
        self.write("Sources/WatchwordStore/Store.swift", 'let a = """\n    // """; let b = unsafeBitCast(1, to: Int.self)\n')
        self.assert_refused("Unsafe constructs outside Sources/SecureMemory")

    def test_a_line_that_code_can_follow_a_comment_on_is_code(self):
        for text in ("/*\n// */ import CSQLite\n", "// a comment\rimport CSQLite\n"):
            with self.subTest(text=text):
                self.write("Sources/WatchwordStore/Store.swift", text)
                self.assert_refused("SQLite's C API may")
        self.write("Sources/WatchwordStore/Store.swift", "// CSQLite, in a file with CRLF line ends.\r\nlet a = 1\r\n")
        self.assert_passes()

    def test_a_file_with_a_nul_byte_is_read(self):
        """`grep` calls it binary and prints none of its lines."""
        for name, line, expected in (
            ("Sources/WatchwordStore/Store.swift", "import CSQLite", "Store.swift:2:import CSQLite"),
            (self.CONNECTION, "    @_exported import CSQLite", "SQLiteConnection.swift names SQLite's C API"),
            ("Fuzz/Sources/WatchwordFuzz/A.swift", "import CSQLite", "A.swift:2:import CSQLite"),
        ):
            with self.subTest(name=name):
                self.setUp()
                self.write(name, f"// \0\n{line}\n")
                self.assert_refused(expected)

    def test_the_exemption_is_one_file_s(self):
        """A colon or a newline in a name makes a line of `grep -n` read as another file's."""
        for name in (self.CONNECTION + ":1:.swift", "Tests/A:B/C.swift", "Fuzz/Sources/WatchwordFuzz/A:1:.swift",
                     "Tests/A\nB/C.swift"):
            with self.subTest(name=name):
                self.setUp()
                self.write(name, "import CSQLite\n")
                self.assert_refused("A colon or a newline in a name")

    def test_c_and_module_maps_have_no_other_place(self):
        """SwiftPM finds a C target by the files in its directory, and a compiler a module map by its search path."""
        for name in ("Tests/CHelper/helper.c", "Tests/WatchwordStoreTests/module.modulemap", "Tests/ScriptTests/helper.c"):
            with self.subTest(name=name):
                self.setUp()
                self.write(name, "\n")
                self.assert_refused("Tests/ holds Swift files, and Python in Tests/ScriptTests")
        for name in ("Fuzz/Extra/module.modulemap", "Fuzz/Extra/helper.c", "Fuzz/Extra/Helper.swift"):
            with self.subTest(name=name):
                self.setUp()
                self.write("Fuzz/Sources/WatchwordFuzz/A.swift", "\n")
                self.write(name, "\n")
                self.assert_refused("Fuzz/ holds its manifest, Swift under Sources/ and data under Corpus/")
        for name in ("Fuzz/Corpus/csv/helper.c", "docs/sqlite3.h", "module.modulemap", "Extra/module.map", "vendor/SQLite.C",
                     "mise-tasks/libsqlite3.so", "vendor/start.S", "vendor/x.mm", "vendor/x.hpp", "vendor/libz.a", "x.tbd",
                     "a b/x.h", 'vendor/a"b.c', "vendor/ü.c"):
            with self.subTest(name=name):
                self.setUp()
                self.write(name, "\n")
                self.assert_refused("C, assembly, module maps and binaries have no place but Sources/CSQLite")

    def test_a_tree_git_cannot_list_is_not_a_clean_one(self):
        os.rename(self.path(".git"), self.path("git-aside"))
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("not a git repository", result.stderr)

    def test_python_and_corpus_data_pass(self):
        for name in ("Tests/ScriptTests/test_x.py", "Tests/ScriptTests/__pycache__/test_x.cpython-313.pyc",
                     "Tests/WatchwordStoreTests/StoreTests.swift", "Fuzz/Package.swift", "Fuzz/Package.resolved",
                     "Fuzz/Corpus/csv/one.csv", "Fuzz/Corpus/envelope/seed", "Fuzz/Sources/WatchwordFuzz/A.swift"):
            self.write(name, "\n")
        self.assert_passes()

    def test_a_comment_or_a_longer_name_passes(self):
        self.write("Sources/WatchwordStore/Store.swift",
                   "// Apple's `SQLite3`, or CSQLite on Linux.\nlet store = SQLite3Store()\n")
        self.assert_passes()


if __name__ == "__main__":
    unittest.main()
