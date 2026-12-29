"""mise-tasks/app/distribute.py, run as it is with stand-ins for every Apple tool: what signs the Mac app and has it
notarised, and what signs the iOS app and uploads it (docs/07-supply-chain.md §4.1, ADR 0013).

What is tested is what the script decides: what it refuses to sign, what it asks the tools for, which answers it takes
for a success, and that no secret is printed, given to a tool that has no use for it or left behind. That codesign,
notarytool, altool and App Store Connect behave as the stand-ins do is from their documentation; only a run with real
certificates shows it.

openssl is the real one, with a key made for the test, so the signature on a request to App Store Connect is checked."""

import base64
import contextlib
import datetime
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
import unittest
import warnings
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402
import test_required_checks  # noqa: E402

SCRIPT = os.path.join(support.ROOT, "mise-tasks", "app", "distribute.py")
TEAM = "ABCDE12345"
VERSION, BUILD = "1.2.3", "41.2"
BUNDLE = "com.benchside.Watchword"
ENCRYPTION = "ITSAppUsesNonExemptEncryption"
AUTOFILL = "com.apple.developer.authentication-services.autofill-credential-provider"
CERTIFICATE = {"macos": b"the Developer ID certificate", "ios": b"the Apple Distribution certificate"}
DIGEST = "A" * 40  # what `security` prints for the certificate, which nothing works out again
TITLE = {"macos": f"Developer ID Application: Somebody ({TEAM})", "ios": f"Apple Distribution: Somebody ({TEAM})"}
P12_PASSWORD = "correct-horse-battery"
KEY_ID, ISSUER = "KEYID12345", "69a6de70-0000-47e3-e053-5b8c7c11a4d1"
APP_NUMBER = "1234567890"
EXECUTABLE = b"\xcf\xfa\xed\xfe" + b"\x00" * 60
SUBMISSION = "2efe2717-52ef-43a5-96dc-0797e4ca1041"

# Every Apple tool the script starts, in one file: it acts by the name it is called by. $STAND_IN holds what it answers
# (answers.json), and it writes what it was asked to calls.jsonl. A signature is a file in the bundle that says what was
# claimed. No tool may see a secret in its environment.
FAKE_TOOL = r'''#!/usr/bin/env python3
import json, os, re, sys  # and the rest where it is used: a run starts this two dozen times
home = os.environ["STAND_IN"]
tool, arguments = os.path.basename(sys.argv[0]), sys.argv[1:]
answers = json.load(open(os.path.join(home, "answers.json"), encoding="utf-8"))
if tool == "xcrun":
    tool = arguments.pop(0)
given = "" if tool != "curl" else sys.stdin.read()
seen = [name for name in os.environ if re.search("P12|PROFILE$|^ASC_", name)]
with open(os.path.join(home, "calls.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps({"tool": tool, "arguments": arguments, "secrets": seen, "stdin": given,
                          "keys": os.environ.get("API_PRIVATE_KEYS_DIR")}) + "\n")
def after(option):
    return arguments[arguments.index(option) + 1]
def signature(bundle):
    inside = os.path.join(bundle, "Contents") if os.path.isdir(os.path.join(bundle, "Contents")) else bundle
    return os.path.join(inside, "_CodeSignature", "signature.json")
name = " ".join([tool] + arguments[:1])
if name in answers.get("hang", []):
    open(os.path.join(home, "hanging"), "w").close()
    import time
    time.sleep(60)
if name in answers.get("fail", []):
    sys.stdout.write("it went wrong: " + " ".join(arguments) + "\n")
    sys.stderr.write("the notary is away\n" if tool == "notarytool" else given)
    sys.exit(1)
if tool == "security":
    if arguments[0] == "create-keychain":
        open(arguments[-1], "w").close()
    elif arguments[0] == "delete-keychain":
        os.remove(arguments[1])
    elif arguments[0] == "list-keychains" and "-s" not in arguments:
        sys.stdout.write('    "/Users/runner/Library/Keychains/login.keychain-db"\n')
    elif arguments[0] == "find-identity":
        for number, (digest, title) in enumerate(answers["identities"], 1):
            sys.stdout.write(f'  {number}) {digest} "{title}"\n')
        sys.stdout.write(f"     {len(answers['identities'])} valid identities found\n")
    elif arguments[0] == "find-certificate":
        import base64
        for one in answers["certificates"]:
            print("-----BEGIN CERTIFICATE-----", base64.encodebytes(one.encode()).decode().rstrip(),
                  "-----END CERTIFICATE-----", sep="\n")
    elif arguments[0] == "cms":
        sys.stdout.buffer.write(open(after("-i"), "rb").read()[len(b"CMS"):])
elif tool == "ditto":
    import zipfile
    source, target = arguments[-2:]
    with zipfile.ZipFile(target, "w") as packed:
        for directory, _, files in os.walk(source):
            for path in [directory] + [os.path.join(directory, file) for file in files]:
                packed.write(path, os.path.relpath(path, os.path.dirname(source)))
elif tool == "zip":
    import zipfile
    with zipfile.ZipFile(arguments[-2], "w") as packed:
        for directory, _, files in os.walk(arguments[-1]):
            for file in files:
                packed.write(os.path.join(directory, file))
elif tool == "codesign":
    import plistlib
    bundle = arguments[-1]
    if "--sign" in arguments:
        claims = plistlib.load(open(after("--entitlements"), "rb"))
        with open(os.path.join(home, "claims.jsonl"), "a", encoding="utf-8") as log:
            log.write(json.dumps(claims) + "\n")
        inside = os.path.dirname(os.path.dirname(signature(bundle)))
        info = plistlib.load(open(os.path.join(inside, "Info.plist"), "rb"))
        claims.update(answers.get("extra claims", {}).get(info["CFBundleIdentifier"], {}))
        os.makedirs(os.path.dirname(signature(bundle)), exist_ok=True)
        with open(signature(bundle), "w", encoding="utf-8") as handle:
            json.dump({"claims": claims, "identifier": info["CFBundleIdentifier"], "runtime": "runtime" in arguments,
                       "timestamp": "--timestamp" in arguments}, handle)
    elif "--entitlements" in arguments:
        if "claims" not in answers:
            plistlib.dump(json.load(open(signature(bundle), encoding="utf-8"))["claims"], sys.stdout.buffer)
    elif "--display" in arguments:
        signed = json.load(open(signature(bundle), encoding="utf-8"))
        flags = "0x10000(runtime)" if signed["runtime"] else "0x0(none)"
        lines = [f"Identifier={signed['identifier']}", f"CodeDirectory v=20500 size=1 flags={flags} hashes=1+1",
                 f"Authority={answers['identities'][0][1]}", "Authority=Apple Root CA",
                 f"TeamIdentifier={answers.get('signed by', answers['team'])}"]
        lines += ["Timestamp=1 Jan 2027 at 00:00:00"] if signed["timestamp"] else []
        text = "\n".join(lines) + "\n"
        # What codesign reports whatever it was asked for: [the identifier it is about, the text, what stands instead].
        for identifier, found, instead in answers.get("reported", []):
            if identifier == signed["identifier"]:
                assert found in text, text
                text = text.replace(found, instead)
        sys.stderr.write(text)
elif tool == "notarytool":
    if arguments[0] == "log":
        sys.stdout.write('{"issues": [{"message": "The binary is not signed."}]}\n' + answers.get("notary log", ""))
        sys.stderr.write(answers.get("notary log", ""))
    else:
        sys.stdout.write(json.dumps({"id": answers["submission"], "status": answers["notary"]}))
        sys.exit(answers.get("notary exit", 0))
elif tool == "stapler" and arguments[0] == "staple":
    open(os.path.join(arguments[1], "Contents", "CodeResources"), "w").close()
    if answers.get("stapling breaks it"):
        signed = json.load(open(signature(arguments[1]), encoding="utf-8"))
        with open(signature(arguments[1]), "w", encoding="utf-8") as handle:
            json.dump({**signed, "claims": {}}, handle)
elif tool == "spctl":
    sys.stderr.write(f"{arguments[-1]}: accepted\nsource={answers['gatekeeper']}\n")
elif tool == "altool" and arguments == ["--help"]:
    sys.stderr.write(answers["altool help"])
elif tool == "altool":
    import zipfile
    with open(os.path.join(home, "uploaded"), "w", encoding="utf-8") as handle:
        json.dump(sorted(zipfile.ZipFile(after("--upload-package")).namelist()), handle)
    sys.stdout.write(answers["altool"] + "\n")
    sys.exit(answers.get("altool exit", 0))
elif tool == "curl":
    import urllib.parse
    address = urllib.parse.urlsplit(arguments[-1])
    query = dict(urllib.parse.parse_qsl(address.query))
    if address.path == "/v1/apps":
        data = [{"id": answers["app"], "attributes": {"bundleId": one}} for one in answers["bundles"]]
    else:
        # One answer a question: a state, null for no such build, "error" for a request that fails. The last one stays.
        states = answers["states"]
        state = states[0]
        if len(states) > 1:
            answers["states"] = states[1:]
            with open(os.path.join(home, "answers.json"), "w", encoding="utf-8") as handle:
                json.dump(answers, handle)
        if state == "error":
            sys.stderr.write("curl: (22) The requested URL returned error: 503\n" + given)
            sys.exit(22)
        data = [] if state is None else [
            {"id": "b", "attributes": {"version": answers.get("listed", query["filter[version]"]),
                                       "processingState": state}}]
        data *= 2 if answers.get("twice") else 1
    sys.stdout.write(answers.get("instead", json.dumps({"data": data})))
'''


def claims(platform, extension):
    """What each signature must claim, written out here and not taken from the script."""
    identifier = f"{TEAM}.{BUNDLE}" + (".AutoFill" if extension else "")
    common = {AUTOFILL: True, "keychain-access-groups": [f"{TEAM}.{BUNDLE}.shared"],
              "com.apple.developer.team-identifier": TEAM}
    if platform == "ios":
        return {**common, "com.apple.security.application-groups": [f"group.{BUNDLE}"],
                "application-identifier": identifier, "beta-reports-active": True, "get-task-allow": False}
    mac = {**common, "com.apple.security.application-groups": [f"{TEAM}.{BUNDLE}"],
           "com.apple.application-identifier": identifier, "com.apple.security.app-sandbox": True}
    return mac if extension else {**mac, "com.apple.security.files.user-selected.read-write": True,
                                  "com.apple.security.network.client": True}


def unsigned_app(platform, change=None):
    """The files of an unsigned app: {path in Watchword.app: bytes}. change(files, app's plist, extension's)."""
    inside = "Contents/" if platform == "macos" else ""
    binary = "Contents/MacOS/" if platform == "macos" else ""
    extension = "AutoFillExtension-" + ("macOS" if platform == "macos" else "iOS")
    plugin = f"{inside}PlugIns/{extension}.appex/"
    group = f"{TEAM}.{BUNDLE}" if platform == "macos" else f"group.{BUNDLE}"
    both = {"CFBundleShortVersionString": VERSION, "CFBundleVersion": BUILD,
            "CFBundleSupportedPlatforms": ["MacOSX" if platform == "macos" else "iPhoneOS"],
            "WatchwordAppGroup": group, "WatchwordKeychainGroup": f"{TEAM}.{BUNDLE}.shared"}
    main = {**both, "CFBundleIdentifier": BUNDLE, "CFBundleExecutable": "Watchword", ENCRYPTION: False}
    icon = {"CFBundleIconName": "AppIcon"}
    main.update(icon if platform == "macos" else {"CFBundleIcons": {"CFBundlePrimaryIcon": icon}})
    second = {**both, "CFBundleIdentifier": BUNDLE + ".AutoFill", "CFBundleExecutable": extension}
    files = {f"{binary}Watchword": EXECUTABLE, f"{plugin}{binary}{extension}": EXECUTABLE,
             ("Contents/Resources/" if platform == "macos" else "") + "Assets.car": b"BOMStore"}
    if change:
        change(files, main, second)
    files.setdefault(f"{inside}Info.plist", plistlib.dumps(main))
    files.setdefault(f"{plugin}{inside}Info.plist", plistlib.dumps(second))
    return files


def script():
    """distribute.py as a module, for the parts of it that are functions of what they are given."""
    found = importlib.util.spec_from_file_location("distribute", SCRIPT)
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module


class DistributeTestCase(support.ScriptTestCase):
    @classmethod
    def setUpClass(cls):
        made = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                              capture_output=True, text=True, check=True)
        cls.key = made.stdout

    def setUp(self):
        super().setUp()
        for name in ("security", "ditto", "zip", "codesign", "xcrun", "spctl", "curl"):
            self.install(name, FAKE_TOOL)
        self.home = self.path("stand-in")
        os.mkdir(self.home)
        self.temporary = self.path("runner-temp")
        os.mkdir(self.temporary)
        self.material = os.path.join(self.temporary, "watchword-signing")
        self.write("output.txt", "")

    # The unsigned app and the secrets

    def archive(self, platform, change=None, beside=()):
        """The zip a build job hands over, each directory an entry of its own, Watchword.app/ first. That `ditto
        --keepParent` writes them has not been seen here; the reader has to take them if it does."""
        path = self.path(f"{platform}.zip")
        files = unsigned_app(platform, change)
        folders = {"Watchword.app/"}
        for name in files:
            parts = name.split("/")
            folders.update("/".join(["Watchword.app", *parts[:count], ""]) for count in range(1, len(parts)))
        with zipfile.ZipFile(path, "w") as packed:
            for name in sorted(folders):
                entry = zipfile.ZipInfo(name)
                entry.external_attr = (stat.S_IFDIR | 0o755) << 16
                packed.writestr(entry, b"")
            for name, data in files.items():
                entry = zipfile.ZipInfo(f"Watchword.app/{name}")
                entry.external_attr = (0o755 if data == EXECUTABLE else 0o644) << 16
                packed.writestr(entry, data)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # zipfile's, of a name that is in the zip twice
                for name, mode, *data in beside:
                    entry = zipfile.ZipInfo(name)
                    entry.external_attr = mode << 16
                    packed.writestr(entry, *(data or [b""]))
        return path

    def profile(self, platform, extension, **changes):
        granted = {**claims(platform, extension), "keychain-access-groups": [f"{TEAM}.*"]}
        # As in a real profile, which lists none of the sandbox's own entitlements.
        for sandbox in ("com.apple.security.app-sandbox", "com.apple.security.files.user-selected.read-write",
                        "com.apple.security.network.client"):
            granted.pop(sandbox, None)
        if platform == "macos":
            del granted["com.apple.security.application-groups"]
        granted.update(changes.pop("granted", {}))
        for name in changes.pop("without", ()):
            granted.pop(name)
        expires = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None, microsecond=0)
        document = {"TeamIdentifier": [TEAM], "Entitlements": granted,
                    "Platform": ["OSX"] if platform == "macos" else ["iOS", "xrOS", "visionOS"],
                    "ExpirationDate": expires + datetime.timedelta(days=100),
                    "DeveloperCertificates": [CERTIFICATE[platform]]}
        if platform == "macos":
            document["ProvisionsAllDevices"] = True
        document.update(changes)
        return base64.b64encode(b"CMS" + plistlib.dumps(document)).decode()

    def secrets(self, platform, app_profile=None, extension_profile=None, **changes):
        certificate, profile = ("DEVELOPER_ID", "MAC") if platform == "macos" else ("DISTRIBUTION", "IOS")
        found = {f"{certificate}_P12": base64.encodebytes(b"the private key in a p12" * 9).decode(),
                 f"{certificate}_P12_PASSWORD": P12_PASSWORD,
                 f"{profile}_APP_PROFILE": self.profile(platform, False, **(app_profile or {})),
                 f"{profile}_AUTOFILL_PROFILE": self.profile(platform, True, **(extension_profile or {})),
                 "ASC_KEY_P8": self.key, "ASC_KEY_ID": KEY_ID, "ASC_ISSUER_ID": ISSUER}
        found.update(changes)
        return {name: value for name, value in found.items() if value is not None}

    def answer(self, platform, **changes):
        answers = {"identities": [[DIGEST, TITLE[platform]]], "certificates": [CERTIFICATE[platform].decode()],
                   "team": TEAM, "notary": "Accepted", "submission": SUBMISSION,
                   "gatekeeper": "Notarized Developer ID", "altool": "UPLOAD SUCCEEDED with no errors",
                   "app": APP_NUMBER, "bundles": [BUNDLE], "states": [None, "VALID"]}
        answers.update({name.replace("_", " "): value for name, value in changes.items()})
        with open(os.path.join(self.home, "answers.json"), "w", encoding="utf-8") as handle:
            json.dump(answers, handle)
        with open(os.path.join(self.home, "calls.jsonl"), "w", encoding="utf-8"):
            pass

    # Running it

    def command(self, platform, archive, digest=None, **more):
        with open(archive, "rb") as handle:
            digest = digest or hashlib.sha256(handle.read()).hexdigest()
        command = [sys.executable, "-I", "-B", SCRIPT, platform, "--archive", archive, "--sha256", digest,
                   "--version", more.get("version", VERSION), "--build", BUILD, "--team", more.get("team", TEAM)]
        if platform == "macos":
            return command + ["--output", self.path("Watchword-1.2.3.zip")]
        return command + ["--pause", "0", "--attempts", "4"]

    def distribute(self, platform, change=None, secrets=None, digest=None, answers=None, archive=None, **more):
        """Runs it on a new unsigned app, and checks what must hold of every run, however it ended."""
        self.answer(platform, **(answers or {}))
        secrets = self.secrets(platform) if secrets is None else secrets
        result = self.run_process(self.command(platform, archive or self.archive(platform, change), digest, **more),
                                  STAND_IN=self.home, RUNNER_TEMP=self.temporary,
                                  GITHUB_OUTPUT=self.path("output.txt"), **secrets)
        self.assert_nothing_leaked(result, secrets)
        return result

    def calls(self, tool=None):
        with open(os.path.join(self.home, "calls.jsonl"), encoding="utf-8") as handle:
            found = [json.loads(line) for line in handle]
        return [call for call in found if tool in (None, call["tool"])]

    def assert_nothing_leaked(self, result, secrets):
        self.assertFalse(os.path.lexists(self.material), "signing material was left behind")
        printed = result.stdout + result.stderr
        values = {part.strip() for name, value in secrets.items() for part in [value, *value.splitlines()]
                  if len(part.strip()) >= 4}
        for value in values:
            self.assertNotIn(value, printed)
        self.assertNotIn("Traceback", printed)
        for call in self.calls():
            self.assertEqual(call["secrets"], [], call)
            shown = " ".join(call["arguments"])
            passwords = {value for name, value in secrets.items() if name.endswith("_PASSWORD")}
            allowed = passwords if call["tool"] == "security" else set()
            if call["tool"] in ("notarytool", "altool"):
                allowed |= {KEY_ID, ISSUER}
            for value in values - allowed:
                self.assertNotIn(value, shown if call["tool"] != "altool" else shown.replace(KEY_ID, ""), call["tool"])
            for password in re.findall(r"[0-9a-f]{64}", shown):
                self.assertNotIn(password, printed, "the keychain's password")
            self.assertNotIn("Bearer", shown)

    def assert_refused(self, result, *expected):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("::error::"), 1, result.stdout)
        for text in expected:
            self.assertIn(text, result.stdout)
        self.assertFalse(os.path.exists(self.path("Watchword-1.2.3.zip")), "a refused run left a signed app")
        self.assertEqual(self.read("output.txt"), "")
        self.assertEqual(self.calls("altool"), [])

    def commands(self):
        """Every command, one a line, with what differs between two runs named."""
        text = "\n".join(" ".join([call["tool"], *call["arguments"]]) for call in self.calls())
        for value, name in ((self.material, "$HERE"), (DIGEST, "$CERTIFICATE"), (self.scratch, "$SCRATCH"),
                            (P12_PASSWORD, "$PASSWORD")):
            text = text.replace(value, name)
        return re.sub(r"\b[0-9a-f]{64}\b", "$RANDOM", text)

    def signings(self):
        return [call["arguments"] for call in self.calls("codesign") if "--sign" in call["arguments"]]


class SigningTests(DistributeTestCase):
    """What both platforms share: the secrets, the unsigned app, the certificate, the profiles and the signature."""

    def test_the_mac_app_is_signed_notarised_stapled_and_zipped(self):
        self.addCleanup(os.umask, os.umask(0o077))  # what others may read is not the machine's to say
        result = self.distribute("macos")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        extension, app = self.signings()
        self.assertTrue(extension[-1].endswith("Contents/PlugIns/AutoFillExtension-macOS.appex"), "inside out")
        self.assertTrue(app[-1].rstrip("/").endswith("Watchword.app"))
        for arguments in (extension, app):
            self.assertEqual(arguments[arguments.index("--options") + 1], "runtime")
            self.assertIn("--timestamp", arguments)
            self.assertNotIn("--deep", arguments)
        order = [" ".join([call["tool"], call["arguments"][0]]) for call in self.calls()
                 if call["tool"] in ("notarytool", "stapler", "spctl")]
        self.assertEqual(order, ["notarytool submit", "stapler staple", "stapler validate", "spctl --assess"])
        self.assertIn("--wait", self.calls("notarytool")[0]["arguments"])
        with zipfile.ZipFile(self.path("Watchword-1.2.3.zip")) as packed:
            names = packed.namelist()
            self.assertIn("Watchword.app/Contents/CodeResources", names, "zipped before the ticket was stapled")
            for path, extension in (("", False), ("Contents/PlugIns/AutoFillExtension-macOS.appex/", True)):
                signature = json.loads(packed.read(f"Watchword.app/{path}Contents/_CodeSignature/signature.json"))
                self.assertEqual(signature["claims"], claims("macos", extension))
                entry = packed.getinfo(f"Watchword.app/{path}Contents/embedded.provisionprofile")
                self.assertEqual(entry.external_attr >> 16 & 0o777, 0o644, "another user of the Mac has to read it")
                self.assertEqual(packed.read(entry), base64.b64decode(self.profile_of("MAC", extension)))
            for path, mode in (("", 0o755), ("MacOS/Watchword", 0o755), ("Resources/Assets.car", 0o644)):
                self.assertEqual(packed.getinfo(f"Watchword.app/Contents/{path}").external_attr >> 16 & 0o777, mode)
        with open(self.path("Watchword-1.2.3.zip"), "rb") as handle:
            self.assertEqual(self.read("output.txt"), f"sha256={hashlib.sha256(handle.read()).hexdigest()}\n")

    def profile_of(self, platform, extension):
        return self.given[f"{platform}_{'AUTOFILL' if extension else 'APP'}_PROFILE"]

    def distribute(self, platform, **more):
        self.given = more.pop("secrets", None) or self.secrets(platform)
        return super().distribute(platform, secrets=self.given, **more)

    def test_the_table_of_entitlements_is_the_spec_s(self):
        """What the signature claims is what Apps/project.yml gives each target, and what a profile adds. Another
        entitlement in either place alone fails here."""
        spec = test_required_checks.workflow(os.path.join(support.ROOT, "Apps", "project.yml"))
        settings = spec["settings"]["base"]
        prefixes = {"$(TeamIdentifierPrefix)": TEAM + ".", "$(AppIdentifierPrefix)": TEAM + "."}

        def resolved(value):
            if isinstance(value, list):
                return [resolved(one) for one in value]
            if value == "true":
                return True
            value = re.sub(r"\$\((WATCHWORD_[A-Z_]+)\)", lambda match: settings[match.group(1)], value)
            for name, prefix in prefixes.items():
                value = value.replace(name, prefix)
            return value

        added = {"com.apple.developer.team-identifier", "com.apple.application-identifier", "application-identifier",
                 "beta-reports-active", "get-task-allow"}
        for platform, name in (("macos", "macOS"), ("ios", "iOS")):
            self.write(os.path.join("stand-in", "claims.jsonl"), "")
            result = self.distribute(platform)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            signed = [json.loads(line) for line in self.read("stand-in", "claims.jsonl").splitlines()]
            for target, extension in ((f"Watchword-{name}", False), (f"AutoFillExtension-{name}", True)):
                with self.subTest(target=target):
                    self.assertEqual(signed[0 if extension else 1], claims(platform, extension))
                    given = {key: resolved(value) for key, value in
                             spec["targets"][target]["entitlements"]["properties"].items()}
                    expected = {key: value for key, value in claims(platform, extension).items() if key not in added}
                    self.assertEqual(given, expected)
                    # The apps have theirs from their template.
                    sources = [spec["targets"][target]] + [
                        spec["targetTemplates"][one] for one in spec["targets"][target].get("templates", [])]
                    self.assertEqual([source["settings"]["base"]["PRODUCT_BUNDLE_IDENTIFIER"] for source in sources
                                      if "PRODUCT_BUNDLE_IDENTIFIER" in source.get("settings", {}).get("base", {})],
                                     [BUNDLE + (".AutoFill" if extension else "")])
                    self.assertEqual(spec["targets"][target]["info"]["properties"]["CFBundleVersion"],
                                     "$(CURRENT_PROJECT_VERSION)")
                    self.assertEqual(spec["targets"][target]["info"]["properties"]["CFBundleShortVersionString"],
                                     "$(MARKETING_VERSION)")
                    self.assertEqual(spec["targets"][target]["info"]["properties"].get(ENCRYPTION),
                                     None if extension else "false", "the apps say it, and the extensions do not")
        # The reader gives text for every value: unquoted, it is a Boolean to XcodeGen.
        with open(os.path.join(support.ROOT, "Apps", "project.yml"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().count(f" {ENCRYPTION}: false\n"), 2)

    def test_every_command_is_the_one_that_was_reviewed(self):
        """Written out, so that no option can go or come unseen: `--strict`, `=https`, the one program that may use the
        key, the hour after which the keychain locks itself."""
        importing = """security create-keychain -p $RANDOM $HERE/signing.keychain-db
security set-keychain-settings -lut 7200 $HERE/signing.keychain-db
security unlock-keychain -p $RANDOM $HERE/signing.keychain-db
security import $HERE/certificate.p12 -k $HERE/signing.keychain-db -P $PASSWORD -f pkcs12 -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k $RANDOM $HERE/signing.keychain-db
security list-keychains -d user
security list-keychains -d user -s $HERE/signing.keychain-db /Users/runner/Library/Keychains/login.keychain-db
security find-identity -v -p codesigning $HERE/signing.keychain-db
"""
        app = "$HERE/app/Watchword.app/"
        reading = """codesign --verify --deep --strict --verbose=2 $HERE/app/Watchword.app
codesign --display --entitlements - --xml $EXTENSION
codesign --display --verbose=4 $EXTENSION
codesign --display --entitlements - --xml $APP
codesign --display --verbose=4 $APP
"""
        sign = "codesign --force --sign $CERTIFICATE --keychain $HERE/signing.keychain-db"
        key = f"--key $HERE/AuthKey_{KEY_ID}.p8 --key-id {KEY_ID} --issuer {ISSUER}"
        named = "security find-certificate -a -c {} -p $HERE/signing.keychain-db\n"
        expected = {"macos": importing + named.format(TITLE["macos"]) + f"""security cms -D -i $HERE/MAC_AUTOFILL_PROFILE
security cms -D -i $HERE/MAC_APP_PROFILE
{sign} --options runtime --timestamp --entitlements $HERE/claims.plist $EXTENSION
{sign} --options runtime --timestamp --entitlements $HERE/claims.plist $APP
{reading}ditto -c -k --keepParent $HERE/app/Watchword.app $HERE/submission.zip
notarytool submit $HERE/submission.zip {key} --wait --timeout 60m --output-format json
stapler staple $HERE/app/Watchword.app
stapler validate $HERE/app/Watchword.app
spctl --assess --type execute --verbose=4 $HERE/app/Watchword.app
{reading}ditto -c -k --keepParent $HERE/app/Watchword.app $SCRATCH/Watchword-1.2.3.zip
security delete-keychain $HERE/signing.keychain-db""".replace(
            "$EXTENSION", app + "Contents/PlugIns/AutoFillExtension-macOS.appex").replace("$APP", app)}
        ask = "curl -q --silent --show-error --fail --proto =https --max-time 60 --config - $API"
        builds = (f"{ask}/v1/builds?filter%5Bapp%5D={APP_NUMBER}&filter%5Bversion%5D={BUILD}"
                  f"&filter%5BpreReleaseVersion.version%5D={VERSION}\n")
        expected["ios"] = (f"{ask}/v1/apps?filter%5BbundleId%5D={BUNDLE}\n{builds}" + importing + named.format(TITLE["ios"]) + f"""security cms \
-D -i $HERE/IOS_AUTOFILL_PROFILE
security cms -D -i $HERE/IOS_APP_PROFILE
{sign} --entitlements $HERE/claims.plist $EXTENSION
{sign} --entitlements $HERE/claims.plist $APP
{reading}zip -q -r -y $HERE/Watchword.ipa Payload
altool --upload-package $HERE/Watchword.ipa --api-key {KEY_ID} --api-issuer {ISSUER}
{builds}security delete-keychain $HERE/signing.keychain-db""").replace(
            "$EXTENSION", app + "PlugIns/AutoFillExtension-iOS.appex").replace("$APP", app).replace(
            "$API", "https://api.appstoreconnect.apple.com")
        for platform, commands in expected.items():
            with self.subTest(platform=platform):
                self.assertEqual(self.distribute(platform).returncode, 0)
                self.assertEqual(self.commands().split("\n"), commands.split("\n"))

    def test_a_missing_secret_is_named_before_anything_is_started(self):
        for platform in ("macos", "ios"):
            for name in self.secrets(platform):
                for value in (None, "", " \n"):
                    with self.subTest(name=name, value=value):
                        result = self.distribute(platform, secrets=self.secrets(platform, **{name: value}))
                        self.assert_refused(result, f"missing or empty: {name}")
                        self.assertEqual(self.calls(), [])

    def test_a_secret_in_the_wrong_form_is_named_and_not_shown(self):
        cases = {"DEVELOPER_ID_P12": "not base64!", "MAC_APP_PROFILE": "neither is this!", "ASC_KEY_ID": "../../key",
                 "ASC_ISSUER_ID": "nobody", "ASC_KEY_P8": "bm90IGEga2V5IGZpbGU="}
        for name, value in cases.items():
            with self.subTest(name=name):
                self.assert_refused(self.distribute("macos", secrets=self.secrets("macos", **{name: value})), name)
                self.assertEqual(self.signings(), [])

    def test_an_archive_that_is_not_the_build_job_s_is_not_unpacked(self):
        for digest in ("0" * 64, "", "not a digest"):
            with self.subTest(digest=digest):
                self.answer("macos")
                command = self.command("macos", self.archive("macos"), "0" * 64)
                command[command.index("--sha256") + 1] = digest
                result = self.run_process(command, STAND_IN=self.home, RUNNER_TEMP=self.temporary,
                                          **self.secrets("macos"))
                self.assert_refused(result, "is not the file the build job made", f", not {digest or 'given'}\n")
                self.assertEqual(self.calls(), [])
                self.assertFalse(os.path.lexists(self.material))

    def test_no_key_is_written_before_the_app_has_passed(self):
        """What no refusal's end shows, since every ending removes the files: that there were none to remove."""
        def rebuilt(files, app, extension):
            app.update(CFBundleVersion="1")

        cases = {"another file": (None, "0" * 64, "is not the file the build job made"),
                 "another app": (rebuilt, None, "CFBundleVersion"),
                 "a good app": (None, None, "the first one")}
        self.addCleanup(os.umask, os.umask(0o022))
        for platform in ("macos", "ios"):
            for name, (change, digest, expected) in cases.items():
                with self.subTest(platform=platform, case=name):
                    module, written = script(), []

                    def write(_, file, data):
                        written.append(file)
                        raise module.Failure("the first one")

                    module.Workshop.write_secret = write
                    self.answer(platform)
                    command = self.command(platform, self.archive(platform, change), digest)
                    environment = {"RUNNER_TEMP": self.temporary, "PATH": self.environment["PATH"],
                                   "STAND_IN": self.home, **self.secrets(platform)}
                    with mock.patch.dict(os.environ, environment, clear=True), mock.patch("sys.argv", command[3:]), \
                            contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(module.Failure, expected):
                        module.main()
                    self.assertEqual(written, [f"AuthKey_{KEY_ID}.p8"] if name == "a good app" else [])

    def test_only_plain_files_inside_the_app_may_be_in_the_archive(self):
        """The zip comes from a job that ran a whole build. No entry may leave the directory, stand for another file or
        be read two ways, and none is written, nor any key, before all of them have been looked at."""
        app, plain = "Watchword.app/Contents/", stat.S_IFREG | 0o644
        cases = {
            "another app": ("Another.app/Contents/x", plain, "not inside Watchword.app alone"),
            "a Mac's attributes": ("__MACOSX/Watchword.app/._x", plain, "not inside Watchword.app alone"),
            "a longer name": ("Watchword.app2/x", plain, "not inside Watchword.app alone"),
            "above it": (app + "../../../x", plain, "not inside Watchword.app alone"),
            "nowhere": (app + "./x", plain, "not inside Watchword.app alone"),
            "two slashes": (app + "/x", plain, "not inside Watchword.app alone"),
            "two slashes at the end": (app + "x//", stat.S_IFDIR | 0o755, "not inside Watchword.app alone"),
            "an absolute path": ("/Watchword.app/x", plain, "not inside Watchword.app alone"),
            "a command": (app + "x\n::warning::x", plain, "x\\n::warning::x', a name with more than plain ASCII"),
            "a backslash": (app + "..\\x", plain, "a name with more than plain ASCII"),
            "a letter with two spellings": (app + "\u00e9", plain, "a name with more than plain ASCII"),
            "a link": (app + "x", stat.S_IFLNK | 0o755, "x', which is a link or a special file"),
            "a pipe": (app + "x", stat.S_IFIFO | 0o644, "x', which is a link or a special file"),
            "a file called a directory": (app + "x/", plain, "x/', which is a link or a special file"),
            "a directory called a file": (app + "x", stat.S_IFDIR | 0o755, "x', which is a link or a special file"),
            "another user's rights": (app + "x", stat.S_IFREG | 0o4755, "x', which is a link or a special file"),
            "a second copy": (app + "Info.plist", plain, "Info.plist' twice"),
            "a copy in capitals": (app + "INFO.PLIST", plain, "INFO.PLIST' twice, or two names"),
            "a directory in capitals": ("Watchword.app/CONTENTS/x", plain, "CONTENTS/x' twice, or two names"),
            "a file under a file": (app + "Info.plist/x", plain, "macos.zip cannot be unpacked: "),
        }
        for name, (entry, mode, expected) in cases.items():
            with self.subTest(case=name):
                result = self.distribute("macos", archive=self.archive("macos", beside=((entry, mode),)))
                self.assert_refused(result, expected)
                self.assertEqual(self.calls(), [])
        directory = ((app + "Empty/", stat.S_IFDIR | 0o755),)
        self.assertEqual(self.distribute("macos", archive=self.archive("macos", beside=directory)).returncode, 0)
        with zipfile.ZipFile(self.path("Watchword-1.2.3.zip")) as packed:
            self.assertIn(app + "Empty/", packed.namelist())

    def test_the_archive_s_size_is_bounded_before_it_is_unpacked(self):
        module = script()

        def entry(name, size=0):
            found = zipfile.ZipInfo("Watchword.app/" + name)
            found.file_size = size
            return found

        self.assertEqual(len(module.checked_entries([entry(str(one)) for one in range(20_000)])), 20_000)
        self.assertEqual(len(module.checked_entries([entry("a", 1 << 30), entry("b", 1 << 30)])), 2)
        for entries in ([entry(str(one)) for one in range(20_001)], [entry("a", 1 << 30), entry("b", (1 << 30) + 1)]):
            with self.assertRaisesRegex(module.Failure, "more than an app of ours could"):
                module.checked_entries(entries)

    def test_an_archive_that_cannot_be_read_is_refused(self):
        with open(self.write("damaged.zip", b"PK"), "rb"):
            self.assert_refused(self.distribute("macos", archive=self.path("damaged.zip")),
                                "damaged.zip cannot be unpacked: BadZipFile")
        damaged = self.archive("macos")
        with open(damaged, "rb") as handle:
            data = handle.read()
        with open(damaged, "wb") as handle:
            handle.write(data.replace(EXECUTABLE, EXECUTABLE[::-1], 1))
        self.assert_refused(self.distribute("macos", archive=damaged), "cannot be unpacked: BadZipFile")
        self.assertEqual(self.calls(), [])

    def test_an_app_that_is_not_the_one_asked_for_is_not_signed(self):
        def with_file(name, data):
            return lambda files, app, extension: files.update({name: data})

        def without(name):
            return lambda files, app, extension: files.pop(name)

        cases = {
            "another version": (lambda f, app, e: app.update(CFBundleShortVersionString="1.0"), "CFBundleShortVersion"),
            "another build": (lambda f, a, extension: extension.update(CFBundleVersion="1"), "of the AutoFill extension"),
            "another identifier": (lambda f, app, e: app.update(CFBundleIdentifier="com.example"), "CFBundleIdentifier"),
            "a list": (with_file("Contents/Info.plist", plistlib.dumps([])), "of the app is not a dictionary"),
            "no plist": (with_file("Contents/Info.plist", b"x"), "Info.plist of the app cannot be read: Invalid"),
            "a simulator's": (lambda f, app, e: app.update(CFBundleSupportedPlatforms=["iPhoneSimulator"]), "Platforms"),
            "no team in the group": (lambda f, app, e: app.update(WatchwordAppGroup=BUNDLE), "WatchwordAppGroup"),
            "no keychain group": (lambda f, app, e: app.pop("WatchwordKeychainGroup"), "WatchwordKeychainGroup"),
            "no word on encryption": (lambda f, app, e: app.pop(ENCRYPTION), ENCRYPTION),
            "other encryption": (lambda f, app, e: app.update({ENCRYPTION: True}), ENCRYPTION),
            "encryption as text": (lambda f, app, e: app.update({ENCRYPTION: "NO"}), ENCRYPTION),
            "encryption as a number": (lambda f, app, e: app.update({ENCRYPTION: 0}), ENCRYPTION),
            "no group in the extension": (
                lambda f, app, e: e.pop("WatchwordAppGroup"), "WatchwordAppGroup of the AutoFill extension"),
            "another keychain group in the extension": (
                lambda f, app, e: e.update(WatchwordKeychainGroup=f"{TEAM}.{BUNDLE}"),
                "WatchwordKeychainGroup of the AutoFill extension"),
            "no icon's name": (lambda f, app, e: app.pop("CFBundleIconName"), "the app has no icon"),
            "no icon": (without("Contents/Resources/Assets.car"), "the app has no icon"),
            "a library": (with_file("Contents/Frameworks/libX.dylib", EXECUTABLE), "libX.dylib"),
            "a universal helper": (with_file("Contents/Resources/help", b"\xca\xfe\xba\xbe\x00\x00\x00\x02"), "help"),
            "no extension": (without("Contents/PlugIns/AutoFillExtension-macOS.appex/Contents/MacOS/"
                                     "AutoFillExtension-macOS"), "executable code"),
        }
        for name, (change, expected) in cases.items():
            with self.subTest(case=name):
                self.assert_refused(self.distribute("macos", change=change), expected)
                self.assertEqual(self.calls("security"), [], "the certificate was imported for an app that is refused")
        result = self.distribute("ios", change=lambda files, app, extension: app.update(CFBundleVersion="1"))
        self.assert_refused(result, "CFBundleVersion")
        self.assert_refused(self.distribute("ios", change=lambda files, app, e: app.pop(ENCRYPTION)), ENCRYPTION)
        for icons in (None, {}, {"CFBundlePrimaryIcon": {}}):
            result = self.distribute("ios", change=lambda files, app, extension: (
                app.pop("CFBundleIcons") if icons is None else app.update(CFBundleIcons=icons)))
            self.assert_refused(result, "the app has no icon")
        self.assertEqual(self.calls(), [])

    def test_a_signed_app_that_is_there_already_is_not_replaced(self):
        self.write("Watchword-1.2.3.zip", "another run's")
        result = self.distribute("macos")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("Watchword-1.2.3.zip exists already", result.stdout)
        self.assertEqual(self.read("Watchword-1.2.3.zip"), "another run's")

    def test_every_kind_of_executable_code_is_seen(self):
        """Thin and universal, 32 and 64 bits, in both byte orders."""
        for magic in ("feedface", "feedfacf", "cefaedfe", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca"):
            with self.subTest(magic=magic):
                code = bytes.fromhex(magic) + b"\x00" * 9
                result = self.distribute("macos", change=lambda files, app, e: files.update({"Contents/helper": code}))
                self.assert_refused(result, "Contents/helper")

    def check_app(self, app, platform="ios"):
        request = ["--version", VERSION, "--build", BUILD, "--team", TEAM]
        return self.run_process([sys.executable, "-I", "-B", SCRIPT, "check-app", platform, "--app", app, *request])

    def test_a_link_or_a_special_file_in_the_app_is_refused(self):
        app = self.path("Linked", "Watchword.app")
        for name, data in unsigned_app("ios").items():
            self.write(os.path.join("Linked", "Watchword.app", name), data)
        self.assertEqual(self.check_app(app).returncode, 0)
        os.symlink(app, self.path("Another.app"))
        for wrong in (self.path("Another.app"), self.path("nothing"), os.path.join(app, "Info.plist")):
            result = self.check_app(wrong)
            self.assertEqual((result.returncode, result.stdout), (1, f"::error::{wrong!r} is not a directory\n"))
        made = os.path.join(app, "x\n::warning::x")
        for make in (lambda: os.symlink("/etc/hosts", made), lambda: os.symlink("/etc", made), lambda: os.mkfifo(made)):
            make()
            result = self.check_app(app)
            os.remove(made)
            self.assertEqual((result.returncode, result.stdout),
                             (1, "::error::'x\\n::warning::x' in the app is a link or a special file\n"))

    def test_the_certificate_must_be_the_one_kind_and_the_team_s(self):
        digest = DIGEST
        cases = {"none": [], "two": [[digest, TITLE["macos"]], ["B" * 40, TITLE["macos"]]],
                 "a development one": [[digest, f"Apple Development: Somebody ({TEAM})"]],
                 "the App Store's": [[digest, TITLE["ios"]]],
                 "another team's": [[digest, "Developer ID Application: Somebody (ZZZZZ99999)"]]}
        for name, identities in cases.items():
            with self.subTest(case=name):
                result = self.distribute("macos", answers={"identities": identities})
                titles = [title.split(":")[0] for _, title in identities]
                self.assert_refused(result, "DEVELOPER_ID_P12 must hold one valid certificate",
                                    f"ones found: {titles}" if titles else "ones found: none (expired, or exported")
                self.assertEqual(self.signings(), [])

    def test_the_certificate_read_back_is_the_only_one_of_its_name(self):
        """A profile is compared with the certificate itself, so it has to be known which one signs. An export can hold
        an expired one of the same name, which `find-identity -v` leaves out and `find-certificate` does not."""
        one = CERTIFICATE["macos"].decode()
        for found in ([], [one, "the expired one"], ["the expired one", one], [one, one]):
            with self.subTest(found=found):
                self.assert_refused(self.distribute("macos", answers={"certificates": found}),
                                    f"DEVELOPER_ID_P12 must hold one certificate of that name, not {len(found)}")
                self.assertEqual(self.signings(), [])

    def test_a_profile_may_name_several_certificates(self):
        for named in ([b"another", CERTIFICATE["macos"]], [CERTIFICATE["macos"], b"another"]):
            with self.subTest(named=named):
                both = {which: {"DeveloperCertificates": named} for which in ("app_profile", "extension_profile")}
                result = self.distribute("macos", secrets=self.secrets("macos", **both))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                os.remove(self.path("Watchword-1.2.3.zip"))

    def test_a_profile_that_does_not_fit_is_named_and_nothing_is_signed(self):
        past = datetime.datetime(2020, 1, 1)
        wildcard = {"granted": {"com.apple.application-identifier": f"{TEAM}.*"}}
        cases = {
            "another team": ("macos", {"TeamIdentifier": ["ZZZZZ99999"]}, "it is not team"),
            "expired": ("macos", {"ExpirationDate": past}, "it expired on 2020-01-01"),
            "a wildcard": ("macos", wildcard, "it is for ABCDE12345.*"),
            "another platform": ("macos", {"Platform": ["iOS"]}, "it is for ['iOS']"),
            "a Mac App Store one": ("macos", {"ProvisionsAllDevices": False}, "not a Developer ID profile"),
            "another certificate": ("macos", {"DeveloperCertificates": [b"another"]}, "does not name the certificate"),
            "one that begins alike": ("macos", {"DeveloperCertificates": [CERTIFICATE["macos"] + b"."]},
                                      "does not name the certificate"),
            "no AutoFill": ("macos", {"without": [AUTOFILL]}, "does not allow " + AUTOFILL),
            "another Keychain group": ("macos", {"granted": {"keychain-access-groups": ["ZZZZZ99999.*"]}},
                                       "does not allow keychain-access-groups"),
            "an ad hoc one": ("ios", {"ProvisionedDevices": ["a phone"]}, "not an App Store profile"),
            "an enterprise one": ("ios", {"ProvisionsAllDevices": True}, "not an App Store profile"),
            "a development one": ("ios", {"granted": {"get-task-allow": True}}, "does not allow get-task-allow"),
            "no app group": ("ios", {"without": ["com.apple.security.application-groups"]}, "application-groups"),
            "no TestFlight": ("ios", {"without": ["beta-reports-active"]}, "does not allow beta-reports-active"),
        }
        for name, (platform, changes, expected) in cases.items():
            for which in ("app_profile", "extension_profile"):
                with self.subTest(case=name, which=which):
                    result = self.distribute(platform, secrets=self.secrets(platform, **{which: dict(changes)}))
                    profile = "APP_PROFILE" if which == "app_profile" else "AUTOFILL_PROFILE"
                    self.assert_refused(result, profile, expected)
                    self.assertEqual(self.signings(), [])

    def test_what_a_profile_allows(self):
        allows = script().allows
        for granted, wanted in ((True, True), (False, False), ("A.b", "A.b"), ("A.*", "A.b"), (["A.*"], ["A.b", "A.c"]),
                                (["x", "A.b"], ["A.b"])):
            with self.subTest(granted=granted, wanted=wanted):
                self.assertIs(allows(granted, wanted), True)
        for granted, wanted in ((None, True), (False, True), (1, True), ("*", True), (True, "A.b"), (["A.b"], "A.b"),
                                ("A.b", ["A.b"]), ("A.b", "A.b.c"), ("B.*", "A.b"), ("A.b", "A.*"),
                                (["A.b"], ["A.b", "x"])):
            with self.subTest(granted=granted, wanted=wanted):
                self.assertIs(allows(granted, wanted), False)

    def test_a_profile_that_cannot_be_read_is_named(self):
        for platform, name in (("macos", "MAC_APP_PROFILE"), ("ios", "IOS_AUTOFILL_PROFILE")):
            for data in (b"CMSnot a plist", b"CMS" + plistlib.dumps({"Entitlements": {}})):
                with self.subTest(name=name, data=data):
                    changed = self.secrets(platform, **{name: base64.b64encode(data).decode()})
                    self.assert_refused(self.distribute(platform, secrets=changed),
                                        f"{name} is not a provisioning profile this can read")
                    self.assertEqual(self.signings(), [])

    def test_a_profile_need_not_mention_what_is_not_claimed(self):
        secrets = self.secrets("ios", app_profile={"without": ["get-task-allow"]})
        self.assertEqual(self.distribute("ios", secrets=secrets).returncode, 0)

    def test_the_two_profiles_cannot_be_swapped(self):
        found = self.secrets("ios")
        found["IOS_APP_PROFILE"], found["IOS_AUTOFILL_PROFILE"] = found["IOS_AUTOFILL_PROFILE"], found["IOS_APP_PROFILE"]
        self.assert_refused(self.distribute("ios", secrets=found), "it is for ")

    def test_an_entitlement_nobody_asked_for_stops_it(self):
        """What counts is what the signature says when it is read back, not what codesign was given."""
        for identifier in (BUNDLE, BUNDLE + ".AutoFill"):
            for platform in ("macos", "ios"):
                with self.subTest(identifier=identifier, platform=platform):
                    extra = {identifier: {"com.apple.security.cs.disable-library-validation": True}}
                    result = self.distribute(platform, answers={"extra_claims": extra})
                    self.assert_refused(result, "does not claim what it should: com.apple.security.cs.disable-library")
                    self.assertEqual(self.calls("notarytool"), [])
        result = self.distribute("macos", answers={"extra_claims": {BUNDLE: {"com.apple.security.app-sandbox": False}}})
        self.assert_refused(result, "does not claim what it should: com.apple.security.app-sandbox\n")
        result = self.distribute("macos", answers={"claims": "none"})
        self.assert_refused(result, "the entitlements of the AutoFill extension cannot be read back")

    def test_a_signature_that_codesign_reports_otherwise_stops_it(self):
        """codesign was asked for the right thing, and what it reports is what counts."""
        def refused(platform, identifier, found, instead, expected):
            with self.subTest(platform=platform, identifier=identifier, reported=instead):
                result = self.distribute(platform, answers={"reported": [[identifier, found, instead]]})
                self.assert_refused(result, expected)

        extension, authority = BUNDLE + ".AutoFill", "Authority=Developer ID Application: "
        another = f"is not Developer ID Application's, by team {TEAM}"
        refused("macos", BUNDLE, f"Identifier={BUNDLE}\n", "Identifier=com.example\n", another)
        refused("macos", BUNDLE, f"Identifier={BUNDLE}\n", f"Identifier={extension}\n", another)
        refused("macos", extension, f"Identifier={extension}\n", f"Identifier={BUNDLE}\n", another)
        refused("macos", BUNDLE, f"TeamIdentifier={TEAM}", "TeamIdentifier=ZZZZZ99999", another)
        refused("macos", BUNDLE, authority, "Authority=Apple Development: ", another)
        # The first is the certificate's own name, the rest those of the certificates above it.
        refused("macos", BUNDLE, authority, "Authority=Somebody\n" + authority, another)
        refused("macos", BUNDLE, "Authority=", "Nobody=", another)
        refused("ios", BUNDLE, "Authority=Apple Distribution: ", "Authority=Apple Development: ",
                f"is not Apple Distribution's, by team {TEAM}")
        lacking = "lacks the hardened runtime or a secure timestamp"
        for identifier in (BUNDLE, extension):
            refused("macos", identifier, "0x10000(runtime)", "0x0(none)", lacking)
            refused("macos", identifier, "Timestamp=", "Signed Time=", lacking)
        refused("macos", BUNDLE, "(runtime)", "(library-validation,runtimes)", lacking)
        both = [[BUNDLE, "(runtime)", "(library-validation,runtime)"]]
        self.assertEqual(self.distribute("macos", answers={"reported": both}).returncode, 0)

    def test_the_app_is_read_again_after_stapling(self):
        result = self.distribute("macos", answers={"stapling_breaks_it": True})
        self.assert_refused(result, "the signature of the app does not claim what it should")
        self.assertEqual([call["arguments"][0] for call in self.calls("stapler")], ["staple", "validate"])

    def test_a_signature_of_another_team_stops_it(self):
        self.assert_refused(self.distribute("macos", answers={"signed_by": "ZZZZZ99999"}), "is not Developer ID")

    def test_a_tool_that_fails_stops_it_and_nothing_is_left(self):
        for name in ("security create-keychain", "security import", "security set-key-partition-list",
                     "codesign --force", "codesign --verify", "codesign --display", "stapler staple",
                     "stapler validate", "spctl --assess", "ditto -c"):
            with self.subTest(tool=name):
                self.assert_refused(self.distribute("macos", answers={"fail": [name]}), "| it went wrong: ", "exited 1")
        short = self.secrets("macos", DEVELOPER_ID_P12_PASSWORD="q7Zx")
        self.assert_refused(self.distribute("macos", answers={"fail": ["security import"]}, secrets=short), " -P *** ")

    def test_a_stopped_job_leaves_nothing_either(self):
        self.answer("macos", hang=["notarytool submit"])
        environment = {**self.environment, **self.secrets("macos"), "STAND_IN": self.home,
                       "RUNNER_TEMP": self.temporary}
        process = subprocess.Popen(self.command("macos", self.archive("macos")), cwd=self.scratch, env=environment,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        self.addCleanup(process.stdout.close)
        while not os.path.exists(os.path.join(self.home, "hanging")):
            self.assertIsNone(process.poll(), "it ended before the notary was asked")
        self.assertTrue(os.path.isdir(self.material))
        os.killpg(process.pid, signal.SIGTERM)  # as the runner does: the script and what it started
        process.communicate()
        self.assertEqual(process.returncode, 128 + signal.SIGTERM)
        self.assertFalse(os.path.lexists(self.material))

    def test_clean_removes_what_a_killed_run_left_and_nothing_else(self):
        self.answer("macos")
        clean = [sys.executable, "-I", "-B", SCRIPT, "clean"]
        environment = {"STAND_IN": self.home, "RUNNER_TEMP": self.temporary}
        self.assertEqual(self.run_process(clean, **environment).returncode, 0, "nothing to remove is a success")
        os.mkdir(self.path("beside"))
        for root in ("", "beside", self.path("nowhere")):
            with self.subTest(root=root):
                result = self.run_process(clean, STAND_IN=self.home, RUNNER_TEMP=root)
                self.assert_refused(result, "RUNNER_TEMP does not name a directory")
        self.write("runner-temp/watchword-signing/signing.keychain-db", "")
        self.write("runner-temp/watchword-signing/AuthKey_X.p8", "")
        self.write("runner-temp/other", "")
        self.assertEqual(self.run_process(clean, **environment).returncode, 0)
        self.assertEqual(os.listdir(self.temporary), ["other"])
        self.assertEqual([call["arguments"][0] for call in self.calls("security")], ["delete-keychain"])
        os.symlink(self.home, self.material)
        result = self.run_process(clean, **environment)
        self.assertEqual((result.returncode, result.stdout.count("is a link, so it was not removed")), (1, 1))
        self.assertTrue(os.path.exists(os.path.join(self.home, "answers.json")))
        self.assertEqual(self.run_process(clean, STAND_IN=self.home).returncode, 1, "RUNNER_TEMP is not set")

    def test_a_directory_of_another_run_is_not_used(self):
        os.mkdir(self.material)
        self.answer("macos")
        result = self.run_process(self.command("macos", self.archive("macos")), STAND_IN=self.home,
                                  RUNNER_TEMP=self.temporary, **self.secrets("macos"))
        self.assert_refused(result, "exists already")

    def test_the_material_is_the_job_s_alone_while_it_is_there(self):
        """Mode 0700 for the directory and 0600 for each file that is a secret, seen from inside a tool. The
        certificate's file goes as soon as it is in the keychain."""
        with open(os.path.join(self.bin, "security"), encoding="utf-8") as handle:
            tool = handle.read()
        look = ('if arguments[0] in ("import", "cms"):\n'
                "    where = os.path.dirname(arguments[1] if arguments[0] == 'import' else arguments[-1])\n"
                "    import stat\n"
                "    modes = {name: oct(stat.S_IMODE(os.stat(os.path.join(where, name)).st_mode)) for name in "
                '["."] + [one for one in os.listdir(where) if one.endswith((".p8", ".p12"))]}\n'
                '    json.dump(modes, open(os.path.join(home, arguments[0] + ".json"), "w"))\n')
        self.install("security", tool.replace('if tool == "security":\n', look + 'if tool == "security":\n'))
        for platform in ("macos", "ios"):
            with self.subTest(platform=platform):
                self.assertEqual(self.distribute(platform).returncode, 0)
                secret = {".": "0o700", f"AuthKey_{KEY_ID}.p8": "0o600"}
                before, after = (json.loads(self.read("stand-in", f"{one}.json")) for one in ("import", "cms"))
                self.assertEqual(before, {**secret, "certificate.p12": "0o600"})
                self.assertEqual(after, secret)

    def test_the_version_build_and_team_are_held_to_their_form(self):
        request = [sys.executable, "-I", "-B", SCRIPT, "check-request"]
        good = {"version": "1.2.3", "build": "41.2", "team": TEAM}
        cases = [("version", value, False) for value in ("1.2", "1.2.3.4", "01.2.3", "1.2.3-beta", "v1.2.3", "1.2.x", "",
                                                         "1.2.3\n")]
        cases += [("build", value, False) for value in ("1.2.3.4", "a", "1..2", "01")]
        cases += [("team", value, False) for value in ("abcde12345", "ABCDE1234", "", "ABCDE12345\n")]
        cases += [("version", "0.0.1", True), ("build", "7", True), ("team", "DRYRUN0000", True)]
        for name, value, accepted in cases:
            with self.subTest(name=name, value=value):
                options = [f"--{key}={each}" for key, each in {**good, name: value}.items()]
                self.assertEqual(self.run_process(request + options).returncode, 0 if accepted else 1)


class NotaryTests(DistributeTestCase):
    def test_anything_but_accepted_fails_and_shows_the_notary_s_log(self):
        for status, code in (("Invalid", 0), ("Rejected", 1), ("In Progress", 0), ("Accepted", 1), (None, 0)):
            with self.subTest(status=status, code=code):
                result = self.distribute("macos", answers={"notary": status, "notary_exit": code})
                self.assert_refused(result, "Apple did not accept the app", "The binary is not signed.")
                self.assertEqual(self.calls("stapler"), [])

    def test_the_notary_s_log_shows_no_secret_and_gives_no_command(self):
        """The log quotes the app's own paths. A line of it that starts with `::`, or holds `##[`, would be a command to
        the runner."""
        log = f"{P12_PASSWORD}\n::add-mask::x\r  ::warning::x\npath ##[error]x\n{KEY_ID}\n"
        result = self.distribute("macos", answers={"notary": "Invalid", "notary_log": log})
        self.assert_refused(result, "| ::add-mask::x\n|   ::warning::x\n| path ## [error]x\n| ***\n")
        self.assertNotIn("##[", result.stdout)
        commands = [line for line in result.stdout.splitlines() if line.lstrip().startswith("::")]
        self.assertEqual(len(commands), 1, commands)
        # What the notary calls it is quoted in the error itself.
        result = self.distribute("macos", answers={"notary": "In\n::warning::x\r##[error]100%"})
        self.assert_refused(result, "notarisation: In%0A::warning::x%0D## [error]100%25\n")
        self.assertEqual([line for line in result.stdout.splitlines() if line.startswith("::warning")], [])

    def test_an_answer_that_cannot_be_read_fails(self):
        result = self.distribute("macos", answers={"fail": ["notarytool submit"]})
        self.assert_refused(result, "no answer that can be read", "| the notary is away")
        self.assertEqual(len(self.calls("notarytool")), 1, "asked for the log of a submission that has no number")
        for number in ("--help", SUBMISSION + "0", "2efe2717 52ef 43a5 96dc 0797e4ca1041"):
            with self.subTest(number=number):
                self.assert_refused(self.distribute("macos", answers={"notary": "Invalid", "submission": number}))
                self.assertEqual(len(self.calls("notarytool")), 1)

    def test_gatekeeper_must_call_it_notarised(self):
        for source in ("Developer ID", "Unnotarized Developer ID"):
            with self.subTest(source=source):
                self.assert_refused(self.distribute("macos", answers={"gatekeeper": source}), "Gatekeeper")


class UploadTests(DistributeTestCase):
    def test_a_key_of_another_kind_is_named(self):
        """An RSA key's signature has no two numbers in it, and one on a larger curve has numbers that do not fit."""
        module, one = script(), b"\x02\x01\x01"
        self.assertEqual(module.raw_signature(b"\x30\x07\x02\x02\x00\xff" + one),
                         b"\0" * 31 + b"\xff" + b"\0" * 31 + b"\1")
        for der in (b"\x31\x06" + one + one, b"\x30\x06\x03\x01\x01" + one, b"\x30\x06" + one + b"\x03\x01\x01",
                    b"\x30\x07" + one + one + b"\0", b"\x30\x26\x02\x21\x01" + b"\0" * 32 + one):
            with self.subTest(der=der), self.assertRaisesRegex(module.Failure, "P-256"):
                module.raw_signature(der)
        for kind in (["RSA"], ["EC", "-pkeyopt", "ec_paramgen_curve:P-384"]):
            with self.subTest(kind=kind):
                key = subprocess.check_output(["openssl", "genpkey", "-algorithm", *kind], stderr=subprocess.DEVNULL)
                result = self.distribute("ios", secrets=self.secrets("ios", ASC_KEY_P8=key.decode()))
                self.assert_refused(result, "is ASC_KEY_P8 a P-256 key?")

    def test_an_answer_of_app_store_connect_that_says_something_else_is_refused(self):
        for data in ("not JSON", "{}", '{"data": [{"id": 1}]}'):
            with self.subTest(data=data):
                self.assert_refused(self.distribute("ios", answers={"instead": data}), "/v1/apps cannot be read")
        self.assert_refused(self.distribute("ios", answers={"states": ["VALID"], "twice": True}), "lists 2 builds")
        result = self.distribute("ios", answers={"states": ["VALID"], "listed": "7"})
        self.assertEqual((result.returncode, len(self.calls("altool"))), (1, 1), "another build was taken for this one")
        self.assertIn("App Store Connect does not list the build", result.stdout)

    # What altool 27.0.5 (Xcode 27) printed on a Mac runner, without the other commands that say nothing of an upload's.
    HELP = """usage: altool

# App Upload and Validation
altool --upload-package <file>
          Authentication [Options]
altool --upload-app -f <file>
          Authentication [Options]

--------------
AUTHENTICATION
--------------
Most commands require authorization using one of two methods:
1) Username with password
2) API Key with Issuer ID

    -u, --username <username>     Username for App Store Connect authentication
    -p, --password <password>     Password (if omitted from command line, will be read from stdin)

                                  Alternative password specification methods:
                                  • '-p @keychain:<name>' - Use password from keychain item
                                  • '-p @env:<variable>' - Use password from environment variable
    --provider-public-id <id>     Required when user has multiple providers (use --list-providers
                                  to find your provider ID)
    --auth-string <string>        Private key from JWT p8 file (content between BEGIN/END)
    --p8-file-path <filepath>     Direct path to JWT p8 authentication file


    --api-key <string>            API Key for JWT authentication (alternative to username/password)
                                  Private key file 'AuthKey_<api_key>.p8' will be searched for in:
                                  • ./private_keys
                                  • ~/private_keys
                                  • ~/.private_keys
                                  • ~/.appstoreconnect/private_keys
                                  • $API_PRIVATE_KEYS_DIR (environment variable)
    --api-issuer <id>             Issuer ID (required with --api-key)
    --api-key-subject <string>    Set to 'user' when using non-ApiKey_ prefixed auth files

---------------
COMMAND DETAILS
---------------
--upload-package <filepath>
    Uploads the specified app archive to the App Store

    --wait                        Wait for processing completion before returning status

--upload-app -f <filepath>
    Uploads the specified app to the App Store

--app-store-text <folderpath> {--upload | --download}
    Manage App Store text content (description, keywords, etc.)

    --apple-id <id>               App's Apple ID
    --bundle-short-version-string <str>  App version
    -t, --platform <platform>     Platform {macos | ios | appletvos | visionos}

--build-status
    Check delivery and App Store Connect processing status

    --delivery-id <id>            Delivery ID (from successful upload)
    OR
    --apple-id <id>               App ID
    --bundle-version <string>     CFBundleVersion
    --bundle-short-version-string <string> CFBundleShortVersionString
    --platform <platform>         Platform {macos | ios | appletvos | visionos}

    --wait                        Wait for processing completion before returning status

--------------
COMMON OPTIONS
--------------
--show-progress                   Show progress during operation
::warning::x
--verbose                         Enable detailed logging
--help                            Display this help information
--------
EXAMPLES
--------
# Upload an ipa
altool --upload-package ~/MyApp.ipa --api-key ABC123DEF456 --api-issuer 57246542-96fe-1a63-e053-0824d011072a
"""

    def test_altool_must_know_the_options_it_will_be_given(self):
        self.answer("ios", altool_help=self.HELP)
        command = [sys.executable, "-I", "-B", SCRIPT, "check-altool"]
        result = self.run_process(command, STAND_IN=self.home)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.commands(), "altool --help")
        self.assertIn("| --upload-package <filepath>", result.stdout)
        self.assertNotIn("\n::", result.stdout)
        self.assertEqual(self.distribute("ios").returncode, 0)
        used = [word for word in self.calls("altool")[0]["arguments"] if word.startswith("--")]
        self.assertEqual(used, ["--upload-package", "--api-key", "--api-issuer"])
        line = {option: re.search(rf"^ *{option} <.*\n", self.HELP, re.M).group() for option in used}
        elsewhere = "--upload-app", "--app-store-text", "--build-status", "--show-progress"
        for option in used:
            # Gone, or called something else, or an option of another command, or only mentioned.
            texts = [self.HELP.replace(line[option], ""),
                     *(self.HELP.replace(line[option], line[option].replace(option, other))
                       for other in (option + "-x", option + "s", "-" + option, "see " + option))]
            texts += [texts[0].replace(f"\n{other}", f"\n{other}\n    {option} <string>  x\n") for other in elsewhere]
            for text in (*texts, ""):
                with self.subTest(option=option, text=text):
                    self.assertNotEqual(text, self.HELP)
                    self.answer("ios", altool_help=text)
                    result = self.run_process(command, STAND_IN=self.home)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertRegex(result.stdout, rf"(?m)^::error::altool's help does not list .*{option}[ ,]")
        # One that only an upload has is found where the upload's are.
        self.answer("ios", altool_help=self.HELP.replace(line["--api-key"], "").replace(
            "    --wait  ", line["--api-key"] + "    --wait  ", 1))
        self.assertEqual(self.run_process(command, STAND_IN=self.home).returncode, 0)

    def test_the_ios_app_is_signed_uploaded_and_seen_to_arrive(self):
        result = self.distribute("ios", answers={"states": [None, None, "PROCESSING", "VALID"]})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("it is in TestFlight", result.stdout)
        extension, app = self.signings()
        self.assertTrue(extension[-1].endswith("Watchword.app/PlugIns/AutoFillExtension-iOS.appex"))
        self.assertNotIn("runtime", app)
        upload, = self.calls("altool")
        self.assertEqual(os.path.basename(upload["keys"]), "watchword-signing")
        uploaded = json.loads(self.read("stand-in", "uploaded"))
        for name in ("Watchword", "embedded.mobileprovision", "_CodeSignature/signature.json",
                     "PlugIns/AutoFillExtension-iOS.appex/embedded.mobileprovision"):
            self.assertIn("Payload/Watchword.app/" + name, uploaded)

    def test_the_requests_are_signed_as_apple_asks(self):
        # Named, because which digest openssl takes when it is told none is its own to change.
        self.install("openssl", '#!/bin/sh\necho "$1 $2" >> "$STAND_IN/openssl.txt"\n'
                                f'exec {shlex.quote(shutil.which("openssl"))} "$@"\n')
        before = int(time.time())
        self.assertEqual(self.distribute("ios").returncode, 0)
        self.assertEqual(self.read("stand-in", "openssl.txt"), "dgst -sha256\n" * 3)
        requests = self.calls("curl")
        self.assertEqual(len(requests), 3)
        public = subprocess.run(["openssl", "pkey", "-pubout"], input=self.key, capture_output=True, text=True, check=True)
        self.write("public.pem", public.stdout)
        for request in requests:
            address = request["arguments"][-1]
            self.assertTrue(address.startswith("https://api.appstoreconnect.apple.com/v1/"), address)
            self.assertNotIn("--location", request["arguments"])
            token = re.fullmatch(r'header = "Authorization: Bearer ([\w-]+\.[\w-]+\.[\w-]+)"\n', request["stdin"]).group(1)
            header, body, signature = (base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
                                       for part in token.split("."))
            self.assertEqual(json.loads(header), {"alg": "ES256", "kid": KEY_ID, "typ": "JWT"})
            claimed = json.loads(body)
            self.assertEqual((claimed["iss"], claimed["aud"]), (ISSUER, "appstoreconnect-v1"))
            self.assertGreaterEqual(claimed["iat"], before)
            self.assertLessEqual(claimed["exp"] - claimed["iat"], 20 * 60)
            self.assertEqual(len(signature), 64)
            numbers = b""
            for half in (signature[:32], signature[32:]):
                half = half.lstrip(b"\x00") or b"\x00"
                half = b"\x00" + half if half[0] & 0x80 else half
                numbers += b"\x02" + bytes([len(half)]) + half
            self.write("signature.der", b"\x30" + bytes([len(numbers)]) + numbers)
            done = subprocess.run(["openssl", "dgst", "-sha256", "-verify", self.path("public.pem"), "-signature",
                                   self.path("signature.der")], input=token.rpartition(".")[0].encode(),
                                  capture_output=True)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_altool_s_word_is_not_enough(self):
        """It has been seen to exit 0 after an upload that failed: an ERROR it prints is a failure, and so is a build
        that never appears."""
        error = "*** Error: x\n2027-01-01 ERROR: [altool] Asset validation failed (-19209)"
        for changes in ({"altool": error}, {"altool": "all is well", "altool_exit": 1}):
            with self.subTest(changes=changes):
                result = self.distribute("ios", answers=changes)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("::error::altool did not upload the app", result.stdout)
        result = self.distribute("ios", answers={"states": [None]})
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("| UPLOAD SUCCEEDED", result.stdout, "what altool said, where the owner reads it")
        self.assertIn("::error::App Store Connect does not list the build", result.stdout)
        self.assertEqual(len(self.calls("curl")), 6, "one look for the app, one for the build, and four attempts")

    def test_a_build_that_is_not_valid_is_no_success(self):
        for state, expected in (("INVALID", "marks it INVALID"), ("FAILED", "marks it FAILED"),
                                ("PROCESSING", "is still processing the build"), ("SOMETHING", "is still processing")):
            with self.subTest(state=state):
                result = self.distribute("ios", answers={"states": [None, state]})
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(expected, result.stdout)

    def test_a_request_that_fails_while_waiting_is_asked_again(self):
        result = self.distribute("ios", answers={"states": [None, "error", "VALID"]})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Before the upload it is not: without an answer the build might be uploaded twice.
        result = self.distribute("ios", answers={"states": ["error", None, "VALID"]})
        self.assert_refused(result, "/v1/builds", 'header = "Authorization: Bearer ***"')

    def test_it_pauses_between_two_questions_and_not_before_the_first(self):
        """Seen without waiting: a pause of less than nothing is an error, wherever one is made."""
        for states, code in (([None, "VALID"], 0), ([None, None, "VALID"], 1)):
            with self.subTest(states=states):
                self.answer("ios", states=states)
                command = self.command("ios", self.archive("ios"))
                command[command.index("--pause") + 1] = "-1"
                result = self.run_process(command, STAND_IN=self.home, RUNNER_TEMP=self.temporary,
                                          **self.secrets("ios"))
                self.assertEqual((result.returncode, "ValueError" in result.stderr), (code, code == 1), result.stderr)

    def test_a_build_that_has_arrived_is_not_uploaded_again(self):
        for states in (["VALID"], ["PROCESSING", "VALID"]):
            with self.subTest(states=states):
                result = self.distribute("ios", answers={"states": states})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((self.calls("altool"), self.signings()), ([], []))

    def test_the_app_must_be_in_app_store_connect(self):
        for bundles in ([], ["com.example.Other"], [BUNDLE, BUNDLE]):
            with self.subTest(bundles=bundles):
                self.assert_refused(self.distribute("ios", answers={"bundles": bundles}), "not one: create the app")
        self.assert_refused(self.distribute("ios", answers={"app": "--help"}), "lists 1 apps")


if __name__ == "__main__":
    unittest.main()
