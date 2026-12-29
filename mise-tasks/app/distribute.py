"""Signs a built Watchword app and hands it to Apple: the Mac app for a GitHub release, the iOS app for TestFlight.

    distribute.py check-request --version V --build B --team T
    distribute.py check-app ios|macos --app Watchword.app --version V --build B --team T
    distribute.py check-altool
    distribute.py macos --archive Z --sha256 D --output FILE --version V --build B --team T
    distribute.py ios   --archive Z --sha256 D --version V --build B --team T
    distribute.py clean

The rule it is part of is docs/07-supply-chain.md §4.1; why it signs this way is ADR 0013. release.yml runs `macos`,
`ios` and `clean` in jobs that build nothing. `app:archive` runs the three checks, which need no secret, so a dry run
meets every refusal that does not depend on a certificate.

The secrets come in the environment (`SECRETS`) and are taken out of it before any program is started. Their files are
made with mode 0600 in one directory, `watchword-signing` under $RUNNER_TEMP, mode 0700, once the app has passed its
checks. The directory is removed when this ends, however it ends, and again by `clean`. Whatever a tool prints is
searched for the secrets first, and no line of it can be read as a workflow command (`quote`). `security` takes the
certificate's and the keychain's passwords as arguments only, so a process of the same machine could read them there:
that is one reason the job runs nothing else.

Not a mise task: nobody runs it by hand, and the jobs that do start no tool but Xcode's, python3, openssl and curl.
Standard library only, Python 3.9 (Xcode's python3)."""

import argparse
import base64
import binascii
import datetime
import hashlib
import json
import os
import plistlib
import re
import secrets as randomness
import shutil
import signal
import stat
import subprocess
import sys
import time
import urllib.parse
import zipfile

BUNDLE = "com.benchside.Watchword"
AUTOFILL = "com.apple.developer.authentication-services.autofill-credential-provider"
SANDBOX = "com.apple.security.app-sandbox"
FILES = "com.apple.security.files.user-selected.read-write"
NETWORK = "com.apple.security.network.client"
GROUPS = "com.apple.security.application-groups"
KEYCHAIN = "keychain-access-groups"
TEAM = "com.apple.developer.team-identifier"

# The key itself, its ID and its issuer. The last two are no secrets but variables of the environment, which GitHub
# prints with the step; what the tools print is cleaned of all three.
API_SECRETS = ("ASC_KEY_P8", "ASC_KEY_ID", "ASC_ISSUER_ID")
SECRETS = {
    "macos": ("DEVELOPER_ID_P12", "DEVELOPER_ID_P12_PASSWORD", "MAC_APP_PROFILE", "MAC_AUTOFILL_PROFILE") + API_SECRETS,
    "ios": ("DISTRIBUTION_P12", "DISTRIBUTION_P12_PASSWORD", "IOS_APP_PROFILE", "IOS_AUTOFILL_PROFILE") + API_SECRETS,
}
CERTIFICATE = {"macos": "Developer ID Application", "ios": "Apple Distribution"}
PLATFORM = {"macos": "MacOSX", "ios": "iPhoneOS"}
MACH_O = {bytes.fromhex(magic) for magic in (
    "feedface", "feedfacf", "cefaedfe", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca")}
API = "https://api.appstoreconnect.apple.com"
# Far more than the app has or could need: what a zip may make this write before anything in it is looked at.
MOST_ENTRIES, MOST_BYTES = 20_000, 2 << 30


class Failure(Exception):
    """A reason to stop, in words for the job's log."""


def quote(text):
    """Prints what a tool said. The runner takes a line that starts with `::`, and one with `##[` anywhere, for a
    command (https://github.com/actions/runner, ActionCommand.cs), and what a tool says can quote the app. So no
    line starts with what it said, and that bracket is broken."""
    for line in text.splitlines():
        print("| " + line.replace("##[", "## ["))


# What is expected of the app


class Target:
    """One of the app's two bundles: where it is in the app, what identifies it, and what it is entitled to."""

    def __init__(self, platform, team, extension):
        self.identifier = BUNDLE + (".AutoFill" if extension else "")
        contents = "Contents" if platform == "macos" else ""
        name, where = "Watchword", ""
        if extension:
            name = "AutoFillExtension-" + ("macOS" if platform == "macos" else "iOS")
            where = os.path.join(contents, "PlugIns", name + ".appex")
        self.path = where
        self.info = os.path.join(where, contents, "Info.plist")
        self.executable = os.path.join(where, contents, "MacOS" if platform == "macos" else "", name)
        profile = "embedded.provisionprofile" if platform == "macos" else "embedded.mobileprovision"
        self.embedded_profile = os.path.join(where, contents, profile)
        which = "_AUTOFILL" if extension else "_APP"
        self.profile_secret = {"macos": "MAC", "ios": "IOS"}[platform] + which + "_PROFILE"
        self.label = "the AutoFill extension" if extension else "the app"
        self.entitlements = entitlements(platform, team, extension)


def entitlements(platform, team, extension):
    """Everything the signature claims, and nothing else may be in it. The first part is what Apps/project.yml gives the
    target (a script test holds the two equal); the rest is what Xcode adds from the profile when it signs for
    distribution."""
    group = f"{team}.{BUNDLE}" if platform == "macos" else f"group.{BUNDLE}"
    claims = {GROUPS: [group], KEYCHAIN: [f"{team}.{BUNDLE}.shared"], AUTOFILL: True}
    if platform == "macos":
        claims[SANDBOX] = True
        if not extension:
            claims[FILES] = True
            claims[NETWORK] = True  # the breach checks (docs/07-supply-chain.md §2.3)
    identifier = f"{team}.{BUNDLE}" + (".AutoFill" if extension else "")
    claims[TEAM] = team
    if platform == "macos":
        claims["com.apple.application-identifier"] = identifier
    else:
        claims["application-identifier"] = identifier
        claims["beta-reports-active"] = True  # without it TestFlight does not take the build
        claims["get-task-allow"] = False
    return claims


def targets(platform, team):
    """The extension first: a bundle's signature covers what is inside it, so signing goes from the inside out."""
    return [Target(platform, team, True), Target(platform, team, False)]


def check_request(options):
    for name, value, pattern in (
        ("version", options.version, r"(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}"),
        ("build number", options.build, r"(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,2}"),
        ("team ID (the variable APPLE_TEAM_ID)", options.team, r"[A-Z0-9]{10}"),
    ):
        if not re.fullmatch(pattern, value):
            raise Failure(f"the {name} is `{value[:40]}`, which is not in the form of one")


def read_plist(path, what):
    try:
        with open(path, "rb") as handle:
            found = plistlib.load(handle)
    except Exception as error:  # plistlib raises several unrelated kinds
        raise Failure(f"{what} cannot be read: {type(error).__name__}")
    if not isinstance(found, dict):
        raise Failure(f"{what} is not a dictionary")
    return found


def check_app(platform, app, options):
    """The app is the one asked for: its two bundles with this version and build, its icon, and two executables."""
    if os.path.islink(app) or not os.path.isdir(app):
        raise Failure(f"{app!r} is not a directory")
    both = targets(platform, options.team)
    code = []
    for directory, directories, files in os.walk(app):
        for name in directories + files:
            path = os.path.join(directory, name)
            kind = os.lstat(path).st_mode
            if not (stat.S_ISDIR(kind) or stat.S_ISREG(kind)):
                raise Failure(f"{os.path.relpath(path, app)!r} in the app is a link or a special file")
            if stat.S_ISREG(kind):
                with open(path, "rb") as handle:
                    if handle.read(4) in MACH_O:
                        code.append(os.path.relpath(path, app))
    expected = sorted(target.executable for target in both)
    if sorted(code) != expected:
        raise Failure(
            f"the app's executable code is {sorted(code)}, not {expected}: each piece of code needs a signature and "
            "entitlements of its own, and only these two have them (mise-tasks/app/distribute.py)")
    for target in both:
        info = read_plist(os.path.join(app, target.info), f"the Info.plist of {target.label}")
        wanted = {
            "CFBundleIdentifier": target.identifier,
            "CFBundleShortVersionString": options.version,
            "CFBundleVersion": options.build,
            "CFBundleExecutable": os.path.basename(target.executable),
            "CFBundleSupportedPlatforms": [PLATFORM[platform]],
        }
        # Where each looks for the vault, which must be where it is entitled to.
        wanted["WatchwordAppGroup"] = target.entitlements[GROUPS][0]
        wanted["WatchwordKeychainGroup"] = target.entitlements[KEYCHAIN][0]
        if not target.path:
            # Without it the build waits in TestFlight for the answer (docs/08-repository-hardening.md §10). The Mac app
            # never goes there: it is held to the same, so that the two say one thing.
            wanted["ITSAppUsesNonExemptEncryption"] = False
        for key, value in wanted.items():
            if type(info.get(key)) is not type(value) or info[key] != value:  # 0 == False, and is no Boolean
                raise Failure(f"{key} of {target.label} is {info.get(key)!r}, not {value!r}")
        if not target.path:
            check_icon(platform, app, info)
    print(f"The app is Watchword {options.version} ({options.build}) for {platform}: two executables, no other code")


def check_icon(platform, app, info):
    """App Store Connect refuses an iOS build with no icon, and a Mac app without one shows a blank page in the Dock."""
    icon = info if platform == "macos" else (info.get("CFBundleIcons") or {}).get("CFBundlePrimaryIcon") or {}
    catalogue = os.path.join(app, "Contents/Resources" if platform == "macos" else "", "Assets.car")
    if icon.get("CFBundleIconName") != "AppIcon" or not os.path.isfile(catalogue):
        raise Failure("the app has no icon: Apps/Shared/Assets.xcassets was not compiled into it as AppIcon")


# Secrets and the tools that need them


class Workshop:
    """The directory the signing happens in, the secrets, and the programs run with them."""

    def __init__(self):
        root = os.environ.get("RUNNER_TEMP", "")
        if not os.path.isabs(root) or not os.path.isdir(root):
            raise Failure("RUNNER_TEMP does not name a directory: this runs in a workflow's job")
        self.directory = os.path.join(root, "watchword-signing")
        self.keychain = self.path("signing.keychain-db")
        self.hidden = []

    def path(self, name):
        return os.path.join(self.directory, name)

    def take_secrets(self, platform):
        """The secrets this platform needs, taken out of the environment with every other platform's."""
        found = {name: os.environ.pop(name, "") for name in set().union(*SECRETS.values())}
        wanted = {name: found[name] for name in SECRETS[platform]}
        for value in found.values():
            self.hidden += [value] + value.split("\n")
        missing = [name for name, value in wanted.items() if not value.strip()]
        if missing:
            raise Failure("these secrets or variables of the environment `release` are missing or empty: "
                          + ", ".join(missing))
        return wanted

    def open(self):
        os.mkdir(self.directory, 0o700)

    def write_secret(self, name, data):
        path = self.path(name)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(data)
        return path

    def clean(self):
        """Removes the keychain and the directory. Nothing left over is a success."""
        if os.path.islink(self.directory):
            raise Failure(f"{self.directory} is a link, so it was not removed")
        if not os.path.isdir(self.directory):
            return
        if os.path.exists(self.keychain):
            # Also takes it out of the search list. Its file goes with the directory whether or not this works.
            subprocess.run(["security", "delete-keychain", self.keychain], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        shutil.rmtree(self.directory)

    def shown(self, text):
        """The text with every secret's value, and every line of one, replaced."""
        for value in sorted({value.strip() for value in self.hidden}, key=len, reverse=True):
            if len(value) >= 4:
                text = text.replace(value, "***")
        return text

    def show(self, text):
        """Prints what a tool said, without the secrets."""
        quote(self.shown(text))

    def try_run(self, command, stdin=None, environment=None, cwd=None):
        """Runs a program; (exit status, standard output as bytes, standard error as text). Prints nothing."""
        done = subprocess.run(command, input=stdin, capture_output=True, cwd=cwd,
                              env={**os.environ, **(environment or {})})
        return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace")

    def run(self, command, what, **more):
        """Runs a program that must succeed. `what` says what it was for; the command itself is never printed."""
        status, out, errors = self.try_run(command, **more)
        if status != 0:
            self.show(out.decode("utf-8", "replace") + errors)
            raise Failure(f"{what}: {command[0]} exited {status}")
        return out, errors


def decoded(name, value):
    """What the secret's base64 says. take_secrets has refused an empty one."""
    try:
        return base64.b64decode("".join(value.split()), validate=True)
    except (binascii.Error, ValueError):
        raise Failure(f"the secret {name} is not base64 (docs/08-repository-hardening.md §10 says how to make it)")


def import_certificate(shop, platform, secret, team):
    """A keychain of its own holding the one certificate; returns the name `security` prints for it, which is how
    codesign is told which to use, and its bytes. The steps are GitHub's:
    https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications"""
    name = {"macos": "DEVELOPER_ID_P12", "ios": "DISTRIBUTION_P12"}[platform]
    file = shop.write_secret("certificate.p12", decoded(name, secret[name]))
    password = randomness.token_hex(32)
    shop.hidden.append(password)
    keychain = shop.keychain
    shop.run(["security", "create-keychain", "-p", password, keychain], "making a keychain")
    shop.run(["security", "set-keychain-settings", "-lut", "7200", keychain], "setting up the keychain")
    shop.run(["security", "unlock-keychain", "-p", password, keychain], "unlocking the keychain")
    shop.run(["security", "import", file, "-k", keychain, "-P", secret[name + "_PASSWORD"], "-f", "pkcs12",
              "-T", "/usr/bin/codesign"], f"importing {name} (is {name}_PASSWORD its password?)")
    os.remove(file)
    shop.run(["security", "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:", "-s", "-k", password,
              keychain], "letting codesign use the key")
    out, _ = shop.run(["security", "list-keychains", "-d", "user"], "reading the keychain search list")
    others = re.findall(r'"([^"]+)"', out.decode("utf-8", "replace"))
    shop.run(["security", "list-keychains", "-d", "user", "-s", keychain] + others, "adding the keychain to the list")
    out, _ = shop.run(["security", "find-identity", "-v", "-p", "codesigning", keychain], "reading the certificate")
    found = re.findall(r'^\s*\d+\) ([0-9A-F]{40}) "(.*)"\s*$', out.decode("utf-8", "replace"), re.M)
    kind = CERTIFICATE[platform]
    if len(found) != 1 or not re.fullmatch(re.escape(kind) + r": .* \(" + team + r"\)", found[0][1]):
        raise Failure(
            f"{name} must hold one valid certificate, a `{kind}` of team {team}. Valid ones found: "
            f"{[title.split(':')[0] for _, title in found] or 'none (expired, or exported without its private key?)'}")
    digest, title = found[0]
    out, _ = shop.run(["security", "find-certificate", "-a", "-c", title, "-p", keychain], "reading the certificate")
    copies = re.findall(r"^-----BEGIN CERTIFICATE-----$(.*?)^-----END CERTIFICATE-----$", out.decode("ascii", "replace"),
                        re.M | re.S)
    if len(copies) != 1:
        raise Failure(f"{name} must hold one certificate of that name, not {len(copies)}: export the valid one alone")
    return digest, decoded(name, copies[0])


def allows(granted, wanted):
    """Whether a profile's value for an entitlement covers the one claimed. A profile may end a name in `*`."""
    if isinstance(wanted, list):
        return isinstance(granted, list) and all(any(allows(one, value) for one in granted) for value in wanted)
    if isinstance(wanted, str) and isinstance(granted, str):
        return granted == wanted or (granted.endswith("*") and wanted.startswith(granted[:-1]))
    return type(granted) is type(wanted) and granted == wanted


def install_profile(shop, platform, target, secret, team, certificate):
    """Checks that a profile is for this bundle, this certificate and this way of shipping, and returns its file."""
    name = target.profile_secret
    data = decoded(name, secret[name])
    file = shop.write_secret(name, data)
    out, _ = shop.run(["security", "cms", "-D", "-i", file], f"reading {name}")
    try:
        profile = plistlib.loads(out)
        granted = profile["Entitlements"]
        expires = profile["ExpirationDate"]
        certificates = list(profile["DeveloperCertificates"])
    except Exception as error:
        raise Failure(f"{name} is not a provisioning profile this can read: {type(error).__name__}")
    key = "com.apple.application-identifier" if platform == "macos" else "application-identifier"
    # Neither key: App Store. All devices: Developer ID. A list of devices: development or ad hoc.
    everywhere = profile.get("ProvisionsAllDevices") is True
    problems = []
    if profile.get("TeamIdentifier") != [team]:
        problems.append(f"it is not team {team}'s")
    if granted.get(key) != target.entitlements[key]:
        problems.append(f"it is for {granted.get(key)}, not {target.entitlements[key]}")
    if ("OSX" if platform == "macos" else "iOS") not in profile.get("Platform", []):
        problems.append(f"it is for {profile.get('Platform')}")
    if "ProvisionedDevices" in profile or everywhere != (platform == "macos"):
        problems.append("it is not " + ("a Developer ID" if platform == "macos" else "an App Store") + " profile")
    if expires <= datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None):
        problems.append(f"it expired on {expires:%Y-%m-%d}")
    if certificate not in certificates:
        problems.append("it does not name the certificate being signed with")
    # The sandbox's own entitlements need no profile, and nor does a Mac app group that begins with the team ID.
    free = {SANDBOX, FILES, NETWORK} | ({GROUPS} if platform == "macos" else set())
    for claim, value in target.entitlements.items():
        needless = claim in free or (value is False and claim not in granted)
        if not needless and not allows(granted.get(claim), value):
            problems.append(f"it does not allow {claim}")
    if problems:
        raise Failure(f"the profile {name} cannot be used for {target.label}: " + "; ".join(problems))
    return file


def sign(shop, platform, app, secret, options):
    digest, certificate = import_certificate(shop, platform, secret, options.team)
    both = targets(platform, options.team)
    profiles = [install_profile(shop, platform, target, secret, options.team, certificate) for target in both]
    for target, profile in zip(both, profiles):
        # Every copy of the app holds its profile, so this is no secret, though it is stored beside the secrets.
        shutil.copyfile(profile, os.path.join(app, target.embedded_profile))
        claims = shop.path("claims.plist")
        with open(claims, "wb") as handle:
            plistlib.dump(target.entitlements, handle)
        runtime = ["--options", "runtime", "--timestamp"] if platform == "macos" else []
        shop.run(["codesign", "--force", "--sign", digest, "--keychain", shop.keychain, *runtime,
                  "--entitlements", claims, os.path.join(app, target.path)], f"signing {target.label}")
    check_signature(shop, platform, app, options)


def check_signature(shop, platform, app, options):
    """Reads the signature back: whole, by this team, and claiming exactly the table above."""
    shop.run(["codesign", "--verify", "--deep", "--strict", "--verbose=2", app], "verifying the signature")
    for target in targets(platform, options.team):
        bundle = os.path.join(app, target.path)
        out, _ = shop.run(["codesign", "--display", "--entitlements", "-", "--xml", bundle], "reading the entitlements")
        try:
            claimed = plistlib.loads(out)
        except Exception:
            raise Failure(f"the entitlements of {target.label} cannot be read back")
        if claimed != target.entitlements:
            different = sorted(key for key in set(claimed) | set(target.entitlements)
                               if key not in claimed or key not in target.entitlements
                               or claimed[key] != target.entitlements[key])
            raise Failure(f"the signature of {target.label} does not claim what it should: {', '.join(different)}")
        _, details = shop.run(["codesign", "--display", "--verbose=4", bundle], "reading the signature")
        lines = details.splitlines()
        wanted = [f"Identifier={target.identifier}", f"TeamIdentifier={options.team}"]
        authorities = [line for line in lines if line.startswith("Authority=")]
        if [line for line in wanted if line not in lines] or not authorities \
                or not authorities[0].startswith(f"Authority={CERTIFICATE[platform]}: "):
            raise Failure(f"the signature of {target.label} is not {CERTIFICATE[platform]}'s, by team {options.team}")
        hardened = re.search(r"^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*\bruntime\b", details, re.M)
        if platform == "macos" and not (hardened and re.search(r"^Timestamp=", details, re.M)):
            raise Failure(f"the signature of {target.label} lacks the hardened runtime or a secure timestamp")
    print("Signed, and read back: the team, both identifiers and exactly the expected entitlements")


def unpack(shop, archive, expected):
    """The unsigned app out of the build job's zip, once its bytes are shown to be that job's."""
    digest = hashlib.sha256()
    with open(archive, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise Failure(f"{os.path.basename(archive)} is not the file the build job made: its SHA-256 is "
                      f"{digest.hexdigest()}, not {expected or 'given'}")
    where = shop.path("app")
    try:
        with zipfile.ZipFile(archive) as packed:
            entries = checked_entries(packed.infolist())
            for entry, mode in entries:
                target = os.path.join(where, *entry.filename.split("/"))
                if entry.is_dir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with packed.open(entry) as source, open(target, "xb") as handle:
                    shutil.copyfileobj(source, handle)
                os.chmod(target, mode)
    except Failure:
        raise
    except Exception as error:  # zipfile raises several unrelated kinds
        raise Failure(f"{os.path.basename(archive)} cannot be unpacked: {type(error).__name__}")
    return os.path.join(where, "Watchword.app")


def checked_entries(entries):
    """Every entry of the zip with the mode its file gets, once all of them are plain files and directories inside
    Watchword.app. The same reader checks and unpacks, so there is no second reading of the zip to disagree with this
    one. An app with a framework would need links; this one has none (check_app)."""
    if len(entries) > MOST_ENTRIES or sum(entry.file_size for entry in entries) > MOST_BYTES:
        raise Failure("the zip holds more than an app of ours could")
    listed, spelled, found = set(), {}, []
    for entry in entries:
        name, mode = entry.filename, entry.external_attr >> 16
        parts = (name[:-1] if entry.is_dir() else name).split("/")
        if parts[0] != "Watchword.app" or any(part in ("", ".", "..") for part in parts):
            raise Failure(f"the zip holds {name!r}, which is not inside Watchword.app alone")
        if not re.fullmatch(r"[ -\[\]-~]+", name):
            raise Failure(f"the zip holds {name!r}, a name with more than plain ASCII in it")
        if stat.S_IFMT(mode) not in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG) or mode & 0o7000:
            raise Failure(f"the zip holds {name!r}, which is a link or a special file")
        paths = ["/".join(parts[:count]) for count in range(1, len(parts) + 1)]
        # A Mac's disk does not tell capitals apart.
        if paths[-1] in listed or any(spelled.setdefault(path.lower(), path) != path for path in paths):
            raise Failure(f"the zip holds {name!r} twice, or two names that differ in capitals alone")
        listed.add(paths[-1])
        found.append((entry, 0o755 if mode & 0o111 else 0o644))
    return found


def api_key(shop, secret):
    """The App Store Connect key's file, its ID and its issuer, for notarytool, altool and the API."""
    identifier, issuer = secret["ASC_KEY_ID"].strip(), secret["ASC_ISSUER_ID"].strip()
    if not re.fullmatch(r"[A-Z0-9]{6,20}", identifier):
        raise Failure("the variable ASC_KEY_ID is not in the form of a key ID")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", issuer):
        raise Failure("the variable ASC_ISSUER_ID is not in the form of an issuer ID")
    if "-----BEGIN PRIVATE KEY-----" not in secret["ASC_KEY_P8"]:
        raise Failure("the secret ASC_KEY_P8 is not the text of a .p8 file")
    # altool looks for this name in $API_PRIVATE_KEYS_DIR.
    file = shop.write_secret(f"AuthKey_{identifier}.p8", (secret["ASC_KEY_P8"].strip() + "\n").encode())
    return file, identifier, issuer


# The Mac app: notarised, stapled and zipped


def notarise(shop, app, key):
    """https://developer.apple.com/documentation/security/customizing-the-notarization-workflow"""
    file, identifier, issuer = key
    credentials = ["--key", file, "--key-id", identifier, "--issuer", issuer]
    submission = shop.path("submission.zip")
    shop.run(["ditto", "-c", "-k", "--keepParent", app, submission], "zipping the app for the notary")
    status, out, errors = shop.try_run(["xcrun", "notarytool", "submit", submission, *credentials, "--wait",
                                        "--timeout", "60m", "--output-format", "json"])
    try:
        answer = json.loads(out)
        said, number = answer.get("status"), str(answer.get("id", ""))
    except (ValueError, AttributeError):
        said, number = None, ""
    print(f"The notary's answer: {shop.shown(repr(said))} (submission {shop.shown(repr(number))})")
    if status != 0 or said != "Accepted":
        shop.show(errors)
        if re.fullmatch(r"[0-9a-fA-F-]{36}", number):
            _, log, errors = shop.try_run(["xcrun", "notarytool", "log", number, *credentials])
            shop.show(log.decode("utf-8", "replace") + errors)
        raise Failure(f"Apple did not accept the app for notarisation: {said or 'no answer that can be read'}")
    shop.run(["xcrun", "stapler", "staple", app], "stapling the ticket")
    shop.run(["xcrun", "stapler", "validate", app], "checking the stapled ticket")
    out, errors = shop.run(["spctl", "--assess", "--type", "execute", "--verbose=4", app], "asking Gatekeeper")
    if "source=Notarized Developer ID" not in out.decode("utf-8", "replace") + errors:
        raise Failure("Gatekeeper accepts the app, but not as a notarised Developer ID app")


def distribute_macos(shop, options):
    secret = shop.take_secrets("macos")
    shop.open()
    app = unpack(shop, options.archive, options.sha256)
    check_app("macos", app, options)
    key = api_key(shop, secret)
    sign(shop, "macos", app, secret, options)
    notarise(shop, app, key)
    check_signature(shop, "macos", app, options)
    if os.path.exists(options.output):
        raise Failure(f"{options.output} exists already")
    shop.run(["ditto", "-c", "-k", "--keepParent", app, options.output], "zipping the app")
    with open(options.output, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    print(f"{os.path.basename(options.output)}: SHA-256 {digest}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
        handle.write(f"sha256={digest}\n")


# The iOS app: uploaded, and seen to arrive


class Connect:
    """The App Store Connect API, read only: which app this is and whether a build of it has arrived."""

    def __init__(self, shop, key):
        self.shop = shop
        self.file, self.identifier, self.issuer = key

    def token(self):
        """https://developer.apple.com/documentation/appstoreconnectapi/generating-tokens-for-api-requests"""

        def part(data):
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        now = int(time.time())
        header = {"alg": "ES256", "kid": self.identifier, "typ": "JWT"}
        claims = {"iss": self.issuer, "iat": now, "exp": now + 600, "aud": "appstoreconnect-v1"}
        text = ".".join(part(json.dumps(one).encode()) for one in (header, claims))
        signature, _ = self.shop.run(["openssl", "dgst", "-sha256", "-sign", self.file], "signing a request to App "
                                     "Store Connect", stdin=text.encode())
        return text + "." + part(raw_signature(signature))

    def get(self, path, **query):
        token = self.token()
        self.shop.hidden.append(token)
        # The token goes in on standard input: an argument can be read by every process of the machine. -q, which curl
        # heeds only as its first argument, leaves the machine's own curl settings out.
        out, _ = self.shop.run(
            ["curl", "-q", "--silent", "--show-error", "--fail", "--proto", "=https", "--max-time", "60",
             "--config", "-", f"{API}{path}?{urllib.parse.urlencode(query)}"],
            f"asking App Store Connect for {path}", stdin=f'header = "Authorization: Bearer {token}"\n'.encode())
        try:
            return [(str(one["id"]), one["attributes"]) for one in json.loads(out)["data"]]
        except (ValueError, KeyError, TypeError):
            raise Failure(f"App Store Connect's answer for {path} cannot be read")

    def app(self):
        found = [number for number, about in self.get("/v1/apps", **{"filter[bundleId]": BUNDLE})
                 if about.get("bundleId") == BUNDLE]
        if len(found) != 1 or not re.fullmatch(r"[0-9]{1,20}", found[0]):
            raise Failure(f"App Store Connect lists {len(found)} apps with the bundle ID {BUNDLE}, not one: "
                          "create the app there first")
        return found[0]

    def build(self, app, options):
        """What App Store Connect says of this build's processing, or None if it lists no such build."""
        found = [about.get("processingState") for _, about in self.get("/v1/builds", **{
            "filter[app]": app, "filter[version]": options.build,
            "filter[preReleaseVersion.version]": options.version}) if about.get("version") == options.build]
        if len(found) > 1:
            raise Failure(f"App Store Connect lists {len(found)} builds numbered {options.build}")
        return found[0] if found else None


def raw_signature(der):
    """An ECDSA signature as a JWT carries it, r and s in 32 bytes each, from the DER openssl writes."""
    numbers, position = [], 2
    for _ in range(2):
        if der[:1] != b"\x30" or der[position : position + 1] != b"\x02":
            raise Failure("openssl's signature cannot be read: is ASC_KEY_P8 a P-256 key?")
        length = der[position + 1]
        numbers.append(int.from_bytes(der[position + 2 : position + 2 + length], "big"))
        position += 2 + length
    if position != len(der) or max(numbers) >= 1 << 256:
        raise Failure("openssl's signature cannot be read: is ASC_KEY_P8 a P-256 key?")
    return b"".join(number.to_bytes(32, "big") for number in numbers)


def upload_command(package, identifier, issuer):
    return ["xcrun", "altool", "--upload-package", package, "--api-key", identifier, "--api-issuer", issuer]


def check_altool():
    """altool's help defines every option the upload is given, for the upload itself or for authentication: most of its
    options belong to other commands. Their names have changed between versions of Xcode, and no page of Apple's was
    found that has the present ones, so a dry run asks the tool itself (`app:archive ios`)."""
    done = subprocess.run(["xcrun", "altool", "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = done.stdout.decode("utf-8", "replace")
    quote(text)
    heading = r"^-+\n{}\n-+\n(.*?)(?=^-+\n|\Z)"
    sections = [re.search(heading.format(name), text, re.M | re.S) for name in ("AUTHENTICATION", "COMMAND DETAILS")]
    authentication, commands = (section.group(1) if section else "" for section in sections)
    own = "".join(re.findall(r"^--upload-package .*?(?=^--|\Z)", commands, re.M | re.S))
    defined = re.findall(r"^ *(--[\w-]+)", authentication + own, re.M)
    missing = [word for word in upload_command("", "", "") if word.startswith("--") and word not in defined]
    if missing:
        raise Failure(f"altool's help does not list {', '.join(missing)} for an upload, which is given it "
                      "(mise-tasks/app/distribute.py)")
    print("altool lists every option the upload is given")


def upload(shop, app, key):
    """Uploads with altool. It has been seen to exit 0 after a failed upload, so a line that says ERROR is a failure
    too, and what counts in the end is App Store Connect's own list."""
    payload = shop.path("Payload")
    os.mkdir(payload)
    os.rename(app, os.path.join(payload, "Watchword.app"))
    package = shop.path("Watchword.ipa")
    shop.run(["zip", "-q", "-r", "-y", package, "Payload"], "making the .ipa", cwd=shop.directory)
    file, identifier, issuer = key
    status, out, errors = shop.try_run(upload_command(package, identifier, issuer),
                                       environment={"API_PRIVATE_KEYS_DIR": os.path.dirname(file)})
    text = out.decode("utf-8", "replace") + errors
    shop.show(text)
    if status != 0 or re.search(r"\bERROR\b", text):
        raise Failure(f"altool did not upload the app (it exited {status})")


def distribute_ios(shop, options):
    secret = shop.take_secrets("ios")
    shop.open()
    app = unpack(shop, options.archive, options.sha256)
    check_app("ios", app, options)
    key = api_key(shop, secret)
    connect = Connect(shop, key)
    number = connect.app()
    state = connect.build(number, options)
    if state is None:
        sign(shop, "ios", app, secret, options)
        upload(shop, app, key)
    else:
        print(f"App Store Connect has build {options.build} already, so nothing is uploaded again")
    for attempt in range(options.attempts):
        if state in ("VALID", "INVALID", "FAILED"):
            break
        if attempt:
            time.sleep(options.pause)
        try:
            state = connect.build(number, options)
        except Failure as problem:
            print(f"Asking again: {problem}")
    if state == "VALID":
        print(f"App Store Connect has processed Watchword {options.version} ({options.build}): it is in TestFlight")
    elif state in ("INVALID", "FAILED"):
        raise Failure(f"App Store Connect received the build and marks it {state}: its reason is in the e-mail to the "
                      "account. This build number is used up: tag the next version (docs/08-repository-hardening.md "
                      "§10.7)")
    else:
        raise Failure(f"App Store Connect {'is still processing' if state else 'does not list'} the build. Re-run this "
                      "job to look again: it uploads nothing that has arrived")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    request = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    for name in ("--version", "--build", "--team"):
        request.add_argument(name, required=True)
    commands.add_parser("check-request", parents=[request])
    check = commands.add_parser("check-app", parents=[request])
    check.add_argument("platform", choices=("ios", "macos"))
    check.add_argument("--app", required=True)
    for platform in ("macos", "ios"):
        command = commands.add_parser(platform, parents=[request])
        command.add_argument("--archive", required=True)
        command.add_argument("--sha256", required=True)
        if platform == "macos":
            command.add_argument("--output", required=True)
        else:
            command.add_argument("--attempts", type=int, default=90, help="how often to ask whether the build arrived")
            command.add_argument("--pause", type=float, default=30, help="seconds between two questions")
    commands.add_parser("check-altool")
    commands.add_parser("clean")
    options = parser.parse_args()

    if options.command == "clean":
        Workshop().clean()
        return
    if options.command == "check-altool":
        check_altool()
        return
    check_request(options)
    if options.command == "check-request":
        return
    if options.command == "check-app":
        check_app(options.platform, options.app, options)
        return
    os.umask(0o022)  # Every user of a Mac has to be able to read the app. What is secret is made with its own mode.
    shop = Workshop()
    if os.path.lexists(shop.directory):
        raise Failure(f"{shop.directory} exists already: another run's material was not removed")
    try:
        {"macos": distribute_macos, "ios": distribute_ios}[options.command](shop, options)
    except Failure as problem:
        raise Failure(shop.shown(str(problem)))
    finally:
        shop.clean()


def stopped(number, _frame):
    sys.exit(128 + number)  # an exception, so `finally` runs


if __name__ == "__main__":
    for one in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(one, stopped)
    try:
        main()
    except Failure as problem:
        # One line, whatever it quotes.
        text = str(problem).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace("##[", "## [")
        print(f"::error::{text}")
        sys.exit(1)
