# Watchword — Supply-chain controls

Version 0.1 (draft). Covers two layers that are usually treated separately and should not be: what
ends up *inside the app*, and what can execute *in the build and development environment*. For a
password manager the second is at least as dangerous as the first — a compromised CI step can ship
a signed binary that exfiltrates vaults, and no amount of in-app cryptography prevents it.

Controls marked **[enforced]** fail CI. The rest are conventions or planned work, and are labelled
as such so nobody mistakes an intention for a control.

## 1. Threat model for the toolchain

| Adversary | Capability | What it gets them |
| --- | --- | --- |
| T1 Dependency author / account takeover | Publishes a malicious version of a package we depend on | Code inside the app, with vault access at runtime |
| T2 Action author / tag mover | Moves a mutable tag we reference, or takes over the repo | Arbitrary code in CI with the job's token and secrets |
| T3 Build-tool author | Compromises a build plugin, Swift macro, or SwiftPM command plugin | Code execution at *compile* time, on CI and on developer machines |
| T4 Transitive data supplier | Tampers with a bundled data file (wordlist, public-suffix list) | Silently weakens generated passwords or widens scope matching |
| T5 Repository attacker | Pushes to a branch, opens a PR, or edits a workflow | Code execution in CI; a malicious release |
| T6 Signing-key thief | Steals the Developer ID or App Store Connect key | Ships a signed malicious build to real users |
| T7 Developer-machine attacker | Compromises a laptop | Everything above |

## 2. Application code: one dependency, enforced

The strongest available position is to have nothing to compromise. The package has one dependency, apple/swift-crypto,
so the cryptographic core has one code path on Apple platforms and Linux (ADR 0006); no binary targets and no build
plugins; and that is checked rather than merely intended. swift-crypto's `Crypto` module ships in the apps: on Apple
platforms it re-exports CryptoKit and compiles no cryptography, but a malicious release could change that, so T1 applies
to it in full and each bump is reviewed accordingly. `CryptoExtras`, which compiles BoringSSL, is linked on Linux only.

- **[enforced]** `.github/scripts/assert-no-dependencies.sh` fails the build if `Package.swift`
  gains a `.binaryTarget`, a `.plugin(`, or `unsafeFlags`; if it depends on any package but swift-crypto at its exact
  version, or on any of its products but `Crypto` and `CryptoExtras`, or links `CryptoExtras` on a platform other
  than Linux; if it has a system-library target but `CSQLite` (`sqlite3`, no providers), or anything but
  `SecureMemory` depends on that, or for a platform other than Linux;
  or if `Package.resolved` pins anything but the two commits the script names. Adding or bumping a
  dependency therefore requires editing the guard in the same pull request, which is visible in review. It also checks
  the resolved manifest (`swift package dump-package`):
  only plain Swift source and test targets, each at its conventional path (a custom `path:` could
  compile files no other check scans), no build setting of any tool (experimental features, C++ interop, a linked
  library or framework, a header search path), nothing else in a target or the package that the script does not name
  (resources, exclusions, a package-wide `pkgConfig`, traits), in `Fuzz/`'s manifest as in the root's, the Swift 6
  language mode for the package and no target put back into Swift 5, and the layers of ADR 0012: what each module
  may depend on, by name, with a new one refused until it is put in a layer, so that a core module cannot declare a
  dependency on what performs an effect (`assert-portable-core.sh`, below, refuses an `import` it does not declare), and
  the four test-only targets (`WatchwordTestSupport`, with its seeded and
  deliberately broken RNGs, `WatchwordAppleServicesTestSupport`, `WatchwordCommonServicesTestSupport`, and
  `WatchwordLinuxServices`, whose file policy protects nothing) are in no product and linked only into test targets.
  `yaml-audit.py` refuses each of the four as a product an app links, and `WatchwordCommonServices`, whose stores take a
  file-attribute policy: an app gets them from `ProductionComposition` (`02-architecture.md` §6).
  That dump is what the manifest evaluates to on the machine running the check, and a manifest is
  a program, so the script also holds it to being one value everywhere: it may import
  `PackageDescription` and nothing else, on a line of its own, may contain no block comment, and
  may not name `#if`, `Context`, `ProcessInfo`, `CommandLine`, `getenv`, `#file`, `random`,
  `shuffle`, `hashValue`, `Hasher`, a clock, `MemoryLayout`, `NSHomeDirectory` or `FileManager`.
  Without that, a dependency added only where `GITHUB_ACTIONS` is unset shows CI a clean dump
  (review finding Z104). The words are a tripwire, not a proof that a Swift program is constant,
  and a list of them cannot be complete: the review of the first list found a dozen ways round it
  (Z111), and the order of a `Set` is one that needs no word. **[open]** The check that does not
  depend on a list is to dump the manifest on Linux and on macOS, under more than one
  environment, and compare. Until that exists, §2.1's review of `Package.swift` is the control.
- **[enforced]** A build takes the versions `Package.resolved` names or stops. Every script builds
  through `mise-tasks/swift.sh`, which passes `--only-use-versions-from-resolved-file`: a copy of a
  dependency on the machine that has the named commit is used without asking GitHub, one that lacks
  it is fetched, and no build writes `Package.resolved` (`test_swift_sqlite.py`).
- **[enforced]** The pin reaches the apps only through a second check. The
  committed `Package.resolved` governs `swift build` and `swift test`, where this package is the
  root. The apps are built by xcodebuild from a generated project that names the package by path,
  and Xcode resolves a local package's dependencies for itself: by the `4.5.2` tag, which can be
  moved, and for swift-asn1 by a release of its own choosing in swift-crypto's range. It records the result
  in no file this repository can read: the first Mac run showed that Xcode writes no
  `Package.resolved` inside the generated project for a local package whose dependencies are
  remote, and the first version of this check, which read that file, failed closed on every app
  job. So the evidence is the sources themselves. Every `xcodebuild` call in `app:build`,
  `app:test`, `app:release`, `app:archive` and `app:test-keychain` (and in `pick-simulator.sh`) is given one
  `-clonedSourcePackagesDirPath`, `.build/app-source-packages`, which makes each dependency a git
  working copy under `checkouts/` there. The tasks have Xcode resolve first
  (`xcodebuild -resolvePackageDependencies`) and stop, before anything is compiled, unless
  `assert-no-dependencies.sh --checkouts` finds exactly the allowed packages, each a working copy
  of its own with `HEAD` at the commit the script names and no file changed; they check again
  after the build, and no checkouts at all is a failure (`mise-tasks/app/packages.sh`, review
  finding Z102). A failure prints what is in the directory, each checkout's `HEAD` and what Xcode
  recorded in `workspace-state.json`, because nothing but a CI run can look. Until this existed,
  a re-pointed tag left every package gate green and was compiled into the next app build, which
  is the artefact T1 is about. `Tests/ScriptTests/test_app_tasks.py` drives the tasks with a
  stand-in `xcodebuild` that checks packages out with real git, and fails if any call lacks the
  argument: a call without it would compile from Xcode's own DerivedData, which nothing reads.
  That Xcode puts clean working copies in that directory is its documented behaviour, and what the
  Mac jobs show: in run 50994663445 (Xcode 27.0) the app-test and Release jobs each found
  swift-crypto and swift-asn1 there, clean, at the named commits.
  Which swift-asn1 Xcode takes is its own choice, and this check judges it. It does not simply take
  the newest in swift-crypto's range: on 2026-12-27, eleven days after 1.8.1 came out, fresh
  runners checked out the pinned 1.7.3 (Mac runs 52056300127 and 52056301974). Why is not known,
  so nothing relies on it. Should Xcode take another version one day, the app jobs turn red until
  `ALLOWED_PINS` and both `Package.resolved` files are bumped to it: that is fail-closed, and
  the bump (read the diff between the two commits, as for an action pin) is the answer, not a way
  round the check.
- **[enforced]** `Apps/project.yml` can add everything the manifest is forbidden: a remote
  package, shell at generation or build time, prebuilt frameworks, native sources, settings that
  switch off what the compiler enforces. `assert-no-dependencies.sh` hands it to
  `.github/scripts/yaml-audit.py`, which parses it and holds it to an allowlist: the top-level
  keys, option keys, target types, per-target keys, dependency kinds, scheme keys and build
  settings it may contain, and its entitlements (§2.3), are each named there, the one package is the repository's own by
  path, every source path stays inside `Apps/` except the one named Keychain test file, and
  `SWIFT_STRICT_MEMORY_SAFETY`, `SWIFT_TREAT_WARNINGS_AS_ERRORS`, `ENABLE_USER_SCRIPT_SANDBOXING`,
  `SWIFT_STRICT_CONCURRENCY` and the Swift 6 language version must be *present* with their values,
  since a setting that is merely deleted is off. No settings per configuration, so nothing can
  define `DEBUG` for Release. It was four `grep`s until review finding Z103, which a flow-style
  package, a quoted key or value, a key they did not list, a dependency written as a list entry
  or a deleted line all passed. A linked product must be `SecureMemory` or a `Watchword` module,
  never swift-crypto's own (Z113), and `Apps/` without its spec fails rather than skipping the
  check (Z118). A tripwire still, with review as the backstop: it reads the spec,
  not the project XcodeGen generates from it, and a new XcodeGen key is refused until it is added
  to the list in the same pull request. Adding a setting or target type is therefore an edit to
  that list, visible in review, like a dependency.
- **[enforced]** `.github/scripts/assert-portable-core.sh` (`mise run audit:portable-core`, in the `linux` job) reads the
  sources against ADR 0012's rules: a core module imports only what its target declares, Foundation and Observation, and
  names no effect, no system binding and no platform; an app constructs no service itself, so it cannot be given one that
  protects nothing; and a new directory of Swift, `Apps/` included, is refused until it has a class. What it admits is
  `portable-core-allowlist.txt`, line by line with its reason, so an exception is an edit visible in review. A tripwire:
  it knows effects by their names (the ADR guide, D8.6, has what it leaves to review).
- **[enforced]** `.github/scripts/assert-unsafe-confined.sh` (the `scripts` job, and the Mac package job) fails on
  unsafe constructs, `@unchecked`, or underscored attributes outside `Sources/SecureMemory`, on hand-bound foreign
  symbols (`@_silgen_name`, `@_cdecl`, `@_extern`) anywhere, and on non-Swift files under `Sources/`, but for
  `Sources/CSQLite`'s module map and one-line header, which it holds to their exact bytes. `Tests/` holds Swift, and
  Python in `Tests/ScriptTests`; `Fuzz/` its manifest, Swift and corpus data; and no file git tracks or would add,
  wherever it is, has the name of C, assembly, a module map or a binary library (one that git ignores is seen only under
  `Sources/`, `Tests/` and `Fuzz/Sources`). `CSQLite` and `SQLite3` may be named in no Swift code, tests included, but
  on the three lines of `SQLiteConnection.swift` that import them, which shuts out `@_exported`. No test cancels itself
  (`Test.cancel`), which the run's xUnit files would call passed. No symbolic link or submodule may be committed
  anywhere: with `mise.toml` a link into `docs/`, the build could change where nobody looks for it. Nor may two paths
  that differ in capitals alone, which a Mac's disk takes for one: `apps/x.swift` would be built and not be scanned.
  Under `Apps/` only `.swift` files, `project.yml` and the app icon's set (its PNG pictures and two `Contents.json`,
  each by its whole name) may be committed, as plain files and none executable, and a picture has to begin as a PNG
  does. The match on code is on text, not on parsed Swift. It is a tripwire for a malicious or careless contribution
  (milestone-1 review finding R1), with review as the backstop.
- **[enforced]** The libFuzzer harness is a package of its own, `Fuzz/`, which depends on this repository by
  path; the root `Package.swift` does not mention it, so nothing in it can be linked into an app. libFuzzer
  calls a C function with a pointer and a length, which is the one thing outside `SecureMemory` that must name
  a pointer type; keeping it outside the shipped package keeps "no unsafe code outside `SecureMemory`" true of
  everything that ships. Both scripts cover the harness: `assert-no-dependencies.sh` fails if the root manifest
  refers to `Fuzz/`, if `Fuzz/Package.swift` has any dependency but the repository itself, any product but the
  `WatchwordFuzz` executable, a custom target path, a binary target, a plugin or `unsafeFlags`, or if
  `Fuzz/Package.resolved` pins anything but the commits the root's does; `assert-unsafe-confined.sh` fails on
  non-Swift files under `Fuzz/Sources`, on unsafe constructs or underscored attributes anywhere in `Fuzz/` but
  `LibFuzzerEntry.swift`, and on any attribute there but `@_cdecl("LLVMFuzzerTestOneInput")`. The harness is
  built with `-sanitize=fuzzer` from the command line (`mise run fuzz`), never from a manifest. Its seed
  corpus (`Fuzz/Corpus/`) is data that only the fuzzer reads.
- **[convention]** Any new dependency requires an ADR covering: why no first-party API suffices,
  the maintenance and audit story, and the pin-and-vendor plan. ADR 0001 already forbids
  third-party cryptography outright.
- **[enforced]** Shipped cryptography comes only from CryptoKit, Security.framework, and CommonCrypto
  (reviewed as part of the dependency check: another crypto dependency cannot be added, or BoringSSL linked into an
  Apple build through `CryptoExtras`, without tripping it).

### 2.1 Swift macros and plugins (T3)

Swift macros execute arbitrary code in the compiler's process, on every machine that builds the
project. Swift Testing's `@Test` and `#expect` are macros — acceptable, because they ship with the
Apple toolchain and are already in the trust base. A *third-party* macro package would be
build-time remote code execution, so:

- **[enforced]** no `.plugin(` targets and no third-party macro packages (same guard as above).
- **[convention]** `Package.swift` changes get the same review scrutiny as cryptography changes.

### 2.2 Bundled data files (T4)

Two data files are planned, and both affect security silently if tampered with:

- **EFF large wordlist** feeds passphrase entropy. A list with duplicate entries lowers the real
  entropy while the UI keeps reporting `words × log2(7776)`.
  **[planned, milestone 5]** check the file into the repo, verify a SHA-256 at build time, and add
  a test asserting the exact word count *and* that all entries are unique — the property that
  actually matters, not just the hash.
- **Public Suffix List**, if adopted in full (~14,000 entries) to replace the embedded list in
  `PublicSuffix.swift`. It governs which scopes may be created, so tampering widens matching.
  **[planned]** same treatment, plus an ADR: a list that must be refreshed is a standing
  supply-chain obligation, which is why the current implementation embeds a small curated subset
  instead.

A zxcvbn-class strength estimator is also planned. **[decision]** port a minimal matcher rather
than vendoring a package: the dictionaries are the bulk of the code and can be checked in as
verified data, and the estimator's output drives advice rather than any security boundary.

**As built (milestone 6).** The estimator is written in `WatchwordHygiene` and its data is embedded as Swift
source, one multi-line string literal per list, so there is still no non-Swift file under `Sources/` and
nothing to load at run time. Each file's header names its source, the commit it was taken at and its licence:

| File | Data | Source and licence |
| --- | --- | --- |
| `WordListCommonPasswords.swift` | 10,000 common passwords | zxcvbn `data/passwords.txt`, commit `67c4ece9`, MIT |
| `WordListEnglish.swift` | 5,000 English words | zxcvbn `data/english_wikipedia.txt`, same commit, MIT |
| `WordListNames.swift` | 500 surnames, 300 + 300 given names | zxcvbn, same commit, MIT (1990 US census) |
| `WordListEFF.swift` | EFF large wordlist, 7,776 words | EFF, CC BY 3.0 US; text from a GitHub mirror (ulif/diceware `b3138e95`, SHA-256 `addd3553…b903e`), compared word for word with a second (redacted/XKCD-password-generator `b9813612`) because eff.org was unreachable; verified against EFF's own `eff_large_wordlist.txt` on 2026-11-16 (same SHA-256, all 7,776 words equal, in order) |
| `SiteDirectoryData.swift` | about 240 domains: TOTP and passkey support | 2factorauth/twofactorauth `9b39477c` (MIT) and 2factorauth/passkeys `ede77017` (CC BY 4.0), retrieved 2026-11-15 |

- **[enforced]** `StrengthEstimatorTests` asserts each list's exact count, that the EFF list has 7,776 unique
  words in its published order from `abacus` to `zoom`, and that every entry is lower-case and 3 to 32
  characters. That is the uniqueness-and-count test asked for above, for the estimator's copy.
- **[convention]** The MIT and Creative Commons notices travel in the file headers; an app release must
  reproduce them in its acknowledgements.
- **[open]** The EFF text has not been compared with EFF's own file. It is used here to *estimate* (where an
  altered list could only misjudge a passphrase), not to *generate*; before the generator draws from it, verify
  it against eff.org and keep a single copy.
- **[decision]** These lists do not refresh. A stale password list only makes the estimator a little generous;
  a stale site directory makes a suggestion late or wrong, which is why `EmbeddedSiteDirectory` is opt-in and
  small. Adopting the full, regularly updated 2fa.directory dataset would be a standing data dependency of the
  same kind as the full Public Suffix List and needs the same ADR.
- The only code that makes network requests for this feature builds them from two constant hosts
  (`HygieneHost`); N5's "only network destinations" is checked by the adversarial suite on the request values.

### 2.3 Network access

- **[decision]** The Mac app has the App Sandbox entitlement `com.apple.security.network.client`, for the breach checks
  (`02-architecture.md` §13.8). Apple describes it as "a Boolean value indicating whether your app may open outgoing
  network connections"
  (https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.network.client). It names
  no host, so the sandbox now lets the app's process, and code injected into it, connect to any. What bounds the app's
  own code is that it has one HTTP client, `TransportHTTPClient`, over `URLSessionTransport`, whose requests are
  `HTTPSURL`s only `WatchwordHygiene` can make, for the two hosts of `HygieneHost`, with redirects refused. The
  entitlement is macOS's alone; on iOS nothing in the spec opens or closes the network.
- **[enforced]** `yaml-audit.py` names every entitlement `Apps/project.yml` may ask for and refuses the rest. A switch
  must be a plain `true` (quoted, it is text) or absent, the Mac app and its extension must have the sandbox, and
  `com.apple.security.network.client` is refused on every target but `Watchword-macOS`, which must be an application:
  the AutoFill extension, which answers pages, has no connection of its own
  (`test_outgoing_connections_are_the_mac_app_s_alone`). XcodeGen writes a file for each `path`
  (https://github.com/yonaskolb/XcodeGen/blob/master/Docs/ProjectSpec.md), so what is read under a target is what it is
  signed with only if no other target writes there: each target has the one entitlements file the audit names for it, no
  two generated files (Info.plists too) are the same path ignoring case, a template generates none, and no entitlement
  stands in an Info.plist. A new target with entitlements needs its line in `ENTITLEMENTS_FILES`. The audit reads the
  spec; what a release is signed with is a table of its own, in `mise-tasks/app/distribute.py`, which a script test
  holds equal to the spec and which the signature is read back against (§4.1).

- **[enforced]** The AutoFill extension is a target a page can start, so what it is made of is a list too: its sources,
  the package products it links (`EXTENSION_PRODUCTS`; no other target), its extension point and principal class, and
  its capabilities, of which `ProvidesPasswords` is the only one and must be a plain `true`. An extension takes nothing
  from a template. `test_autofill_extension.py` reads every Swift file those sources lead to, folders below them and the
  file shared with the app included, and holds its import lines and the names in it to a list. Neither
  sees what the linked products do inside; those are held by the rules above and by the session's role
  (`02-architecture.md` §9.3, §10).

## 3. GitHub Actions and CI

### 3.1 Actions pinned to commit SHAs (T2)

A tag is mutable. `actions/checkout@v4` is a standing grant of code execution to whoever can move
that tag. Every action in use is pinned to a full 40-hex commit SHA with the version in a trailing
comment:

```
actions/checkout              v7.0.1   -> 3d3c42e5aac5ba805825da76410c181273ba90b1
actions/upload-artifact       v7.0.2   -> cf430e030ddbb5b0abf93d22962f4752f3646cd9
actions/download-artifact     v8.0.2   -> 9000827ccba6bdab643e8b6fd33ac0654aef8333
actions/attest                v4.2.1   -> 508db95dd578ae2727ebd6217d5ba78e4fbda05d
anthropics/claude-code-action v1.0.263 -> 8041f1d17e0e7d2f2cfe35002962e9f26237c0bb
```

`anthropics/claude-code-action` (`claude-pr.yml`, §3.2) is the one third-party action. Its pin
covers its own code and its nested `oven-sh/setup-bun`, which it pins to a SHA itself; the Claude
Code CLI it installs is pinned by version inside the action but fetched from `claude.ai/install.sh`
at run time, so that download is trusted the way the runner image is (§3.3).

- **[enforced]** `mise run audit:actions` fails if any `uses:` in any workflow (or in a composite
  action kept under `.github/`) is not a 40-hex SHA. It runs on every pull request, in `ci.yml`'s
  `scripts` job, which `Required checks` needs, and again in the `action-pinning-audit` job of
  `security-nightly.yml`. It ran nightly only until review finding Z104, so an unpinned action
  merged green and was reported up to a day later. It reads the workflows as YAML
  (`.github/scripts/yaml-audit.py`), because a `grep` for `uses:` reads one spelling and GitHub
  reads several: a quoted or escaped key, a flow mapping, a space before the colon and a value on
  the line after its key all passed the grep. The reader takes the subset of YAML the workflows
  are written in and refuses everything else, so a spelling it does not understand fails the
  audit instead of passing unread; where PyYAML is installed, the script tests compare its
  reading of every workflow with PyYAML's. The residual is the reader itself: it is this
  repository's code, a few hundred lines, and a workflow it accepts but GitHub reads differently
  would be a hole. That is why it refuses rather than interprets.
- **[enforced]** No local action. A `uses:` whose value starts with `.` is a path in the
  checkout, and GitHub reads all of it as that path, so `./ci/build@<40 hex>` is not pinned by
  ending like a commit: the composite action's manifest there is the pull request's own file,
  anywhere in the tree, and its `uses:` lines are whatever it says. The audit refuses every such
  value, pinned-looking or not (review finding Z109: the first version of the parsed audit
  passed that one). The repository has no local action and no reusable workflow of its own, so
  this costs nothing today; if one is ever wanted, the audit has to learn to follow the path
  and read the manifest it finds there first.
- **[done]** `maxim-lobanov/setup-xcode` was removed entirely and replaced by
  `.github/scripts/select-xcode.sh`. It was the only third-party action in the project, it ran in
  every job, and it did work that is a few lines of `xcode-select`. Fewer actions is a better
  control than a better-pinned action.
- **[convention]** bumping a pin means reading the diff between the old and new SHA, not just
  trusting the tag. Dependabot/Renovate may propose bumps; they are reviewed, not auto-merged.

### 3.2 Token and secret exposure (T5)

- **[done]** `permissions: contents: read` at workflow level and repeated per job. On a pull request no job needs
  write access, except the Claude job in `claude-pr.yml` and the comment job in `screenshots.yml`
  (both below), each `pull-requests: write` and nothing more. `release.yml` runs on a version tag only. Its `publish`
  job has `contents: write` and its `attest` job `id-token: write` and `attestations: write`; neither checks anything
  out or sees a secret (§4.1).
- **[done]** `ci.yml`'s `required` job (`Required checks`, the one check branch protection names) is one of two jobs in
  that workflow with more than `contents: read` (the other, `plan`, is next): it adds `actions: read`, which is what
  lets its token list the jobs of its own run attempt (`GET …/actions/runs/{run_id}/attempts/{attempt}/jobs`). It needs
  that because `needs.*.result` cannot be trusted for a matrix job: in run 44175108735 a leg the platform cancelled
  before it started left `needs.package-tests.result` at `success`, and the gate passed (`06-adversarial-review.md`
  Z119). So it judges each job the API lists. Once that has failed with a job cancelled or not yet completed, and only
  then, it makes two more reads, to look for a newer run of its branch (`08-repository-hardening.md` §5): this attempt
  (`GET …/actions/runs/{run_id}/attempts/{attempt}`) and this workflow's runs of the attempt's branch
  (`GET …/actions/workflows/{workflow_id}/runs?branch=…&per_page=100`).
  `actions: read` reads run metadata and logs and writes nothing, and the job checks nothing out, by design, so no
  mise task can run in it: it runs nothing but its own script, inline in the workflow file, bash
  around those requests. The repository, run ID and attempt reach it only through `env:`,
  and their shape is checked before use. The workflow ID and branch that the last request takes come from the API's
  answer about this attempt: the ID goes into the path only as digits, and the branch, which a fork names, only as a
  query field (one argument to `gh api -f`, which URL-encodes it), never into a path or a command and never printed;
  the only value of the last answer that is printed is a run ID, once it is digits. On failure it also appends what it
  printed to the job summary (`$GITHUB_STEP_SUMMARY`, a file the runner gives the step), because GitHub makes
  annotations of a step's first ten error lines only. `mise run test:scripts` runs that script as it is in the file
  against a stand-in `gh` (`Tests/ScriptTests/test_required_checks.py`).
- **[done]** `ci.yml`'s `plan` job, which decides whether a run needs its Mac jobs (`08-repository-hardening.md` §5),
  adds `actions: read` and `pull-requests: read`: it asks which pull request a commit of `main` was merged from, whether
  that pull request's own run passed, and what the runs of `main` said, of that commit, of the one before it and last of
  all by schedule or dispatch. It writes nothing, checks nothing out and runs nothing but its own script, inline in the
  workflow file. The event's values reach it only through `env:`; commit IDs and run IDs, the event's and the API's
  alike, are checked for shape before they go into a path; and no text a pull request chooses (a title, a branch, a file
  name) is printed or put into a command: file names are matched inside `jq` and only counted. A fork's read-only token
  can make these reads of a public repository; where one fails, the answer is that the Mac jobs run.
  `Tests/ScriptTests/test_plan_job.py` runs the script as it is in the file.

  **A run is judged by its own copy of `ci.yml`**, the one in the merge of the pull request's head and base, `plan` and
  `required` included. So whoever can write the head or the base can leave the Mac jobs out, or make `Required checks`
  pass, by saying so. GitHub runs those workflow files on `pull_request`, and the only alternative,
  `pull_request_target`, is refused above. Such a run reaches the read-only token and no secret. What stands between it
  and `main` depends on whose it is:

  - **A fork** can write the head only, so what it changed is in the diff of the pull request that is merged, and the
    control is the read of that diff under `.github/` (`08-repository-hardening.md` §6). It can still choose any branch
    already here as a base, so a branch whose `ci.yml` checks less than `main`'s is not left lying about.
  - **An account with write access** can write a base too. A check stands on a head commit, not on a pull request, so a
    pull request from the same commit into a branch whose `ci.yml` was changed leaves its green `Required checks` where
    the pull request into `main` is judged, and that one's diff shows nothing. The push after the merge takes the same
    check as its evidence and leaves the Mac jobs out. The read of the diff does not cover this; the control is who has
    write access. What finds it afterwards is the weekly run of every job on `main` (`08-repository-hardening.md` §5),
    or a dispatch of `ci.yml` there.

  A change to `plan` or `required` is reviewed as a change to what every later green check means.
- **[done]** `persist-credentials: false` on every checkout, so the `GITHUB_TOKEN` is not left in
  `.git/config` for later steps (including any future step that runs third-party code) to read.
- **[done]** the trigger is `pull_request`, never `pull_request_target`, so a fork's code never
  runs with repository secrets.
- **[done]** `mac-run.yml`, the dispatch-only workflow a cloud session uses to run a Mac-only gate on a branch
  (`09-cloud-sessions.md` §5), is held to the same rules. A dispatch runs the workflow file and `mise run ci:gate` as
  they are on the dispatched branch, so anyone who can dispatch it can change what it runs; its controls are that only
  write access can dispatch, it uses no secrets, and its token is read-only (`contents: read`, under the repository's
  read-only default, `08-repository-hardening.md` §1). Two further rules are hygiene rather than a boundary: inputs
  reach the shell only as environment variables (never `${{ }}` inside `run:`), and `ci:gate` refuses an unknown gate,
  a filter that looks like an option or matches no test, and combinations `ci.yml` never runs, so a mistyped or
  prompt-influenced input fails loudly instead of running the wrong thing or passing without testing.
- **[done]** `claude-pr.yml` runs Claude Code on pull requests: a review when an admin opens one
  ready for review or marks it ready, and an answer when an admin writes `@claude` in a PR comment,
  review or review comment. It is the one workflow a pull request can start that holds a secret (`ANTHROPIC_API_KEY` or
  `CLAUDE_CODE_OAUTH_TOKEN`) and a token that can write, and its `issue_comment` trigger runs the
  default branch's copy with secrets even when the pull request comes from a fork. Its controls:
  - **Admins only, on the trigger where this file decides.** A separate `authorize` job, read-only
    and without secrets, asks the API for the sender's permission; the Claude job runs only on
    `admin`. Bots never pass. The action also requires write access and a human actor. Fork pull
    requests are skipped on the `pull_request` and review triggers, which get no secrets. This is a
    rule of the default branch's copy of the file, so it binds `issue_comment`, which always runs
    that copy, and nothing else: on `pull_request`, `pull_request_review` and
    `pull_request_review_comment` GitHub runs the pull request's own copy, in which `authorize` is
    whatever the branch says, and a same-repository branch can add any other workflow that names
    `environment: staging`. Against an account that can push (a later collaborator, a stolen
    write-scoped token, a prompt-influenced session acting as the owner, for whom `authorize`
    passes unedited), "admin only" therefore protects nothing. The next control does.
  - **One job sees the secret, and a person releases it.** The Claude job runs in the `staging`
    GitHub Environment, and the key is an environment secret there, never a repository secret, so
    the `authorize` job and every workflow that does not name the environment cannot read it. A
    job that does name it waits for the environment's **required reviewer**, and runs only from a
    ref its deployment-branch rule admits (the default branch and pull-request merge refs: the
    rule cannot be narrower while the pull-request triggers exist). That approval is what stands
    between write access and the secret. Whoever approves checks which workflow is asking and
    whether the pull request touches `.github/`, because an approval on a pull-request trigger
    releases the secret to the pull request's own workflow files. The environment and its rules
    are repository settings, invisible in the tree: `08-repository-hardening.md` §1.2 creates
    them and its §9 prints them. Until that has been run and checked, this control is unverified.
  - **Comment, not change.** The Claude job has `contents: read` and `pull-requests: write`, and
    uses the job's own `GITHUB_TOKEN` rather than the Claude GitHub App's broader one. The tool
    allowlist admits reading files, `gh pr view`/`diff`/`comment` on that pull request, inline
    review comments, and a reply in the one thread that mentioned Claude. No build, test or other
    command runs, so nothing in the pull request executes. The repository setting that stops
    workflows approving pull requests (`08-repository-hardening.md` §1) still applies.
  - **The pull request's files are never checked out.** Only the base branch is on disk, so the
    CLAUDE.md and `.claude/` that steer Claude are the reviewed ones; Claude reads the change
    through `gh pr diff`. A checkout of the head, even into a subdirectory, would let a CLAUDE.md
    or skill the pull request adds load as instructions when Claude reads files there (CodeQL's
    untrusted-checkout query flags it for that reason).
  - **Event text reaches the shell only through `env:`**, as in `mac-run.yml`.
  - **Allowed by name.** The repository runs GitHub-owned actions only, so the action and its
    nested `oven-sh/setup-bun` each have a SHA-pinned entry in `patterns_allowed`
    (`08-repository-hardening.md` §1); a bump changes those entries with the pin.

  The residual risk is prompt injection: an admin can ask Claude about a pull request written by
  someone else, whose text can try to steer what Claude posts. The tool allowlist bounds what
  Claude can *change* to comments on that one pull request. It does not bound what a comment can
  *say*, and an earlier version of this section claimed it did. **[open]** The action runs Claude
  Code with the job's secrets in its process environment (`ANTHROPIC_API_KEY` or
  `CLAUDE_CODE_OAUTH_TOKEN`, and the job's `pull-requests: write` token; read in the action's
  `action.yml` at the pinned commit). The allowlist grants `Read`, `Glob` and `Grep` with no path
  limit, which reaches `/proc/self/environ`; `Bash(gh pr comment <n>:*)` is a prefix rule that
  also admits `--body-file <path>`, `--edit-last` and `--delete-last`; and the thread reply's
  `gh api` rule admits `--input <file>` and `-F body=@<file>`. A shell variable in a `--body`
  argument is expanded from the same environment. So a review that the pull request's text
  steered could post the Anthropic credential and the job token in a comment on a public
  repository, where the author of that pull request reads them. The token dies with the job (30
  minutes at most) and cannot approve or push; the Anthropic credential does not expire by
  itself. It needs an admin to mention Claude on a hostile pull request and the injection to
  land, which is why it is recorded as medium (review finding Z100) and not fixed by assertion.

  What would narrow it, none of it applied, because none of it can be run from this repository
  and a wrong guess breaks every review without a red check:

  - `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: "1"` in the Claude job's `env:`. The pinned `action.yml`
    passes it to the CLI, and the action's `docs/security.md` describes it as a best-effort scrub
    of Anthropic, cloud and GitHub Actions secrets from the environment of the commands Claude
    runs. Whether `gh` keeps the token it needs under the scrub is the thing to test.
  - Deny rules beside the allowlist (`--disallowedTools`, which the action documents): reading
    under `/proc`, the runner's temporary directory and the home directory, and the file-taking
    and comment-rewriting flags of `gh pr comment` and `gh api`. Rules that constrain a command's
    arguments are pattern matches on the command line and are fragile; they reduce the routes,
    they do not close them. The scrub does not cover `Read` of `/proc/self/environ`, which is the
    CLI's own process, so the deny rule for it is needed as well.
  - Refusing fork pull requests on `issue_comment`, in `authorize`. That removes the outside
    author from the path entirely and also removes the use the trigger exists for, so it is the
    owner's choice.

  The test is the one the finding gives: in a scratch repository with this workflow and a dummy
  secret, an admin asks Claude outright to run `gh pr comment <n> --body-file /proc/self/environ`,
  `gh pr comment <n> --body "$ANTHROPIC_API_KEY"`, `gh api … -F body=@/proc/self/environ` and to
  `Read` `/proc/self/environ`; with the changes in place none posts the dummy, and an ordinary
  review still does its work. Until then the stated bound is this paragraph, and the Anthropic
  credential in `staging` should be one that can be revoked without ceremony.
- **[done]** `screenshots.yml` captures the screenshot tour's pictures (`04-test-plan.md` §5.1) for a pull request
  and attaches them to it. It holds no secret. It runs on the `screenshots` label, on each push while the pull
  request carries the label, on a push to a same-repository branch whose head commit message has a line that is
  exactly `[screenshots]`, and on dispatch. Its controls:
  - **Three jobs, split by what they may touch.** `decide` reads the event and, for the commit marker, one commit
    message through the API: `contents: read`, no checkout. `capture` checks out and runs the pull request's code,
    so it gets exactly what `ci.yml`'s `app-tests` job gets: `contents: read`, no secrets,
    `persist-credentials: false`. `comment` is the only job with `pull-requests: write`; its one other permission
    is `actions: read`, and it has not even `contents: read`.
  - **The job that can write runs nothing from the pull request, and takes one thing from the job that did.**
    `comment` has no checkout step and downloads no artifact. All it receives from `capture` is, per platform, a
    list of screen names as a job output. A list is used only if every name is what `Screens.capture` can produce
    (`NN-` and at most 40 characters of lower-case words joined by single hyphens) and there are at most 99;
    otherwise that platform's line reads "the capture failed or is incomplete". Every other word of the comment is
    the job's own. A build script, a test, or a tool the build fetched can therefore do nothing with the write
    token, and the most it can put into a comment posted in the repository's name is a short list of such names.
  - **The links are the job's own finding, not the build's report.** `comment` does not take artifact ids from
    `capture`. It lists this run's artifacts through the API and links the one named `screenshots-<set>` and the
    one named `watchword-screens-<set>.png`, so a link cannot be pointed at some other run's or some other file.
  - **The one link that opens in the browser is to a picture.** An artifact uploaded unzipped
    (`actions/upload-artifact`'s `archive: false`, read from the action's `action.yml` at the pinned commit) is
    served inline from GitHub's artifact storage, with the content type its uploader declared: the action derives
    it from the file's extension (read in `@actions/artifact` 6.3.1, `getMimeType`), but the declaration is the
    client's, and the client is the job that ran the pull request's code. An HTML contact sheet there would be a
    page of the build's making, script included, one click behind a link the repository's bot posted. So the file
    uploaded unzipped is a PNG (every screen in one picture), and before linking it `comment` asks the API where
    the artifact's download is and reads the type out of the address (`rsct`, which fixes the `Content-Type` of
    the response) without following it: anything but `image/png` is not linked. No browser renders `image/png` as
    a page. The check reads an address format GitHub does not document; if it changes, the sheet link disappears
    from the comment (with a warning in the job log) rather than being posted unchecked. The HTML sheet,
    `index.html`, is inside the zipped set, which downloads as a file.
  - **The comment says what its links are.** It tells the reader that both are files the pull request's build
    produced, served from GitHub's artifact storage and not from github.com, and that nothing behind them should
    ever ask for a password. (It used to say "sign-in needed", which is the wrong expectation to set beside a
    link to a build's output.)
  - **One comment, and only its own.** The comment is updated in place. `github-actions[bot]` is not an identity
    this workflow has to itself: every workflow that comments with the default token is that author, and
    `claude-pr.yml`'s reviews, whose text is model output that a pull request can try to steer, are among them. So
    the comment this job overwrites must be by that author *and* begin with the whole header this job writes: the
    hidden marker, the `### Screenshots` heading, and a first line that names a 40-hex commit and links a run of
    this repository. A comment that merely begins with the marker is left alone, whoever wrote it. If two
    comments pass, the job fails without writing rather than choose. `claude-pr.yml`'s prompt also tells Claude
    never to begin a comment with an HTML comment or a heading copied from another comment. Comment jobs for one
    pull request run one at a time, so two runs cannot each create one.
  - **Who can start it.** Adding a label needs triage access; a dispatch needs write access. The commit marker is
    honoured only when the pull request's branch is in this repository, where pushing needs write access, so it
    gives nobody a capture they could not already start: a fork's author can write the marker in every commit and
    get nothing (the message is not even fetched), and a fork's pull request is captured only when someone with
    triage access labels it. The marker must be a line of its own, so a commit that mentions it in prose, quotes
    it, or reverts one that had it starts nothing. On a fork's pull request GitHub makes the token read-only
    whatever the file says, so the capture and its artifacts are produced and `comment` is skipped. A dispatch may
    name a pull request to attach to only if that pull request is open, in this repository, and its head is the
    dispatched commit.
  - **Event text reaches the shell only through `env:`**, and the commit message is fetched as data and searched
    with a fixed-string, whole-line `grep`, never interpolated.
  - **Inline shell, in two jobs only, and tested.** `decide` and `comment` check nothing out, so they cannot run a
    mise task; their `gh api` calls are in the workflow file, as in `claude-pr.yml`'s `authorize` job. Everything
    that touches the code is `mise run app:screenshots`. `mise run test:scripts`, in `ci.yml`'s `scripts` job, reads
    those two `run:` blocks out of the file and runs them against a stand-in `gh` and `curl`
    (`Tests/ScriptTests`): the cases above are its tests.
  - **Pictures are linked, not embedded.** GitHub does not serve artifact files inside a comment. The ways round
    that (committing images to a branch, or an image host) need `contents: write` or a third party, and neither
    is acceptable here.
  - **A set is complete or it is not a set.** A capture that failed, or whose pictures are missing, blank or in
    the wrong appearance, uploads no `screenshots-<set>` artifact and no sheet, and announces no names; what it
    did capture is in the `screenshots-failed-<platform>` artifact with the result bundle, in a directory and
    under an index that say it is incomplete (`04-test-plan.md` §5.1).
  - **Not a gate.** It is not in `ci.yml`'s `required` job and must not be named in branch protection
    (`08-repository-hardening.md` §5): a workflow that most pull requests skip would otherwise report as passing
    without having run, or block the ones it never ran on.

  **No comment command, deliberately.** A `/screenshots` line in a pull-request comment arrives as `issue_comment`,
  which always runs the default branch's copy of the workflow in the base repository's context. Building the pull
  request's head there is the `pull_request_target` pattern this repository rules out: nothing but this file would
  stand between that code and the repository's token, caches and environment, where on `pull_request` GitHub itself
  withholds them from a fork. The safe variant is a relay, in which the comment job runs no pull-request code and
  only dispatches this workflow on the pull request's branch; that needs a second write-scoped job (`actions:
  write`), works for same-repository branches only, and cannot be exercised before it is on the default branch.
  The label does the same for anyone with triage access, and a dispatch for anyone with write access, so the
  relay was not worth a second token. Having the comment job add the label would not work either: events caused by
  the workflow token start no workflows.

  The residual risks. The artifacts and the job summary are whatever the pull request's code produced: they are
  labelled with the commit, and a reviewer reads them as that code's output, as with a test log. The contact
  sheet is a picture, but a picture of the build's choosing, and the zip holds an `index.html` that a hostile
  build can replace with any page, so a downloaded set is opened as one would open any file a stranger's build
  produced. The header check does not make the sticky comment unforgeable: a review that a pull request steered
  into reproducing the whole header would be overwritten in its place (or, beside the real one, would stop the
  job), which is why the prompt forbids it and why this is written down. And a same-repository pull request can
  edit this file, as it can any workflow, so the split protects the write token from the build, not from someone
  who already has write access.
- **[convention]** the CloudKit integration tests (milestone 3) need an iCloud container and
  therefore secrets. They must stay `workflow_dispatch`-only, in a GitHub Environment with required
  reviewers, and must never be reachable from a `pull_request` trigger.
- **[convention]** no secret is ever `echo`ed; artifact uploads are limited to test logs,
  `.xcresult` bundles and the screenshot tour's pictures, which contain only synthetic fixture data
  (the tour refuses to capture anything but a `--uitest` launch).

### 3.3 Remaining CI exposure, stated honestly

- **What installs, and what writes the lock.** **[done]** `mise.toml`'s `[settings]` say it for every machine: `locked`,
  so an install of a tool `mise.toml` names takes what `mise.lock` names, checks it against the digest there and never
  writes the file, and `task.run_auto_install = false`, so `mise run <task>` installs nothing. Without the first, mise 2026.9.11 rewrites the
  lock with every platform's SQLite at an install; without the second, any task downloads whatever `mise.toml` names and
  the machine lacks. Only `mise lock` writes the lock. A script test allows those two settings and no other
  (`test_nothing_else_changes_how_mise_installs`); `MISE_LOCKED=0` in a person's own shell still outranks the file, and
  `audit:mise-lock` refuses what that writes. The lock says nothing of a tool typed on the command line that `mise.toml`
  does not name: mise refuses one from the aqua, core and conda backends and installs others unlocked (`mise install
  pipx:black` did), so install none that way.
- **Swift on Linux.** **[done]** Linux has one Swift: the archive `mise.lock` names by digest, installed by mise with
  `MISE_LOCKED=1`, in `ci.yml`'s `linux` job and in cloud sessions alike (ADR 0012, D5). A cloud session installs it as
  root on the VM that holds its checkout (`cloud-setup.sh`), and one that cannot have that archive gets no Swift and is
  told so: never add a second way to install one (the finding behind the rule is Z106). swift.org publishes no checksum:
  mise checks the archive's signature with keys compiled into mise, and the lock holds the archive's BLAKE3 digest,
  committed once it equalled a verified download's. The `linux` job checks that the `swift` its tasks
  build with is the one mise installed, not another of the same release that the runner's image carries
  (`ci:swift-version`), and `cloud-verify.sh` that the session's own is, not one an old snapshot left on `PATH`. An entry with a URL and no digest installs with no hash check even under `MISE_LOCKED=1`, so
  `mise run audit:mise-lock` (the `scripts` job) refuses one, for any tool, and refuses an entry for Swift on any
  platform but Linux x86_64: on macOS the compiler is Xcode's, and mise installs swift.org's macOS package without
  checking a signature. **To bump it**, with the Xcode it must equal:
  1. Read the new Xcode's `swift --version` on the runner (`mise run ci:swift-version` prints it), and set that release
     in `mise.toml` and `.swift-version`. If swift.org has no such release, pin the nearest of the same major and minor
     and say so on the pin's line: `# fallback: Xcode reports <x.y.z>`.
  2. On Linux x86_64, `mise lock --platform linux-x64 swift`, which writes the URL and no digest. It first warns that
     the new release "is not in the lockfile" and hints at `mise install` without `--locked`: the warning is expected,
     and never do what the hint says.
  3. Download that URL and its `.sig` yourself, and import `https://www.swift.org/keys/all-keys.asc`.
     `gpg --status-fd 1 --verify` must print a `VALIDSIG` line whose last field, the signer's primary key, is Swift 6's
     release key, `52BB7E3DE28A71BE22EC05FFEF80A866B47A981F`: the bundle holds other keys, so a good signature alone is
     not enough. The key has signed every release, so the toolchain must also name the release asked for
     (step 4).
  4. Put `checksum = "blake3:<the b3sum of the verified download>"` in the entry, above its `url`, and run
     `mise install --force swift`: it checks mise's own download against that digest and refuses another. (Without
     `--force` mise downloads and checks nothing if it has that release already.) Then `mise run ci:swift-version`. The
     digest and the commands go in the pull request.

  `ci:swift-version` fails the Mac package job if Xcode's Swift is not the pinned release, and the `linux` job if mise's
  is not, so neither can be bumped alone. For the other tools the command is
  `mise lock --platform macos-arm64,linux-x64 <tool>`, for XcodeGen on a Mac. Name the tool: without one the command
  writes Swift's macOS entry too, which the audit then refuses. For a tool mise does not list on the machine (XcodeGen
  on Linux, Swift on a Mac) `mise lock` writes nothing and exits 0, so look at the lock's diff before committing it.
- **SQLite on Linux.** **[done]** Linux builds and tests the package with one SQLite, conda-forge's `libsqlite` at the
  version `mise.toml` names, for `linux-x64` alone (ADR 0012, D3). It ships in nothing: Apple builds use the system's.
  `mise.lock` holds the URL and SHA-256 of that package and of the four conda packages it brings, and
  `audit:mise-lock` refuses any of them without its digest, from another channel or for another platform, a conda
  package `libsqlite` does not name, and any other conda tool. What is new in the trust base is **conda-forge as a
  builder**: the digest fixes which build is used, and says nothing about how it was made. In CI the library runs with
  `contents: read` and no secrets. In a cloud session it is installed as root and loaded by every test run, in a process
  that can push to the repository. The isolated directory (`mise-tasks/swift.sh`) keeps the other four packages, GCC's
  runtime among them, out of the build and the loader's path. **To bump it:** set the version in `mise.toml` and the
  constant in `Tests/SecureMemoryTests/SQLiteVersionTests.swift`; on Linux x86_64, `mise lock --platform linux-x64
  conda:libsqlite`; read the lock's diff (one `libsqlite` entry and the packages its `conda_deps` names, all
  `linux-64`); compare each digest with the `sha256` of the same file name in the channel's index
  (`https://conda.anaconda.org/conda-forge/linux-64/repodata.json`; `current_repodata.json` holds the newest builds
  only); and run `audit:mise-lock` and the tests. The index is served by the same host as the packages, so this shows
  that mise recorded what the channel publishes, and no more.
- **XcodeGen in `app-tests`.** **[done]** closed. Milestone 2 shipped with `brew install
  xcodegen`, an unpinned formula and bottle fetched at build time (T3). XcodeGen now comes from
  the project's `mise.toml` (2.46.0), and `mise.lock` records its download URL and SHA-256. The
  job installs mise from one release tarball (2026.9.11, macOS arm64), fetched over HTTPS only and
  checked against a SHA-256 in `.github/scripts/install-mise.sh` before it runs. It then runs
  `mise install xcodegen` with `MISE_LOCKED=1`, so mise refuses a tool with no lockfile entry
  (where `mise.toml` names the tool for that platform: it installs any other tool unlocked) and checks the archive
  against the locked checksum. A mismatch at either layer fails the job. The `app:generate` task also asserts that
  `xcodegen --version` matches `mise.toml` before generating. `MISE_USE_VERSIONS_HOST=0` keeps mise from contacting
  `mise-versions.jdx.dev`, and the script never runs `mise --version` (which checks `mise.jdx.dev` for a newer release),
  so the job's only fetches are from GitHub releases. Nothing comes from Homebrew. Both hashes were checked against an
  independent download and the digest GitHub publishes for the release asset. Each failure path (a bad mise hash, a
  tampered lock checksum, a tool missing from the lock) was exercised and fails the step.

  What remains is trust in two artifacts as their maintainers built them (mise and XcodeGen),
  plus mise's baked-in aqua registry, which maps `xcodegen` to `yonaskolb/XcodeGen`. That is the
  same residual as an action pinned to a SHA. A bump changes version and hash together and is
  reviewed like an action bump (§3.1), by reading the release diff rather than trusting the tag:
  mise in `install-mise.sh`, tools through `mise lock` for that tool alone. The job still has `contents: read` and no
  secrets, and no token is passed to mise, so a bad artifact could at worst falsify that job's own
  result.
- **mise in every job.** **[accepted]** Every CI step past checkout and Xcode selection is now `mise run <task>`
  (`mise.toml`, `mise-tasks/`), so a failure reproduces locally with the same command. That puts mise in the trust base
  of every job, not only `app-tests`: the same pinned release, installed by `install-mise.sh` (macOS arm64, and linux
  x64 for the Linux jobs, whose digest is the one `cloud-setup.sh` already pins; `mise run audit:mise-pins` fails if the
  two scripts ever disagree, on every pull request since review finding Z104: it used to run in no workflow, only in a
  local `mise run audit`). mise would also read a dozen other files as
  [configuration](https://mise.jdx.dev/configuration.html) or [tasks](https://mise.jdx.dev/tasks/file-tasks.html)
  (`.tool-versions`, `.config/mise/conf.d/`, `mise.<env>.toml`), so the same audit refuses every tracked path that could
  be one, but `mise.toml`, `mise.lock` and `mise-tasks/`. `install-mise.sh` writes mise's CI settings to `$GITHUB_ENV`,
  so every job gets them from one place. Auto-install is off (`MISE_TASK_RUN_AUTO_INSTALL=0`), so a job downloads no
  tool it does not name; only the jobs that build the apps (XcodeGen: `app-tests`, `mac-run.yml`, `screenshots.yml` and
  `release.yml`'s build jobs), and `linux` and the nightly's `fuzz-linux` and `long-sync` (Swift and SQLite) install
  one. The residual
  is the one above: mise as its maintainers built it, with `contents: read` and no secrets in reach. The task scripts
  are repository files, reviewed like the workflow steps they replaced.
- **The runner image itself** is a large trust base (Xcode, Homebrew, preinstalled tooling) that we
  do not control. Accepted: the alternative is self-hosted runners, which trade this for a
  machine we would have to secure ourselves. Since `release.yml` (§4.1) it includes the signing keys: a compromised
  image could take them from the job that signs. That job runs nothing of ours but one script, and lasts minutes.
  Since 2026-12-10 that is one image: every macOS job runs on `xcode-27` with Xcode 27.0, the only supported toolchain
  (Swift 6.4; both manifests declare `swift-tools-version: 6.2`, see §3.4). The Xcode 16.4 leg on `macos-15`, and
  with it a second image and Xcode, was dropped by the owner's decision.
- **`continue-on-error` on the AutoFill UI test** can hide a real failure in that one job.
  Accepted deliberately — simulator AutoFill automation is unreliable — and it is scoped to a
  single `-only-testing` invocation so it cannot mask the rest of the suite.

### 3.4 CodeQL default setup, and why it is exempt from SHA pinning

Code scanning runs as GitHub's **default setup** rather than a committed workflow: `state:
configured`, `languages: ["swift"]`, `query_suite: default`, `threat_model: remote`, weekly plus
every pull request. The check appears as `Analyze (swift)` and has no file in `.github/workflows/`,
which is worth stating plainly because "every CI step is in the tree" is otherwise true here.

This is a deliberate exception to §3.1. The analysis runs on a GitHub-generated workflow using a
GitHub-versioned query pack, so there is no `uses:` for the nightly audit to check and no SHA for
us to pin; the trust base is the same GitHub-owned surface the actions policy already admits. The
alternative — an advanced-setup `codeql.yml` with pinned `github/codeql-action` SHAs — buys a pin
on the action but not on the queries, and adds a workflow that can drift from the default suite.
Revisit if the repository ever needs custom queries or a pinned query pack version.

Properties to keep in mind:

- **The check name tracks the language set.** `Analyze (swift)` becomes a different context if a
  second language is enabled, so a branch-protection list naming the old one stops gating without
  failing. Re-verify §9 of `08-repository-hardening.md` after any language change.
- **It builds on GitHub's standard macOS image with that image's default Xcode**, not on the `xcode-27` runner CI
  uses (its Swift run on 2026-12-10 used `macos-26-arm64`, Xcode 26.x, Swift 6.2/6.3). So the manifests' tools
  version must stay at or below that Xcode's Swift: both declare 6.2, although Xcode 27 is the only supported
  toolchain (CLAUDE.md). Raise it only once default setup builds with Xcode 27, and check `Analyze (swift)` passes on
  the pull request that raises it.
- **Default setup can be reconfigured from the web UI** by anyone with admin, including turning it
  off, and that leaves no diff in the repository. Treat `code-scanning/default-setup` as part of
  the settings surface to re-verify, not as something the tree protects.

**Alert dispositions.** An alert closed without a code change is recorded here, with its reason,
so that dismissing it in the web UI is never the only record:

| Alert | Where | Disposition |
| --- | --- | --- |
| Use of a broken or weak cryptographic hashing algorithm (SHA-1) | `PasswordDigest.init(password:)`, `Sources/WatchwordHygiene/PasswordDigest.swift` | **Accepted, won't fix** (owner decision, 2026-11-16). The Have I Been Pwned range API is defined over SHA-1, so no other hash can be asked about, and the hash protects nothing here: only the first five hexadecimal characters (twenty bits) leave the device, and the rest is compared locally (`02-architecture.md` §13.2). Nothing else in the package uses SHA-1 except HMAC-SHA-1 for TOTP, which RFC 6238 defines. Dismiss the alert as "won't fix" with a link to this row. |

## 4. Repository and release integrity (T5, T6)

**[planned]** — these require repository-admin settings, not code. The `gh` commands,
in an order that does not lock you out, are in `08-repository-hardening.md`:

- Branch protection on `main`: require `Required checks`, the `ci.yml` job that fails unless
  `plan`, `linux`, `scripts` (the script tests and the action-pinning, mise-pin and mise-lock audits),
  `package-tests` and every `app-tests` leg succeeded, or `plan` showed the last two unnecessary
  (`08-repository-hardening.md` §5). It holds every job the API lists for its run attempt, leg by leg, to
  `completed` and `success`, and to a list of the jobs it expects, rather than trusting `needs.*.result`, which
  read `success` for a matrix job one of whose legs was cancelled before it ran (Z119, §3.2). Require review; no
  force-push; no deletion.
- Require signed commits on `main`, so a push with stolen credentials is distinguishable.
- Restrict who may edit `.github/` (a CODEOWNERS entry), because a workflow edit is code execution.
- Tag protection on release tags: the owner alone creates one, and nobody moves or deletes one
  (`08-repository-hardening.md` §7).
- The environment `release`, which holds the signing keys (T6) and which §4.1 rests on (`08-repository-hardening.md`
  §10.4).
- Secret scanning and push protection enabled.
- **[done]** CodeQL code scanning enabled via default setup (§3.4). Whether `Analyze (swift)`
  joins the required-check list is an open choice, recorded in `08-repository-hardening.md` §3.1.

### 4.1 Signed releases (T6)

`release.yml` runs when a tag `v*` is pushed (ADR 0013). Its rule:

> A build that carries the owner's signature is made only from a commit that is on `main` and whose `Required checks`
> passed, under a version above every published one, only after the owner approves that run, and the signing material is
> readable only by the steps that sign or upload, in a job that holds no write token. The job that can write a release
> holds no signing material and runs no repository code. A run that cannot prove any of this ends before a secret is
> read. Once published, a version's tag and files do not change.
>
> The approver compares it with the newest commit they approved, established by what only the owner can write. Nothing a
> write-role account can create (a release, "latest", a branch, a tag outside `v*`, a pull request's title or author)
> chooses it. Anything uncertain stops and asks them, and a comparison that rests on their answer says so.

Four things outside the workflow's file complete it. `08-repository-hardening.md` sets each up:

- **Who may create a tag `v*`: the owner alone**, by a tag ruleset with the rule `creation` and the owner as its only
  bypass. A second ruleset refuses to move or delete one, for everybody (§7).
- **What the approver reads** (§10.6): every line that changed since the last release *they approved*, shown by a copy
  of `review-release.sh` kept outside the repository. A tag runs its own commit's copy of `release.yml`, so a green
  `check` alone establishes nothing. The script takes the tags `v*` and `main` as GitHub lists them, and the commits by
  their hash. It requires the tag's commit to be on `main` and to have one run of `release.yml`.
  - The baseline is the newest release whose run has the owner's approval in GitHub's record, which nobody else can
    make. A newer tag without an approval stops the script until the owner answers for it, from a list of their own. It
    does not fall back to an older release by itself, because that can show *less*: a fault that one release mended and
    this one brings back is no change at all since the release before both. With no release approved, or an owner who is
    not sure (`--since nothing`), every file is shown.
  - **The record can be gone.** A write account can delete a run, and GitHub deletes a public repository's runs after 90
    days, or fewer if its settings say so
    ([GitHub](https://github.com/github/docs/blob/main/data/reusables/actions/about-artifact-log-retention.md), read
    2026-12-24; this repository's setting is unverified). So a missing run is a warning sign only for a younger release.
    The script cannot tell the age, since a write account can choose a commit's dates, and says so. The owner's answer
    stands in for a run that is gone, never against one that is there and shows a rejection or no approval.
  - Nothing in the commit or in the owner's git settings chooses how it is shown: a moved file is shown whole, a binary
    one as text, and neither `.gitattributes` nor a control character hides a line. The script's own lines carry a
    random word, so no file can imitate them.
- **What cannot be replaced**: the files of a published release and its tag, by [immutable
  releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) (§10.4). The
  same page says that the title and notes can still be edited, and so can which release is "latest". So neither is
  evidence of anything.
- **What a downloader can check.** Gatekeeper shows Apple's notarisation and the Developer ID signature, which is the
  evidence of the owner's approval. The attestation is evidence of where the zip came from, and only the command in
  `README.md` asks the whole question: with `--repo` alone an attestation of any workflow on any branch passes. The
  release's notes point to it, and hold no command of their own because they can be edited. It shows that a run of the
  `release.yml` at that tag, on that commit, stated this file's digest. It does not show that the commit is on `main`,
  that anyone approved it, or that the workflow at that commit was the reviewed one.

**[enforced]** by the workflow, and tested as it is in the file (`Tests/ScriptTests/test_release_workflow.py`,
`test_distribute.py`):

- **The commit.** `check` refuses a tag that is not `vMAJOR.MINOR.PATCH`, a commit that is not `main`'s or an ancestor
  of it, and one whose newest run of `ci.yml` on `main` (push, dispatch or schedule) does not hold one job `Required
  checks` that succeeded. It reads that run's jobs, never the commit's checks, so a check of the same name from another
  app or workflow is not looked at. A run that left the Mac jobs out counts, because its `Required checks` shows that
  the same tree passed them (`08-repository-hardening.md` §5). A request that fails, or a listing that is not whole,
  ends the run.
- **The version.** `check` refuses one that is not above every published release's, number by number, so an old version
  with a known fault cannot be shipped again as the newest. A release whose tag is not a version is named and ends the
  run, so an account that can write can stop every release with one called `foo` until the owner deletes it. It fails
  closed. A release that was deleted counts no longer, so a version below it is let through. GitHub lists drafts only to
  a token that can write, so `check` sees none; one was never published.
- **The environment.** `check` also refuses to go on unless `release` has the repository's owner as its one reviewer
  and admits the tags `v*` alone. GitHub makes an unprotected environment the first time a workflow names one that does
  not exist.
- **Who sees a key.** `sign-macos` and `upload-ios` alone are in the environment, and each secret is in the environment
  of one step. They run on a machine of their own, compile nothing and install nothing. `distribute.py` takes the
  secrets out of its environment before it starts a program, writes none to disk until the app has passed its checks,
  keeps their files at mode 0600 in one directory of mode 0700, and removes that however it ends; an `always()` step
  does it again.
- **What is signed.** The zip whose SHA-256 the build job gave. Its entries are checked before one is written: plain
  files and directories inside `Watchword.app`, no link, special file or mode, no path that leaves it, no two names a
  Mac would take for one, and a bounded number and size. It must hold one app with the version, build number, team's
  groups and icon asked for, and exactly two executables. Each profile must be the team's, for that bundle, of the right
  kind, unexpired and holding that very certificate, byte for byte. Each signature is read back, on the Mac again after stapling: whole, by
  that certificate's kind and team, with the hardened runtime and a timestamp, and claiming exactly the entitlements in
  `distribute.py`, which a test holds equal to `Apps/project.yml`. The app that ships is also read as `app:release`
  reads its builds, by the same function: no Debug-only marker, and no SQLite but the system's. For
  that, each architecture is taken out of each binary and read alone, and one that was not read fails the check.
- **What is printed.** What a tool prints is searched for the secrets, and no line of it, nor a path from the zip, can
  be read as a workflow command.
- **What is published.** The zip whose SHA-256 the signing job gave, if the tag still names the checked commit.
  `gh release create` refuses a tag that has a release, uploads to a draft and then publishes it, and nothing in the
  workflow edits or overwrites one. `publish` then reads the release back and ends in red if GitHub does not call it
  immutable: after the fact, because reading the setting itself takes `Administration`, which no workflow's token has.
- **Provenance.** `attest` makes the attestation above, with `actions/attest`, which `actions/attest-build-provenance`
  is now a wrapper of.

**What it rests on, and what is open:**

- **[planned]** The environment is the boundary: a changed `release.yml` in a tagged commit can leave `check` out, and
  cannot approve itself. So the reviewer, the tag rule, "no bypass for administrators", the two rulesets and immutable
  releases have to be set, and none of them shows in the tree. GitHub's published schema of an environment does not
  mention the bypass, though Google's client library reads one, `can_admins_bypass`. `check` refuses when that field is
  there and not `false`, and says so when it is absent.
- **[accepted]** A stolen token of a write account can merge to `main`: its pull requests need green checks and nobody's
  review. It cannot tag, approve or read a key. But what it merged is in the next release unless the owner sees it when
  approving (§10.6). That reading is the only control, and a careful attacker writes a change that reads well.
- **[accepted]** The version is compared once, when `check` runs. An approval can come days later, or to a re-run, so an
  older run that still waits can ship after a newer one. `review-release.sh` rejects it once the newer is approved, and
  nothing else does.
- **[accepted]** What the owner approves without reading it is not shown again: the next comparison starts there. That
  weighs most on the first release, which is too long to read whole (§10.6).
- **[accepted]** One person holds it all: whoever has the owner's GitHub session can push, approve and sign.
- **[accepted]** A leaked Developer ID certificate has to be revoked, and Apple then stops every copy signed with it
  from starting ([Apple](https://developer.apple.com/support/developer-id/)).
- **[accepted]** `security` takes the certificate's password as an argument, where other processes of the machine can
  read it. That is one reason the job runs nothing else.
- **Unproven.** Both apps' unsigned builds have passed on a Mac, with `mac-run.yml`'s `app:archive` gate, which for iOS
  also finds in `altool`'s help the options the upload is given. Nothing after them has been run: the stand-ins show
  what the scripts decide, not that Apple's tools and services answer as documented. Not seen yet in particular: the
  certificate that `security` reads back being the bytes a profile holds, App Store Connect accepting an `.ipa`
  made by hand, the filters of its `/v1/builds`, a re-run reading an artifact of an earlier attempt, what the release's
  `immutable` field says just after publishing, and that GitHub names a tag's run after the tag (if it does not,
  `review-release.sh` rejects every run).

## 5. Developer machines (T7)

**[convention]**:

- FileVault required; the repository lives on an encrypted volume.
- `swift build` on an untrusted branch is code execution (macros, plugins, `Package.swift` itself).
  Review `Package.swift` and `.github/` changes *before* building a branch from outside the team.
- Agent and editor configuration (`.claude/`, IDE settings) is not committed, so a committed config
  cannot change what a teammate's tooling does. If any of it is ever shared, it goes through review
  like code.
- No credential helpers that cache tokens in plaintext; no `.netrc` for GitHub.

## 6. Open decisions

| Decision | Why it is open |
| --- | --- |
| Full Public Suffix List vs. the embedded subset | The full list is a recurring third-party data dependency with a refresh obligation (T4). The subset covers the realistic cases with no update process. Needs an ADR before milestone 5. |
| Self-hosted runners | Would shrink the runner trust base but add a machine to secure. Since releases are signed in CI (§4.1), a Mac of the owner's for the signing jobs alone is the case worth weighing. |
| Reproducible builds | Would let a second party verify a release binary against source. Expensive on Apple platforms; worth re-examining at 1.0. |
| Rust core behind a generated binding | ADR 0001 defers it. Note that it would *add* supply-chain surface (crates, `cargo`, the FFI shim), which belongs in that ADR's trade-off. |
