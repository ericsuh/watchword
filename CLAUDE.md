# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Watchword is a native iOS/iPadOS/macOS password manager for a household, end-to-end encrypted and
synced through the user's own iCloud (or any file-based cloud). The repository is in the **design
phase**: `docs/` is the primary deliverable, and `Sources/` holds the milestone-0 pure modules, the
milestone-1 cryptographic core, milestone 2's local vault (`WatchwordStore`, `WatchwordKit`,
`WatchwordCommonServices`, `WatchwordAppleServices`), milestone 3's sync (`WatchwordSync`, and in `VaultSession` the
production keyring, multiple vaults, the device registry and enrolment over the transport), whose CloudKit and iCloud
Drive transports (`WatchwordAppleServices`) and sync driver (`WatchwordKit`) are not yet wired into the app,
milestone 4's sharing protocol core (`WatchwordSharing`) and its wiring into `VaultSession` and `SyncEngine`, milestone 5's portable AutoFill core
(`WatchwordAutoFill`) and an extension that fills a password over it (it compiles, its screen tests pass over a stand-in for the system's request, and it has not run in a signed app on a device), milestone 6's hygiene core (`WatchwordHygiene`), driven by the session, with its
device-local file store and `URLSession` transport, configured in the apps and run there by `BreachCheckDriver`, short
of background glue, and milestone 7's import and export parsers (`WatchwordInterchange`),
wired into the session with the encrypted Watchword archive, short of Credential Exchange calls; and the apps' screen
models (`WatchwordPresentation`). `Apps/project.yml` is the XcodeGen spec for the iOS and macOS apps, their
AutoFill extensions and the UI tests; the generated `.xcodeproj`, Info.plists and entitlements
are not committed. The account screens (vaults and sharing, devices, held-aside changes, the security report, import,
export and restore) keep their logic in `WatchwordPresentation`, tested on Linux; their SwiftUI views and XCUITests are
built and run on macOS and an iOS simulator by CI's `app-tests`.

## Commands

Every CI step is a `mise run <task>`, so the command in a failing step's name reproduces it locally. One-line tasks
are in `mise.toml`; the rest are scripts in `mise-tasks/` whose `#USAGE` header documents their flags
(`mise run <task> --help`, `mise tasks` for the list).

```sh
mise trust && mise install                             # once per checkout (XcodeGen, gh; on Linux Swift and SQLite; checksums in mise.lock)
mise run check                                         # ci.yml's package gates: lint, audits, tests (not ci:swift-version, CI's compiler)
mise run check:all                                     # ...plus both app test suites (macOS + Xcode only)

mise run build                                         # swift build, with this platform's SQLite (extra arguments are passed through)
mise run test                                          # Swift Testing + XCTest; fails unless both frameworks ran
mise run test --filter WatchwordGeneratorTests.PasswordGeneratorTests   # one Swift Testing suite, by type name
mise run test --filter WatchwordMatchingTests.ItemRankerTests   # one XCTest class; a filter matching no test fails
mise run test --coverage                               # also writes an llvm-cov report to coverage.txt
                                                       # a failed test is re-run once, alone, and reported; its pass counts only if
                                                       # mise-tasks/test/known-flakes.txt lists it, for 14 days (never an adversarial test); --no-retry
mise run test:adversarial                              # security suite only (a CI step of its own on Linux; on macOS `test` covers it)
mise run test:long --seed 1234                         # the nightly long randomised run; replay a nightly's seed (on its commit)
                                                       # --only-sync (its Linux job, built with -O) / --without-sync (its macOS job)
mise run test:scripts                                  # the repository's own scripts (workflow steps, app tasks, audits, cloud-setup.sh), against stand-in tools
                                                       # --without-compiler/--only-compiler: all but, or only, the module that compiles Swift
mise run test:mutate mutants.json                      # each mutant in a warm copy of HEAD in the user's cache, after its filter's
                                                       # baseline: KILLED/SURVIVED/BUILD-FAILED/TIMEOUT/ERROR; exits 0 only if every one was KILLED
mise run test:mutate --clean-slots                     # remove those copies (about 1.3 GB each; `mise run clean` does too)
mise run fuzz --max-total-time 60                      # libFuzzer over every target in Fuzz/ (--target <name>, --list)

mise run lint                                          # swift format lint --strict (alias fmt:check)
mise run fmt                                           # swift format --in-place
mise run audit                                         # dependency, portable-core, unsafe, strict-build, action-pin, mise-pin, mise-lock, known-flakes tripwires
mise run audit:portable-core                           # what a core source names and imports; its exceptions are lines of portable-core-allowlist.txt
mise run audit:known-flakes                            # fails on a known-flakes entry more than 14 days old (offline: by its date)
mise run audit:actions                                 # every `uses:` a 40-hex SHA; reads the workflows as YAML and refuses what it cannot read
mise run audit:mise-lock                               # every mise.lock entry has its checksum; the Swift and the SQLite versions agree
mise run build:strict                                  # -strict-memory-safety, warnings as errors
mise run ci:swift-version                              # this machine's Swift is the release mise.toml pins (Xcode's; on Linux mise's own)

# Apps (macOS only; mirrors the app-tests CI job). Each regenerates the project from Apps/project.yml first.
mise run app:generate                                  # xcodegen; refuses an XcodeGen other than mise.toml's
mise run app:build [ios|macos]                         # both by default; --configuration Release
mise run app:test [ios|macos]                          # both by default; --only-testing/--skip-testing <ids,…> (need a platform), --results, --simulator
                                                       # a failed test is retried once and reported; the pass counts only if the
                                                       # known-flakes list names it, for 14 days; --no-retry, --repeat <n>
mise run app:release [ios|macos]                       # Release builds, read for the Debug-only UI-test switch and the SQLite they load (a step of two app-tests legs)
mise run app:archive <ios|macos>                       # the unsigned Release archive a release is signed from, checked and zipped;
                                                       # --version, --build, --team
mise run app:diagnose [TestResults]                    # a failed run's summary, runner logs, crash reports; ends in STEP lines and "UI-test summary"
mise run app:screenshots [ios|macos]                   # the screenshot tour: Screenshots/<set>/*.png, index and a one-PNG contact sheet; --appearance dark, --device ipad
mise run app:test-keychain --team <ID>                 # real Keychain round trip, signed with your team (local only)
mise run clean                                         # .build, generated project, logs, result bundles
mise run ci:gate <gate> [--filter=…] [--platform …]   # one gate as ci.yml runs it, plus a failure summary: what mac-run.yml runs (app:screenshots and fuzz too)
                                                       # app:test --repeat=<n>: n runs, no retry (checking a flaky test's fix on a Mac runner)
```

The root `Package.resolved` does not govern an Xcode build, and Xcode writes none of its own for this project. So every
`xcodebuild` call in an app task is given `"${package_arguments[@]}"` (`mise-tasks/app/packages.sh`: one
`-clonedSourcePackagesDirPath`, `.build/app-source-packages`), and each task has Xcode resolve first and refuses to
build unless the git checkouts under that directory are exactly the packages and commits `assert-no-dependencies.sh`
names, unchanged (`--checkouts`); a failure prints what Xcode left there. A new task that runs `xcodebuild` sources
`packages.sh`, calls `resolve_packages` and `check_resolved_packages`, and passes the arguments on every call;
`test:scripts` fails one that does not. Xcode chooses the swift-asn1 version itself (so far the pinned one, docs/07 §2):
should it take another, the app jobs are red until `ALLOWED_PINS` and both `Package.resolved` files are bumped, which is
the bump's trigger and no flake. `swift build` and `swift test` never choose: `mise-tasks/swift.sh` holds them to
`Package.resolved`, and ADR 0006's guide says how a version is changed.

UI tests launch the app with `--uitest`, which (Debug builds only) swaps in in-memory ports and the KDF floor, and syncs
over an in-memory transport with `UITestPeer`, the rest of a household the test drives from a Debug-only Settings
section: a second device of the same account (it enrols with `WATCHWORD_UITEST_PASSWORD` from the launch environment,
and can rename items, change the password and write an implausible version) and another person's account that accepts
invitations, and that, at a vault sharing code session, types, reads out, scans and is scanned from Debug-only buttons on
the sharing screens themselves (the "(UI test)" buttons, `AccessibilityID.Debug.member…`), which also stand in for the
camera, so XCUITests drive the scan through the same `cameraScanned` entry the camera does.
A `--uitest` launch also has sharing over an in-memory key directory and sharing board, no auto-lock, a version-jump ceiling
of 16 (so the peer's version lands in the quarantine), breach checks answered in process by `UITestPwnedPasswords`, and
buttons that stand in for the system file picker (a sample CSV, the last exported archive). Account screens open from
Settings in sheets of their own, each with a Done button (`screen.done`). UI tests find elements by `AccessibilityID`
(`Apps/Shared/AccessibilityID.swift`, compiled into the UI-test bundles too); the identifiers are stable, so rename one
only with every test that names it. `ScreenshotTourTests` is the screenshot tour: one test per flow, its parts
(`testTour01…` to `testTour11…`, two digits so that XCTest's order by name is their numeric order, each from a launch
of its own with the setup its flow needs, and each under the same 600 s allowance as every other UI test), which between
them attach a picture of each major screen (`Screens.capture("name", in: app)`, numbered in capture order within a part
and again across the tour by `app:screenshots`, in the order of the part numbers; the app's window on macOS and the
screen on iOS). A new screen is one `Screens.capture` line where its part reaches it, with a name unique across the
tour; a new flow is a new part (`testTour<nn>…`, with `ScreenshotTourTests.parts` raised to match; `test:scripts` checks
the names, numbers and screen names). Capture after a tap or keystroke, or after waiting for the element that proves the
screen is complete, never after a sleep. `app:test` runs the parts as ordinary end-to-end tests; `app:screenshots` runs
them alone and writes `Screenshots/<set>/<NN-name>.png`, `index.md`, `index.html` and
`Screenshots/watchword-screens-<set>.png` (every screen in one picture), failing on a missing or blank picture or a set
in the wrong appearance. Only a complete set (every part's index present, every listed screen pictured) is written
there: anything less goes to `Screenshots/<set>-incomplete/`, whose index says first what is wrong, with what the
unfinished parts captured and XCUITest's own failure screenshots. `--uitest-appearance=light` or `=dark` (Debug only,
with `--uitest`) draws the app in that appearance whatever the machine's is; the task passes one for every set, so
`Screenshots/macos` is light on a Mac in Dark Mode. macOS UI tests also need "automation mode" enabled on the machine,
which needs an administrator; CI runners have it. Real Keychain round trips need a signed, entitled process, so
`swift test` and CI skip them.
`app:test-keychain` runs `SystemKeychainStoreTests` in the `WatchwordKeychainTests` bundle, hosted by a do-nothing app
whose only entitlement is its own Keychain access group, so a free Personal Team can sign it; the team ID goes on the
command line (`--team` or `DEVELOPMENT_TEAM`), never in `Apps/project.yml`, and xcodebuild runs with
`-allowProvisioningUpdates`. It sets `WATCHWORD_REQUIRE_KEYCHAIN`, so a missing entitlement fails instead of skipping.

Requires Xcode 27.0+ (Swift 6.4). Xcode 16 and Swift 6.0/6.1 are not supported (dropped 2026-12-10, by the owner's
decision to support only Xcode 27 and its Swift): there is no floor leg, no fallback for compilers that predate
SE-0458's `unsafe`, and code written around their type checker (typed steps, `Sendable` results) keeps its form but is
no longer a rule for new code. Both manifests declare `swift-tools-version: 6.2`, not 6.4: CodeQL's default setup builds
the package on GitHub's standard macOS image, whose default Xcode is 26.x (Swift 6.2/6.3), and a 6.4 manifest would fail
`Analyze (swift)` there (docs/07-supply-chain.md §3.4). 6.2 excludes every compiler older than SE-0458 (6.0/6.1); Swift
6.2/6.3 (Xcode 26) can still build the package but are neither supported nor tested. Raising the toolchain does not
raise the deployment targets (macOS 14, iOS 17). Other developer tools come from the project-level `mise.toml`, never
Homebrew or the global mise config; on macOS, Swift and swift-format come from the selected Xcode. CI's Mac jobs run the
same toolchain: Xcode 27.0 on macOS 27 (the `xcode-27` runner; GitHub keys macOS images by Xcode major, so there is no
`macos-27` label). **Linux's Swift is the release Xcode's Swift is** (`mise.toml`, `os = ["linux"]`; ADR 0012, D5), and
the two are bumped in one pull request with `.swift-version`, which `ci:swift-version` checks on both platforms.

### Xcode MCP server (local macOS sessions only)

In a local macOS CLI session, enable the Xcode MCP server and prefer its tools over shelling out:
`BuildProject`, `RunAllTests` / `RunSomeTests` / `GetTestList`, `GetBuildLog`,
`XcodeListSchemes` / `XcodeListTestPlans` / `XcodeListRunDestinations`, and the simulator and
debugger tools. It drives the same toolchain the Mac CI jobs use, surfaces structured diagnostics
instead of scraped log text, and will be the only practical way to run the XCUITest and AutoFill
extension suites once `Apps/` exists.

Do **not** rely on it in CI or in hosted/remote sessions — no Xcode GUI, no simulators, and no MCP
server there. Those environments use the `mise run` tasks above (plain `swift` and `xcodebuild`
underneath), which is why every workflow step stays expressible as shell. Keep it that way: an
MCP-only step is a step CI cannot run.

### Cloud sessions run on Linux, so some of this repository is invisible there

A Claude Code cloud session (claude.ai/code, `claude --cloud`, routines) is a fresh **Ubuntu 24.04
x86\_64** VM. `docs/09-cloud-sessions.md` is the setup runbook; the part that matters while working
is what the platform excludes. There is no Xcode, no simulator, no Apple SDK, and no Xcode MCP
server, and the base image cannot be replaced. So in a cloud session:

- `mise run build`, `test`, `test:adversarial`, `build:strict`, the `audit:*` tasks and `lint` all
  work — everything `ci.yml`'s two Linux jobs run. Run `.github/scripts/cloud-verify.sh` for the lot: it runs
  those same tasks with a pass/FAIL line each (`--quick` for build and tests only).
- The setup script installs mise and, with it, the Swift and the SQLite that `mise.lock` names, the same files as CI's
  `linux` job, and links Swift's drivers into `/usr/local/bin`. `cloud-verify.sh` starts by checking that this is the
  Swift in use: if it is not (a snapshot from before a bump), run `.github/scripts/cloud-setup.sh`, and never install
  one another way. Without a working `mise` it stops and says how to get one. mise's shims are not on `PATH` in the Bash
  tool, so run other pinned tools as `mise exec -- <tool>`.
- **Build only through the tasks, or `bash mise-tasks/swift.sh build|test <arguments>`**, which every task calls and
  which shows the compiler, linker and loader the one SQLite `mise.lock` names (ADR 0012, D3). A plain `swift test`
  takes the image's own SQLite and fails the suite "SQLite version", as it should: never change that version to get a
  run through. On Linux the script builds with mise's Swift whatever is on `PATH`. If either is missing it stops with
  the command (`mise install swift`, `mise install conda:libsqlite`). No task installs a tool and no install writes
  `mise.lock` (`mise.toml`'s `[settings]`); never set `MISE_LOCKED=0` to get past that.
- Anything importing Security.framework, LocalAuthentication, CloudKit or CoreGraphics does not compile, and
  `xcodebuild` is absent. The Keychain adapters and the PDF (`docs/02-architecture.md` §15) can be drafted there but
  **not** built or tested there. The SQLite stores, `WatchwordCrypto`, PBKDF2 and `VaultSession` do build and test, the
  stores against conda-forge's SQLite and not the one that ships; `import Crypto` is CryptoKit on Apple platforms and
  swift-crypto's BoringSSL on Linux (ADR 0006), so a Linux pass is evidence about the logic, not about what ships. Push
  the branch and dispatch `.github/workflows/mac-run.yml` on it (`mise run ci:gate`, `docs/09-cloud-sessions.md` §5) to
  compile and test it on a macOS runner; until a run passes, say so rather than reporting a layer as verified.
- The toolchain is Swift 6.4.0 (`.swift-version`), the release Xcode 27.0's Swift is and the one `ci.yml`'s `linux` job
  uses, but swift.org's build of it, and without CryptoKit or the Apple SDKs. A clean cloud build is evidence about the
  portable code, not that the macOS CI jobs pass.

If an agent needs the real toolchain, the answer is Remote Control on a Mac (`claude
--remote-control`), not a cloud session — that is the only arrangement with `xcodebuild`, a
simulator and the Xcode MCP server.

`WatchwordModel`, `WatchwordMatching`, `WatchwordGenerator`, `WatchwordEnvelope`, `WatchwordStore`, `WatchwordSync` and
`WatchwordInterchange` import only `Foundation`, `Testing` and `XCTest`, which is the sole reason they are testable on
Linux. Treat that portability as a property to keep: `WatchwordSync` reaches keys only through its `SyncKeyring` and
`RecordMerger` ports, and the day it imports CryptoKit, milestone 3 becomes Mac-only. `WatchwordKit`'s policies and
ports are portable too, and so are `WatchwordCrypto`, `WatchwordSharing`, `VaultSession` and `WatchwordAutoFill` through
swift-crypto (ADR 0006), and `WatchwordCommonServices`, its SQLite stores through `CSQLite` (ADR 0012), so nothing that
names a store needs a guard. (The protection class and backup flag its files take on Apple platforms come from the
`FileAttributePolicy` it is given: Linux tests that it asks, not what a file gets.) `WatchwordAppleServices` and its
test support are not: every file there but `AppBuild` is guarded
(`#if canImport(Darwin)`, `canImport(CloudKit)`, ...), so on Linux its suites are absent, not green; a list requires each on
macOS ("Tests"). Nor is `Apps/` (SwiftUI) portable, so keep views thin and put screen logic in `WatchwordPresentation`,
which is portable like `WatchwordKit`. `WatchwordHygiene` is wholly portable: it imports `Foundation`, `Crypto`,
`SecureMemory` and `WatchwordModel`, and its only way to the network is the `HTTPTransport` port, so the day it imports
`URLSession` its tests stop being able to say what leaves the device.

## Architecture

Read `docs/02-architecture.md` before changing anything security-relevant; its section numbers are
cited throughout the code. `docs/01-prd.md` requirement IDs (`F6.6`, `SEC6`, …) are the other half of
that vocabulary and appear in doc comments.

Sixteen shipped modules, plus test support. What each may depend on is ADR 0012's layers (below), checked in the
manifest by `assert-no-dependencies.sh`:

- **`WatchwordModel`** — pure data types (`Item`, `Field`, `ServiceScope`). No dependencies.
- **`WatchwordMatching`** — the AutoFill security boundary. Depends on `WatchwordModel`.
- **`WatchwordGenerator`** — password/passphrase/PIN generation, generic over `RandomNumberGenerator`.
- **`WatchwordEnvelope`** — envelope format, canonical CBOR, `EnvelopeContext` (the AAD), every check that
  can run before decryption, and KDF parameter validation. Does no cryptography itself.
- **`SecureMemory`** — `SecureBytes` (zeroising, page-locked key buffers), `ConstantTime`, the CommonCrypto PBKDF2 call,
  and the four system bindings with pointer-typed signatures (SQLite, `SecItemCopyMatching`,
  `LAContext.canEvaluatePolicy`, the PDF `CGContext`), `SharesExecutor`, for actors that run on one serial executor (the
  session and its hygiene engine), and `LockedValue`, a `Sendable` value behind a lock, for state a `Sendable` class
  must change where `Mutex` is not available (macOS 14, iOS 17). The only module allowed unsafe code (ADR 0001 and its
  amendments).
- **`WatchwordCrypto`** — Secret Key, 2SKD, KDF calibration, keyset, vault keys, HPKE grants, signatures,
  fingerprints, record sealing; device keys and signatures (`DevicePublicKey`, `DeviceSignatures`,
  `SoftwareDeviceKey`, `EnrolmentKey`), device IDs that commit to their account (`DeviceIdentifier`), the device
  registry (`RegistryEntry`, `DeviceRegistry.evaluate`), the
  published account header (`AccountHeaderObject`), `DeviceLocalKeys` (the hygiene reuse key and the key and
  record names of a device's unsynced local records), `HygieneKeys` (the binding key of a vault's synced scan
  results, from a vault key), and the encrypted Watchword archive (`AccountArchive`,
  `ArchiveKeyDerivation`; ADR 0008), and `ForkedGenerator` (IDs for work off an actor). Depends on `SecureMemory` and
  `WatchwordEnvelope`.
- **`WatchwordStore`** — the `RecordStore` port, `InMemoryRecordStore` and `ReadOnlyRecordStore`. Envelopes plus storage
  locations only; never keys. The database is `WatchwordCommonServices`'.
- **`WatchwordSync`** — milestone 3's portable half: object layout, the `SyncTransport` port with
  `InMemorySyncTransport`, the `SyncStoreMarker` port (which remote stores this device has seen, §7.2) with
  `InMemorySyncStoreMarker`, `PendingDownloads` (the version downloads the iCloud adapter has asked for), signed sealed
  segments and snapshots (`SyncPayload`, `SignedObject`), the `SyncKeyring`/`RecordMerger`/`SyncStateStore` ports,
  conflict-keeping `ItemMerge` over `ItemState` (the item as a state-based CRDT, `docs/10-sync-correctness.md`) and
  line-level `NoteText`, `ItemRecordMerger` (the one item merger, over an `ItemSealer`), `KindRoutingMerger`,
  `SyncEngine`, the `WriteJudge` port a shared vault's engine asks before it applies anything, `DeletionRecordingStore`,
  `AccountObjectLocation` (names of the account's own objects), and `AutoSyncPolicy` (when to sync, pure). Beside
  `SyncEngine`, the band sync prototype (ADR 0011 phase 1, not used by `VaultSession`): `BandSyncEngine`, `BandPayload`,
  `BandTransport`, and the `BandKeyring`/`BandRecordMerger` ports, for which `ItemSealer` also answers `admissionEpoch`
  and `admitItem`. Depends on `WatchwordModel`, `WatchwordEnvelope` and `WatchwordStore`; no CryptoKit.
- **`WatchwordSharing`** — milestone 4's protocol core for shared vaults: the signed membership chain
  (`MembershipRecord`, `MembershipRules`, `MembershipLedger`, `writePermission`, `writeStanding` and the
  `WriteCut`, `administratorStanding` for the vault's name, `status(of:)`), fingerprint
  verification (`FingerprintCode`, `VerifiedContacts` and its `VerifiedContact` token, `MemberKeyCheck`), vault sharing
  code sessions (ADR 0010: `SharingCodeStarter`, `SharingCodeJoiner`, `SharingCodeEvidence`, `ScannedSharingCode`,
  over the `SharingBoard` port with `InMemorySharingBoard`), both sides
  of an invitation, key grants (`KeyGrantCodec`, `grantSender`/`openGrant`), `LeaveRequest`, and rotation as data
  (`RotationPlanner`, `RotationPlan`, `PendingRotation`, `recordsToReseal`). Ports: `KeyBundleDirectory`,
  `VerifiedContactStore`. Depends on `WatchwordEnvelope`, `WatchwordCrypto` and `SecureMemory`; not on
  `WatchwordSync` or `WatchwordKit`; `WatchwordKit` depends on it (`docs/02-architecture.md` §8.8 is what an
  integration calls, §8.10 the integration as built).
- **`WatchwordHygiene`** — milestone 6's portable core: `PwnedPasswordsClient` (the k-anonymity range API) and
  `BreachedAccountClient` over the `HTTPClient` port, `TransportHTTPClient`, its one production implementation, over the
  `HTTPTransport` port (§13.8: the client decides what is sent, for how long and what counts as an answer; a transport
  moves bytes and decides nothing, so a new check goes in the client, the request's functions or the contract), the
  `PwnedRangeCache` port, `ScanSchedule`/`ScanLedger` (when to
  check, as a value), `StrengthEstimator` (zxcvbn-class, with embedded word lists), `ReuseIndex`, `ItemAnalyzer`,
  the `SiteDirectory` seam, `HygieneReport`, `ScanBinding` and `SyncedScanRecord`/`SyncedScanEvidence` (results
  synced with the vault, §13.9), and `HygieneEngine`, the actor the session drives between unlock and
  lock (`VaultSession+Hygiene.swift`). Depends on `WatchwordModel`, `SecureMemory` and `Crypto`; knows nothing of the
  session or the store.
- **`WatchwordKit`** — `VaultSession` (the actor every UI calls: create, unlock, quick unlock, lock, items,
  history, trash, password change, deletion, `sync()`, conflict resolution; vaults, move, copy and search in
  `VaultSession+Vaults.swift`; enrolment, devices, revocation and the account's objects on the transport in
  `VaultSession+Account.swift`; the upload after the sync store was reset, which only a screen calls, in
  `VaultSession+Reupload.swift`; import preview and commit, password-checked export and the archive in
  `VaultSession+Interchange.swift`), `UnlockPolicy`, `AutoLockPolicy`, `ItemCodec`, `VaultMetadataCodec`, `ItemSearch`,
  `EmergencyKit`, the ports (`KeychainStore`, `BiometricGate`, `WallClock`, `DeviceKeyStore` with the software
  `KeychainDeviceKeyStore`), the AutoFill extension's role and refusing ports (`AutoFillSession.swift`: `SessionRole`,
  `AutoFillUnlocking`, `AutoFillKeychain`, `RefusingDeviceKeyStore`, and `VaultSession.autoFillVault`, which composes
  them), and `VaultSyncAdapter`, the production
  `SyncKeyring` and `ItemSealer`
  (`VaultSession+Sync.swift`); the session's conformance to `WatchwordAutoFill`'s `CredentialVault`
  (`VaultSession+AutoFill.swift`); and hygiene (`VaultSession+Hygiene.swift`: `HygieneSettings`, the
  `DeviceLocalStore` port with `InMemoryDeviceLocalStore`, the sealed prefix cache, `runHygieneStep()`,
  `hygieneReport()`; `VaultSession+HygieneSync.swift`: the `scanStatus` record, `ScanStatusCodec`, `ScanStatusMerger`,
  writing this device's observations and matching other devices' against the items);
  shared vaults in `VaultSession+Sharing.swift` (the API a UI calls: verify, share,
  invite, accept, leave, change role, remove, rotate, status) and `VaultSession+SharingSync.swift` (the sync pass of
  §8.8, `sharedVerify`, and the `WriteJudge` that applies write cuts), over the `SharingStateStore` port
  (`InMemorySharingStateStore`; the database is `WatchwordCommonServices`') and `ShareAccessControl`;
  `SharedStreamIndex` and `SyncWriteCut` are the cut's bytes (`SharedVaultState.swift`); and `AutoSyncDriver` (the timer
  for `AutoSyncPolicy`, §7.9). Depends on `WatchwordAutoFill`,
  `WatchwordHygiene` and `WatchwordSharing`, never the reverse.
- **`WatchwordAutoFill`** — the credential provider extension's portable core (milestone 5): `CredentialProviderModel`
  (one method per request the OS makes: credential list, passwords, one-time codes, text to insert, passkey
  registration and assertion, save and generate password, credential-update reports), `ReleaseGate`, `TOTP`,
  `PasskeyAuthenticator` and `PasskeyPRF`, `RelyingPartyID`, `PasswordRules`, `CredentialIdentityPlanner`, and the
  ports `CredentialVault`, `CredentialIdentityPublisher` and `AutoFillClock`. Depends on `WatchwordModel`,
  `WatchwordMatching`, `WatchwordGenerator`, `SecureMemory` and `Crypto`; not on `WatchwordKit` (`VaultSession`
  conforms to its port) and never on AuthenticationServices.
- **`WatchwordCommonServices`** — the services that are the same on every platform: `SQLiteRecordStore` (the App Group
  ciphertext database; `readingExisting:` for the extension), `SQLiteSyncStateStore` (`sync.sqlite`, beside it) and
  `SQLiteSharingStore`; `FileSyncTransport` (a directory, §7.3); `FileDeviceLocalStore` (the `DeviceLocalStore` port's
  files, §13.8) and `FileSyncStoreMarker` over it; `FileStagingFiles` (the `StagingFiles` port's files, §14.1); and the
  `FileAttributePolicy` port, which each of them but `FileSyncTransport` takes, with no default, and asks by purpose
  before it creates a file or directory (§6): never name a protection class or a backup flag here. Depends on the core
  modules whose ports it implements and on `SecureMemory` (`SQLiteConnection`); no core module depends on it, and it
  depends on no other service module.
- **`WatchwordAppleServices`** — Apple adapters: `SystemKeychainStore`, `LocalAuthenticationGate`, the Emergency Kit
  PDF, the App Group paths; `URLSessionTransport`
  (hygiene's `HTTPTransport`, with no way to turn its hardening off); `CoordinatedFileSyncTransport` with
  `SyncFolderPresenter` (iCloud Drive, §7.3) and
  `CloudKitTransport` over the `CloudKitDatabase` seam (`SystemCloudKitDatabase` forwards to `CKDatabase`; §7.2);
  `AppleFileAttributePolicy` (which class and backup flag each purpose gets, §6); `ProductionComposition`, the factory
  the app gets its services from, and the only maker of that policy;
  `AutoFillServices` (the extension's vault) and `AppBuild`
  (the Keychain service name and version string the app and the extension share). In the package rather than `Apps/` so every CI gate covers
  them. Depends on `WatchwordCommonServices`, `WatchwordKit`, `WatchwordPresentation`, `WatchwordSync`,
  `WatchwordHygiene` and `SecureMemory`.
- **`WatchwordInterchange`** — import and export of other password managers' formats (milestone 7): `CSVReader`/
  `CSVWriter` and `PasswordCSV` (1Password and Apple Passwords CSV), `OnePUX`, `CredentialExchange` (CXF 1.0), the
  `ZIPArchive` reader and `Inflater` they need, `ImportAssembler`, `ArchivedItems` (an archive's decrypted items into
  drafts), `StoredItemSize`, `DuplicateDetector`, `InterchangeGuide`. Depends on `WatchwordModel` and
  `WatchwordMatching`; Foundation only, no keys, files or clocks. `WatchwordKit` depends on it, never the reverse.
- **`WatchwordPresentation`** — the apps' screen models: one main-actor `@Observable` model per account screen
  (`VaultsModel`, `SharedVaultModel`, `InvitationModel`, `AcceptInvitationModel`, `DevicesModel`, `QuarantineModel`,
  `HygieneModel`, `ImportModel`, `ExportModel`, `EmergencyKitModel`, `TrashModel`, which dates only what the purge will
  take), `ItemDecisionModel` (trash, archive and a conflict's choice, one at a time, and what needs saying of one, on
  that item's screen or, once the person left it, in the list), `UnlockModel` (the password, and the Secret Key where
  the device has none; what is typed goes at success, at any lock, at sleep, after the idle timeout and with the screen,
  never merely for leaving the app, §10), `ItemEditorForm` (what the person changed, to the place it was read
  from, as `ItemEdits` applied to the item opened and by no other way out; a part in conflict is not edited, §15),
  `FieldDisplay` and `ConflictDisplay` (the one place that says what a screen shows or copies of a field: never read
  `Field.value` in a view, a passkey's is its private key, Z291) and `AppScreenModel` (which screen the app shows and
  all it keeps of the vault, stored in one place and never across a lock, over `VaultListing`; add nothing of the vault to `AppModel` itself; the unlock screen
  over a locked vault only, Z281: a new call that may bring the vault onto the screen runs in `underWay`, a new way to
  open it goes through `open`, from the unlock screen nothing else shows it, a new window's `start` included, and
  `alreadyUnlocked` never counts as an unlock; a caught `locked` goes to `ScreenContext.foundLocked`, never straight to
  `didLock`), over a `ScreenContext` (the session, and the app's activity and lock hooks), `AutoFillRequestModel` (the
  AutoFill extension's screen and the life of a request, §9.3, over `AutoFillVault`), the `StagingFiles` port and
  `StagingSweeper` (the one folder files are written into for the file mover, Z80; the models name a purpose, never a
  protection class), `BreachCheckDriver` over
  `BreachCheckState` (runs the breach scan while unlocked, §13.8), `ScreenPrivacy` and `RevealedSecrets` (when revealed
  secrets are hidden again, F5.7, Z95), and the wording (`ErrorWording`, `SyncSummary`, `InterchangeWording`,
  `SharingCodes`). Depends on `WatchwordKit` and the modules whose types it shows; `WatchwordPresentationTests` drives
  it over real sessions on Linux. It decides nothing about security: every refusal stays in `VaultSession`, and the
  model words it. What must go with the keys and is stored after an await (a sync's summary) is stored only if no lock
  came between, by the session's own count (`VaultSession.lockCount`, moved in `lock()` itself; `LockSignal.mark`,
  `unchanged(since:in:)`), never by the signal's generation alone, which moves only when its watch runs (Z188).
- **`WatchwordTestSupport`** — `SeededGenerator`, `RepeatingGenerator`, hex helpers, the nightly knobs, and the
  fakes (`FakeKeychain`, `FakeBiometricGate`, `FakeClock`, `FakeDeviceKeyStore`, `TestVault`, whose
  `enrolledDevice` enrols a real second device over the transport; `RegistryFixture` for hand-built registry
  entries; for sync `FakeSyncKeyring` over a keyed checksum that is not cryptography, `FakeItemMerger`,
  `SyncTestClient`, `SimulatedServer`, `ResettableSyncTransport` (a store that can be reset as a CloudKit zone is,
  and records every create), and `SyncTransportContract` (the transport contract, run against every
  transport but two doubles); for the band prototype `BandHousehold`, `BandTestClient`, `HostileBandTransport`, the band
  fakes and `BandTransportContract`; for AutoFill `FakeCredentialVault`, `FakeCredentialIdentityPublisher`,
  `AutoFillHarness`, `SteppedAutoFillVault` (stopped at any one call) and the S1 to S4 items in `AutoFillFixtures`; for hygiene `FakeHTTPClient`, which records every
  request, `RecordingPwnedRangeCache`, `SimulatedPwnedPasswords`, `HTTPTransportContract` with the hostile server it
  scripts (`HTTPScriptServer`, played by `ScriptedHTTPTransport` and, under a real `URLSession`, by
  `StubURLProtocol`), and `HygieneSessionFixture` (a session with hygiene on); for sharing, with real keys, `HostileSharingStore`,
  `SimulatedMember` (the reference for the integration's sync pass, §8.8), `SharingHousehold` and `ForgedRecord`, an
  encoder of its own for records the module would never sign; for imports `ZIPFixture` and `DeflateFixture`, which
  build the archives and streams no real writer produces); and the store, sync and transport fixtures that the core's
  suites share with `WatchwordCommonServicesTests` (`StoreFixtures`, `SyncFixtures`, ...), and
  `FileCreationAudit` (that every file made was named to the policy first). Test targets only; not a
  product, and no production target may depend on it. It names no service module.
- **`WatchwordAppleServicesTestSupport`** — the fakes of what `WatchwordAppleServices` talks to, for the two test
  targets that run it: `FakeCloudKitDatabase`, made only through `FakeCloudKitDatabases`, whose `unrecognisedQueries`
  every suite that uses it asserts is empty after each test (its `deinit`). As test-only as `WatchwordTestSupport`.
- **`WatchwordCommonServicesTestSupport`** — `FileAttributePolicyContract` and `RecordingFileAttributePolicy`, which
  name the common services as `WatchwordTestSupport` may not. As test-only.
- **`WatchwordLinuxServices`** — the stand-ins a Linux build's tests use for what only a platform has: so far
  `NoFileAttributePolicy`, which protects nothing, and `CorelibsURLSessionTransport`, hygiene's transport over Linux's
  `URLSession`, in the module's one guarded file. As test-only: no product, no app and no shipped module may use it.

`docs/02-architecture.md` §15 maps each module to its milestone; §14 describes import and export as built; §7.5
describes sync as built, §7.6 the vault side (keyring, saves, state, conflict UI), §7.7 vaults, the account's objects
on the transport and enrolment, §7.8 the device registry (and what revocation does not do), §7.9 automatic syncing,
§7.10 starting again after the store was reset;
`docs/10-sync-correctness.md` is the model of an item as a CRDT and the argument that sync converges;
`docs/03-implementation-plan.md` milestone 3 lists what is still open (sync in production builds, a run of the
transports and of the conflict-copy and reset adapters against real CloudKit and a real iCloud Drive container (on a Mac
they have run over fakes and local folders only), `CKSyncEngine`, the Secure Enclave device key, `UITestPeer`). §8
describes sharing as built, and milestone 4
what is open there (`CKShare`, the key directory's adapter, the UI). §13 describes hygiene as built, and
milestone 6 what is still open (the live service, a setting to turn the checks off, background glue). §14.1 describes
import and export through the session and the encrypted archive as built; milestone 7 lists what is open (file
protection and the screens, Credential Exchange, restoring an archive's vaults as vaults).

### The core and platform services (ADR 0012)

`docs/adr/0012-platform-ports-and-linux-ci.md` is the decision and its `-guide.md` the exact rules (D1 to D8). The
Linux CI jobs ("CI", below), SQLite on Linux (D3), and the service modules with the check of what may depend on what
(D1, slice 4a) are built, as are the record of which implementation runs which contract (D2, slice 4b-1), the
file attributes with the one factory of production services (slice 4b-2), the staging files (4b-3), the network
(4b-4), the check of the core's sources (4d-1), and the contracts of the sharing, contact, device-local and marker
stores with the conformance suite of the primitives (slice 5a); the Linux stand-in for the Keychain, the contracts of
the Keychain, biometric and device-key ports (5b) and the composition test (5c) are **not built yet**, and the pull
request that builds each updates this file. These rules bind new code
now, and a change may not move old code away from them:

- **The core** is every module but the services (`WatchwordCommonServices`, `WatchwordAppleServices`,
  `WatchwordLinuxServices`), `SecureMemory` and the test support. It carries no platform conditional: no `#if` but
  `#if DEBUG` around a test seam, and no `#available`.
- **The layers**, held in the manifest by `assert-no-dependencies.sh`: a core module depends on core modules,
  `SecureMemory` and swift-crypto alone; `WatchwordCommonServices` on the core and `SecureMemory`;
  `WatchwordAppleServices` on those three; a new regular target is refused until it is put in a layer there. Four
  targets are for tests alone, `WatchwordTestSupport`, `WatchwordCommonServicesTestSupport`,
  `WatchwordAppleServicesTestSupport` and `WatchwordLinuxServices`: no product offers one, no other
  regular target depends on one, and `yaml-audit.py` refuses each as a product an app links.
- **The sources are held to this too**, by `mise run audit:portable-core` (in the `linux` job): a tripwire over the
  names it knows (D8.6 says what is left to review). An effect or an undeclared import is refused outright. A system
  clock, generator, identifier or sleep, an `any` cast, reflection, Foundation's own tables and `#if DEBUG` (never with an
  `#else`) need a line with a reason in `portable-core-allowlist.txt`: take the value as a parameter first. A new target
  or directory of `Apps/` needs a class in the script, and an app source that imports no platform framework belongs in
  the core or on the list.
- **Effects only through ports**, passed as parameters or constructor arguments: no container, singleton or global. A
  default argument may supply a system clock, random source or identifier, never a platform service.
- **Decisions live in the core**: vault reads and writes, sync, sharing, auto-lock, hygiene. Services and `Apps/`
  perform and translate. A bug that a core test on Linux could have caught belongs in the core.
- **Ports are thin**: the fewest operations the platform must supply. Validation, ordering, conditional writes and
  retries are written once, in the core.
- **Write as if it will be verified** (D8.6): total functions and typed errors, deterministic output, types that rule
  out invalid states, named invariants, explicit state machines, laws as property tests, bounded loops, no reflection.
- **Primitives are used directly**, never injected: `SecureMemory`'s portable API, `Crypto`, Foundation's value types.
  The list is closed (D8.2).
- **A new port that a platform implements comes with a contract**: one shared suite that every implementation (test
  doubles aside) runs, as `SyncTransportContract` does. What an implementation cannot meet is declared with its reason
  (`ContractDeclaration`, never left out silently): `unmet` is still run, as a known issue, and `manual`, which nothing
  here can show, names its case in `docs/manual-tests/` and is not run. Every type in `Sources/` or `Apps/` that
  conforms to a port with a contract (`enum <Port>Contract` in test support) has an entry in
  `mise-tasks/test/contract-runs.txt`, `run` or `exempt` with the reason, and the unfiltered `test` fails where the
  list, the sources and the run's `contract-ran:` and `contract-declared:` lines differ. The run an entry stands for has
  no condition; one against the real service may be opt-in beside it (`realCloudKit`).

### `WatchwordHygiene` invariants

- Only five hexadecimal characters of a password's SHA-1 ever leave the device, in
  `GET https://api.pwnedpasswords.com/range/XXXXX` with `Add-Padding: true` and the `User-Agent`. The hosts are the two
  constants of `HygieneHost`; `HTTPSURL` has no public initialiser. Never add a configurable host, follow a
  redirect, or put anything else in a request. That is a statement about each request. Across a vault's weekly
  checks the service holds a linkable set of prefixes, its size, its changes and which belong to one item
  (`docs/02-architecture.md` §13.1): never describe the checks as telling the service nothing.
- A response that could not be read is an error, never "not breached": the parser's bounds (bytes, lines) fail closed
  and counts saturate. Suffix comparison (`PwnedRange.result`) scans every entry without branching on a match. The
  breached-account response is bounded *while reading* (entry 2,001 ends the read); never decode a whole array and
  count afterwards.
- **Only while keys are resident (ADR 0005 and its amendment).** `HygieneEngine` keeps everything derived from a
  password in one optional that `lock()` clears, and `lock()` then calls `PwnedRangeCache.lock()`, which empties the
  in-memory cache: the set of prefixes is password-derived and must not outlive the keys, in memory either. Every
  hashing entry point checks the optional, and a scan re-checks the lock epoch after each suspension (the client
  again after its cache write), so a lock during a request wins and nothing is cached or recorded. `PasswordDigest`,
  `ReuseToken`, `ReuseIndex`, `ItemAnalysis` and the report are not `Codable`: keep them that way.
- What survives a lock is `ScanPacing` (token bucket, backoff) and nothing else: it is not password-derived, and
  dropping it would let each unlock forget `Retry-After` and start a new burst. It names no item. A scan that a
  lock interrupts writes to it and to nothing else (`recordInterrupted`): requests sent are charged, and a refusal
  that came back after the lock still backs off.
- Unlocked to locked always empties the prefix cache, whichever call did it: `unlock` over an unlocked engine is
  `lock()` first, and a cancelled `unlock` ends in `lock()`. Do not add a path that drops the resident state
  without `client.lockCache()`.
- **`lock()` must never queue behind the vault.** `unlock` is `async`, analyses one item per turn and stops when it
  finds the engine locked or its task cancelled; until it returns, `next` waits, `scan` is `.busy` and `report`
  throws. Do not add a synchronous loop over every item to the actor. The session zeroises the keyset *before*
  calling `lock()`, never after.
- **Stale copies are refused.** The engine remembers the highest version of each item it has seen; an older copy (or one
  from before a trash, an archiving or a deletion) changes nothing: `update` returns `false`, `scan` returns `.stale`. A
  scan whose item changed while its requests were in flight records nothing. The one way past it is `replace`, for a row
  the store holds in place of the one shown without being newer: a shared vault's take-out rebuilt the item (S47; the
  session tells them apart by the row's version *and* device, and keeps an item taken out from being forgotten until its
  replay has run), or the item was forgotten, trashed or archived and is back at the version it had (`update` answered
  `false`). Before either, the session asks the store once more and takes in only the very row it read; a row the engine
  did not take in is never noted as known.
- "Clear" is about every password in the item: more than 16 password fields is `incomplete`, and two password
  fields sharing an ID share the worse result. An unknown result is never "not breached".
- The prefix cache and the `ScanLedger` are password-derived (which prefixes; breach counts; bindings). They are
  persisted only sealed, per device, unsynced. Nothing here writes to disk. The cache is **partitioned by vault**
  (`PwnedRangeCache` takes the partition, `HygieneEngine` passes the item's vault): a cache hit costs no token and
  scan times are synced, so a range fetched for one vault must never answer another's check (Z88). Sealed range
  records are padded (`encodedPadded`, Z89).
- **Synced results only postpone, never hide** (owner decision 10; ADR 0005, amendment of 2026-11-16; §13.9). Results
  and scan times are also synced, as `SyncedScanRecord` (kind `scanStatus`, beside the item, never an item version or
  history entry), a join of each device's latest observation. Every result is under a `ScanBinding` (a keyed digest of
  item and password, never a bare hash), so a changed password is never covered by an old result. This device's own
  results come only from its sealed ledger, never back from a synced record. A synced "not found" is a check and
  nothing more: times beyond `clockTolerance` ahead are ignored and the rest count as no later than now, and synced
  checks stand in for this device's own for at most `maximumSyncDeferral` (`ScanLedger.deferred`, ended only by an
  own check). A breach found elsewhere is shown (`breachSource`) and remembered (`ScanLedger.reported`) until this
  device's own later check. An item that still exists keeps all of that while trashed, archived or without a password
  (`ScanSchedule.setAside`), or while its row does not open or no vault lists it (`unlock(keeping:)`, `setAside`); only a
  permanent deletion forgets it (N1), and then on disk too: what `prune` or `forget` drops marks the ledger changed, and
  the session stores it at once, one write at a time (`storeChangedScanLedger`; never write the ledger another way).
  What a check comes back with, a failure too, is recorded only for an item still to be checked, and a result only for
  the passwords it was about. "Not among the items read" is no evidence that an item is gone, only a store that holds no
  row of it, and no take-out of it before or after the store was asked, is (`existingItems`). `PasswordBreachEvidence`
  is the one place the report and the schedule weigh results: don't read results anywhere else.
- Nothing password-derived or identifying prints: digests, tokens, prefixes (`hex` is the accessor), assessments
  (the exact estimate is internal; a rank names a common password), analyses, ledgers, addresses, URLs
  (out through `absoluteString`, `path` and `foundationURL()`) and header values (through `HTTPHeaders`' subscript and
  `fields`, and `HTTPTransportRequest.Header.value`) all have redacting descriptions and mirrors. A new
  type that holds any of these needs the same.
- The breached-account lookup sends an identifier, so it takes an `IdentifierDisclosure` and nothing schedules it.
- Time is a parameter and jitter an injected generator: no timers, no `Date()`, no sleeping, in the module or its
  tests. Every request is paid for in `ScanSchedule`'s token bucket, including the several an item with several
  passwords makes. An item whose check failed goes to the back of the queue, and a new weekly pass begins a week
  after the last began whether or not it finished: one range the server refuses must not stall the rest. Which
  items failed is in the ledger (`ScanLedger.Failure`), never in memory only: it must outlast the backoff, across
  locks and restarts, so the session stores `ledger()` after a failed scan too. A remembered time further ahead
  than the policy could have set it (a clock put back) is overwritten in `distrustFutureTimes`, not merely
  bounded when read; a new stored time needs a line there.
- The estimator analyses 64 scalars, keeps one match per stretch, and looks words up by walking a sorted table of
  scalar arrays (`WordTable`): never build or hash a `String` per stretch (hashing non-ASCII text normalises it, a
  denial-of-service on a shared vault), and anything that makes its cost depend on the password's full length is
  one too. A cover costs `k! ×` the product of its parts, without zxcvbn's `10000^(k-1)` bonus, which rated
  `Spring2026!` strong; keyboard zigzags and parallel columns are single patterns. Explanations never quote the
  password.
- **The apps' driver asks and decides nothing** (`BreachCheckDriver`, §13.8): one step at a time, across a lock and an
  unlock too; when the last answer's wait is over, or at once when the vault was changed (what is sent is the schedule's
  to say). A lock ends its timer and never waits for it, and the request in flight is left to end, never cancelled (that
  reads as a failure and buys a backoff). Locks are numbered (`lockEvents()` yields `lockCount`): one heard of after the
  next unlock stops nothing. It never records activity, and nor does the report's `refresh()`; `runHygieneStep()` starts
  no check once the idle timeout has passed (`lockDue`, for the driver a wait, never a stop: only a lock ends the
  asking), and locks nothing itself.
- **`VaultError.locked` from a hygiene call means a lock**, because the app shows its unlock screen for it. An engine
  that could not be started, or that refuses a call with the vault open, is `hygieneUnavailable`, and the next call
  tries again, once. Hygiene missing or failing must never keep the vault from opening. A row that does not open is
  counted (`Totals.unreadableItems`) and set aside (`setAside`), never skipped in silence, nor left in the schedule,
  where it holds up every other check.
- No sentence of `HygieneModel` may claim more than was done: "Nothing needs your attention" (`isClear`) only when every
  item was read and checked, "nothing is waiting" only when the schedule said so, and a scan that a failure, its bound
  or a due lock ended is worded as that. The headline counts what the sections list. Archived items are out of use like
  trashed ones (`HygieneEngine.isInUse`): neither checked nor listed, never the one without the other. The report and
  Check Now's result are stored only under a `LockSignal` mark.
- The Mac app alone has `com.apple.security.network.client`. `yaml-audit.py` names every entitlement and each target's
  one entitlements file: two targets that generate one path are signed with the same thing.

### `WatchwordInterchange` invariants

An import file is hostile (adversary A7); `docs/02-architecture.md` §14 is the description. Before editing:

- Limits are enforced before or while the cost is incurred (`InterchangeLimits`; an initialiser can tighten one, never
  loosen it). A file ends in one `InterchangeError`; a bad entry is skipped or degraded and listed in the
  `ImportReport`. Never drop, change or refuse something without a line in the report, on import or on export
  (`ExportReport`, `ExportSupport`).
- Per-entry and per-file limits do not bound their product, so the import as a whole has budgets
  (`maximumTotalFields`, `maximumScopeDerivations`, counted in `ImportAssembler.add` before an entry is built, and
  `maximumTotalStoredBytes`, the drafts' stored-size estimates summed as each is kept, Z81). A new
  per-entry cost needs a place in one of them. CSV rows are streamed (`CSVReader.forEachRecord`), never held beside
  the drafts. A draft is measured as the vault will store it (`StoredItemSize`, checked against `ItemMerge.stamped`
  and `ItemCodec` by the adversarial suite): if the stored form of an item changes, that estimate changes with it.
- A merge never widens (`DuplicateDetector`), here or in a file exported afterwards: scopes, sign-in fields and
  `url` fields from a file reach an existing item only through `MergeChoices`, one host or field at a time, and an
  accepted URL stays a website (`InterchangeMeta.websiteType`) only where the merged item is scoped to its host. A
  host a merge adds that would hide or stand beside another account, or resembles a saved site, also needs
  `MergeChoices.confirmedHosts`, checked by the session (`checkMergedHosts`, Z75), never by the screen alone.
  Don't add an "accept all", and don't make `merged` add any of them by default.
- An export never widens either: `ExportSupport.websites` is the one place that decides what a format writes as a
  sign-in URL, and it writes none for a host that none of the item's scopes covers: no website field (reported as
  `websiteNotScoped`), and no URL for a scope that excludes its own host (`scopeRestrictionOmitted`). A URL stands for a
  scope on its own host or its apex only where that scope covers the URL's host
  (`ScopeDerivation.websiteHosts(of:among:)`). Over any number of exports, imports and merges an item gains no host that
  none of its scopes covered, but a `www` host's apex, once, and what the person accepts in a merge. Don't let an
  exporter put some other `url` field where a format keeps an entry's sites.
- Every format hands its entries to `ImportAssembler`, the one place drafts are made: IDs from the injected generator
  and the vault ID from the caller, never from the file; a URL becomes a scope only through `ScopeDerivation`
  (`HostNormalizer`, then `ScopePolicy`) and otherwise stays a `url` field with a warning (a URL that says more than
  its host is also kept as text beside its scope, and `ExportSupport.websites` writes it back); TOTP values go through
  `OTPParameters`, passkeys through `PasskeyCredential`. Don't build an `Item` in a format's parser. The one scope
  an import adds that no URL named is the apex beside a `www` host (`ScopeDerivation.apexScope(beside:)`, one label,
  through `ScopePolicy`, reported as `apexScopeAdded`, opt-out with `ImportOptions.matchApexOfWWWHosts`); don't
  strip further, and it reaches an existing item only through `MergeChoices` like any other. An apex is never itself a
  `www` host: an export names it, and an apex of an apex would add a host nobody saved at each export and import.
- The ZIP reader validates every member and decompresses only the one asked for. Nothing is extracted to disk, nested
  archives are never opened, and anything with two readings is refused. Don't add leniency to "support" a real-world
  archive without an adversarial test for what the leniency admits.
- JSON is walked one item at a time (`JSONReader.readBoundedValue`); don't materialise a document. No
  `JSONSerialization`: its behaviour differs between Linux and Apple platforms.
- Invalid UTF-8 is refused, never repaired. Cells and fields are data in both directions: an import takes a cell
  exactly as written and every export writes the stored value unaltered (RFC 4180 quoting only). Nothing
  neutralises spreadsheet formulas, on export or import (owner decision, 2026-11-16: the CSV is not for spreadsheets;
  `InterchangeGuide` warns instead). Don't add an apostrophe, and don't strip one.
- Checks on names, cells and URLs work on bytes or Unicode scalars, never on `Character`s and never through
  Foundation's string searches or white-space sets: to `split` and `hasPrefix`, a slash followed by a combining mark
  is not a slash (`../` + U+0301 passed as a name until review caught it), and `whitespacesAndNewlines` is each
  platform's own and holds U+200B. Use `UTF8Text.trimmed`; for what a person types, `EnteredText`
  (`docs/02-architecture.md` §15).
- Searches over an entry's fields, URLs or sections use sets or dictionaries: a file can make any list long, and the
  fuzz and adversarial suites assume linear work.
- Exporters return plaintext bytes and a report and do nothing else. Password re-entry, file protection and the OS
  Credential Exchange calls belong to the session and the apps.
- The fuzz harness is its own package (`Fuzz/`) so the shipped manifest never mentions it. The package is built only
  by `mise run fuzz`; `test:scripts` compiles `Fuzz/Sources/WatchwordFuzz/Mutate.swift` alone with `swiftc`, so that
  file imports only Foundation and Synchronization. libFuzzer's entry point in
  `Fuzz/Sources/WatchwordFuzz/LibFuzzerEntry.swift` is the one pointer outside `SecureMemory`, and both tripwires hold
  it there. A new parser of hostile bytes gets a target in `FuzzTarget` and a seed in `Fuzz/Corpus/<target>/` (the
  fallback refuses a corpus directory with no file in it).

### `SyncEngine` invariants

- Objects are created, never overwritten; each device writes only its own stream. Never add an "update" to
  `SyncTransport`. Transports stay thin (§7.2, §7.3): they map names to storage and the provider's failures to
  `SyncTransportError`, and decide nothing about trust. CloudKit saves only new records with
  `.ifServerRecordUnchanged`; the iCloud Drive transport creates under file coordination, counts a not-downloaded
  placeholder as existing, and hands over (never resolves) `NSFileVersion` conflicts and renamed copies. An error with `stopsSync` stops a
  sync where it stands like `unavailable` (catch `let error as SyncTransportError where error.stopsSync`, never
  `.unavailable` alone), and the report carries it (`transportFailure`); `syncAll` then hands it to the remaining
  vaults (`transportStopped`), so one sync asks a stopped transport once. A failure of one object is never
  `unavailable`: it is `objectUnreadable` (or another per-object case), refused alone, so one broken record cannot stop
  this device publishing. A CloudKit zone this device has seen (`SyncStoreMarker`) and then finds missing is
  `storeReset`, never recreated by a sync: the person may have deleted it. Adapter listings and waits are bounded
  (`listingTooLarge`, coordination deadlines).
- **After a reset nothing is uploaded again unasked** (§7.10; owner decision 2026-11-17: re-upload, "but ask the user
  first"). Three signs, each good only for stopping and asking: the transport's `storeReset`; a store that lists none
  of the registry entries this device retains although its sync state says it has published or merged a log
  (`syncAccountObjects`, `hasSyncedBefore`: reported as `storeReset`, and nothing is published, the account's objects
  and new edits included; an item or description another device ID wrote counts as having synced, and a device move
  keeps the fact in each state it starts over, signed, as `SyncState.syncedBefore`, with the old state's
  `storeResetSuspected`, which in such a state only the device's own hand-on ends, V49: a one-shot signed bit,
  `SyncState.startedOverByMove`, that the hand-on clears, never "no hand-on held", which collection undoes, V52); and the engine's own (`SyncState.storeResetSuspected`: an object of its own missing at a
  listing *before* merging, and something merged that nothing listed stands for; sticky until the store stands for
  everything again). While suspected and unanswered the engine writes no snapshot, elected or owed, and collects
  nothing. **A replay never begins without a listing or while a reset is suspected** (`replayPostponed`): it would
  forget `published` and `merged` in front of a log that is gone. The one upload is
  `VaultSession.reuploadAfterStoreReset(confirming:)`, called by a screen on the person's yes with the
  `ReuploadPlan` they were shown: `SyncTransport.startStoreAgain` (the only call that recreates a store; never call
  it from a sync, a timer or `AutoSyncPolicy`), then one sync with `handingOn`, in which each of the account's own
  vaults that holds what the store lacks writes one snapshot of everything it holds. Never restart a sequence number
  and never reuse a snapshot name (`highestOwnSnapshot`); never forget, overwrite or delete local state on a reset;
  never put the stash, the quarantine or held-aside versions in that snapshot (with a stash it covers this device's
  own stream and revoked streams only); never upload a shared vault from one member's device
  (`ReuploadRefusal.sharedVault`: a snapshot has no segment for a write cut to be judged by).
- **Conflict copies** (§7.5; owner decision 2026-11-17). A provider can hold several copies under one name
  (`listWithCopies`, `fetchCopies`; `FileSyncTransport` attributes `N 2.wwe` to `N 64.wwe` to `N`). The transport
  chooses none and resolves none; never add a "pick the winner" or a conflict resolution to a transport, and never let
  a device remove another device's copies (they go only when the author collects the object: `delete`). The engine
  checks each copy alone (container, kind and context, signatures; identical bytes are one copy), stages every copy
  that verifies together (`StagedObject.alternates`), and re-checks each at merge: none verifying refuses the name
  alone; one is used; several are *all* merged in a vault of one account — a position's copies are opened all or none,
  acknowledgements take the pointwise minimum, snapshot coverage the maximum — and **refused in a vault with a judge**
  (`conflictingVersions`: a write cut binds one digest per position; do not merge there without a rule for the cut).
  A copy found under a position already merged is applied late, like a stale snapshot's entries, never by moving
  `merged`. A device whose own stream forked owes a snapshot (`SyncState.handOnOwed`) and collects nothing before it
  is written. What was examined is remembered by count (`SyncState.examinedCopies`), and a name is examined whole or
  not at all (`maximumCopiesPerObject`, `maximumCopiesPerSync`): check the sync's bound before a name, never inside.
  A vault with a judge never stages a name with copies it has not examined whole: with the bound spent it leaves it
  unfetched (`copiesLeftUnfetched`, V59), and with a copy unread or past `maximumCopiesPerObject` it refuses it for
  now (`objectUnreadable`, V61); the stream waits either way. Flagged names are examined by name, those a stream
  waits on first (V64).
- Download needs no keys and checks signatures before staging; merge re-verifies staged objects and checks kind,
  context, AEAD, then payload, in that order. A stream is merged strictly in sequence: never skip a gap.
- A segment carries only its author's versions, and each record envelope's own context must match its entry
  before anything is applied. Record versions above `maximumVersion` or jumps beyond `maximumVersionJump` are
  quarantined (U5); a jump is measured against what the pass has merged (`retryOutOfReach` tries again, lowest first,
  what was refused on the way, and a pass cut short leaves `SyncState.retryUnfinished` set so the next sync replays,
  Z33; an entry whose retry fails stays aside, Z36), and a device that holds nothing of a vault with no judge takes the
  snapshots it starts from as its baseline (Z25). Never merge from the quarantine itself: it is a local file.
- **Never lose data (PRD F7.6, F7.7).** `ItemMerge` is a multi-value register per group: a value is replaced only
  by one written *knowing about it* (its `GroupStamp.seen` vector contains it); concurrent values all stay, in
  `Item.conflicts`, until the person edits the group or calls `ItemMerge.resolve`. Notes merge line by line
  (`NoteText`). Merges never shorten a history; quarantined versions are kept, up to a cap per vault and per writing
  device, past which a version is not kept on this device and the report counts it (`quarantineFull`, Z27: the
  quarantine is found by lookup and never reread; sizes are summed without overflow, Z39), and the state remembers
  whose (`SyncState.quarantineDropped`, Z38): no ordinary snapshot while it names a trusted device, and a replay once
  there is room; for a version the store refused for a crowded digest, only once the quarantine holds fewer entries
  than it did then (`SyncState.quarantineCrowded`, Z147), never at every sync. A permanent deletion carries an
  erasure summary and removes only what its author had seen; anything else is kept, trashed
  (`Item.keptAfterDeletion`). Every discard is the person's: a permanent deletion, `ItemMerge.resolve`, and the 30-day
  trash purge (F1.5). Sync can leave an item in the trash that nobody chose to discard, so the purge removes only
  `Item.isTrashedByPerson`: a trash written knowing every edit the item holds, with no concurrent restore, and not a
  version kept after a deletion. Item history is never pruned (F1.4).
- A version must contain its predecessor: `ItemMerge.stamped` on every save (it also keeps `modifiedAt` monotonic).
  The clock records *edits* only; a merge result is sealed through `ItemMerge.written`, which sets the version and
  nothing else, so devices that merged the same edits hold the same state. The long simulation diverged each time one
  of these was broken.
- **The merge is a join, and must stay one** (`docs/10-sync-correctness.md`): `ItemMerge.merge` is commutative,
  associative and idempotent on whole items, on any metadata, and every update (`stamped`, `resolve`, `settle`)
  contains the version it was made on. Every component of `ItemState` is a semilattice — registers (the values no
  other supersedes, where "supersedes" is strict coverage of the stamps' vectors), field order (`Item.fieldOrder`,
  last-writer-wins), note lines (`NoteText.join` per ID, removals unioned), history (union, and per entry the union
  of its writers), retained values less what `Item.discards` (a set per group) covers. Never drop a value at merge time for any reason but a value that supersedes it (not even an
  equal one), never truncate, and never order by anything but `CanonicalWriter` bytes — each of those was a
  convergence bug (Y18, Y22). A change here runs `LongRunningItemMergeLawTests` and
  `LongRunningItemMergeExhaustiveTests`, whose asserted counts change only for a reason you can state.
- Sync metadata is a writer's claim. Every item is read through `ItemState.init` (`ItemMerge.canonical`): no count
  above the row's version, no value under a group it does not belong to, repeated identifiers joined. Do not read
  `revisions`, `conflicts` or `noteLines` of a stored item any other way in merge code.
- An edit of a group that holds a conflict moves the conflicting values to `Item.retainedValues`; only
  `ItemMerge.resolve` (an explicit choice) discards them, and records what it had seen in `Item.discards` so they
  stay discarded.
- **Every part of an item names the write that made it** (`docs/10-sync-correctness.md` §9): values by their stamps,
  lines by their IDs, a line's removal by `NoteLine.removedBy`, a history entry by `ItemHistoryEntry.writtenBy`, a
  discard by `ItemDiscard.revision` — set by `ItemMerge.stamped` and `resolve`, never taken from the caller; one that
  names none is read as the row's own (`ItemState.init`). A new part of the state must name its writer too and be
  covered by `ItemMerge.attributedValues`, or a shared vault's judge cannot hold a late write's use of it aside.
- A permanent deletion, applied to a version it does not cover, is one write by the deleting device at the
  tombstone's revision (`ItemMerge.settle`, from the `ItemErasure` the tombstone carries): the same on every device,
  never a fresh edit per device. Several deletions of one item are several such writes (`ItemErasures`, their set),
  never one write claiming what another deletion had seen; a version is erased when they had, between them, seen all
  of it. The engine passes the latest tombstone's stamp (`resolveErasure(_:of:above:)`), never a version that depends
  on the copy in question: the merger believes no summary naming a later row (Y28) and writes a kept version above
  that stamp and the row, through `ItemMerge.written`.
- Deletions are explicit (`DeletionRecordingStore`), never inferred from a missing row, and a pending deletion
  counts as an erasure while merging. Its tombstone is signed *before* the deletion commits and recorded after
  (`SyncStateStore.prepared`, Z28): never add a step that needs keys between the commit and the record. The outbox
  compares rows with `SyncState.published`, not `known`, and a version found in the log under this device's name
  counts as published only if it is the row the device holds, and a deletion only if it is this device's own, pending
  or published at that stamp, never because no row is held (Z29, Z35, Z138).
- A record can be erased more than once. A device remembers the join of every erasure of a record
  (`RecordMerger.joinErasureSummaries`; for items the union of `ItemErasures`, stamped with the later stamp) and
  judges versions against that, so arrival order decides nothing. A pending
  deletion is done only when this device published a deletion at or after its stamp *and* the join already holds
  what it had seen; never skip one because another device's erasure, or this device's own earlier one, is stamped
  later (W13, W18).
- The next sequence number is never below the highest object of this device's own stream that carries this device's
  *own* signatures (`SyncKeyring.verifyOwn`; in a shared vault once another member's device could verify there, S33, Z30, and since Z157 none can),
  and comes from nothing else: never from a listed name (anyone can create one, Z24), a staged row (Z39), or a
  snapshot's coverage beyond what the stream can have got (Z21). Publishing is held back (`ownStreamUnverified`) only
  where the state could be behind the stream: no own object listed (`Listing.ownAnchored`, Z31), and an own-stream
  object at or past the next number that cannot be told from this device's own, or, for a device whose signed state
  says it published there, a trusted snapshot's coverage or segment's acknowledgement of its stream reaching the next
  number (Z32, Z139, Z145), the latter only where the vault's log is collected (`maintainsLog`; a shared vault collects
  nothing, so there it guarded nothing and could hold a device for good, Z154). A name shown not to be this device's own is evidence of nothing, and a device that never
  published is held by no claim: either brought back a hold nothing could end. One exception moves the number, never
  holds it: where the log is kept whole, a device of this account's own (`SyncConfiguration.ownStreamWitnesses`, not
  revoked) whose snapshot or acknowledgement says it merged this stream at or past the next number puts the next
  publication above that claim (`push`, `witnessedFloor`; saved only once published), since those numbers were used and
  removed (round 5's L-M2, Z159); never take another account's word for it (Z154). It never counts the numbers between
  as merged: `merged[self]` moves only with a publication that follows on from it, so what the stream holds there is
  merged in sequence once listed (a lagging listing, Z163).
  `push` never writes beyond `maximumSequence`. Every listed snapshot is merged; a segment is collected only once
  every other stream acknowledges it and a listed snapshot covers it, lowest first, a contiguous listed run that starts
  above what this device collected already (`SyncState.collectedThrough`, Z149) and stops at the first number the
  listing lacks, and never this device's own genuine head (what it published or verified as its own), whatever names
  are listed above it (Z135; the anchor rests on that order).
- A failure of local storage is a `StorageFailure` (`RecordStoreError`, `SQLiteConnection.Failure`) and stops a sync;
  never let one reject the object being merged or downloaded (Z39, Z142).
- A record ID that a record of another vault holds on this device costs that entry alone (`SyncReport.collided`,
  kept in the quarantine): never reject an object, or stop a stream, for it (Z22).
- Store writes and deletions name the row they read, bytes included (`RecordExpectation.row`,
  `StoreChange.conditionalDeletions`), because the merger awaits. A version number names no row: never add an
  expectation of one.
- Every object carries two signatures over `name ‖ 0x00 ‖ envelope` under `SignatureDomain.logSegment`: the
  account key's and the writing device's own (`DualSignature`). `verify` accepts only a device the registry holds
  as registered and not revoked; while locked it uses the Keychain's `accountSigningKey` copy and registry anchor,
  and with no trusted key or registry every object is refused (`trustedKeyUnavailable`).
- A revoked device (`SyncKeyring.retiredAuthors`) is not read, not waited for by garbage collection or snapshot
  election (Y6), and what a device had merged from it is handed on in a snapshot of that device's own. Snapshot
  entries are always merged, stale coverage or not: merging is idempotent, and that snapshot may be the only carrier.
- One engine per vault; a vault's log carries items, the vault's description and the items' synced scan results
  (`scanStatus`), each merged by its own merger (`KindRoutingMerger`). Never let a record of one kind reach another
  kind's merger. A new kind needs a line in `SyncSettings`' default `schemaVersions`, the merger table, the shared
  vault's `attributedValues`, `takeOutWhatNoLongerCounts`, `sharedInventory` and `resealSharedVault`.
- A record kind is critical or ignorable by its raw value (ADR 0009: 10 to 127 ignorable, never renumber; choose a
  new kind's value by that rule). An ignorable kind the engine does not carry is kept aside byte for byte with the
  device whose object carried it (`SyncStash`, its own row, saved once per sync, signed by the session under
  `SignatureDomain.syncStash` and bound to the vault, device and `SyncState.stashGeneration`; a row that does not
  verify, parse or match is never taken as empty: the log is replayed. Capped overall and per author; past an author's
  share dropped and recorded against it, past the vault's cap recorded against nobody (`crowdedOut`), and replayed from
  the log once carried) and the stream merges on. Only the writer's own word, or the same carrier's, keeps a kept
  entry from being kept again. A
  device holding entries carried by a trusted device writes no ordinary snapshot, only the one it owes a revoked
  device's work, covering revoked streams alone; what a revoked device carried is forgotten except its own versions,
  which hold nothing back and survive a replay. The same goes for the quarantine: while it holds a version a trusted
  device wrote, no ordinary snapshot (`snapshotWithheldForQuarantine`, Z26). `stashUnsaved` makes a sync after a
  crash replay the log. A critical
  kind stops the stream at the object, skips nothing and sets `requiresNewerVersion`. Never let a stashed entry reach
  the store or a merger except through `processStashed`, which drops any critical kind (only A8 can plant one). In a
  shared vault nothing a held-aside segment carried is kept, a trusted device's kept entries are judged by the replay
  (never processed from the stash), and a revoked device's kept tombstone is held aside (`admitsErasure` has no
  segment to judge it by).
- Pending deletions in the state store are signed by the session (`AuthenticatedSyncState`,
  `SignatureDomain.pendingDeletion`); one that does not verify is ignored, so a row planted in the file erases nothing.
- The state row is signed too (`SyncState.authenticator`, `SignatureDomain.syncState`, bound to the vault and the
  device, Z20): its erasures become this device's signed tombstones and its merged vector signed coverage, so a row
  the session did not sign is no state and the log is replayed. A field added to `SyncState` goes into
  `authenticatedBytes` (appended only when set, as `retryUnfinished` and `quarantineDropped` are, so that older rows
  still verify). One exception, accepted because neither form had shipped (V55): a restore's `restoredUnpublished`
  count is written, even at zero, ahead of the copies' and the reset's fields whenever they follow, so rows this
  branch saved before the merge with PR #23 that carry any of those fields no longer verify and read as no state
  (`restoredAndResetFieldsApart` pins the layout). Read and save the row through the session's `syncState`, never
  `syncSettings.state`, wherever what it says is acted on (a state saved raw reads back as none, Z184).

### `WatchwordSharing` invariants

- **The owner is fixed in this version** (never removed, never re-roled), and **the administrator set changes only in
  records the owner signed**: adding, removing or re-roling an administrator and deleting the vault are owner-only
  (`MembershipRules.authorise`). The fork rule and "nobody can be locked out" both rest on these two; do not add an
  operation that breaks either. Ownership transfer is wanted in a future version and needs the design in
  `docs/02-architecture.md` §8.9 (a later format version; "owner" read per state; transfers counted first by the fork
  rule), not a new case here.
- **A later format fails closed** (§8.9): `MembershipRecord.laterFormat` reads the prefix every later format keeps,
  and a record of one that extends a held record and verifies under the owner of the state it follows stops the
  ledger there (`continuesInLaterFormat`: chain cut, no proposals, plans or own writes). Keep the prefix, the trailing
  signature and `maximumLength` stable, or a future version's records become junk to this one, which then carries on.
- A record is verified against the state *before* it, and the signer's key comes from that state, never from the
  record. Cheap checks first, then the signature, and only then anything the record brought with it (a new member's
  bundle, a leave request). The member list in a record must equal the previous list with the operation applied.
- A removal or departure always names a vault key ID the chain has never used; nothing but those and `rotateKey`
  changes the key (principle 5; ADR 0007: rotation re-encrypts, there are no per-item keys).
- **The ledger is a grow-only set of valid records, and the accepted chain is a pure function of it**
  (`MembershipLedger.resolve`): records that lose a fork are kept (`branches`, bounded, persisted), `ingest` only
  ever adds, never throws for count and never depends on order or batching. A change that makes the result depend on
  the order of arrival breaks convergence; `LongRunningMembershipForkTests` is the property test.
- **Fork rule**: most owner-signed records on the path, then most records, then the lower hash where two such
  paths part. Owner-signed first, because a hash-only or length-only rule lets a former administrator rewrite history
  from before their removal (S1); length before hash, so a record signed on a stale head and released late displaces
  nothing built since (S18, S19).
- **Removal wins**: a removal on a losing branch whose signer may still remove that member is owed
  (`owedRemovals`): the member's writes count only as far as that record's cut, `recordsToReseal` is empty, and
  any device that may sign it
  plans it again. Everything else that loses is proposed again by its author (`status(of:)`); a device ingests
  before it proposes and never publishes a record that is not `awaitingPublication`. **Except an addition its own
  branch went on to undo** (`wasUndoneOnItsBranch`, Z43): that is let go, never replayed alone, and if the key that
  branch wrapped to the member is the accepted head's they are in `exposedKeyHolders`: `recordsToReseal` is empty,
  `pendingRotation` says so, and an administrator's device rotates. Both are functions of the records held, and both
  believe a branch only as far as accounts with standing on the accepted head signed it, with the key matched by the
  record that introduced it, on the accepted chain, never by its ID (Z53, as S29 for owed removals).
- A record's hash covers its signed content, not its signature; candidates sharing a hash are each examined until
  one verifies (S3, S4). Every object *name* ends in a digest of the whole object, signature included, so nobody can
  take a predictable record's name (S20).
- Cheap checks, then the signature, then anything that costs work: unsigned junk costs one signature check, and no
  examination is bounded by a count that junk can fill (ledger candidates, grants, leave requests).
- **Vault sharing codes** (ADR 0010, `docs/02-architecture.md` §8.4). A pin comes only from evidence a device
  checked: a completed session (`SharingCodeEvidence`, made only by `SharingCodeStarter`/`SharingCodeJoiner` after a
  typed code or a scan matched, naming the keys it is about and the account it is for), a scan, or the full code typed.
  There is no "the person says they match" (`comparedByEye` is gone; raw value 3 is reserved and a pin carrying it is
  ignored): never add a bare "yes". Each side looks the other's bundle up **once, before its own nonce is public**, and
  the starter reveals **once, for the one reply it holds**; never re-read the reply slot or the directory afterwards.
  The transcript hashes `accountID ‖ X25519 ‖ Ed25519`, never a bundle's self-signature (randomised on CryptoKit). A
  session lives in the actor's memory only, runs one step at a time (`busy`), checks the lock before anything reaches
  the board (`beforeReveal`, `beforeReply`), and `lock()` drops it. A session never replaces a pin on its own; the
  person's choice replaces one only to keys the named vault's chain lists or, with no vault named, if no shared vault
  here lists the account with other keys (`replacePinFromSharingCode`). An invitation through a
  session is accepted only once its owner is pinned by the invitee's own check: nobody vouches for an owner. A scanned
  code reaches the session only through the screens' `cameraScanned`, from the live camera. People compare accounts by
  the **account check** (`SharingCodeWording.accountCheck`, four groups of the fingerprint) that every step of every
  session screen shows for its own keys, never by a short prefix of an account ID, which its holder chooses (V34). An
  invitation `invite` issued is kept outside the run until delivered (`issuedSharingInvitations`, V35).
- Nothing is wrapped to, and no chain is anchored on, a bundle that is not a `VerifiedContact`; only
  `VerifiedContacts` makes one. Keep that typing, as with `NormalizedHost`. Wrapping to the bundles a chain lists
  (a rotation, `makeGrant`) takes a `MemberKeyCheck` made on the current head, which only
  `MembershipLedger.checkMemberKeys` makes: a member whose listed keys differ from the pin is refused.
  (`MemberKeyCheck.unchecked` is for `WatchwordTestSupport`; no production target calls it.)
- **Evidence names the keys it is about** (Z40): the key directory is asked again between a lookup and a pin, so
  every kind of evidence is checked against the bundle being pinned (`fingerprintMismatch`): a typed full code, a
  scanned code, a session's `SharingCodeEvidence`. Z40's `comparedByEye(shown:)` is gone with the comparison by eye
  itself (ADR 0010, V15). Never add evidence that is a bare "yes", and never pin a bundle fetched after the one checked.
- Bundles are compared with `hasSameKeys`, never `==`: Ed25519 signing is randomised on CryptoKit, so the same keyset
  gives a different self-signature each time. A Linux pass cannot show a mistake here.
- A grant's vault, key ID and recipient come from its storage location, and its sender must be the one account
  `grantSender` names: the signer of the record that entitled the recipient to that key. Not "any administrator".
- Read-only and "former member" are client rules, not cryptography (F4.5). `writePermission(for:)` is for a
  device's own writes; for anyone else's, `writeStanding(of:)`: everything an account signed while it may write
  *now*, and once it may not, exactly what is inside the `WriteCut` of the record that ended it. That record (a
  removal or departure of a member who could write, a change to read-only) and no other carries a cut, signed, so
  every device applies the same one **whenever it heard of the record**: a write outside it is taken out again by a
  device that had merged it, held aside, and never published on (S28). "Judged when merged, merged for good" is the
  rule this replaced; do not bring it back, and do not judge a version only by who signed its envelope (it may
  carry another account's work). The cut's bytes are the integrator's (§8.8 says what they must bind).
- **Only the owner and administrators name a shared vault** (PRD F4.7; owner decision of 2026-11-17, §8.7). For a
  description ask `administratorStanding(of:)` as well as `writeStanding`: every description of an account that holds
  the role *now* (so one written before a promotion counts once promoted, as S12 for writes; do not try to judge by
  when a write claims to have been made), of a former administrator exactly those inside the cut of the record that
  ended the role, of anyone else none. So **every record that ends an administrator's role carries a cut**, the
  demotion to read-write included (`MembershipRules.accountWhoseWorkIsCut`); that cut bounds descriptions only, and a
  member who may still write keeps `writeStanding == .mayWrite`. Do not replace the cut with "administrator now":
  it would undo an administrator's renames on every device the day their role ends. Changing which records may
  carry a cut is a format change once anything is released (§8.9).
- While a removal is owed, the displaced record's cut is believed only if that record and the one holding the cut
  were signed by accounts that could sign them on the accepted head; a former administrator's dead branch decides
  nothing about a member's writes (S29).
- An invitation to a vault the device ever held continues that ledger (`accept(…, continuing:)`); it is never
  rebuilt from the store (S26).
- Local state is signed by the account's own key and re-verified on load (pins, the saved ledger, a rotation plan);
  a plan's object names and the account it removes are derived again from its signed contents. One that does not
  verify is ignored or refused.
- Every signature here uses `SignatureDomain.membership`, and every signed message starts with its own magic
  (`WWMR`, `WWLR`, `WWCP`, `WWML`, `WWRP`). A new signed message needs a new magic.
- Every parser is bounded and exact (size before copying, counts before allocating, one canonical encoding); the
  module imports no `WatchwordSync` or `WatchwordKit`, and its transport names live under `sharing/`, outside what
  the sync engine lists.

### `VaultSession` invariants

- Nothing unlocks on a boolean. `BiometricGate` reports enrolment only; quick unlock needs the Keychain to release
  the Local Unlock Key, that key to open the wrapped AUK, and the AUK to open the keyset. Keep it that way.
- A refused quick unlock *deletes* the Local Unlock Key; it is not merely ignored. An attempt is counted in the Keychain
  **before** the prompt is shown and taken back only when the released key has opened the keyset (Z7): never move the
  count behind the read, which does not return if the app is killed. The state is another process's too: read it with
  nothing awaited before the count is written, and reset the count only in a state read again after the prompt that is
  still the same enrolment (`unlockKeyID`); never write back the state read before the prompt. Both writes are
  `KeychainStore.replace`, which never adds: through `store` a count brings back a quick unlock turned off since the
  read. Only `enrolQuickUnlock` stores a state. `passwordChangePending` is asked again as the last await before the keys
  are installed, after `invalidateRegistry()`. The count is no compare-and-swap (§10 states the limit): never describe
  it as exact.
- **The AutoFill extension's session changes nothing it shares with the app but the attempt count, deletes nothing, and
  opens nothing the app would refuse** (`VaultConfiguration.role`, §10 "The extension's session"). A new step of an
  unlock, or a new write below `trustedAnchor`, `status()` or `credentialSnapshot()`, goes behind `role == .app`; a new
  refusal the app makes after `install` (in `reconcileAccountObjects`) needs its read-only equivalent before it, in
  `refuseRolledBackHeader`. The role leaves out one check of `UnlockPolicy`, the biometric domain state, which differs
  between processes; never another, and never in the app. Four calls throw `notAvailableInAutoFill`; every other write
  is refused by the ports alone. The refusing ports are the second layer: never put the session behind them itself, and
  test the role over ports that refuse nothing (`TestVault.autoFillSession`).
- **One request, one vault, one answer** (`AutoFillRequestModel`, §9.3). Each request opens a locked vault of its own
  and is ended by taking its `Run` away first (`takeCurrent`), reply and all: after every `await`, check
  `current === run` (and `run.step` where a list was involved) before touching the screen or answering, and lock the
  vault an unlock opened too late. Lock before every answer (Cancel during an unlock alone answers first) and before any
  screen with nothing to choose; only a list holds keys. A replaced request is never answered. No way on after a refusal,
  no page's address or account in a description, no "recently unlocked" between requests. The extension's
  targets are held to a list (`EXTENSION_*` in `yaml-audit.py`), and every file its sources lead to is held to imports
  and names (`test_autofill_extension.py`): a new capability, product or import is a change to those lists, in the same
  pull request as what answers it.
- A Keychain item is replaced in place, never deleted first (`SystemKeychainStore.store`): the other process may read it
  in between, and "absent" means something. The update names the item's protection, which it would otherwise keep from
  the old item. Only the Local Unlock Key is deleted and added, so that it is bound to today's enrolment. A new
  `KeychainItem` is decided in `isReplacedInPlace`.
- **Which vault is Personal is the header's to say, not the row's** (Z5): both unlock paths call
  `requirePersonalVaultBinding` before a key is installed, and the Personal vault's key is never one that
  `arrivedByGrant`. A new unlock path does the same.
- **The device's own header first** (Z1, `openAccount`). A typed password is tried against the header this device
  has before anything else, and never against a candidate when it opens that or when `ignoringPasswordChange` is
  set, with an entered Secret Key as with the stored one. Candidates are pending changes only, one attempt per
  authoring device, those whose registration the followed checkpoint sealed first (Z13); a fork is followed only from
  an unlocked session, with the password the device follows re-derived under its own header
  (`followPasswordChange(by:current:password:)`, Z8, Z14). Never try a candidate ahead of the trusted header, and never
  adopt one whose branch revokes this device. Both derivations run off the actor (`AwayWork.unlockDerivation`,
  `.candidateDerivation`).
- **A header ahead of the anchor is no step of this device's unless the Keychain named it** (Z9). `adopt` and
  `rotateCredentials` commit through `commitOwnStep`, which writes the intent (credential entry, SHA-256 of the
  header row) into the anchor first; decisions read `trustedAnchor`, which completes or drops it. Never move an
  existing anchor from what the file holds, and never decide on `readAnchor` directly.
- The actor is re-entrant across `await`: after every suspension, re-check the lock epoch (`requireKeys(since:)`)
  before touching key material, so `lock()` always wins.
- **What would lock an open vault locks one that is being opened** (Z280). A call that installs keys begins with
  `beginOpening()` before its first `await`, which returns the epoch it may install in, looks once more with
  `requireStillOpening(since:discarding:)` just before it installs them, and ends with `requireNoLock(since:)`;
  `handle(_:)` judges events in between as for an open vault, idle time excepted. A new way to open the vault does the
  same. The biometric prompt makes the app inactive: never map that to an event. A quick unlock's attempt whose write a
  lock overtook stays counted: never take a count back but in the reset after the keyset opened (Z7).
- Read contexts come from the store row, and a decrypted item's `id`/`vaultID`/`version` must equal the row's.
- Scopes are checked with `ScopePolicy` in `save`, whatever the UI sends (and in `resolveConflict`). A host a save
  adds is judged against `SavedSites` (what the gate ranks among, every vault): one that resembles a saved site or
  cannot be read by eye is refused (`hostsNeedConfirmation`) unless the call names it in `confirmingHosts` (F11.7,
  Z61). It is recognised only by the person's own vaults or the item's own (`standing(…, inVault:)`, Z76): pass the
  item's vault wherever a host is about to be added. `ItemEditorModel` asks; a view that skips it is refused all the
  same. `saveCredentialItem` judges the same way (`confirmingHosts`: only a host whose warning the model's sheet
  showed, Z78): no caller answers for every host.
- The vault owns sync metadata: every write goes through `ItemMerge.stamped` and commits conditionally on the row it
  read (`commitItem`); a caller's `revisions`, `clock` or `conflicts` are never trusted. The session's deletions go
  through `writer(for:)` (`DeletionRecordingStore` when sync is configured); the engine writes to `store` directly.
- The sync adapter holds the session, never a key; every key operation re-enters the actor and throws
  `SyncKeyringError.locked` after `lock()`.
- A save is a compare-and-swap: `write(expecting:)` checks the item it opened and commits conditionally on its row.
  `save` refuses a draft whose `version` or `clock` is not the stored item's (`versionConflict`, Y29, Z285);
  `saveCredentialItem` requires absent or the item the model read. Never let a stale editor's draft through
  `ItemMerge.stamped`.
- **A decision applies to what the person was shown, and a commit to the row it was decided on** (F7.7, §7.6 and its
  table; Z282 to Z285, Z287). A call that carries out an answer about an item and discards something, then or later
  (`deletePermanently`, `trash`, whose stamp the purge acts on, `restore`, `resolveConflict`), takes a
  `ShownItemVersion` (version *and* clock, since a shared vault can hold another row under the same number). Never add a
  form without it to `Sources/` (`WatchwordTestSupport` has one of `trash`, `restore` and `deletePermanently` for
  tests), and never read the item again between the comparison and the commit, which names the row.
  `DeletionRecordingStore` signs for the row it is given and never for one it reads. A new path that deletes or discards
  gets a line in the table. A screen reads again after a decision or a sync that threw as after one that did not
  (`doing(_:thenReading:)`), a read that fails after something was done is `ReadAgainFailed` (`readingAgain`), no error
  without a sentence of its own says that the vault is unchanged, and a refusal is said where the decision was made
  (`ItemDecisionModel`). The Trash chosen in a conflict is dated now (Z288): the purge's 30 days start at a choice,
  never at an earlier date it carries. A refused draft is never saved again: don't refresh its version or clock to let
  it through. The editor goes on by `ItemEditorForm.reopened`, a form made from the item as it is now (architecture §15):
  what was changed elsewhere too is listed, and goes in only by the person's Use Mine. Keep nothing of a form, a reveal
  least of all, but under its `opening` or an ID that has it.
- A screen's "may this vault be changed" is `writeRefusal(inVault:)`, the answer `checkSharedWrite` throws: don't
  derive another from roles or ledgers.
- Every read goes through `openItem`, which returns `ItemMerge.canonical` of the decrypted item (Y30): the UI and
  AutoFill never see sync metadata as a writer claimed it.
- Hygiene keys (`DeviceLocalKeys`, `package`) are derived on the actor at unlock and the device-local key never
  leaves it. That key takes the keyset *and* this device's secret from its Keychain (`KeychainItem.deviceLocalSecret`,
  L1): never derive it from the keyset and device ID alone, which every device of the account has. The engine runs on
  the session's executor (`SharesExecutor`), so `lock()` zeroises the keyset, then drops the engine's keys
  synchronously (`assumeIsolated { $0.dropKeys() }`, L2), then that key; only emptying the prefix cache is left to a
  task. The ledger and the prefix cache are written only sealed, to the `DeviceLocalStore`, never to the record store
  or a transport, and every hygiene query reconciles the engine with the store first. No timer: the UI or a
  background task calls `runHygieneStep()`.
- Imports are preview then commit (§14.1). The drafts stay in the actor (`pendingImport`) and `lock()` drops them;
  what leaves the actor before a commit holds no secret but what `importAdditions` hands the duplicate screen. The
  preview judges every entry against `SavedSites`, in every vault (`ImportConcern`, Z62): one that would hide or
  stand beside a saved account, or name a look-alike host (of a saved site, or of another host of the same entry,
  compared for resemblance only, Z74), needs a decision like a duplicate; an entry from the source's trash is judged
  too and created in the trash in its one write (Z73). A
  commit checks every decision before writing, saves new items through `ItemMerge.stamped`, `ScopePolicy` and
  `commitItem` (keeping the file's history and times, never its IDs, vault or sync metadata), and merges over the
  item as the write reads it. Never add a path that writes an imported item another way.
- A plaintext export, an archive or the Emergency Kit needs the account password in the same call, re-derived under
  the stored header (`verifyAccountPassword`), never a remembered "recently verified" (`emergencyKit(password:)`, Z86;
  only `unconfirmedEmergencyKit` skips it, for keys opened with the password while the kit is unconfirmed). File
  protection is the app's: every file the app writes for the file mover goes through `StagingFiles` (the port, in
  `WatchwordPresentation`; `FileStagingFiles`, from `ProductionComposition`), swept at launch, unlock, lock and
  termination (Z80); never `fileExporter`.
- An archive this app wrote must restore: `ArchivedItems` uses `InterchangeLimits.archive`, sized to the vault and
  the format, and `exportArchive` reports what a restore would still not bring back (`restoreCheck`, Z82). Only for an
  archive opened with this device's own Secret Key: one opened with a typed Kit key gets
  `InterchangeLimits.archiveOfAnotherAccount` (a file's import-wide budgets, Z128), and the check says when this
  account's archive would not restore into a new account (`limitReachedInAnotherAccount`).
- The archive is sealed under the archive passphrase *and* the Secret Key (ADR 0008); `AccountArchive.parse`
  checks everything, KDF bounds and every envelope's place included, before a key is derived, and every failure
  after that is `CryptoError.authenticationFailed`. Its items are hostile input: they go through `ArchivedItems`.
  Entries are opened and decoded one at a time; only `Item.isTrashedByPerson` comes back as trash. The apps
  export its type (`.watchwordbackup`, `ExportKind.archiveTypeIdentifier`) and open no documents: never add
  `CFBundleDocumentTypes`, so a backup reaches the parser only through the restore screen's picker.
- `lock()` never queues behind interchange work: a plaintext file's parse, its writing on export, an archive's parse,
  derivation and decoding, the bounding of an import's dates (Z132), and an export's password and archive derivations
  run off the actor (`awayFromSession`, named by `AwayWork`) on copied inputs, touching no session state, and the
  epoch is checked on return (`requireKeys(since:)`). IDs drawn there come from a `ForkedGenerator`, never a copy of
  `random`; key material, salts and nonces only from `random`, on the actor. A new long step goes there too, with a
  test that holds it (`awayWorkHook`) and locks. So do a candidate header's derivation (Z14) and another member's
  registry replays (Z10), which may run while locked (`awayFromSession(_:unlessLockedSince:)`, which drops the result
  after a `lock()`).
- A vault's description is a last-writer-wins register on **the stamp of the write that chose it**
  (`VaultMetadata.descriptionStamp`: `writtenBy`, or the row's own), never on the stamp of the row that carries it
  (`VaultMetadataMerger`, §7.7; review finding S54). Every path that stores a description again (the merger's
  re-store, `resealSharedVault`, `carriedOver`) keeps `writtenBy`; a new one must too, and must not set it above the
  row's version (`openMetadata` refuses that). Only `renameVault` and `createVault` write a description of their own.
- Every invariant above holds per vault. A vault's key and identity come from its `vaultKeyWrap` row; which vaults
  exist comes from the directory rows under the account's ID, and a vault counts as deleted only on a deletion
  signed by the account key and a registered device for that vault. The Personal vault is never deleted. Deleting
  a vault deletes its items through the path of a permanent deletion; what the deletion had not seen stays, and is
  *shown* trashed and kept after a deletion (`VaultSession.presented`), never written that way: an automatic write
  per device is an edit the next deletion elsewhere has not seen.
- A move is a copy (derived ID) plus the original trashed in **one commit**, then the original deleted like any
  permanent deletion. Never move by changing a row's vault, and never move an item with unresolved values. It writes
  in both vaults, so both keys come from `writableVaultKey`; and every deletion the session makes (`deletePermanently`,
  the purge, a vault's deletion) asks `checkSharedWrite` or `checkSharedDeletion` first (Z44). A new path that
  commits through `writer(for:)` asks too. A copy or move out of a shared vault brings a member's scopes into the
  destination as the person's, so `transfer` judges it like an import entry (`transferConcern`: overlap and
  look-alikes by `SavedSites`) and refuses (`transferNeedsConfirmation`) unless `confirming` names that concern (Z72).
- A sync publishes no vault's deletions while any vault holds an item that exists nowhere else
  (`holdsUnpublishedWork`): the copy half of a move that was not published, or was held aside (Z44, PRD F7.6). Held
  aside means what this device's own take-out noted in its own signed row (`OwnTakenOutRow`, never in the stream
  index, which a rebuild cannot refill, Z121), never an entry's `device` field, which is its writer's claim (Z54);
  until that row loads, the rule before Z54 holds, and a quarantine that cannot be read holds deletions back. A row the
  sync state knows only by a deletion counts while it holds an edit of this device's above what it published (a
  tombstone for a move's derivable copy ID can be in the log before the copy, Z148): never let a stamp in `known`
  alone release the gate. The one exception is a row that waits only behind this device's own pending deletion of the same
  record (`waitsOnlyBehind`: the outbox sends it right behind the tombstone): counted, the deletion and the row waited
  for each other for good (V44). Only where the sync publishes the vault, or for a row holding nothing of this
  device's the deletion had not seen (V46). In a shared vault, every row of a device whose ID does not commit that holds an edit of its
  own counts, whatever its state says: nothing it published there reached anyone (Z162). Moving an installation to a
  new device ID (a restore onto other hardware, and any re-enrolment) parks the old ID's pending deletions, stamped
  for the new ID (`parkedDeletionDevice`, an ID naming no device), while a shared vault holds an edit nobody received
  of that ID or of any non-committing ID of the registry, and only `releaseParkedDeletions` records them as the new
  ID's, once none remains (Z167): never carry them over unconditionally, never release one at registration (what the
  old ID had parked is parked again, Z170), and never release a deletion stamped by another device's ID. The move of
  the old ID's sync state is recorded, signed (`AccountRecord.migration`, `SignatureDomain.deviceMigration`), in the
  commit that names the new ID, and `completeDeviceMigration` makes it again at each unlock and sync until it is
  complete (Z181): never do any of it under `try?` after that commit, never publish while it is incomplete
  (`deviceMigrationIncomplete`, worded in the summary; `reuploadAfterStoreReset` refuses then too, V51, and without a
  readable key of its own or during a registration, V70), never let it
  forget that the installation had synced or that an upload was unfinished (`startSyncStatesOver`, V49), never register
  a further ID over it, and act on no record the session did not sign. Nothing may make the move fail for good: a
  deletion it cannot sign as the new ID's (no current key for its vault) is parked, never thrown (Z185). The
  migration changes only through `StoreChange.migration`
  (`.set` at registration, `.clear` by the move); every other account write keeps the stored value, and the session
  reads it back with `keepingStoredMigration` (Z186, Z196). A registration that fails before its commit deletes the key
  it made, and only that key (`delete(accountID:deviceID:)`), and registrations never overlap
  (`registrationInFlight`, Z189, Z193); under the flag a registration reads the account again and commits only over the
  device ID it read (`StoreChange.expectedDeviceID`), and a sync registers a restored device an unlock did not (Z201).
  What a restore carries into a vault that may be shared has the old ID's work above what it published written again
  as the new ID's (`ItemMerge.reattributed`; the erased row of a carried deletion too), or every member's judge holds it
  aside (Z191): never carry such work unchanged where the old ID commits, and never rename another device's part
  (Z197). "Published" is the most of the old ID's signed state, its own stream as the index and that stream's
  downloaded segments show it (`publishedBound`, `SyncEngine.stagedEntries`, Z198), both only as far
  as a merge here can take that stream (`SyncEngine.mergeReach(of:stoppedAt:)`: never at or past a name the latest
  download refused for conflict copies, `SyncReport.copyStops`, or one staged with copies, which the judge
  records past all the same, Z221, V56; but past a position merely not downloaded, unreadable or collected, which
  stopping at renamed published work after every restore that met a gap, V58; a name left unfetched for the bound of
  copies, `copyWaits`, makes the carry wait where it would bound it, and is a stop for the hold, never for the carry,
  which A1 could otherwise make with one junk copy, V62), and what the row
  (judged versions) shows a third device saw (`seenByOthers`); never what an unmerged version of a third device claims,
  which no judge has looked at (Z208: a member could make the carry drop its entry). So registration carries none of a
  shared vault's items: the move records them in the vault's signed state (`SyncState.restoredUnpublished`), and a
  sync carries them (`carryRestoredWork`) after it has downloaded that vault's log and before it merges anything
  downloaded: never rename after the merge, where a field order's tie falls by device ID (Z204; the session test
  `carryBeforeTheMergeKeepsTheFieldOrder` fails if it does, Z210); a carry that cannot run or finish merges nothing
  there in that sync, in any pass, the replay included (Z209). The carry reads the keys again after every suspension
  (Z212). The vault publishes nothing while anything is left to carry there (named, `publishingHeldForCarry`, Z207),
  and a take-out leaves those rows alone. Until then they hold every vault's deletions (`holdsRestoredWork`, failing
  closed on a state it cannot read or trust, and derived from the rows where the state is lost or does not verify,
  `rowsLeftByEarlierIDs`, Z200) and are named in `restoredWorkWaiting`; only carrying them, a version that holds none
  of that work, the vault deleted or left (`restoredWorkReleased`, reported as `restoredWorkKeptHere`), or the person
  (`stopWaitingForRestoredWork`, one action per vault, offered and accepted only where the vault has no current key
  here or a disputed owner, Z205; it marks the entries `dismissedVersion`) ends the hold (Z192, Z199). A restore's chain
  of earlier IDs (`restoredChain`) is the move under way (its record verified, Z227), the entries of states that verify,
  and each vault's chain row (`RestoredChainRow`, `WWRC`, signed, bound to the vault and this device's ID), which the
  move writes before the vault's state, adding to it (Z225), and each later save of the entries rewrites, so it outlives
  a damaged state (Z200). The row needs the keys and sharing configured, so `backfillRestoredChains` adds what a
  verified state names and the row lacks when sharing is configured unlocked, after each unlock and at each sync (Z222):
  a new way for sharing to become configured calls it too; it verifies only states whose raw form names an earlier ID
  (Z230). Only the carry, Stop Waiting and `recordRestoredWorkLeft`'s write after a started-over state's save narrow
  the row (Z232). Where no state verifies, the move finds the rows of the IDs the chain row names (this device's row,
  or the earlier ID's own, Z226), as the hold finds them (one `rowsLeft`; the move and `recordRestoredWorkLeft` with no
  bound, recording every row holding the work and leaving the bound to the carry, V63; V57 and Z225 were one bug),
  read through sharing: a move that would read one without sharing configured waits, record kept and nothing
  published, until `configureSharing` (which makes it, through `completeDeviceMigration` and `startSyncStatesOver` like
  any move) or the next unlock or sync (Z229, `moveAwaitsSharing`; a shared vault with no state at all waits too,
  Z238); never let it complete without them, and never make a move wait whose vaults' states verify, for the earlier
  ID or this device's own (Z235). While any move is pending nothing but the move saves a vault's state or the chain
  rows, and nor does a sync that began before it was recorded: a download-only pass saves none (`savingState`, V60),
  Stop Waiting throws `deviceMigrationIncomplete` and the backfill waits (Z234, the same as V60's: a state started
  over for the new ID read to the move as one it had begun). A new writer of a vault's state checks
  `AccountRecord.migration` too, at the save, not only when it starts. The move runs once at a time and only while the
  store still records it (`migrationInFlight`, Z237), a caller it turns away has it made once more when it ends
  (`migrationAskedAgain`, Z241), from the account the store holds then, an attempt's first failure (an unreadable row
  over any other) standing until one makes it (Z247, Z259), and each attempt takes its epoch before its first await
  (Z242); and a chain row that cannot be read throws (Z236): the move is made again, and every other reader fails
  closed, reported (`restoredChainUnreadable`, Z240), as on a directory listing or state read that fails while the
  chain is read (Z245, never `try?` there) and on the gate's own-row listing (Z246). Read a chain row only where it
  decides something (Z239): the move's keeping write only with IDs to add, and the hold, report, re-record and Stop
  Waiting only for a vault that may be shared whose state is lost or does not verify (`RestoredChainRead`, Z248), so a
  sharing store that cannot read rows holds back only what depends on them; never add a reader that fails closed
  everywhere on one row. A sync decides `mayWrite` once, before any vault; but a decision made once is not enough
  while its inputs are read before awaits (Z249 failed, Z253): `mayWrite` also needs a key for the sync's device ID
  here, read as the last await before the decision, and no registration under way, and every vault state, stash,
  released deletion and chain row a sync signs is checked synchronously against what it began with (`SyncStateWrites`,
  `requireEntitlement`: one mechanism, this branch's V66 and PR #23's Z253, Z256 and Z257; the download-only pass
  passes its `permitted` as `savingState`). Its lock-epoch clause carries the other two across the awaits after the
  check (Z255): never drop it, and accept the `ownStreamConflict` a lock and unlock during a push costs the next sync
  (V66, Z257). The take-out runs only in a sync that may write. A state read that throws counts as work to carry, and
  a vault whose re-record fails merges nothing first (Z254); the take-out does not run on a state it cannot read
  (Z258), and a take-out that began for a judged basis and did not finish leaves it unsettled by any replay until one
  has (`takeOutsOwed`, Z262, beside S65's `takenOutAgainst`; a replay whose take-out throws waits); while it is owed the
  vault publishes nothing, in its first pass (the one that hands on after a reset too) or in a replay (Z270, Z276), and
  one still owed after the replay loop holds every deletion, named (`takeOutUnfinished`, its own notice, Z268; it says
  the vault's changes wait only where every such vault is in `takeOutUnfinishedSentNothing`, those no pass of the sync
  published in, Z273). A take-out saves the judged head unsettled before its first row goes (Z274), so a relaunch
  replays what it took out: never let a take-out remove a row while the saved head still reads settled. The rebuilding
  guard's clearing of an owed entry is what lets a rebuild end (Z275): keep it. Never decide a carry or a take-out on a
  `try?` read, and never let a pass settle a basis its take-out did not act on. A key read that throws is never "no key"
  (`ownDeviceKey(of:)`, Z265): only an absent key registers a new device, and an unlocked sync held back by the key
  alone says so (`ownDeviceKeyWait`), never "when you unlock" (Z264), as does one held back by an incomplete move
  (`movePendingWhileUnlocked`, Z271); a reset store's headline comes before either.
  Never read an ID from a state that does not verify, where A8 names another account's device or a sibling (Z206,
  Z211, Z216: a restored device's registration descends from every sibling enrolled before the restore, so the registry
  cannot tell them apart). Old hardware still running under the old ID that publishes the same work later leaves
  members both copies, recorded (Z198). A version kept after this device's own pending deletion holds no deletion back
  (Z202, the same bound as V46's non-publishing one, in `waitsOnlyBehind`), and only pending deletions read through
  `syncState` (the session's signed ones) count there: never decide on `syncSettings.state`'s raw `pendingDeletions`
  without checking the signature (Z203).
  The move, the release and the gate share one predicate (`vaultsHoldingEditsNobodyReceived`: any row of a shared vault,
  whichever device's, holding a value stamped by an ID `idsNobodyReceives` names: values, never a clock's claim, Z173; and so for this device's own non-committing ID in `holdsUnpublishedWork`, Z180), and while it finds a row no vault's
  deletions go out, the new ID's own included (Z170); `copiesNobodyReceived` names those items for the summary (Z171). Every engine pass in
  `syncAll`, replays included, defers deletions; they go out once, last (Z55).
- Search runs over decrypted items in memory (`ItemSearch`); nothing is indexed on disk, and secret fields are
  never searched.

### Shared vaults in the session (`docs/02-architecture.md` §8.10)

- A shared vault's records are sealed under the key its chain names (`currentVaultKey` asks `sharedCurrentKey`), and
  every write the person makes asks `writePermission` (in `writableVaultKey`). Keys from grants are stored as
  `vaultKeyWrap` rows; their identity comes from where the grant is filed.
- **"Shared" does not depend on the ledger a device happens to hold** (Z41; `VaultSession+SharedMarker.swift`). A key
  opened from a grant is `arrivedByGrant`, which its wrap's context authenticates on every device of the account; the
  account signs a marker beside the vault's directory entry (`AccountObjectLocation.vaultShared`) naming the chain's
  owner; and a vault other than the Personal one holding more than one key ID is shared, since only a chain rotates
  one (V40). Nothing in the sharing state marks a vault: its rows are not all signed (Z50). A vault either names with no
  verified ledger loaded is **unavailable**: `sharedCurrentKey` gives it no key (never the lowest key ID), its engine
  only downloads, and `checkSharedWrite`/`checkSharedDeletion` throw `ledgerUnavailable`. Never add a path that asks
  only `sharing.vaults[vaultID]` to decide a vault is private; ask `isMarkedShared`. Until the markers are read every
  vault but the Personal one is held closed, so call `loadSharedMarkersIfNeeded()` before a path that picks a key.
  For AutoFill (and `savedSites()`), a vault other than Personal holding an item whose clock names a device outside
  this account is shared too (`vaultsWrittenOutsideTheAccount`, Z77): on the owner's devices the marker row and the
  sharing state are rows A8 can delete. A
  second device gets out by `acceptInvitation`, whose `knownOwner` comes from the marker. `knownOwner` **throws**
  when a granted key is held and the owner cannot be named (`ownerUnknown`, Z48), and when the account's markers name
  two owners (`markerConflicts`); never let it answer `nil` for a vault a key of which is held, nor before this session
  has listed the account's vault directory, nor for a vault that listing names (`directoryVaults`, Z59). The held-key
  fallback in `IncomingInvitation.accept` is for an invitation whose owner is this account, and for nothing else.
- On this branch the unavailable vault also refuses a rename (`checkSharedRename`) and is refused `shareVault`
  unless it is this account's own unfinished share (Z50, Z122); `shareVault` also refuses a vault with no marker here
  whose transport already lists a chain not rooted at this account (V31). `unavailableSharedVaults` says why a vault
  is closed (V33: `ownerNotChecked` when only the owner's pin is missing from an intact saved ledger, otherwise
  `notSetUp`), and `setUpSharedVaultAgain` is the screens' way out (the invitation from `sharedVaultInvitation`); the
  Personal vault is never among them and never loaded from the sharing state. A pin is refused replacement on a
  session's word only for the owner of a vault unavailable here (or for everyone while such a vault's owner cannot be
  named), never for every contact.
- **A key is used for a vault with a ledger only if that ledger hands it to this account** (Z59,
  `VaultSession+SharedKeys.swift`): a granted key only if this device opened it from a grant the ledger entitles the
  account to, or a grant shows the directory's copy to be the same bytes (`verifiedKeys`, `admitVaultKeys`); the
  account's own genesis key only where the ledger's owner is this account. `withholdUnvouchedKeys` runs whenever keys
  are made resident from the store and whenever ledgers load; never match a key to a chain by its ID alone.
- **A vault whose owner the account's devices disagree about is held closed, ledger or not** (`isOwnerDisputed`, Z59):
  no current key, no write (`ownerDisputed`), no proposal, plan, reseal, invitation or acceptance, not given to
  AutoFill, listed as disputed. Nothing ends a dispute in this version (no marker is retired: a revoked device keeps
  the account key); never let a device with a ledger go on by it while its account's markers disagree.
- A shared vault's objects verify under a device in the registry of an account the chain lists, with that account's
  key from the chain (`sharedVerify`), whatever that account's standing, for segments; `writeStanding` decides, never
  the envelope's signer alone. **A registry counts there only the devices whose IDs commit to its account**
  (`DeviceRegistryState.committedDevicesOnly`, through `memberRegistries` and `committedOwnState`, this account's own
  registry included; Z157), less every device ID two of them list (`countedRegistries`, Z165: colluding accounts can
  find colliding IDs, and a stream recorded before the second registry arrived is forgotten and replayed); never read
  `sharing.registries` or the own view's `devices`/`revoked` directly in shared vault code, but in `ownStreamSigner`,
  which names who signed an object that counts nowhere and decides nothing (Z164).
- **This device takes part in a shared vault only if its own ID commits** (`thisDeviceCommits`, Z162): otherwise
  `checkSharedWrite`, `checkSharedDeletion`, `shareVault` and `acceptInvitation` throw `deviceIDDoesNotCommit` (or
  `deviceKeyUnreadable` when the key could not be read, a retry, never "enrol again", Z169), the
  engine publishes nothing there (`sharedEngineOptions(ownIDCommits:)`, reported), and `syncVerifyOwn` leaves its own
  objects there undecided. A device of an account from before IDs committed takes part once enrolled again as a new
  device (owner decision). `playModifiedClient` (package only) is for tests playing an adversary's device under another
  device's ID; nothing in production sets it, and `assert-unsafe-confined.sh` refuses it, `playsModifiedClient`,
  `enrol(…, assigningDeviceID:)`, `MemberKeyCheck.unchecked(in:)` and `MemberKeyCheck`'s initialiser anywhere in
  `Sources/` or `Apps/` but the lines it lists for them (`hook_lines`, file and whole line, each as many times as it is listed) and
  `WatchwordTestSupport` (Z168, Z172, Z178): a new line naming one gets an entry there, and a new `package` hook of that kind one in `test_hooks`. A segment of an account whose work cannot count at all is passed over in sequence and nothing of it kept
  (`SegmentAdmission.passOver`, Z137): never refuse one at download, where no device would ever step over it. It is not
  recorded at all (no cut runs over it; the change of head that lets its account write replays the log, which records
  it then), so a never-writing member grows no index (Z146 and Z155, superseded by Z157).
- **Every remote version is judged value by value** (`judgeAdmits`): its own revision, then every value it holds
  (`ItemMerge.attributedValues`, note-line removals, discards and history entries included, S32 and S43; a vault's
  description by `VaultMetadata.writtenBy`) by its *bytes, stamp included*, through a segment of the stream of the
  device the stamp names that carried those bytes (`SharedStreamIndex`); never by the revision a stamp names, which its
  writer chose (S36). Then its clock (`knowledgeCounts`): every edit it contains, of any device but its own writer's,
  must have been published in a segment of that device's stream that counts, so a version built on a late write is
  held aside with it (S44), and one claiming a current member's edits their stream has not published waits for it
  (S46; a claim beyond this device's own published edits is refused, asked before anything else, Z136, and so is one
  about an ID of this account that nobody receives whose values this device's row holds, unless carried, Z179; a stream with
  no first segment here is waited for, never taken for one that cannot be read; a stream that will never grow here, a
  revoked device's or an owner's device's whose first segments were collected before sharing, is never waited for, and
  what names it is believed for an account that may write, Z144). The revoked devices (`revokedDevices`, the same set
  the engine stops reading) are the union of the committed registries' revocations, each one its own account's
  (Z157; Z150's account-of-stream test is superseded). "Collected" only where an owner's snapshot merged here covers
  the gap (`SharedStreamIndex.collected`, `WriteJudge.recordSnapshot`) and for no version above what the stream carried
  of the same record (Z151, Z160). What a replay settles is the judged basis (`judgedBasis`: the head, and the counted revocations of the devices
  a judgement waited for or asked about, `awaiting` and `relied`), and a change of it takes out and replays like a
  change of head (Z153); a judgement made under the settled basis moves it with itself. With this account's registry
  unreadable there is no basis (`nil`): nothing is taken out and nothing settled (Z161). A tombstone's erasure summary is judged the same
  way before it is applied or remembered (`WriteJudge.admitsErasure`, S45): a deletion built on a late write is held
  aside and the item stays. A value naming this device that it never published
  counts only if its own copy holds it; one carried nowhere here waits for its stream (`awaiting`). A version that
  does not count is held aside in the quarantine and never published; a change of head takes out what no longer
  counts and replays the log, which rebuilds the engine's erasures too (S40), and a replay asked for is written down
  (`requestReplay`, S41) and counted: a replaying pass settles the judged basis only if no replay was asked for while
  it ran (`sharedEngineDidRun(requestsBefore:)`, Z120) and the take-out before it, its start and its end saw one
  membership head (`judgedAgainst`, `takenOutAgainst`, S65). Do not judge by who sealed a version, and do not keep what was
  merged "for good" (S28).
- **A vault's description counts only as an administrator's work** (§8.7, §8.10; `06-adversarial-review.md` §T).
  `renameVault` refuses a shared vault's member who holds neither role (`SharedVaultError.renameRefused`,
  `checkSharedRename`, after `writableVaultKey`), but the rule is the judge's: the segment that carried the
  description must count as a write *and* as an administrator's (`administratorSegmentCounts`: the role now, or inside
  the cut that ended it), a description this device has not published counts only while its account holds the role,
  and for a member who joined after a rotation only a version an administrator wrote vouches for a name
  (`vouchesForDescriptions`, judged for the name's author alone). Only an administrator's device seals the
  description again in `resealSharedVault`. Never judge a description by who sealed its row, and never let a path
  that stores one again make it the sealer's. `SharedVaultStatus.mayRename` is what the screens show
  (`VaultRow.mayRename`, `renameRefusal`); they decide nothing.
- **Seal again only what was judged against the head it is sealed under** (S59). Vouching believes a version sealed
  under a key introduced at or after a record to have been judged with that record in hand, and a rotation ingests
  membership between the sync's take-out and its re-seal. `resealSharedVault` therefore calls
  `takeOutWhatNoLongerCounts` first and seals nothing while the index is being rebuilt, and a sync seals nothing again
  in a vault whose take-out did not finish in its passes, by a rotation's reseal step or the catch-up (`takeOutsOwed` as
  `syncSharedVaultsAfterLogs` reaches the vault, `resumeRotation(resealing: false)`: no replay would follow that
  take-out, merge of round 25, V71); a plan still revokes the transport's share and publishes its record, and waits at
  `.resealing` until a sync whose take-out finishes (V75: what waits goes out sealed under the new key, and only a
  departure's planning waits with it). A new path that seals a record of a shared vault again under the current key
  (any kind) must do the same, or go through it.
- `shareVault` can always be finished (Z50): the marker is written first, and a vault whose only mark is this
  account's own marker naming this account, with no granted key, is shared again from there, taking up a chain rooted
  at this account that the store already lists and signing a genesis only when none is (Z122: a second root wherever
  signing is randomised); the owner's device republishes its genesis record while the store does not list it. Never add a state between "private" and "shared
  with a ledger" that `shareVault` or `acceptInvitation` cannot leave.
- A vault is shared with `indexRebuilding` set, so its index is built from the log before any row it already holds is
  judged, and one whose log was compacted (a snapshot listed, or merged) is not shared at all (`historyCompacted`,
  Z42): a value that survives only in a snapshot has no attribution. Do not lift that without a rule for such values.
  The marker is on the transport before the chain's first record and before the first grant (`publishSharedMarker`),
  and `invite` asks `requireWholeLog` again while the chain is its owner's alone (Z56).
- A chain that has never listed anyone but its owner is not judged **on the owner's own devices**
  (`isOwnersAloneHere`: `MembershipLedger.isOwnersAlone` and this account is the owner, Z56, Z124): the judge admits
  everything, as for a vault that is not shared, because only the owner's account can sign what verifies there. On a
  member's device whose addition lost a fork its own signatures verify too, so there it is judged. It must stay a
  function of the accepted chain and the device's account, so that it changes only with the head, which is what
  takes out and replays; never widen it to a chain that listed someone once.
- A chain stopped at a later format (`continuesInLaterFormat`, §8.9) makes the vault read-only in the session and is
  reported (`SharedVaultStatus.requiresNewerVersion`): no proposal published, no plan resumed or made, nothing sealed
  again, no leave request. A later-format object is offered again until the ledger holds it; never add it to
  `refusedNames` before then.
- Member registries are anchored per vault (`memberRegistries`, S39), and a vault key whose ID this device holds for
  another vault is refused (`keyIDInUse`, S38).
- **Another member's registry moves only forward** (Z6, `evaluateMemberRegistry`): from the genesis and credential
  entry this device anchored (`MemberRegistryPin`, saved signed as `WWMD`), one credential entry at a time, and only
  where exactly one change follows. Two changes from one generation are symmetric to an outsider, so no rule picks
  one: where two follow, only devices every branch keeps count, and the fork is reported
  (`membersWithDisagreeingDevices`). The pin keeps the entry first anchored (`base`) apart from the tip, and a
  change beside a followed entry from the base on competes with it (Z12): being published first earns a branch
  nothing. Never follow the highest generation, never drop the anchor for a second genesis, and never move an anchor
  sideways: nothing in this version settles a contested registry (the twelve-digit code was removed, Z11; that is
  for ADR 0010's vault sharing code session). One refresh follows at most `memberRegistryStepsPerRefresh` changes,
  off the actor (Z10).
- **A stream is one account's, by identity** (Z157): a device's ID commits to its account under its key
  (`DeviceIdentifier`; production makes a device only through `DeviceKeyStore.createDevice`), so every object that
  verifies in a device's stream is signed by that device's account (`signingAccount`), and the stream's account is the
  one its ID commits to (`SharedStreamIndex.account(ofStream:)`), the same on every device whatever arrives first and
  whatever the head. Another account's object there verifies nowhere and is refused at download like junk;
  `SharedStreamIndex.record` refuses a second account's segment in a stream. Never bring back an inference of whose a
  stream is (lowest segment, `passedOver`, naming keys, a rotation after a promotion, a revocation's stream test: Z46,
  Z146, Z150, Z152, Z155, all superseded), and never let a non-committing device ID count in a shared vault. Every
  device records every signed segment of an account that may have written, opened or not
  (`WriteJudge.recordUnopened`, Z51), so a cut's chain is the same everywhere; a stream's first sequence falling asks
  for a replay (Z151). Never exempt a version's writer from `knowledgeCounts` unless its own stream carried the version
  or this device wrote it. An object anyone can create (junk, or signed by any key that does not commit) at a device's
  next number stops that device's stream there, reported (`ownStreamConflict`), losing nothing, until it is removed:
  the A1 residual, which a member with write access to the folder has too. Another member's signed object there is
  named (`SharedVaultSyncReport.ownStreamSquattedBy`, Z164); the author-signed skip is open (Z24).
- A segment sealed under a key that only a losing branch introduced is passed over, not waited for (Z47).
- Once the chain no longer lists this account, the vault's items are withheld from `credentialItems()`
  (`vaultsWithheldFromAutoFill`, which also withholds a vault with no ledger), the vault stays listed while items of
  it are here, and only `removeLocalCopies` takes them off the device, without publishing anything (Z45). Leaving does
  not remove them, and no screen may say it does; read-only is worded as a client rule, never as encryption (F4.5).
  What this device wrote there and nobody else has is not a copy: `removeLocalCopies` refuses (`unsharedWork`) unless
  given the number the person was shown (an item whose clock holds an edit of this device's above what it published,
  never a merge it merely sealed, Z123), and the take-out at a change of head withdraws a deletion this device had
  queued and not published when its account's permission to write ended, never leaving it for a later day (Z57).
- A write cut is a chain of segment digests per device (`SyncWriteCut`), so a shared vault keeps its whole log:
  `maintainsLog` is off (no snapshots, no collection). Do not turn it on for shared vaults without another way to
  judge a cut. The only snapshots a shared vault reads are its owner's account's, from before it was shared, for
  the gap collection left; their tombstones are judged like a segment's (Z21), with nobody exempt, since a
  snapshot's signer chose the device its entry names, and with the pass's segments recorded first (Z34). Do not
  refuse them outright: a stream whose first segments were collected would stop at every replay.
- Local sharing state is signed by the account (`WWML`, `WWRP`, `WWSI`, `WWMD`, `WWVK`, `WWTO`, `WWRC`) or
  re-verified on load; the owner's pin anchors a saved ledger, and a device keeps the ledger of a vault it left or was
  removed from (S26).

### Device registry and account objects (`docs/02-architecture.md` §7.7, §7.8)

- The registry is a grow-only set of entries named by their SHA-256; `DeviceRegistry.evaluate` is a pure,
  deterministic function of the entries, the pinned genesis entry and the pinned credential entry. Keep it that
  way: no clock, no arrival order, no local state.
- Password changes are checkpoints: what a credential entry had seen is replayed before what it had not. A
  candidate change is **followed** only by replaying with it as the last checkpoint (`evaluate(credential:)`),
  never by its place among unsealed entries (a revoked device can back-date entries in front of it; review
  finding W1). It is **listed** (`pendingCredentials`, `forkedCredentials`) from its own signatures and its links
  back to the chain alone, one verification each and no replay, so that no number of planted entries hides the
  genuine change (Z2). Never put a budget on the list, and never treat "listed" as "can be followed".
  `pendingPasswordChanges` lists every author too, those the followed checkpoint sealed first (Z13); only the
  replay that describes a row is bounded, and `describePasswordChange` does it for any other.
- Every entry needs the account key's signature and its author's (a registered device, or the current enrolment
  key); a credential entry also the previous generation's enrolment key. A revoked ID or key never returns.
- A device's ID is derived from the account and its key (`DeviceIdentifier.derive`, Z157): make the key first
  (`DeviceKeyStore.createDevice`) and take the ID it gives. `create(accountID:deviceID:)` is for an ID already chosen
  (an account from before, a test naming a device): such a device counts in no shared vault and takes no part in one
  (Z162). `approveDevice` and `enrol(as:)` refuse an identity whose ID does not commit (`VaultError.deviceIDDoesNotCommit`).
  The registry's own rules do not ask (a private vault has no other account); a shared vault does, for every registry.
- What a device trusts is in the Keychain (`deviceRegistryAnchor`, `accountSigningKey`), never in the database.
  The local store must still hold everything the anchor names, or the registry is unavailable and nothing verifies.
  The anchor also names the pending password changes seen (`RegistryAnchor.pending`, Z3), kept until the device
  follows another credential entry: ask `passwordChangePending`, never whether a candidate header row exists. A
  non-empty list, an unsettled intent or a header row ahead of the anchor is pending, before anything else (Z9).
- Everything fetched before a key is held is hostile: headers are bounded and KDF-validated before any derivation,
  authenticated by the binding under the derived AUK, and the genesis entry comes from that binding only.
- A device with a password change it has not been given neither merges nor publishes, refuses the old password
  from the moment the registry lists the change (header or no header), and adopts the change only when the
  person's password opens it and does not open the device's own header. To such a device a change by a revoked
  device that knew the old password is indistinguishable from the genuine one: the person chooses
  (`pendingPasswordChanges`, `followPasswordChange`), the code never does.
- Revocation stops writing, not reading: do not describe it as more (§7.8 states the limits; the re-key is open).

### `CredentialProviderModel` invariants

`docs/02-architecture.md` §9.2 is the description; these are the rules to keep when editing `WatchwordAutoFill`.

- **One gate, by construction.** A secret leaves an item only through an `Authorization`, whose initialiser is
  private to `ReleaseGate.swift`; `ReleaseGate.authorize` is its one caller and runs `AutoFillGate.authorize` (or
  `authorizeOneTimeCode`) first. A new request type reads secrets through `Authorization`'s methods, never from an
  `Item` it looked up itself, and an explicit choice by the person is authorised like any other (SEC6, F11.1).
- **The page speaks for its site** (§9.2, "The names of a request"). A request's identifiers are read by
  `RequestedSites` and nowhere else, and what they are offered is `VaultSnapshot.offer(on:)`, for lists, releases and
  warnings alike: never loop over identifiers yourself. An `http` URL refuses the whole request; a URL is the only name
  that counts; a parent after its subdomain is dropped; more than 64 names left refuse, never a cut; an unreadable name refuses if a readable one follows; among an
  app's domains one that refuses an item it knows vetoes it, and a look-alike refuses all. The one exception is a name
  whose only signal is `savedNameOutOfPosition` (`amazon-corp.com`), if every site it resembles is answered for by
  another name the gate recognises: by that name's own site (no public suffix between), or another site of a login of the person's own it offers,
  never of a shared vault's item. No confusable, near miss, mixed script or punycode is ever answered for
  (`docs/05-anti-phishing.md` L5). Only ever narrow this: a broader name never brings back what the page's own is
  refused. The saved sites are prepared once per snapshot (`SavedSites`): never build a look-alike index per name.
- **No override.** Nothing releases after a refusal: no flag, no presence level, no second call (F11.4, F11.7). A
  look-alike host gets `LookAlikeWarning` in place of a list. Do not add a "fill anyway".
- Shadowed items are neither listed nor released (owner decision, 2026-11-16: the extension has no "other accounts"
  list; they are reachable in the app only); archived items and items marked
  `excludedFromSuggestions` rank but are not listed, released or written (F6.8: reachable only in the app); trashed
  items do neither. The gate ranks among items with only the scopes `ScopePolicy` accepts, so a stored `com` scope
  matches nothing; the stored item is not rewritten. An item ID two readable items share names neither
  (`VaultSnapshot.duplicatedIDs`): both rank, neither is released. Use `snapshot.itemInUse(_:)`, not `all.first`.
- **A vault is a trust domain** (Z60). `CredentialVault.credentialSnapshot()` returns the items *and* whose each
  vault is (`CredentialVaultInfo.isShared`, the session's `isMarkedShared` through `VaultInfo.isShared`; a vault it
  does not describe counts as shared). An item of a shared vault says what a member said (A4), so: it never shadows
  an item of another vault (`ItemRanker`; the person's own items still shadow it, and each other); where the two
  classes meet the answer is `chooseAmong`, never a suggestion or a silent fill; its scope does not vouch for a host
  that resembles another vault's site, or that cannot be read (`FillRefusal.resemblesSavedSite`, the warning in place
  of a list, until the person scopes an item of their own to the host); nothing writes to it without UI (the
  conditional passkey upgrade, silent saves; a relying party's reports and largeBlob writes still do, carrying no
  secret of the person's and bounded by `remoteWriteItemBudget`, Z79); it is never the pre-selected destination of a new passkey; a new item
  never copies its scope; and every entry, candidate and proposal carries its `EntryVault`. In `WatchwordAutoFill`
  never hand `snapshot.rankable` to `ItemRanker`, `AutoFillGate` or `PhishingDetector` yourself: use
  `VaultSnapshot.candidates(on:)`, `offered(on:)`, `decide(for:)` and `assess(_:)`, which pass `sharedVaults`.
- **The page, or nothing.** The gate is asked about a host only when the system named it for this request (list
  identifiers, a passkey's relying party, a save's identifier). A QuickType tap hands back the identity Watchword
  published and *not the page*, and the system chooses where to offer an identity (assume: anywhere under the
  registrable domain). So `passwordWithoutInteraction` and `oneTimeCodeWithoutInteraction` treat the request's
  identifier as a lookup key and answer only an identity `CredentialIdentityPlanner` would publish for the vault now;
  never pass a page URL there, and build test inputs with `handedBack`. A passkey needs only the gate.
- `CredentialIdentityPlanner` is a whole-vault function: a password or code identity exists only for a scope that
  covers its whole site (host equal to `PublicSuffix.broadestSite`, subdomains on, nothing excluded), with no other
  item (of any vault) scoped below that host, none at that host sharing the suggested name, and none of the other
  trust class at that host at all (`VaultSnapshot.crossesTrust`, Z70: a name can differ by bytes and not to the eye);
  a passkey identity only when the gate would release it and, for a shared vault's item, nothing of another vault is
  offered beside it (`meetsAnotherTrustClass`, also asked of a passkey identity handed back). So a member of a shared
  vault can take a suggestion out of the keyboard and never direct one. One item's change is published as the difference between the whole sets before and after.
- No host, no secret. With no service identifier every gated request is refused (`noServiceIdentifier`), text
  included. The system's host-less text insertion is `textInsertionListWithoutHost()` /
  `textToInsertWithoutHost(for:)`, through `ManualChoice`, which gives only fields whose kind is not a secret. Do not
  fold the two back into "empty identifiers".
- A passkey is bound twice: the stored relying party ID must equal the request's, and the item must pass the gate
  for that relying party as a host. A relying party ID is a `RelyingPartyID` (normalised, canonical, scope policy)
  before anything is hashed, stored or signed. Flags are truthful: UP/UV from the `PersonPresence` the adapter
  reports, BE always, BS from `CredentialVault.isBackedUp()`; the counter is zero; no extension data in
  authenticator data. `prf` is evaluated only when the person was verified (one secret per credential).
- A page cannot plant, widen or hide: a saved login is scoped to the exact host, without subdomains, titled by the
  host, through `ScopePolicy`; an update changes a password and never a scope, and is never made without UI. A new
  item that would outrank accounts already offered on the host says so (`NewItemProposal.hiddenAccounts`) and
  offers their scope instead (`newItemBesideExisting`); the model never picks between the two unasked. No
  registration adds a scope to an item (F11.7); a login scoped under the relying party is only named
  (`relatedLogins`). A conditional registration adds a passkey to the one saved password login for that relying
  party and user, in a vault only this account reads, and only if the item holds no passkey yet; an item holds at
  most `maximumPasskeysPerItem`.
- A remote party never deletes: reports set or clear `Field.meta` flags or rename a passkey's account, only on items
  the gate would release to the reporter, at most once per field per `reportInterval` (history is never pruned).
  **Every write the model makes for a remote party** (a report, a largeBlob write, a conditional upgrade) is refused
  if it would take the item past `remoteWriteItemBudget` (`admitsRemoteWrite`: the item as written plus one history
  entry, Z71). A new such write asks it too, and `Item.groupsInConflict` first: no write but the person's own save of a
  password is made to a field in conflict, which any edit would settle unasked (Z296).
- Locked is a state the model reports (`vaultLocked`, `requiresInteraction(.vaultLocked)`). Each request reads the
  items once; writes are compare-and-swap on the item read (`saveCredentialItem(_:replacing:confirmingHosts:)`,
  which names only a host the person was warned about and confirmed); and every
  request that hands a secret back does so through `releasing(_:)`, which calls `CredentialVault.confirmUnlocked()`
  as the last suspension, so a lock that lands after the read wins.
- Published identities are plaintext outside the app: `CredentialIdentityPlanner` emits hosts, user names, credential
  IDs, user handles and UUID record identifiers, never a title, label, note or secret, and nothing for excluded,
  archived or trashed items.
- Everything a page can influence is bounded here (identifier count, allow-list length, `prf` input, blob, password
  rules, names), and `PasswordRules` cannot take a generated password outside the generator's 4 to 128 characters.
  A relying party's largeBlob writes are bounded in number too (Z66): one per field per `largeBlobInterval`, and none
  that would take the item past `remoteWriteItemBudget`, since each keeps the old blob in a history never pruned.

### The matching pipeline is the whole point of `WatchwordMatching`

A credential may only reach the OS through one path, and each stage fails closed:

```
ServiceIdentifier (OS-supplied, attacker-influenced)
  → HostNormalizer.normalize   rejects user-info, non-http(s) schemes, ASCII percent-escapes,
                               structural characters, over-long labels → NormalizedHost
  → AutoFillGate.page          a URL whose scheme is http → .insecurePage (F6.9); domains pass
  → ScopeMatcher.match         exclusions first; exact = 2·labels+1, subdomain = 2·labels
  → ItemRanker.rank            top specificity wins; less specific matches are *shadowed*
                               (keeps Amazon retail off the AWS console), ties are ambiguous;
                               an item of a shared vault shadows only within its own vault
  → AutoFillGate.candidates    refuses a host only shared vaults are scoped to that resembles
                               another vault's site (.resemblesSavedSite)
  → AutoFillGate.decide        .fill / .chooseAmong / .refuse(FillRefusal)
  → AutoFillGate.authorize     re-checks scope even for an explicit user choice (SEC6)
```

Four invariants to preserve when touching this module:

- Comparison functions take `NormalizedHost`, never `String`, so an un-normalised identifier cannot
  reach a match. Keep that typing.
- Normalisation may never *invent* a match. If an input is not unambiguously a hostname, throw.
- A vault is a trust domain (Z60). `rank`, `candidates`, `decide`, `authorize` and `PhishingDetector.assess` take
  `sharedVaults`, the vaults accounts other than this one may write: a scope there is a member's statement, so it
  shadows nothing outside its vault and recognises a host for its own vault only. The default (`[]`) is for one
  vault's items and for tests; anything that holds several vaults' items passes the session's answer.
- Only `https` pages are filled (PRD F6.9, owner decision 2026-11-16). `decide` and `authorize` both start with
  `AutoFillGate.page`, which refuses an `http` URL as `FillRefusal.insecurePage` before matching, so no choice gets
  past it; anything in `WatchwordAutoFill` that lists, saves or generates for a page reads it through `page` too.
  Domain identifiers carry no scheme and are unchanged. The form's action and the page behind a QuickType tap are
  not visible to the extension, so those two cases are not refused (architecture §9): don't claim otherwise.

`PhishingDetector` exists because the above is silent by design: on `аmazon.com` (Cyrillic а) nothing
matches, the UI shows nothing, and the person types the password by hand. It turns that silence into
`PhishingAssessment.suspicious` (visual-skeleton confusables, mixed script, punycode, bounded edit
distance, saved label out of registrable position). `FillRefusal` carries the assessment so the UI can
explain itself. A saved name spelled otherwise (equal once folded, different as written) is a confusable wherever it
stands in the host, so compare names both ways, and find a host's name before folding it: folding first moves the public
suffix. What is looked for out of position must be a name and not a word ordinary hosts hold, or one member's scope
makes them all warn (`SoughtName`, `commonWords`, `spellings`): never search the top-level domain, never take a
registry's word in the host (`registryWords`) for another spelling, and let a shared vault's scope speak neither by an
operator's name in the public suffix nor by a common name's domain at a host's end or hyphenated. See
`docs/05-anti-phishing.md`.

`PublicSuffix` is a deliberately small embedded list, not the full PSL — adopting the ~14,000-entry
file is a supply-chain decision with an open ADR. Don't expand it into a de facto PSL; add the
entry and note the tradeoff, or escalate to the ADR.

### Fail-closed validation in `WatchwordEnvelope`

`EnvelopeHeader` is the authenticated prefix `magic(4) version(2) kind(1) keyID(16) nonce(12)
aadLength(2) aad ciphertext`. Kind, version and magic are checked *before* any payload is touched, so
record-swap and kind-confusion attacks fail without decryption. `Envelope.parse(_:expecting:)` then
checks the key ID and compares the embedded `aad` byte-for-byte with `EnvelopeContext.canonicalAAD()`
re-derived from the storage location (record, vault, schema, kind, key, record version); only then does
`RecordCipher.open` decrypt, with the *whole* serialized header as the AEAD's associated data. Callers
build the expected context from where they found the record, never from the record.

`KDFParameters` enforces two-sided bounds: a floor against downgrade (650k PBKDF2 iterations, 16-byte
salt) and a ceiling against a tampered header turning every unlock into a hang (25M iterations). Both
directions are tested; keep both when adjusting constants.

### The cryptographic core

`docs/02-architecture.md` §4 is the spec; the code cites it. Invariants worth knowing before editing:

- Key bytes live in `SecureBytes`, not in CryptoKit key objects: `EncryptionKey`, `Keyset` and `SecretKey`
  hold `SecureBytes` and build `SymmetricKey`/`Curve25519` keys per operation, so `zeroise()` on lock is
  real. Reading a zeroised buffer traps on purpose (an all-zero key is the worst key). CryptoKit
  plaintext comes back as `Data`; convert with `SecureBytes(wiping:)`.
- Decryption and HPKE failures all surface as `CryptoError.authenticationFailed` — never distinguish a
  wrong password from tampering.
- Every nonce is claimed in the key's `NonceLedger` (shared by all copies of an `EncryptionKey`) and a
  repeat throws `nonceReuseDetected`. Seal only through `RecordCipher.seal`.
- Every signature is domain-separated (`SignatureDomain`), and `Signatures.verify` rejects small-order
  Ed25519 keys; `PublicKeyBundle.init` validates (lengths, low-order X25519, small-order Ed25519,
  self-signature), so a bundle value is always a checked one.
- Anything unwrapped or opened takes its identity (vault ID, key ID, account ID) from the storage
  location the caller passes in, never from the record or grant itself — `VaultKey.unwrap`,
  `Keyset.unwrap` and `VaultKeyGrant.open(as:from:vaultID:keyID:)` all follow this.
- Production code never copies key material out with `Array(secureBytes)`; use `unprotectedCopy()` for
  non-secret values so every escape is searchable.
- Crypto code imports `Crypto` (apple/swift-crypto), never `CryptoKit`, and carries no platform conditional: on Apple
  platforms `Crypto` re-exports CryptoKit, on Linux it is the same API over BoringSSL (ADR 0006). The one exception is
  `PBKDF2.swift`, which calls CommonCrypto on Apple platforms and swift-crypto's `CryptoExtras` (linked on Linux only,
  because it compiles BoringSSL) elsewhere; keep the conditional there. Linux results are evidence about the logic;
  the Mac package job, against CryptoKit, is the gate.

## Conventions

- **Swift 6 language mode**, strict concurrency. Public types are `Sendable` and usually `Hashable`.
- **Errors, not optionals, for security decisions.** Typed error enums (`HostNormalizationError`,
  `FillRefusal`, `KDFValidationError`, `EnvelopeError`) name the reason so tests assert on it.
- **No third-party dependencies, ever, without an ADR.** The one exception is swift-crypto (ADR 0006).
  `.github/scripts/assert-no-dependencies.sh` fails CI on any other package or product, a version or `Package.resolved`
  commit other than the ones it names, `CryptoExtras` linked on a non-Linux platform, a system-library target but
  `CSQLite` (which only `SecureMemory` may depend on, and only on Linux), a target dependency outside ADR 0012's layers
  ("The core and platform services"), a product that offers a test-only target, `.binaryTarget`, `.plugin(` or
  `unsafeFlags`, a build setting of any tool, anything else in a target or package of either manifest that the script
  does not name, a manifest with a block comment, an `import` line other than `import PackageDescription`, or one of a
  list of names that tell machines apart (`#if`, `Context`, `ProcessInfo`, `getenv`, `#file`, `random`, `hashValue`,
  `MemoryLayout`, `FileManager`, ...: it must evaluate to the same package everywhere, and the list is a tripwire that
  cannot be complete), and a language mode other than Swift 6. Shipped crypto comes only from CryptoKit,
  Security.framework and CommonCrypto.
- **`Apps/project.yml` is held to an allowlist** (`.github/scripts/yaml-audit.py`, run by the same script): every key,
  target type, dependency kind and build setting the spec may hold is named there, source paths stay inside `Apps/`,
  and the strict-memory-safety, warnings-as-errors, script-sandboxing and Swift 6 settings must be present. A new
  key or setting is refused until it is added to that list in the same pull request. The reader takes a subset of
  YAML (block mappings and sequences, one-line scalars, one-line flow sequences) and refuses the rest, so write the
  spec and the workflows plainly: no anchors, flow mappings, quoted keys or values continued on the next line.
- **No unsafe constructs** outside `SecureMemory` — enforced by the strict build (`build:strict`, in CI on both
  platforms) plus the `.github/scripts/assert-unsafe-confined.sh` tripwire (a marked construct would compile anywhere,
  and `@_silgen_name`-style bindings are not flagged by the compiler at all). No symlink or submodule anywhere, and no
  two paths that differ in capitals alone. No non-Swift files under `Sources/` but the two of `Sources/CSQLite`, held to
  their exact bytes, and no C, assembly, module map or binary library anywhere else in the tree; `CSQLite` and `SQLite3`
  are named in no code, tests included, but on the three lines of `SQLiteConnection.swift` that import them; no custom
  target paths, no experimental features (`assert-no-dependencies.sh`). Inside
  `SecureMemory`, every unsafe construct is marked with the `unsafe` keyword (SE-0458): `unsafe (expression)`, the
  form the module uses throughout, or `unsafe expression`, which Swift 6.4 parses the same way. Never
  `unsafe(expression)` without the space: that parses as a call to a function named `unsafe`, and since the Swift
  6.0/6.1 stand-in (`UnsafeMarker.swift`) was removed with those compilers, there is none, so it fails the build
  ("cannot find 'unsafe' in scope") — loudly, which is the safe failure.
  An outer `unsafe` does not cover closure bodies; mark each level. Calls to stdlib `withUnsafe*` were
  flagged by Swift 6.3 (Xcode 26, not supported) but are not by 6.4, so the module passes a method reference
  (`src.withUnsafeBytes(dst.copyMemory(from:))`), which keeps the marker necessary whichever way a compiler
  classifies the call; keep that form.
- **A password, a passphrase or the Secret Key is typed into a `SecureField` only** (docs/02-architecture.md §10): a
  person's own keyboard may type into any other field. To show it, put text beside the field, never another field in
  its place. `test_secret_fields.py` reads the views for it.
- `WatchwordMatching` deliberately does not import AuthenticationServices; it mirrors
  `ASCredentialServiceIdentifier` with its own `ServiceIdentifier` so the logic is testable under
  plain `swift test`. Keep core modules platform-independent (ADR 0012); adapters belong in a service module, and
  only UI and OS glue in `Apps/`.
- Doc comments cite the requirement or architecture section that motivates the code. Follow that —
  the "why" is load-bearing here, and `docs/` is updated in the same PR as the behaviour it describes.
- **ADRs come in two files** (`docs/adr/0012-*` is the model). `NNNN-name.md` is for people and short: the bottom line
  first, then the problems and the proposed solutions, then further detail. `NNNN-name-guide.md` is for models: exact
  rules, names, checks and rejected alternatives. A small ADR needs only the first. A citation of part of an ADR
  ("ADR 0011, decision 3") means its guide, where there is one, so keep the headings that code cites. Neither file
  records its own drafts and reviews (findings go in `docs/06-adversarial-review.md`), and nor does a commit message or
  pull request description: they describe the change as it stands.
- British spelling in prose and comments (normalisation, zeroisation); American in API names
  (`normalize`, `HostNormalizer`).
- swift-format with `.swift-format` is a CI gate: 120-column lines, 4 spaces, ordered imports,
  no block comments, no semicolons.

## Fixes: write the rule and the approach down first

Any nontrivial fix starts as text, not code (`docs/03-implementation-plan.md`, working agreements). Nontrivial means
anything beyond a typo or a change whose correctness is evident from the diff alone: every fix to sync, crypto,
sharing, the Keychain or the vault session, every fix for a review finding, and every flaky-test fix. Before editing,
write down:

1. **The rule.** The invariant the fix restores or establishes, stated so a reviewer can check code against it ("a
   version leaves the bands only when the store's row contains it, a deletion that saw it erases it, or the person
   discards it"), with the existing rule it belongs to (a section of `docs/02-architecture.md`, an ADR, or the
   invariant lists here) or a note that it is new.
2. **The approach.** What changes, every path that can reach the state the rule governs (all the exits, not the one
   the finding named), and what the fix deliberately leaves alone. For each path, say what consumes its outcome next
   (the caller, the loop that picks the value up again, what is persisted, written or reported) and follow it until
   it leaves the system or comes back to the rule. A path list that stops at "it stays there" is where the reviews
   found the bugs the list missed. State the cost of any fallback (what a conservative "mark everything dirty"
   makes the next sync do).
3. **The tests.** Which tests fail before the fix and pass after, and the mutants they must kill. Run the mutants
   with `mise run test:mutate <mutants.json>` (below, "Tests"), never by editing a checkout and restoring it.

The rule goes into the doc that owns it in the same pull request; the rule and the approach go into the commit message.
A review checks the code against the written rule and re-audits every path the approach lists. Rounds of fixes that
skipped this step kept adding bugs to the mechanisms they introduced; rounds that started from the rule converged.

## Tests

- **Flaky tests are bugs.** A test that fails and then passes with nothing changed points at a test that is poorly
  abstracted, misses a checkpoint (it acts before the state it needs exists), leaves asynchronous work unawaited or
  undetected, or sits on unreliable test infrastructure. CI retries a failed app test once (`mise run app:test`), and
  re-runs a failed package test once, alone (`mise run test`, `test:adversarial`), so that a flake whose fix is under
  way does not block everyone. A retry is relied on only for a listed test, for at most 14 days, and is never the fix.
  Every test that passed only on a retry is reported (a `Flaky test` annotation, a job-summary section, a
  `flaky-tests.txt`), and its pass counts only if
  `mise-tasks/test/known-flakes.txt` names it with the branch or issue fixing its root cause: any other retried pass
  fails the job, and so `Required checks`, with an error telling the author to fix the test or list it. A new flake
  thus blocks the pull request that met it until a root-cause branch exists (listing it is a reviewed line naming that
  branch and the date, `added=YYYY-MM-DD`); remove the line in the pull request that lands the fix. An entry counts for
  14 days from its date (UTC): after that the retried pass fails again, and `mise run audit:known-flakes` (in the
  `scripts` job) fails every pull request, until the flake is fixed or the line renewed with its reason
  (`renewed=YYYY-MM-DD <why it is not fixed yet>`). The check is by date, offline, not a look at the branch: no network
  or token in a gate.
  **An adversarial test never qualifies**, and the list refuses one: its re-run is diagnosis ("failed, then passed when
  run alone"), and the step fails, because a
  nondeterministic failure of a security test may be the violation it checks for (`lockWinsDuringArchiveDerivation` is
  "lock() always wins"). `test:long` runs once, with no re-run. Each flake is fixed at its root cause on its own branch
  and worktree, following the rule-first policy above, so that it never needs the retry. Never fix a flake with a
  longer timeout, a sleep, or a skip. Check a fix by repetition with no retry
  (`mise run app:test <platform> --only-testing <id> --repeat 30`, or `mac-run.yml`'s `repeat` input from a cloud
  session; for a package test, `mise run test --no-retry --filter <id>` in a loop). The package tests aim to be
  deterministic (seeded randomness, an injected clock, no sleeps), but they flake too: a month of runs found four
  (`AdversarialSharedVaultTests/lateRenameStoredAgain()`, `LongRunningItemMergeLawTests/randomHistories(_:)`,
  `AdversarialArchiveTests/lockWinsDuringArchiveDerivation()`, `LongRunningSyncSimulationTests/convergence(_:)`: type
  names, which the list and a filter match, not the files' names). Their
  re-run (`mise-tasks/test/rerun.py`) selects exactly the failed tests, from the xUnit files `swift
  test --xunit-output` writes, and runs nothing when it cannot account for the whole failure (a crash, a target that
  reported failures with no failed test named, more than 20 failures). The gates that both frameworks and every
  adversarial suite ran read the first run, and an adversarial suite that failed there is an error whatever its re-run
  showed. The app report (`mise-tasks/app/flaky-tests.py`) reads the result bundle's tree and xcodebuild's output
  together and fails where they disagree, and where either cannot be read or is in a form it does not know (a node
  type outside Xcode's published schemas, named with where it is in the tree; no test case; no XCTest result line):
  neither is trusted alone. The one exception is a run xcodebuild failed in which neither source names a test (it did
  not compile, or its runner never started): one plain line says so, with no `Flaky test` annotation, and the run fails
  on xcodebuild's status. Each source counts as naming no test only in a form the report knows (no tree printed, or a
  known tree with no test in it; an output with no line of any test's activity), so a format change stays loud, and a
  run xcodebuild passed is never read that way. A retried app test needed its retry when it failed and then did not
  fail, whether it passed, was skipped or ended as an expected failure: only a failure makes a second run, so each is
  reported, and it counts only if listed and its retry passed or ended as an expected failure. A skipped retry is no
  evidence the test passes and never counts, listed or not, in either path (the package re-run fails a test skipped on
  its re-run). Every run prints the tree's node types and skeleton to the log, so a CI log holds a real tree; the
  node-type list, the shape of a retry in the tree and the output's line forms held on the one macOS run that retried a
  test (Mac run 48253798933, Xcode 27) and stay unproven on iOS until a simulator run retries one, and the package
  re-run, run for real only on Linux, until a macOS leg runs it.
- **Mutation checks** run with `mise run test:mutate <mutants.json>`, never by editing a checkout: an agent that
  mutated a worktree in place and was interrupted (a container restart) left the mutant there. The file lists each
  mutant's `name` (unique ignoring case), `file`, exact `find` (it must match exactly once in HEAD's file, or the mutant
  is an ERROR), `replace` and the `filter` (a `swift test --filter` regex) that should kill it. Each runs in a slot, a
  copy of HEAD under
  `${XDG_CACHE_HOME:-~/.cache}/watchword-mutate-slots/<repository>-<hash>/`, shared by the repository's worktrees,
  `--jobs N` at a time (default half the cores, at most 4). Every filter is first run unmutated (its baseline, always):
  a mutant whose baseline failed is an ERROR, never a kill. Verdicts come from the run's xUnit files alone, never the
  console. A mutant is KILLED only when they name a failed test the filter selects that is not a known flake: a crash
  SwiftPM names as a test's failure (XCTest under `--parallel`) is a kill, since that test passed on HEAD; a crash it
  names no test for (Swift Testing's file is cut off), a failure only of other tests or of known flakes, a filter whose
  files name no passed test, and a run that passed fewer of the baseline's tests are ERRORs, and a timeout with no
  failed test named a TIMEOUT. SURVIVED needs exit 0 and every test the baseline passed passed again. Results: KILLED,
  SURVIVED, BUILD-FAILED (the compiler's refusal is not a kill), TIMEOUT and ERROR, as a table and
  `mutation-results.json`; exit 0 only if every mutant was KILLED, 1 if any survived or reached no verdict
  (`--report-only` exits 0 once the results are written), 2 for a bad request, 3 if the checkout changed (the results
  file and its logs, where asked to write them, aside). The tool removes and writes only what it made, by construction
  rather than by checks on what it is given: the slots live in a private directory (mode 0700, the user's, under
  ancestors no other user can write; anything else is refused, and the place is not an option), a slot is removed or
  reset only if it carries the tool's marker and its checkout and `.build` are real directories (a link there makes the
  slot half made, and it is made again, the link unlinked and never followed), files are created with `O_EXCL |
  O_NOFOLLOW`, no directory but a slot is ever removed, lock files are never unlinked, and a slots directory that is,
  holds or is inside the checkout, its git directory or a worktree is refused. The results go only to a new file or over
  the tool's own earlier results (it carries `"tool"`), never in a git directory, over a tracked path or through a link,
  and a logs directory is emptied only if a run made it (its marker, JSON naming the tool and the user, verified like a
  slot's, and nothing but a run's files). A mutant's log and xUnit files there are `mutant-<n>-<name>.*`, n its place in
  the file, so no two mutants share a file, whatever their names or the file system's case folding. Slots made under
  `$TMPDIR` before round 2 are not found: remove them by hand.
  Slots are kept warm between runs and locked while one uses them: a `.build` moved to another path rebuilds everything,
  so a new slot pays one full build (4 to 5 minutes on four cores) and a warm one only the incremental build of the
  mutated module and its dependents (6 to 20 s a mutant in `WatchwordSync`); on four cores two warm slots ran nine
  mutants 1.4 to 1.7 times as fast as one. Each slot is put back to HEAD before and after each mutant and after an
  interruption. A clone's slots number at most what its concurrent runs needed at once (about 1.3 GB each); `mise run
  test:mutate --clean-slots`, from any worktree, reclaims the disk, and exits 1 naming any slot it could not remove.
- **Swift Testing** for new suites: `@Suite("display name")`, `@Test("behaviour sentence", arguments:)`.
  Parameterised tests over two sequences use `zip(a, b)`, not two `arguments:` labels.
- **XCTest** survives in `WatchwordMatchingTests` only. Both frameworks must keep executing tests —
  CI greps `test-output.log` for evidence of each and fails if either produced none.
- **Adversarial suites** live in `Tests/WatchwordAdversarialTests`, are named `Adversarial…`, and
  carry `.tags(.adversarial)`. CI asserts each area's `@Suite` display name is present
  (`"envelope and KDF"`, `"AutoFill service matching"`, `"password generator"`,
  `"AutoFill request model"`, `"phishing resistance"`, `"crypto core"`, `"unlock and quick unlock"`,
  `"local vault store"`, `"Keychain item protection"`, `"sync log"`, `"sync log, item metadata"`, `"sync with real keys"`,
  `"hygiene and breach checks"`, `"sharing and membership"`, `"import parsers"`,
  `"account enrolment and device registry"`, `"hygiene in the vault session"`,
  `"shared vaults through the session"`, `"encrypted Watchword archive"`, `"interchange through the session"`,
  `"synced breach-check results"`, `"account screens"`, `"device-local store files"`, `"staging files"`,
  `"Emergency Kit staging"`, `"HTTP client"`, `"sync state (prototype)"`), so
  **renaming a suite breaks CI deliberately** — update
  `mise-tasks/test/adversarial-suites.txt` alongside it (both `test` and `test:adversarial` read it). The suite's
  display name is `"Adversarial: <area>"`, and the check wants Swift Testing's own `Suite "Adversarial: <area>" passed`
  line, once: a suite that is disabled or skipped counts as missing, as does one whose name merely contains
  another's, and `test:adversarial` fails on any skipped test. Don't disable an adversarial test to get a run through. Each adversarial test's doc comment states the concrete threat
  (which adversary from `docs/02-architecture.md` §2, with what access) it checks. A suite only an Apple platform can
  build (`"Keychain item protection"`, `"HTTP transport"`, `"Apple adapters: iCloud Drive
  transport"`, `"…: CloudKit transport"`, `"Emergency Kit staging, renderer"`) has a `darwin:` line, and one only Linux
  can (`"HTTP transport, Linux"`) a `linux:` line: required there, reported as not required elsewhere
  (`mise-tasks/test/adversarial-suites.sh`), so a Linux run's tests and adversarial gates pass outright.
- **A test file that only one platform compiles is one whole-file `#if`, and every suite in it is on a list**: an
  adversarial one has its `darwin:` or `linux:` line above, any other a `darwin:` or `linux:` line in
  `mise-tasks/test/required-suites.txt`, as `<target>.<type>`. The unfiltered `test` fails unless each ran a test on its
  platform and skipped none (`, may skip <test>` on a line names a test for a signed process, and admits no other skip
  and no suite that ran nothing; `audit:unsafe` refuses `Test.cancel`, which reads as a pass), and `test:scripts` fails
  where either list and the suites in `Tests/` differ. The SQLite stores' suites have no guard: they run on both
  platforms, and no `.sqlite` case may stand in another store.
- Any PR touching crypto, envelope, sharing, `SecureMemory`, or a Keychain/LocalAuthentication
  adapter must add or update an adversarial test (`docs/03-implementation-plan.md`, working
  agreements).
- Randomness is injected: production uses `SystemRandomNumberGenerator`, tests use the SplitMix64
  `SeededGenerator` from `WatchwordTestSupport`. Never make production code reach for a seeded generator, and never sleep in a
  test — time will come from an injected `Clock`. One recorded exception: `test_fuzz_fallback.py`'s
  `test_the_tools_own_clock_ends_an_input_that_never_returns` lets the fuzz fallback's watchdog end a genuinely hung
  input on the real clock, about one second (the tool's least timeout, no grace), because what it checks is the
  tool's own clock wired to the watchdog, which an injected clock replaces; it asserts no duration. The fallback's
  other time rules are tested on a fake `RunClock` (`Fuzz/Sources/WatchwordFuzz/Mutate.swift`). Add no other.
- `WATCHWORD_LONG_TESTS=1` and `WATCHWORD_TEST_SEED` are the nightly workflow's knobs for extended
  randomised runs; new long-running tests should honour them via `TestEnvironment`. `test:long` runs, in two
  halves (`--only-sync`: `WatchwordSyncTests`, optimised, the nightly's Linux job; `--without-sync`: its macOS job), the
  adversarial target plus any test whose identifier contains `LongRunning` (the sync simulations are
  `LongRunningSyncSimulationTests`, over fakes, and `LongRunningVaultSimulationTests`, real sessions with vaults,
  enrolment and a revocation; the membership ledger's convergence property is `LongRunningMembershipForkTests`; the
  merge's laws are `LongRunningItemMergeLawTests` and `LongRunningItemMergeExhaustiveTests`), so name a new
  randomised suite that way to have the nightly widen it, make it a Swift Testing suite, and give it a line in
  `mise-tasks/test/long-suites.txt`: each half fails unless every suite the list assigns to it ran, and if any test was
  skipped. A seed replays on the commit of the night it comes from, since how a test draws from it is code.
- `TestVault` adds `WATCHWORD_TEST_SEED` to every seed, so device, vault and record IDs change every night. A test that
  needs an order between them builds it: it compares the IDs it got and gives the roles to suit what it tests (the
  owner is the device that sorts first in `lateRenameLaunderedThroughAMember`, the one that sorts later in
  `reorderedRestore`), and never requires the order of a seed, by a `#require` or a bounded search over seeds.
  Where no role is left to assign, draw the cheapest thing that decides the value (a device key, not a household) under
  a bound whose failure probability the comment states (`restoredDeviceKeys`).
- **A randomised suite's coverage check holds by construction, for every seed.** A check that the schedule exercised
  something (a junk copy planted, a person asked after a store reset, a backup restored, a conflict resolved, a carry
  that had something to rename) is met because the schedule does that thing at a seeded step, at a fixed point where the
  scheduled action itself is attempted again each step until it succeeds (a restore), or in a scripted history checked
  like the random ones, never because a roll happened to reach it: one junk copy at a roll of 1 in 100 over 300 steps
  was missing from about one run in twenty (`LongRunningSyncSimulationTests`, seed 7004), and the merge-law runs counted
  as few as one resolution. Every premise of the argument is made by the test itself (after a store reset, someone is
  asked only if that device had published before it, so every device publishes first in the runs that assert it); an
  interleaving the premise excludes is made by the test too, in a run that does not assert the check
  (`resetConvergence`'s run 3). Rolls may add more. Draw the seeded step and the scripted history from a generator of
  their own (`seed ^ constant`), so they draw nothing from the schedule's generator; what they add can still change
  which branch a later roll takes, so a seed replays on the tree it ran on. Never meet such a check by weakening it,
  skipping a seed, or running the test or the run again until it passes. A frequency bound over many independent
  histories (`LongRunningLateWriteSimulationTests`' `withLateEffects`) is not a one-run precondition: set its threshold
  from the per-history rate a seed sweep measures, so that a seed fails it with probability below one in a million at
  the standard size (the binomial tail), and say so beside it.
  `LongRunningBandSyncSimulationTests`' coverage checks do not meet the rule yet: they rest on rolls, and 3 of 20 seeds
  failed `handOnDeferred > 0` at the standard size.
- Known-answer vectors come from the RFC that defines the primitive, or from an independent
  implementation (Python `hashlib`/`cryptography`), never from round-tripping our own code.

- **Script tests** (`Tests/ScriptTests`, Python `unittest`, `mise run test:scripts`) cover the scripts Swift tests
  cannot reach: `screenshots-index.py`, the `app:screenshots` task, `app:diagnose` and its helpers, the inline steps of
  `screenshots.yml` and of `ci.yml`'s `plan` and `required`, what holds between `ci.yml`'s jobs, and the supply-chain
  gates themselves (`audit:actions`, the adversarial-suite check, `audit:mise-pins`, `audit:mise-lock`,
  `ci:swift-version`, `assert-no-dependencies.sh` with its `Apps/project.yml` allowlist, `assert-unsafe-confined.sh`'s
  test-hook check and its list of what `Apps/` may hold, `assert-portable-core.sh`, the app tasks' resolved-package
  check, `app:release`,
  `app:archive`, `release.yml`'s inline steps, `distribute.py`, `review-release.sh`, `app:test`'s
  retry and flaky-test report, its stall recorder (`stall-recorder.py`),
  what the UI tests' sources must hold (allowances set only through `allowance(_:)`, the tour's part names), `ci:gate`'s
  `--repeat`, the package tests' re-run of failed tests (`rerun.sh`, `rerun.py`) and the suite check across it,
  `test:mutate`, `cloud-setup.sh`, `mise-tasks/swift.sh` with the check that no script builds without it, and
  `required-suites.txt`, `contract-runs.txt` and `system-sqlite.sh`), each run
  as it is against stand-ins for `gh`, `curl`, `mise`, `xcrun`, `sips`, `swift` and `xcodebuild`. Standard library
  only, Python 3.9 syntax (Xcode's `python3`), and bash that macOS's 3.2 runs. CI runs them on Linux, so neither of
  those two is checked by a pull request's run: `mac-run.yml`'s `lint` gate runs them all on a Mac. A change to one of
  those scripts needs its test here; a gate nobody tests is how a `grep` came to stand for a parser.

`docs/04-test-plan.md` maps every requirement to its obligated tests and is the place to check before
claiming a layer is covered.

## CI

`.github/workflows/ci.yml`, on Linux: `plan` (which Mac jobs this run needs), `linux` (the package with mise's Swift and
SQLite: build, tests, the security suite, the strict build), `scripts` (the script tests and the audits that need no
compiler). On macOS: `package-tests` (one job, Xcode 27.0 on `xcode-27`: swift-format, the tests with the security
suite, the strict build, the unsafe-confinement audit) and `app-tests` (a macOS leg and four iOS-simulator legs, each a
group of UI-test classes passed to `app:test` as `--only-testing`/`--skip-testing`; the macOS leg and the import and
export leg also run `app:release`, the only compile of the Release configuration before a release, read afterwards for
the Debug-only UI-test switch and for the SQLite it loads, as `app:archive` reads the app that ships). And `required`
(`Required checks`), the one check branch protection names, so renaming a matrix leg for a runner bump never strands
`main` waiting on a check that no longer reports. It runs on pull requests, pushes to `main`, a dispatch and, whole, on
`main` every Sunday (`schedule`, in a concurrency group of its own). What each job runs, under which `if:` and with how
much time is a table in `test_ci_workflow.py`: a step added, moved behind a condition or removed changes that table in
the same pull request.

**When the Mac jobs are left out.** The rule (`docs/08-repository-hardening.md` §5): only where the run can show that
they could report nothing new, or where the run cannot let anything merge; whatever cannot be shown runs everything; and
`Required checks` never succeeds for a tree whose Mac jobs have neither passed nor been shown unnecessary. `plan`
answers `none` for a push to `main` of a commit that is *shown tested*, and for a ready pull request into `main` that
changes only `docs/**/*.md`, `CLAUDE.md` and `README.md` over such a commit; `draft` for a draft, whose gate is then
named `Draft checks`; `full` for everything else, an API error included. **A failure of `main` lasts until something
newer passes**: a commit is shown tested if its own newest run that said anything (push, dispatch or schedule) passed;
or, where none has, if its pull request's own run tested its tree (five facts, each asked of the API) and a run of its
*parent* passed, one step back and no more. And both cases need the newest scheduled or dispatched run of `main` that
said anything, in 60 days, to have passed: none listed is not taken for none failed. A run says something once its
`Required checks` passed, or did not for any reason but jobs that never started; a job stopped after it started counts
as a failure, since GitHub lists a job that ran out of time exactly so. So merge once the last push run of `main` has
finished, or the next one runs whole; and answer a failure of `main` by fixing it and dispatching `ci.yml` on `main`. A
pull request into another branch always runs them, under the gate's third name, `Branch checks`; GitHub's expressions
ignore case, so the scripts compare the base with `main` again, exactly. `plan` fails, and the gate with it, where the
API shows a ready pull request's run not to be testing a merge of its head into `main`: after changing a pull request's
base, push to it. No Swift file, manifest or `Apps/project.yml` may name `docs/`, `README.md` or `CLAUDE.md` in a string
(`test_ci_workflow.py`): that is what makes documents alone safe to leave out. A check belongs to a head commit, so all
of this binds a fork, whose `.github/` diff is read, and not an account with write access, which can get a green check
on a commit from another base: there the control is who has write access, and the weekly run is what finds it. Never add
a condition that leaves a job out by a name filter, a label or a guess; never let `required` believe `plan` without
seeing its job completed and successful in the listing; and never call a run that tested less `Required checks`.
`test_plan_job.py` breaks each fact alone. The Mac jobs' `if:` compares with `'full'`, so an answer that is missing
skips them and the gate fails. Marking a pull request ready starts a run (`ready_for_review`).

`required` needs every other job, but does not trust
`needs.*.result`, which reads `success` for a matrix job whose leg was cancelled before it ran (run 44175108735,
`docs/06-adversarial-review.md` Z119): its inline `gh api` step (`actions: read`, no checkout) lists every job of the
run attempt and fails unless each but itself (recognised by its name, `SELF`) is completed and successful and the names
are exactly `EXPECTED` and `MAC_JOBS`; or, where `plan` left the Mac jobs out, unless each of `MAC_JOBS` is listed as
skipped (the matrix as one entry, under a name GitHub does not document, so three forms are known and any other fails).
A job cancelled with no runner and no step fails it too, named as one that never ran; that listing is the same whether
GitHub never gave it a runner ("not acquired by Runner of type hosted"), a newer push superseded the run
(`cancel-in-progress`), or a person cancelled it, and only the annotations (`checks: read`, not granted) tell them
apart. A job still unfinished with no runner when the gate starts (a run being cancelled lists its jobs `queued` for a
few seconds after `needs:` counts them done) "had not started" and is named among those that never ran, after real
failures. So, once failed with a job cancelled or unfinished, the step asks for the branch's runs of the workflow: with
a newer one from the same head repository and of the same kind (pull request; push and dispatch; schedule), newer by
run ID (which a re-run keeps; never by `run_started_at`, which a re-run resets, nor the attempt's `created_at`), it
names that run (the greatest such ID listed) and says this one is superseded, with nothing to re-run: for a pull
request's run only if the newer one is of the same pull request and not of a draft, which the listing does not say, and
otherwise to re-run this one; with none listed, and only never-ran or not-started jobs failing, it names runner
capacity, an older run's re-run or a person's cancel and, saying no newer run is listed, advises a re-run unless someone
cancelled it or the pull request shows a newer run. It can say only what the listing shows: GitHub documents the
`branch` filter for push runs only, and promises neither that the branch-filtered listing is current seconds after a
newer run is created nor that a pull request's head branch keeps its name (the concurrency group is keyed on the ref,
the match on the branch name). GitHub does not document the listing's order either, so the gate says no newer run is
listed, or names the one that counts, only when the one page it reads (100 runs at most) holds at least `total_count`
different runs, this one among them; no branch has yet come near 100. If it cannot tell (a request fails, this run's
head repository or branch is missing, or the page is not the whole listing or lacks this run), it names all three
causes, how to tell them apart and their remedies, and which of those kept it from looking; with a newer run, it says
the branch's newest such run counts, that one or a later one. That run-level line is the step's first error, and it
prints ten at most (GitHub annotates a step's first ten only): one a job after it, eight and a count past nine, every
job's line once in the log and all in the job summary. It never calls a pull request's newer run the one that counts
without that condition, never says "every other job succeeded" when none did, and the verdict stays red whatever it
finds (`docs/08-repository-hardening.md` §5). A job or matrix leg added, renamed or removed in `ci.yml` is added to
`EXPECTED` (Linux) or `MAC_JOBS`, and to `needs:`, in the same change; `test_required_checks.py` fails until it is.
Everything Xcode-, AppKit- or screen-dependent runs on `xcode-27`, and since the Xcode 16.4 / macOS 15 floor leg was
dropped (2026-12-10) so does every other macOS job: none uses `macos-15`. Each step after checkout and Xcode selection
is `mise run <task>`; put new CI logic in a task, not inline in a workflow.
`security-nightly.yml` — long randomised runs (two jobs with one seed: on macOS what uses the shipped cryptography and
SQLite, on Linux `WatchwordSyncTests`' long suites, which use neither), the libFuzzer harness in `Fuzz/`
(`mise run fuzz`, on macOS, and on Linux with `--require`, where the toolchain always has libFuzzer), and the audit that
every `uses:` is a 40-hex commit SHA, which also gates pull requests in `scripts`. `mac-run.yml` — dispatch-only, one
gate on one branch on a macOS runner (`mise run ci:gate`), so a cloud session can run Mac-only gates before opening a
pull request; it gates nothing. A dispatch runs the workflow and `ci:gate` as they are on that branch (one cut before
mac-run.yml merged needs a rebase first), so `ci:gate`'s refusals catch mistyped requests, not attackers: write access,
no secrets and the read-only token are the controls. Its `repeat` input (`app:test` only) runs the selected tests n
times with no retry, to show a flaky test failing or its fix holding (`docs/09-cloud-sessions.md` §5).
`claude-pr.yml` — Claude reviews a PR an admin opens ready for review or marks ready, and answers an admin's `@claude`
in a PR comment, review or review comment (in the thread, or on the whole PR for a re-review). It is the one workflow
a pull request can start with a secret and a write-scoped token (`pull-requests: write`, never `contents: write`); its
Claude job alone runs in the `staging` environment, which holds that secret. Its controls are in
`docs/07-supply-chain.md` §3.2. `issue_comment` runs the default branch's copy of the file; the other triggers run the
PR's, so the `authorize` job's "admin only" binds `issue_comment` alone, and what keeps the secret from an account
that can push is the environment's required reviewer (`docs/08-repository-hardening.md` §1.2), a setting the tree
cannot show. The allowlist bounds what Claude can change, not what a comment can say: a steered review could post
the job's secrets, which §3.2 records as open. Don't describe either control as more. Its action is the one third-party action, so it needs its own entry in the repository's allowed-actions list
(`docs/08-repository-hardening.md` §1).
`screenshots.yml` — captures the tour's screens for a PR and attaches them: on the `screenshots` label (and each push
while it is on), on a same-repository head commit whose message has a line that is exactly `[screenshots]` (never a
fork's: the marker is honoured only where pushing needs write access), or on dispatch. `decide` (read-only, no
checkout) chooses; `capture` runs the PR's code (`mise run app:screenshots`, read-only token, no secrets, one leg per
platform) and uploads each set and, unzipped, its one-PNG contact sheet; `comment`, the only job with
`pull-requests: write` (plus `actions: read`), checks nothing out, takes only the screen names from `capture`
(pattern, 40 characters, 99 names), finds the artifacts itself by name among the run's own, links the sheet only if
GitHub will serve it as `image/png`, and creates or updates one sticky comment, recognised by its whole header and
never by the bot author alone (`claude-pr.yml` posts as the same account). It is not a required check, and there is
deliberately no comment command (`docs/07-supply-chain.md` §3.2). Its two no-checkout jobs are inline `gh api`, as are
`ci.yml`'s `plan` and `required`: a job that checks nothing out is the one place a mise task cannot go; `mise run
test:scripts` (in the `scripts` job) runs those scripts as they are in the file against a stand-in `gh`, so a change to
any of them needs its test in `Tests/ScriptTests`.
The same capture is the `app:screenshots` gate of `mac-run.yml`.
`release.yml` — a pushed tag `vMAJOR.MINOR.PATCH` ships that commit: the Mac app signed, notarised and attached to a
GitHub release, the iOS app in TestFlight (ADR 0013). The rule is `docs/07-supply-chain.md` §4.1: `check` proves the
commit (on `main`, `Required checks` passed in `ci.yml`'s own run there), a version above every published one and the
environment's rules; `build-*` compile, with no secret (`mise run app:archive`, also a `mac-run.yml` gate); `sign-macos`
and `upload-ios`, alone in the environment `release`, sign the build by its SHA-256 and compile nothing; `attest` and
`publish` hold the write tokens and check nothing out, and `publish` fails unless GitHub calls the release immutable.
Never give a job two of those three (repository code that builds, a secret, a write token), never add a secret to
another step, and never believe an Apple tool's exit status alone. The signing is `mise-tasks/app/distribute.py`, plain
Python and not a mise task, so that nothing but Apple's tools, `openssl` and `curl` runs beside the keys; its table of
entitlements is held equal to `Apps/project.yml` by `test:scripts`, so a new entitlement, bundle or embedded library
changes both; every command it starts is written out in its test. What a tool says is printed only through `quote`. A
tag runs its own copy of the file, so the environment's required reviewer is the boundary, and only the owner may create
a tag `v*` (`docs/08-repository-hardening.md` §7, and §10, the runbook). What the owner reads before approving comes
from `.github/scripts/review-release.sh`, run from a copy outside the repository: it compares with the newest release
that has their approval in GitHub's record of its run, stops at a newer tag without one until they answer for it from
their own list (a write account can delete a run, GitHub deletes each after 90 days, and an older baseline can hide a
revert: never offer one as the answer, only `--since nothing`, and never let the answer stand against a run that is
there), and takes nothing a write account can create (a release, "latest", a branch, a tag outside `v*`) as a baseline.
Never tell them to compare with anything else. The command a downloader checks with is in `README.md`, because notes can
be edited. Both apps' unsigned builds have passed on a Mac; nothing after them has run, with a certificate or against
Apple's services: say so until it has.

One check on every PR has **no workflow file**: `Analyze (swift)`, from CodeQL *default setup*,
which GitHub configures in repository settings and runs on a generated workflow you cannot see in
the tree. Don't go looking for it in `.github/`, and don't add a `codeql.yml` to "fix" its absence —
that would run CodeQL twice. Inspect it instead:

```sh
gh api repos/ericsuh/watchword/code-scanning/default-setup   # state, languages, query suite
gh api repos/ericsuh/watchword/code-scanning/alerts --jq '.[] | {rule: .rule.id, state, path: .most_recent_instance.location.path}'
```

Two consequences worth knowing. It is the one piece of CI that does **not** follow the
SHA-pinning rule, because the queries are versioned by GitHub rather than by this repository — an
accepted exception, recorded in `docs/07-supply-chain.md` §3.4, not an oversight. And its check
name is derived from the configured language set, so enabling a second language renames it and
silently drops it from any branch-protection list that named the old one.

Supply-chain rules that apply to edits in `.github/`:

- **Pin actions to full commit SHAs**, never tags; add the `# v4`-style comment and the mapping in the
  header block. `audit:actions` fails the pull request otherwise (`scripts` job), and the nightly again. No local
  actions (`uses: ./…`): the audit refuses every one, because the manifest it would run is the pull request's own.
- Keep `permissions: contents: read` at workflow and job level, `persist-credentials: false` on every
  checkout, and the trigger as `pull_request` — never `pull_request_target`. A pull request's two jobs with more
  (`pull-requests: write` in `claude-pr.yml` and in `screenshots.yml`'s `comment`) check out and run nothing from
  the pull request; a job that runs the pull request's code never holds a write token. `ci.yml`'s `required` adds
  `actions: read` (read-only: to list its own run attempt's jobs and, once failed with a job cancelled or unfinished, to
  read the attempt and the workflow's runs of its branch; the workflow ID and branch come from the API, the ID only as
  digits in the path, the branch only as a `-f` query field, and neither is printed) and `plan` adds `actions: read` and
  `pull-requests: read` (what a commit was merged from, and that run's jobs); neither checks anything out.
- Xcode selection goes through `.github/scripts/select-xcode.sh`, not a third-party action.
- mise is configured in `mise.toml`, `mise.lock` and `mise-tasks/` alone: `mise run audit:mise-pins` refuses any other
  tracked file it could read (`.tool-versions`, `.config/mise/`, `mise.<env>.toml`, ...).
- Build tools reach CI only through mise, locked, so every tool needs a `mise.lock` entry
  (URL and SHA-256, or BLAKE3 for Swift). An entry with a URL and no checksum is installed unchecked, so
  `mise run audit:mise-lock` (in the `scripts` job) refuses one. Bump a tool by editing `mise.toml` and locking **that
  tool alone**: `mise lock --platform macos-arm64,linux-x64 <tool>` for gh and (on a Mac) xcodegen, and on Linux
  `mise lock --platform linux-x64 swift` for Swift, whose digest you then put in by hand, and `mise lock --platform
  linux-x64 conda:libsqlite` for SQLite, whose version `Tests/SecureMemoryTests/SQLiteVersionTests.swift` names too;
  commit them all. For a tool mise does not list on the machine (XcodeGen on Linux, Swift on a Mac) the command writes
  nothing and exits 0. A tool for one platform says so in `mise.toml` (`os`); never set `MISE_DISABLE_TOOLS`, since
  `mise install` of a disabled tool ignores pin and lock. Without a tool's name the command also writes a macOS entry
  for Swift. `mise.toml`'s `[settings]` (`locked`, no auto-install in tasks) hold for every machine, so only `mise lock`
  writes the lock; add no other setting. Swift's digest comes only from a download checked against its signing key
  (`docs/07-supply-chain.md` §3.3). mise itself is pinned by version and SHA-256 in `.github/scripts/install-mise.sh`
  (and again in `cloud-setup.sh`; `mise run audit:mise-pins`, in the `scripts` job, fails if they differ), and a bump is
  reviewed like an action pin. That script also writes mise's CI settings to `$GITHUB_ENV`, including
  `MISE_TASK_RUN_AUTO_INSTALL=0`, so a job that needs a tool installs it by name (`mise install xcodegen`, `mise install
  swift`, `mise install conda:libsqlite`).

- `cloud-setup.sh` installs a toolchain and SQLite as root on a cloud session's VM: mise's, with `MISE_LOCKED=1`, or
  none. A download that is not the one `mise.lock` names ends the attempt and is reported to the session. Never add a
  second installer or a fallback after a failed check, the system's SQLite included (`docs/07-supply-chain.md` §3.3).

`.claude/` and other agent/editor configuration is intentionally uncommitted
(`docs/07-supply-chain.md` §5). `docs/08-repository-hardening.md` is the `gh` runbook for branch
protection, signing and rulesets.
