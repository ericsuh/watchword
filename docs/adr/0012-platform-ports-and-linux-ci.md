# ADR 0012: A portable core over injected ports, adapters held to shared contracts, and Linux in CI

Status: accepted (the owner's requirements and decisions of 2026-12-10, quoted below; the design and analysis are
left to this document). Date: 2026-12-10. Amends ADR 0001 (one system-library module, `CSQLite`, may hold the only
non-Swift files under `Sources/`) and ADR 0006 (Linux test builds also link SQLite, and CI builds them with a Swift
toolchain from mise). **Nothing here is implemented yet.** This document and the rules it writes into `CLAUDE.md`,
`02-architecture.md` §15, `04-test-plan.md` and `07-supply-chain.md` are slice 1; slices 2 to 5 (below, "Slices")
build it, and each states what it changed and what it verified. Where the text below says "will", the code does not
exist at the commit this document lands on.

**The owner's requirements (verbatim, 2026-12-10).**

> make sure the architecture of the package has a cross-platform core, platform agnostic service dependencies that are
> injected, linux implementations of injected dependencies that is tested on linux, macOS implementations of injected
> dependencies that are used to run some subset of those tests on macOS to ensure the dependencies properly conform to
> the interface and don't have unexpected interactions or differences, and then the app-specific tests which should
> run on macOS.

> get sqlite via mise. is the "linux secret store" an analog for keychain? if so, write an emulated/mock one. this is
> only used for testing anyway. use mise if possible

And, from the same exchange: move the non-Apple CI jobs to Linux; add a Linux package-test job pinned to Swift 6.1 and
to the current release; the macOS package legs stay the gate; swift-format lint stays on macOS.

## Context

An inventory of the tree at `56b2b88` (one commit before this document's base, `047bc4c`, which touched no Swift)
found the shape the owner asks for half there. Line numbers below were checked again at `047bc4c`.

**Ports exist; their implementations sit in the wrong places.** Every effectful service the core uses is already a
protocol (the 31 top-level protocols in `Sources/`, and `CloudKitDatabase` inside its `#if`, include all of them).
But:

- Three SQLite adapters live inside core modules, each compiled out off Apple platforms by `#if canImport(SQLite3)`
  (`Sources/WatchwordStore/SQLiteRecordStore.swift:1`, `Sources/WatchwordSync/SQLiteSyncStateStore.swift:1`,
  `Sources/WatchwordKit/SQLiteSharingStore.swift:1`). They are the only reason `WatchwordStore` and `WatchwordSync`
  depend on `SecureMemory` (`Package.swift:60`, `:65-69`, whose comment says so).
- `FileSyncTransport`, a portable adapter, lives in `WatchwordSync`; `FileDeviceLocalStore`, `FileSyncStoreMarker`,
  `AutoSyncDriver` and `PendingDownloads`, all portable and tested on Linux, live in the Apple-adapter module
  `WatchwordPlatform`, and one port, `SyncStoreMarker`, is declared there
  (`Sources/WatchwordPlatform/SyncStoreMarker.swift:16`). `WatchwordTestSupport` cannot name `WatchwordPlatform`
  (`Package.swift:133-142`), so that port's contract cannot live where the others do.
- The core reaches a platform service directly in two places: `KDFCalibration.calibrate(clock: ContinuousClock())`
  (`Sources/WatchwordKit/VaultSession.swift:1740`) and `AutoLockSettings.platformDefault`'s `#if os(macOS)`
  (`Sources/WatchwordKit/AutoLockPolicy.swift:21-27`, untested on every platform). `StagingFolder` in
  `WatchwordPresentation` uses `FileManager` directly (`Sources/WatchwordPresentation/StagingFolder.swift:26`, `:43`),
  portably, with a Darwin-only backup flag (`:128-133`).

**Linux implementations are missing, or silently replaced.** On Linux, `swift test` lists 2,490 test functions of the
2,586 declared: 96 are compiled out, 95 of which run under `swift test` on macOS (the SQLite suites, every Apple
adapter's suites, and five adversarial areas marked `darwin:` in `mise-tasks/test/adversarial-suites.txt:14-15`,
`:31-33`, which `adversarial-suites.sh:84-93` reports as "not required" off Darwin). Worse, the record-store contract's
`.sqlite` case builds an `InMemoryRecordStore` on Linux
(`Tests/WatchwordStoreTests/RecordStoreContractTests.swift:19-23`), so 17 cases labelled "sqlite" test the in-memory
store again and pass; the sync-state contract drops the case instead
(`Tests/WatchwordSyncTests/SyncStateStoreTests.swift:18-24`), which is honest. `SQLiteSharingStore` is run by no
test anywhere.

**Shared contracts exist for two ports only.** `SyncTransportContract`
(`Sources/WatchwordTestSupport/SyncTransportContract.swift:9`) runs against the in-memory and directory transports on
both platforms and against the iCloud Drive and CloudKit adapters on macOS; `BandTransportContract`
(`Sources/WatchwordTestSupport/BandTransportContract.swift:8`) against the in-memory and hostile band transports.
That is the model this ADR generalises. Nothing runs one behavioural specification against `FakeKeychain`,
`InMemoryKeychainStore` and `SystemKeychainStore`; `LocalAuthenticationGate` has no test at all.

**The Keychain's behaviour is asserted by a fake and checked nowhere.** `FakeKeychain`
(`Sources/WatchwordTestSupport/Fakes.swift:47`) scripts biometric outcomes and drops biometry-bound items on an
enrolment change (`:147-152`), and nearly every session test runs on it. The real adapter's round trip needs a signed,
entitled process: under `swift test` and in CI it is skipped
(`Tests/WatchwordPlatformTests/SystemKeychainStoreTests.swift:9-12`, `:50`), and it runs only through
`mise run app:test-keychain --team <ID>` in the `WatchwordKeychainHost` app (`Apps/project.yml:228-268`), on a
developer's Mac. The CI app-tests macOS leg compiles the same file unentitled (`Apps/project.yml:284-292`), so CI runs
its error mapping (`SystemKeychainStoreTests.swift:62-68`) and the adversarial query-shape tests, nothing more. The
port's error carries an `OSStatus` (`Sources/WatchwordKit/Ports.swift:65`).

**No production composition is under test.** The `--uitest` launch builds in-memory ports throughout
(`Apps/Shared/AppEnvironment.swift:82-109`); the production branch (`:121-127`: `SQLiteRecordStore`,
`SystemKeychainStore`, `LocalAuthenticationGate`) runs under no automated test, package or app.

**CI runs nothing on Linux.** Every gate job runs on macOS (`.github/workflows/ci.yml`: `package-tests` `:37-96`,
`adversarial-tests` `:98`, `strict-memory-safety` `:132`, `lint` `:156-190`, `app-tests`, `release-build`); only
`Required checks` (`:330-347`) and the nightly pinning audit run on Ubuntu. Linux runs happen in cloud sessions only
(`.github/scripts/cloud-verify.sh`). The `lint` job's script tests and three audits need no Apple tool (the 369 script
tests at `56b2b88` passed on Linux). The strict-memory-safety job compiles out every Linux-only branch in `SecureMemory`
(`Sources/SecureMemory/SecureBytes.swift:66-68`, `:250-254`), so no CI job compiles them under
`-strict-memory-safety`. The floor is misstated: `Package.swift:1` says tools 6.0 and `ci.yml:47` "Swift 6.0", but
swift-crypto 4.5.2's manifest declares tools 6.1, and Xcode 16.4 ships Swift 6.1.2.

**The repository's rules block SQLite on Linux.** On Linux no `SQLite3` module exists: neither the toolchain nor
Glibc's module map provides one, so `canImport(SQLite3)` is false even with `libsqlite3-dev` installed. The routes to
one collide with written rules: only `.swift` files under `Sources/`
(`.github/scripts/assert-unsafe-confined.sh:56-57`), only `regular` and `test` targets at their conventional paths
(`.github/scripts/assert-no-dependencies.sh:244-247`), C functions only from imported system modules, never bound
by hand (`assert-unsafe-confined.sh:15-16`), and no third-party code without an ADR.

## Decision

### D1. Four layers, and a dependency rule a tripwire checks

1. **Core**, portable by construction: `WatchwordModel`, `WatchwordMatching`, `WatchwordGenerator`,
   `WatchwordEnvelope`, `WatchwordCrypto`, `WatchwordStore` (the port and `InMemoryRecordStore`), `WatchwordSync`
   (ports, engines, in-memory implementations), `WatchwordSharing`, `WatchwordHygiene`, `WatchwordInterchange`,
   `WatchwordAutoFill`, `WatchwordKit` (`VaultSession`, the policies, the ports and their in-memory implementations)
   and `WatchwordPresentation`. It imports Foundation, `Crypto` and `SecureMemory`'s portable API (`SecureBytes`,
   `ConstantTime`, PBKDF2, `SharesExecutor`), and reaches no file system, database, OS service or Apple framework but
   through a port it declares. It never constructs a platform adapter; the app injects one. `SyncStoreMarker` moves
   from `WatchwordPlatform` into the core, and so do `AutoSyncDriver` and `PendingDownloads` (into `WatchwordSync` or
   `WatchwordKit`, by what each imports).
2. **Portable adapters**, a new module, **`WatchwordAdapters`**: the real implementations that build and run on
   Linux and on Apple platforms. `SQLiteRecordStore`, `SQLiteSyncStateStore` and `SQLiteSharingStore` (moved out of
   `WatchwordStore`, `WatchwordSync` and `WatchwordKit`), `FileSyncTransport`, `FileDeviceLocalStore` and
   `FileSyncStoreMarker`. Their platform differences (iOS file protection, the Darwin backup flag) stay as narrow
   `#if os(...)`/`canImport` lines, each covered by a contract or adapter test on the platform that has it. After the
   move, `WatchwordStore` and `WatchwordSync` depend on `SecureMemory` no longer. `URLSessionHTTPClient` moves here if
   the `HTTPClient` contract passes against `FoundationNetworking`'s `URLSession` on Linux; if not, it stays an Apple
   adapter and Linux has `FakeHTTPClient` alone, and the contract says which obligation failed.
3. **Apple adapters**, `WatchwordPlatform`, Apple-only by construction: `SystemKeychainStore`,
   `LocalAuthenticationGate`, `CoordinatedFileSyncTransport`, `CloudKitTransport` with `SystemCloudKitDatabase`, the
   Emergency Kit PDF, `AppContainer`. Each implements a core port that also has a portable implementation (in
   `WatchwordAdapters`, in the core's in-memory set, or in `WatchwordTestSupport`), so the core is testable on Linux.
4. **App** (`Apps/`): the composition root (`AppEnvironment`), SwiftUI, AppKit and UIKit, and the app-only services
   (clipboard, sleep notifications, window protection, the camera scanner). Tested by the app suites on macOS and the
   iOS simulator.

`SecureMemory` sits under all four: the one module allowed unsafe code (ADR 0001). Its portable API is open to every
layer; its system bindings (`SQLiteConnection`, `KeychainBridge`, `LocalAuthenticationBridge`, `CoreGraphicsBridge`)
are for adapters only.

**The dependency rule.** A core module depends only on core modules, `SecureMemory` and swift-crypto, names none of
`SecureMemory`'s system bindings, and carries no platform conditional (`#if os(...)`, `canImport` of an Apple
framework); compiler and `DEBUG` conditionals are not platform conditionals. `WatchwordAdapters` may depend on the
core and `SecureMemory`, never on `WatchwordPlatform`. `WatchwordPlatform` may depend on both. Only `Apps/` and test
targets compose them. Slice 4 adds the check to `assert-no-dependencies.sh` (target dependencies from the dumped
manifest; binding names and platform conditionals from the core's sources), with `test:scripts` cases.

`StagingFolder` is the one known exception: portable Foundation file code in a core module, tested on Linux, with
one Darwin-only line. The tripwire names it with that reason; moving it behind a port is a follow-up, not this ADR.

*Why.* The owner's first requirement in so many words. Adapters inside core modules are why the Linux suites are
absent rather than red, why `WatchwordSync` "imports only Foundation" yet depends on the unsafe module, and why a
portable port's contract cannot live in `WatchwordTestSupport`. A rule nobody checks drifts (`CLAUDE.md` "Conventions"
already said "adapters belong in `Apps/`" while three lived in core modules).

*Rejected.* **Adapters in `Apps/`**, as `CLAUDE.md` said: ADR 0001's milestone-2 amendment already rejected it, since
no package gate would build them. **One adapter module for both kinds**: an Apple-only file in it is compiled out on
Linux, which is the "absent, not red" problem again, one level down. **A port for every Foundation type**
(`FileManager`, `Date`): Foundation is portable, and the port's job is to separate what differs between platforms,
not to wrap the standard library.

### D2. One contract per platform-facing port, run against every implementation

- Each platform-facing port gets a contract in `WatchwordTestSupport`, shaped like `SyncTransportContract`: a set of
  named obligations run against a factory, each returning what it found wrong. Ports: `RecordStore`,
  `SyncStateStore`, `SharingStateStore`, `VerifiedContactStore`, `DeviceLocalStore`, `SyncStoreMarker`,
  `KeychainStore`, `BiometricGate`, `DeviceKeyStore`, `HTTPClient`, and the existing `SyncTransport` and
  `BandTransport`; `BandStateStore` gets one with its first persistent implementation. `WatchwordTestSupport` keeps
  out of the adapter modules: the adapter test targets pass the factories.
- **Every implementation in `Sources/` runs it**: production adapters, in-memory implementations and the test-only
  emulations (D4). Test-local wrappers that only inject failures are exempt.
- **An obligation an implementation cannot meet is declared, never skipped silently**: by name, in the
  implementation's contract run, with the reason, and printed in the run's output. No implementation stands in for
  another: the record-store contract's in-memory `.sqlite` case goes (slice 3 makes the real one build on Linux).
- **Where each runs.** On Linux (`swift test`): every contract against the in-memory implementations, the portable
  adapters (real SQLite, the real file system) and the emulations. On macOS (`swift test`): the same, plus each Apple
  adapter that can run unattended: `CoordinatedFileSyncTransport`, `CloudKitTransport` over `FakeCloudKitDatabase`,
  `LocalAuthenticationGate`'s CI-safe subset (a stable answer, never a throw; `.unavailable` on a runner with no
  biometrics), and `URLSessionHTTPClient`. `SystemKeychainStore` runs the Keychain contract only in the entitled
  `WatchwordKeychainHost` (`app:test-keychain`, local, signed); CI keeps its unentitled error-mapping test.
- The macOS package legs keep running the whole package suite, core included: on Apple platforms `Crypto` is
  CryptoKit and PBKDF2 is CommonCrypto, so the core's cryptography is itself a platform dependency, chosen at compile
  time (ADR 0006). The macOS-only work is the Apple adapters' contract runs and the app suites.

*Why.* The second half of the owner's requirement: Apple implementations "run some subset of those tests on macOS to
ensure the dependencies properly conform to the interface and don't have unexpected interactions or differences". A
contract is the only way the same test reaches both sides; a fake's claims about a platform are worth what has been
run against that platform.

*Rejected.* **Per-implementation suites** (today's `SQLiteRecordStoreTests` beside `RecordStoreContractTests`): they
drift, and nothing says which behaviours both promise. **Contracts in each test target**: a port used by two targets
gets two copies. **Skipping an obligation with `.enabled(if:)`**: a skip reads as "nothing to see" in a green run.

### D3. SQLite on Linux comes from mise, through one system-library module (owner decision)

- `mise.toml` will name `conda:libsqlite` at **3.55.0**, Linux only (`os = ["linux"]`; mise 2026.9.11 honours the
  filter: on this VM a tool marked `os = ["macos"]` was neither listed nor due to install, and one marked
  `["linux"]` was; `mise ls-remote conda:libsqlite` lists 3.55.0). On macOS the SDK's SQLite is used, as today.
  `mise.lock` pins the conda package and its conda dependencies by URL and SHA-256 (the probe resolved `libsqlite`,
  `libzlib`, `libgcc`, `libgomp` and `_openmp_mutex`; slice 3 records what `mise lock` actually writes).
- One system-library target, **`CSQLite`**: `Sources/CSQLite/module.modulemap` and `Sources/CSQLite/shim.h`, with fixed
  contents (a `[system]` module over `#include <sqlite3.h>`, linking `sqlite3`), `pkgConfig: "sqlite3"`, no
  `providers`. `SecureMemory` depends on it with `condition: .when(platforms: [.linux])`, the form the manifest
  already uses for `CryptoExtras` (`Package.swift:9-10`), so the manifest stays free of `#if`.
  `SQLiteConnection.swift` stays the only file that imports a C module for SQLite: `#if canImport(SQLite3)` gains
  `#elseif canImport(CSQLite)`. The stores never import SQLite themselves (they use `SQLiteConnection`'s safe API,
  `SQLiteRecordStore.swift:2-4`), so their guards, and the tests' (13 `canImport(SQLite3)` sites today), go.
  Named `CSQLite`, not `SQLite3`, so it can never shadow the SDK's module on Apple platforms.
- **Tripwires, narrowed rather than relaxed.** `assert-unsafe-confined.sh` allows exactly those two files with exactly
  that content; `assert-no-dependencies.sh` allows target type `system` for exactly `CSQLite`, with
  `pkgConfig: "sqlite3"`, no `providers`, depended on only by `SecureMemory` under a Linux condition. Everything else
  stays refused, with `test:scripts` cases for each refusal.
- **Build and link.** The mise tasks put conda's `lib/pkgconfig` on `PKG_CONFIG_PATH` and give the test binaries a run
  path to a directory that holds only `libsqlite3.so*`, so conda's `libgcc_s` and `libgomp` cannot shadow the
  system's runtime (checked with `ldd` in slice 3). No `unsafeFlags` in the manifest: a linker flag is the task's, on
  Linux only. A test asserts the loaded library's `sqlite_version()` equals the pinned one when the task says which, so
  a build that silently found another SQLite fails. STRICT tables need 3.37 or later; there is no library-version
  check in the stores today, so an older library fails at `CREATE TABLE … STRICT`, closed.
- With SQLite on Linux, `AdversarialVaultStoreTests.swift`'s Keychain suite (`:350`, which names `SystemKeychainStore`)
  moves out of the file's `#if canImport(SQLite3)` (`:1`) into a Security guard of its own, and
  `adversarial-suites.txt:14` (`darwin: local vault store`) loses its prefix: the suite becomes required on Linux.

*Why.* The SQLite stores are the code that ships; testing them on Linux means building them there. A module map is
the only route that keeps C declarations coming from SQLite's own header (no hand bindings), and mise pins the library
by version and hash where `apt` gives whatever the image carries (Ubuntu 20.04's 3.31 fails `STRICT`). An experiment
on this VM (option A below, with the system's 3.45.1) built the whole package and passed the record-store and
sync-state contracts against real SQLite, the SQLite suites, `sqliteAcrossRelaunch` and "Adversarial: local vault
store"; the two tripwires failed on exactly the two files and the `system` target, nothing else.

*Rejected* (the options considered):

- **A. A `.systemLibrary` named `SQLite3`, from apt's `libsqlite3-dev`.** The shape chosen, but the name could shadow
  the SDK's module (not checked on macOS), and the library is unpinned.
- **B. `dlopen` and `dlsym` in `SecureMemory`.** Passes the grep tripwires but breaks the rule they state: about 22
  function signatures written by hand, checked by no header, so a mismatch is silent undefined behaviour; two code
  paths for one binding.
- **C. `@_silgen_name`/`@extern(c)` declarations.** Refused outright by `assert-unsafe-confined.sh:73-74`;
  `@_silgen_name` uses the Swift calling convention, wrong for C; `@extern(c)` needs an experimental feature.
- **D. Vendoring the amalgamation.** A quarter of a million lines of C under `Sources/` that no gate scans.
- **E. A pure-Swift Linux store.** No rule conflict, but the Linux tests would then exercise code that never ships,
  and `StoreChange`'s atomicity would be rebuilt on files.
- **F. The status quo, made honest.** Drop the substituted case; SQLite stays Mac-only and `SQLiteSharingStore` stays
  unrun on Linux. Better than today and still not what the owner asked for.

### D4. The Linux Keychain analogue is an emulation, test-only (owner decision)

- **`EmulatedKeychain`** in `WatchwordTestSupport`, never in a product. It emulates what the core relies on: item kinds
  and accessibility classes; a locked device refusing when-unlocked items with `interactionNotAllowed`;
  `.quickUnlockKey` released only after a successful biometric evaluation of the current enrolment, and invalidated
  when the enrolment changes; `ThisDeviceOnly` items absent after a modelled restore; delete semantics. `FakeKeychain`
  becomes it or is retired in its favour: one emulation, not two.
- **`KeychainStoreContract`** encodes those claims. It runs on Linux and macOS against `EmulatedKeychain` and
  `InMemoryKeychainStore`, and against `SystemKeychainStore` in the entitled host. `InMemoryKeychainStore` (Debug app
  builds only, `Sources/WatchwordKit/InMemoryPorts.swift:4-8`) cannot be swapped for the emulation, since no
  production target may link `WatchwordTestSupport` (`assert-no-dependencies.sh:260-261`): it runs the contract and
  declares what it lacks (no biometric binding, no lock state).
- **What the signed host can check.** Unattended: the round trip, replacement, a missing item reading as `nil`,
  deleting a missing item, independence per account and per item kind, the prompt ignored for every item but the
  Local Unlock Key, and, where the Keychain reports them, the attributes it stored. Not unattended, anywhere: a
  biometric success or cancel, an enrolment change, a locked device, a restore from backup. For
  `SystemKeychainStore` those obligations are declared in the contract as manual and point at their cases in
  `docs/manual-tests/`. So the emulation's claims about the real Keychain become checked facts only as far as an
  unattended signed run reaches, and the rest is written down as such.
- **No production Linux secret store is written**, and "nothing unlocks on a boolean" holds in the emulation: its
  biometric path releases a key that the session still has to carry through the LUK, AUK and keyset chain.

*Why.* The owner's answer to "is the Linux secret store an analogue of the Keychain": yes, emulate it, for tests.
A real Linux store would add a weaker store that compiles everywhere, beside the vault (ADR 0004's threat), with none
of the Keychain's binding to the device, the passcode or the biometric enrolment.

*Rejected.* **A file-backed store** (0600 files under a 0700 directory): a plain-text Secret Key beside the vault, and
quick unlock as a file read. **Secret Service or the kernel keyring**: a native dependency, a module map, a session
bus a headless runner lacks, and pointer code in `SecureMemory` that no Apple job compiles. **`InMemoryKeychainStore`
as the Linux analogue**: it has no biometric or lock model, so the session's quick-unlock paths would go untested.

### D5. Swift on Linux comes from mise (owner decision)

- `mise.toml` will name `swift` twice, Linux only:
  `swift = [{ version = "6.4.3", os = ["linux"] }, { version = "6.1.2", os = ["linux"] }]`. mise 2026.9.11 parses that
  form and lists both on Linux, and neither with the filter set to `["macos"]` (probed on Linux only; slice 2 checks
  a macOS runner); the plain array `["6.4.3", "6.1.2"]` cannot carry `os`, and an inline table's `version` must be a
  string. 6.1.2 is the Swift in Xcode 16.4, the supported floor; 6.4.3 is
  the current release. Both have Ubuntu 24.04 x86_64 tarballs and signatures on download.swift.org (HTTP 200,
  2026-12-10).
- mise's core `swift` backend verifies swift.org's detached signature with a key bundle compiled into mise
  (`src/plugins/core/swift.rs:127-137` at v2026.9.11). swift.org publishes no checksum, so `mise lock` records the URL
  only and fills the SHA-256 at the first install (`swift.rs:361-367`). Slice 2 makes that first install on a machine
  that also verifies the same tarball against `cloud-setup.sh`'s single pinned key
  (`.github/scripts/cloud-setup.sh:191`) and that the toolchain reports the release asked for (`:254-268`), and
  commits the hashes; from then on `MISE_LOCKED=1` installs are hash-checked.
- How a matrix leg selects 6.1.2 rather than 6.4.3 under `MISE_LOCKED=1` is verified in slice 2, not assumed:
  `MISE_SWIFT_VERSION=6.1.2` changes `mise ls --current` (probed), but not yet with the lock in force.
- On macOS the tool is filtered out: there mise would install swift.org's `.pkg` with no signature check
  (`swift.rs:74-93`), and the compiler that builds the package is Xcode's.

*Why.* "Use mise if possible": tools reach CI only through mise with a lock entry (`07-supply-chain.md` §3.3), and the
same pin then serves a developer's Linux machine and CI.

*Rejected.* **A repository script over the tarball** (cloud-setup.sh's verification, factored out): the strongest
provenance (one pinned fingerprint, the release check), but a second installer beside mise; it remains the check the
first install is held to. **A `swift:<version>-noble` container pinned by digest**: `yaml-audit.py actions` audits
`uses:` only, so a `container:` digest would be checked by nothing, and the image's whole contents join the trust
base. **The runner's preinstalled Swift**: unpinned, drifts with image updates, and has no 6.1.

### D6. CI

- A new job, **`linux`** (`ubuntu-24.04`, x86_64), a matrix over Swift 6.1.2 and 6.4.3: `audit:dependencies` (the
  manifest dumped on Linux too), `build`, `test` (with today's evidence that both frameworks ran) and
  `test:adversarial`; on 6.4.3 also `build:strict`, because the Linux-only branches (`SecureBytes`' Glibc path, and
  `CSQLite` after slice 3) are compiled by no Apple strict job.
- A new job, **`scripts`** (`ubuntu-24.04`): `test:scripts`, `audit:actions`, `audit:mise-pins`, `audit:known-flakes`
  and `audit:unsafe`, none of which needs a compiler. They leave the macOS `lint` job, which keeps `swift format lint`
  alone (swift-format comes with Xcode, and Linux 6.4.x and Xcode 27's copy can disagree on a rule).
- `required` (`Required checks`) adds both jobs to `needs:` and `EXPECTED`, with `test_required_checks.py` updated in
  the same change; `ci:gate` and `mac-run.yml` learn of the move.
- The Linux jobs keep every supply-chain rule: actions pinned by SHA, `permissions: contents: read`,
  `persist-credentials: false`, tools only through mise with `MISE_LOCKED=1`.
- The macOS package legs, the adversarial, strict-memory-safety, app-test and release-build jobs stay as they are.

*Why.* A Linux leg makes the cloud session's evidence a gate's evidence, and the 6.1.2 leg compiles
`UnsafeMarker.swift:8`'s `!compiler(>=6.2)` branch on Glibc for the first time. Jobs that need no Apple tool should
not wait for a macOS runner.

*Rejected.* **Moving the package tests off macOS**: the macOS legs test what ships (CryptoKit, CommonCrypto, the SDK's
SQLite). **Narrowing them to the platform subset now**: possible once the Linux job has a record, not before.

### D7. The smaller seams, in scope because each is the core reaching a platform service directly

- `ContinuousClock()` at `VaultSession.swift:1740` becomes injected.
- `AutoLockSettings.platformDefault`'s `#if os(macOS)` becomes an explicit platform value the app supplies.
- The two byte-identical copies of `FakeCloudKitDatabase` and `StubURLProtocol` (in `WatchwordPlatformTests` and
  `WatchwordAdversarialTests`) become one copy that both targets reach.
- Stale text: the planned-ports list in `02-architecture.md` §15 (fixed with this document); "Drafted and not yet built
  or run on a Mac" in `CoordinatedFileSyncTransport.swift:29-30`, which both macOS legs compile and test; the 6.0
  floor in `Package.swift:1` and `ci.yml:47`; `CLAUDE.md`'s module list and CI section.

## Consequences

- Linux CI runs what cloud sessions run today, about 2,490 tests, and after slice 3 the SQLite suites too: the record
  store's 7 and its contract's real `.sqlite` case, the sync state store's 5, `sqliteAcrossRelaunch`, and the 15 tests
  of "Adversarial: local vault store", which becomes required on Linux. "Keychain item protection" and the Apple
  adapters' adversarial suites stay `darwin:`.
- `SQLiteSharingStore` runs for the first time (slice 5's `SharingStateStore` and `VerifiedContactStore` contracts).
- The Keychain, biometric gate and device-key ports get contracts; the fake's claims about the Keychain are either
  checked in the signed host or named as manual.
- The manifest gains a module, `WatchwordAdapters`, and a system-library target; `Fuzz/Package.swift` keeps the
  products it names (it depends on `WatchwordStore` and `WatchwordSync`), or slice 4 updates it in the same change.
- ADR 0001 and ADR 0006 carry amendments pointing here. `CLAUDE.md`, `02-architecture.md` §15, `04-test-plan.md` and
  `07-supply-chain.md` state the rules now, as the plan, so later slices are reviewed against written rules.

## Residual risks, stated plainly

- **The Keychain contract cannot run in CI.** CI cannot sign, and the data-protection Keychain needs a signed process
  with an access-group entitlement. In CI the Keychain adapter's error mapping and query shape are checked, nothing
  of its behaviour. The contract runs against it only on a developer's Mac, under `app:test-keychain`, and the
  behaviours that need a person or a device state are manual cases. A regression in `SystemKeychainStore` can reach
  `main` green.
- **conda-forge is a new supply source**, for a test-only native library: `libsqlite` and its conda dependencies, as
  conda-forge built them, pinned by URL and SHA-256 in `mise.lock`. It runs inside Linux test binaries with the
  checkout's privileges and no secrets; it never reaches an Apple build (the tool is Linux-only in `mise.toml`, the
  target is Linux-only in the manifest, and the tripwire checks both conditions). Its build options are not the SDK's:
  a Linux pass is evidence about the store's logic and the SQLite API, not about the SQLite that ships. A Linux build
  outside the mise tasks can find a system SQLite through `pkg-config`; the version test above catches that only
  under the tasks.
- **mise's swift backend trusts its bundled key set**, any key in it rather than one pinned fingerprint, and records
  the SHA-256 only after a first install. The committed hash, taken from an install cross-checked against the
  single-key verification, is what makes later installs strict; the trust event is that first install, and a bump
  repeats it.
- **Linux results remain evidence about logic; macOS stays the gate.** CryptoKit against BoringSSL (Ed25519 signing is
  randomised on one and deterministic on the other, `Sources/WatchwordSharing/VaultSharingCode.swift:27-29`),
  CommonCrypto's PBKDF2 against `CryptoExtras`', the SDK's SQLite against conda's, and every `#if canImport(Darwin)`
  line differ, and only the macOS legs test what ships.
- **A contract checks what it states.** An obligation nobody wrote down is checked against no implementation; the
  contracts grow as findings show a gap, as `SyncTransportContract` did.

## Slices

Each is a reviewed pull request, stacked on the one before, and updates the documents above where it changes what
they describe.

1. **This ADR and the rules** (documents only).
2. **CI on Linux.** mise Swift (D5), the `linux` and `scripts` jobs, `Required checks`, `ci:gate`, the 6.1 floor's
   comments. The package tests on Linux as the code is then (SQLite suites still compiled out), so CI lands before the
   restructure and guards it.
3. **SQLite on Linux.** mise `libsqlite`, `CSQLite`, the tripwire amendments and their script tests, the Keychain
   suite split out, the SQLite guards removed, the SQLite suites and "local vault store" required on Linux.
4. **The module restructure.** `WatchwordAdapters`; the SQLite and file adapters out of the core; `SyncStoreMarker`,
   `AutoSyncDriver` and `PendingDownloads` into it; the dependency-direction tripwire; the D7 seams.
5. **Contracts and the emulated Keychain.** The contracts of D2 in `WatchwordTestSupport`, run where D2 says;
   `EmulatedKeychain`; `WatchwordKeychainTests` running the Keychain contract.

## Out of scope, recorded as follow-ups

- Ports for the app-only services (clipboard, sleep notifications, window protection, the auto-lock tick, the
  scanner), and `StagingFolder` behind a port.
- A signed CloudKit test host (the live CloudKit test, `CloudKitTransportTests`, is set up by no task or host).
- Any production Linux product.
- Narrowing the macOS package legs to the platform subset, once the Linux job has a record.
- The nightly fuzz job on Linux, where swift.org toolchains carry libFuzzer (`mise-tasks/fuzz`).
