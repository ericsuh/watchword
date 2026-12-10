# ADR 0012: A portable core over injected ports, services held to shared contracts, and Linux in CI

Status: accepted (the owner's requirements and decisions of 2026-12-10, quoted below; the design and analysis are
left to this document). Date: 2026-12-10. Amends ADR 0001 (one system-library module, `CSQLite`, may hold the only
non-Swift files under `Sources/`) and ADR 0006 (Linux test builds also link SQLite, and CI builds them with a Swift
toolchain from mise). **Nothing here is implemented yet.** This document and the rules it writes into `CLAUDE.md`,
`02-architecture.md` §15, `04-test-plan.md` and `07-supply-chain.md` are slice 1; slices 2 to 5 (below, "Slices")
build it, and each states what it changed and what it verified. Where the text below says "will", the code does not
exist at the commit this document lands on. Revised the same day, before any slice landed, for two further owner
requirements (quoted below): the rules for the core (D8) and the names of the service modules (D1).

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

Then, the same day, on the core:

> Add these other rules for the "Core":
> * No platform-dependent conditional compilation
> * Platform dependencies should be modeled with abstract interfaces and dependency injection (though we will not use a
>   reflection-based dependency injection framework, just injection via parameters and constructors.
> * As much of Watchword's business logic, especially related to vault reads, writes, and sync resolution, lives in
>   the core.
> * Adapter interfaces should be as simple and thin as possible, to minimize the complexity of the platform-specific
>   pieces.
> * Use invariants, types, and tests to ensure correctness, as close to formal program verification as possible. We
>   may eventually want to rewrite this in Lean and then cross-compile to Swift/Rust/etc., or use Rust with a formal
>   verifier. Write code as if you will eventually do so.

And on the names:

> Instead of "WatchwordAdapters" and "WatchwordPlatform", maybe we should call it something more evocative like
> "WatchwordCommonServices", "WatchwordMacOSServices", and "WatchwordLinuxServices"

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

**Against the owner's rules for the core (D8), the tree at `047bc4c` has these gaps.**

- *Platform conditionals.* In core modules: the three SQLite stores (each guarded at `:1`, with an iOS file-protection
  block at `SQLiteRecordStore.swift:36`, `SQLiteSyncStateStore.swift:40`, `SQLiteSharingStore.swift:31`),
  `AutoLockPolicy.swift:22` and `StagingFolder.swift:128`. In what will become the common services:
  `FileDeviceLocalStore.swift:194`, `:201` (iOS protection) and `:209` (the Darwin backup flag). In core test targets:
  `RecordStoreContractTests.swift`, `SQLiteRecordStoreTests.swift`, `SyncStateStoreTests.swift` and
  `VaultSyncTests.swift:215`, all over SQLite. The one other conditional in the core is `#if DEBUG` around a test meter
  (`Sources/WatchwordSync/BandSyncState.swift:150`). In `SecureMemory`: `SecureBytes.swift:3-9`, `:66`, `:250`,
  `PBKDF2.swift:4`, `:38`, `UnsafeMarker.swift:8`, and one whole-file guard on each binding (`SQLiteConnection.swift:1`,
  `KeychainBridge.swift:1`, `LocalAuthenticationBridge.swift:1`, `CoreGraphicsBridge.swift:1`).
- *Effects not injected.* Every random draw and clock read in the core has an injectable form, with a convenience
  overload or default argument that uses the system's (`RecordCipher.swift:48-52`, `VaultSession.swift:225-237`,
  14 `SystemRandomNumberGenerator()` sites in all), except `ContinuousClock()` at `VaultSession.swift:1740`, which no
  caller can replace. `UUID()` draws from the system in core logic at `ExportModel.swift:169`, `:182` and
  `StagingFolder.swift:42`.
- *A capability found by a dynamic cast*: `merger as? any BandRecordMerger`
  (`Sources/WatchwordSync/SyncPorts.swift:136`).
- *Decisions in the services and the app.* The record store's semantics are already written once in the core
  (`StoreChange.validate`, `accountToStore` and `allDeletions`, `Sources/WatchwordStore/RecordStore.swift:124`, `:166`,
  `:102`), and each implementation calls them inside its own atomic section (`SQLiteRecordStore.swift:201-207`,
  `InMemoryRecordStore.swift:25-35`). The sync state store's are not: which pending deletion wins, which removal
  applies, and when a quarantined entry is already held are decided twice, by `InMemorySyncStateStore`
  (`Sources/WatchwordSync/SyncState.swift:387`, `:398`, `:405`) and by `SQLiteSyncStateStore` (`:267`, `:312`, `:365`).
  `CloudKitTransport` decides when a missing zone is a reset from its own record of having seen it
  (`Sources/WatchwordPlatform/CloudKitTransport.swift:202-215`). The app decides how often auto-lock is checked, with a
  fixed 15-second loop (`Apps/Shared/AppModel.swift:134-140`). The sharing stores are already thin: opaque blobs by key
  (`Sources/WatchwordKit/SharingPorts.swift:11-18`, `Sources/WatchwordSharing/VerifiedContacts.swift:52-58`).

## Decision

### D1. A core, three service modules and the app, and a dependency rule a tripwire checks

1. **Core**, portable by construction and bound by D8: `WatchwordModel`, `WatchwordMatching`, `WatchwordGenerator`,
   `WatchwordEnvelope`, `WatchwordCrypto`, `WatchwordStore` (the port and `InMemoryRecordStore`), `WatchwordSync`
   (ports, engines, in-memory implementations), `WatchwordSharing`, `WatchwordHygiene`, `WatchwordInterchange`,
   `WatchwordAutoFill`, `WatchwordKit` (`VaultSession`, the policies, the ports and their in-memory implementations)
   and `WatchwordPresentation`. It uses Foundation, the primitives (D8.2) and nothing else, and performs no effect but
   through a port it declares. `SyncStoreMarker` moves from `WatchwordPlatform` into the core, and so do
   `AutoSyncDriver` and `PendingDownloads` (into `WatchwordSync` or `WatchwordKit`, by what each imports);
   `StagingFolder`'s naming and sweeping stay in the core over a file port, its file calls go to the common services.
2. **`WatchwordCommonServices`** (new; slice 4): the real implementations that build and run on every platform.
   `SQLiteRecordStore`, `SQLiteSyncStateStore` and `SQLiteSharingStore` (moved out of `WatchwordStore`,
   `WatchwordSync` and `WatchwordKit`), `FileSyncTransport`, `FileDeviceLocalStore`, `FileSyncStoreMarker` and the
   staging folder's files. **It carries no platform conditional either** (D8.1): the platform's file attributes (the
   data-protection class, exclusion from backup) are applied through a thin port the services are constructed with,
   which `WatchwordAppleServices` implements, `WatchwordLinuxServices` implements as a recording no-op, and the
   services' contracts check was applied to every file and directory each creates (the database, `-wal`, `-shm`, the
   folders). After the move, `WatchwordStore` and `WatchwordSync` depend on `SecureMemory` no longer.
   `URLSessionHTTPClient` moves here if the `HTTPClient` contract passes against `FoundationNetworking`'s
   `URLSession` on Linux without a conditional; if not, it stays an Apple service and Linux has `FakeHTTPClient`
   alone, and the contract says which obligation failed.
3. **`WatchwordAppleServices`**, today's `WatchwordPlatform` renamed (slice 4, with its test target): Apple only.
   `SystemKeychainStore`, `LocalAuthenticationGate`, `CoordinatedFileSyncTransport`, `CloudKitTransport` with
   `SystemCloudKitDatabase`, the Emergency Kit PDF, `AppContainer`, and the file-attribute port's Apple
   implementation. Each implements a core port that also has a portable implementation (in the common services, the
   core's in-memory set or `WatchwordLinuxServices`), so the core is testable on Linux.
4. **`WatchwordLinuxServices`** (new; slice 4, `EmulatedKeychain` in slice 5): the implementations a Linux build
   uses where neither the core's in-memory set nor the common services apply. It holds `EmulatedKeychain` with the
   biometric enrolment it models (D4) and the file-attribute port's recording no-op; `UnavailableBiometricGate` stays
   where it is, in the core (`Sources/WatchwordKit/InMemoryPorts.swift:29`). **Test builds only**: no product, no
   `Apps/` target and no shipped module may depend on it, checked like `WatchwordTestSupport`. Its code carries no
   platform conditional, so it compiles and its contracts run on macOS too: "Linux" names the build that uses it, not
   where it compiles.
5. **App** (`Apps/`): the composition root (`AppEnvironment`), SwiftUI, AppKit and UIKit, and the app-only services
   (clipboard, sleep notifications, window protection, the camera scanner), holding no decision (D8.4). Tested by the
   app suites on macOS and the iOS simulator.

Under all of them, the **primitives** (D8.2): `SecureMemory`'s portable API and swift-crypto. `SecureMemory`'s system
bindings (`SQLiteConnection`, `KeychainBridge`, `LocalAuthenticationBridge`, `CoreGraphicsBridge`) are not
primitives: they are for the service modules only.

**The dependency rule.** core ← `WatchwordCommonServices` ← (`WatchwordAppleServices` | `WatchwordLinuxServices`).

- A core module depends only on core modules, `SecureMemory` and swift-crypto, names none of `SecureMemory`'s system
  bindings, and carries no platform conditional (D8.1).
- `WatchwordCommonServices` depends on the core and `SecureMemory` (its SQLite binding), never on a sibling.
- `WatchwordAppleServices` and `WatchwordLinuxServices` may depend on the core, `SecureMemory` and the common services,
  never on each other.
- Only `Apps/` composes `WatchwordAppleServices`; only test targets (and `WatchwordTestSupport`, itself test-only)
  compose `WatchwordLinuxServices`; `WatchwordTestSupport` names no other service module, so the service test
  targets pass the contracts their factories (D2).
- Slice 4 adds the manifest half to `assert-no-dependencies.sh` (target dependencies from the dumped manifest), and a
  new script, `.github/scripts/assert-portable-core.sh`, for the source half (D8.1, D8.6); both with `test:scripts`
  cases, both run by `mise run audit`.

**Why the common services are not core** (the owner asked). They perform effects, the core performs none but through
ports (D8.3), and an effect is what a proof or a translation cannot carry: a port to Lean or verified Rust would take
the core and write its own edge. The common services are that edge for Swift: SQLite through a C binding, files
through `FileManager`. Keeping them out of the core also keeps `SecureMemory`'s system bindings out of the core's
dependency graph. The more of the stores' semantics move into the core (D8.5), the smaller this module gets: ideally
statements in a transaction and files in a directory.

*Why.* The owner's first requirement in so many words. Adapters inside core modules are why the Linux suites are
absent rather than red, why `WatchwordSync` "imports only Foundation" yet depends on the unsafe module, and why a
portable port's contract cannot live in `WatchwordTestSupport`. A rule nobody checks drifts (`CLAUDE.md` "Conventions"
already said "adapters belong in `Apps/`" while three lived in core modules).

*The names.* The owner suggested `WatchwordCommonServices`, `WatchwordMacOSServices` and `WatchwordLinuxServices`.
This ADR takes the first and third and **departs from the second**, which the owner can overrule: today's
`WatchwordPlatform` ships in the iOS app and both AutoFill extensions as well as on macOS (the Keychain,
LocalAuthentication, CloudKit, coordinated files, the PDF, the App Group path), so "MacOS" would mislead; it becomes
`WatchwordAppleServices`.

*Rejected.* **Adapters in `Apps/`**, as `CLAUDE.md` said: ADR 0001's milestone-2 amendment already rejected it, since
no package gate would build them. **One service module for every platform**: an Apple-only file in it is compiled out
on Linux, which is the "absent, not red" problem again, one level down. **The common services in the core**: above.
**Narrow platform conditionals in the common services**, as this ADR first decided: each would be a line tested on
one platform only, and the file attributes they set are a policy the Apple services can supply through one thin port.
**A port per Foundation type** (`FileManager`, `Date`): a port is shaped by what the core needs (a staging folder, a
record store), not by the library under it; Foundation's values (`Date`, `Data`, `URL`) stay usable in the core.

### D2. One contract per platform-facing port, run against every implementation

- Each platform-facing port gets a contract in `WatchwordTestSupport`, shaped like `SyncTransportContract`: a set of
  named obligations run against a factory, each returning what it found wrong. Ports: `RecordStore`,
  `SyncStateStore`, `SharingStateStore`, `VerifiedContactStore`, `DeviceLocalStore`, `SyncStoreMarker`,
  `KeychainStore`, `BiometricGate`, `DeviceKeyStore`, `HTTPClient`, and the existing `SyncTransport` and
  `BandTransport`, and the file-attribute port (D1); `BandStateStore` gets one with its first persistent
  implementation. `WatchwordTestSupport` names no service module but `WatchwordLinuxServices`: the service test
  targets pass the factories.
- **Every implementation in `Sources/` runs it**: the common, Apple and Linux services and the core's in-memory
  implementations. Test-local wrappers that only inject failures are exempt.
- **An obligation an implementation cannot meet is declared, never skipped silently**: by name, in the
  implementation's contract run, with the reason, and printed in the run's output. No implementation stands in for
  another: the record-store contract's in-memory `.sqlite` case goes (slice 3 makes the real one build on Linux).
- **Where each runs.** On Linux (`swift test`): every contract against the in-memory implementations, the common
  services (real SQLite, the real file system) and the Linux services. On macOS (`swift test`): the same, plus each
  Apple service that can run unattended: `CoordinatedFileSyncTransport`, `CloudKitTransport` over
  `FakeCloudKitDatabase`, `LocalAuthenticationGate`'s CI-safe subset (a stable answer, never a throw; `.unavailable`
  on a runner with no biometrics), and `URLSessionHTTPClient`. `SystemKeychainStore` runs the Keychain contract only
  in the entitled `WatchwordKeychainHost` (`app:test-keychain`, local, signed); CI keeps its unentitled error-mapping
  test.
- The macOS package legs keep running the whole package suite, core included: on Apple platforms `Crypto` is
  CryptoKit and PBKDF2 is CommonCrypto, so the core's cryptography is itself a platform dependency, chosen at compile
  time (ADR 0006). The macOS-only work is the Apple services' contract runs and the app suites.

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

- **`EmulatedKeychain`** in `WatchwordLinuxServices` (D1), never in a product. It emulates what the core relies on:
  item kinds and accessibility classes; a locked device refusing when-unlocked items with `interactionNotAllowed`;
  `.quickUnlockKey` released only after a successful biometric evaluation of the current enrolment, and invalidated
  when the enrolment changes; `ThisDeviceOnly` items absent after a modelled restore; delete semantics. A biometric
  gate over the same model reports its enrolment, so a test changes it in one place. `FakeKeychain` and
  `FakeBiometricGate` become thin test controls over it or are retired in its favour: one emulation, not two.
  `WatchwordTestSupport` (whose `TestVault` builds sessions on the fake today) depends on `WatchwordLinuxServices`
  for it; both are test-only, and `WatchwordLinuxServices` depends on no test module.
- **`KeychainStoreContract`** encodes those claims. It runs on Linux and macOS against `EmulatedKeychain` and
  `InMemoryKeychainStore`, and against `SystemKeychainStore` in the entitled host. `InMemoryKeychainStore` (Debug app
  builds only, `Sources/WatchwordKit/InMemoryPorts.swift:4-8`) cannot be swapped for the emulation, since no
  production target may link `WatchwordLinuxServices` (checked as `WatchwordTestSupport` is,
  `assert-no-dependencies.sh:260-261`): it runs the contract and declares what it lacks (no biometric binding, no lock
  state).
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

- `ContinuousClock()` at `VaultSession.swift:1740` becomes injectable (D8.3).
- `AutoLockSettings.platformDefault`'s `#if os(macOS)` (`AutoLockPolicy.swift:21-27`) becomes
  `AutoLockSettings.default(for:)` over a core enum of device classes that the app passes: the app supplies the fact,
  the core keeps the choice (D8.1, D8.4).
- `StagingFolder` (`StagingFolder.swift:26`, `:42-43`, `:128-133`) keeps its names and sweep rules in the core and
  reaches its files through a port implemented in the common services, its backup flag through the file-attribute
  port (D1).
- `merger as? any BandRecordMerger` (`SyncPorts.swift:136`) becomes a requirement of the port the engine holds (D8.6).
- The two byte-identical copies of `FakeCloudKitDatabase` and `StubURLProtocol` (in `WatchwordPlatformTests` and
  `WatchwordAdversarialTests`) become one copy that both targets reach.
- Stale text: the planned-ports list in `02-architecture.md` §15 (fixed with this document); "Drafted and not yet built
  or run on a Mac" in `CoordinatedFileSyncTransport.swift:29-30`, which both macOS legs compile and test; the 6.0
  floor in `Package.swift:1` and `ci.yml:47`; `CLAUDE.md`'s module list and CI section.

### D8. The rules for the core (owner decision)

The owner's rules, made checkable. They bind the core's sources and the test targets of core modules; D8.1 binds the
common services and `WatchwordLinuxServices` too. Code that predates them is brought into line by slice 4 where D7 and
the audit below name it, and otherwise when it is next changed; a change may not move code away from them.

#### D8.1 No platform conditionals

- **Refused** in the core, its test targets, `WatchwordCommonServices` and `WatchwordLinuxServices`: `#if os(...)`,
  `canImport(...)`, `arch(...)`, `targetEnvironment(...)`, `_endian(...)`, `_pointerBitWidth(...)`, `_runtime(...)`,
  and any other condition that can differ between two platforms built by one toolchain.
- **Allowed**, because neither names a platform: `#if DEBUG`, only around a test seam or measurement that no decision
  of a release build reads (today the stash meter, `BandSyncState.swift:150`); and `#if compiler(...)` or
  `#if swift(...)`, only to bridge the toolchains CI builds (6.1 and 6.4), with both branches meaning the same.
  Experimental features stay refused (`assert-no-dependencies.sh`), and `#if hasFeature` with them.
- A difference the core needs is a fact the app passes (a parameter: the auto-lock default, D7) or an effect behind a
  port (the file attributes, D1). The macOS legs still test the core: the primitives under it differ (D8.2).
- **Where platform code lives**: `WatchwordAppleServices`, `Apps/`, and `SecureMemory`, whose conditionals are a closed
  list: `SecureBytes`' C library import, Linux's exclusion from core dumps and the wipe call (`SecureBytes.swift:3-9`,
  `:66`, `:250`),
  PBKDF2's CommonCrypto or `CryptoExtras` (`PBKDF2.swift:4`, `:38`), the pre-6.2 `unsafe` stand-in
  (`UnsafeMarker.swift:8`), one whole-file guard on each system binding, and, from slice 3, `CSQLite` beside `SQLite3`
  in `SQLiteConnection.swift`. A new one there amends this list.
- `WatchwordAdversarialTests` spans the layers: a file of it that tests the core or the common services holds no
  conditional (the Keychain part of "local vault store" is split out, D3), and a file that tests an Apple service
  keeps one whole-file guard on the framework it tests.
- **Tripwire** (slice 4): `.github/scripts/assert-portable-core.sh` refuses any conditional above in those sources,
  allows `DEBUG` and `compiler`/`swift` only on the lines it lists, each with its reason, and holds `SecureMemory`'s
  conditionals to the list above.

#### D8.2 The primitives: `SecureMemory`'s portable API and swift-crypto

Neither core nor service: a **primitive layer**. A primitive has one platform-independent API (no platform type in a
signature), an implementation per platform chosen at compile time, and one specification every implementation is
tested against. The core depends on the primitives as it depends on the standard library, directly, not through
injection: zeroisation and page locking are properties of the buffer the code holds, not of a service it calls (key
bytes behind an injected protocol become values the compiler copies); constant-time comparison through a witness
table invites a variable-time stand-in; and the actor executor that `lock()` relies on to drop the hygiene engine's
keys synchronously (`assumeIsolated`, L2) is an identity, not a behaviour. In verification terms the primitives are
the trusted axioms the core's proofs assume, and the ports are its effects, modelled as inputs.

**The list is closed**: `SecureBytes` (with its CryptoKit bridge), `ConstantTime`, `PBKDF2`, `NonceLedger`, the shared
serial executor (`SharedExecutor.swift`), swift-crypto's `Crypto` (CryptoKit on Apple platforms, BoringSSL elsewhere;
`CryptoExtras` on Linux for PBKDF2 alone), and the standard library's system sources of randomness and time
(`SystemRandomNumberGenerator`, `ContinuousClock`, `Date()`). Adding one amends this ADR; anything else that differs
between platforms is a port. Foundation is outside the list and used like the standard library, held to its
specified, portable behaviour (D8.6). `SecureMemory`'s system bindings are not primitives (D1).

**"The same on every platform" means one specification, not identical bytes.** Deterministic primitives (hashes, HMAC,
key derivation, AES-GCM under a given nonce, X25519 agreement, PBKDF2, constant-time comparison) are held to
known-answer vectors from their RFCs or an independent implementation, on every platform CI builds. Randomised ones are
held to properties: Ed25519 signing is randomised on CryptoKit and deterministic on BoringSSL
(`Sources/WatchwordSharing/VaultSharingCode.swift:27-29`), so signatures are checked by verification (RFC 8032's vectors
verify everywhere, and every signature a test makes is verified) and never compared. `SecureBytes`' specification says
what holds everywhere (wiped by a call the compiler may not remove, a read after zeroisation traps) and what is best
effort (page locking, `isPageLocked`, which `mlock` can refuse under the memory-lock limit, `SecureBytes.swift:65`;
Linux's exclusion from core dumps, `:66-68`). Slice 5 gathers these into one conformance suite in `SecureMemoryTests`
and `WatchwordCryptoTests`, run on both platforms.

*Departures from the proposal given to this ADR*, which listed `SecureBytes`, `ConstantTime`, PBKDF2 and the Crypto API:
`NonceLedger` and the shared executor are added (each lives in `SecureMemory` for an unsafe or `@unchecked Sendable`
construct, and neither can be injected without losing its guarantee), and so are the system's randomness and clocks,
which every injection point in the core defaults to (D8.3). *Considered and not adopted now*: splitting `SecureMemory`
into a primitive module and a bindings module, which would make "the core depends only on primitives" a fact of the
manifest rather than of a name check, at the cost of a second module allowed unsafe code (an amendment of ADR 0001).
The name check is the enforcement until the owner chooses otherwise.

#### D8.3 Injection by parameters and constructors only

- Every effect the core uses reaches it as a parameter of the function or initialiser that needs it. No
  reflection-based container, service locator, global registry, singleton, mutable `static`, or task-local carrying a
  service (the `DEBUG` stash meter is a measurement, not a service, and no decision reads it).
- A core type never constructs a service of `WatchwordCommonServices`, `WatchwordAppleServices` or
  `WatchwordLinuxServices` (the dependency rule makes it impossible); `Apps/` and test targets compose them.
- **Defaults.** A default argument or convenience overload may supply only (a) a core-defined, portable
  implementation built from the other parameters, such as `KeychainDeviceKeyStore(keychain:)`
  (`VaultSession.swift:237`), or (b) a primitive's system source (`SystemRandomNumberGenerator()`, `SystemWallClock()`
  over `Date()`, `ContinuousClock()`), and (b) only where a form taking the injected value exists, as
  `RecordCipher.seal(_:context:key:)` forwards to `seal(_:context:key:using:)` (`RecordCipher.swift:17`, `:48-52`).
  Never a platform service, and never a seeded generator (CLAUDE.md).

#### D8.4 Decisions live in the core

- Vault reads and writes, conflict handling, sync resolution and scheduling, auto-lock decisions, hygiene scheduling,
  sharing decisions, and what a screen may offer are the core's. The services and `Apps/` translate (names to storage,
  platform errors to port errors, platform events to core events) and perform; they decide nothing.
- A reviewer's test: a line in a service or the app that could be wrong in a way a core test on Linux would have
  caught belongs in the core.
- **Slice 4 audits** every service module and `Apps/` against it. Each finding is moved behind a thinner port, or
  kept with its reason in the service's doc comment. Known inputs, not verdicts: the auto-lock check's fixed cadence
  (`Apps/Shared/AppModel.swift:134-140`; the core should say when the next check is due); `CloudKitTransport`'s
  reset decision from its own record of a seen zone (`CloudKitTransport.swift:202-215`), which CLAUDE.md's sync
  invariants place in the transport today and would move with it; `AutoSyncDriver`'s timer (moving to the core, D1);
  the conflict-copy handling of the two file transports; and the stores, below.

#### D8.5 Thin ports

Each port's doc comment states the smallest set of operations the platform supplies; validation, ordering,
conditional writes, retry and backoff, and naming are written once in the core over it where feasible. The stores,
evaluated:

- **`RecordStore`: keep the port, finish moving its semantics.** Validation is already the core's (Context); each
  implementation repeats only the apply order (account row, deletions, upserts) inside its atomic section. Slice 4
  folds `validate` and `accountToStore` into one core value, the plan of a change (`StoreChange.plan(currentAccount:
  existingVersion:)`: the account row to store, the deletions, the upserts), so an implementation reads inside its
  transaction, asks for the plan and writes it, and decides nothing. Obligations in the contract: a refused change
  writes nothing; the plan is applied whole or not at all; SQLite's across two connections (the app and the
  extension). *Rejected*: (b) **a transactional table port** with `commit` written in the core: it removes about ten
  lines per implementation and makes a five-method port a transaction protocol, while SQLite keeps its schema, its
  verification (which refuses planted triggers and views), migration, checkpoint and erase, and `records(in:kind:)`
  becomes a scan or the port grows index semantics; (c) **a key-value port of opaque rows**: it loses STRICT typing and
  schema verification, so an edited file (A8) is caught only after decoding.
- **`SyncStateStore`: decisions to the core, port kept.** Here the decisions are duplicated (Context). Slice 4 makes
  each a core function on values (which pending deletion replaces another, which removal applies, a quarantined
  entry's identity, usage summed) that both implementations call inside their atomic sections, and the contract pins
  each. *Rejected for now*: the transactional table port, which would write the read-compare-write once too, at the
  cost of turning the port into a transaction protocol over six tables while the quarantine's lookup that never reads
  what it holds (Z27) still needs an index the port must promise. **Trigger to revisit**: a contract finding that two
  implementations diverged in a read-compare-write, or a third implementation.
- **`SharingStateStore`, `VerifiedContactStore`: already thin** (opaque blobs by key; every decision, signing and
  re-verification is the core's). No change.
- The rule this gives: a port whose implementations repeat a decision, not just a storage operation, has that decision
  made a core function. The more of the stores' semantics the core holds, the smaller the common services get.

#### D8.6 Code written as if it will be verified

Conventions a reviewer applies to core code; this ADR claims no proofs.

1. **Total where possible.** A function fails by a typed error, never by trapping on its input; a trap (`!`, `try!`,
   `precondition`) is for a violated internal invariant, named at the site.
2. **Effects only through ports or primitives; time, randomness and identifiers injected.** `UUID()` in core logic
   (`ExportModel.swift:169`, `:182`, `StagingFolder.swift:42`) draws from an injected generator after slice 4.
3. **Deterministic.** No output, stored byte or decision depends on `Dictionary` or `Set` iteration order or on
   `hashValue` (seeded per process); order by a defined key, as `CanonicalWriter` bytes do in the merge.
4. **Values and enums over classes**; no inheritance among the core's own types; actors where state is shared, and a
   class only with its reason in its doc comment (as `NonceLedger`'s sharing between key copies).
5. **Invalid states unrepresentable.** Refined types with smart constructors, so a value is a checked value:
   `NormalizedHost`, `HTTPSURL`, `PublicKeyBundle`, `VerifiedContact`, `MemberKeyCheck`. The checking initialiser is
   the only public way in.
6. **Invariants are named predicates** that tests call and that `assert` checks where the state changes, and a doc
   comment cites each invariant by its name (or its finding ID) wherever code relies on it.
7. **Explicit state machines.** A lifecycle is an enum of states and a transition function, not a set of booleans; a
   new one is written that way, and an existing one is converted when it is next changed.
8. **Algebraic laws as property tests.** Every merge or join states its laws (commutative, associative, idempotent,
   and never losing a value nothing supersedes) and has a seeded property test honouring `TestEnvironment`, as
   `LongRunningItemMergeLawTests` does for `ItemMerge`. A merge without its law test is unfinished.
9. **No reflection and no dynamic tricks**: no reading `Mirror`, no `NSClassFromString`, no `@objc` dispatch, no cast
   that discovers a capability (`as? any P`; one today, D7). Casting a thrown error to its typed enum is allowed while
   `throws` is untyped, and a `customMirror` that redacts is allowed. No reliance on unspecified Foundation behaviour:
   `JSONSerialization`, white-space character sets, `Character`-based checks, locale-dependent formatting, a `Date`'s
   description (CLAUDE.md's interchange invariants already say so for parsers).
10. **Bounded.** Every loop over input is bounded by a stated limit or a finite collection; a loop whose end is not
    obvious (a retry, a replay, a fixpoint) states its measure (what decreases, and from what bound), and recursion
    has a stated depth limit. Arithmetic on values from input is checked or saturating, with the outcome handled.

**Enforcement.** `assert-portable-core.sh` (slice 4) checks what a scan can: D8.1, the bindings named in the core, the
capability casts, reflection calls, and every `UUID()`, `Date()`, `SystemRandomNumberGenerator()` and
`ContinuousClock()` in the core, each allowed only on a listed line as a default or convenience form. The rest is
review against this section; CLAUDE.md carries the short form.

*Why.* The owner's rules. A portable core is what the Linux job tests, so a decision outside it is tested only on a
Mac, or by nothing (the production composition, `AppEnvironment.swift:121-127`, runs under no test). And a translation
to Lean or a verified Rust is plausible only for code whose effects are explicit, whose types carry its invariants and
whose laws are stated and tested.

*Rejected.* **A dependency-injection framework**: ruled out by the owner, and a graph resolved by reflection fails at
run time, where a missing parameter fails to compile. **Platform conditionals tested on both platforms**, which this
ADR first allowed in the services: a conditional is a fork every proof and every test must cover twice. **Primitives
as ports**: above (D8.2).

## Consequences

- Linux CI runs what cloud sessions run today, about 2,490 tests, and after slice 3 the SQLite suites too: the record
  store's 7 and its contract's real `.sqlite` case, the sync state store's 5, `sqliteAcrossRelaunch`, and the 15 tests
  of "Adversarial: local vault store", which becomes required on Linux. "Keychain item protection" and the Apple
  services' adversarial suites stay `darwin:`.
- `SQLiteSharingStore` runs for the first time (slice 5's `SharingStateStore` and `VerifiedContactStore` contracts).
- The Keychain, biometric gate and device-key ports get contracts; the fake's claims about the Keychain are either
  checked in the signed host or named as manual.
- The manifest gains two modules, `WatchwordCommonServices` and the test-only `WatchwordLinuxServices`, renames
  `WatchwordPlatform` (and `WatchwordPlatformTests`) to `WatchwordAppleServices`, and gains a system-library target;
  `Apps/project.yml`, the mise tasks and `adversarial-suites.txt` follow the rename. `Fuzz/Package.swift` keeps the
  products it names (it depends on `WatchwordStore` and `WatchwordSync`), or slice 4 updates it in the same change.
- Platform code lives in `WatchwordAppleServices`, `Apps/` and `SecureMemory`'s closed list (D8.1); the core and the
  common services compile the same source on every platform.
- The stores' decisions become core functions (D8.5); `SyncStateStore`'s implementations stop deciding twice.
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
- **Most of D8 is review, not a gate.** The tripwire checks conditionals, dependencies, named bindings, capability
  casts, reflection and the listed effect calls; totality, determinism, explicit state machines, named invariants and
  bounded loops are checked by a reviewer reading against D8.6, and code from before the rules meets them only where
  slice 4 or a later change touches it.
- **The primitives are trusted, not proved.** The core's correctness rests on their specifications; their conformance
  suite tests each specification on every platform CI builds, and a primitive's behaviour outside it (a CryptoKit
  change in a new Xcode) is caught only if a vector or property covers it.

## Slices

Each is a reviewed pull request, stacked on the one before, and updates the documents above where it changes what
they describe.

1. **This ADR and the rules** (documents only).
2. **CI on Linux.** mise Swift (D5), the `linux` and `scripts` jobs, `Required checks`, `ci:gate`, the 6.1 floor's
   comments. The package tests on Linux as the code is then (SQLite suites still compiled out), so CI lands before the
   restructure and guards it.
3. **SQLite on Linux.** mise `libsqlite`, `CSQLite`, the tripwire amendments and their script tests, the Keychain
   suite split out, the SQLite guards removed, the SQLite suites and "local vault store" required on Linux.
4. **The module restructure and the core rules.** `WatchwordCommonServices` and `WatchwordLinuxServices`; the
   rename to `WatchwordAppleServices`; the SQLite and file services out of the core; `SyncStoreMarker`,
   `AutoSyncDriver` and `PendingDownloads` into it; the file-attribute port, so the common services carry no
   conditional; `StagingFolder` behind its port; the D7 seams; the stores' decisions as core functions and
   `StoreChange.plan` (D8.5); the audit of the services and `Apps/` (D8.4), with what it moves; the dependency-direction
   half of `assert-no-dependencies.sh` and `assert-portable-core.sh` (D8.1, D8.6), run by `mise run audit` and the
   `scripts` job, with `test:scripts` cases.
5. **Contracts, the emulated Keychain and the primitives' conformance.** The contracts of D2 in
   `WatchwordTestSupport`, run where D2 says; `EmulatedKeychain` in `WatchwordLinuxServices`; `WatchwordKeychainTests`
   running the Keychain contract; the primitives' conformance suite (D8.2).

## Out of scope, recorded as follow-ups

- Ports for the app-only services (clipboard, sleep notifications, window protection, the scanner), unless slice 4's
  audit finds a decision in one; the auto-lock check's cadence is in that audit.
- Splitting `SecureMemory` into a primitive module and a bindings module (D8.2), for the owner to decide.
- A signed CloudKit test host (the live CloudKit test, `CloudKitTransportTests`, is set up by no task or host).
- Any production Linux product.
- Narrowing the macOS package legs to the platform subset, once the Linux job has a record.
- The nightly fuzz job on Linux, where swift.org toolchains carry libFuzzer (`mise-tasks/fuzz`).
