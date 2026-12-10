# ADR 0012: A portable core over injected ports, services held to shared contracts, and Linux in CI

Status: accepted (the owner's requirements and decisions of 2026-12-10, quoted below; the design and analysis are left
to this document). Date: 2026-12-10. Amends ADR 0001 (one system-library module, `CSQLite`, may hold the only non-Swift
files under `Sources/`; `SecureMemory` gains `LockedValue`) and ADR 0006 (Linux test builds also link SQLite, and CI
builds them with a Swift toolchain from mise). **Nothing here is implemented yet.** This document and the rules it
writes into `CLAUDE.md`, `02-architecture.md` §15, `04-test-plan.md`, `07-supply-chain.md` and `09-cloud-sessions.md`
are slice 1; slices 2 to 5 (below, "Slices") build it, and each states what it changed and what it verified. Where the
text below says "will", the code does not exist at the commit this document lands on. Revised the same day, before any
slice landed, for further owner requirements (quoted below): the rules for the core (D8), the names of the service
modules (D1), and the toolchain floor (D5).

**The owner's requirements (verbatim, 2026-12-10).**

> make sure the architecture of the package has a cross-platform core, platform agnostic service dependencies that are
> injected, linux implementations of injected dependencies that is tested on linux, macOS implementations of injected
> dependencies that are used to run some subset of those tests on macOS to ensure the dependencies properly conform to
> the interface and don't have unexpected interactions or differences, and then the app-specific tests which should
> run on macOS.

> get sqlite via mise. is the "linux secret store" an analog for keychain? if so, write an emulated/mock one. this is
> only used for testing anyway. use mise if possible

And, from the same exchange: move the non-Apple CI jobs to Linux; add a Linux package-test job pinned to Swift 6.1 and
to the current release (superseded by the floor decision below); the macOS package legs stay the gate; swift-format
lint stays on macOS.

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

And on the toolchain floor:

> let's drop xcode 16 and swift 6.1. We only need to support xcode 27 and its equivalent swift versions.

> (only do so if it simplifies things)

It does: a separate change (#35), landing before this ADR's slice 1, removes the Xcode 16.4 package leg,
`UnsafeMarker`'s pre-6.2 stand-in and `build:strict`'s pre-6.2 skip, and records the floor and why the manifests
declare tools version 6.2 rather than 6.4 (CodeQL's default setup builds the package with an Xcode 26.x). This ADR
assumes that floor, one Swift on Linux, the one Xcode 27 ships (D5), and leaves the floor's own text to #35. As #35
puts it, 6.2 excludes every compiler older than SE-0458 (6.0 and 6.1), and Swift 6.2 and 6.3 (Xcode 26) can still
build the package but are neither supported nor tested. One consequence this ADR carries: CodeQL's default setup
builds with one of them, which is no reason for a compiler conditional (D8.1) but is a reason a slice checks
`Analyze (swift)` on its pull request.

**Two readings of the owner's words, and one departure from them, which the owner can overrule.** (1)
*`WatchwordLinuxServices` is test-only as a whole.* The owner named it beside `WatchwordMacOSServices` and said of the
secret store "this is only used for testing anyway". This ADR reads that as: the Linux module holds only emulations (the
Keychain, the `FileAttributePolicy` no-op), all test-only, while the *real* implementations that run on Linux (SQLite,
files, HTTP) live in `WatchwordCommonServices`, shared with Apple platforms (D1). The other reading, a Linux module of
production implementations, would duplicate the common services for no Linux product. (2) *"get sqlite via mise" applies
to Linux only.* Apple builds keep the SDK's SQLite, which is what ships; mise's SQLite is a Linux test library (D3). The
other reading, mise's SQLite on macOS too, would test a library that never ships and add a native dependency to the
Apple builds. (3) *A departure: the common services keep one conditional.* The owner asked that the core carry no
platform conditional, and this ADR holds the common services to the same rule (D8.1), with one exception: in
`URLSessionHTTPClient`'s file, `#if canImport(FoundationNetworking)` around `import FoundationNetworking`, because
corelibs keeps `URLSession` in that separate module and Apple's Foundation has none. It is an import with no behaviour,
and a public alias in the same file keeps every other file from needing it (D1). The alternative is to leave
`URLSessionHTTPClient` in the Apple services, Apple-only, with no Linux run of the `HTTPClient` contract: no conditional
anywhere outside the Apple services and `SecureMemory`, at the cost of the one network client being tested on one
platform only, and of the contract never meeting the differences between the two `URLSession`s.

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
port's error carries a raw `Int32` status, Security's codes (`unexpectedStatus(Int32)`,
`Sources/WatchwordKit/Ports.swift:65`).

**No production composition is under test.** The `--uitest` launch builds in-memory ports throughout
(`Apps/Shared/AppEnvironment.swift:82-109`); the production branch (`:121-127`: `SQLiteRecordStore`,
`SystemKeychainStore`, `LocalAuthenticationGate`) runs under no automated test, package or app.

**CI runs nothing on Linux.** Every gate job runs on macOS (`.github/workflows/ci.yml`: `package-tests` `:37-96`,
`adversarial-tests` `:98`, `strict-memory-safety` `:132`, `lint` `:156-190`, `app-tests`, `release-build`); only
`Required checks` (`:330-347`) and the nightly pinning audit run on Ubuntu. Linux runs happen in cloud sessions only
(`.github/scripts/cloud-verify.sh`). The `lint` job's script tests and three audits need no Apple tool (the 369 script
tests at `56b2b88` passed on Linux). The strict-memory-safety job compiles out every Linux-only branch in `SecureMemory`
(`Sources/SecureMemory/SecureBytes.swift:66-68`, `:250-254`), so no CI job compiles them under
`-strict-memory-safety`. The floor was misstated at `047bc4c` (`Package.swift:1` says tools 6.0, but swift-crypto
4.5.2's manifest declares tools 6.1, and Xcode 16.4 ships Swift 6.1.2); the owner has since dropped Xcode 16 and Swift
6.1 (above), so the floor becomes Xcode 27's Swift.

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
  `PBKDF2.swift:4`, `:38`, `UnsafeMarker.swift:8` (removed with Xcode 16), and one whole-file guard on each binding
  (`SQLiteConnection.swift:1`, `KeychainBridge.swift:1`, `LocalAuthenticationBridge.swift:1`,
  `CoreGraphicsBridge.swift:1`).
- *Effects not injected.* Every random draw and clock read in the core has an injectable form, with a convenience
  overload or default argument that uses the system's (`RecordCipher.swift:48-52`, `VaultSession.swift:225-237`, 14
  `SystemRandomNumberGenerator()` sites in all), except `ContinuousClock()` at `VaultSession.swift:1740`, which no
  caller can replace. `UUID()` draws from the system in core logic at `ExportModel.swift:169`, `:182`,
  `StagingFolder.swift:42` and `ArchivedItems.swift:65`, `:76` (`into: UUID()`, with an injected generator in scope),
  and as a default argument in the model (`Item.swift:60`, `Field.swift:42`, `PasskeyCredential.swift:154`). Sleeping is
  a default too: `HygieneModel.swift:85` (`Task.sleep`), and `AutoSyncDriver.systemSleep`
  (`Sources/WatchwordPlatform/AutoSyncDriver.swift:86-90`), which also reads the clock through `timeIntervalSinceNow`.
  The core's API carries one Foundation file-system type, in two places:
  `ExportModel.stage(options: Data.WritingOptions)` (`Sources/WatchwordPresentation/ExportModel.swift:195-202`) and
  `EmergencyKitModel.stagePDF(options:render:)`, whose renderer takes the option too
  (`Sources/WatchwordPresentation/EmergencyKitModel.swift:117-119`). The app picks the protection class per purpose
  under `#if os(iOS)`: `.completeFileProtectionUnlessOpen` for a plaintext export
  (`Apps/Shared/ExportView.swift:186-187`), `.completeFileProtection` for the Emergency Kit, which holds the Secret Key
  (`Apps/Shared/EmergencyKitView.swift:110-111`); the stores and `FileDeviceLocalStore` pick
  `completeUntilFirstUserAuthentication` for the vault's own files (`SQLiteRecordStore.swift:38`,
  `FileDeviceLocalStore.swift:195`, `:202`).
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
   `WatchwordAutoFill`, `WatchwordKit` (`VaultSession`, the policies, the ports and their in-memory implementations) and
   `WatchwordPresentation`. It uses the primitives (D8.2, Foundation among them, with its caveats) and nothing else, and
   performs no effect but through a port it declares. `SyncStoreMarker` moves from `WatchwordPlatform` into the core,
   and so do `AutoSyncDriver` and `PendingDownloads` (into `WatchwordSync` or `WatchwordKit`, by what each imports);
   `StagingFolder`'s naming and sweeping stay in the core over a file port, its file calls go to the common services.
2. **`WatchwordCommonServices`** (new; slice 4a): the real implementations that build and run on every platform.
   `SQLiteRecordStore`, `SQLiteSyncStateStore` and `SQLiteSharingStore` (moved out of `WatchwordStore`,
   `WatchwordSync` and `WatchwordKit`), `FileSyncTransport`, `FileDeviceLocalStore`, `FileSyncStoreMarker`, the
   staging folder's files and `URLSessionHTTPClient` (below). **It carries no platform conditional either** (D8.1),
   with one listed exception, an import shim.
   - *File attributes: `FileAttributePolicy`.* The platform's file attributes (the data-protection class, exclusion
     from backup) come from a thin port that the services are constructed with. **It is declared here, in
     `WatchwordCommonServices`, not in the core**: every user of it is a common service (the SQLite stores,
     `FileDeviceLocalStore`, `FileSyncStoreMarker`, the staging files) and the core never calls it, so it is a seam
     between services, as `CloudKitDatabase` is a seam inside one. Its signature uses the Foundation types the file
     calls take (`Data.WritingOptions`, `URLResourceValues`), which is why it cannot be a core port: no Foundation I/O
     type appears in a core API (D8.2). The rule this sets: **a service module may declare a thin port it needs from
     the platform-specific services**, held to a contract like a core port (D2); the platform-specific modules
     implement it.
     - *Asked by purpose.* A service asks for the options of a **purpose**, a common-services enum, never for a class,
       and each service's purpose is fixed in its source: `vault` (the SQLite stores, `FileSyncStoreMarker`),
       `deviceLocal` (`FileDeviceLocalStore`), and the two staging purposes `StagingFiles` passes through, `export` and
       `emergencyKit`. The Apple implementation maps them as today's call sites do, so nothing is downgraded: on iOS
       `vault` and `deviceLocal` are `completeUntilFirstUserAuthentication`, `export` is `completeUnlessOpen`
       (`ExportView.swift:186-187`), `emergencyKit` is `complete` (`EmergencyKitView.swift:110-111`); `deviceLocal` and
       the staging folder are excluded from backup on iOS and macOS, as today (`FileDeviceLocalStore.swift:209-211`,
       `StagingFolder.swift:128-130`); macOS gets no class, as today. The mapping is a pure function of the purpose and
       the platform family, so the Apple implementation's suite tests the iOS table and the macOS table, both on macOS;
       the factory (D2) supplies the family it was compiled for.
     - *Creation-time.* It supplies the options a file is **created** with (`FileDeviceLocalStore`'s
       `.completeFileProtectionUntilFirstUserAuthentication` at creation, `FileDeviceLocalStore.swift:200-205`, and
       SQLite's `-wal` and `-shm` created inside a directory that already carries the class), and the attributes set on
       what exists (backup exclusion), so no file is ever written unprotected and protected later.
     - `WatchwordAppleServices` implements it; `WatchwordLinuxServices` implements a recording no-op. **It has no
       default anywhere**: every service that takes it takes it as a required constructor argument, and only the
       production composition (D2) passes the Apple implementation. Its contract checks that each service asks for its
       purpose's creation-time options before creating every file and directory (the database, `-wal`, `-shm`, the
       folders, each staged file) and applies the rest to each.
   - *Staging: `StagingFiles`.* The core's staging port, declared in `WatchwordPresentation` and implemented in the
     common services over `FileAttributePolicy`. It takes a purpose (`export`, `emergencyKit`) and the bytes to
     write, never an option: `ExportModel.stage(options:)` and `EmergencyKitModel.stagePDF(options:render:)` lose
     their `Data.WritingOptions`, and the Emergency Kit renderer returns the PDF's bytes
     (`EmergencyKitDocument.pdf(for:)`, which exists, `EmergencyKitDocument.swift:31`) rather than writing a file
     (`write(_:to:options:)`, `:36`, goes).
   - *The HTTP client.* `URLSessionHTTPClient` moves here from the Apple services (slice 4b), so the `HTTPClient`
     contract runs it on Linux and on macOS, which is where corelibs' and Apple's `URLSession` would differ. The one
     conditional this module may hold is `#if canImport(FoundationNetworking)` around `import FoundationNetworking`
     and nothing else, a listed line: an import shim, no behaviour (a departure from the owner's words, stated at the
     top). **That file is the only one in service code that imports `FoundationNetworking`**: it declares the
     hardening port and a public alias, `public typealias SessionConfiguration = URLSessionConfiguration`, and every
     other file, the conformers included, names the alias. Probed on Linux Swift 6.4.1: a conformer in a second module
     that imports only Foundation and the client's module fails to compile when it names `URLSessionConfiguration`
     ("moved to the FoundationNetworking module") and compiles, setting properties on the value, when it names the
     alias. Corelibs has no `URLSession.bytes(for:delegate:)`
     (the client's bounded streaming read), no `tlsMinimumSupportedProtocolVersion`, and a read-only
     `waitsForConnectivity` (probed on Linux Swift 6.4.1), so the move carries three changes:
     - *Rewritten onto the API both share*: a data task whose delegate counts the body in
       `urlSession(_:dataTask:didReceive:)` (which ran under a URL-loading stub on Linux) and refuses redirects in the
       completion-handler form. `URLSessionDelegate` is `Sendable` on both Foundations, so the delegate's per-request
       state (the byte count, the body, the continuation) cannot be a plain `var` in Swift 6; `@unchecked Sendable` is
       refused outside `SecureMemory` (`assert-unsafe-confined.sh:70`), `OSAllocatedUnfairLock` is Apple-only, and
       `Mutex` needs macOS 15 and iOS 18. So the state goes in **`LockedValue<T>`**, a new primitive in `SecureMemory`
       (D8.2): a final class over `NSLock`, as `NonceLedger` already is (`NonceLedger.swift:26`), with one API
       (`withLock`), `@unchecked Sendable` where that is allowed, no conditional, and conformance tests of its own in
       `SecureMemoryTests`. Its signature is what makes the `@unchecked` sound, so it is fixed:
       `final class LockedValue<T: Sendable>: @unchecked Sendable`, with `init(_ value: T)` and
       `func withLock<R: Sendable>(_ body: (inout T) throws -> R) rethrows -> R`. The guarded value and every result are
       `Sendable`, so nothing reaches the state except inside the lock; `R: Sendable` rather than `Mutex`'s `sending`
       result, because the plain constraint is checked the same way by every compiler that builds the package and
       nothing guarded needs to hand out a non-`Sendable` value. *Rejected*: raising the deployment targets to macOS 15
       and iOS 18 so `Mutex` serves, which would make `LockedValue` unnecessary but is an owner decision this ADR has
       not been given; `if #available` around `Mutex`, a platform fork (D8.1).
     - *Hardening as a nominal protocol*: the Apple-only settings (TLS 1.2 at least, which ATS already requires in the
       apps; `waitsForConnectivity = false`; and `httpShouldUsePipelining = false`, which corelibs marks deprecated, so
       the shared client may not set it: corelibs warns on it, probed, and `build:strict` builds with
       `-warnings-as-errors`, `mise-tasks/build/strict:25`) come from a conformer of
       `URLSessionHardening`, a thin port declared in the client's file over `SessionConfiguration`, passed at
       construction, required, with no default. A protocol rather than a closure, so
       `contract-runs.txt`'s conformer scan (D2) sees every implementation (the Apple one in
       `WatchwordAppleServices`, a no-op in `WatchwordLinuxServices`). The client applies it **before** its own
       settings (no cookies, cache or credential storage, its timeouts, `URLSessionHTTPClient.swift:111-126` today),
       so hardening cannot undo them; and since the port is handed the whole configuration, the client then also
       sets `protocolClasses` to exactly its own list (the stub's class in tests, otherwise what a fresh `.ephemeral`
       configuration carries) and clears `httpAdditionalHeaders` and `connectionProxyDictionary`, so a conformer
       cannot add a URL-loading class, a request header or a proxy (the hygiene invariant: nothing else in a
       request). The configuration test asserts each of these in the final configuration.
     - *Evidence that the rewrite weakens nothing*: the existing macOS suites, "URLSession HTTP client"
       (`Tests/WatchwordPlatformTests/URLSessionHTTPClientTests.swift:35`) and the adversarial HTTP suite (the
       16 MiB body, the stalls, both redirect targets), pass with no assertion changed against the old client and
       against the rewritten one: the pull request runs them on macOS before the rewrite and after it, and records
       both runs. Only then do they move and the adversarial suite is renamed (D8.1).

     Two corelibs differences the contract will meet, probed: a stub that answers with a redirect traps the process
     ("doesn't currently handle redirects directly"), so that obligation is declared `unmet` for the Linux run and run
     there as an exit test that also matches that message on the child's standard error, so the trap seen is the
     declared one (`#expect(processExitsWith: .failure, observing: [\.standardErrorContent])`, probed on Linux Swift
     6.4.1) (D2, D8.1); and `data(for:)` through a stub returned 1,000 of the 4,000 body bytes it was
     sent, a reason the client does not use it.

   After the move, `WatchwordStore` and `WatchwordSync` depend on `SecureMemory` no longer.
3. **`WatchwordAppleServices`**, today's `WatchwordPlatform` renamed (slice 4a, with its test target): Apple only.
   `SystemKeychainStore`, `LocalAuthenticationGate`, `CoordinatedFileSyncTransport`, `CloudKitTransport` with
   `SystemCloudKitDatabase`, the Apple implementations of the two ports the common services declare (file attributes
   and `URLSessionHardening`), and the production composition (D2). Each service implements a port (the core's, or
   one the common services declare) that also has a portable implementation (in the common services, the core's
   in-memory set or `WatchwordLinuxServices`), so the code above it is testable on Linux.
   Two members implement no port and have no Linux counterpart: the Emergency Kit PDF renderer
   (`EmergencyKitDocument.swift`, which returns bytes for `StagingFiles` to write) and `AppContainer` (the App Group
   path), Apple-only helpers the app calls directly.
   Neither decides anything the core should (the kit's contents are the core's `EmergencyKit`); a port for the PDF
   is not worth its cost while nothing else renders one.
4. **`WatchwordLinuxServices`** (new; slice 4b, created with its first members, the two no-ops; `EmulatedKeychain`
   in slice 5): the implementations a Linux build
   uses where neither the core's in-memory set nor the common services apply. It holds `EmulatedKeychain` with the
   biometric enrolment it models (D4), the `FileAttributePolicy` recording no-op and the `URLSessionHardening`
   no-op; `UnavailableBiometricGate` stays
   where it is, in the core (`Sources/WatchwordKit/InMemoryPorts.swift:29`). **Test builds only**: no product, no
   `Apps/` target and no shipped module may depend on it (the checks are in the dependency rule below). Its code
   carries no platform conditional, so it compiles and its contracts run on macOS too: "Linux" names the build that
   uses it, not where it compiles. So its members are **portable emulations, never wrappers of a Linux API**: an
   implementation that needs a Linux-only API cannot live here (it would need a conditional), and none is planned.
5. **App** (`Apps/`): the composition root (`AppEnvironment`), SwiftUI, AppKit and UIKit, and the app-only services
   (clipboard, sleep notifications, window protection, the camera scanner), holding no decision (D8.4). Tested by the
   app suites on macOS and the iOS simulator.

Under all of them, the **primitives** (D8.2): `SecureMemory`'s portable API, swift-crypto, the system's sources of
randomness, time, identifiers and waiting, and Foundation's values. `SecureMemory`'s system
bindings (`SQLiteConnection`, `KeychainBridge`, `LocalAuthenticationBridge`, `CoreGraphicsBridge`) are not
primitives: they are for the service modules only.

**The dependency rule.** core ← `WatchwordCommonServices` ← (`WatchwordAppleServices` | `WatchwordLinuxServices`).

- A core module depends only on core modules, `SecureMemory` and swift-crypto, names none of `SecureMemory`'s system
  bindings, and carries no platform conditional (D8.1).
- `WatchwordCommonServices` depends on the core and `SecureMemory` (its SQLite binding), never on a sibling.
- `WatchwordAppleServices` and `WatchwordLinuxServices` may depend on the core, `SecureMemory` and the common services,
  never on each other.
- Only `Apps/` composes `WatchwordAppleServices`, and only through the production composition it exports (D2);
  only test targets (and `WatchwordTestSupport`, itself test-only) compose `WatchwordLinuxServices`;
  `WatchwordTestSupport` names no other service module, so the service test targets pass the contracts their
  factories (D2).
- **Test-only targets stay test-only, in the manifest and in the Xcode project.** Today
  `assert-no-dependencies.sh:260-261` refuses a non-test target depending on `WatchwordTestSupport`, and nothing
  checks the main package's products (the products check at `:297-299` is the `Fuzz` package's); `yaml-audit.py`
  admits any `Watchword*` product (`PRODUCT`, `:395`) and refuses `WatchwordTestSupport` by name for every Xcode
  target (`:498`). Slice 4a adds: no product of the main package contains `WatchwordTestSupport`,
  `WatchwordLinuxServices`, `WatchwordCommonServicesTestSupport` or `WatchwordAppleServicesTestSupport`; no regular
  target depends on any of the four, except the one edge `WatchwordTestSupport` → `WatchwordLinuxServices`; and
  `yaml-audit.py`'s refusal names all four. Each with `test:scripts` cases. (`WatchwordCommonServicesTestSupport`
  and `WatchwordLinuxServices` arrive in slice 4b, with the first things they hold; the checks name them from 4a.)
- The two test-support targets beside `WatchwordTestSupport`: **`WatchwordCommonServicesTestSupport`** (slice 4b;
  regular, non-product, portable, depending on the common services and `SecureMemory`) holds what tests of the common
  services share and `WatchwordTestSupport` cannot name: the URL-loading stub (`StubURLProtocol`, one copy, built on
  `LockedValue` and usable on Linux and macOS) and the contracts of the ports the common services declare (file
  attributes); **`WatchwordAppleServicesTestSupport`** (slice 4a, D7) holds the Apple fakes.
- Slice 4a adds the manifest half to `assert-no-dependencies.sh` (target dependencies from the dumped manifest), and
  slice 4d a new script, `.github/scripts/assert-portable-core.sh`, for the source half (D8.1, D8.6); both with
  `test:scripts` cases, both run by `mise run audit`.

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
`WatchwordAppleServices`. And `WatchwordLinuxServices` is read as test-only as a whole, the real Linux implementations
living in the common services: a reading of the owner's words, stated as such at the top of this document, which the
owner can overrule.

*Rejected.* **Adapters in `Apps/`**, as `CLAUDE.md` said: ADR 0001's milestone-2 amendment already rejected it, since
no package gate would build them. **One service module for every platform**: an Apple-only file in it is compiled out
on Linux, which is the "absent, not red" problem again, one level down. **The common services in the core**: above.
**Narrow platform conditionals in the common services**, as this ADR first decided: each would be a line tested on
one platform only, and the file attributes they set are a policy the Apple services can supply through one thin port.
**A port per Foundation type** (`FileManager`, `Date`): a port is shaped by what the core needs (a staging folder, a
record store), not by the library under it; Foundation's values (`Date`, `Data`, `URL`) stay usable in the core.

### D2. One contract per platform-facing port, run against every implementation

**Definitions.**

- A **platform-facing port** is a protocol the core declares, or a thin port a service module declares (D1:
  `FileAttributePolicy` and `URLSessionHardening`, both in the common services), whose production implementation
  performs an effect through an operating-system or platform service (storage, the Keychain, biometrics, the network, a
  cloud, the file system, a system registry), now or as planned. Contracts now: in slice 4b, for the ports it adds or
  moves, `HTTPClient`, `FileAttributePolicy` and `StagingFiles`; in slice 5, `RecordStore`, `SyncStateStore`,
  `SharingStateStore`, `VerifiedContactStore`, `DeviceLocalStore`, `SyncStoreMarker`, `KeychainStore`, `BiometricGate`
  and `DeviceKeyStore`; and the existing `SyncTransport` and `BandTransport`. `URLSessionHardening` has no contract of
  its own: each conformer is run through the `HTTPClient` contract (D1). **Contract with its first platform
  implementation**, in the same pull request: `BandStateStore` (its first persistent store);
  `CredentialIdentityPublisher` (its `ASCredentialIdentityStore` service); `KeyBundleDirectory`, `SharingBoard` and
  `ShareAccessControl` (their CloudKit services). An Apple implementation of a core port lives in
  `WatchwordAppleServices`, never in `Apps/`, so every gate covers it. **A port and its contract land in the same pull
  request**: `FileAttributePolicy` and `StagingFiles` arrive with theirs in slice 4b.
- **Not platform-facing**, so no contract: ports the core implements itself (`SyncKeyring`, `RecordMerger`,
  `ItemSealer`, `BandKeyring`, `BandRecordMerger`, `WriteJudge`, `CredentialVault`, `SiteDirectory`,
  `LockSensitive`; `PwnedRangeCache`, whose persistent form is a core decorator over `DeviceLocalStore`), the
  `StorageFailure` marker, and the clocks (`WallClock`, `AutoFillClock`), whose system implementations are
  primitives (D8.2). `CloudKitDatabase` is not a core port but a seam inside one Apple service, below the
  `SyncTransport` contract: `CloudKitTransport` runs that contract over `FakeCloudKitDatabase`, named as such in its
  run, and the real database only in the live test of the follow-ups. A double below a service is not an
  implementation standing in for another; it is the service's own test seam.
- An **implementation** is a type in `Sources/` or `Apps/` that conforms to a contracted port: a production service
  (common or Apple), a core in-memory implementation (`InMemoryRecordStore`, `UnavailableBiometricGate`,
  `InMemorySyncStoreMarker`, ...), or a Linux stand-in (`WatchwordLinuxServices`). Two kinds are treated by rule:
  - *Decorators*, core types that wrap another implementation and add a rule (`DeletionRecordingStore`,
    `AuthenticatedSyncState`, `KeychainDeviceKeyStore`), run the contract over an in-memory inner implementation:
    a decorator must still behave as the port, and the run is cheap. One that cannot (it needs a whole session) is
    listed with that reason instead.
  - *Test doubles* in `WatchwordTestSupport` or a test target (`ArmedRecordStore`, `WithholdingTransport`,
    `SimulatedTransport`, `ResettableSyncTransport`, `HostileBandTransport`, `RecordingShareAccess`), and the
    Debug-only UI-test doubles in `Apps/` (`UITestPwnedPasswords`, `Apps/Shared/UITestPeer.swift:234`), exist to
    break or script a port; they may run the contract and need not. A double that claims to model a platform is not
    a double: it is a Linux stand-in, and lives in `WatchwordLinuxServices` (as `EmulatedKeychain` does).

**The rules.**

- Each contract lives in `WatchwordTestSupport`, shaped like `SyncTransportContract`: named obligations run against a
  factory, each returning what it found wrong. The contract of a port a service module declares lives in that
  module's test support (`WatchwordCommonServicesTestSupport`), since `WatchwordTestSupport` names no service module
  but `WatchwordLinuxServices`. A contract that needs a service-side double (the `HTTPClient` contract needs a
  URL-loading stub to play the server) declares the interface it drives, and the double lives with the service's
  test support (D1). **Contracts do not import `Testing`**: no file under `Sources/` does
  today, and a regular target importing it is unverified on the Xcode legs (it built on Linux 6.4.1, probed). The test
  target that runs a contract turns its findings into expectations, wraps `unmet` obligations in `withKnownIssue`,
  and prints the declarations. `WatchwordTestSupport` names no service module but `WatchwordLinuxServices`: the
  service test targets pass the factories.
- **Every implementation runs it**, on every platform it builds on, or is listed with its reason (above).
- **An obligation an implementation cannot meet is declared, never skipped silently.** A declaration is data in the
  contract run: a `ContractDeclaration` value naming the port, the implementation, the obligation and its kind,
  `unmet(reason)` or `manual(case)` (a case in `docs/manual-tests/`). It lands in slice 4b, with the first
  declaration (the Linux redirect, D1). The run prints one line per declaration, in a fixed format:
  `contract-declared: <Port> <Implementation> <obligation> <unmet|manual>: <reason or case>`. The first three fields
  are identifiers (`[A-Za-z_][A-Za-z0-9_.]*`, no spaces or angle brackets), so the line splits on single spaces up to
  the first `: `, and the reason or case is free text after it. A generic implementation is written with its
  parameter after a dot (`CloudKitTransport.FakeCloudKitDatabase`), a decorator over its inner one the same way
  (`DeletionRecordingStore.InMemoryRecordStore`); an obligation is the name of its function in the contract.
  `ContractDeclaration`'s initialiser refuses a field that is not an identifier, so a malformed line cannot be
  printed. An
  `unmet` obligation is still run, inside `withKnownIssue` as the suites already do for tracked gaps (Z15, Z16, Z49),
  and **the run fails if it passes**: a stale declaration is caught, not kept. Where the failure is a trap that would
  end the test process (corelibs' stubbed redirect, D1), the obligation is run as an exit test,
  `#expect(processExitsWith: .failure)`, which works on Linux Swift 6.4.1 (probed against that very trap), so a fixed
  toolchain still fails the run. A `manual` one is not run.
- **No environment skipping.** No contract run is gated by `.enabled(if:)` or a runtime probe. Whether an
  implementation is run in a given process is a fact of the build, not a decision at run time: an implementation that
  cannot be instantiated in some runner (`SystemKeychainStore` in an unsigned process) is not "skipped" there; its
  contract run is compiled only into the bundle that can run it (D4), and `04-test-plan.md` §1.1 is the record of
  where each implementation runs. No implementation stands in for another: the record-store contract's in-memory
  `.sqlite` case goes (slice 3 makes the real one build on Linux).
- **Tripwire** (slice 4b, with the first contracts it adds; slice 5 adds the rest's entries):
  `mise-tasks/test/contract-runs.txt`, read by the `test` task as `adversarial-suites.txt` is. Every contract run
  prints one evidence line when it starts, `contract-ran: <Port> <Implementation>` (the same identifier rules as a
  declaration), and the file holds one entry per line, each with a **location** first:
  - `<location>: run <Port> <Implementation>`: matched by a `contract-ran:` line at that location;
  - `<location>: exempt <Port> <Implementation>: <reason>`: a conformer that does not run there (a test double, a
    decorator that cannot run it, an implementation that never ships on that platform), matched by the absence of a
    `contract-ran:` line;
  - `<location>: contract-declared: <Port> <Implementation> <obligation> <unmet|manual>: <reason or case>`: matched by
    the identical printed line.

  The locations are `any:` (every `swift test`), `darwin:` (`swift test` on Apple platforms only), `linux:`
  (`swift test` on Linux only), `keychain-host:` (the signed `app:test-keychain` run) and `app:` (an app suite). The
  unfiltered `test` task checks the `any:` entries, the `darwin:` ones on Darwin and the `linux:` ones on Linux;
  `app:test-keychain` checks the `keychain-host:` ones; an `app:` entry is checked by `app:test` when the app runs a
  contract, and is otherwise `exempt`. Every conformer of a contracted port (and of `URLSessionHardening`) found in
  `Sources/` and `Apps/` has an entry for each platform it builds on. Slice 4b's first entries include:

  ```text
  darwin: run HTTPClient URLSessionHTTPClient.AppleSessionHardening
  linux: run HTTPClient URLSessionHTTPClient.NoSessionHardening
  linux: contract-declared: HTTPClient URLSessionHTTPClient.NoSessionHardening refusesRedirect unmet: corelibs traps
  darwin: exempt URLSessionHardening NoSessionHardening: never ships on Apple platforms; macOS runs the Apple one
  ```

  A filtered run (`test --filter`, `test:adversarial`, `test:long`, the failed-test re-run) checks nothing,
  as the adversarial-suite check already does under a filter (`mise-tasks/test/_default:60-64`). A conformer is
  *found* by a scan of `Sources/` and `Apps/` for a `class`, `struct`, `actor`, `enum` or `extension` declaration
  whose inheritance clause (joined across lines) names a contracted port; an extension that adds the conformance
  counts. The task fails when a conformer is missing from the list, when a `run` entry has no `contract-ran:` line at
  its location (or an `exempt` one has one), or when the printed declarations differ from the list, so a new
  implementation or a new declaration is a reviewed diff. `test:scripts` cases cover each refusal.
- **Required where it compiles.** A run that one platform compiles out must still be missed loudly on that platform,
  so each platform-only file declares a nested `@Suite` of its own with its own display name, and each name is on a
  list read by the unfiltered `test` task, with a location:
  - adversarial suites in `adversarial-suites.txt`, whose checker (`adversarial-suites.sh`) learns a `linux:` prefix
    beside `darwin:` in slice 4b, with `test:scripts` cases (today it knows `darwin:` alone);
  - every other required suite in a new `mise-tasks/test/required-suites.txt` (slice 3), full display names with a
    location, read only by the unfiltered `test` task (never `test:adversarial`, which filters to its own target);
    its first entry is `linux: SQLite version` for the version test (D3);
  - contract runs by their `contract-ran:` lines, above.

  So a guard that compiled a file out where it should run fails the run, rather than leaving a suite green with fewer
  tests.
- **Where each runs.** On Linux (`swift test`): every contract against the in-memory implementations, the common
  services (real SQLite, the real file system) and the Linux services. On macOS (`swift test`): the same, plus each
  Apple service that can run unattended: `CoordinatedFileSyncTransport`, `CloudKitTransport` over
  `FakeCloudKitDatabase`, `LocalAuthenticationGate`'s CI-safe subset and `FileAttributePolicy`'s Apple
  implementation (its mapping per platform: protection class and backup exclusion on iOS, backup exclusion on macOS).
  The CI-safe subset is environment-free, the same on a runner and on a developer's Touch ID Mac: two calls agree,
  neither throws, and an `.enrolled` answer carries a non-empty domain state; no obligation expects a particular
  answer for the machine. `URLSessionHTTPClient`, a common service from slice 4b, runs the `HTTPClient` contract on
  both, against the URL-loading stub, never the network: on macOS from the Apple services' test target with the
  Apple `URLSessionHardening` (`darwin:`, every obligation met), and on Linux from
  `Tests/WatchwordCommonServicesTests/HTTPClientContractLinuxTests.swift`, one whole-file `#if os(Linux)` on the
  allowlist, with the Linux no-op hardening and the redirect obligation declared `unmet` and run as an exit test
  (`linux:`). The no-op builds on macOS too and is `exempt` there: it never ships on an Apple platform, and macOS's
  run uses the hardening that ships.
  `SystemKeychainStore` runs the Keychain contract only in the entitled `WatchwordKeychainHost`'s contract bundle
  (`app:test-keychain`, local, signed; D4); CI keeps its unentitled error-mapping test.
- **One production composition** (slice 4b, when `FileAttributePolicy`'s required argument lands, not later).
  `WatchwordAppleServices` exports a single composition factory that every production construction in `Apps/` goes
  through, from both of `AppEnvironment`'s branches and from the views:
  - *Its entry points*, in this shape (slice 4b fixes the names; the parameters, results and the `DEBUG` guard are the
    decision):

    ```swift
    public enum ProductionComposition {
        /// The app and the extensions: every service, the Keychain built here.
        public static func services(
            container: URL, keychainService: String, keychainAccessGroup: String?, configuration: VaultConfiguration
        ) throws -> ProductionServices
        /// Staging and file attributes alone: the sweep before any session, and the `--uitest` branch.
        public static func fileServices() -> FileServices
        #if DEBUG
            /// Package tests only: every service over the Keychain given.
            public static func services(
                container: URL, keychain: any KeychainStore, configuration: VaultConfiguration
            ) throws -> ProductionServices
        #endif
    }
    public struct ProductionServices {  // the session, the file services, the device-local store, the marker
        public let session: VaultSession
        public let files: FileServices
        public let deviceLocalStore: any DeviceLocalStore
        public let syncStoreMarker: any SyncStoreMarker
    }
    public struct FileServices {  // the `StagingFiles` implementation and its sweeper
        public let staging: any StagingFiles
        public let sweeper: StagingSweeper
    }
    ```

    `services(container:keychainService:keychainAccessGroup:configuration:)` builds `SystemKeychainStore` itself
    (`AppEnvironment` constructs it today, `:121-127`), `LocalAuthenticationGate`, the SQLite stores, the Apple
    `FileAttributePolicy` for the family it was compiled for, the Apple `URLSessionHardening` (and the HTTP client
    with it, once production constructs one: today nothing does, since the production branch passes no hygiene
    settings), the staging files, and the `AppContainer` stores (`FileDeviceLocalStore` at
    `Sources/WatchwordPlatform/AppContainer.swift:33`, `FileSyncStoreMarker` at `:42`). `fileServices()` builds only
    the staging files over the Apple `FileAttributePolicy`: `AppEnvironment` sweeps through it before choosing a
    branch, and the `--uitest` branch keeps its in-memory ports (`InMemoryRecordStore`, `InMemoryKeychainStore`,
    `UnavailableBiometricGate`, `AppEnvironment.swift:82-109`) and takes only its staging from it, since the UI
    export tests stage files and that branch may construct neither the Apple implementation itself nor the Linux
    no-op (which no Xcode target links). The Keychain-taking `services` compiles only in `DEBUG`, so no Release
    build can compose a vault over a Keychain other than the system's; in the package it serves the composition test
    below, and `Apps/` never calls it (the scan below names it).
  - *The core's defaults go; callers inject.* `staging: StagingFolder = .standard` in `ExportModel`
    (`Sources/WatchwordPresentation/ExportModel.swift:90`) and `EmergencyKitModel` (`EmergencyKitModel.swift:43`),
    `StagingFolder.standard` itself (`StagingFolder.swift:31`), and `StagingSweeper`'s
    `init(folder: StagingFolder = .standard, ...)` (`:149`).
  - *The app's call sites take the factory's service.* `StagingFolder.standard.sweep()` at
    `Apps/Shared/AppEnvironment.swift:80` (before the `--uitest` branch) and `Apps/macOS/PlatformLifecycle.swift:93`;
    `ExportModel(context: context)` at `Apps/Shared/ExportView.swift:29`; `EmergencyKitModel(...)` at
    `Apps/Shared/EmergencyKitView.swift:22`; `AppModel`'s `StagingSweeper` (`Apps/Shared/AppModel.swift:54`).
  - **The rule**: in `Apps/`' app and extension targets (test bundles excepted), no code constructs a service of
    `WatchwordAppleServices` or `WatchwordCommonServices` except through the factory; the core's in-memory ports in the
    `--uitest` branch are not services. The AutoFill extensions will call it when they open the vault (today they are
    shells, `Apps/AutoFill/CredentialProviderViewController.swift`). So the factory is the only constructor of the
    Apple `FileAttributePolicy` and of the Apple hardening; a shipped binary cannot be composed with the
    Linux no-ops (no Xcode target links `WatchwordLinuxServices`, D1) or without hardening (no default).
    `assert-portable-core.sh` (slice 4d) refuses, in `Apps/`, an initialiser call naming any type the two service
    modules export, and any call of the `DEBUG` entry point (`services(container:keychain:`), outside the test
    bundles' sources.
- **The composition is exercised** (slice 5). A macOS package test in the Apple services' test target builds it through
  the `DEBUG` entry point with the real common and Apple services (SQLite, the Apple `FileAttributePolicy`,
  `LocalAuthenticationGate`) in a temporary directory and `EmulatedKeychain`. It checks what the Apple policy leaves on
  disk on macOS, with nothing recorded by shipped code for the test: `isExcludedFromBackup` is set on the device-local
  store's directory and the staging folder, and not on the SQLite store (the Linux no-op sets neither). The protection
  class, which macOS ignores, is left to the Apple implementation's mapping test and the iOS manual case. It then runs a
  smoke path: create an account, save an item, lock, unlock with the password, read the item back. The smoke path is a
  Testing-free function returning what it found wrong, in
  `Tests/WatchwordAppleServicesTests/CompositionSmokePath.swift`, importing `Foundation`, `WatchwordKit` and
  `WatchwordAppleServices` only, so the entitled host can compile it a second time as it does the Keychain contract
  (D4): its path joins `OUTSIDE_SOURCES`, and `WatchwordKeychainContractTests` runs it through the production entry
  point, given a temporary directory and the host's own access group, so the factory builds `SystemKeychainStore` itself
  (local only). What it cannot cover: signing and entitlements (the App Group container, the Keychain access group in
  CI), real CloudKit and iCloud Drive, biometric prompts, and the app's own lifecycle, which stay with the app suites
  and `docs/manual-tests/`; and the data-protection class itself, which macOS ignores. A manual case in
  `docs/manual-tests/` (slice 5) checks on an iOS device, with `FileManager.attributesOfItem` and `.protectionKey`, that
  the vault's files carry `completeUntilFirstUserAuthentication`, a staged export `completeUnlessOpen`, and a staged
  Emergency Kit `complete`.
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
**Declaring an unentitled run `notRun`** at run time (the review's alternative for the Keychain): it keeps a runtime
decision about whether an implementation runs, where a separate bundle makes it a fact of the build. **Making
`WatchwordTestSupport` a product** so the Xcode bundle can link it: `yaml-audit.py:498` refuses that product for
every Xcode target, bundles included, so the bundle could link it only by loosening the refusal that keeps it out of
the app and extensions, and a product is also visible to any package that depends on this one.

### D3. SQLite on Linux comes from mise, through one system-library module (owner decision)

- `mise.toml` will name `conda:libsqlite` at **3.55.0**, Linux only (`os = ["linux"]`; mise 2026.9.11 honours the
  filter: on this VM a tool marked `os = ["macos"]` was neither listed nor due to install, and one marked
  `["linux"]` was; `mise ls-remote conda:libsqlite` lists 3.55.0). On macOS the SDK's SQLite is used, as today: "get
  sqlite via mise" is read as applying to Linux only, a reading stated at the top of this document that the owner
  can overrule.
  `mise.lock` pins the conda package and its conda dependencies by URL and SHA-256 (the probe resolved `libsqlite`,
  `libzlib`, `libgcc`, `libgomp` and `_openmp_mutex`; slice 3 records what `mise lock` actually writes), for
  `linux-x64` only (D5 says how the lock is kept free of macOS entries).
- One system-library target, **`CSQLite`**: `Sources/CSQLite/module.modulemap` and `Sources/CSQLite/shim.h`, with fixed
  contents (a `[system]` module over `#include <sqlite3.h>`, linking `sqlite3`), `pkgConfig: "sqlite3"`, no
  `providers`. `SecureMemory` depends on it with `condition: .when(platforms: [.linux])`, the form the manifest
  already uses for `CryptoExtras` (`Package.swift:9-10`), so the manifest stays free of `#if`.
  `SQLiteConnection.swift` stays the only file that imports a C module for SQLite: `#if canImport(SQLite3)` gains
  `#elseif canImport(CSQLite)`. The stores never import SQLite themselves (they use `SQLiteConnection`'s safe API,
  `SQLiteRecordStore.swift:2-4`), so the stores' three `canImport(SQLite3)` guards and the tests' nine (in five
  files) go; `SQLiteConnection.swift:1` is the fourth in `Sources/`, the one that stays.
  Named `CSQLite`, not `SQLite3`, so it can never shadow the SDK's module on Apple platforms.
- **Tripwires, narrowed rather than relaxed.** `assert-unsafe-confined.sh` allows exactly those two files with exactly
  that content; `assert-no-dependencies.sh` allows target type `system` for exactly `CSQLite`, with
  `pkgConfig: "sqlite3"`, no `providers`, depended on only by `SecureMemory` under a Linux condition; and
  `assert-unsafe-confined.sh` refuses, in every file but `Sources/SecureMemory/SQLiteConnection.swift`, any import
  declaration whose module path begins with `CSQLite` or `SQLite3`, scoped imports included: attributes and access
  modifiers allowed before it, then
  `import\s+((typealias|struct|class|enum|protocol|let|var|func)\s+)?(CSQLite|SQLite3)\b`. That check matters:
  SwiftPM makes a system-library module visible to every target above its dependent on Linux (probed: a target with
  no dependency on it compiled both `import CSQLite` and `import func CSQLite.sqlite3_threadsafe`), so without it any
  module could call SQLite's functions that take no pointer (`sqlite3_config`, `sqlite3_threadsafe`) past the
  `unsafe` grep and the strict build. `SQLiteValue` (`SQLiteConnection.swift:6`) joins the binding names the core may
  not use (D1). Everything else stays refused, with `test:scripts` cases for each refusal, the scoped form included.
- **Build and link.** conda's `lib/` also holds `libgcc_s.so` (a linker script over its own GCC's runtime), `libgomp`,
  `libatomic`, `libquadmath`, `libitm` and `libz`, and its `sqlite3.pc` says `-L<conda>/lib`, so both the link and the
  run would search all of them, and its `include/` holds zlib's headers as well as `sqlite3.h`. The mise tasks
  therefore build one isolated directory holding only `libsqlite3.so*`, a copy of `sqlite3.h` in an `include/` of its
  own, and a generated `sqlite3.pc` whose `Libs` and `Cflags` point at those two and nothing of conda's, and use that
  one directory for `PKG_CONFIG_PATH` (what the compiler and linker search) and for the test binaries' run path (what
  the loader searches). Slice 3 checks the result with `readelf -d`
  (the binaries need nothing from conda but `libsqlite3`) and `ldd` (every other library resolves to the system's). No
  `unsafeFlags` in the manifest: a linker flag is the task's, on Linux only. STRICT tables need 3.37 or later; there is
  no library-version check in the stores today, so an older library fails at `CREATE TABLE … STRICT`, closed.
- **Every Linux build path uses that directory, and a test fails on any other SQLite.** The cloud image already
  carries Ubuntu's `libsqlite3-dev` 3.45.1 and its `sqlite3.pc` (probed), so on it a build that misses the directory
  does not fail: it silently links 3.45.1. A binary the tasks built carries the isolated directory as its
  `DT_RUNPATH` and loads conda's library wherever it runs; one linked against conda's `libsqlite3.so.0` without that
  run path (a build outside the tasks that found the `.pc` some other way) loads the system's library of the same
  soname. Two measures, both slice 3:
  - *One environment, sourced everywhere.* A helper under `mise-tasks/` builds the directory and prints the
    environment (`PKG_CONFIG_PATH`, the run-path flag); every task and script that builds the root package on Linux
    sources it: `build`, `test`, `test:adversarial`, `build:strict`, `test:long`, `test:mutate`, `rerun.sh`, `fuzz`
    (the `Fuzz/` package depends on the root by path) and `cloud-setup.sh`'s warm-up build (`:376`). A
    `test:scripts` case lists the scripts that run `swift build` or `swift test` and fails on one that does not
    source it. `cloud-verify.sh`'s plain-`swift` fallback (`:118-123`) exists for a session where mise does not work,
    which from slice 3 is a session without conda's SQLite, where no build could pass: from slice 3 it stops instead,
    with the instruction to run `mise install conda:libsqlite` (and its `test:scripts` case says so); it never links
    the system SQLite.
  - *An unconditional version test.* A Linux test (not gated by any environment variable or runtime probe, per D2's
    rule) asserts that the loaded library's `sqlite_version()` equals a constant in its source, and
    `audit:mise-lock` checks that constant against `mise.toml`'s `conda:libsqlite` version. So a plain `swift test`,
    an IDE build or any path the list above misses, on a machine with a system SQLite, fails loudly instead of
    passing on 3.45.1. It lives in `Tests/SecureMemoryTests/SQLiteVersionTests.swift`, beside `SQLiteConnection`'s
    own module, under one whole-file `#if os(Linux)` that D8.1's allowlist names with this reason; on macOS it is
    not compiled (the SDK's SQLite is what ships, and its version is the SDK's). Its suite, "SQLite version", is the
    first `linux:` entry of `required-suites.txt` (D2), so the guard cannot quietly compile it out on Linux.
- **`CSQLite`'s `pkgConfig` is evaluated on Apple builds too.** Probed: a system-library target depended on only under
  a condition that excludes the host still has its pkg-config file looked up (a warning when none is found; with one
  present, its flags are checked), though its flags reached no compile or link line under either build system. So a
  macOS `swift build`, and Xcode's resolution of the package for `Apps/`, will ask pkg-config for `sqlite3`
  (Homebrew's may answer). Slice 3 checks, on the `xcode-27` package leg and in `app:build`, that no `CSQLite` flag
  reaches an Apple compile or link line and that `otool -L` shows the SDK's `libsqlite3`, and records the expected
  warning, so "never reaches an Apple build" is a checked claim.
- **Two failure modes outside the tasks, both loud.** `SecureMemory` depends on `CSQLite` on every Linux build. On
  a machine with no `sqlite3.h` the package no longer compiles (today it compiles the SQLite suites out): the compiler
  reports the missing header from `Sources/CSQLite/shim.h`, and the fix is `mise install` and the tasks. On a machine
  with a system SQLite, such as the cloud image, it compiles against that library and the version test above fails.
  `docs/09-cloud-sessions.md` and the residuals say so.
- With SQLite on Linux, `AdversarialVaultStoreTests.swift`'s Keychain suite ("Adversarial: Keychain item
  protection", `:350`, which names `SystemKeychainStore`) moves out of the file's `#if canImport(SQLite3)` (`:1`) into
  a file of its own, `Tests/WatchwordAdversarialTests/AdversarialKeychainItemProtectionTests.swift`, under one
  whole-file `#if canImport(Security)` on D8.1's allowlist; `AdversarialVaultStoreTests.swift` loses its guard; and
  `adversarial-suites.txt:14` (`darwin: local vault store`) loses its prefix: the suite becomes required on Linux.
  `:15` (`darwin: Keychain item protection`) keeps it.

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
  `InMemoryKeychainStore`, and against `SystemKeychainStore` in the entitled host, reached this way (slice 5):
  - `WatchwordTestSupport` is not a product (`Package.swift:133-134`) and the Xcode bundles link only products
    (`Apps/project.yml:250-262`), so the contract's source is **compiled a second time into the bundle**, as
    `SystemKeychainStoreTests.swift` is today (`project.yml:253-254`, the one path `yaml-audit.py`'s
    `OUTSIDE_SOURCES` allows, `:363-365`). The Keychain contract and the declaration type it uses
    (`ContractDeclaration`) are therefore self-contained: they import `WatchwordKit` and `Foundation` (not `Testing`,
    D2), and nothing else from `WatchwordTestSupport`. Their two paths, and the composition's smoke path (D2), join
    `OUTSIDE_SOURCES`, with `test:scripts` cases. The bundle's own driver, the Swift Testing suite that calls them,
    lives inside `Apps/` (`Apps/KeychainContractTests/`), where the bundle's other sources may.
  - **Two bundles, not a runtime probe.** `WatchwordKeychainTests` keeps the error mapping, which CI's macOS app leg
    runs unentitled (`project.yml:291`). A new `WatchwordKeychainContractTests`, hosted by the same app, holds the
    contract run against `SystemKeychainStore` and is in the signed `WatchwordKeychainTests` scheme only
    (`app:test-keychain`), never in `Watchword-macOS`. Every test in it requires the entitlement: the suite's
    initialiser, which Swift Testing runs before each test, does `try #require` on it, so an unentitled run fails every
    test, in whatever order they run, and none passes or skips. Today's `.enabled(if: keychainRequired)` entitlement
    check and `.enabled(if: isEntitled)` round trip (`SystemKeychainStoreTests.swift:44`, `:50`) move into it without
    their conditions, and `WATCHWORD_REQUIRE_KEYCHAIN` is no longer needed to turn a skip into a failure.
    `InMemoryKeychainStore` (Debug app builds only, `Sources/WatchwordKit/InMemoryPorts.swift:4-8`) cannot be swapped
    for the emulation, since no production target may link `WatchwordLinuxServices` (checked as `WatchwordTestSupport`
    is, `assert-no-dependencies.sh:260-261`): it runs the contract and declares what it lacks (no biometric binding, no
    lock state).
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

- `mise.toml` will name `swift` once, Linux only: `swift = { version = "<6.4.x>", os = ["linux"] }` (mise 2026.9.11
  parses the inline-table form and honours `os`, probed on Linux; slice 2 checks a macOS runner). **The rule: Linux's
  Swift is the release of the Swift that CI's Xcode reports, and the two are bumped in the same pull request.** Xcode
  27.0's is a 6.4.x; slice 2 determines the exact number by reading `swift --version` on the `xcode-27` runner after
  `select-xcode.sh` (a `mac-run.yml` dispatch, or the package leg's log), and pins the swift.org release of that
  number; if Xcode reports a build with no swift.org release of the same number, the nearest release of the same
  major and minor, named in a comment beside the pin. This document names no number until then. Two checks keep the
  rule: the macOS package leg asserts that Xcode's `swift --version` reports the pinned major and minor (and patch,
  where Xcode prints one), so an Xcode bump without a Linux bump fails; and the Linux leg asserts that its own
  `swift --version` reports the pin exactly. `.swift-version`, the toolchain cloud sessions install (6.4.1 today),
  follows the same rule, checked by `audit:mise-lock` below.
- mise's core `swift` backend verifies swift.org's detached signature with a key bundle compiled into mise
  (`src/plugins/core/swift.rs:127-137` at v2026.9.11). swift.org publishes no checksum, so `mise lock` records the URL
  only (`swift.rs:361-367`), and the first install adds a **BLAKE3** checksum (`checksum = "blake3:…"`, probed; not
  SHA-256). A URL-only entry installs under `MISE_LOCKED=1` with no hash check at all (probed: "generate checksum",
  lock unchanged), so the checksum protects only once committed; a wrong one, or an entry for another
  `swift_platform`, is refused (probed). Hence:
  - **The cross-check.** Whoever bumps the version downloads the tarball once, verifies it as `cloud-setup.sh` does
    (its single pinned key, `.github/scripts/cloud-setup.sh:191`, and the release the toolchain reports, `:254-268`),
    computes its BLAKE3 digest (`b3sum`, the BLAKE3 authors' tool; on the bumping machine only, never in CI), and
    compares it with the `blake3:` value the first `mise install` wrote. Both digests and the commands go in the pull
    request; the lock is committed only if they agree. From then on `MISE_LOCKED=1` installs are hash-checked.
  - **A tripwire for the checksum** (slice 2): a new `mise run audit:mise-lock` refuses a `mise.lock` in which an
    entry CI installs lacks a checksum (a `swift` entry without `blake3:`, a conda entry without `sha256:`), or in
    which `swift` or `conda:libsqlite` (or its conda dependencies, which `mise lock` writes under
    `[conda-packages.linux-x64.*]`) has an entry for a platform other than `linux-x64`. It also checks the two
    version pairs that must move together: `.swift-version` against `mise.toml`'s `swift`, and the SQLite version
    test's constant against `mise.toml`'s `conda:libsqlite` (D3). `test:scripts` cases cover a URL-only `swift` entry,
    a `macos-arm64` one and each mismatch. It runs in the `scripts` job and in `mise run audit`.
- **Locked for Linux alone.** `mise lock --platform macos-arm64,linux-x64`, the documented bump command, also writes
  macOS entries for both tools, despite `os = ["linux"]` (probed: conda's `osx-arm64` package, and swift.org's `.pkg`,
  which mise installs with no signature check, `swift.rs:74-93`). So the bump command becomes per tool:
  - `mise lock --platform macos-arm64,linux-x64 <tool>` for today's tools (`gh`, `xcodegen`), as now;
  - `mise lock --platform linux-x64 <tool>` for `swift` and `conda:libsqlite` (this form wrote only Linux entries for
    `conda:libsqlite`, probed).

  Slice 2 confirms both forms and writes them into `CLAUDE.md` and `07-supply-chain.md` §3.3 in place of the single
  command. The audit above refuses any other platform's entry for the two Linux tools, and its message prints the
  per-tool commands, so a bump of `gh` the old way fails with the fix in the error. The macOS legs assert that
  `mise ls --current` lists no `swift`.
- On macOS the tool is filtered out: there the compiler that builds the package is Xcode's.
- **Cloud sessions keep their own Swift, and take SQLite from mise.** `cloud-setup.sh` installs mise's tools with
  `MISE_DISABLE_TOOLS="$MISE_LINUX_DISABLED_TOOLS"` (`cloud-setup.sh:62`, `:146-147`), today `xcodegen`, so a
  session keeps the toolchain `cloud-setup.sh` verified against its pinned key and never downloads another (about
  2.8 GB extracted, inside a 120-second budget). That covers only the setup script's own install: a later `mise run`
  in the session installs a tool it finds missing unless told not to. **The mechanism is the environment variable**,
  because a set variable replaces mise's `disable_tools` setting rather than merging with it (probed: with
  `MISE_DISABLE_TOOLS=xcodegen` in the environment and `disable_tools = ["xcodegen", "swift"]` in mise's
  configuration, mise reported `["xcodegen"]` and listed `swift`). Four places set it today. Slice 2 sets
  `xcodegen,swift` in the three that serve cloud sessions: `cloud-setup.sh`'s `MISE_LINUX_DISABLED_TOOLS`,
  `cloud-verify.sh`'s default (`:76`), and the session environment's `MISE_DISABLE_TOOLS` in `09-cloud-sessions.md`
  §2's table (`:107`), with a `test:scripts` case that the first two are equal and that the table names the same
  value. **The fourth keeps `xcodegen` alone**: `.github/scripts/install-mise.sh:50` writes
  `MISE_DISABLE_TOOLS=xcodegen` to `$GITHUB_ENV` on CI's Linux runners, and the `linux` job needs mise's Swift, so
  adding `swift` there would break it; a `test:scripts` case asserts that the value it writes does not name `swift`,
  and a comment beside it says why it differs from the cloud scripts. A setup script is not given the
  environment's variables (`09-cloud-sessions.md` §2), so an environment created before slice 2 keeps `xcodegen`
  alone; `cloud-verify.sh` warns, and refuses to run a mise task, when the session's `MISE_DISABLE_TOOLS` lacks
  `swift`. Slice 3 installs `conda:libsqlite` there too, since every Linux build path needs its directory (D3), and
  states the exposure that brings (Residual risks). Both slices update `cloud-setup.sh`'s `test:scripts` cases and
  `docs/09-cloud-sessions.md`.

*Why.* "Use mise if possible": tools reach CI only through mise with a lock entry (`07-supply-chain.md` §3.3), and the
same pin then serves a developer's Linux machine and CI.

*Rejected.* **A repository script over the tarball** (cloud-setup.sh's verification, factored out): the strongest
provenance (one pinned fingerprint, the release check), but a second installer beside mise; it remains the check the
first install is held to. **A `swift:<version>-noble` container pinned by digest**: `yaml-audit.py actions` audits
`uses:` only, so a `container:` digest would be checked by nothing, and the image's whole contents join the trust
base. **The runner's preinstalled Swift**: unpinned, drifts with image updates, and need not be the Swift Xcode
ships.

### D6. CI

- A new job, **`linux`** (`ubuntu-24.04`, x86_64), one leg on the Swift of D5 (Xcode 27's): asserting its `swift
  --version`, then `audit:dependencies` (the manifest dumped on Linux too), `build`, `test` (with today's evidence
  that both frameworks ran), `test:adversarial` and `build:strict`, because the Linux-only branches (`SecureBytes`'
  Glibc path, and `CSQLite` after slice 3) are compiled by no Apple strict job.
- A new job, **`scripts`** (`ubuntu-24.04`): `test:scripts`, `audit:actions`, `audit:mise-pins` and
  `audit:known-flakes` move there from the macOS `lint` job, which keeps `swift format lint` alone (swift-format comes
  with Xcode, and Linux 6.4.x and Xcode 27's copy can disagree on a rule). `scripts` also runs `audit:unsafe`, which
  **stays** in `strict-memory-safety` (`ci.yml:153-154`) as well: there it guards the build it sits beside, and in
  `scripts` it runs on Linux's tools too and reports without waiting for a macOS runner. From slice 2 it also runs
  `audit:mise-lock` (D5), and from slice 4d `assert-portable-core.sh` (D8). None of these needs a compiler.
- `required` (`Required checks`) adds both jobs to `needs:` and `EXPECTED`, with `test_required_checks.py` updated in
  the same change; `ci:gate` and `mac-run.yml` learn of the move.
- The Linux jobs keep every supply-chain rule: actions pinned by SHA, `permissions: contents: read`,
  `persist-credentials: false`, tools only through mise with `MISE_LOCKED=1`.
- The macOS package leg (one, on `xcode-27`, once the Xcode 16.4 leg is gone), the adversarial, strict-memory-safety,
  app-test and release-build jobs stay as they are, except that the package leg asserts Xcode's Swift matches the
  Linux pin (D5).
- **The nightly jobs, a narrowing of the instruction to move every non-Apple job to Linux.** The long randomised run
  (`security-nightly.yml`, `long-adversarial`) needs no Apple tool, but it stays on `xcode-27`: its value is hours
  of randomised merges and envelopes over the primitives that ship (CryptoKit, CommonCrypto, the SDK's SQLite), and a
  Linux run would exercise BoringSSL and conda's SQLite instead. The fuzz job is the other way round: on `xcode-27`
  the toolchain may have no libFuzzer runtime, and `mise-tasks/fuzz:43-73` then falls back to replaying seeds with
  blind mutation, while swift.org's Linux toolchains carry libFuzzer. So slice 3 (once the root package, which
  `Fuzz/` depends on by path, links SQLite on Linux) adds a Linux leg to the nightly fuzz job running `mise run fuzz
  --require`, coverage-guided; the macOS leg stays, replaying the corpus against what ships.

*Why.* A Linux leg makes the cloud session's evidence a gate's evidence, and compiles the Linux-only branches under
`-strict-memory-safety` for the first time. Jobs that need no Apple tool should not wait for a macOS runner. One Linux
leg, not two: with Swift 6.1 dropped there is no older compiler to catch failures for, and a leg on any Swift other
than Xcode's would test a language version that ships nowhere.

*Rejected.* **Moving the package tests off macOS**: the macOS legs test what ships (CryptoKit, CommonCrypto, the SDK's
SQLite). **Narrowing them to the platform subset now**: possible once the Linux job has a record, not before.

### D7. The smaller seams, in scope because each is the core reaching a platform service directly

- `ContinuousClock()` at `VaultSession.swift:1740` becomes injectable (D8.3).
- `AutoLockSettings.platformDefault`'s `#if os(macOS)` (`AutoLockPolicy.swift:21-27`) becomes
  `AutoLockSettings.default(for:)` over a core enum of device classes that the app passes: the app supplies the fact,
  the core keeps the choice (D8.1, D8.4).
- `StagingFolder` (`StagingFolder.swift:26`, `:42-43`, `:128-133`) keeps its names and sweep rules in the core and
  reaches its files through a port implemented in the common services, its backup flag through
  `FileAttributePolicy` (D1).
- `merger as? any BandRecordMerger` (`SyncPorts.swift:136`) becomes a requirement of the port the engine holds (D8.6).
- The two byte-identical copies of `FakeCloudKitDatabase` and of `StubURLProtocol` (in `WatchwordPlatformTests` and
  `WatchwordAdversarialTests`) become one each, in non-product test-support targets under `Sources/`, depended on by
  test targets only and in no product (held there by D1's checks). `FakeCloudKitDatabase` goes to
  `WatchwordAppleServicesTestSupport` (slice 4a), whole-file guarded like the service it serves. `StubURLProtocol`
  goes to `WatchwordCommonServicesTestSupport` (slice 4b, with the client's move), unguarded but for the listed
  `FoundationNetworking` import shim (D8.1), because the Linux run of the `HTTPClient` contract needs it too, and a
  test file that names `URLRequest` must import `FoundationNetworking` itself (probed: importing a module that imports
  it is not enough). Under `Sources/` both meet `assert-unsafe-confined.sh`, which refuses their `@unchecked Sendable`
  (`FakeCloudKitDatabase.swift:20`, `StubURLProtocol.swift:18`), so their shared state moves into `LockedValue`
  (D1, D8.2), keeping today's lock semantics rather than becoming actors: `FakeCloudKitDatabase`'s synchronous helpers
  (`purgeZone`, `plant`, `callCount`, `storedRecord`, `injectFailure`, `:70-125`) stay synchronous, its `onCall`
  hooks (`:107`, which run "just before the nth call" as another device acting) become `@Sendable` and run after the
  lock is released, so a hook can call the helpers. Its `import Testing` (`:4`) is used once, for
  `Issue.record` on a query it does not understand (`:150`), the check its doc comment rests on ("records an issue and
  throws, so a transport that changes its query cannot pass unnoticed", `:11-13`), and the transport may map the thrown
  error. Under `Sources/` it may not import `Testing` (D2), so the fake keeps the record itself: each unrecognised
  query's predicate is appended to `unrecognisedQueries`, behind the same `LockedValue`, before it throws, and every
  CloudKit suite and the `SyncTransport` contract's run over the fake assert, after each test, that it is empty. The
  doc comment is rewritten to say so. Rejected:
  keeping the duplicates (two copies of a fake whose fidelity the CloudKit tests rest on, SR26 and SR29, drift); a
  shared file by symlink (refused under `Tests/`); `WatchwordTestSupport` (it cannot name a service module); the fake
  as an actor (its helpers would become `async`, and a hook could not call them from inside an isolated call);
  `OSAllocatedUnfairLock` or `Mutex` (Apple-only, or macOS 15 and iOS 18, and the stub must build on Linux).
- Stale text: the planned-ports list in `02-architecture.md` §15 (fixed with this document); "Drafted and not yet built
  or run on a Mac" in `CoordinatedFileSyncTransport.swift:29-30`, which the macOS legs compile and test;
  `CLAUDE.md`'s module list and CI section. (The 6.0 floor in `Package.swift:1` and `ci.yml:47` goes with the Xcode 16
  change.)

### D8. The rules for the core (owner decision)

The owner's rules, made checkable. They bind the core's sources and the test targets of core modules; D8.1 binds
the common services, `WatchwordLinuxServices`, the portable test-support targets and their test targets too, with the
exact scope its tripwire states. Code that predates
them is brought into line by slice 4 where D7 and the audit below name it, and otherwise when it is next changed; a
change may not move code away from them.

#### D8.1 No platform conditionals

- **Production sources carry none.** In the core, `WatchwordCommonServices` and `WatchwordLinuxServices`, every
  platform fork is refused: `#if` or `#elseif` with any condition but `DEBUG` (`os(...)`, `canImport(...)`,
  `arch(...)`, `targetEnvironment(...)`, `_endian(...)`, `_pointerBitWidth(...)`, `_runtime(...)`, `compiler(...)`,
  `swift(...)`, `hasFeature(...)`, or anything else that can differ between two platforms or two toolchains), and the
  availability checks, which fork per platform without any `#if` (on Linux `*` is always true): `#available(...)`,
  `#unavailable(...)` and an `@available(...)` attribute naming a platform or a Swift version. `@available(*, ...)`,
  which names none (`deprecated`, `unavailable`, `renamed`), is allowed. With one toolchain per platform, both Xcode
  27's Swift (D5), there is no toolchain to bridge; a future bridge amends this list. Experimental features stay
  refused (`assert-no-dependencies.sh`).
- **Allowed in production**, because it names no platform: `#if DEBUG`, only around a test seam or measurement that
  no decision of a release build reads: today the stash meter (`BandSyncState.swift:150`). **And one listed
  exception**: `#if canImport(FoundationNetworking)` around `import FoundationNetworking` and nothing else, in
  `URLSessionHTTPClient`'s file (D1), an import shim with no behaviour and a departure from the owner's words, stated
  at the top. That file declares `SessionConfiguration`, a public alias of `URLSessionConfiguration`, and the alias is
  **the only way production service code outside that file names a `FoundationNetworking` type**: the hardening
  conformers, the Linux no-op among them, compile without the import (D1, probed).
- **Test sources** (`WatchwordTestSupport`, the two other test-support targets that are portable, and the test targets
  of the core, the common services, `WatchwordLinuxServices` and `SecureMemory`, plus `WatchwordAdversarialTests`)
  are held to the same refusal, with three forms the allowlist may admit, per file, each entry naming the path, the
  line's exact text and its reason:
  - `#if DEBUG` around the test of a `DEBUG` seam (today `AdversarialBandStashTests.swift:294`);
  - the import shim, `#if canImport(FoundationNetworking)` around `import FoundationNetworking` alone, in a test file
    that names a `FoundationNetworking` type (the stub, the files that run the `HTTPClient` contract or test the
    client); production service code outside the client's own file names the `SessionConfiguration` alias instead
    (D1), and the `WatchwordLinuxServices` no-op among it;
  - **one whole-file guard**, the file's first line, for a file that holds only a declared platform difference or
    tests a platform service: `#if os(Linux)` for a Linux-only run (the `HTTPClient` contract's Linux run with its
    exit test, D2; the adversarial HTTP suite's Linux redirect cases; the SQLite version test,
    `Tests/SecureMemoryTests/SQLiteVersionTests.swift`, D3), and `#if canImport(<framework>)` for an adversarial file
    that tests an Apple service (the Keychain item protection file, D3; the iCloud Drive and CloudKit files) or the
    Apple half of a split suite. A test that would branch on the platform inside a file is two files, and the
    platform half declares a suite of its own with its own display name, listed `linux:` or `darwin:` in
    `contract-runs.txt`, `adversarial-suites.txt` or `required-suites.txt` (D2), so the run is required where it
    compiles.
- **The adversarial HTTP suite** follows the client into the common services in slice 4b, and its display name
  ("Apple adapters") stops being true. Its cases become plain functions over a client, in an unguarded file (with the
  import shim), and two whole-file-guarded files each declare a suite of their own that runs every case:
  - `#if canImport(Darwin)`: "Adversarial: HTTP client", with the Apple `URLSessionHardening`, so macOS keeps testing
    the configuration that ships, redirects included; `adversarial-suites.txt:31` becomes `darwin: HTTP client`;
  - `#if os(Linux)`: "Adversarial: HTTP client, Linux", with the Linux no-op, its redirect cases
    (`AdversarialURLSessionHTTPClientTests.swift:84-90`) as exit tests that match corelibs' message on standard error
    (D1); listed `linux: HTTP client, Linux`.

  A further case that slice 4b finds differs on Linux is handled in the Linux suite the same way, never dropped.
- A difference the core needs is a fact the app passes (a parameter: the auto-lock default, D7) or an effect behind a
  port (the file attributes, D1). The macOS legs still test the core: the primitives under it differ (D8.2).
- **Where platform code lives**: `WatchwordAppleServices`, its test support and test target, `Apps/`, and
  `SecureMemory`, whose production conditionals are a closed list: `SecureBytes`' C library import, Linux's exclusion
  from core dumps and the wipe call (`SecureBytes.swift:3-9`, `:66`, `:250`), PBKDF2's CommonCrypto or
  `CryptoExtras` (`PBKDF2.swift:4`, `:38`), one whole-file guard on each system binding, and, from slice 3, `CSQLite`
  beside `SQLite3` in `SQLiteConnection.swift`. A new one there amends this list.
- **Tripwire** (slice 4d): `.github/scripts/assert-portable-core.sh` reads every `*.swift` file, recursively, under
  exactly these directories, and refuses, in code (comments and string literals excluded), every `#if` and `#elseif`
  line, every `#available(` and `#unavailable(`, and every `@available(` whose first argument is not `*`, unless the
  line is on its allowlist (no availability check exists in those directories today):
  - *production, no form but `DEBUG` and the one shim*: `Sources/<core module>` for each core module of D1,
    `Sources/WatchwordCommonServices`, `Sources/WatchwordLinuxServices`;
  - *test, the three forms above*: `Sources/WatchwordTestSupport`, `Sources/WatchwordCommonServicesTestSupport`,
    `Tests/<core module>Tests` for each core module, `Tests/WatchwordCommonServicesTests`,
    `Tests/WatchwordLinuxServicesTests`, `Tests/SecureMemoryTests`, `Tests/WatchwordAdversarialTests`;
  - *`Sources/SecureMemory`*: its closed list above, as allowlist entries;
  - *not scanned*: `Sources/WatchwordAppleServices`, `Sources/WatchwordAppleServicesTestSupport`,
    `Tests/WatchwordAppleServicesTests`, `Sources/CSQLite` (no Swift), `Apps/` and `Fuzz/`.

  The script holds both lists and fails on a target directory that is in neither, so a new module must be placed. A
  target directory is a target's path in `swift package dump-package`'s output, so `Tests/ScriptTests` (Python, no Swift
  target) is not one, and is not scanned. Its allowlist is one file, each entry a path, a line's exact text and its
  reason; a file is decided by the list, not by the script guessing what it tests. A conditional not on the list fails,
  and so does a listed line that no longer exists.

#### D8.2 The primitives: `SecureMemory`'s portable API, swift-crypto, the system sources and Foundation

Neither core nor service: a **primitive layer**. A primitive has one platform-independent API (no platform type in a
signature), an implementation per platform chosen at compile time, and one specification every implementation is
tested against. The core depends on the primitives as it depends on the standard library, directly, not through
injection: zeroisation and page locking are properties of the buffer the code holds, not of a service it calls (key
bytes behind an injected protocol become values the compiler copies); constant-time comparison through a witness
table invites a variable-time stand-in; and the actor executor that `lock()` relies on to drop the hygiene engine's
keys synchronously (`assumeIsolated`, L2) is an identity, not a behaviour. In verification terms the primitives are
the trusted axioms the core's proofs assume, and the ports are its effects, modelled as inputs.

**The list is closed**: `SecureBytes` (with its CryptoKit bridge), `ConstantTime`, `PBKDF2`, `NonceLedger`, the shared
serial executor (`SharedExecutor.swift`), `LockedValue<T>` (added by this ADR, slice 4a: a `Sendable` value behind
`NSLock`, with `withLock` returning only `Sendable` results, for state a `Sendable` type must mutate where `Mutex` is
unavailable below macOS 15 and iOS 18; its signature is in D1), swift-crypto's `Crypto` (CryptoKit on Apple platforms,
BoringSSL elsewhere; `CryptoExtras` on Linux for PBKDF2 alone), the system's sources of randomness, time, identifiers
and waiting (`SystemRandomNumberGenerator`, `ContinuousClock`, `Date()` and `Date.now`, `UUID()`, `Task.sleep` and a
clock's `sleep`), and **Foundation's value types and portable behaviour**. Adding one amends this ADR. Any *effect* that
differs between platforms is a port; a pure value that differs is a primitive's caveat, caught by its specification.
`SecureMemory`'s system bindings are not primitives (D1).

*Foundation, honestly classified.* The core uses it directly and could not do without it (`Data`, `Date`, `URL`,
`UUID`, `JSONEncoder`, string handling), so it is a primitive, with named caveats: Apple's Foundation and
swift-corelibs-foundation are different implementations, and they do differ (`URLSession` exists on Linux only in
`FoundationNetworking`, with parts missing, D1; file-protection options are no-ops there; `URL` and `FileManager`
have edge cases of their own). What makes that acceptable is the same as for `Crypto`: the core's suites run on both
platforms, and the contracts and property tests are what catch a difference. Two rules bound it. The core uses
Foundation's values and its documented, portable behaviour only (D8.6 #9 lists what is excluded), and performs no
I/O through it (the effect-API scan, D8.6). And **no Foundation I/O type appears in a core API**: today
`ExportModel.stage(options: Data.WritingOptions)` (`ExportModel.swift:195-202`) and
`EmergencyKitModel.stagePDF(options:render:)` (`EmergencyKitModel.swift:117-119`) carry a file-protection option into
the core; slice 4b moves both behind `StagingFiles`, which takes a purpose and the bytes, and asks
`FileAttributePolicy` for that purpose's options, so the core names a purpose and never a protection class (D1).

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
construct, and neither can be injected without losing its guarantee), and so is `LockedValue` (for the same reason:
`@unchecked Sendable` is allowed only there), and so are the system's randomness and clocks,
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
  over `Date()`, `ContinuousClock()`, `UUID()` for a new value's identifier, `Task.sleep` as a sleeping closure's
  default), and (b) only where a form taking the injected value exists, as
  `RecordCipher.seal(_:context:key:)` forwards to `seal(_:context:key:using:)` (`RecordCipher.swift:17`, `:48-52`).
  Never a platform service, and never a seeded generator (CLAUDE.md).

#### D8.4 Decisions live in the core

- Vault reads and writes, conflict handling, sync resolution and scheduling, auto-lock decisions, hygiene scheduling,
  sharing decisions, and what a screen may offer are the core's. The services and `Apps/` translate (names to storage,
  platform errors to port errors, platform events to core events) and perform; they decide nothing.
- A reviewer's test: a line in a service or the app that could be wrong in a way a core test on Linux would have
  caught belongs in the core.
- **Slice 4d audits** every service module and `Apps/` against it. Each finding is moved behind a thinner port, or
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
  implementation repeats only the apply order (account row, deletions, upserts) inside its atomic section. Slice 4c
  folds `validate` and `accountToStore` into one core value, the plan of a change (`StoreChange.plan(currentAccount:
  existingVersion:)`: the account row to store, the deletions, the upserts), so an implementation reads inside its
  transaction, asks for the plan and writes it, and decides nothing. Obligations in the contract: a refused change
  writes nothing; the plan is applied whole or not at all; SQLite's across two connections (the app and the
  extension). *Rejected*: (b) **a transactional table port** with `commit` written in the core: it removes about ten
  lines per implementation and makes a five-method port a transaction protocol, while SQLite keeps its schema, its
  verification (which refuses planted triggers and views), migration, checkpoint and erase, and `records(in:kind:)`
  becomes a scan or the port grows index semantics; (c) **a key-value port of opaque rows**: it loses STRICT typing and
  schema verification, so an edited file (A8) is caught only after decoding.
- **`SyncStateStore`: decisions to the core, port kept.** Here the decisions are duplicated (Context). Slice 4c makes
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
   (`ExportModel.swift:169`, `:182`, `StagingFolder.swift:42`, `ArchivedItems.swift:65`, `:76`) draws from an
   injected generator after slice 4d; as a default argument for a new value's identifier (`Item.swift:60`,
   `Field.swift:42`, `PasskeyCredential.swift:154`) it stays, a primitive's system source (D8.3). A sleeping default
   that also reads the clock (`AutoSyncDriver.systemSleep`, `timeIntervalSinceNow`) takes the clock as a parameter in
   slice 4b, after slice 4a has moved it into the core unchanged.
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

**Enforcement.** `assert-portable-core.sh` (slice 4d) checks what a scan can: D8.1; the bindings named in the core
(`SQLiteConnection`, `SQLiteValue`, `KeychainBridge`, `LocalAuthenticationBridge`, `CoreGraphicsBridge`); the
capability casts and reflection calls; every `UUID()`, `Date()`, `Date.now`, `.timeIntervalSinceNow`,
`SystemRandomNumberGenerator()`, `ContinuousClock()` and `Task.sleep` in the core, each allowed only on a listed line
as a default or convenience form; and the effect APIs that "no effect but through a port" excludes: `FileManager`,
`FileHandle`, `URLSession`, `Data(contentsOf:`, `.write(to:`, `Data.WritingOptions`, `ProcessInfo`,
`NotificationCenter`, `UserDefaults`, refused in the core with no exception once slice 4b has moved `StagingFolder`'s
file calls, `ExportModel`'s staging write and option (`ExportModel.swift:195-202`) and `EmergencyKitModel`'s
(`EmergencyKitModel.swift:117-119`) behind `StagingFiles` (code
only: doc comments that name them are not matched). The list is a tripwire, not a proof: an effect it does not name is
left to review against this section; CLAUDE.md carries the short form.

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
  of "Adversarial: local vault store", which becomes required on Linux. "Keychain item protection" and the iCloud
  Drive and CloudKit adversarial suites stay `darwin:`; the HTTP suite, renamed "Adversarial: HTTP client", runs on
  both from slice 4b, its Linux redirect cases as exit tests (D8.1).
- `SQLiteSharingStore` runs for the first time (slice 5's `SharingStateStore` and `VerifiedContactStore` contracts).
- The Keychain, biometric gate and device-key ports get contracts; the fake's claims about the Keychain are either
  checked in the signed host or named as manual.
- The manifest gains two modules, `WatchwordCommonServices` and the test-only `WatchwordLinuxServices`, two
  non-product test-support targets (`WatchwordCommonServicesTestSupport`, `WatchwordAppleServicesTestSupport`), a
  primitive (`LockedValue`), renames
  `WatchwordPlatform` (and `WatchwordPlatformTests`) to `WatchwordAppleServices`, and gains a system-library target;
  `Apps/project.yml`, the mise tasks and `adversarial-suites.txt` follow the rename. `Fuzz/Package.swift` keeps the
  products it names (it depends on `WatchwordStore` and `WatchwordSync`), or slice 4a updates it in the same change.
- Platform code lives in `WatchwordAppleServices`, `Apps/` and `SecureMemory`'s closed list (D8.1); the core and the
  common services compile the same source on every platform.
- The stores' decisions become core functions (D8.5); `SyncStateStore`'s implementations stop deciding twice.
- `URLSessionHTTPClient` becomes a common service, run on Linux and macOS, rewritten onto the `URLSession` API both
  Foundations share (D1).
- ADR 0001 and ADR 0006 carry amendments pointing here. `CLAUDE.md`, `02-architecture.md` §15, `04-test-plan.md`,
  `07-supply-chain.md` and `09-cloud-sessions.md` state the rules now, as the plan, so later slices are reviewed
  against written rules.

## Residual risks, stated plainly

- **The Keychain contract cannot run in CI.** CI cannot sign, and the data-protection Keychain needs a signed process
  with an access-group entitlement. In CI the Keychain adapter's error mapping and query shape are checked, nothing
  of its behaviour. The contract runs against it only on a developer's Mac, under `app:test-keychain`, and the
  behaviours that need a person or a device state are manual cases. A regression in `SystemKeychainStore` can reach
  `main` green.
- **conda-forge is a new supply source**, for a test-only native library: `libsqlite` and its conda dependencies, as
  conda-forge built them, pinned by URL and SHA-256 in `mise.lock`. In CI it runs inside Linux test binaries with the
  checkout's privileges, `contents: read` and no secrets. **In a cloud session the exposure is larger**:
  `cloud-setup.sh` installs it as root, and every test run loads it in a process that holds the session's git push
  access through the proxy, its network allowlist and any credentials in the environment. The alternative, the
  image's archive-signed `libsqlite3-dev` 3.45.1 in sessions, would give sessions and CI different libraries and make
  the version test environment-dependent, which D2 forbids; the pin and its hash are the control. It never reaches an
  Apple build (the tool is Linux-only in `mise.toml`, the target is Linux-only in the manifest, the tripwire checks
  both, and slice 3 checks Apple link lines, D3). Its build options are not the SDK's: a Linux pass is evidence about
  the store's logic and the SQLite API, not about the SQLite that ships. A build that finds another SQLite (the cloud
  image carries 3.45.1) compiles, and its unconditional version test fails (D3).
- **mise's swift backend trusts its bundled key set**, any key in it rather than one pinned fingerprint, and records
  its BLAKE3 checksum only after a first install. The committed checksum, cross-checked against a tarball that passed
  the single-key verification, is what makes later installs strict, and `audit:mise-lock` keeps a URL-only entry from
  being committed; the trust event is that first install, and a bump repeats it.
- **After slice 3, a Linux build outside the tasks either fails to compile (no `sqlite3.h`) or compiles against a
  system SQLite and fails its version test** (D3): a developer needs `mise install` and the tasks.
- **corelibs' `URLSession` is not Apple's.** The common HTTP client runs on both, but on Linux a stubbed redirect traps,
  so the redirect obligation is checked there only as an expected trap (D1, D2), and the TLS floor and the connectivity
  setting are Apple-only hardening, checked by the client's configuration test and the macOS run of the `HTTPClient`
  contract with the Apple hardening. Linux has no shipped HTTP client to protect; the Linux run is evidence that the
  shared code moves bytes and bounds the body the same way.
- **The data-protection class is composed in, not compiled in.** Today each store sets it under `#if os(iOS)`; after
  slice 4b it arrives through `FileAttributePolicy`, so a composition that passed the Linux no-op would ship
  unprotected files. The port has no default, only the production composition constructs the Apple implementation, the
  composition test asserts it, and `assert-portable-core.sh` refuses a service constructed in `Apps/` outside the
  factory (D2), and no Xcode target can link the Linux no-op at all (D1); macOS ignores the class, so its effect on iOS
  is checked by a manual case on a device, not by CI.
- **The production composition runs only as a smoke path** (D2): with `EmulatedKeychain` in `swift test`, and with the
  real Keychain only in the signed host. Signing, the App Group container, real CloudKit and iCloud Drive, and biometric
  prompts stay with the app suites and the manual cases.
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
they describe. All assume the Xcode 27 floor (the Xcode 16 change lands first). A port and its contract land together.

1. **This ADR and the rules** (documents only).
2. **CI on Linux.** mise Swift at Xcode 27's version (D5), locked for `linux-x64` only, with the BLAKE3 cross-check
   recorded; `audit:mise-lock` (checksums, Linux-only entries, `.swift-version` against the pin); the `linux` job (one
   leg, asserting its `swift --version`) and the `scripts` job, `Required checks`, `ci:gate`, `mac-run.yml`; the macOS
   package leg asserting Xcode's Swift matches the pin and that mise lists no `swift`; `MISE_DISABLE_TOOLS` set to
   `xcodegen,swift` in `cloud-setup.sh`, `cloud-verify.sh` and `09-cloud-sessions.md`'s table, with the script tests and
   `cloud-verify.sh`'s warning, and `install-mise.sh:50` kept at `xcodegen` with a test that it names no `swift`; the
   per-tool `mise lock` commands in `CLAUDE.md` and `07-supply-chain.md` §3.3, and the audit printing them;
   `mise.toml`'s header, which says Swift is "deliberately not here" (`mise.toml:4-5`); and
   any 6.1-era remnant the Xcode 16 change (#35) leaves (none is known at its head; `yaml-audit.py`'s
   `SWIFT_VERSION` set is the language mode, not the toolchain, and stays). The package tests on Linux as the code
   is then (SQLite suites still compiled out), so CI lands before the restructure and guards it.
3. **SQLite on Linux.** mise `libsqlite` (also in cloud sessions), `CSQLite`, the isolated library directory and the
   helper every Linux build path sources (with its `test:scripts` check), the isolated `sqlite3.h`, the unconditional
   version test (`Tests/SecureMemoryTests/SQLiteVersionTests.swift`, its allowlisted guard) and its constant in
   `audit:mise-lock`, `required-suites.txt` with its first `linux:` entry and the unfiltered `test` task reading it,
   `cloud-verify.sh`'s fallback stopping with `mise install conda:libsqlite`, the tripwire amendments (the scoped-import
   pattern, `SQLiteValue`) and their script tests, the check that no `CSQLite` flag reaches an Apple build, the Keychain
   suite split out, the SQLite guards removed, the SQLite suites and "local vault store" required on Linux, the nightly
   Linux fuzz leg, and `09-cloud-sessions.md` on both failure modes.
4. **The restructure and the core rules**, in four stacked pull requests:
   - **4a. Modules.** `WatchwordCommonServices` (not `WatchwordLinuxServices`: an empty target cannot be committed, so
     it arrives in 4b with its first members), the rename to `WatchwordAppleServices`, the SQLite and file services
     moved out of the core, `SyncStoreMarker`, `AutoSyncDriver` and `PendingDownloads` into it,
     `WatchwordAppleServicesTestSupport` with the one copy of each Apple fake (D7), and the manifest half of the
     dependency tripwire with the product and `yaml-audit.py` checks (D1). `LockedValue` lands here with its fixed
     signature and conformance tests, because the fakes' move needs it (D7), and `FakeCloudKitDatabase` keeps its
     unrecognised queries itself, with the CloudKit suites asserting none. Moves only, as far as production code goes:
     no behaviour changes (`AutoSyncDriver.systemSleep` moves unchanged; it takes a clock in 4b), so the existing suites
     are the evidence.
   - **4b. Ports and seams, each with its contract.** `ContractDeclaration`, the `contract-ran:` line and
     `contract-runs.txt` (with locations, `linux:` among them) for the contracts this slice adds;
     `adversarial-suites.sh`'s `linux:` prefix; `WatchwordCommonServicesTestSupport`; `WatchwordLinuxServices`, with
     its first members, the two no-ops. `FileAttributePolicy`, declared in the common services (asked by purpose,
     creation-time options, no default), with its contract, both implementations and the Apple purpose mapping's
     test, and the stores' `#if os(iOS)` blocks gone; `StagingFiles` with its contract, `StagingFolder` behind it,
     `Data.WritingOptions` out of `ExportModel.stage` and `EmergencyKitModel.stagePDF`, and the Emergency Kit
     renderer returning bytes; the production composition factory in the Apple services, its `DEBUG`-only Keychain
     entry point and `fileServices()`, with the `.standard` defaults removed and every call site D2 lists moved to it;
     `URLSessionHTTPClient` moved to the common services and rewritten onto the shared API over `LockedValue`, with
     `URLSessionHardening` and the `SessionConfiguration` alias in its file, the hardening applied before its own
     settings and its protocol classes, headers and proxy reset after, the macOS HTTP suites run unchanged before and
     after the rewrite, the `HTTPClient` contract run on both platforms (the Linux redirect declared `unmet`, an exit
     test matching corelibs' message), the one `StubURLProtocol` moved to the common services' test support, and the
     adversarial suite split into "Adversarial: HTTP client" (Darwin, the Apple hardening) and "Adversarial: HTTP
     client, Linux" (D8.1); the other D7 seams (the injectable clock, `AutoLockSettings.default(for:)`, the capability
     cast) and `AutoSyncDriver.systemSleep`'s clock (D8.6 #2).
   - **4c. Store semantics.** `StoreChange.plan` and the sync-state decisions as core functions (D8.5), with the
     contract obligations that pin them.
   - **4d. The audit and the source tripwire.** The audit of the services and `Apps/` (D8.4), with what it moves; the
     injected `UUID()` draws (D8.6 #2); `assert-portable-core.sh` with its allowlist (D8.1, D8.6), run by `mise run
     audit` and the `scripts` job, with `test:scripts` cases.
5. **Contracts, the emulated Keychain, the composition test and the primitives' conformance.** The remaining contracts
   of D2 in `WatchwordTestSupport`, run where D2 says, with their `contract-runs.txt` entries; `EmulatedKeychain` in
   `WatchwordLinuxServices`; `WatchwordKeychainContractTests` running the Keychain contract and the composition's smoke
   path in the signed scheme (its driver under `Apps/`, its shared sources in `OUTSIDE_SOURCES`), and the
   `.enabled(if:)` conditions gone; the composition's package test, its smoke path and its on-disk backup-exclusion
   check, and the iOS manual case for the three protection classes (D2); the primitives' conformance suite (D8.2).

## Out of scope, recorded as follow-ups

- Ports for the app-only services (clipboard, sleep notifications, window protection, the scanner), unless slice 4d's
  audit finds a decision in one; the auto-lock check's cadence is in that audit.
- Splitting `SecureMemory` into a primitive module and a bindings module (D8.2), for the owner to decide.
- A signed CloudKit test host (the live CloudKit test, `CloudKitTransportTests`, is set up by no task or host).
- Any production Linux product.
- Narrowing the macOS package legs to the platform subset, once the Linux job has a record.
- The nightly long randomised run on Linux as well as macOS (D6 keeps it on macOS, on the primitives that ship).
- swift-crypto 5.x: with the Xcode 16 leg gone, nothing keeps the package on 4.x (ADR 0006's floor), and the bump is a
  supply-chain decision for the owner, not taken here.
