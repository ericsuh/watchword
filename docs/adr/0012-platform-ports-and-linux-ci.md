# ADR 0012: A portable core over injected ports, services held to shared contracts, and Linux in CI

Status: accepted (the owner's requirements and decisions of 2026-12-10, quoted below; the design and analysis are left
to this document). Date: 2026-12-10. Amends ADR 0001 (one system-library module, `CSQLite`, may hold the only non-Swift
files under `Sources/`; `SecureMemory` gains `LockedValue`) and ADR 0006 (Linux test builds also link SQLite, and CI
builds them with a Swift toolchain from mise). **Nothing here is implemented yet.** This document and the rules it
writes into `CLAUDE.md`, `02-architecture.md` §15, `04-test-plan.md`, `07-supply-chain.md` and `09-cloud-sessions.md`
are slice 1; slices 2 to 5 (below, "Slices") build it, and each states what it changed and what it verified. Where the
text below says "will", the code does not exist at the commit this document lands on. Revised the same day, before any
slice landed, for further owner requirements (quoted below): the rules for the core (D8), the names of the service
modules (D1), the toolchain floor (D5), and the network port (D1).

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

It does: a separate change, #35 (merged as `4d8db7b` before this ADR's slice 1), removed the Xcode 16.4 package leg,
`UnsafeMarker`'s pre-6.2 stand-in and `build:strict`'s pre-6.2 skip, and recorded the floor and why the manifests
declare tools version 6.2 rather than 6.4 (CodeQL's default setup builds the package with an Xcode 26.x). This ADR
builds on that floor, one Swift on Linux, the one Xcode 27 ships (D5), and leaves the floor's own text to #35
(`CLAUDE.md`, ADR 0001's amendment "Swift 6.4 is the floor" and ADR 0006's "the toolchain floor moved"). As #35 puts it,
6.2 excludes every compiler older than SE-0458 (6.0 and 6.1), and Swift 6.2 and 6.3 (Xcode 26) can still build the
package but are neither supported nor tested. One consequence this ADR carries: CodeQL's default setup builds with one
of them, which is no reason for a compiler conditional (D8.1) but is a reason a slice checks `Analyze (swift)` on its
pull request.

And on the network. This ADR's previous draft kept one platform conditional in the common services, an import shim
(`#if canImport(FoundationNetworking)` around `import FoundationNetworking`, because corelibs keeps `URLSession` in a
module of its own and Apple's Foundation has none), and asked whether to replace it with a thin transport port so
that the common services carry no platform conditional at all. **The owner chose "yes" to the transport port
(2026-12-10).** D1 states the port. Its cost, stated there and under Residual risks: Linux exercises a different
transport from the one that ships, and the shared transport contract, run on macOS against the shipped transport and
on Linux against the test one, is what catches a divergence, as it is for SQLite and the emulated Keychain.

**Two readings of the owner's words, which the owner can overrule.** (1) *`WatchwordLinuxServices` is test-only as a
whole.* The owner named it beside `WatchwordMacOSServices` and said of the secret store "this is only used for
testing anyway". This ADR reads that as: the Linux module holds only test stand-ins (the emulated Keychain, the
`FileAttributePolicy` no-op, and a test transport over corelibs' `URLSession`), while the *real* implementations that
run on Linux (SQLite, files) live in `WatchwordCommonServices`, shared with Apple platforms (D1). The other reading, a
Linux module of production implementations, would duplicate the common services for no Linux product. (2) *"get
sqlite via mise" applies to Linux only.* Apple builds keep the SDK's SQLite, which is what ships; mise's SQLite is a
Linux test library (D3). The other reading, mise's SQLite on macOS too, would test a library that never ships and add
a native dependency to the Apple builds.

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
(`Sources/SecureMemory/SecureBytes.swift:66-68`, `:250-254`), so no CI job compiles them under `-strict-memory-safety`.
The floor was misstated at `047bc4c` (`Package.swift:1` says tools 6.0, but swift-crypto 4.5.2's manifest declares tools
6.1, and Xcode 16.4 ships Swift 6.1.2); the owner has since dropped Xcode 16 and Swift 6.0/6.1 (above), and since #35
the floor is Xcode 27's Swift, with both manifests at tools 6.2.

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
  at `AutoSyncDriver.swift:37` once slice 4a has moved that file in (`AutoSyncOutcome.init(_: SyncReport)` files its
  one report under a fresh `UUID()` in a throwaway `AccountSyncReport`, a key nothing reads: the outcome reads only the
  values, `:16-18`; nothing calls that overload), and as a default argument in the model (`Item.swift:60`,
  `Field.swift:42`,
  `PasskeyCredential.swift:154`). Sleeping is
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
   `StagingFolder`'s pure naming rules (as `StagingLayout`) and `StagingSweeper` stay in the core over the
   `StagingFiles` port; its file calls, Z129's check and the sweep's walk go to the common services.
2. **`WatchwordCommonServices`** (new; slice 4a): the real implementations that build and run on every platform.
   `SQLiteRecordStore`, `SQLiteSyncStateStore` and `SQLiteSharingStore` (moved out of `WatchwordStore`,
   `WatchwordSync` and `WatchwordKit`), `FileSyncTransport`, `FileDeviceLocalStore`, `FileSyncStoreMarker` and the
   staging folder's files. **It carries no platform conditional either** (D8.1), with no exception: the network,
   which would have needed one, goes through a core port instead (*The network*, below).
   - *File attributes: `FileAttributePolicy`.* The platform's file attributes (the data-protection class, exclusion
     from backup) come from a thin port that the services are constructed with. **It is declared here, in
     `WatchwordCommonServices`, not in the core**: every user of it is a common service (the SQLite stores,
     `FileDeviceLocalStore`, `FileSyncStoreMarker`, the staging files) and the core never calls it, so it is a seam
     between services, as `CloudKitDatabase` is a seam inside one. Its signature uses the Foundation types the file
     calls take (`Data.WritingOptions`, `URLResourceValues`), which is why it cannot be a core port: no Foundation I/O
     type appears in a core API (D8.2). The rule this sets: **a service module may declare a thin port it needs from
     the platform-specific services**, held to a contract like a core port (D2); the platform-specific modules
     implement it.
     - *Asked by purpose.* A service asks by **purpose**, a common-services enum, never for a class, and each
       service's purpose is fixed in its source: `vault` (the SQLite stores), `deviceLocal` (`FileDeviceLocalStore`,
       and `FileSyncStoreMarker`, which is one, `SyncStoreMarker.swift:39-48`, and whose file is excluded from backup
       today; a restored marker would claim a zone this device never saw, which the `storeReset` logic reads), the two
       staging purposes `StagingFiles` passes through for the file it stages, `export` and `emergencyKit`, and
       `stagingFolder`, for the staging folder itself and each staged file's sub-folder. The Apple implementation maps
       them as today's call sites do, so nothing is downgraded: on iOS `vault` and `deviceLocal` are
       `completeUntilFirstUserAuthentication`, `export` is `completeUnlessOpen` (`ExportView.swift:186-187`),
       `emergencyKit` is `complete` (`EmergencyKitView.swift:110-111`); `deviceLocal` and `stagingFolder` are excluded
       from backup on iOS and macOS, as today (`FileDeviceLocalStore.swift:209-211`, `StagingFolder.swift:127-133`),
       and `stagingFolder` carries no class, as today (the folder and the sub-folders are created without attributes,
       `StagingFolder.swift:43`, `:66`); macOS gets no class, as today. *A purpose of its own for the folder, rather
       than announcing it under `export`*: the folder holds both purposes' files, so neither describes it, and
       `export` would give it, and on iOS by default whatever is created in it, a class it does not have today;
       `stagingFolder` keeps today's attributes exactly. The mapping is a pure function of the purpose and the platform
       family, so the Apple implementation's suite tests the iOS table and the macOS table, both on macOS; the factory
       (D2) supplies the family it was compiled for.
     - *Its signature.* Both calls take the item's URL and its purpose, so a recording decorator sees what was
       announced, for what, and where:

       ```swift
       public enum FilePurpose: String, CaseIterable, Sendable {
           case vault, deviceLocal, export, emergencyKit, stagingFolder
       }

       public struct FileCreationOptions {
           public var writing: Data.WritingOptions                  // a file: its protection class, nothing else
           public var directoryAttributes: [FileAttributeKey: Any]  // a directory: its protection class
           public init(writing: Data.WritingOptions, directoryAttributes: [FileAttributeKey: Any])
       }

       public protocol FileAttributePolicy: Sendable {
           /// Announces `url`, about to be created for `purpose`, and returns what to create it with.
           func creationOptions(for url: URL, purpose: FilePurpose) -> FileCreationOptions
           /// Sets on `url`, which exists, what only an existing item carries (exclusion from backup), and its
           /// purpose's protection class where the service did not create it (a directory, an earlier build's file).
           func apply(to url: URL, purpose: FilePurpose) throws
       }
       ```

       A service calls `creationOptions` before it creates a file or directory and creates it with what comes back
       (a file with `writing`, a directory through `createDirectory(at:withIntermediateDirectories:attributes:)`),
       then `apply` once it exists. A service that sets attributes of its own merges them into what comes back
       before creating: `FileDeviceLocalStore` adds `.posixPermissions: 0o700` to `directoryAttributes`
       (`FileDeviceLocalStore.swift:193`, set again after creation at `:187`), a key the policy never returns, so
       neither overrides the other. `writing` never holds `.atomic` or `.withoutOverwriting`: those are the caller's
       to choose, not the platform's (the policy's contract checks it), so no policy can turn an exclusive creation
       into an overwrite. **Files SQLite creates itself** (the database, `-wal`, `-shm`, a rollback `-journal`)
       cannot be announced one by one before they exist, nor created with options: each SQLite store announces its
       directory for `vault` before the connection opens (`creationOptions` if it creates the directory, `apply` if it
       exists), so SQLite's files inherit the class, and applies `vault` to whichever of the database files already
       exist, as today (`SQLiteRecordStore.swift:36-44`), for a file an earlier build created. Today the class is set
       only after the connection has opened and migrated (`:34-36`), so the database and its first `-wal` are created
       with whatever class the directory had; from slice 4b they are created in a directory that already has it.
     - *Creation-time.* It supplies the options a file is **created** with (`FileDeviceLocalStore`'s
       `.completeFileProtectionUntilFirstUserAuthentication` at creation, `FileDeviceLocalStore.swift:200-205`, and
       SQLite's `-wal` and `-shm` created inside a directory that already carries the class), and the attributes set on
       what exists (backup exclusion), so no file is ever written unprotected and protected later.
     - `WatchwordAppleServices` implements it (`AppleFileAttributePolicy`); `WatchwordLinuxServices` implements a
       no-op (`NoFileAttributePolicy`). **It has no default anywhere**: every service that takes it takes it as a
       required constructor argument, and only the production composition (D2) passes the Apple implementation.
     - *Two contracts, one per side of the seam.* The **`FileAttributePolicy` contract** (in
       `WatchwordCommonServicesTestSupport`) holds the policy to what a policy owes: its mapping is total (every
       purpose, every case of the enum, gives options, the same each time and for any URL), `writing` holds no option
       but a protection class (never `.atomic` or `.withoutOverwriting`), and what `apply` sets reads back through
       `URLResourceValues` where the platform allows (backup exclusion on Apple platforms; the no-op applies nothing
       and nothing reads back; the protection class, which macOS ignores, is declared `manual` for the Apple policy
       and left to an iOS manual case that slice 4b adds with the declaration, D2). **"Asks before creating"** is the
       consuming services' obligation, so it lives in each consuming port's contract (`RecordStore`,
       `SyncStateStore`, `SharingStateStore`, `VerifiedContactStore`, `DeviceLocalStore`, `SyncStoreMarker`,
       `StagingFiles`): every file and directory the implementation creates (its folders, the database, each staged
       file) was announced to its policy, by either call, for its purpose before it existed; a file SQLite creates is
       accepted under its directory's announcement for the same purpose, by name only (the database's own name, and
       that name with `-wal`, `-shm` or `-journal` appended). It is checked through a `FileCreationAudit` the run's
       factory supplies. For the common services that audit is `RecordingFileAttributePolicy`, a recording decorator
       in `WatchwordCommonServicesTestSupport` over the policy the service was built with, which records each call's
       URL, its purpose and whether anything was already at the URL, compared with a listing of the service's
       directory afterwards; an implementation that creates no file (the core's in-memory ones) supplies an empty
       audit, so the obligation runs for every implementation. The contracts live in `WatchwordTestSupport`, which
       cannot name `FileAttributePolicy`, so `FileCreationAudit` is a test-support protocol that names only paths and
       purposes' raw names. **Until those contracts exist (slice 5), slice 4b checks the same property in each
       consuming service's own suite**, in the slice that removes the stores' `#if os(iOS)` blocks and moves their
       class behind the policy, so the protection of the vault's files is checked at every commit in between: an "asks
       before creating" test over `RecordingFileAttributePolicy` in "SQLite record store"
       (`Tests/WatchwordStoreTests/SQLiteRecordStoreTests.swift:8`), "SQLite sync state store"
       (`Tests/WatchwordSyncTests/SyncStateStoreTests.swift:574`), "Device-local file store"
       (`Tests/WatchwordPlatformTests/FileDeviceLocalStoreTests.swift:8`) and "Sync store marker"
       (`Tests/WatchwordPlatformTests/SyncStoreMarkerTests.swift:7`), each where slice 4a moved it, and in a new "SQLite
       sharing store" suite, since `SQLiteSharingStore` (`Sources/WatchwordKit/SQLiteSharingStore.swift:16`, both the
       `SharingStateStore` and the `VerifiedContactStore`) has no suite of its own today. Slice 5's contracts subsume
       the five tests, which go when the contract runs replace them.
   - *Staging: `StagingFiles`.* The core's staging port, declared in `WatchwordPresentation` and implemented in the
     common services as `FileStagingFiles`, over `FileAttributePolicy`. Its whole operation set is today's
     `StagingFolder` API (`StagingFolder.swift:40`, `:76`, `:86`) with the bytes in place of the write closure:

     ```swift
     public protocol StagingFiles: Sendable {
         /// Writes `contents` into a sub-folder of its own as `named` and returns the file. Borrows `contents`.
         func stage(_ contents: SecureBytes, purpose: StagingPurpose, named: String) throws -> URL
         /// Removes one staged file with its sub-folder; a URL not staged here is left alone.
         func remove(_ file: URL)
         /// Removes everything staged, and the folders an earlier build staged in.
         func sweep()
     }
     ```

     `FileStagingFiles` is today's `StagingFolder` with its file calls (`StagingFolder.swift:14-135`): the folder
     `Watchword Staging` under the directory it is built with; a sub-folder per staged file, named from a source it
     is built with (the factory passes the system's `UUID()`, which `:42` draws today; a contract run passes a
     scripted one, so it knows the staged path in advance); `remove` touching only a file staged there (`:76-82`);
     `sweep` taking the folder and only those earlier builds' `Export-<UUID>` folders that hold one regular file
     (`:86-106`); Z129's `prepareFolder` (`:56-68`); and `stagedFiles()` for tests (`:109-117`; no production caller,
     so not on the port). Its pure rules (the folder's name, `safeName`, the `Export-<UUID>` name test) stay in the
     core as `StagingLayout`, which `FileStagingFiles` uses and the core's suites test on every platform; every check
     of what is on disk is the implementation's, and in the contract. `StagingSweeper` stays in the core,
     `@MainActor` and lock-sensitive, over `any StagingFiles` (`init(staging:locks:)`, no default), calling `sweep()`
     once at launch, at every lock and unlock and at termination, as today (`:137-168`); `ExportModel` and
     `EmergencyKitModel` take `any StagingFiles` and call `stage` and `remove` where they call `StagingFolder` today.
     The purpose is `export` or `emergencyKit`, never an option, so `ExportModel.stage(options:)` and
     `EmergencyKitModel.stagePDF(options:render:)` lose their `Data.WritingOptions`.

     **Exclusive creation and the folder's own path become the port's obligations** (slice 4b). Today they are the
     callers' options: `ExportModel.stage(options:)` writes with `options.union(.withoutOverwriting)`
     (`ExportModel.swift:195-205`), `EmergencyKitModel.stagePDF` with
     `options.subtracting(.atomic).union(.withoutOverwriting)` (`EmergencyKitModel.swift:123-124`), and only
     "Screen models: Emergency Kit and revealed secrets" (`EmergencyKitScreenTests.swift:77-79`) and "Emergency Kit
     PDF"'s `written()` (`EmergencyKitDocumentTests.swift:38-40`) check them. With the options gone nothing else would
     require them, and review r6 probed what that costs (corelibs, Linux Swift 6.4.1): `NSData.write(to:options:)`
     without `.withoutOverwriting` follows a symbolic link at the target name and overwrites what it points to; with
     it the write is refused (`EEXIST`). So `FileStagingFiles` creates every staged file through one function,
     `package func writeExclusively(_ contents: SecureBytes, to url: URL, purpose: StagingPurpose) throws`, which
     `stage` calls once the sub-folder exists: it announces `url` to the policy and writes with the policy's `writing`
     plus `.withoutOverwriting`, never `.atomic` (whose temporary file is renamed over the name, replacing a link where
     an exclusive creation refuses it). It is the production write path made visible to the package so that a test can
     reach it, not a seam that changes behaviour, and it is listed all the same in `assert-unsafe-confined.sh`'s
     `test_hooks` (the name) and `hook_lines` (its definition and its one call, in `stage`) from slice 4b, as CLAUDE.md
     asks of a `package` member tests call (Z168, Z172), so no other line in `Sources/` or `Apps/` can call it. Its
     call in `stage` is **required**, not merely allowed: the tests call `writeExclusively` directly, so nothing else
     would fail if `stage` wrote some other way (a plain `Data.write` inlined by a refactor). Today a listed line is a
     ceiling only (`assert-unsafe-confined.sh:105-113` counts each line against `allowed` and nothing else, so deleting
     the listed call passes); slice 4b gives these call entries a floor too, each to appear exactly as many times as it
     is listed, with a `test:scripts` case in which deleting the call fails. A test cannot reach the write through
     `stage`: the sub-folder is created with `withIntermediateDirectories: false`
     (`StagingFolder.swift:43`), so planting at the staged name means creating the sub-folder first, and `stage` then
     throws at the `mkdir` (review r7 probed it, corelibs, Linux Swift 6.4.1: Cocoa error 516, `EEXIST`) before any
     write, whatever the write's options. The contract reaches the write through its factory, which returns the
     implementation and its write function (`WatchwordTestSupport` imports no service module, D1). Each run builds
     its own: "Adversarial: staging files" in `Tests/WatchwordAdversarialTests`, which the hook tripwire does not scan,
     and the common services' test target, which runs the remaining obligations; never one factory shared through
     `WatchwordCommonServicesTestSupport`, a `Sources/` target where the tripwire refuses the call (only
     `Sources/WatchwordTestSupport` is exempt, `assert-unsafe-confined.sh:107`). It holds every implementation to:
     - `refusesExistingFile`: with a regular file already at a URL in a directory the test made, the write function
       throws and the file is unchanged;
     - `refusesLinkAtName`: with a symbolic link there, the write function throws, the link is still a link and its
       target is unchanged, so nothing is written through it (the two together are exclusive creation, observed at
       the write itself rather than read from the options);
     - `createsFolderExclusively`: with a directory, or a symbolic link to a directory elsewhere, already at the
       sub-folder's path (which the scripted name source tells the test), `stage` throws, nothing is written into
       either, and the link is left as it was: the sub-folder is created with `withIntermediateDirectories: false`
       and never followed (today `:43`). Relaxing that to `true` is forbidden: review r7's probe showed that creating
       intermediate directories (`mkdir -p`) succeeds over a symbolic link to a directory, so the plaintext would land
       in a directory the adversary chose, and over an existing directory, which the adversary may be able to read;
     - `leavesNothingOnFailure`: when the write throws, nothing is left under the folder that was not there before
       (no file, and not the sub-folder `stage` made; today `:46-51`). The test makes the write fail portably, as
       root too, with a name of 256 bytes, one past `NAME_MAX` on Linux and on APFS: the sub-folder's creation never
       sees it and the file's creation refuses it (`ENAMETOOLONG`), and the naming rule does not shorten a name
       (`safeName`, `:120-123`; a `StagingLayout` that ever does makes the test use its limit plus one);
     - `replacesNonDirectoryFolder` (Z129): with a file, or a symbolic link to a directory elsewhere, at the folder's
       path, `stage` removes it, makes a real directory and writes nothing through the link (today `prepareFolder`,
       checked by "Screen models: staged files", `StagingTests.swift:101`);
     - and it writes exactly the bytes, keeps no reference to them, removes only its own (`remove`, and `sweep`'s
       earlier folders), and asks before creating (above).

     The first five are adversarial obligations: **"Adversarial: staging files"** (no prefix, every platform; listed
     in `adversarial-suites.txt` from slice 4b; its `FileStagingFiles` factory its own, above) runs them against
     every `StagingFiles` implementation that
     `contract-runs.txt` lists at its location, each test's doc comment naming the adversary who can write the
     temporary directory (A8 of `docs/02-architecture.md` §2, or another program in an unsandboxed build's per-user
     temporary directory, as `StagingTests.swift:95-100` states). An exclusive-creation test stays where `written()`
     was: "Emergency Kit PDF" writes the renderer's `SecureBytes` with `FileStagingFiles.writeExclusively` over
     `AppleFileAttributePolicy` (purpose `emergencyKit`) to a URL in a directory the test made, checks the page, then
     writes again to the same URL and checks that it throws and the page is unchanged (staging twice under one
     scripted name would throw at the sub-folder, before the write); the screen-model test that read the options
     (`EmergencyKitScreenTests.swift:77-79`) checks instead that the model stages with purpose `emergencyKit`.

     **The contents are borrowed**: the implementation reads them once, writes them through
     `SecureBytes.withMutableDataCopy` (`SecureBytes.swift:174-183`, whose copy is zeroed in the object itself on
     return, the Z126 property, `AdversarialSecureCopyTests.swift:14`) with `NSData.write(to:options:)`, so no
     bridged `Data` copy is made, and never keeps a reference. **The caller owns the buffer and zeroises it when it no
     longer needs it**, not after every call: `EmergencyKitModel` in a `defer` around its `stage` call; the export at
     `discardFile()` (`ExportModel.swift:223-228`), as today, because it keeps `contents` until then and stages the
     same buffer again after a cancelled save (`finishSaving(saved:)` discards only once saved, `:209-212`), and a
     zeroised `SecureBytes` traps when read, on purpose. The export already holds its plaintext in `SecureBytes`
     (`ExportModel.swift:85`), so its `Data(contents)` copy (`:200-202`) goes. **The Emergency Kit keeps its wipe**
     (Z84, Z134). Today the only wiping path is `EmergencyKitDocument.write(_:to:options:)`
     (`EmergencyKitDocument.swift:36-40`, which resets its `NSMutableData` on exit) over a buffer reserved up front so
     it never reallocates (`renderCapacity`, `:42-45`); `pdf(for:)` (`:31-33`) returns an unwiped bridged `Data` and
     is documented as for tests and previews. Slice 4b replaces both with `pdf(for:) -> SecureBytes`: it renders into
     the same reserved `NSMutableData` and hands it to a new `SecureBytes(wiping: NSMutableData)` in `SecureMemory`,
     which copies the bytes out inside `SecureMemory` (no bridge to `Data`) and resets the object itself, so a
     reference anything else kept sees zeros, as `withMutableDataCopy` does in the other direction.
     `EmergencyKitModel` stages that buffer and zeroises it in the `defer`. What stays beyond reach is what it is
     today: Core Graphics' and Core Text's own copies while drawing. *Rejected*: a scoped `withPDF(for:) { … }`
     handing the `NSMutableData` to the body, which keeps the renderer's wipe but makes `StagingFiles` take an
     `NSMutableData` (or a bridged `Data`, whose copy behaviour is the question) while the export hands it
     `SecureBytes`; one borrowed type for both purposes is simpler to hold to a contract. The wipe is an adversarial
     obligation from slice 4b: "Adversarial: Emergency Kit staging" (core, every platform) checks that
     `SecureBytes(wiping:)` zeroes an `NSMutableData` a second reference holds (the retained object keeps the length
     it had, non-zero, and every byte of it is zero, compared with a zero array of that length as
     `AdversarialSecureCopyTests.swift:23-24` does), that `EmergencyKitModel` zeroises the
     PDF after `StagingFiles` returns and after it throws, and that the common `StagingFiles` writes exactly the bytes
     and keeps no reference; its Apple half, "Adversarial: Emergency Kit staging, renderer" (`darwin:`, whole-file
     guarded), checks that the renderer's own buffer is zero once `pdf(for:)` returns, through a `package` overload,
     `pdf(for:observingBuffer:)`, whose closure parameter is handed the renderer's `NSMutableData` before it is wiped;
     the test's observer records the buffer's length then and keeps a reference, and after the call checks that the
     retained object still has that same, non-zero length and that every byte is zero (an object emptied to length
     zero, its old bytes freed unwiped, would pass an "every byte is zero" check with no bytes to check). `pdf(for:)`
     calls the overload with a closure that does nothing. It is a parameter, never stored state: a stored hook would
     need `nonisolated(unsafe)` or `@unchecked`, which `assert-unsafe-confined.sh:70` refuses outside `SecureMemory`.
     Slice 4b lists it in `test_hooks` and its definition and its one call in `hook_lines`, the call in `pdf(for:)`
     **required** as `stage`'s call of `writeExclusively` is (above): the test calls the overload directly, so only
     that floor pins that `pdf(for:)` renders through it and wipes. Today no test checks the wipe at all:
     "Emergency Kit PDF"'s `written()`
     (`Tests/WatchwordPlatformTests/EmergencyKitDocumentTests.swift:26-41`) checks the write path and
     `withoutOverwriting`, and keeps its exclusive-creation check over `writeExclusively` (above).

3. **`WatchwordAppleServices`**, today's `WatchwordPlatform` renamed (slice 4a, with its test target): Apple only.
   `SystemKeychainStore`, `LocalAuthenticationGate`, `CoordinatedFileSyncTransport`, `CloudKitTransport` with
   `SystemCloudKitDatabase`, `URLSessionTransport` (the shipped `HTTPTransport`, below), `AppleFileAttributePolicy`,
   and the production composition (D2). Each service implements a port (the core's, or one the common services
   declare) that also has a portable implementation (in the common services, the core's in-memory set or
   `WatchwordLinuxServices`), so the code above it is testable on Linux.
   Two members implement no port and have no Linux counterpart: the Emergency Kit PDF renderer
   (`EmergencyKitDocument.swift`, which hands over `SecureBytes` for `StagingFiles` to write, above) and
   `AppContainer` (the App Group path), Apple-only helpers the app calls directly.
   Neither decides anything the core should (the kit's contents are the core's `EmergencyKit`); a port for the PDF
   is not worth its cost while nothing else renders one.
4. **`WatchwordLinuxServices`** (new; slice 4b, created with its first members, `NoFileAttributePolicy` and
   `CorelibsURLSessionTransport`; `EmulatedKeychain` in slice 5): the implementations a Linux build uses where neither
   the core's in-memory set nor the common services apply. It holds `EmulatedKeychain` with the biometric enrolment it
   models (D4), the `FileAttributePolicy` no-op and the test transport over corelibs' `URLSession` (below);
   `UnavailableBiometricGate` stays where it is, in the core (`Sources/WatchwordKit/InMemoryPorts.swift:29`). **Test
   builds only**: no product, no `Apps/` target and no shipped module may depend on it (the checks are in the
   dependency rule below). **One file in it compiles on Linux only**: `CorelibsURLSessionTransport`'s, which imports
   `FoundationNetworking` and carries the module's one whole-file guard, `#if os(Linux)` (D8.1). Everything else in it
   carries no platform conditional, so it compiles and its contracts run on macOS too: "Linux" names the build that
   uses it, not where it compiles. So its members are portable emulations, plus that one wrapper of a Linux API,
   which a guarded file of its own keeps from becoming a fork inside shared code; a second one would amend this list.
5. **App** (`Apps/`): the composition root (`AppEnvironment`), SwiftUI, AppKit and UIKit, and the app-only services
   (clipboard, sleep notifications, window protection, the camera scanner), holding no decision (D8.4). Tested by the
   app suites on macOS and the iOS simulator.

**The network: a thin `HTTPTransport` port, the client's logic in the core (owner decision, above).** Today
`URLSessionHTTPClient` (`Sources/WatchwordPlatform/URLSessionHTTPClient.swift:45`, Apple-only behind
`#if canImport(Darwin)` at `:1`) is both the policy and the I/O: it clamps its limits (`Limits`, `:46-73`), bounds the
exchange with an overall deadline (`send`, `:131-147`, over the injected `Deadline`, `:77-81`), builds the request
(`urlRequest(for:timeout:)`, `:150-169`), refuses redirects (`RedirectRefusal`, `:201-208`), checks that the answer
came from the URL asked and counts the body as it arrives (`exchange`, `:171-189`), and hardens its configuration
(`configuration(limits:protocolClasses:)`, `:111-129`). corelibs keeps `URLSession` in `FoundationNetworking` and
lacks parts of it (no `bytes(for:delegate:)`, no `tlsMinimumSupportedProtocolVersion`, a read-only
`waitsForConnectivity`, probed on Linux Swift 6.4.1), so a client shared by both platforms would need the import
shim the owner declined. Slice 4b splits it in three:

- *`HTTPTransport`*, a core port declared in `WatchwordHygiene` beside `HTTPClient` (`HTTPClient.swift:198`):
  `func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse`. Its types are the core's own plain values
  and name nothing from `FoundationNetworking`: `HTTPTransportRequest` holds the method, the `HTTPSURL`, the header
  fields in order, the body (empty for every request today), the idle timeout, and the most body bytes to read; the
  answer is the existing `HTTPResponse` (status, headers, body; `HTTPClient.swift:165`). **A redirect is returned as a
  response, never followed**: the 3xx status with its headers and body comes back like any other, as `HTTPClient`'s
  documentation already promises (`:190-191`), and the client decides what it means. The size bound is the
  transport's to keep, because only it sees the bytes arrive: it stops reading one byte past the limit and throws, so
  a hostile server cannot make it buffer the body first. Its other obligations, in its contract: send exactly the
  method, URL, headers and body given and nothing it can avoid, keep no cookie, cache or credential between requests,
  answer only from the URL asked, and stop and throw promptly when its task is cancelled. What a platform's loading
  system adds below the transport regardless is a **documented constant of the transport**, not a declaration: a
  static list with its doc comment (`URLSessionTransport.platformAddedHeaders`, `Accept` and `Accept-Encoding`, as
  `URLSessionHTTPClient.swift:33-34` documents today; empty for the Linux transport), which the obligation allows.
  The stub sees the request above that layer, so the obligation is met, not declared `unmet` (D2: an `unmet`
  declaration that passes fails the run). **Its errors are `HTTPTransportError`**, declared beside the port:
  `responseTooLarge` (the body passed the request's limit; reading stopped there), `unexpectedResponse` (the answer
  was not HTTP over `https` from the URL asked: another host, another path, a redirect the loading system followed)
  and `invalidRequest` (a URL the transport cannot form, which `HTTPSURL` rules out; checked anyway, as `:150-153`
  does today). Anything else the loading system throws (its idle timeout, a lost connection, `CancellationError`)
  passes through unchanged. That is the whole port: send these bytes, return the status, headers and body.
- *`TransportHTTPClient`*, the one production `HTTPClient`, in `WatchwordHygiene` over any `HTTPTransport`. It holds
  everything that decides: the limits and their clamping, the overall deadline (still injected), the request it hands
  over (exactly the caller's headers, `User-Agent: Watchword` if none, `Accept-Language: *` if none, nothing else), a
  second check that the body is within the limit, and the errors (`URLSessionHTTPClientError`, `:8-17`, renamed
  `TransportHTTPClientError`, same four cases). It maps the port's errors case for case (`responseTooLarge`,
  `unexpectedResponse`, `invalidRequest`), its own second size check to `responseTooLarge` and its deadline to
  `timedOut`, and lets every other error through unchanged, since the hygiene clients treat every thrown error alike,
  as "try again later" (`URLSessionHTTPClient.swift:6-7`). It
  performs no I/O, so it is core, and it goes in `WatchwordHygiene` because that module declares `HTTPClient` and its
  two clients send through it (`PwnedPasswordsClient.swift:69`, `BreachedAccounts.swift:139`; `WatchwordKit` only passes
  one along, `VaultSession+Hygiene.swift:13`): the port, its client and the code that drives them stay together, and the
  client's logic gets the Linux runs every core suite gets. A module of its own would hold one type.
- *The transports*, the only code that touches `URLSession`. **`URLSessionTransport`**, in `WatchwordAppleServices`, is
  what ships: today's exchange (`bytes(for:delegate:)`, the counting loop, `RedirectRefusal`, the check of the
  answering URL) with today's hardening folded into its own configuration (ephemeral; no cookies, cache or credential
  storage; its timeouts; TLS 1.2 at least; `waitsForConnectivity = false`; `httpShouldUsePipelining = false`; at most
  two connections per host), `protocolClasses` set to exactly its own list (the stub's class in tests, otherwise what
  a fresh `.ephemeral` configuration carries), and `httpAdditionalHeaders` and `connectionProxyDictionary` cleared,
  so nothing else goes into a request (a proxy the system configures still applies, as today, `:37-38`). **Its
  timeouts come from the client's `Limits`**, which it is constructed with (`URLSessionTransport(limits:)`, the
  core's `TransportHTTPClient.Limits`, clamped by their initialiser as today, `:46-73`): `timeoutIntervalForRequest`
  is `idleTimeout` and `timeoutIntervalForResource` is `totalTimeout`, as today (`:119-120`), and each request's
  idle timeout also goes into its `URLRequest` (`:132`, `:155`). The factory (D2) builds one `Limits` and passes the
  same value to the transport and to `TransportHTTPClient`, so the session's resource timeout and the client's
  deadline cannot disagree. Its configuration test asserts each setting, `timeoutIntervalForResource == totalTimeout`
  among them, and it has no option that turns any of them off: the only Apple transport is the hardened one.
  **`CorelibsURLSessionTransport`**, in `WatchwordLinuxServices`, is a test transport for Linux runs: a data task
  whose delegate counts the body in `urlSession(_:dataTask:didReceive:)` (which ran under a URL-loading stub on
  Linux, probed) and refuses redirects in the completion-handler form, its per-request state in
  `LockedValue` (below), its timeouts from the same `Limits` its test's factory passes, and none of the Apple-only
  hardening, which corelibs cannot express (and `httpShouldUsePipelining`, which corelibs deprecates, is not set:
  `build:strict` builds with `-warnings-as-errors`, `mise-tasks/build/strict:13`). It imports `FoundationNetworking`
  unconditionally, under its file's whole-file `#if os(Linux)`.

*Corelibs and redirects, probed* (Linux Swift 6.4.1). A URL-loading class that reports a redirect (`wasRedirectedTo`)
traps the process in corelibs ("The URLSession swift-corelibs-foundation implementation doesn't currently handle
redirects directly", `FoundationNetworking/URLSessionTask.swift:1403`) **before** the session's delegate is asked: a
delegate whose `willPerformHTTPRedirection` refuses every redirect was never called. So no transport code can refuse
first, and the contract splits the obligation: `returnsRedirectStatusAsResponse` (a 3xx delivered as a response
comes back as one: met by every transport, corelibs' included, probed) and `refusesReportedRedirect` (a redirect the
loading system reports is not followed: met by `URLSessionTransport`, declared `unmet` for
`CorelibsURLSessionTransport` and run there as an exit test that matches that message on the child's standard error,
`#expect(processExitsWith: .failure, observing: [\.standardErrorContent])`, probed). A real server's redirect on Linux
would go through corelibs' own HTTP protocol, which does consult the delegate, but no test reaches a real server and
the Linux transport never ships. And `data(for:)` through a stub returned 1,000 of the 4,000 body bytes it was sent,
a reason neither transport uses it.

*`LockedValue`.* `URLSessionDelegate` is `Sendable` on both Foundations, so the Linux transport's per-request state
(the byte count, the body, the continuation) cannot be a plain `var` in Swift 6; `@unchecked Sendable` is refused
outside `SecureMemory` (`assert-unsafe-confined.sh:70`), `OSAllocatedUnfairLock` is Apple-only, and `Mutex` needs
macOS 15 and iOS 18. The two test fakes that move under `Sources/` need the same (D7). So that state goes in
**`LockedValue<T>`**, a new primitive in `SecureMemory` (D8.2): a final class over `NSLock`, as `NonceLedger` already
is (`NonceLedger.swift:26`), with one API (`withLock`), `@unchecked Sendable` where that is allowed, no conditional,
and conformance tests of its own in `SecureMemoryTests`. Its signature is what makes the `@unchecked` sound, so it is
fixed: `final class LockedValue<T: Sendable>: @unchecked Sendable`, with `init(_ value: T)` and
`func withLock<R: Sendable>(_ body: (inout T) throws -> R) rethrows -> R`. The guarded value and every result are
`Sendable`, so nothing reaches the state except inside the lock; `R: Sendable` rather than `Mutex`'s `sending` result,
because the plain constraint is checked the same way by every compiler that builds the package and nothing guarded
needs to hand out a non-`Sendable` value. *Rejected*: raising the deployment targets to macOS 15 and iOS 18 so `Mutex`
serves, an owner decision this ADR has not been given; `if #available` around `Mutex`, a platform fork (D8.1).

*Evidence that the split weakens nothing*: the existing macOS suites, "URLSession HTTP client"
(`Tests/WatchwordPlatformTests/URLSessionHTTPClientTests.swift:35`) and "Adversarial: Apple adapters: HTTP client"
(the 16 MiB body, the stalls, both redirect targets), pass with no assertion changed against the old client and
against `TransportHTTPClient` over `URLSessionTransport`: the pull request runs them on macOS before the split and
after it, and records both runs. Only then are they divided between the client's suites and the transports' (D8.1).

*Rejected.* **The import shim** in the common services (this ADR's previous draft): one conditional in shared code,
which the owner declined. **The client left Apple-only**: no conditional anywhere, but its logic tested on one
platform and nothing HTTP run on Linux. **No Linux transport**, the client's logic tested over the scripted transport
alone: cheaper, but the contract would meet one `URLSession` and the Linux job none, while the owner asked for Linux
implementations of the injected dependencies, tested on Linux. **The client's logic in the common services**: it
performs no effect, and D8.4 puts decisions in the core.

Under all of them, the **primitives** (D8.2): `SecureMemory`'s portable API, swift-crypto, the system's sources of
randomness, time, identifiers and waiting, and Foundation's values. `SecureMemory`'s system
bindings (`SQLiteConnection`, `KeychainBridge`, `LocalAuthenticationBridge`, `CoreGraphicsBridge`) are not
primitives: they are for the service modules only.

**The dependency rule.** core ← `WatchwordCommonServices` ← (`WatchwordAppleServices` | `WatchwordLinuxServices`).

- A core module depends only on core modules, `SecureMemory` and swift-crypto, names none of `SecureMemory`'s system
  bindings, and carries no platform conditional (D8.1).
- `WatchwordCommonServices` depends on the core and `SecureMemory` (its SQLite binding), never on a sibling.
- `WatchwordAppleServices` and `WatchwordLinuxServices` may depend on the core, `SecureMemory` and the common services,
  never on each other. `WatchwordHygiene` declares `HTTPTransport` and holds `TransportHTTPClient`; each transport
  depends on it as any service depends on the core port it implements.
- Only `Apps/` composes `WatchwordAppleServices`, and only through the production composition it exports (D2);
  only test targets (and `WatchwordTestSupport`, itself test-only) compose `WatchwordLinuxServices`;
  `WatchwordTestSupport` names no other service module, so the service test targets pass the contracts their
  factories (D2). SwiftPM makes `WatchwordCommonServices` importable from `WatchwordTestSupport` through its
  dependency on `WatchwordLinuxServices`, so the manifest check cannot hold this: `assert-portable-core.sh` (slice
  4d) refuses an `import` of any service module but `WatchwordLinuxServices` under `Sources/WatchwordTestSupport`.
- **Test-only targets stay test-only, in the manifest and in the Xcode project.** Today
  `assert-no-dependencies.sh:260-261` refuses a non-test target depending on `WatchwordTestSupport`, and nothing
  checks the main package's products (the products check at `:297-299` is the `Fuzz` package's); `yaml-audit.py`
  admits any `Watchword*` product (`PRODUCT`, `:395`) and refuses `WatchwordTestSupport` by name for every Xcode
  target (`:498`). Slice 4a adds: no product of the main package contains `WatchwordTestSupport`,
  `WatchwordLinuxServices`, `WatchwordCommonServicesTestSupport` or `WatchwordAppleServicesTestSupport`; no regular
  target outside the four depends on any of them; and among the four only these edges exist, each named in the check:
  - `WatchwordTestSupport` → `WatchwordLinuxServices`;
  - `WatchwordLinuxServices` → the core, `SecureMemory` and `WatchwordCommonServices` (a regular target like any
    service, test-only by the product and Xcode checks);
  - `WatchwordCommonServicesTestSupport` → `WatchwordTestSupport` (for `ContractDeclaration`, the contract shape and
    `FileCreationAudit`), `WatchwordCommonServices`, the core and `SecureMemory`;
  - `WatchwordAppleServicesTestSupport` → `WatchwordCommonServicesTestSupport`, `WatchwordTestSupport`,
    `WatchwordAppleServices`, the core and `SecureMemory`.

  Test targets may depend on anything test-only. `yaml-audit.py`'s refusal names all four. Each with `test:scripts`
  cases, among them a refusal of an edge not listed. (`WatchwordCommonServicesTestSupport` and
  `WatchwordLinuxServices` arrive in slice 4b, with the first things they hold; the checks name them from 4a.)
- The two test-support targets beside `WatchwordTestSupport`: **`WatchwordCommonServicesTestSupport`** (slice 4b;
  regular, non-product, portable) holds what tests of the common services share and `WatchwordTestSupport` cannot name:
  the `FileAttributePolicy` contract and `RecordingFileAttributePolicy` (D1); **`WatchwordAppleServicesTestSupport`**
  (slice 4a, D7) holds the Apple fakes. The URL-loading stub, `StubURLProtocol`, names no service, so it lives in
  `WatchwordTestSupport` beside the `HTTPTransport` contract it serves (D7).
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
  `FileAttributePolicy`, in the common services), whose production implementation performs an effect through an
  operating-system or platform service (storage, the Keychain, biometrics, the network, a cloud, the file system, a
  system registry), now or as planned. Contracts now: in slice 4b, for the ports it adds, `HTTPTransport`,
  `FileAttributePolicy` and `StagingFiles`; in slice 5, `RecordStore`, `SyncStateStore`,
  `SharingStateStore`, `VerifiedContactStore`, `DeviceLocalStore`, `SyncStoreMarker`, `KeychainStore`, `BiometricGate`
  and `DeviceKeyStore`; and the existing `SyncTransport` and `BandTransport`. **Contract with its first platform
  implementation**, in the same pull request: `BandStateStore` (its first persistent store);
  `CredentialIdentityPublisher` (its `ASCredentialIdentityStore` service); `KeyBundleDirectory`, `SharingBoard` and
  `ShareAccessControl` (their CloudKit services). An Apple implementation of a core port lives in
  `WatchwordAppleServices`, never in `Apps/`, so every gate covers it. **A port and its contract land in the same pull
  request**: `FileAttributePolicy` and `StagingFiles` arrive with theirs in slice 4b.
- **Not platform-facing**, so no contract: ports the core implements itself (`SyncKeyring`, `RecordMerger`,
  `ItemSealer`, `BandKeyring`, `BandRecordMerger`, `WriteJudge`, `CredentialVault`, `SiteDirectory`,
  `LockSensitive`; `PwnedRangeCache`, whose persistent form is a core decorator over `DeviceLocalStore`; and, from
  slice 4b, `HTTPClient`, whose one production implementation, `TransportHTTPClient`, is core logic over
  `HTTPTransport` and is tested by the client's own suites on every platform), the
  `StorageFailure` marker, and the clocks (`WallClock`, `AutoFillClock`), whose system implementations are
  primitives (D8.2). `CloudKitDatabase` is not a core port but a seam inside one Apple service, below the
  `SyncTransport` contract: `CloudKitTransport` runs that contract over `FakeCloudKitDatabase`, named as such in its
  run, and the real database only in the live test of the follow-ups. A double below a service is not an
  implementation standing in for another; it is the service's own test seam.
- An **implementation** is a type in `Sources/` or `Apps/` that conforms to a contracted port: a production service
  (common or Apple), a core in-memory implementation (`InMemoryRecordStore`, `UnavailableBiometricGate`,
  `InMemorySyncStoreMarker`, ...), a Linux stand-in (`WatchwordLinuxServices`), or a test double in `Sources/`. Two
  kinds are treated by rule:
  - *Decorators*, core types that wrap another implementation and add a rule (`DeletionRecordingStore`,
    `AuthenticatedSyncState`, `KeychainDeviceKeyStore`), run the contract over an in-memory inner implementation:
    a decorator must still behave as the port, and the run is cheap. One that cannot (it needs a whole session) is
    listed with that reason instead.
  - *Test doubles* in `WatchwordTestSupport` or a test target (`ArmedRecordStore`, `WithholdingTransport`,
    `SimulatedTransport`, `ResettableSyncTransport`, `HostileBandTransport`, `RecordingShareAccess`,
    `ScriptedHTTPTransport`), and any Debug-only UI-test double in `Apps/` of a contracted port, exist to break or
    script a port; they may run the contract and need not. `Apps/` holds no such double today: `UITestPwnedPasswords`
    (`Apps/Shared/UITestPeer.swift:234`) doubles `HTTPClient`, which is not contracted (above), so it is no conformer
    to list. A double that claims to model a platform is not
    a double: it is a Linux stand-in, and lives in `WatchwordLinuxServices` (as `EmulatedKeychain` does).

**The rules.**

- Each contract lives in `WatchwordTestSupport`, shaped like `SyncTransportContract`: named obligations run against a
  factory, each returning what it found wrong. The contract of a port a service module declares lives in that
  module's test support (`WatchwordCommonServicesTestSupport`), since `WatchwordTestSupport` names no service module
  but `WatchwordLinuxServices`. A contract that needs a server to talk to declares it as data: the `HTTPTransport`
  contract drives a server script (what to answer, how many bytes, when to stall, where to redirect) that each
  factory plays, `ScriptedHTTPTransport` directly and the two `URLSession` transports through `StubURLProtocol`, which
  records what reached it as plain values (D7). **Contracts do not import `Testing`**: no file under `Sources/` does
  today, and a regular target importing it is unverified on the Xcode legs (it built on Linux 6.4.1, probed). The test
  target that runs a contract turns its findings into expectations, wraps `unmet` obligations in `withKnownIssue`,
  and prints the declarations. `WatchwordTestSupport` names no service module but `WatchwordLinuxServices`: the
  service test targets pass the factories.
- **Every implementation runs it**, on every platform it builds on, or is listed with its reason (above).
- **An obligation an implementation cannot meet is declared, never skipped silently.** A declaration is data in the
  contract run: a `ContractDeclaration` value naming the port, the implementation, the obligation and its kind,
  `unmet(reason)` or `manual(case)` (a case in `docs/manual-tests/`). It lands in slice 4b, with the first
  declarations (the Linux transport's reported redirect and the Apple policy's protection class, D1). The run prints
  one line per declaration, in a fixed format:
  `contract-declared: <Port> <Implementation> <obligation> <unmet|manual>: <reason or case>`. The first three fields
  are identifiers (`[A-Za-z_][A-Za-z0-9_]*`, no spaces, dots or angle brackets), so after the `contract-declared: `
  prefix the line splits on single spaces up to the next `: `, and the reason or case is free text after it. **The
  implementation field always names the conforming type under test**, by its declared name (`CloudKitTransport`,
  `DeletionRecordingStore`, `URLSessionTransport`), never what it was built over: the suite that runs it says that
  (`CloudKitTransport` over `FakeCloudKitDatabase`, a decorator over `InMemoryRecordStore`). An obligation is the name
  of its function in the contract.
  `ContractDeclaration`'s initialiser refuses a field that is not an identifier, so a malformed line cannot be
  printed. An
  `unmet` obligation is still run, inside `withKnownIssue` as the suites already do for tracked gaps (Z15, Z16, Z49),
  and **the run fails if it passes**: a stale declaration is caught, not kept. Where the failure is a trap that would
  end the test process (corelibs' reported redirect, D1), the obligation is run as an exit test that also matches
  the trap's message on standard error (`observing: [\.standardErrorContent]`), which works on Linux Swift 6.4.1
  (probed against that very trap), so a fixed toolchain, or a different trap, still fails the run. A `manual` one is
  not run.
- **No environment skipping.** No contract run is gated by `.enabled(if:)` or a runtime probe. Whether an
  implementation is run in a given process is a fact of the build, not a decision at run time: an implementation that
  cannot be instantiated in some runner (`SystemKeychainStore` in an unsigned process) is not "skipped" there; its
  contract run is compiled only into the bundle that can run it (D4), and `04-test-plan.md` §1.1 is the record of
  where each implementation runs. No implementation stands in for another: the record-store contract's in-memory
  `.sqlite` case goes (slice 3 makes the real one build on Linux).
- **Tripwire** (slice 4b, with the first contracts it adds; slice 5 adds the rest's entries):
  `mise-tasks/test/contract-runs.txt`, read by the `test` task as `adversarial-suites.txt` is. Every contract run
  prints one evidence line when it starts, `contract-ran: <Port> <Implementation>` (the same identifier rules as a
  declaration, the implementation the conformer under test), and the file holds one entry per line, each with a
  **location** first:
  - `<location>: run <Port> <Implementation>`: matched by at least one `contract-ran:` line at that location (a
    conformer run over two inner implementations prints two);
  - `<location>: exempt <Port> <Implementation>: <reason>`: a conformer that compiles there but is not run there (a
    test double that does not run it, a decorator that cannot), matched by the absence of a `contract-ran:` line;
  - `<location>: contract-declared: <Port> <Implementation> <obligation> <unmet|manual>: <reason or case>`: matched by
    the identical printed line.

  The locations are `any:` (every `swift test`), `darwin:` (`swift test` on Apple platforms only), `linux:`
  (`swift test` on Linux only), `keychain-host:` (the signed `app:test-keychain` run) and `app:` (an app suite).
  **A conformer's locations follow from where it compiles**: its module's build platforms (the core, the common
  services, `WatchwordLinuxServices` and the portable test-support targets: `any`; `WatchwordAppleServices` and its
  test support, whose files are whole-file guarded: `darwin`), narrowed by a whole-file guard on its own file
  (`CorelibsURLSessionTransport`'s `#if os(Linux)`: `linux`); a conformer in `Apps/` is `app`. It needs one entry,
  `run` or `exempt`, for each of those locations, plus `keychain-host` where its contract run is compiled only into
  the signed host (`SystemKeychainStore`, D4). The unfiltered `test` task checks the `any:` entries, the `darwin:`
  ones on Darwin and the `linux:` ones on Linux; `app:test-keychain` checks the `keychain-host:` ones; an `app:`
  entry is checked by `app:test` when the app runs a contract, and is otherwise `exempt`. Slice 4b creates the file
  complete for every port that has a contract then: the three it adds and the two that exist, so today's
  `SyncTransport` and `BandTransport` conformers (the in-memory, directory, iCloud Drive and CloudKit transports, and
  the doubles in `WatchwordTestSupport`) are listed in 4b, each `run` where it runs today or `exempt` with its reason;
  slice 5 adds the entries of the contracts it adds. Slice 4b's entries for the ports it adds include:

  ```text
  any: run HTTPTransport ScriptedHTTPTransport
  darwin: run HTTPTransport URLSessionTransport
  linux: run HTTPTransport CorelibsURLSessionTransport
  linux: contract-declared: HTTPTransport CorelibsURLSessionTransport refusesReportedRedirect unmet: corelibs traps
  any: run FileAttributePolicy NoFileAttributePolicy
  any: run FileAttributePolicy RecordingFileAttributePolicy
  darwin: run FileAttributePolicy AppleFileAttributePolicy
  darwin: contract-declared: FileAttributePolicy AppleFileAttributePolicy classReadsBack manual: file-protection
  any: run StagingFiles FileStagingFiles
  ```

  A filtered run (`test --filter`, `test:adversarial`, `test:long`, the failed-test re-run) checks nothing,
  as the adversarial-suite check already does under a filter (`mise-tasks/test/_default:60-64`). A conformer is
  *found* by a scan of `Sources/` and `Apps/` for a `class`, `struct`, `actor`, `enum` or `extension` declaration
  whose inheritance clause (joined across lines) names a contracted port; an extension that adds the conformance
  counts. The task fails when a conformer lacks an entry for one of its locations, when a `run` entry has no
  `contract-ran:` line at its location (or an `exempt` one has one), or when the printed declarations differ from the
  list, so a new implementation or a new declaration is a reviewed diff. `test:scripts` cases cover each refusal.
- **Required where it compiles.** A run that one platform compiles out must still be missed loudly on that platform,
  so **every suite in a whole-file-guarded file, in any target**, declares a `@Suite` of its own with its own display
  name, and each name is on a list read by the unfiltered `test` task, with a location:
  - adversarial suites in `adversarial-suites.txt`, whose checker (`adversarial-suites.sh`) learns a `linux:` prefix
    beside `darwin:` in slice 4b, with `test:scripts` cases (today it knows `darwin:` alone);
  - every other such suite in a new `mise-tasks/test/required-suites.txt` (slice 3), full display names with a
    location, read only by the unfiltered `test` task (never `test:adversarial`, which filters to its own target).
    Slice 3 creates it with `linux: SQLite version` (D3) and a `darwin:` entry for each non-adversarial suite in
    today's whole-file-guarded test files ("CloudKit transport", "Coordinated iCloud Drive transport", "Emergency Kit
    PDF", "System Keychain store" and "URLSession HTTP client", all in `WatchwordPlatformTests`), and each later slice
    adds its own: in 4b, `darwin: Apple file attribute policy` (the purpose mapping) and
    `darwin: URLSession transport` (its configuration test), and 4b removes `darwin: URLSession HTTP client` in the
    commit that divides that suite (*The network*): the client's half runs everywhere, unguarded, and the transport's
    is `URLSession transport`, so the macOS `test` never looks for a name no suite carries (as
    `adversarial-suites.txt:31` is renamed, below); in 5, `darwin: Production composition` (the composition
    test and its smoke path);
  - contract runs by their `contract-ran:` lines, above.

  So a guard that compiled a file out where it should run (a `#if canImport(UIKit)` where `canImport(Darwin)` was
  meant) fails the run, rather than leaving a suite green with fewer tests.
- **Where each runs.** On Linux (`swift test`): every contract against the in-memory implementations, the common
  services (real SQLite, the real file system) and the Linux services. On macOS (`swift test`): the same, except the
  Linux transport, plus each Apple service that can run unattended: `CoordinatedFileSyncTransport`,
  `CloudKitTransport` over `FakeCloudKitDatabase`, `LocalAuthenticationGate`'s CI-safe subset,
  `AppleFileAttributePolicy` (the contract, and its purpose mapping for the iOS and the macOS family) and
  `URLSessionTransport`. The CI-safe subset is environment-free, the same on a runner and on a developer's Touch ID
  Mac: two calls agree, neither throws, and an `.enrolled` answer carries a non-empty domain state; no obligation
  expects a particular answer for the machine. The `HTTPTransport` contract runs against a URL-loading stub, never the
  network: `ScriptedHTTPTransport` everywhere; `URLSessionTransport` on macOS from the Apple services' test target,
  every obligation met (what URLSession adds below it is its documented `platformAddedHeaders`, which the header
  obligation allows, not a declaration); `CorelibsURLSessionTransport` on Linux from
  `Tests/WatchwordLinuxServicesTests/HTTPTransportContractLinuxTests.swift`, one whole-file `#if os(Linux)` on the
  allowlist, with `refusesReportedRedirect` declared `unmet` and run as an exit test. The client's logic,
  `TransportHTTPClient`, runs on both from `WatchwordHygieneTests` over `ScriptedHTTPTransport`.
  `SystemKeychainStore` runs the Keychain contract only in the entitled `WatchwordKeychainHost`'s contract bundle
  (`app:test-keychain`, local, signed; D4); CI keeps its unentitled error-mapping test.
- **One production composition** (slice 4b, when `FileAttributePolicy`'s required argument lands, not later).
  `WatchwordAppleServices` exports a single composition factory that every production construction in `Apps/` goes
  through, from both of `AppEnvironment`'s branches and from the views:
  - *Its entry points*, in this shape (slice 4b fixes the names; the parameters, results and the `DEBUG` guard are the
    decision):

    ```swift
    public enum ProductionComposition {
        /// The app and the extensions: every vault service, the Keychain built here.
        public static func services(
            container: URL, keychainService: String, keychainAccessGroup: String?, configuration: VaultConfiguration,
            hygiene: HygieneOptions?
        ) throws -> ProductionServices
        /// The staging files alone, in a folder under `temporaryDirectory`: the sweep before any session, the views'
        /// exports, and the `--uitest` branch.
        public static func stagingFiles(temporaryDirectory: URL) -> any StagingFiles
        #if DEBUG
            /// Package tests only: every vault service over the Keychain given.
            public static func services(
                container: URL, keychain: any KeychainStore, configuration: VaultConfiguration,
                hygiene: HygieneOptions?
            ) throws -> ProductionServices
        #endif
    }
    public struct HygieneOptions: Sendable {  // WatchwordKit, beside HygieneSettings: plain values, no service
        public var userAgent: HygieneUserAgent
        public var policy: HygienePolicy
        public var scanPolicy: ScanPolicy
        public var cacheCapacity: Int
        public var cacheMaximumBytes: Int
        public var limits: TransportHTTPClient.Limits  // the client's, and the transport's timeouts
        public init(
            userAgent: HygieneUserAgent, policy: HygienePolicy = HygienePolicy(), scanPolicy: ScanPolicy = .standard,
            cacheCapacity: Int = InMemoryPwnedRangeCache.defaultCapacity,
            cacheMaximumBytes: Int = InMemoryPwnedRangeCache.defaultMaximumBytes,
            limits: TransportHTTPClient.Limits = TransportHTTPClient.Limits()
        )
    }
    public struct ProductionServices {  // the session, the device-local store, the marker
        public let session: VaultSession
        public let deviceLocalStore: any DeviceLocalStore
        public let syncStoreMarker: any SyncStoreMarker
    }
    ```

    `services(container:keychainService:keychainAccessGroup:configuration:hygiene:)` builds `SystemKeychainStore`
    itself (`AppEnvironment` constructs it today, `:121-127`), `LocalAuthenticationGate`, the SQLite stores,
    `AppleFileAttributePolicy` for the family it was compiled for, the `AppContainer` stores (`FileDeviceLocalStore` at
    `Sources/WatchwordPlatform/AppContainer.swift:33`, `FileSyncStoreMarker` at `:42`), and, when `hygiene` is given,
    `HygieneSettings` from it: `URLSessionTransport` with `TransportHTTPClient` over it, both from the options' one
    `TransportHTTPClient.Limits` (D1, *The network*), and that same `FileDeviceLocalStore` as its local store. It takes
    plain options because the settings carry services: `VaultConfiguration.hygiene` is a `HygieneSettings?`
    (`Sources/WatchwordKit/VaultSession.swift:33`) whose fields and initialiser require an `http: any HTTPClient` and
    a `localStore: any DeviceLocalStore` (`VaultSession+Hygiene.swift:12-15`, `:36-49`), so an app that built them would
    construct services outside the factory. `HygieneOptions`' defaults are `HygieneSettings.init`'s
    (`VaultSession+Hygiene.swift:36-40`), the user agent apart, and the `Limits`' own (`URLSessionHTTPClient.swift:56`
    today); the options keep values as given, and the cache's capacity and byte bound are clamped once, by
    `HygieneSettings.init` (`:47-48`) when the factory builds the settings, so neither the options nor the factory
    clamps them again. The factory throws if the `configuration` it is given already holds
    `hygiene`, and sets it itself; today the production branch passes no hygiene settings, and the app passes `nil`
    until milestone 6 configures hygiene. Sync follows the same rule when production syncs (milestone 3's open work,
    `AppEnvironment.swift:17-18`): `SyncSettings` carries its state store and transport (`VaultSession.swift:53-56`),
    so it is never passed in; the factory gains a `sync: SyncOptions?` parameter of plain values (which transport, its
    container or folder, the `SyncConfiguration`) and builds `SyncSettings` over `SQLiteSyncStateStore` beside the
    record store and the transport named, both entry points growing alike.
    `stagingFiles(temporaryDirectory:)` returns only the staging files, over `AppleFileAttributePolicy`, in a folder
    under the directory it is given: the app passes `FileManager.default.temporaryDirectory`, as
    `StagingFolder.standard` does today (`StagingFolder.swift:26-31`), and the composition test a directory of its own,
    so it never touches the real `$TMPDIR/Watchword Staging`. It builds no sweeper: `StagingSweeper` is `@MainActor` and
    registers with the app's `LockSignal` (`StagingFolder.swift:149`), so the app keeps building it, over the factory's
    staging and with `locks:`, as `AppModel` does today (`Apps/Shared/AppModel.swift:67`). `AppEnvironment` sweeps
    through it before choosing a branch, and the `--uitest` branch keeps its in-memory ports (`InMemoryRecordStore`,
    `InMemoryKeychainStore`, `UnavailableBiometricGate`, `AppEnvironment.swift:82-109`) and takes only its staging from
    it, since the UI export tests stage files and that branch may construct neither the Apple implementation itself nor
    the Linux no-op (which no Xcode target links). The Keychain-taking `services` compiles only in `DEBUG`, so no
    Release build can compose a vault over a Keychain other than the system's; in the package it serves the composition
    test below, and `Apps/` never calls it (the scan below names it).
  - *The core's defaults go; callers inject.* `staging: StagingFolder = .standard` in `ExportModel`
    (`Sources/WatchwordPresentation/ExportModel.swift:90`) and `EmergencyKitModel` (`EmergencyKitModel.swift:43`),
    `StagingFolder.standard` itself (`StagingFolder.swift:31`), and `StagingSweeper`'s
    `init(folder: StagingFolder = .standard, ...)` (`:149`).
  - *The app's call sites take the factory's service.* `StagingFolder.standard.sweep()` at
    `Apps/Shared/AppEnvironment.swift:80` (before the `--uitest` branch) and `Apps/macOS/PlatformLifecycle.swift:93`;
    `ExportModel(context: context)` at `Apps/Shared/ExportView.swift:29`; `EmergencyKitModel(...)` at
    `Apps/Shared/EmergencyKitView.swift:22`; `AppModel`'s `StagingSweeper(locks: lockSignal)`
    (`Apps/Shared/AppModel.swift:67`), which gains the factory's staging.
  - **The rule**: in `Apps/`' app and extension targets (test bundles excepted), no code constructs a service of
    `WatchwordAppleServices` or `WatchwordCommonServices` except through the factory; the core's in-memory ports in the
    `--uitest` branch, and `StagingSweeper`, a core type, are not services. The AutoFill extensions will call it when
    they open the vault (today they are shells, `Apps/AutoFill/CredentialProviderViewController.swift`). So the
    factory is the only constructor of `AppleFileAttributePolicy` and of `URLSessionTransport`; a shipped binary cannot
    be composed with a Linux stand-in (no Xcode target links `WatchwordLinuxServices`, D1), and the only Apple
    transport is the hardened one. `assert-portable-core.sh` (slice 4d) refuses, in `Apps/`, an initialiser call
    naming any type the two service modules export, and any call of the `DEBUG` entry point
    (`services(container:keychain:`), outside the test bundles' sources.
- **The composition is exercised** (slice 5). A macOS package test in the Apple services' test target builds it through
  the `DEBUG` entry point with the real common and Apple services (SQLite, `AppleFileAttributePolicy`,
  `LocalAuthenticationGate`) in a temporary directory, `EmulatedKeychain`, and `stagingFiles(temporaryDirectory:)`
  under that same directory. It checks what the Apple policy leaves on disk on macOS, with nothing recorded by
  shipped code for the test: `isExcludedFromBackup` is set on the device-local store's directory and the staging
  folder, and not on the SQLite store (the Linux no-op sets neither). The protection class, which macOS ignores, is
  left to the Apple policy's mapping test and the iOS manual case. It then runs a smoke path: create an account, save
  an item, lock, unlock with the password, read the item back. The smoke path is a Testing-free function returning
  what it found wrong, in `Tests/WatchwordAppleServicesTests/CompositionSmokePath.swift`, importing `Foundation`,
  `WatchwordKit` and `WatchwordAppleServices` only, so the entitled host can compile it a second time as it does the
  Keychain contract (D4): its path joins `OUTSIDE_SOURCES`, and `WatchwordKeychainContractTests` runs it through the
  production entry point, given a temporary directory and the host's own access group, so the factory builds
  `SystemKeychainStore` itself (local only). Its suite, "Production composition", is listed `darwin:` in
  `required-suites.txt`. What it cannot cover: signing and entitlements (the App Group container, the Keychain access
  group in CI), real CloudKit and iCloud Drive, biometric prompts, and the app's own lifecycle, which stay with the app
  suites and `docs/manual-tests/`; and the data-protection class itself, which macOS ignores. That is the manual case
  slice 4b adds with the Apple policy's `manual` declaration, so the declaration never names a case that is not
  there: `docs/manual-tests/file-protection.md`, "Each file Watchword creates carries its purpose's protection class
  (iPhone and iPad)", listed in that folder's README. On an iOS device, from Xcode's debugger attached to a Debug
  build (`FileManager.attributesOfItem(atPath:)` and `.protectionKey` at a breakpoint, so nothing that reads them
  ships), it checks that the vault's files and the device-local files carry `completeUntilFirstUserAuthentication`, a
  staged export `completeUnlessOpen`, a staged Emergency Kit `complete`, and the staging folder no class of its own.
  The composition test of slice 5 points at it rather than adding another.
- The macOS package leg keeps running the whole package suite, core included: on Apple platforms `Crypto` is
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
  run would search all of them (its `sqlite3.pc` also names `-lz` under `Libs.private`); its `include/` holds only
  `sqlite3.h` and `sqlite3ext.h` (probed), so the isolation is for `lib/`. The mise tasks therefore build one isolated
  directory holding only `libsqlite3.so*`, a copy of `sqlite3.h` in an `include/` of its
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
  `select-xcode.sh` (a `mac-run.yml` dispatch, or the package leg's log), and pins the swift.org release of that number;
  if Xcode reports a build with no swift.org release of the same number, the nearest release of the same major and
  minor, with a comment on the pin's own line in `mise.toml` of exactly the form
  `# fallback: Xcode reports <major.minor.patch>`. This document names no number until then. Two checks keep the rule.
  The macOS package leg reads `mise.toml`'s `swift` line: with no fallback comment it asserts that Xcode's
  `swift --version` reports the pin exactly (major, minor and patch); with one, it asserts that Xcode reports exactly
  the version the comment records and that the pin has the same major and minor, so an Xcode bump without a Linux bump
  fails either way, and a stale comment does too. The Linux leg asserts that its own `swift --version` reports the pin
  exactly. `audit:mise-lock` refuses a fallback comment whose major and minor differ from the pin's. `.swift-version`,
  the toolchain cloud sessions install (6.4.1 today), follows the same rule, checked by `audit:mise-lock` below.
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
  per-tool commands, so a bump of `gh` the old way fails with the fix in the error. The macOS package leg asserts that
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
  **stays** in `strict-memory-safety` (`ci.yml:142-143`) as well: there it guards the build it sits beside, and in
  `scripts` it runs on Linux's tools too and reports without waiting for a macOS runner. From slice 2 it also runs
  `audit:mise-lock` (D5). None of these needs a compiler. `assert-portable-core.sh` (D8, slice 4d) does: it finds the
  target directories from `swift package dump-package`, which needs a Swift that reads tools version 6.2, and the
  `scripts` job installs none (the runner image's Swift is unpinned, which D5 rejects). So it runs in the `linux` job,
  after the Swift assertion, with mise's pinned Swift, and in `mise run audit` everywhere.
- `required` (`Required checks`) adds both jobs to `needs:` and `EXPECTED`, with `test_required_checks.py` updated in
  the same change; `ci:gate` and `mac-run.yml` learn of the move.
- The Linux jobs keep every supply-chain rule: actions pinned by SHA, `permissions: contents: read`,
  `persist-credentials: false`, tools only through mise with `MISE_LOCKED=1`.
- The macOS package leg (one, on `xcode-27`, since #35 dropped the Xcode 16.4 leg), the adversarial,
  strict-memory-safety, app-test and release-build jobs stay as they are, except that the package leg asserts Xcode's
  Swift matches the Linux pin (D5).
- **The nightly jobs, a narrowing of the instruction to move every non-Apple job to Linux.** The long randomised run
  (`security-nightly.yml`, `long-adversarial`) needs no Apple tool, but it stays on `xcode-27`: its value is hours of
  randomised merges and envelopes over the primitives that ship (CryptoKit, CommonCrypto, the SDK's SQLite), and a Linux
  run would exercise BoringSSL and conda's SQLite instead. The fuzz job is the other way round: on `xcode-27` the
  toolchain may have no libFuzzer runtime, and `mise-tasks/fuzz` (its probe at `:75-80`, its fallback from `:165`) then
  falls back to replaying seeds with blind mutation, while swift.org's Linux toolchains carry libFuzzer. So slice 3
  (once the root package, which `Fuzz/` depends on by path, links SQLite on Linux) adds a Linux leg to the nightly fuzz
  job running `mise run fuzz --require`, coverage-guided; the macOS leg stays, replaying the corpus against what ships.

*Why.* A Linux leg makes the cloud session's evidence a gate's evidence, and compiles the Linux-only branches under
`-strict-memory-safety` for the first time. Jobs that need no Apple tool should not wait for a macOS runner. One Linux
leg, not two: with Swift 6.1 dropped there is no older compiler to catch failures for, and a leg on any Swift other
than Xcode's would test a language version that ships nowhere.

*Rejected.* **Moving the package tests off macOS**: the macOS package leg tests what ships (CryptoKit, CommonCrypto, the
SDK's SQLite). **Narrowing it to the platform subset now**: possible once the Linux job has a record, not before.

### D7. The smaller seams, in scope because each is the core reaching a platform service directly

- `ContinuousClock()` at `VaultSession.swift:1740` becomes injectable (D8.3).
- `AutoLockSettings.platformDefault`'s `#if os(macOS)` (`AutoLockPolicy.swift:21-27`) becomes
  `AutoLockSettings.default(for:)` over a core enum of device classes that the app passes: the app supplies the fact,
  the core keeps the choice (D8.1, D8.4).
- `StagingFolder` (`StagingFolder.swift:26`, `:42-43`, `:128-133`) keeps its pure naming rules in the core
  (`StagingLayout`), with `StagingSweeper` over the `StagingFiles` port, whose common implementation does the file
  calls, Z129's check and the sweep's walk, and takes its backup flag from `FileAttributePolicy` (D1).
- `merger as? any BandRecordMerger` (`SyncPorts.swift:136`) becomes a requirement of the port the engine holds (D8.6).
- The two byte-identical copies of `FakeCloudKitDatabase` and of `StubURLProtocol` (in `WatchwordPlatformTests` and
  `WatchwordAdversarialTests`) become one each, in non-product test-support targets under `Sources/`, depended on by
  test targets only and in no product (held there by D1's checks). `FakeCloudKitDatabase` goes to
  `WatchwordAppleServicesTestSupport` (slice 4a), whole-file guarded like the service it serves. `StubURLProtocol`
  goes to `WatchwordTestSupport` (slice 4b, with the transports), beside the `HTTPTransport` contract: it names no
  service, both `URLSession` transports' runs use it, and it plays the contract's server script and records what
  reached it as plain values, so the files that drive it name no `FoundationNetworking` type. It is the one file of
  test support that carries the test-form import shim (D8.1), because a file that names `URLProtocol` or
  `URLRequest` must import `FoundationNetworking` itself on Linux (probed: importing a module that imports it is not
  enough). Under `Sources/` both meet `assert-unsafe-confined.sh`, which refuses their `@unchecked Sendable`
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
  shared file by symlink (refused under `Tests/`); `WatchwordTestSupport` for the CloudKit fake (it cannot name a
  service module); the fake
  as an actor (its helpers would become `async`, and a hook could not call them from inside an isolated call);
  `OSAllocatedUnfairLock` or `Mutex` (Apple-only, or macOS 15 and iOS 18, and the stub must build on Linux).
- Stale text: the planned-ports list in `02-architecture.md` §15 (fixed with this document); "Drafted and not yet built
  or run on a Mac" in `CoordinatedFileSyncTransport.swift:29-30`, which the macOS legs compile and test;
  `CLAUDE.md`'s module list and CI section. (The 6.0 floor in `Package.swift:1` and `ci.yml:47` went with the Xcode 16
  change, #35.)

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
  no decision of a release build reads: today the stash meter (`BandSyncState.swift:150`). Nothing else, in the core
  or in `WatchwordCommonServices`: no import shim either, since the network goes through the core's `HTTPTransport`
  port (D1, the owner's decision). **`WatchwordLinuxServices` holds one listed exception**: the whole-file
  `#if os(Linux)` on `CorelibsURLSessionTransport`'s file (D1), whose unconditional `import FoundationNetworking`
  exists on Linux only. The rest of that module compiles and runs on macOS too, and a second guarded file there
  amends this list.
- **Test sources** (`WatchwordTestSupport`, the other portable test-support target,
  `WatchwordCommonServicesTestSupport`, and the test targets of the core, the common services,
  `WatchwordLinuxServices` and `SecureMemory`, plus `WatchwordAdversarialTests`)
  are held to the same refusal, with three forms the allowlist may admit, per file, each entry naming the path, the
  line's exact text and its reason:
  - `#if DEBUG` around the test of a `DEBUG` seam (today `AdversarialBandStashTests.swift:294`);
  - the test-form import shim, `#if canImport(FoundationNetworking)` around `import FoundationNetworking` alone, in a
    file that names a `FoundationNetworking` type outside a whole-file Linux guard: one file in the plan,
    `StubURLProtocol.swift` in `WatchwordTestSupport` (D7), which both transports' runs use;
  - **one whole-file guard**, the file's first line, for a file that holds only a declared platform difference or
    tests a platform service: `#if os(Linux)` for a Linux-only run (the `HTTPTransport` contract's run against
    `CorelibsURLSessionTransport` with its exit test, D2; "Adversarial: HTTP transport, Linux"; the SQLite version
    test, `Tests/SecureMemoryTests/SQLiteVersionTests.swift`, D3), and `#if canImport(<framework>)` for a file that
    tests an Apple service (the Keychain item protection file, D3; the iCloud Drive and CloudKit files; "Adversarial:
    Emergency Kit staging, renderer") or the Apple half of a split suite. A test that would branch on the platform
    inside a file is two files, and the platform half declares a suite of its own with its own display name, listed
    `linux:` or `darwin:` in `contract-runs.txt`, `adversarial-suites.txt` or `required-suites.txt` (D2), so the run
    is required where it compiles.
- **The adversarial HTTP suite** is divided in slice 4b, after the evidence run (D1), because its display name
  ("Apple adapters") stops being true and its cases test two layers:
  - "Adversarial: HTTP client", an unguarded file in every platform's run (no prefix): the client's logic over
    `ScriptedHTTPTransport` answering as a hostile server would: a body past the limit handed back anyway, refused; a
    transport that never answers, given up on at the injected deadline; time limits of infinity, NaN or less than
    nothing held to their range; exactly the caller's headers and the two defaults sent, nothing else; a 3xx returned
    as it is.
  - the transport-level cases (bodies one byte and 16 MiB over the limit, a body that reaches it and keeps coming,
    redirects to another host and to plain HTTP not followed, a stall ended by cancellation, an answer from another
    URL refused) as plain functions over a transport factory and `StubURLProtocol`'s script, in an unguarded file,
    run by two whole-file-guarded files that each declare a suite of their own: `#if canImport(Darwin)`, "Adversarial:
    HTTP transport" over `URLSessionTransport`, the transport that ships (`adversarial-suites.txt:31` becomes
    `darwin: HTTP transport`); and `#if os(Linux)`, "Adversarial: HTTP transport, Linux" over
    `CorelibsURLSessionTransport`, its reported-redirect cases (`AdversarialURLSessionHTTPClientTests.swift:84-90`)
    as exit tests that match corelibs' message on standard error (D1), listed `linux: HTTP transport, Linux`.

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
  - *production, no form but `DEBUG`*: `Sources/<core module>` for each core module of D1 and
    `Sources/WatchwordCommonServices`; and `Sources/WatchwordLinuxServices`, with its one listed whole-file guard;
  - *test, the three forms above*: `Sources/WatchwordTestSupport`, `Sources/WatchwordCommonServicesTestSupport`,
    `Tests/<core module>Tests` for each core module, `Tests/WatchwordCommonServicesTests`,
    `Tests/WatchwordLinuxServicesTests`, `Tests/SecureMemoryTests`, `Tests/WatchwordAdversarialTests`;
  - *`Sources/SecureMemory`*: its closed list above, as allowlist entries;
  - *not scanned*: `Sources/WatchwordAppleServices`, `Sources/WatchwordAppleServicesTestSupport`,
    `Tests/WatchwordAppleServicesTests`, `Sources/CSQLite` (no Swift), `Apps/` and `Fuzz/`.

  The script holds both lists and fails on a target directory that is in neither, so a new module must be placed. A
  target directory is a target's path in `swift package dump-package`'s output, so `Tests/ScriptTests` (Python, no Swift
  target) is not one, and is not scanned; reading the manifest needs a Swift, so CI runs the script in the `linux`
  job (D6). It also refuses, under `Sources/WatchwordTestSupport`, an `import` of a service module other than
  `WatchwordLinuxServices` (D1). Its allowlist is one file, each entry a path, a line's exact text and its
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
   (`ExportModel.swift:169`, `:182`, `ArchivedItems.swift:65`, `:76`) draws from an injected generator after slice
   4d (`StagingFolder.swift:42`'s leaves the core in slice 4b, as `FileStagingFiles`' name source, D1). The draw at
   `AutoSyncDriver.swift:37`, which slice 4a brings into the core unchanged, goes in slice 4d with the overload that
   makes it: `AutoSyncOutcome.init(_: SyncReport)` (`:35-39`) has no caller in `Sources/`, `Apps/`, `Tests/` or `Fuzz/`
   (the driver's tests and the outcome's pass an `AccountSyncReport` to `init(_: AccountSyncReport)`, `:15`), so slice
   4d deletes it and nothing is drawn. Keying the report without a draw was not open to it: `SyncReport` carries no
   vault ID (`Sources/WatchwordSync/SyncEngine.swift:121-287`). As a default
   argument for a new value's identifier (`Item.swift:60`, `Field.swift:42`, `PasskeyCredential.swift:154`) it stays, a
   primitive's system source (D8.3). A sleeping default that also reads the clock (`AutoSyncDriver.systemSleep`,
   `timeIntervalSinceNow`) takes the clock as a parameter in slice 4b, after slice 4a has moved it into the core
   unchanged.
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
   that discovers a capability (`as? any P` on a value that is not a thrown error; one today,
   `SyncPorts.swift:136`, D7). Testing or casting a thrown error against a typed error enum or an error marker
   protocol (`StorageFailure`, `Sources/WatchwordStore/RecordStore.swift:9`) is allowed while `throws` is untyped:
   six sites test `error is any StorageFailure` today (`SyncEngine.swift:954`, `:2547`, `BandSyncEngine.swift:773`,
   `:3111`, `VaultSession+Bands.swift:154`, `:292`). A `customMirror` that redacts is allowed. No reliance on
   unspecified Foundation behaviour:
   `JSONSerialization`, white-space character sets, `Character`-based checks, locale-dependent formatting, a `Date`'s
   description (CLAUDE.md's interchange invariants already say so for parsers).
10. **Bounded.** Every loop over input is bounded by a stated limit or a finite collection; a loop whose end is not
    obvious (a retry, a replay, a fixpoint) states its measure (what decreases, and from what bound), and recursion
    has a stated depth limit. Arithmetic on values from input is checked or saturating, with the outcome handled.

**Enforcement.** `assert-portable-core.sh` (slice 4d) checks what a scan can: D8.1; the bindings named in the core
(`SQLiteConnection`, `SQLiteValue`, `KeychainBridge`, `LocalAuthenticationBridge`, `CoreGraphicsBridge`); the capability
casts spelled with `any`, by the pattern `(as[?!]|[^A-Za-z0-9_]is)[[:space:]]+any[[:space:]]` (`as?`, `as!` and `is` to
an existential), over code only (comments and string literals excluded, as for D8.1's conditionals) and only in the
core's production sources (`Sources/<core module>`, never its tests, where #9 does not apply: the adversarial suite's
`(… as Any) is any Encodable` checks, `AdversarialHygieneTests.swift:652-659`, are tests of the types, not code under
the rule). The pattern cannot tell a thrown error from another value, so each error test #9 allows that the pattern
matches (today the six `any StorageFailure` tests) is an allowlist entry; a typed-enum test spells no `any`, so it is
never matched and never listed. Under that scope it matches seven lines today: the six `StorageFailure` tests and
`SyncPorts.swift:136`, the last gone in slice 4b (D7); three doc comments the raw pattern also matches
(`VaultSession+Account.swift:1055`, `BandSyncEngine.swift:3107`, `VaultSharingCode.swift:44`) are not code. It catches
only the form that spells `any`: without the `ExistentialAny` upcoming feature, Swift 6 accepts a cast to a bare
protocol name (`merger as? BandRecordMerger`), and a scan cannot tell a bare protocol from a concrete type, so that
form, like a typed-enum error test (`error is SharedVaultError`), is left to review. Enabling `ExistentialAny` would
make every existential spell `any` and close the gap. It is not adopted here: it rewrites every existential in the
package and changes the manifest's settings, a decision of its own. `assert-no-dependencies.sh` would not stop it, since
it refuses `enableExperimentalFeature` and not `enableUpcomingFeature` (`forbidden_settings`, `:228`, applied to each
target's settings at `:248-251`), so the manifest change is review's to catch. The script also checks reflection calls;
every `UUID()`, `Date()`, `Date.now`, `.timeIntervalSinceNow`, `SystemRandomNumberGenerator()`, `ContinuousClock()` and
`Task.sleep` in the core, each allowed only on a listed line as a default or convenience form; and the effect APIs that
"no effect but through a port" excludes: `FileManager`, `FileHandle`, `URLSession`, `Data(contentsOf:`, `.write(to:`,
`Data.WritingOptions`, `ProcessInfo`, `NotificationCenter`, `UserDefaults`, refused in the core with no exception once
slice 4b has moved `StagingFolder`'s file calls, `ExportModel`'s staging write and option (`ExportModel.swift:195-202`)
and `EmergencyKitModel`'s (`EmergencyKitModel.swift:117-119`) behind `StagingFiles` (code only: doc comments that name
them are not matched). The list is a tripwire, not a proof: an effect it does not name is left to review against this
section; CLAUDE.md carries the short form.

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
  Drive and CloudKit adversarial suites stay `darwin:`; the HTTP suite is divided in slice 4b into "Adversarial: HTTP
  client" (the client's logic, on every platform) and the transport suites, `darwin:` over the shipped transport and
  `linux:` over the test one, its reported-redirect cases as exit tests (D8.1).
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
- `URLSessionHTTPClient` is split: its logic becomes `TransportHTTPClient` in the core, tested on every platform over
  a scripted transport, and its I/O becomes `HTTPTransport` implementations, the shipped `URLSessionTransport` (Apple,
  hardened) and a Linux test transport, both held to one contract (D1). The common services and the core carry no
  platform conditional at all.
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
- **Linux exercises a different transport from the one that ships** (the cost of the owner's choice of a transport
  port, D1). The client's logic is the same code everywhere, but its I/O is `URLSessionTransport` on Apple platforms
  and `CorelibsURLSessionTransport`, a test transport, on Linux. What catches a divergence between them is the shared
  `HTTPTransport` contract, run against the shipped transport on macOS and the test one on Linux, as for SQLite and
  the emulated Keychain: a behaviour the contract does not state is checked on one side only. On Linux a reported
  redirect traps before any code can refuse it, so that obligation is checked there only as an expected trap (D1,
  D2); a real server's redirect on Linux is reached by no test. The TLS floor and the connectivity setting exist only
  in the Apple transport and are checked by its configuration test, never on Linux.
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

Each is a reviewed pull request, stacked on the one before, and updates the documents above where it changes what they
describe. All assume the Xcode 27 floor, which the Xcode 16 change (#35) set. A port and its contract land together.

1. **This ADR and the rules** (documents only).
2. **CI on Linux.** mise Swift at Xcode 27's version (D5), locked for `linux-x64` only, with the BLAKE3 cross-check
   recorded; `audit:mise-lock` (checksums, Linux-only entries, `.swift-version` against the pin); the `linux` job (one
   leg, asserting its `swift --version`) and the `scripts` job, `Required checks`, `ci:gate`, `mac-run.yml`; the macOS
   package leg asserting Xcode's Swift matches the pin and that mise lists no `swift`; `MISE_DISABLE_TOOLS` set to
   `xcodegen,swift` in `cloud-setup.sh`, `cloud-verify.sh` and `09-cloud-sessions.md`'s table, with the script tests and
   `cloud-verify.sh`'s warning, and `install-mise.sh:50` kept at `xcodegen` with a test that it names no `swift`; the
   per-tool `mise lock` commands in `CLAUDE.md` and `07-supply-chain.md` §3.3, and the audit printing them;
   `mise.toml`'s header, which says Swift is "deliberately not here" (`mise.toml:4-5`); and
   any 6.1-era remnant the Xcode 16 change (#35) left (none is known at its merge, `4d8db7b`; `yaml-audit.py`'s
   `SWIFT_VERSION` set is the language mode, not the toolchain, and stays). The package tests on Linux as the code
   is then (SQLite suites still compiled out), so CI lands before the restructure and guards it.
3. **SQLite on Linux.** mise `libsqlite` (also in cloud sessions), `CSQLite`, the isolated library directory and the
   helper every Linux build path sources (with its `test:scripts` check), the isolated `sqlite3.h`, the unconditional
   version test (`Tests/SecureMemoryTests/SQLiteVersionTests.swift`, its allowlisted guard) and its constant in
   `audit:mise-lock`, `required-suites.txt` with its first `linux:` entry and a `darwin:` entry for each suite in
   today's whole-file-guarded test files (D2), and the unfiltered `test` task reading it,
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
     `contract-runs.txt` (with locations, `linux:` among them), complete for every contract that exists then: the three
     this slice adds and today's `SyncTransport` and `BandTransport` conformers; `adversarial-suites.sh`'s `linux:`
     prefix; `WatchwordCommonServicesTestSupport`; `WatchwordLinuxServices`, with its first members,
     `NoFileAttributePolicy` and `CorelibsURLSessionTransport`. `FileAttributePolicy`, declared in the common services
     (asked by purpose, creation-time options, no default), with its contract, both implementations and the Apple
     purpose mapping's test, its `manual` declaration with the iOS case it names
     (`docs/manual-tests/file-protection.md`), and the stores' `#if os(iOS)` blocks gone, each consuming service's
     existing suite gaining its "asks before creating" test over `RecordingFileAttributePolicy` in the same commit (D1:
     the record store, sync state, device-local and marker suites, and a new "SQLite sharing store" suite);
     `StagingFiles` (stage, remove, sweep) with its contract, exclusive creation and Z129 among its obligations,
     `FileStagingFiles` and `StagingLayout` in place of `StagingFolder`, `StagingSweeper` over the port,
     `Data.WritingOptions` out of `ExportModel.stage` and `EmergencyKitModel.stagePDF`, both staging borrowed
     `SecureBytes` (zeroised by the caller when done: a `defer`, and `discardFile()`), the Emergency Kit renderer
     handing over `SecureBytes` through `SecureBytes(wiping: NSMutableData)` with its `package` overload
     `pdf(for:observingBuffer:)`, `FileStagingFiles.writeExclusively` (both registered in `test_hooks` and
     `hook_lines`, their production calls required by a floor in `assert-unsafe-confined.sh` with its `test:scripts`
     case), "Emergency Kit PDF"'s exclusive-creation test over `writeExclusively`, and "Adversarial: staging
     files" and the two "Adversarial: Emergency Kit staging" suites;
     `FileCreationAudit` and `RecordingFileAttributePolicy`, for the `StagingFiles` contract now and the other
     consuming contracts in 5; the production
     composition factory in the Apple services (taking `HygieneOptions`, never `HygieneSettings`), its `DEBUG`-only
     Keychain entry point and `stagingFiles(temporaryDirectory:)`, with the `.standard` defaults removed and every
     call site D2 lists moved to it; `HTTPTransport` in `WatchwordHygiene` with its contract, `ScriptedHTTPTransport`
     and the one `StubURLProtocol` in `WatchwordTestSupport`, `TransportHTTPClient` taking the client's logic,
     `URLSessionTransport` in the Apple services with today's hardening, its timeouts from the client's `Limits` and
     its configuration test, `HTTPTransportError` and the client's mapping of it, `CorelibsURLSessionTransport` in
     `WatchwordLinuxServices` over `LockedValue` in its one guarded file, the macOS HTTP suites run unchanged before and
     after the split, the contract run on both platforms (the Linux reported redirect declared `unmet`, an exit test
     matching corelibs' message), and the adversarial suite divided into "Adversarial: HTTP client" and the two
     transport suites (D8.1), with `required-suites.txt`'s `darwin: URLSession HTTP client` removed in the same commit;
     the other D7 seams (the injectable clock, `AutoLockSettings.default(for:)`, the capability
     cast) and `AutoSyncDriver.systemSleep`'s clock (D8.6 #2).
   - **4c. Store semantics.** `StoreChange.plan` and the sync-state decisions as core functions (D8.5), with the
     contract obligations that pin them.
   - **4d. The audit and the source tripwire.** The audit of the services and `Apps/` (D8.4), with what it moves; the
     injected `UUID()` draws and `AutoSyncOutcome.init(_: SyncReport)` deleted (D8.6 #2); `assert-portable-core.sh`
     with its
     allowlist (D8.1, D8.6) and its
     `WatchwordTestSupport` import check (D1), run by `mise run audit` and the `linux` job (D6), with `test:scripts`
     cases.
5. **Contracts, the emulated Keychain, the composition test and the primitives' conformance.** The remaining contracts
   of D2 in `WatchwordTestSupport`, run where D2 says, with their `contract-runs.txt` entries; `EmulatedKeychain` in
   `WatchwordLinuxServices`; `WatchwordKeychainContractTests` running the Keychain contract and the composition's smoke
   path in the signed scheme (its driver under `Apps/`, its shared sources in `OUTSIDE_SOURCES`), and the
   `.enabled(if:)` conditions gone; the composition's package test, its smoke path and its on-disk backup-exclusion
   check, pointing at slice 4b's iOS manual case for the protection classes (D2); the "asks before creating" tests
   slice 4b added to the consuming services' suites, replaced by those contracts' obligation; the primitives'
   conformance suite (D8.2).

## Out of scope, recorded as follow-ups

- Ports for the app-only services (clipboard, sleep notifications, window protection, the scanner), unless slice 4d's
  audit finds a decision in one; the auto-lock check's cadence is in that audit.
- Splitting `SecureMemory` into a primitive module and a bindings module (D8.2), for the owner to decide.
- A signed CloudKit test host (the live CloudKit test, `CloudKitTransportTests`, is set up by no task or host).
- Any production Linux product.
- Narrowing the macOS package leg to the platform subset, once the Linux job has a record.
- The nightly long randomised run on Linux as well as macOS (D6 keeps it on macOS, on the primitives that ship).
- swift-crypto 5.x: with the Xcode 16 leg gone, nothing keeps the package on 4.x (ADR 0006's floor), and the bump is a
  supply-chain decision for the owner, not taken here.
