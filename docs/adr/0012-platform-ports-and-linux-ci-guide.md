# ADR 0012, detailed guide: platform ports and Linux CI

For whoever builds or reviews a slice of ADR 0012, usually a model. **Read the
[ADR](0012-platform-ports-and-linux-ci.md) first**: it holds the decision and why; this holds the exact rules, names,
signatures, checks and rejected alternatives. Where the two disagree, the ADR wins and this is a bug to fix.

**Slices 1 to 4, 5a and 5b are built** (D3, D5, D6, D1's modules and dependency rule, its file attributes and its
network, D2's record of contract runs and production composition, D4's Keychain emulation and contracts, the staging
files, the stores' decisions, and D8's tripwire and audit). "Slice 4b" alone means the part of it that *Slices* gives
the subject to. "Will" and "slice N" for a later slice mean the code does not exist until that slice lands.

| To do this | Read |
| --- | --- |
| Find what a slice contains | *Slices*, then the sections it names |
| Place a type, or add a dependency between modules | D1 |
| Add or change a port, its contract, or a platform-only suite | D2, D8.1 |
| Touch SQLite, the Keychain emulation, or Swift on Linux | D3, D4, D5 |
| Change CI jobs or tasks | D6 |
| Write or review core code | D8 |
| Judge what a green run proves | *Residual risks* |

## Gaps in the tree today

What the slices close. Line numbers are the tree's when this was written; check them before relying on one. Slice 2
closed one that stood here, that CI ran nothing on Linux, and slice 3 another, that the SQLite stores were compiled out
there and the record-store contract's "sqlite" cases tested the in-memory store in their place. Slice 4a closed a third:
the SQLite stores, `FileSyncTransport` and the other portable adapters sat in core modules or in the Apple module, and
the port `SyncStoreMarker` was declared in the latter. Slice 4b-1 closed four small ones: the core timed the KDF's
calibration on a clock no caller could replace, chose the auto-lock default under an `#if os(macOS)`, found a band
merger by a dynamic cast, and slept by the system's clock whatever clock the sync driver was given.

**Ports exist.** Every effectful service the core uses is already a
protocol (the 31 top-level protocols in `Sources/`, and `CloudKitDatabase` inside its `#if`, include all of them).
Slice 4b-3 closed the one place where the core reached a platform service directly: `StagingFolder`, which used
`FileManager` itself, is `StagingFiles`.

**Shared contracts existed for five ports only** before slices 4c and 5 wrote the stores', the Keychain's, the biometric
gate's and the device keys'. `SyncTransportContract` (`Sources/WatchwordTestSupport/SyncTransportContract.swift:9`) runs
against the in-memory, directory and simulated transports on both platforms and against the iCloud Drive and CloudKit
adapters on macOS; `BandTransportContract` (`Sources/WatchwordTestSupport/BandTransportContract.swift:8`) against the
in-memory and hostile band transports; `FileAttributePolicyContract` (slice 4b-2) against the Apple policy, the no-op
and the recorder; `StagingFilesContract` (slice 4b-3) against the one implementation; `HTTPTransportContract` (slice
4b-4) against the scripted transport and each platform's `URLSession` one. That is the model D2 generalises. Slice 5b
closed a gap that stood here: nothing ran one specification against the fake Keychain that nearly every session test
trusts, the Debug builds' and the real one, and `LocalAuthenticationGate` had no test at all. What is left of it is that
the real Keychain's contract runs only signed (*Residual risks*). The port's error carries a raw `Int32` status,
Security's codes (`unexpectedStatus(Int32)`, `Sources/WatchwordKit/Ports.swift`).

**No production composition is under test.** The `--uitest` launch builds in-memory ports throughout
(`Apps/Shared/AppEnvironment.swift:82-109`); the production branch calls `ProductionComposition` (slice 4b-2), of which
a macOS package test checks where the files go and one refusal. No automated test, package or app, opens a vault through
it (slice 5c).

**Against the rules for the core (D8).**

- *Platform conditionals.* In the common services: the three SQLite stores (each with an iOS file-protection block), and
  `FileDeviceLocalStore.swift:194`, `:201` (iOS protection) and `:209` (the Darwin backup flag). The other conditionals
  in the core are `#if DEBUG` around three test meters (D8.1). In `SecureMemory`: `SecureBytes.swift:3-9`, `:66`,
  `:262`, `PBKDF2.swift:4`, `:38`, the choice of SQLite's module (`SQLiteConnection.swift`), and one whole-file guard on
  each other binding (`KeychainBridge.swift:1`, `LocalAuthenticationBridge.swift:1`, `CoreGraphicsBridge.swift:1`).
- *Effects not injected.* Every random draw, new identifier and clock read in the core has an injectable form, with a
  convenience overload or default argument that uses the system's (`RecordCipher.swift:48-52`,
  `VaultSession.swift:225-237`, 14 `SystemRandomNumberGenerator()` sites in all), with three exceptions, whose values
  are used once and kept nowhere: the password and salt that `KDFCalibration.calibrate` draws to time
  (`KDFCalibration.swift:47`), the key that `Keyset.validateAgreementKey` agrees with to test another
  (`Keyset.swift:191`), and the identifier of the item that `SavedSites` ranks to judge a host (`SavedSites.swift:232`).
  What CryptoKit draws inside a call (HPKE's key, a signature's nonce) is its own. `UUID()` is a default argument alone
  (D8.6 #2). Sleeping is a default too: `HygieneModel.swift:85` (`Task.sleep`), and
  `AutoSyncDriver.systemSleep(now:pause:)`, over the driver's own clock. The stores and `FileDeviceLocalStore` pick
  `completeUntilFirstUserAuthentication` for the vault's own files (`SQLiteRecordStore`'s initialiser,
  `FileDeviceLocalStore.swift:195`, `:202`).
- *Decisions in the services and the app.* The record store's and the sync state store's are the core's (slice 4c,
  D8.5), and what else the services and the apps decided is, or is kept with its reason (slice 4d-2, D8.4). The sharing
  stores are already thin: opaque blobs
  by key (`Sources/WatchwordKit/SharingPorts.swift:11-18`, `Sources/WatchwordSharing/VerifiedContacts.swift:52-58`).

## Rules

### D1. A core, three service modules and the app, and a dependency rule a tripwire checks

1. **Core**, portable by construction and bound by D8: `WatchwordModel`, `WatchwordMatching`, `WatchwordGenerator`,
   `WatchwordEnvelope`, `WatchwordCrypto`, `WatchwordStore` (the port and `InMemoryRecordStore`), `WatchwordSync`
   (ports, engines, in-memory implementations), `WatchwordSharing`, `WatchwordHygiene`, `WatchwordInterchange`,
   `WatchwordAutoFill`, `WatchwordKit` (`VaultSession`, the policies, the ports and their in-memory implementations) and
   `WatchwordPresentation`. It uses the primitives (D8.2, Foundation among them, with its caveats) and nothing else, and
   performs no effect but through a port it declares. `SyncStoreMarker` and `PendingDownloads` are
   in `WatchwordSync` and `AutoSyncDriver` in `WatchwordKit`, by what each imports (slice 4a);
   the staging folder's pure naming rules (`StagingLayout`) and `StagingSweeper` are in the core over the
   `StagingFiles` port; the file calls, Z129's check and the sweep's walk are the common services' (slice 4b-3).
2. **`WatchwordCommonServices`** (built in slice 4a, its conditionals gone and `FileAttributePolicy` in 4b-2; its
   staging files in 4b-3): the real implementations that build and run on every platform.
   `SQLiteRecordStore`, `SQLiteSyncStateStore` and `SQLiteSharingStore` (which were in `WatchwordStore`,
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
       and `FileSyncStoreMarker`, which holds one, `FileSyncStoreMarker.swift:8-17`, and whose file is excluded from backup
       today; a restored marker would claim a zone this device never saw, which the `storeReset` logic reads), the two
       staging purposes `StagingFiles` passes through for the file it stages, `export` and `emergencyKit`, and
       `stagingFolder`, for the staging folder itself and each staged file's sub-folder. The Apple implementation maps
       them as today's call sites do, so nothing is downgraded: on iOS `vault` and `deviceLocal` are
       `completeUntilFirstUserAuthentication`, `export` is `completeUnlessOpen` (`ExportView.swift:186-187`),
       `emergencyKit` is `complete` (`EmergencyKitView.swift:110-111`); `deviceLocal` and `stagingFolder` are excluded
       from backup on iOS and macOS, as today (`FileDeviceLocalStore.swift:209-211`, `StagingFolder.swift:127-133`),
       and `stagingFolder` carries no class, as today (the folder and the sub-folders are created without attributes,
       `StagingFolder.swift:43`, `:66`); macOS is asked for no class, as today. *A purpose of its own for the
       folder, rather than announcing it under `export`*: the folder holds both purposes' files, so neither describes
       it, and `export` would give it, and on iOS by default whatever is created in it, a class it does not have today;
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
       exist, as today (`SQLiteRecordStore`'s initialiser), for a file an earlier build created. (Before slice 4b-2 the
       class was set only after the connection had opened and migrated, so the database and its first `-wal` were
       created with whatever class the directory had.) The three stores share one implementation of this,
       `VaultDatabaseFiles`.
     - *As built, where the text above left a choice.* Directories are created one at a time, from the top, each
       announced by itself, so every directory a store creates has the class, those above its own included.
       `FileDeviceLocalStore` calls `apply` on its own directory and never on one above it: for `deviceLocal` that
       would exclude `Library/Application Support/Watchword`, and the vault's database with it, from backups. It calls
       `apply` on a record's temporary file, before the move that gives the record its name (the flag moves with the
       file), so no record is under its name without the flag; it announces the final name too.
       `SQLiteRecordStore(readingExisting:)`, the extension's, takes no policy: it creates neither a directory nor the
       database and changes no attribute, as before, and what SQLite creates for its connection is in the directory
       the app protected.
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
       and nothing reads back; the protection class, which is the same on every file of the runner's Mac
       (`docs/02-architecture.md` §6), is declared `manual` for the Apple policy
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
       purposes' raw names. **Built**: each of the seven contracts has the obligation (`asksBeforeCreating`), and a
       store's run says what it keeps in files (`CreatedFiles`): a directory with the recording policy the store was
       given (`AuditedDirectory`, in `WatchwordCommonServicesTestSupport`), or nothing (`.inMemory`). What is a
       service's own stays in its own suite: the order its directories and files are named in, that they are created
       with the answer and protected before use, and what it does when refused. (That the class returned for a *file* is
       the one it is written with is seen by no test: the runner's Mac reports one class for every file, however it was
       written (`docs/02-architecture.md` §6), so `classReadsBack` stays `manual`. The manual case does not see it
       either, since `apply` sets the class again before anyone can look. The text of the lines that ask and write is
       held instead, by `required_lines` in `assert-unsafe-confined.sh`, slice 4b-3.)
   - *Staging: `StagingFiles`.* The core's staging port, declared in `WatchwordPresentation` and implemented in the
     common services as `FileStagingFiles`, over `FileAttributePolicy` (built in slice 4b-3; "today" below is the tree
     before it, and *As built* follows). Its whole operation set is today's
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
     `options.subtracting(.atomic).union(.withoutOverwriting)` (`EmergencyKitModel.swift:123-124`), and only "Screen
     models: Emergency Kit and revealed secrets" (`EmergencyKitScreenTests.swift:77-79`) and "Emergency Kit PDF"'s
     `written()` (`EmergencyKitDocumentTests.swift:38-40`) check them. With the options gone nothing else would require
     them, and the cost is real (checked on Linux Swift 6.4.1): `NSData.write(to:options:)` without
     `.withoutOverwriting` follows a symbolic link at the target name and overwrites what it points to; with it the
     write is refused (`EEXIST`). So `FileStagingFiles` creates every staged file through one function, `package func
     writeExclusively(_ contents: SecureBytes, to url: URL, purpose: StagingPurpose) throws`, which `stage` calls once
     the sub-folder exists: it announces `url` to the policy and writes with the policy's `writing` plus
     `.withoutOverwriting`, never `.atomic` (whose temporary file is renamed over the name, replacing a link where an
     exclusive creation refuses it). It is the production write path made visible to the package so that a test can
     reach it, not a seam that changes behaviour, and it is listed all the same in `assert-unsafe-confined.sh`'s
     `test_hooks` (the name) and `hook_lines` (its definition and its one call, in `stage`) from slice 4b, as CLAUDE.md
     asks of a `package` member tests call (Z168, Z172), so no other line in `Sources/` or `Apps/` can call it. Its call
     in `stage` is **required**, not merely allowed: the tests call `writeExclusively` directly, so nothing else would
     fail if `stage` wrote some other way (a plain `Data.write` inlined by a refactor). Today a listed line is a ceiling
     only (`assert-unsafe-confined.sh`'s hook check counts each line against `allowed` and nothing else, so deleting the
     listed call passes); slice 4b gives these call entries a floor too, each to appear exactly as many times as it is
     listed, with a `test:scripts` case in which deleting the call fails. A test cannot reach the write through `stage`:
     the sub-folder is created with `withIntermediateDirectories: false` (`StagingFolder.swift:43`), so planting at the
     staged name means creating the sub-folder first, and `stage` then throws at the `mkdir` (checked on Linux Swift
     6.4.1: Cocoa error 516, `EEXIST`) before any write, whatever the write's options. The contract reaches the write
     through its factory, which returns the implementation and its write function (`WatchwordTestSupport` imports no
     service module, D1). Each run builds its own: "Adversarial: staging files" in `Tests/WatchwordAdversarialTests`,
     which the hook tripwire does not scan, and the common services' test target, which runs the remaining obligations;
     never one factory shared through `WatchwordCommonServicesTestSupport`, a `Sources/` target where the tripwire
     refuses the call (only `Sources/WatchwordTestSupport` is exempt, in `assert-unsafe-confined.sh`'s hook check). It
     holds every implementation to:
     - `refusesExistingFile`: with a regular file already at a URL in a directory the test made, the write function
       throws and the file is unchanged;
     - `refusesLinkAtName`: with a symbolic link there, the write function throws, the link is still a link and its
       target is unchanged, so nothing is written through it (the two together are exclusive creation, observed at
       the write itself rather than read from the options);
     - `createsFolderExclusively`: with a directory, or a symbolic link to a directory elsewhere, already at the
       sub-folder's path (which the scripted name source tells the test), `stage` throws, nothing is written into
       either, and the link is left as it was: the sub-folder is created with `withIntermediateDirectories: false` and
       never followed (today `:43`). Relaxing that to `true` is forbidden: creating intermediate directories (`mkdir
       -p`) succeeds over a symbolic link to a directory, so the plaintext would land in a directory the adversary
       chose, and over an existing directory, which the adversary may be able to read;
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

     The first five are adversarial obligations: **"Adversarial: staging files"** (no prefix, every platform; listed in
     `adversarial-suites.txt` from slice 4b; its `FileStagingFiles` factory its own, above) runs them against every
     `StagingFiles` implementation that `contract-runs.txt` lists at its location, each test's doc comment naming the
     adversary who can write the temporary directory (A8 of `docs/02-architecture.md` §2, or another program in an
     unsandboxed build's per-user temporary directory, as `StagingTests.swift:95-100` states). An exclusive-creation
     test stays where `written()` was: "Emergency Kit PDF" writes the renderer's `SecureBytes` with
     `FileStagingFiles.writeExclusively` over `AppleFileAttributePolicy` (purpose `emergencyKit`) to a URL in a
     directory the test made, checks the page, then writes again to the same URL and checks that it throws and the page
     is unchanged (staging twice under one scripted name would throw at the sub-folder, before the write); the
     screen-model test that read the options (`EmergencyKitScreenTests.swift:77-79`) checks instead that the model
     stages with purpose `emergencyKit`.

     **The contents are borrowed**: the implementation reads them once, writes them through
     `SecureBytes.withMutableDataCopy` (`SecureBytes.swift:174-183`, whose copy is zeroed in the object itself on
     return, the Z126 property, `AdversarialSecureCopyTests.swift:14`) with `NSData.write(to:options:)`, so no bridged
     `Data` copy is made, and never keeps a reference. **The caller owns the buffer and zeroises it when it no longer
     needs it**, not after every call: `EmergencyKitModel` in a `defer` around its `stage` call; the export at
     `discardFile()` (`ExportModel.swift:223-228`), as today, because it keeps `contents` until then and stages the same
     buffer again after a cancelled save (`finishSaving(saved:)` discards only once saved, `:209-212`), and a zeroised
     `SecureBytes` traps when read, on purpose. The export already holds its plaintext in `SecureBytes`
     (`ExportModel.swift:85`), so its `Data(contents)` copy (`:200-202`) goes. **The Emergency Kit keeps its wipe**
     (Z84, Z134). Today the only wiping path is `EmergencyKitDocument.write(_:to:options:)`
     (`EmergencyKitDocument.swift:36-40`, which resets its `NSMutableData` on exit) over a buffer reserved up front so
     it never reallocates (`renderCapacity`, `:42-45`); `pdf(for:)` (`:31-33`) returns an unwiped bridged `Data` and is
     documented as for tests and previews. Slice 4b replaces both with `pdf(for:) -> SecureBytes`: it renders into the
     same reserved `NSMutableData` and hands it to a new `SecureBytes(wiping: NSMutableData)` in `SecureMemory`, which
     copies the bytes out inside `SecureMemory` (no bridge to `Data`) and resets the object itself, so a reference
     anything else kept sees zeros, as `withMutableDataCopy` does in the other direction. `EmergencyKitModel` stages
     that buffer and zeroises it in the `defer`. What stays beyond reach is what it is today: Core Graphics' and Core
     Text's own copies while drawing. *Rejected*: a scoped `withPDF(for:) { … }` handing the `NSMutableData` to the
     body, which keeps the renderer's wipe but makes `StagingFiles` take an `NSMutableData` (or a bridged `Data`, whose
     copy behaviour is the question) while the export hands it `SecureBytes`; one borrowed type for both purposes is
     simpler to hold to a contract. The wipe is an adversarial obligation from slice 4b: "Adversarial: Emergency Kit
     staging" (core, every platform) checks that `SecureBytes(wiping:)` zeroes an `NSMutableData` a second reference
     holds (the retained object keeps the length it had, non-zero, and every byte of it is zero, compared with a zero
     array of that length as `AdversarialSecureCopyTests.swift:23-24` does), that `EmergencyKitModel` zeroises the PDF
     after `StagingFiles` returns and after it throws, and that the common `StagingFiles` writes exactly the bytes and
     keeps no reference; its Apple half, "Adversarial: Emergency Kit staging, renderer" (`darwin:`, whole-file guarded),
     checks that the renderer's own buffer is zero once `pdf(for:)` returns, through a `package` overload,
     `pdf(for:observingBuffer:)`, whose closure parameter is handed the renderer's `NSMutableData` before it is wiped;
     the test's observer records the buffer's length then and keeps a reference, and after the call checks that the
     retained object still has that same, non-zero length and that every byte is zero (an object emptied to length zero,
     its old bytes freed unwiped, would pass an "every byte is zero" check with no bytes to check). `pdf(for:)` calls
     the overload with a closure that does nothing. It is a parameter, never stored state: a stored hook would need
     `nonisolated(unsafe)` or `@unchecked`, which `assert-unsafe-confined.sh` refuses outside `SecureMemory`. Slice
     4b lists it in `test_hooks` and its definition and its one call in `hook_lines`, the call in `pdf(for:)`
     **required** as `stage`'s call of `writeExclusively` is (above): the test calls the overload directly, so only that
     floor pins that `pdf(for:)` renders through it and wipes. Today no test checks the wipe at all: "Emergency Kit
     PDF"'s `written()` (`Tests/WatchwordAppleServicesTests/EmergencyKitDocumentTests.swift:26-41`) checks the write
     path and `withoutOverwriting`, and keeps its exclusive-creation check over `writeExclusively` (above).
     - *As built, where the text above left a choice.* `apply` marks the folder at every `stage`, and each sub-folder
       before its file exists; its failure makes `stage` throw, where the flag was best effort before and set only on
       the folder. The staged file is announced and created with its class and is **not** passed to `apply`: that could
       only set the same class again, and since nothing does, the manual case sees the class the file was *created*
       with. The common services' run is the whole contract, not the obligations the adversarial suite leaves, so that
       the `contract-ran:` line stands for all of it. The contract's subject carries its `FileCreationAudit`, which
       takes a purpose for directories beside the files'. The floor is a third list in `assert-unsafe-confined.sh`,
       `required_lines`, which also has the lines that create a file with the policy's options. The QR code is made
       before the page is begun: nothing after that fails, so no page can be left half drawn and unwiped.

3. **`WatchwordAppleServices`** (`WatchwordPlatform` until slice 4a renamed it, with its test target): Apple only.
   `SystemKeychainStore`, `LocalAuthenticationGate`, `CoordinatedFileSyncTransport`, `CloudKitTransport` with
   `SystemCloudKitDatabase`, `URLSessionTransport` (the shipped `HTTPTransport`, below), `AppleFileAttributePolicy`, and
   the production composition (D2). Each service implements a port (the core's, or one the common services declare) that
   also has a portable implementation (in the common services, the core's in-memory set or `WatchwordLinuxServices`), so
   the code above it is testable on Linux. Two members implement no port and have no Linux counterpart: the Emergency
   Kit PDF renderer (`EmergencyKitDocument.swift`, which hands over `SecureBytes` for `StagingFiles` to write, above)
   and `AppContainer` (the App Group path), Apple-only helpers the app calls directly. Neither decides anything the core
   should (the kit's contents are the core's `EmergencyKit`); a port for the PDF is not worth its cost while nothing
   else renders one.
4. **`WatchwordLinuxServices`** (built in slice 4b-2 with its first member, `NoFileAttributePolicy`;
   `CorelibsURLSessionTransport` in 4b-4, `EmulatedKeychain` in 5b): the implementations a Linux build uses
   where neither the core's in-memory set nor the common services apply. It holds `EmulatedKeychain` with the biometric
   enrolment it models (D4), the `FileAttributePolicy` no-op and the test transport over corelibs' `URLSession` (below);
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

**The network: a thin `HTTPTransport` port, the client's logic in the core** (built in slice 4b-4; the rule and the
behaviour are `02-architecture.md` §13.8's). corelibs keeps `URLSession` in `FoundationNetworking` and lacks parts of it
(no `bytes(for:delegate:)`, no `tlsMinimumSupportedProtocolVersion`, a read-only `waitsForConnectivity`, probed on Linux
Swift 6.4.1), so one client over `URLSession` for both platforms would need an import shim, which D8.1 refuses. The
network is therefore three parts:

- *`HTTPTransport`* (`Sources/WatchwordHygiene/HTTPTransport.swift`), a core port beside `HTTPClient`:
  `func send(_ request: HTTPTransportRequest) async throws -> HTTPResponse`. Its types are the core's own plain values
  and name nothing from `FoundationNetworking`. `HTTPTransportRequest` holds the method, the `HTTPSURL`, the header
  fields in order, the idle timeout and the most body bytes to read, never less than none. **It has no body**: no
  request of ours has one, so there is nowhere to put one, and the contract checks that none is sent. Its initialiser is
  `package`, so only the package makes one. **A redirect is returned as a response, never followed.** The size bound is
  the transport's to keep, because only it sees the bytes arrive: it stops one byte past the limit and throws. **The two
  checks of a URL are the request's own functions**, so that each transport asks and none writes them, and both are
  tested on Linux: `foundationURL()`, the URL to open, which throws `invalidRequest` unless it is `https`, the constant
  host and no port, and `isAnswered(from:)`, whether an answer's URL is `https` with that host, port, path and query and
  names no user. **Its errors
  are `HTTPTransportError`**: `responseTooLarge`, `unexpectedResponse` (not HTTP, or not over `https` from the URL
  asked) and `invalidRequest`. Anything else the loading system throws (its idle timeout, a lost connection,
  `CancellationError`) passes through unchanged. **One call sends one request at most**: a transport never tries again,
  whatever the answer or the error, and sends nothing if its task was cancelled first, which it asks before anything
  else. What a platform's loading system may have added by the time a stub sees the request is a **documented constant
  of the transport**, not a declaration (`URLSessionTransport.platformAddedHeaders`, `Accept` and `Accept-Encoding`;
  empty for the Linux transport), which the header obligation allows, so the obligation is met, not declared `unmet`
  (D2: an `unmet` declaration that passes fails the run). It is what a stub can see, not every header that goes out:
  CFNetwork adds `Host`, `Connection` and others after that, where no test here looks.
- *`TransportHTTPClient`*, the one production `HTTPClient`, in `WatchwordHygiene` over any `HTTPTransport`. It holds
  everything that decides: the limits and their clamping, the overall deadline (injected), the request it hands over
  (exactly the caller's headers, by name, `User-Agent: Watchword` if none, `Accept-Language: *` if none, nothing else),
  a second check that the body is within the limit, and the errors (`TransportHTTPClientError`). It maps the port's
  errors case for case, its own size check to `responseTooLarge` and its deadline to `timedOut`, and lets every other
  error through unchanged, since the hygiene clients treat every thrown error alike, as "try again later", and keep
  nothing of it (a `URLError` can name the URL). It performs no I/O, so it is core, and it is in `WatchwordHygiene`
  because that module declares `HTTPClient` and its two clients send through it. A module of its own would hold one
  type. **One `Limits` by construction**: the client makes its transport, `TransportHTTPClient(limits:over:)` taking
  `(Limits) -> any HTTPTransport`, so the session's resource timeout and the client's deadline cannot disagree, and
  `Limits`' fields are `let`, so a value outside the range cannot be made after the initialiser has clamped it.
- *The transports*, the only code that touches `URLSession`. **`URLSessionTransport`**, in `WatchwordAppleServices`, is
  what ships: `bytes(for:delegate:)`, the counting loop, `RedirectRefusal`, and its session's settings (ephemeral; no
  cookies, cache or credential storage; the limits as `timeoutIntervalForRequest` and `timeoutIntervalForResource`; TLS
  1.2 at least; `waitsForConnectivity = false`; no pipelining; at most two connections per host), `protocolClasses` set
  to exactly the stub's class in tests and otherwise left alone, and `httpAdditionalHeaders` and
  `connectionProxyDictionary` cleared, so nothing else goes into a request (a proxy the system configures still
  applies). Its configuration test asserts each setting, and it has no option that turns any of them off: the only Apple
  transport is the hardened one. **`CorelibsURLSessionTransport`**, in `WatchwordLinuxServices`, is a test transport for
  Linux runs: a session for each exchange, a data task whose delegate counts the body in
  `urlSession(_:dataTask:didReceive:)` and refuses redirects in the completion-handler form, its per-request state in
  `LockedValue` (below), and none of the Apple-only hardening, which corelibs cannot express (and
  `httpShouldUsePipelining`, which corelibs deprecates, is not set: `build:strict` builds with `-warnings-as-errors`).
  It imports `FoundationNetworking` unconditionally, under its file's whole-file `#if os(Linux)`.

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

*`LockedValue`.* `URLSessionDelegate` is `Sendable` on both Foundations, so the Linux transport's per-request state (the
byte count, the body, the continuation) cannot be a plain `var` in Swift 6; `@unchecked Sendable` is refused outside
`SecureMemory` (`assert-unsafe-confined.sh`), `OSAllocatedUnfairLock` is Apple-only, and `Mutex` needs macOS 15 and
iOS 18. The two test fakes that move under `Sources/` need the same (D7). So that state goes in **`LockedValue<T>`**, a
new primitive in `SecureMemory` (D8.2): a final class over `NSLock`, as `NonceLedger` already is
(`NonceLedger.swift:26`), with one API (`withLock`), `@unchecked Sendable` where that is allowed, no conditional, and
conformance tests of its own in `SecureMemoryTests`. Its signature is what makes the `@unchecked` sound, so it is fixed:
`final class LockedValue<T: Sendable>: @unchecked Sendable`, with `init(_ value: T)` and `func withLock<R: Sendable>(_
body: (inout T) throws -> R) rethrows -> R`. The guarded value and every result are `Sendable`, so nothing reaches the
state except inside the lock; `R: Sendable` rather than `Mutex`'s `sending` result, because the plain constraint is
checked the same way by every compiler that builds the package and nothing guarded needs to hand out a non-`Sendable`
value. *Rejected*: raising the deployment targets to macOS 15 and iOS 18 so `Mutex` serves, a separate decision; `if
#available` around `Mutex`, a platform fork (D8.1).

*What the stub cannot show.* A URL-loading class stands in for URLSession's own HTTP stack, so nothing that stack does
is seen: a cookie stored or sent, a header it adds, a compressed body decoded, a request it repeats on a lost
connection. The stub lets its answers be cached and records whether a kept one is offered with a request, but corelibs
keeps only its own stack's answers (given a cache and told to prefer it, it offered none), and whether Apple's
URLSession keeps and offers a stub's is not established. So "nothing is kept for the next request" is shown of the
transport's own code by the contract, and of the shipped session by the tests of its settings (`configuration()`) and
its request (`requestShape()`), on a Mac.

*Evidence that the split weakens nothing.* Every check and session setting of the client there was is in the core
client, the request's functions, the Apple transport's configuration or the contract, and the Linux runs show the first
two and the contract's teeth. What a green Linux run cannot show is the shipped transport: the Apple suites, "URLSession
transport" and "Adversarial: HTTP transport", must pass on macOS before the slice merges. So must the suites they
replace, "URLSession HTTP client" and "Adversarial: Apple adapters: HTTP client", with their assertions unchanged,
before the split and after it. Before: they passed on macOS in `main`'s CI, over the client as it was. After: they
passed on macOS over the new client and transport, beside the new suites (Mac run 52863151466), on a branch that adds
them to the split as they were, with a shim that gives the pair the old client's name and initialiser. That branch holds
tests only and is not merged; the division keeps each of their cases.

*Rejected.* **An import shim** (`#if canImport(FoundationNetworking)`) in the common services: a conditional in shared
code. **The client left Apple-only**: no conditional anywhere, but its logic tested on one platform and nothing HTTP run
on Linux. **No Linux transport**, the client's logic tested over the scripted transport alone: cheaper, but the contract
would meet one `URLSession` and the Linux job none. **The client's logic in the common services**: it performs no
effect, and D8.4 puts decisions in the core.

Under all of them, the **primitives** (D8.2): `SecureMemory`'s portable API, swift-crypto, the system's sources of
randomness, time, identifiers and waiting, and Foundation's values. `SecureMemory`'s system bindings
(`SQLiteConnection`, `KeychainBridge`, `LocalAuthenticationBridge`, `CoreGraphicsBridge`) are not primitives: they are
for the service modules only.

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
  dependency on `WatchwordLinuxServices`, so the manifest check cannot hold this: `assert-portable-core.sh` refuses an
  `import` its target does not declare (D8.1).
- **Test-only targets stay test-only, in the manifest and in the Xcode project.** Today
  `assert-no-dependencies.sh` refuses a non-test target depending on `WatchwordTestSupport`, and of the main package's
  products checks only that none offers `CSQLite` (its check of every product is the `Fuzz` package's); `yaml-audit.py`
  admits any `Watchword*` product (`PRODUCT`, `:395`) and refuses `WatchwordTestSupport` by name for every Xcode
  target (`:498`). Slice 4a added: no product of the main package contains `WatchwordTestSupport`,
  `WatchwordLinuxServices`, `WatchwordCommonServicesTestSupport` or `WatchwordAppleServicesTestSupport`; no regular
  target outside the four depends on any of them; and among the four only these edges exist, each named in the check:
  - `WatchwordTestSupport` → `WatchwordLinuxServices`;
  - `WatchwordLinuxServices` → the core, `SecureMemory` and `WatchwordCommonServices` (a regular target like any
    service, test-only by the product and Xcode checks);
  - `WatchwordCommonServicesTestSupport` → `WatchwordTestSupport` (for `ContractDeclaration`, the contract shape and
    `FileCreationAudit`), `WatchwordCommonServices`, the core and `SecureMemory`;
  - `WatchwordAppleServicesTestSupport` → `WatchwordCommonServicesTestSupport`, `WatchwordTestSupport`,
    `WatchwordAppleServices`, the core and `SecureMemory`.

  Test targets may depend on anything test-only. `yaml-audit.py`'s refusal names all four, and since slice 4b-2
  `WatchwordCommonServices`, which an app reaches through the factory alone. Each with `test:scripts`
  cases, among them a refusal of an edge not listed. (`WatchwordCommonServicesTestSupport` and
  `WatchwordLinuxServices` arrived in slice 4b-2, with the first things they hold.)
- The two test-support targets beside `WatchwordTestSupport`: **`WatchwordCommonServicesTestSupport`** (built in slice
  4b-2; regular, non-product, portable) holds what tests of the common services share and `WatchwordTestSupport` cannot
  name: the `FileAttributePolicy` contract and `RecordingFileAttributePolicy` (D1);
  **`WatchwordAppleServicesTestSupport`** (built in slice 4a, D7) holds the Apple fakes. The URL-loading stub,
  `StubURLProtocol`, names no service, so it lives in `WatchwordTestSupport` beside the `HTTPTransport` contract it
  serves (D7).
- The manifest half is in `assert-no-dependencies.sh` (target dependencies from the dumped manifest; slice 4a), which
  also refuses a regular target that no layer names; the source half is `.github/scripts/assert-portable-core.sh`
  (D8.1, D8.6; slice 4d). Both have `test:scripts` cases, and `mise run audit` runs both.

**Why the common services are not core.** They perform effects, the core performs none but through ports (D8.3), and an
effect is what a proof or a translation cannot carry: a port to Lean or verified Rust would take the core and write its
own edge. The common services are that edge for Swift: SQLite through a C binding, files through `FileManager`. Keeping
them out of the core also keeps `SecureMemory`'s system bindings out of the core's dependency graph. The more of the
stores' semantics move into the core (D8.5), the smaller this module gets: ideally statements in a transaction and files
in a directory.

*Why.* Adapters inside core modules are why the Linux suites are absent rather than red, why `WatchwordSync` "imports
only Foundation" yet depends on the unsafe module, and why a portable port's contract cannot live in
`WatchwordTestSupport`. A rule nobody checks drifts: three adapters lived in core modules while the written rule forbade
it.

*The name.* `WatchwordAppleServices`, not "MacOSServices": it ships in the iOS app and both AutoFill extensions too.

*Rejected.* **Adapters in `Apps/`**: ADR 0001's milestone-2 amendment already rejected it, since no package gate would
build them. **One service module for every platform**: an Apple-only file in it is compiled out on Linux, which is the
"absent, not red" problem again, one level down. **The common services in the core**: above. **Narrow platform
conditionals in the common services**: each would be a line tested on one platform only, and the file attributes they
set are a policy the Apple services can supply through one thin port. **A port per Foundation type** (`FileManager`,
`Date`): a port is shaped by what the core needs (a staging folder, a record store), not by the library under it;
Foundation's values (`Date`, `Data`, `URL`) stay usable in the core.

### D2. One contract per platform-facing port, run against every implementation

**Definitions.**

- A **platform-facing port** is a protocol the core declares, or a thin port a service module declares (D1:
  `FileAttributePolicy`, in the common services), whose production implementation performs an effect through an
  operating-system or platform service (storage, the Keychain, biometrics, the network, a cloud, the file system, a
  system registry), now or as planned. Contracts now: in slice 4b, for the ports it adds, `HTTPTransport`,
  `FileAttributePolicy` and `StagingFiles`, and in slice 4c `RecordStore` and `SyncStateStore`, and in slice 5a
  `SharingStateStore`, `VerifiedContactStore`, `DeviceLocalStore` and `SyncStoreMarker` and in slice 5b `KeychainStore`,
  `BiometricGate` and `DeviceKeyStore` (all built); and the existing `SyncTransport` and `BandTransport`. **Contract
  with its first platform implementation**, in the same pull request: `BandStateStore` (its first persistent store);
  `CredentialIdentityPublisher` (its `ASCredentialIdentityStore` service); `KeyBundleDirectory`, `SharingBoard` and
  `ShareAccessControl` (their CloudKit services). An Apple implementation of a core port lives in
  `WatchwordAppleServices`, never in `Apps/`, so every gate covers it. **A port and its contract land in the same pull
  request**: `FileAttributePolicy` and `StagingFiles` arrive with theirs in slice 4b.
- **Not platform-facing**, so no contract: ports the core implements itself (`SyncKeyring`, `RecordMerger`,
  `ItemSealer`, `BandKeyring`, `BandRecordMerger`, `WriteJudge`, `CredentialVault`, `SiteDirectory`, `LockSensitive`;
  `PwnedRangeCache`, whose persistent form is a core decorator over `DeviceLocalStore`; and, from slice 4b,
  `HTTPClient`, whose one production implementation, `TransportHTTPClient`, is core logic over `HTTPTransport` and is
  tested by the client's own suites on every platform), the `StorageFailure` marker, and the clocks (`WallClock`,
  `AutoFillClock`), whose system implementations are primitives (D8.2). `CloudKitDatabase` is not a core port but a seam
  inside one Apple service, below the `SyncTransport` contract: `CloudKitTransport` runs that contract over
  `FakeCloudKitDatabase`, named as such in its run, and the real database only in the live test of the follow-ups. A
  double below a service is not an implementation standing in for another; it is the service's own test seam.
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
    (`Apps/Shared/UITestPeer.swift:352`) doubles `HTTPClient`, which is not contracted (above), so it is no conformer to
    list. A double that claims to model a platform is not a double: it is a Linux stand-in, and lives in
    `WatchwordLinuxServices` (as `EmulatedKeychain` does).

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
- **An obligation an implementation cannot meet is declared, never skipped silently** (built). A declaration is data in
  the contract run: a `ContractDeclaration` value naming the port, the implementation, the obligation and its kind,
  `unmet(reason)` or `manual(case)` (a case in `docs/manual-tests/`, by its file's name); an obligation with none is
  met. The first is `CloudKitTransport`'s: it cannot hand over a second copy of a name (`heldCopies`), since a record
  name is unique in its zone. The parameter that says how `heldCopies` is run has no default, so a run plants copies or
  declares. The second is the Apple policy's protection class (`classReadsBack`, `manual`, D1), and its parameter has no
  default either. The third is the Linux transport's reported redirect (`refusesReportedRedirect`, `unmet`, D1). Slice
  5b added the Keychain's: an enum names the obligations that need a person or a state of the device, and a run answers
  each, checked or declared (D4). The run prints one line per declaration, in a fixed format: `contract-declared: <Port>
  <Implementation> <obligation> <unmet|manual>: <reason or case>`. The first three fields are identifiers
  (`[A-Za-z_][A-Za-z0-9_]*`, no spaces, dots or angle brackets), so after the `contract-declared: ` prefix the line
  splits on single spaces up to the next `: `, and the reason or case is free text after it. **The implementation field
  always names the conforming type under test**, by its declared name (`CloudKitTransport`, `DeletionRecordingStore`,
  `URLSessionTransport`), never what it was built over: the suite that runs it says that (`CloudKitTransport` over
  `FakeCloudKitDatabase`, a decorator over `InMemoryRecordStore`). An obligation is the name of its function in the
  contract, one that the contract's `findings` calls. `ContractDeclaration`'s initialiser refuses a field that is not an
  identifier and a reason that is not one line, so a malformed line cannot be printed; it and the evidence line take the
  implementation as a type, never as text. An `unmet` obligation is still run, inside `withKnownIssue` as the suites
  already do for tracked gaps (Z15, Z16, Z49), and **the run fails if it passes**: a stale declaration is caught, not
  kept. Where the failure is a trap that would end the test process (corelibs' reported redirect, D1), the obligation is
  run as an exit test that also matches the trap's message on standard error (`observing: [\.standardErrorContent]`),
  which works on Linux Swift 6.4.1 (probed against that very trap), so a fixed toolchain, or a different trap, still
  fails the run. A `manual` one is not run.
- **No environment skipping.** No contract run an entry stands for is gated by `.enabled(if:)` or a runtime probe (a
  second run against the real service, `realCloudKit`, is opt-in, and prints neither line). Whether an implementation is
  run in a given process is a fact of the build, not a decision at run time: an implementation that cannot be
  instantiated in some runner (`SystemKeychainStore` in an unsigned process) is not "skipped" there; its contract run is
  compiled only into the bundle that can run it (D4), and `04-test-plan.md` records where each implementation runs, from
  the slice that adds the run. No implementation stands in for another: every `.sqlite` case of a contract is the SQLite
  store, on both platforms.
- **Tripwire** (built in slice 4b-1; each later slice adds its contracts' entries):
  `mise-tasks/test/contract-runs.txt`, which the `test` task holds to the run's output and to the sources
  (`contract_runs.py`). A contract is an `enum <Port>Contract` in a test-support module. Every contract run
  writes one evidence line when it starts, to standard error in one write (standard output is another pipe, which may be
  read in the middle of a line) that begins with a line break, for the line before it may have ended without one
  (`04-test-plan.md` §2), `contract-ran: <Port> <Implementation>` (the same identifier rules as a
  declaration, the implementation the conformer under test), and the file holds one entry per line, each with a
  **location** first:
  - `<location>: run <Port> <Implementation>`: matched by at least one `contract-ran:` line at that location (a
    conformer run over two inner implementations prints two);
  - `<location>: exempt <Port> <Implementation>: <reason>`: a conformer that compiles there but is not run there (a
    test double that does not run it, a decorator that cannot), matched by the absence of a `contract-ran:` line;
  - `<location>: contract-declared: <Port> <Implementation> <obligation> <unmet|manual>: <reason or case>`: matched by
    the identical printed line.

  The locations are `any:` (every `swift test`), `darwin:` (`swift test` on Apple platforms only), `linux:` (`swift
  test` on Linux only), `keychain-host:` (the signed `app:test-keychain` run) and `app:` (an app suite). **A conformer's
  locations follow from where it compiles**: `any`, since `swift test` builds every module on both platforms, narrowed
  by the guards around it (a file of `WatchwordAppleServices` under `#if canImport(CloudKit)`: `darwin`;
  `CorelibsURLSessionTransport`'s `#if os(Linux)`: `linux`); a conformer in `Apps/` is `app`. The check reads those
  conditions, and refuses one it does not know rather than guess. It needs one entry, `run` or `exempt`, for each of
  those locations, plus `keychain-host` where its contract run is compiled only into the signed host
  (`SystemKeychainStore`, D4). The unfiltered `test` task checks the `any:` entries, the `darwin:` ones on Darwin and
  the `linux:` ones on Linux; `app:test-keychain` checks the `keychain-host:` ones; an `app:` entry is checked by
  `app:test` when the app runs a contract, and is otherwise `exempt`. Until `app:test` checks anything, the list may
  hold no `run` at `app:`: it would be believed for nothing. `app:test-keychain` does check (slice 5b: `contract_runs.py
  --platform keychain-host`, over the signed run's output). `keychain-host:` takes `run` entries and their declarations
  only, and each beside an entry for where the type compiles: `SystemKeychainStore` is `exempt` at `darwin:`, with that
  reason. The file is complete for the ports that have a contract: every implementation is `run` where it compiles, but
  for doubles of `WatchwordTestSupport`, two decorators that ship, `ReadOnlyRecordStore` and `AuthenticatedSyncState`,
  and the extension's two refusing ports, `AutoFillKeychain` and `RefusingDeviceKeyStore`, all `exempt` with their
  reasons. The entries of the ports slice 4b adds include:

  ```text
  any: run HTTPTransport ScriptedHTTPTransport
  darwin: run HTTPTransport URLSessionTransport
  linux: run HTTPTransport CorelibsURLSessionTransport
  linux: contract-declared: HTTPTransport CorelibsURLSessionTransport refusesReportedRedirect unmet: <reason>
  any: run FileAttributePolicy NoFileAttributePolicy
  any: run FileAttributePolicy RecordingFileAttributePolicy
  darwin: run FileAttributePolicy AppleFileAttributePolicy
  darwin: contract-declared: FileAttributePolicy AppleFileAttributePolicy classReadsBack manual: file-protection
  any: run StagingFiles FileStagingFiles
  ```

  A filtered run (`test --filter`, `test:adversarial`, `test:long`, the failed-test re-run) checks nothing, as the
  adversarial-suite check already does under a filter (`mise-tasks/test/_default`). A conformer is *found* by a scan of
  `Sources/` and `Apps/` for a `class`, `struct`, `actor`, `enum` or `extension` declaration whose inheritance clause
  (joined across lines) names a contracted port, or a protocol (its `where Self:` clause included), type alias or class
  through which it does; an extension that adds the conformance counts. Two conformers of one name are refused, since
  the output names a type alone, and so is a conforming type that is not named in ASCII letters, digits and underscores
  (`Café`, `[UInt8]`). A conformance that a macro writes is not seen. The task fails when a conformer lacks an entry for
  one of its locations, when a `run` entry has no `contract-ran:` line at its location (or an `exempt` one has one), or
  when the printed declarations differ from the list, so a new implementation or a new declaration is a reviewed diff.
  `test:scripts` cases cover each refusal.
- **Required where it compiles.** A run that one platform compiles out must still be missed loudly on that platform,
  so **every suite in a whole-file-guarded file, in any target**, declares a `@Suite` of its own with its own display
  name, and each is on a list read by the unfiltered `test` task, with a location:
  - adversarial suites in `adversarial-suites.txt`, whose checker (`adversarial-suites.sh`) knows `linux:` beside
    `darwin:` and reports a suite of the other platform as not required;
  - every other such suite in `mise-tasks/test/required-suites.txt` (built), as `<location>: <target>.<type>`, the name
    the run's xUnit files give it, read only by the unfiltered `test` task (never `test:adversarial`, which filters to
    its own target). A suite counts as run when a test of it ran and none was skipped: the console says `Suite "…"
    passed` for one whose tests are all disabled, so the files are read instead (`rerun.py required`). They call a test
    that cancels itself passed, so `assert-unsafe-confined.sh` refuses `Test.cancel`. `, may skip <test> ...` after the
    location names the tests that may be skipped, never all of a suite, and `test:scripts` holds the names to the tests
    that state a condition (the real CloudKit needs a signed process). The list holds
    `linux: SecureMemoryTests.SQLiteVersionTests` (D3) and a `darwin:` entry for each non-adversarial suite in a
    whole-file-guarded test file (all in `WatchwordAppleServicesTests`); `test:scripts` fails if the two lists and
    the suites `Tests/` declares differ, either way. Each slice adds its own, as 4b did for
    "Apple file attribute policy", "URLSession transport" and, at `linux:`, "corelibs URLSession transport"; 5 adds
    the composition's smoke path;
  - contract runs by their `contract-ran:` lines, above.

  So a guard that compiled a file out where it should run (a `#if canImport(UIKit)` where `canImport(Darwin)` was
  meant) fails the run, rather than leaving a suite green with fewer tests.
- **Where each runs.** On Linux (`swift test`): every contract against the in-memory implementations, the common
  services (real SQLite, the real file system) and the Linux services. On macOS (`swift test`): the same, except the
  Linux transport, plus each Apple service that can run unattended: `CoordinatedFileSyncTransport`, `CloudKitTransport`
  over `FakeCloudKitDatabase`, `LocalAuthenticationGate`'s CI-safe subset, `AppleFileAttributePolicy` (the contract, and
  its purpose mapping for the iOS and the macOS family) and `URLSessionTransport`. The CI-safe subset is
  environment-free, the same on a runner and on a developer's Touch ID Mac: two calls agree, and an `.enrolled` answer
  carries a non-empty domain state; no obligation expects a particular answer for the machine. That a change of
  enrolment changes the answer is declared `manual`. The `HTTPTransport` contract runs against a URL-loading stub, never
  the network: `ScriptedHTTPTransport` everywhere; `URLSessionTransport` on macOS from the Apple services' test target,
  every obligation met (what URLSession adds below it is its documented `platformAddedHeaders`, which the header
  obligation allows, not a declaration); `CorelibsURLSessionTransport` on Linux from
  `Tests/WatchwordLinuxServicesTests/HTTPTransportContractLinuxTests.swift`, one whole-file `#if os(Linux)` on the
  allowlist, with `refusesReportedRedirect` declared `unmet` and run as an exit test. The client's logic,
  `TransportHTTPClient`, runs on both from `WatchwordHygieneTests` over `ScriptedHTTPTransport`. `SystemKeychainStore`
  runs the Keychain contract only in the entitled `WatchwordKeychainHost`'s contract bundle (`app:test-keychain`, local,
  signed; D4); CI keeps its unentitled error-mapping test. The contracts of the three ports about the Keychain run over
  their portable implementations from `WatchwordKitTests`, and `LocalAuthenticationGate`'s from
  `WatchwordAppleServicesTests`.
- **One production composition** (built in slice 4b-2, `stagingFiles` in 4b-3, `HygieneOptions.limits`
  in 4b-4). `WatchwordAppleServices` exports a single composition factory that every
  production construction in `Apps/` goes through, from both of `AppEnvironment`'s branches and from the views:
  - *Its entry points*, in this shape:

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

    `services(container:keychainService:keychainAccessGroup:configuration:hygiene:)` builds `SystemKeychainStore` itself
    (`AppEnvironment` constructs it today, `:121-127`), `LocalAuthenticationGate`, the SQLite stores,
    `AppleFileAttributePolicy` for the family it was compiled for, the `AppContainer` stores (`FileDeviceLocalStore` at
    `Sources/WatchwordAppleServices/AppContainer.swift:34`, `FileSyncStoreMarker` at `:43`), and, when `hygiene` is
    given, `HygieneSettings` from it: `HygieneOptions.settings(over:localStore:)`, in the core, builds
    `TransportHTTPClient` over the transport it is given a maker of (`URLSessionTransport.init(limits:)`), both from the
    options' one `TransportHTTPClient.Limits` (D1, *The network*), with that same `FileDeviceLocalStore` as its local
    store. It takes plain options because the settings carry services: `VaultConfiguration.hygiene` is a
    `HygieneSettings?` (`Sources/WatchwordKit/VaultSession.swift:33`) whose fields and initialiser require an `http: any
    HTTPClient` and a `localStore: any DeviceLocalStore` (`VaultSession+Hygiene.swift:12-15`, `:36-49`), so an app that
    built them would construct services outside the factory. `HygieneOptions`' defaults are `HygieneSettings.init`'s
    (`VaultSession+Hygiene.swift:36-40`), the user agent apart, and the `Limits`' own; the options keep values as given,
    and the cache's capacity and byte bound are clamped once, by `HygieneSettings.init` (`:47-48`) when the factory
    builds the settings, so neither the options nor the factory clamps them again. The factory throws if the
    `configuration` it is given already holds `hygiene`, and sets it itself. Of the SQLite stores it builds the record
    store alone, since production does not sync or share yet. Sync follows the same rule when production syncs
    (milestone 3's open work, `AppEnvironment.swift:20-21`): `SyncSettings` carries its state store and transport
    (`VaultSession.swift:53-56`), so it is never passed in; the factory gains a `sync: SyncOptions?` parameter of plain
    values (which transport, its container or folder, the `SyncConfiguration`) and builds `SyncSettings` over
    `SQLiteSyncStateStore` beside the record store and the transport named, both entry points growing alike.
    `stagingFiles(temporaryDirectory:)` returns only the staging files, over `AppleFileAttributePolicy`, in a folder
    under the directory it is given: the app passes `FileManager.default.temporaryDirectory`, as
    `StagingFolder.standard` does today (`StagingFolder.swift:26-31`), and the composition test a directory of its own,
    so it never touches the real `$TMPDIR/Watchword Staging`. It builds no sweeper: `StagingSweeper` is `@MainActor` and
    registers with the app's `LockSignal` (`StagingFolder.swift:149`), so the app keeps building it, over the factory's
    staging and with `locks:`, as `AppModel` does today (`Apps/Shared/AppModel.swift:82`). `AppEnvironment` sweeps
    through it before choosing a branch, and the `--uitest` branch keeps its in-memory ports (`InMemoryRecordStore`,
    `InMemoryKeychainStore`, `UnavailableBiometricGate`, `AppEnvironment.swift:82-109`) and takes only its staging from
    it, since the UI export tests stage files and that branch may construct neither the Apple implementation itself nor
    the Linux no-op (which no Xcode target links). The Keychain-taking `services` compiles only in `DEBUG`, so no
    Release build can compose a vault over a Keychain other than the system's; in the package it serves the composition
    test below, and `Apps/` never calls it (the scan below names it).
  - *The core's defaults go; callers inject* (built). `staging: StagingFolder = .standard` in `ExportModel`
    (`Sources/WatchwordPresentation/ExportModel.swift:90`) and `EmergencyKitModel` (`EmergencyKitModel.swift:43`),
    `StagingFolder.standard` itself (`StagingFolder.swift:31`), and `StagingSweeper`'s `init(folder: StagingFolder =
    .standard, ...)` (`:149`).
  - *The app's call sites take the factory's service* (built, through one `AppEnvironment.stagingFiles`).
    `StagingFolder.standard.sweep()` at `Apps/Shared/AppEnvironment.swift:80` (before the `--uitest` branch) and
    `Apps/macOS/PlatformLifecycle.swift:93`; `ExportModel(context: context)` at `Apps/Shared/ExportView.swift:29`;
    `EmergencyKitModel(...)` at `Apps/Shared/EmergencyKitView.swift:22`; `AppModel`'s
    `StagingSweeper(locks: lockSignal)` (`Apps/Shared/AppModel.swift:82`), which gains the factory's staging.
  - **The rule**: in `Apps/`' app and extension targets (test bundles excepted), no code constructs a service of
    `WatchwordAppleServices` or `WatchwordCommonServices` except through the factory; the core's in-memory ports in the
    `--uitest` branch, and `StagingSweeper`, a core type, are not services. The AutoFill extensions open the vault
    through `AutoFillServices.openVault` (`Sources/WatchwordAppleServices/AutoFillServices.swift`), in the same module:
    its session is of another role, over a store that is read and never created, so it takes no policy and needs nothing
    the factory makes. So the factory is the only constructor of `AppleFileAttributePolicy` and of
    `URLSessionTransport`; a shipped binary cannot be composed with a Linux stand-in (no Xcode target links
    `WatchwordLinuxServices`, D1), and the only Apple transport is the hardened one. `assert-portable-core.sh`
    refuses, in `Apps/`, every use of a type the service modules export but for its static members, and any call of the
    `DEBUG` entry point (`services(container:keychain:`), outside the test bundles' sources.
- **The composition is exercised** (slice 5c). A macOS package test in the Apple services' test target builds it through
  the `DEBUG` entry point with the real common and Apple services (SQLite, `AppleFileAttributePolicy`,
  `LocalAuthenticationGate`) in a temporary directory, `EmulatedKeychain`, and `stagingFiles(temporaryDirectory:)`
  under that same directory. It checks what the Apple policy leaves on disk on macOS, with nothing recorded by
  shipped code for the test: `isExcludedFromBackup` is set on the device-local store's directory and the staging
  folder, and not on the SQLite store (the Linux no-op sets neither). The protection class,
  which is the same on every file of the runner's Mac (`docs/02-architecture.md` §6), is
  left to the Apple policy's mapping test and the iOS manual case. It then runs a smoke path: create an account, save
  an item, lock, unlock with the password, read the item back. The smoke path is a Testing-free function returning
  what it found wrong, in `Tests/WatchwordAppleServicesTests/CompositionSmokePath.swift`, importing `Foundation`,
  `WatchwordKit` and `WatchwordAppleServices` only, so the entitled host can compile it a second time as it does the
  Keychain contract (D4): its path joins `OUTSIDE_SOURCES`, and `WatchwordKeychainContractTests` runs it through the
  production entry point, given a temporary directory and the host's own access group, so the factory builds
  `SystemKeychainStore` itself (local only). Its suite, "Production composition", is listed `darwin:` in
  `required-suites.txt`. What it cannot cover: signing and entitlements (the App Group container, the Keychain access
  group in CI), real CloudKit and iCloud Drive, biometric prompts, and the app's own lifecycle, which stay with the app
  suites and `docs/manual-tests/`; and the data-protection class itself, which no file of the runner's Mac shows. That
  is the manual case
  slice 4b-2 added with the Apple policy's `manual` declaration, so the declaration never names a case that is not
  there: `docs/manual-tests/file-protection.md`, "Each file Watchword creates carries its purpose's protection class
  (iPhone and iPad)", listed in that folder's README. On an iOS device, from Xcode's debugger attached to a Debug
  build (`FileManager.attributesOfItem(atPath:)` and `.protectionKey` at a breakpoint, so nothing that reads them
  ships), it checks that the vault's files and the device-local files carry `completeUntilFirstUserAuthentication`, also after
  the person gave them another class (it is iOS's default, so finding it once shows nothing), a
  staged export `completeUnlessOpen`, a staged Emergency Kit `complete`, and the staging folder no class of its own.
  The composition test of slice 5c points at it rather than adding another.
- The macOS package leg keeps running the whole package suite, core included: on Apple platforms `Crypto` is
  CryptoKit and PBKDF2 is CommonCrypto, so the core's cryptography is itself a platform dependency, chosen at compile
  time (ADR 0006). The macOS-only work is the Apple services' contract runs and the app suites.

*Why.* A contract is the only way the same test reaches both sides; a fake's claims about a platform are worth what has
been run against that platform.

*Rejected.* **Per-implementation suites** (a `SQLiteRecordStoreTests` beside an `InMemoryRecordStoreTests`): they
drift, and nothing says which behaviours both promise. **Contracts in each test target**: a port used by two targets
gets two copies. **Skipping an obligation with `.enabled(if:)`**: a skip reads as "nothing to see" in a green run.
**Declaring an unentitled run `notRun`** at run time: it keeps a runtime decision about whether an implementation runs,
where a separate bundle makes it a fact of the build. **Making `WatchwordTestSupport` a product** so the Xcode bundle
can link it: `yaml-audit.py:498` refuses that product for every Xcode target, bundles included, so the bundle could link
it only by loosening the refusal that keeps it out of the app and extensions, and a product is also visible to any
package that depends on this one.

### D3. SQLite on Linux comes from mise, through one system-library module

Built. What the code does, and the rule it keeps: **on Linux the package has one SQLite, the build `mise.lock` names by
SHA-256; every repository path that builds or tests the package compiles, links and loads that one; a machine without it
stops with the command that installs it; and a build made outside those paths fails a test.**

- `mise.toml` names `conda:libsqlite` at **3.55.0**, Linux only (`os = ["linux"]`). On macOS the SDK's SQLite is used:
  it is what ships. `mise.lock` pins the package and its conda dependencies by URL and SHA-256 for `linux-x64` only:
  `libsqlite` under `[[tools."conda:libsqlite"]]`, and `libzlib`, `libgcc`, `libgomp` and `_openmp_mutex` under
  `[conda-packages.linux-x64.*]`. An install costs 0.6 seconds and 11 MB in a cloud session.
- **`mise install` installs it, and no task does.** `mise.toml`'s `[settings]` are `locked = true` and
  `task.run_auto_install = false`, for every machine. Without the first, mise 2026.9.11 rewrites `mise.lock` with every
  platform's build once it installs the library, which `audit:mise-lock` then refuses; without the second, a task
  installs whatever the machine lacks. `mise lock` still writes the lock, one tool at a time.
- One system-library target, **`CSQLite`**: `Sources/CSQLite/module.modulemap` and `Sources/CSQLite/shim.h`, with fixed
  contents (a `[system]` module over `#include <sqlite3.h>`, linking `sqlite3`), `pkgConfig: "sqlite3"`, no `providers`.
  `SecureMemory` depends on it with `condition: .when(platforms: [.linux])`, so the manifest stays free of `#if`.
  `SQLiteConnection.swift` is the only file that imports a C module for SQLite: `SQLite3` where it can be imported, and
  otherwise `CSQLite`, by a plain `#else`, so a platform that has neither fails to compile instead of losing the file.
  The stores never import SQLite themselves and carry no guard. Named `CSQLite`, not `SQLite3`, so it can never shadow
  the SDK's module on Apple platforms.
- **Tripwires, narrowed rather than relaxed.** `assert-unsafe-confined.sh` allows exactly those two files with exactly
  those bytes, and no C, assembly, module map or binary library anywhere else in the tree that git tracks or would add.
  `assert-no-dependencies.sh` refuses every build setting and whatever else it does not name in a target or package,
  since a linked library or a header search path needs no target of its own; and it allows target type `system` for
  exactly `CSQLite`, with `pkgConfig: "sqlite3"`, no `providers`, depended on only by `SecureMemory` under a Linux
  condition. And `assert-unsafe-confined.sh` refuses the words `CSQLite` and `SQLite3` in any code, `Tests/` and `Fuzz/`
  included, but the three lines of `Sources/SecureMemory/SQLiteConnection.swift` that import them, so nothing there can
  re-export the C API. The match is on text. That is wider than a pattern for import declarations and has no spelling to
  miss (an attribute, an access level, a scoped import, a qualified name). It matters: SwiftPM makes a system-library
  module visible to every target above its dependent on Linux (a target with no dependency on it compiles both `import
  CSQLite` and `import func CSQLite.sqlite3_threadsafe`), so without it any module could call SQLite's functions that
  take no pointer (`sqlite3_config`, `sqlite3_threadsafe`) past the `unsafe` grep and the strict build. `SQLiteValue`
  and `SQLiteConnection` are among the names the core may not use (D1, D8.6). Everything else stays refused, with a
  `test:scripts` case for each refusal.
- **Build and link.** conda's `lib/` also holds `libgcc_s.so` (a linker script over its own GCC's runtime), `libgomp`,
  `libatomic`, `libquadmath`, `libitm` and `libz`, and its `sqlite3.pc` says `-L<conda>/lib`, so both the link and the
  run would search all of them. So the build sees one directory of its own, `.build/sqlite-<digest>`, holding only
  `libsqlite3.so*`, a copy of `sqlite3.h` and a generated `sqlite3.pc` whose `Libs` and `Cflags` name those two. That
  directory is `PKG_CONFIG_PATH` (what the compiler and linker search) and the test binaries' run path (what the loader
  searches). Its name is a digest of what it holds, because the path is part of every compile command: a changed path
  rebuilds everything. Each run compares it, file for file, with the installed library and the `sqlite3.pc` it would
  write, and stops for one that is changed, missing or extra. A checkout whose path pkg-config would split, expand or
  cut short is refused. By `readelf -d` and `ldd`, a test bundle needs `libsqlite3.so.0`, finds it there, and takes
  every other library from the system or the toolchain. No `unsafeFlags` in the manifest: the linker flag is the
  script's, on Linux only. STRICT tables need 3.37 or later; the stores check no library version, so an older library
  fails at `CREATE TABLE … STRICT`, closed.
- **One script builds the package: `mise-tasks/swift.sh build|test <arguments>`.** It is a wrapper, not a helper to
  source, so a caller cannot take the environment and leave out the linker flag. Its callers are `build`, `test`
  (`test:adversarial` runs that), `build:strict`, `test:long`, `test:mutate`, `rerun.sh`, `fuzz` (the `Fuzz/` package
  depends on the root by path) and `cloud-setup.sh`'s warm-up build; a `test:scripts` case reads every script and fails
  on a `swift build`, `swift test` or `swift run` anywhere else. Without the library it stops before `swift` runs. On
  Linux it runs the Swift that `mise.lock` names (D5), not the first on `PATH`, and stops without that too.
  `cloud-verify.sh` has no fallback to plain `swift` for a session without mise: it stops with the instruction.
- **A test fails on any other SQLite.** The cloud image carries Ubuntu's `libsqlite3-dev` 3.45.1 and its `sqlite3.pc`,
  so there a build that misses the directory does not fail by itself. "SQLite version"
  (`Tests/SecureMemoryTests/SQLiteVersionTests.swift`) asserts that the loaded library's `sqlite_version()` equals a
  constant in its source, gated by no environment variable or runtime probe, and `audit:mise-lock` checks the constant
  against `mise.toml` and the file's code, line by line, with the test it knows, so the test cannot be emptied unseen.
  It sits under one whole-file `#if os(Linux)` that D8.1's allowlist will name; on macOS the version is the SDK's. It is
  the `linux:` entry of `required-suites.txt` (D2), so the guard cannot quietly compile it out on Linux.
- **`CSQLite`'s `pkgConfig` is evaluated on Apple builds too.** A system-library target depended on only under a
  condition that excludes the host still has its pkg-config file looked up, though its flags reached no compile or link
  line (seen on Linux, with a condition that excludes Linux; not on a Mac). On a Mac, Homebrew's file may answer. Two
  checks hold that none of it is used:
  - on macOS `swift.sh` shows SwiftPM a trap, a `sqlite3.pc` whose `Libs` name a library that does not exist, so a
    package build in which that target's flags reached the linker fails;
  - `mise-tasks/system-sqlite.sh` reads which libraries each binary of a build loads, and fails unless every SQLite
    among them is `/usr/lib/libsqlite3.dylib`: the test bundles at the end of an unfiltered `test`, where one of them
    has to load it, and the Release products in `app:release` and in `app:archive`, the extension included, where the
    app itself has to. It takes each architecture out with `lipo` and reads it alone with `otool -L`, because LLVM's
    `otool` shows one half of a universal binary even when told `-arch all`. It fails too for a binary it could not read
    whole, and for one that loads SQLite in one half only. The app check is in `app:release` and not `app:build`,
    because that is the task CI runs, and it already knows where its products are. Xcode is not shown the trap.

  Both have run on macOS 27 with Xcode 27.0 (Mac runs 51609834573 and 51609838582): the package linked beside the trap,
  and the test bundles and both Release apps load `/usr/lib/libsqlite3.dylib`. Those runs read one architecture of each
  binary, and do not say whether Homebrew's file was there to answer. The check of each architecture has run on
  universal binaries that LLVM's tools made on Linux, not on a Mac.
- **Two failure modes outside the tasks, both loud** (`09-cloud-sessions.md` §4). On a machine with no `sqlite3.h` the
  package does not compile, and the compiler reports the missing header from `Sources/CSQLite/shim.h`. On a machine with
  a system SQLite it compiles against that library, and the version test fails. The fix for both is the install command
  above, and the tasks.
- "Adversarial: Keychain item protection" has a file of its own,
  `Tests/WatchwordAdversarialTests/AdversarialKeychainItemProtectionTests.swift`, under one whole-file
  `#if canImport(Security)`, and stays `darwin:` in `adversarial-suites.txt`. "Adversarial: local vault store" has no
  guard and no prefix: it is required on both platforms.

*Why.* The SQLite stores are the code that ships; testing them on Linux means building them there. A module map is
the only route that keeps C declarations coming from SQLite's own header (no hand bindings), and mise pins the library
by version and hash where `apt` gives whatever the image carries (Ubuntu 20.04's 3.31 fails `STRICT`). No store test
needed a change to pass on the pinned 3.55.0: the record-store and sync-state contracts, the SQLite suites,
`sqliteAcrossRelaunch` and "Adversarial: local vault store" all run against it.

*Rejected* (the options considered):

- **A helper that prints the environment for each script to source.** Two things to pass on at every call, and a caller
  that forgets the linker flag still builds.
- **A. A `.systemLibrary` named `SQLite3`, from apt's `libsqlite3-dev`.** The shape chosen, but the name could shadow
  the SDK's module (not checked on macOS), and the library is unpinned.
- **B. `dlopen` and `dlsym` in `SecureMemory`.** Passes the grep tripwires but breaks the rule they state: about 22
  function signatures written by hand, checked by no header, so a mismatch is silent undefined behaviour; two code
  paths for one binding.
- **C. `@_silgen_name`/`@extern(c)` declarations.** Refused outright by `assert-unsafe-confined.sh`, as hand-written
  symbol bindings; `@_silgen_name` uses the Swift calling convention, wrong for C; `@extern(c)` needs an experimental
  feature.
- **D. Vendoring the amalgamation.** A quarter of a million lines of C under `Sources/` that no gate scans.
- **E. A pure-Swift Linux store.** No rule conflict, but the Linux tests would then exercise code that never ships,
  and `StoreChange`'s atomicity would be rebuilt on files.
- **F. SQLite on macOS only, made honest.** Drop the substituted case. The store that ships would go untested on Linux.

### D4. The Linux Keychain analogue is an emulation, test-only

Built in slice 5b.

- **`EmulatedDevice`** in `WatchwordLinuxServices` (D1), never in a product: one device's passcode, lock, biometric
  enrolment, the person at the prompt, and the items it holds. `EmulatedKeychain` and `EmulatedBiometricGate` are
  handles on it, so a test changes an enrolment in one place. It does to the items what `SystemKeychainStore` asks of
  the real Keychain: a locked device refuses a read with `interactionNotAllowed`; `.quickUnlockKey` is released only to
  a person the current enrolment recognises, and to nobody once that enrolment changes; with the passcode off every item
  goes and none is stored; none goes to the device a backup is restored onto. `FakeKeychain` and `FakeBiometricGate` are
  test controls over it (they count reads, script outcomes and fail on demand), and a session's two must share a device:
  one emulation, not two. `WatchwordTestSupport` depends on `WatchwordLinuxServices` for it; both are test-only, and
  `WatchwordLinuxServices` depends on no test module.
- **What it assumes.** What neither Apple's documentation nor the adapter shows, the contract leaves unstated or open,
  and the emulation marks "Assumed" where it does it: that a locked device refuses a write, allows a delete and still
  says of an item that is not there that it is not; that the Local Unlock Key cannot be stored with no biometrics
  available, and is kept and answered `biometryUnavailable` meanwhile; that an enrolment put back revives nothing; and
  the errors of refused stores. Where the session could end differently, the device is told which it is and the tests
  run over each: an **invalidated Local Unlock Key** is gone, or kept and refused (`EmulatedDevice.InvalidatedKey`), and
  the contract takes either. It is kept by default: the emulation does nothing for the session that the session must do
  itself, so a test that finds the key gone has shown who destroyed it. For the same reason a store of that key takes
  the old one away before anything can refuse it, as the adapter does.
- **`KeychainStoreContract`** encodes what the core relies on. Any process can check five obligations:
  `readsBackWhatWasStored` (an item never stored is `nil`, deleting none is no error), `keepsItemsApart` (by kind and by
  account), `replacesOnlyWhatIsThere`, `refusesToReplaceTheUnlockKey` and `isNeverAbsentWhileStoredAgain`. Six more,
  the `DeviceObligation`s, need a person or a state of the device: `releasesTheUnlockKeyToThePersonAlone`,
  `keepsTheUnlockKeyOfEachAccount` (stored over, deleted, and apart from another account's: reading it takes a person),
  `bindsTheUnlockKeyToTheEnrolment`, `refusesReadsWhileLocked`, `keepsNothingWithoutAPasscode` and `staysOnTheDevice`. A
  run answers each of those, `checked` with a device it can set or `declared`; there is no default. It runs on Linux and
  macOS against `EmulatedKeychain`, `FakeKeychain` and `InMemoryKeychainStore`, and against `SystemKeychainStore` in the
  entitled host, reached this way:
  - `WatchwordTestSupport` is not a product (`Package.swift`) and the Xcode bundles link only products, so the
    contract's source is **compiled a second time into the bundle**. It and the declaration type it uses
    (`ContractDeclaration`) are therefore self-contained: `public`, never `package`, importing `WatchwordKit`,
    `SecureMemory` and `Foundation` (not `Testing`, D2), and naming nothing else of `WatchwordTestSupport`. Their two
    paths are in `yaml-audit.py`'s `OUTSIDE_SOURCES`, with `test:scripts` cases; slice 5c adds the composition's smoke
    path (D2). The bundle's own driver, the Swift Testing suite that calls them, lives inside `Apps/`
    (`Apps/KeychainContractTests/`), where the bundle's other sources may.
  - **Two bundles, not a runtime probe.** `WatchwordKeychainTests` keeps the error mapping, which CI's macOS app leg
    runs unentitled. `WatchwordKeychainContractTests`, hosted by the same app, holds the contract run against
    `SystemKeychainStore` and is run by the signed `WatchwordKeychainTests` scheme only (`app:test-keychain`).
    `Watchword-macOS` names it in its build action, for testing, and not among its test targets: CI's macOS leg
    (`app:test macos`) compiles it, and no unsigned run reports the contract, as run or as skipped (`test:scripts` holds
    the spec to this). Every test in it requires the entitlement: the suite's initialiser, which Swift Testing runs
    before each test, does `try #require` on it, so an unentitled run fails every test, in whatever order they run, and
    none passes or skips. Beside the contract it holds what is the adapter's alone: an item stored again takes today's
    accessibility class.
  - `InMemoryKeychainStore` (Debug app builds only, `Sources/WatchwordKit/InMemoryPorts.swift`) cannot be swapped for
    the emulation, since no production target may link `WatchwordLinuxServices` (checked as `WatchwordTestSupport` is,
    `assert-no-dependencies.sh`): it runs the contract, meets `staysOnTheDevice` (it is memory) and
    `keepsTheUnlockKeyOfEachAccount`, and declares the other four device obligations `unmet`.
- **What the signed host can check.** Unattended: the first five obligations. Not unattended, anywhere: a biometric
  success or cancel, an enrolment change, a locked device, a device without a passcode, a restore from backup. For
  `SystemKeychainStore` those are declared `manual` and point at their cases in `docs/manual-tests/` (`quick-unlock` for
  the first three, `keychain-and-device-binding` for the rest). So the emulation's claims about the real Keychain become
  checked facts only as far as an unattended signed run reaches, and the rest is written down as such. The case for a
  new finger shows the app's answer, which the session gives before it asks the Keychain (`UnlockPolicy`); the one that
  adds a finger and removes it again leaves the app nothing to refuse by, and shows the Keychain's. On a Mac the key's
  access control also takes a paired companion (`biometryCurrentSet .or .companion`), which the enrolment does not
  govern: a limit of F5.3 there (`docs/02-architecture.md` §10), with a case of its own.
- **`BiometricGateContract`** asks that two answers agree, that an enrolment there is has a name (an empty one would
  match another empty one) and that a change of it changes the answer. **`DeviceKeyStoreContract`** asks that a device
  made has the ID its key commits to, one key for one device, signatures that verify under the key held, and that a
  deletion takes the key named and no other.
- **No production Linux secret store is written**, and "nothing unlocks on a boolean" holds in the emulation: its
  biometric path releases a key that the session still has to carry through the LUK, AUK and keyset chain.

*Why.* It is only used for testing. A real Linux store would add a weaker store that compiles everywhere, beside the
vault (ADR 0004's threat), with none of the Keychain's binding to the device, the passcode or the biometric enrolment.

*Rejected.* **A file-backed store** (0600 files under a 0700 directory): a plain-text Secret Key beside the vault, and
quick unlock as a file read. **Secret Service or the kernel keyring**: a native dependency, a module map, a session
bus a headless runner lacks, and pointer code in `SecureMemory` that no Apple job compiles. **`InMemoryKeychainStore`
as the Linux analogue**: it has no biometric or lock model, so the session's quick-unlock paths would go untested.

### D5. Swift on Linux comes from mise

- `mise.toml` names `swift` once, Linux only: `swift = { version = "6.4.0", os = ["linux"] }`. **The rule: Linux's Swift
  is the release of the Swift that CI's Xcode reports, and the two are bumped in the same pull request.** Xcode 27.0's
  `swift --version` on the `xcode-27` runner is "Apple Swift version 6.4 (swiftlang-6.4.0.…)", so the pin is 6.4.0. If
  an Xcode reports a release swift.org does not have, pin the nearest release of the same major and minor, with a
  comment on the pin's own line in `mise.toml` of exactly the form `# fallback: Xcode reports <major.minor.patch>`. Two
  checks keep the rule, both `mise run ci:swift-version`. The macOS package leg reads `mise.toml`'s `swift` line: with
  no fallback comment it asserts that Xcode's `swift --version` reports the pin exactly (major, minor and patch, from
  the bracketed number); with one, that Xcode reports exactly the version the comment records, so an Xcode bump without
  a Linux bump fails either way, and a stale comment does too. The Linux leg asserts that its own `swift --version`
  reports the pin exactly (swift.org names a `.0` release by two numbers, `swift-6.4-RELEASE`), and that the `swift` on
  `PATH` is the one `mise which swift` names: a runner's image may carry the same release, checked by nobody.
  `cloud-verify.sh` asks a cloud session the same of its own `PATH`, which a task cannot see: `mise run` puts mise's
  tools first. `audit:mise-lock` refuses a fallback comment
  whose major and minor differ from the pin's, or that names the pin itself. `.swift-version`, for tools that read it,
  follows the same rule, checked by `audit:mise-lock` below.
- mise's core `swift` backend verifies swift.org's detached signature with a key bundle compiled into mise
  (`src/plugins/core/swift.rs:127-137` at v2026.9.11). swift.org publishes no checksum, so `mise lock` records the URL
  only (`swift.rs:361-367`), and an entry's checksum is **BLAKE3** (`checksum = "blake3:…"`), not SHA-256. A URL-only
  entry installs, locked, with no hash check at all and leaves the lock as it was, so the checksum protects only once
  committed; a wrong one, or an entry for another `swift_platform`, is refused. Hence:
  - **The cross-check.** Whoever bumps the version downloads the tarball once, verifies it against Swift's one release key
    and the release the toolchain reports (`07-supply-chain.md` §3.3 names the key and the steps), computes its BLAKE3 digest (`b3sum`, the BLAKE3 authors' tool; on the bumping machine only, never in CI), and
    puts it in the entry by hand; `mise install --force swift` then checks mise's own download against it. The digest
    and the commands go in the pull request. No install that is not locked is part of a bump.
  - **A tripwire for the checksum**: `mise run audit:mise-lock` refuses a `mise.lock` in which an
    entry lacks a checksum (a `swift` entry without `blake3:`, a conda entry without `sha256:`), or in
    which `swift`, `conda:libsqlite` or a conda package (`[conda-packages.linux-x64.*]`) has an entry for a platform
    other than `linux-x64`. It refuses a table it has no rule for, a conda URL outside conda-forge's channel, and a
    conda package that `conda:libsqlite` does not name. It also checks the two version pairs that must move together:
    `.swift-version` against `mise.toml`'s `swift`, and the SQLite version test's constant against `mise.toml`'s
    `conda:libsqlite` (D3). `test:scripts` cases cover a URL-only `swift` entry, a `macos-arm64` one and each mismatch.
    It runs in the `scripts` job and in `mise run audit`.
- **Locked for Linux alone.** `mise lock --platform macos-arm64,linux-x64`, the documented bump command, also writes
  macOS entries for both tools, despite `os = ["linux"]` (conda's `osx-arm64` package, and swift.org's `.pkg`,
  which mise installs with no signature check, `swift.rs:74-93`). So the bump command is per tool:
  - `mise lock --platform macos-arm64,linux-x64 <tool>` for `gh` and, on a Mac, `xcodegen`;
  - on Linux, `mise lock --platform linux-x64 swift`, and the same for `conda:libsqlite` (this form wrote only Linux
    entries for both). `mise lock` writes nothing and exits 0 for any tool mise does not list on the machine,
    `xcodegen` on Linux among them.

  `CLAUDE.md` and `07-supply-chain.md` §3.3 give both forms. The audit above refuses any other platform's entry for the
  two Linux tools, and its message prints the per-tool commands, so a bump made without naming a tool fails with the fix
  in the error. The macOS package leg asserts that `mise ls --current` lists no `swift`.
- On macOS the tool is filtered out: there the compiler that builds the package is Xcode's.
- **Cloud sessions take Swift and SQLite from mise too.** `cloud-setup.sh` runs `mise install` in the checkout with
  `MISE_LOCKED=1`, so a session builds with the archive CI's `linux` job builds with, and a session that cannot have
  it gets no Swift and a note saying so; there is no other installer. It links the four drivers into `/usr/local/bin`,
  since the session's shell activates nothing. The install takes about 20 seconds (1.1 GB down, 3.5 GB extracted).
  **A tool for one platform says so in `mise.toml`** (`swift` for Linux, `xcodegen` for macOS), so no place sets
  `MISE_DISABLE_TOOLS`: a variable replaces mise's setting whole, a setup script is not given the environment's
  variables, and with a value naming `swift`, `mise install swift` installs the newest release although `MISE_LOCKED=1`
  is set. It installs `conda:libsqlite` right after Swift, since every Linux build path needs it (D3), and a
  session without it gets a note of its own; the exposure that brings is under *Residual risks*.

*Why.* Tools reach CI only through mise with a lock entry (`07-supply-chain.md` §3.3), and the same pin then serves a
developer's Linux machine and CI.

*Rejected.* **A repository script over the tarball**, checking one pinned fingerprint and the release at every
install: a second installer beside mise, for a check that the digest makes stricter; it remains what a bump is held to
before its digest is committed. **A `swift:<version>-noble` container pinned by digest**: `yaml-audit.py actions` audits
`uses:` only, so a `container:` digest would be checked by nothing, and the image's whole contents join the trust
base. **The runner's preinstalled Swift**: unpinned, drifts with image updates, and need not be the Swift Xcode
ships.

### D6. CI

- **The rule for a Mac job.** It may be left out of a run only where the run can show that it could report nothing new,
  or where the run cannot let anything merge; whatever cannot be shown runs everything; and `Required checks` never
  reports success for a tree whose Mac jobs have neither run green nor been shown unnecessary. The job **`plan`**
  decides (`ubuntu-24.04`, no checkout, `actions: read` and `pull-requests: read`): `none` for a push to `main` of a
  commit that is shown tested, and for a ready pull request into `main` that changes documents only over such a commit;
  `draft` for a draft; `full` for everything else. A failure of `main` lasts until something newer passes: a commit is
  shown tested by a run of its own that passed, or, where none has said anything, by its pull request's run and a run of
  its parent that passed; and both cases need the last scheduled or dispatched run of `main` to have passed. It fails
  where the API shows a ready pull request's run not to test a merge of its head into `main`.
  `08-repository-hardening.md` §5 has the evidence each answer needs, the gate's three names (`Required checks`, `Draft
  checks`, `Branch checks`), and whose word the check is.
- **A weekly scheduled run on `main`** runs every job, in a concurrency group of its own. It is what finds a commit that
  reached `main` on a check that meant less than it said, and a changed runner image; until one that fails is answered
  by a newer pass, the Mac jobs are left out of no run but a draft's.
- The job **`linux`** (`ubuntu-24.04`, x86_64), one leg on the Swift of D5 (Xcode 27's): asserting its `swift
  --version`, then `audit:dependencies` (the manifest dumped on Linux too), `audit:portable-core` (D8), `build`, `test`
  (with today's evidence that both frameworks ran), `test:adversarial`, `build:strict`, because the Linux-only branches
  (`SecureBytes`' Glibc path, and `CSQLite`) are compiled by no Apple strict job, and `test:scripts --only-compiler`,
  the one script test that compiles Swift (below).
- The job **`scripts`** (`ubuntu-24.04`): `test:scripts --without-compiler`, `audit:actions`, `audit:mise-pins`,
  `audit:mise-lock` (D5) and `audit:known-flakes`. `swift format lint` stays on macOS (swift-format comes with Xcode,
  and Linux 6.4.x and Xcode 27's copy can disagree on a rule). `scripts` also runs `audit:unsafe`, which the Mac package
  job runs as well: there it guards the build it sits beside, and in `scripts` it runs on Linux's tools too, reports
  without waiting for a macOS runner, and covers a run that leaves the Mac jobs out. None of these needs a compiler. One
  script test does: `test_fuzz_fallback.py` compiles the fuzz fallback's time rules
  (`Fuzz/Sources/WatchwordFuzz/Mutate.swift`) with `swiftc`. It runs in the `linux` job, on the pinned Swift.
  `test:scripts` has two flags: `--without-compiler`, which the `scripts` job passes and which leaves that module out by
  name and says so, and `--only-compiler`, which the `linux` job passes and which runs that module alone and fails
  without a `swiftc`. The flag decides, not whether a `swiftc` is found, because the runner image may carry an unpinned
  one. `test:scripts` cases fail unless exactly one job of `ci.yml` passes each flag, and unless the task, run under
  each, has every module run in one half and none in both. Run with neither flag, as today, the task runs everything.
  `assert-portable-core.sh` (D8) needs a Swift too: it finds the target directories from `swift package
  dump-package`, which needs a Swift that reads tools version 6.2, and the `scripts` job installs none (the runner
  image's Swift is unpinned, which D5 rejects). So it runs in the `linux` job, after the Swift assertion, with mise's
  pinned Swift, and in `mise run audit` everywhere.
- `required` (`Required checks`) lists the Linux jobs in `needs:` and `EXPECTED` and the Mac jobs in `needs:` and
  `MAC_JOBS`; `test_required_checks.py` holds the lists equal to the file. `ci:gate`'s `test`, `lint` and `build:strict`
  gates are between them the Mac package job.
- The Linux jobs keep every supply-chain rule: actions pinned by SHA, `permissions: contents: read`,
  `persist-credentials: false`, tools only through mise with `MISE_LOCKED=1`.
- **Two Mac jobs.** The package leg (one, on `xcode-27`) asserts that Xcode's Swift matches the Linux pin (D5) and runs
  swift-format, the build, the tests, the strict build and the confinement tripwire. Its `mise run test` covers the
  security suite, the areas only an Apple platform builds included, and is held to `test:adversarial`'s rules (every
  area's suite present, no test skipped), so the suite's own run is the `linux` job's. The app-test job has its five
  legs, two of which also build the Release configuration. A small check in a Mac job of its own spends more of a runner
  on starting than on checking.
- **The nightly jobs.** The long randomised run (`security-nightly.yml`) needs no Apple tool. The half whose value is
  randomised work over the primitives that ship (CryptoKit, CommonCrypto, the SDK's SQLite) stays on `xcode-27`
  (`long-adversarial`, `mise run test:long --without-sync`), where a Linux run would exercise BoringSSL and conda's
  SQLite instead. `WatchwordSyncTests`' long suites drive the merge and the engines over fakes, with neither in them,
  and were four fifths of the run: they are a Linux job (`long-sync`, `--only-sync`), optimised. What macOS no longer
  covers at nightly depth is the merge and the engines as Apple's compiler builds them, over Apple's Foundation: there
  they run only at a pull request's depth (`package-tests`). The fuzz job is
  the other way round: on `xcode-27` the toolchain may have no libFuzzer runtime, and `mise-tasks/fuzz` (its probe at
  `:75-80`, its fallback from `:165`) then falls back to replaying seeds with blind mutation, while swift.org's Linux
  toolchains carry libFuzzer. So the nightly has a Linux fuzz job too (`fuzz-linux`, `mise run fuzz --require`),
  coverage-guided; the macOS one stays, replaying the corpus against what ships.

*Why.* A Linux leg makes the cloud session's evidence a gate's evidence, and compiles the Linux-only branches under
`-strict-memory-safety` for the first time. Jobs that need no Apple tool should not wait for a macOS runner. One Linux
leg, not two: a leg on any Swift other than Xcode's would test a language version that ships nowhere.

*Rejected.* **`paths-ignore`, or a job left out by a label or a file filter**: a required check that never reports
blocks the merge, and one that reports success for a skipped job says nothing about the tree. **Believing
`needs.*.result` or a job's own output**: `06-adversarial-review.md` Z119; the gate reads the listing. **A draft's run
under the required check's name**: the green check would stay on the commit once the pull request is ready. **Moving the
package tests off macOS**: the macOS package leg tests what ships (CryptoKit, CommonCrypto, the
SDK's SQLite). **Narrowing it to the platform subset now**: possible once the Linux job has a record, not before.

### D7. The smaller seams, in scope because each is the core reaching a platform service directly

- The clock that times the KDF's calibration is injectable (built, D8.3): `VaultSession`'s public initialiser passes
  `ContinuousClock()` to a `package` one that takes any clock.
- The auto-lock default is `AutoLockSettings.default(for:)` over a core enum, `DeviceClass` (built): the caller supplies
  the fact, the core keeps the choice (D8.1, D8.4). `VaultConfiguration` has no default for it, so every composition
  says which. `AppBuild.deviceClass`, in the Apple services, is the one place the fact is read from the platform,
  because the app and the AutoFill extension (through `AutoFillServices`) must give the same one.
- The staging folder (built) keeps its pure naming rules in the core
  (`StagingLayout`), with `StagingSweeper` over the `StagingFiles` port, whose common implementation does the file
  calls, Z129's check and the sweep's walk, and takes its backup flag from `FileAttributePolicy` (D1).
- `admissionEpoch` is a requirement of `RecordMerger`, the port the engine holds, with no default (built, D8.6): a
  merger only the log can use answers none, and `KindRoutingMerger` asks each it routes to instead of casting for
  `BandRecordMerger`.
- `FakeCloudKitDatabase` and `StubURLProtocol`, each of which stood twice (in the Apple adapters' tests and
  `WatchwordAdversarialTests`), are one each, in non-product test-support targets under `Sources/`, depended on by
  test targets only and in no product (held there by D1's checks). `FakeCloudKitDatabase` goes to
  `WatchwordAppleServicesTestSupport` (built in slice 4a), whole-file guarded like the service it serves.
  `StubURLProtocol` is in `WatchwordTestSupport` (built in slice 4b-4), beside the `HTTPTransport` contract:
  it names no service, both `URLSession` transports' runs use it, and it plays the contract's server script
  (`HTTPScriptServer`, which `ScriptedHTTPTransport` plays too) and records what reached it as plain values, so the
  files that drive it name no `FoundationNetworking` type. It is the one file of test support that carries the test-form
  import shim (D8.1), because a file that names `URLProtocol` or `URLRequest` must import `FoundationNetworking` itself
  on Linux (probed: importing a module that imports it is not enough). Under `Sources/` both meet
  `assert-unsafe-confined.sh`, which refuses `@unchecked Sendable`, so their shared state is in `LockedValue` (D1,
  D8.2), with a lock's semantics rather than an actor's: `FakeCloudKitDatabase`'s helpers (`purgeZone`, `plant`,
  `callCount`, `storedRecord`, `injectFailure`) are synchronous, and its `onCall` hooks (which run "just before" the nth
  call, as another device acting) are `@Sendable` and run after the lock is released, so a hook can call the helpers. A
  query it does not understand must fail the test even where the transport maps the thrown error, and under `Sources/`
  it may not import `Testing` (D2) to record an issue, so the fake keeps the record itself: each unrecognised query's
  predicate is appended to `unrecognisedQueries`, behind the same `LockedValue`, before it throws, and every CloudKit
  suite and the `SyncTransport` contract's run over the fake assert, after each test, that it is empty. To make that
  hold for every database of a test, one is made only by `FakeCloudKitDatabases`, which holds what it made; each suite
  has one and asserts in its `deinit`. Rejected: keeping the duplicates (two copies of a fake whose fidelity the
  CloudKit tests rest on, SR26 and SR29, drift); a shared file by symlink (refused under `Tests/`);
  `WatchwordTestSupport` for the CloudKit fake (it cannot name a service module); the fake as an actor (its helpers
  would become `async`, and a hook could not call them from inside an isolated call); `OSAllocatedUnfairLock` or `Mutex`
  (Apple-only, or macOS 15 and iOS 18, and the stub must build on Linux).

### D8. The rules for the core

They bind the core's sources and the test targets of core modules; D8.1 binds the common services,
`WatchwordLinuxServices`, the portable test-support targets and their test targets too, with the exact scope its
tripwire states. Code that predates them is brought into line by slice 4 where D7 and the audit below name it, and
otherwise when it is next changed; a change may not move code away from them.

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
- **Allowed in production**, because it names no platform: `#if DEBUG`, only around a test seam or measurement that no
  decision of a release build reads: three meters (`BandSyncState.swift:150`, `ListMeter.swift:9`,
  `PhishingDetector.swift:457`). Nothing else, in the core or in `WatchwordCommonServices`: no import shim either, since
  the network goes through the core's `HTTPTransport` port (D1). **`WatchwordLinuxServices` holds one listed
  exception**: the whole-file `#if os(Linux)` on `CorelibsURLSessionTransport`'s file (D1), whose unconditional `import
  FoundationNetworking` exists on Linux only. The rest of that module compiles and runs on macOS too, and a second
  guarded file there amends this list.
- **Test sources** (`WatchwordTestSupport`, the other portable test-support target,
  `WatchwordCommonServicesTestSupport`, and the test targets of the core, the common services, `WatchwordLinuxServices`
  and `SecureMemory`, plus `WatchwordAdversarialTests`) are held to the same refusal, with three forms the allowlist may
  admit, per file, each entry naming the path, the line's exact text and its reason:
  - `#if DEBUG` around the test of a `DEBUG` seam (today `AdversarialBandStashTests.swift:294`);
  - the test-form import shim, `#if canImport(FoundationNetworking)` around `import FoundationNetworking` alone, in a
    file that names a `FoundationNetworking` type outside a whole-file Linux guard: one file,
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
- **The adversarial HTTP suite** is divided by layer (built in slice 4b-4):
  - "Adversarial: HTTP client", an unguarded file in every platform's run (no prefix): the client's logic over
    `ScriptedHTTPTransport` answering as a hostile server would, and over a transport that hands back a body past the
    limit anyway; given up on at the injected deadline; time limits held to their range; exactly the caller's headers
    and the two defaults sent; a 3xx returned as it is.
  - the transport-level cases (`AdversarialHTTPTransport`), plain functions over a transport in an unguarded file. Each
    asks the contract's obligation, so there is one check of each threat, and the size and stall cases then put
    `TransportHTTPClient` on the transport, as it ships. Two whole-file-guarded files run them, each with a suite of its
    own: `#if canImport(Darwin)`, "Adversarial: HTTP transport" over `URLSessionTransport`, the transport that ships
    (`darwin: HTTP transport`); and `#if os(Linux)`, "Adversarial: HTTP transport, Linux" over
    `CorelibsURLSessionTransport`, its reported redirects as an exit test that matches corelibs' message on standard
    error (`linux: HTTP transport, Linux`).

  A further case found to differ on Linux is handled in the Linux suite the same way, never dropped.
- A difference the core needs is a fact the app passes (a parameter: the auto-lock default, D7) or an effect behind a
  port (the file attributes, D1). The macOS legs still test the core: the primitives under it differ (D8.2).
- **Where platform code lives**: `WatchwordAppleServices`, its test support and test target, `Apps/`, and
  `SecureMemory`, whose production conditionals are a closed list: `SecureBytes`' C library import, Linux's exclusion
  from core dumps and the wipe call (`SecureBytes.swift:3-9`, `:66`, `:262`), PBKDF2's CommonCrypto or
  `CryptoExtras` (`PBKDF2.swift:4`, `:38`), one whole-file guard on each Apple binding, and the choice between
  `SQLite3` and `CSQLite` in `SQLiteConnection.swift`. A new one there amends this list.
- **Tripwire** (built in slice 4d): `mise run audit:portable-core` runs `.github/scripts/assert-portable-core.sh`, which
  hands `swift package dump-package` to `portable-core.py` beside it. It reads every `*.swift` file, recursively, under
  every directory that has a class, and refuses in code (comments and string literals excluded, what a string
  interpolates included) every `#if` and `#elseif`, every `#available(` and `#unavailable(`, and every `@available(`
  whose first argument is not `*`, but for a line its allowlist has. The class says which forms the allowlist may admit
  there, so that listing any other line does not help:
  - *`core`*, `Sources/<core module>` for each core module of D1, and *`service`*, `Sources/WatchwordCommonServices`:
    `#if DEBUG` (three meters, today);
  - *`linux`*, `Sources/WatchwordLinuxServices`: also a whole-file `#if os(Linux)`;
  - *`primitive`*, `Sources/SecureMemory`: its closed list above;
  - *`test`*, the three forms above: `Sources/WatchwordTestSupport`, `Sources/WatchwordCommonServicesTestSupport`,
    `Tests/<core module>Tests` for each core module, `Tests/WatchwordCommonServicesTests`,
    `Tests/WatchwordLinuxServicesTests`, `Tests/SecureMemoryTests`, `Tests/WatchwordAdversarialTests`;
  - *`unscanned`*: `Sources/WatchwordAppleServices`, `Sources/WatchwordAppleServicesTestSupport`,
    `Tests/WatchwordAppleServicesTests` and `Sources/CSQLite` (no Swift);
  - *`app`* and *`app-test`*, the directories of `Apps/`: no rule about conditionals (D2 and D8.4 have the ones there
    are).

  **Every directory that holds Swift has a class**, or the audit fails: each target of the manifest, a class whose
  target is gone, Swift under `Sources/` or `Tests/` that is no target's, each directory of `Apps/`, and each source
  path of `Apps/project.yml`, which may name only a directory of its target's kind (an app builds no UI test's sources
  and no `Sources/` directory). `Tests/ScriptTests` is Python and `Fuzz/` a package of its own; neither is read.

  *Imports.* An import is a plain `import <Module>` in the core and the services. A core module imports what its target
  declares, Foundation and Observation (D8.2), and nothing else; a service, a test and the test support declare every
  module of the package they import. SwiftPM can build a target that imports a sibling it does not declare, if that was
  built first, and the manifest check reads what is declared. So `WatchwordTestSupport` imports no service module but
  `WatchwordLinuxServices` (D1), and the core none.

  *The allowlist*, `.github/scripts/portable-core-allowlist.txt`, is entries under a reason (`because: …`), each a file,
  how many of its lines read so, and the line's exact text (`Sources/….swift: 2x #if canImport(Darwin)`). It is held both
  ways, by text and count and never by line number. What a change of a listed line meets:

  | The line | What the audit says |
  | --- | --- |
  | moved to another file | fails at the new line: names the entry it had, and what to change it to |
  | is there more often in its file | fails at the last of them: lists where they all are, and the entry with its new count |
  | was copied to another file | fails at the copy: names the first one's entry, and the entry to add below it |
  | is there less often | fails at the last of them: the entry with its new count, so that another cannot come back unseen |
  | was reworded | fails at the line: names the entry whose line is gone, if one is close |
  | is gone, or needs no entry any more | fails at the entry: take it out |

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
serial executor (`SharedExecutor.swift`), `LockedValue<T>` (built in slice 4a: a `Sendable` value behind `NSLock`, with
`withLock` returning only `Sendable` results, for state a `Sendable` type must mutate where `Mutex` is unavailable below
macOS 15 and iOS 18; its signature is in D1), swift-crypto's `Crypto` (CryptoKit on Apple platforms, BoringSSL
elsewhere; `CryptoExtras` on Linux for PBKDF2 alone), the system's sources of randomness, time, identifiers and waiting
(`SystemRandomNumberGenerator`, `ContinuousClock`, `Date()` and `Date.now`, `UUID()`, `Task.sleep` and a clock's
`sleep`), **Foundation's value types and portable behaviour**, and `Observation`, the standard library's own module
behind `@Observable`, which the screen models are. Adding one amends the ADR. Any *effect* that differs
between platforms is a port; a pure value that differs is a primitive's caveat, caught by its specification.
`SecureMemory`'s system bindings are not primitives (D1).

*Foundation, honestly classified.* The core uses it directly and could not do without it (`Data`, `Date`, `URL`,
`UUID`, `JSONEncoder`, string handling), so it is a primitive, with named caveats: Apple's Foundation and
swift-corelibs-foundation are different implementations, and they do differ (`URLSession` exists on Linux only in
`FoundationNetworking`, with parts missing, D1; file-protection options are no-ops there; `URL` and `FileManager`
have edge cases of their own). What makes that acceptable is the same as for `Crypto`: the core's suites run on both
platforms, and the contracts and property tests are what catch a difference. Two rules bound it. The core uses
Foundation's values and its documented, portable behaviour only (D8.6 #9 lists what is excluded), and performs no
I/O through it (the effect-API scan, D8.6). And **no Foundation I/O type appears in a core API**: `ExportModel` and
`EmergencyKitModel` stage through `StagingFiles` (built), which takes a purpose and the bytes, and asks
`FileAttributePolicy` for that purpose's options, so the core names a purpose and never a protection class (D1).

**"The same on every platform" means one specification, not identical bytes.** Deterministic primitives (hashes, HMAC,
key derivation, AES-GCM under a given nonce, X25519 agreement, PBKDF2, constant-time comparison) are held to
known-answer vectors from their RFCs or an independent implementation, on every platform CI builds. Randomised ones are
held to properties: Ed25519 signing is randomised on CryptoKit and deterministic on BoringSSL
(`Sources/WatchwordSharing/VaultSharingCode.swift:27-29`), so signatures are checked by verification (RFC 8032's vectors
verify everywhere, and every signature a test makes is verified) and never compared. `SecureBytes`' specification says
what holds everywhere (wiped by a call the compiler may not remove, a read after zeroisation traps) and what is best
effort (page locking, `isPageLocked`, which `mlock` can refuse under the memory-lock limit, `SecureBytes.swift:65`;
Linux's exclusion from core dumps, `:66-68`). **Built in slice 5a**: one conformance suite, in two halves, run on both
platforms and conditional on neither: `SecureMemory`'s own in `SecureMemoryTests` ("Primitives' conformance:
SecureMemory", with what is best effort in a suite of its own) and swift-crypto's in `WatchwordCryptoTests` ("Primitive
known answers"). Each vector names the RFC or the independent implementation it is from. Foundation's values,
`Observation` and the system's sources have no suite of their own: the core's suites are what hold them, on both
platforms.

*Why these are on the list*: `NonceLedger`, the shared executor and `LockedValue` each live in `SecureMemory` for an
unsafe or `@unchecked Sendable` construct, and cannot be injected without losing their guarantee; the system's
randomness and clocks are what every injection point in the core defaults to (D8.3). *Considered and not adopted now*:
splitting `SecureMemory` into a primitive module and a bindings module, which would make "the core depends only on
primitives" a fact of the manifest rather than of a name check, at the cost of a second module allowed unsafe code (an
amendment of ADR 0001). The name check is the enforcement.

#### D8.3 Injection by parameters and constructors only

- Every effect the core uses reaches it as a parameter of the function or initialiser that needs it. No
  reflection-based container, service locator, global registry, singleton, mutable `static`, or task-local carrying a
  service (the `DEBUG` stash meter is a measurement, not a service, and no decision reads it).
- A core type never constructs a service of `WatchwordCommonServices`, `WatchwordAppleServices` or
  `WatchwordLinuxServices` (the dependency rule makes it impossible); `Apps/` and test targets compose them.
- **Defaults.** A default argument or convenience overload may supply only (a) a core-defined, portable implementation
  built from the other parameters, such as `KeychainDeviceKeyStore(keychain:)` (`VaultSession.swift:237`), or (b) a
  primitive's system source (`SystemRandomNumberGenerator()`, `SystemWallClock()` over `Date()`, `ContinuousClock()`,
  `UUID()` for a new value's identifier, `Task.sleep` as a sleeping closure's default), and (b) only where a form taking
  the injected value exists, as `RecordCipher.seal(_:context:key:)` forwards to `seal(_:context:key:using:)`
  (`RecordCipher.swift:17`, `:48-52`). Never a platform service, and never a seeded generator (CLAUDE.md).

#### D8.4 Decisions live in the core

- Vault reads and writes, conflict handling, sync resolution and scheduling, auto-lock decisions, hygiene scheduling,
  sharing decisions, and what a screen may offer are the core's. The services and `Apps/` translate (names to storage,
  platform errors to port errors, platform events to core events) and perform; they decide nothing.
- A reviewer's test: a line in a service or the app that could be wrong in a way a core test on Linux would have
  caught belongs in the core.
- **A file that needs no platform is not in `Apps/`.** An app's or an extension's source that imports no framework of the
  platform's is refused (`assert-portable-core.sh`) unless the allowlist has it (`<file>: file`): today the
  accessibility identifiers, the two files that put the app together, and the UI tests' household. So a rule of the core
  does not escape the scan by moving there. A rule written inside a view is for review.
- **The audit's verdicts** (slice 4d-2, every service module and `Apps/`). Moved to the core, with their tests on Linux:

  | Decision | Where it is made |
  | --- | --- |
  | Whether a lock came between a sync and its summary, and what a notice's action does after a refusal | `SyncNowModel` |
  | How often auto-lock is asked, and what every event and action reaches | `AutoLockDriver` |
  | What the list's search finds | `ItemSearch.filter`, the one search |
  | How often a sharing screen looks for the other device, and when no more | `refreshWhileWaiting` over `WaitingScreen` |
  | Which locks clear the clipboard; that the two passwords of a new account match | `LockReason.clearsClipboard`; `AppScreenModel` |
  | Whether a missing zone is a reset, where CloudKit does not say | `SyncStoreMarker.unlessNeverCreated(_:absence:_:)` |
  | How much of an import's file is read | `ImportFile` |

  Kept where they are:

  - *Auto-lock's fixed 15 seconds*, now the core's value: the core does not say when the next check is due. A timer for
    that moment has to be set again at every action and rests on one wake-up, where a fixed one makes up for a check
    missed.
  - *CloudKit's own word for a reset* (a record's key in a listing, `transportError`, `probeZone`): it is a translation
    of CloudKit's errors. `startStoreAgain`'s two probes answer what CloudKit does, too.
  - *`FileSyncStoreMarker`'s "seen" for a marker it cannot make out*: what is under the file's name is its own to read.
  - *The four loops that count a name's conflict copies* (`FileSyncTransport`, `CoordinatedFileSyncTransport` twice, the
    in-memory transport). `SyncObjectCopies` states their one rule and each names it. Two compile on a Mac only, inside
    a coordinated read, and a slip in moving them would lose a change quietly.
  - *Name parsing in the file transports* is how a provider names copies; *the Keychain's replacing in place* is the
    adapter's to do, and the contract asks for it (`isNeverAbsentWhileStoredAgain`, slice 5b); *the clipboard's 60
    seconds* and *the scanner's length bound* are one constant each, handed to the platform.

#### D8.5 Thin ports

Each port's doc comment states the smallest set of operations the platform supplies; validation, ordering,
conditional writes, retry and backoff, and naming are written once in the core over it where feasible. The stores,
evaluated:

- **`RecordStore`: the port stays, and a change's plan is the core's.** `StoreChange.plan(currentAccount:existing:)` is
  one value: the account row to store, the deletions, the upserts. An implementation reads inside its transaction, asks
  for the plan and writes it, and decides nothing. `existing` gives the row and not its version, because an expectation
  names a row by its bytes (`02-architecture.md` §7.6). A change that breaks several expectations is refused for the
  record that sorts first, never for whichever a dictionary gives first (D8.6). Obligations in the contract
  (`RecordStoreContract`), among others: a refused change writes nothing; the plan is applied whole or not at all;
  SQLite's across connections (two that write, and the extension's that reads). *Rejected*: (b) **a transactional table
  port** with `commit` written in the core: it removes about ten lines per implementation and makes a five-method port a
  transaction protocol, while SQLite keeps its schema, its verification (which refuses planted triggers and views),
  migration, checkpoint and erase, and `records(in:kind:)` becomes a scan or the port grows index semantics; (c) **a
  key-value port of opaque rows**: it loses STRICT typing and schema verification, so an edited file (A8) is caught only
  after decoding.
- **`SyncStateStore`: the port stays, and its decisions are the core's.** Each is a function on values
  (`RecordStamp.replacesPending` and `removesPending`, `QuarantineAdmission`, `QuarantineUsage(held:)`) that both
  implementations call inside their atomic sections, and the contract (`SyncStateStoreContract`) pins each. An entry's
  identity is equality of all its fields; SQLite asks its index for it, since reading what is held would undo Z27, and
  the contract holds that lookup to it field by field. The cap on one digest is a store's own to have: only one that
  finds entries by a digest needs it, and its run says how many it takes. *Rejected for now*: the transactional table
  port, which would write the read-compare-write once too, at the cost of turning the port into a transaction protocol
  over six tables while the quarantine's lookup that never reads what it holds (Z27) still needs an index the port must
  promise. **Trigger to revisit**: a contract finding that two implementations diverged in a read-compare-write, or a
  third implementation. Slice 4c's contract found one divergence, before the decision was a function: SQLite removed a
  pending deletion on its version and device, the in-memory store on the whole stamp, as the port says. Every caller
  names a deletion's stamp, so nothing could tell; `removesPending` ends it, and the port stays.
- **`SharingStateStore`, `VerifiedContactStore`: already thin** (opaque blobs by key; every decision, signing and
  re-verification is the core's). No change. Their contracts hold them to just that: bytes back as given, an empty value
  a value and not an absence, one entry changed at a time, and the vaults that have a ledger listed once each in the
  order of their IDs' bytes.
- **`DeviceLocalStore`, `SyncStoreMarker`: as thin.** Slice 5a's contracts found no difference between what is in memory
  and what is in files; asking what "absent" may mean found a defect in the files (`02-architecture.md` §13.8).
- The rule this gives: a port whose implementations repeat a decision, not just a storage operation, has that decision
  made a core function. The more of the stores' semantics the core holds, the smaller the common services get.

#### D8.6 Code written as if it will be verified

Conventions a reviewer applies to core code; no proofs are claimed.

1. **Total where possible.** A function fails by a typed error, never by trapping on its input; a trap (`!`, `try!`,
   `precondition`) is for a violated internal invariant, named at the site.
2. **Effects only through ports or primitives; time, randomness and identifiers injected.** No core logic calls
   `UUID()`: `ExportModel` is given `newID`, the staging sub-folder's name is `FileStagingFiles`' (D1), and what is
   assembled for no vault, to be measured, says so (`ArchivedItems.noVault`). As a default argument for a new value's
   identifier (`Item`, `Field`, `PasskeyCredential`, a row of the item editor) it stays, a primitive's system source
   (D8.3). A
   sleeping default that also reads a clock takes that clock as a parameter: `AutoSyncDriver.systemSleep(now:pause:)`
   is given the driver's own `now` (built, slice 4b-1).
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
   that discovers a capability (`as? any P` on a value that is not a thrown error; none today, D7). Testing or casting a
   thrown error against a typed error enum or an error marker protocol (`StorageFailure`,
   `Sources/WatchwordStore/RecordStore.swift:9`) is allowed while `throws` is untyped: six sites test `error is any
   StorageFailure` today (`SyncEngine.swift:958`, `:2553`, `BandSyncEngine.swift:773`, `:3111`,
   `VaultSession+Bands.swift:154`, `:292`). A `customMirror` that redacts is allowed. No reliance on unspecified
   Foundation behaviour: `JSONSerialization`, white-space character sets, `Character`-based checks, locale-dependent
   formatting, a `Date`'s description (CLAUDE.md's interchange invariants already say so for parsers).
10. **Bounded.** Every loop over input is bounded by a stated limit or a finite collection; a loop whose end is not
    obvious (a retry, a replay, a fixpoint) states its measure (what decreases, and from what bound), and recursion
    has a stated depth limit. Arithmetic on values from input is checked or saturating, with the outcome handled.

**Enforcement.** `assert-portable-core.sh` (D8.1's tripwire) also reads each core module's own sources, never its tests,
for what a scan can see. It reads tokens, so a name in a comment is not code and one written over two lines is one name;
text it cannot read for certain (a regular expression literal of several lines, or with a quotation mark in it, or a `/`
right behind another operator's mark) is refused. A name for one of these (`typealias Moment = Date`) is refused too.

*Refused, and no line may be listed*: the bindings (`SQLiteConnection`, `SQLiteValue`, `KeychainBridge`,
`LocalAuthenticationBridge`, `CoreGraphicsBridge`), and an effect by its name: files (`FileManager`, `FileHandle`,
`Data(contentsOf:`, `.init(contentsOf:`, `.write(to:`, `Data.WritingOptions`, `fopen`, the flags of C's `open`), the
network (`URLSession` and its kin, `URLRequest`), the
process and its settings (`ProcessInfo`, `Bundle`, `UserDefaults`, `NotificationCenter`), threads, timers and dispatch
queues, `print`, dynamic lookup by name, `JSONSerialization`, `NSRegularExpression`. `EFFECTS` in the script is the
list. So is a `.init()` without its type's name, which could be a time or an identifier, and the `#else` of a listed
`#if DEBUG`, here and in the common and Linux services: it is code that only a Release build has, and no test runs one.

*Allowed on a listed line*, with its reason. An entry names the file, the line's text and how often it is there, not
where, so a listed line may move within its file:
- the system's clocks, identifiers, randomness and waiting, as a default or a convenience form (D8.3): `UUID()`,
  `Date()`, `Date.now`, `.now` without the type's name, `UUID.init` passed as a function, `NSDate`, `NSUUID`,
  `SystemRandomNumberGenerator`, `arc4random`, `ContinuousClock` and `.continuous`, C's clocks, `Task.sleep` and C's
  `sleep`, a `random(in:)`, `randomElement`, `shuffled` or `shuffle` with no `using:`, and the core's own forms of them
  (`SystemWallClock`, `SystemAutoFillClock`, `standardDeadline`). A wait or a clock that was passed in is no finding;
- a cast to an existential spelled with `any` (`is any P`, `as? any P`). It cannot tell a thrown error from another
  value, so each error test #9 allows is an entry: the six of `StorageFailure`;
- reflection: `String(describing:)`, `String(reflecting:)`, `Mirror`, but for a `customMirror` that redacts;
- what Foundation decides by a table or the person's locale (#9): `trimmingCharacters`, `CharacterSet` and its sets by
  their short names (but `.symbols`, which is also a class of the generator's), `Calendar`, `Locale`, `TimeZone`,
  formatters, `.formatted(`, `localized…`, `capitalized`, `uppercased(with:`, `folding`, the normalisation forms.

*Left to review*: an effect that has no name in the list; a cast to a protocol named without `any`, which Swift 6
accepts without the `ExistentialAny` upcoming feature and a scan cannot tell from a concrete type; the pattern
`case let e as any P`, which casts and reads as the coercion `e as any P` does; `Character`-based checks; a call of a
convenience overload that draws its own randomness where the caller has a generator; and whether a reason is a good one. Enabling `ExistentialAny` would close the second, and is a
decision of its own: it rewrites every existential in the package and changes the manifest's settings
(`assert-no-dependencies.sh` refuses `enableExperimentalFeature` and not `enableUpcomingFeature`, so that change is
review's to catch). CLAUDE.md carries the short form.

*Why.* A portable core is what the Linux job tests, so a decision outside it is tested only on a Mac, or by nothing (the
production composition, `AppEnvironment.swift:121-127`, runs under no test). And a translation to Lean or a verified
Rust is plausible only for code whose effects are explicit, whose types carry its invariants and whose laws are stated
and tested.

*Rejected.* **A dependency-injection framework**: a graph resolved by reflection fails at run time, where a missing
parameter fails to compile. **Platform conditionals tested on both platforms**: a conditional is a fork every proof and
every test must cover twice. **Primitives as ports**: above (D8.2).

## Residual risks

- **The Keychain contract cannot run in CI.** CI cannot sign, and the data-protection Keychain needs a signed process
  with an access-group entitlement. In CI the Keychain adapter's error mapping and query shape are checked, nothing of
  its behaviour. The contract runs against it only on a developer's Mac, under `app:test-keychain`, and the behaviours
  that need a person or a device state are manual cases. A regression in `SystemKeychainStore` can reach `main` green.
  So can one in what that run does, though not one that stops its bundle compiling: `app:test macos` builds the bundle
  and does not run it. `test:scripts` reads the rest of what it can: the driver states no condition, the shared sources
  use no `package` access and import only what the bundle links, and no other scheme runs the bundle.
- **The emulated Keychain is an assumption where the contract is silent or `manual`.** The assumptions D4 lists,
  and the six obligations no signed run shows, are believed by every session test that relies on them.
- **conda-forge is a new supply source**, for a test-only native library: `libsqlite` and its conda dependencies, as
  conda-forge built them, pinned by URL and SHA-256 in `mise.lock`. In CI it runs inside Linux test binaries with the
  checkout's privileges, `contents: read` and no secrets. **In a cloud session the exposure is larger**:
  `cloud-setup.sh` installs it as root, and every test run loads it in a process that holds the session's git push
  access through the proxy, its network allowlist and any credentials in the environment. The alternative, the
  image's archive-signed `libsqlite3-dev` 3.45.1 in sessions, would give sessions and CI different libraries and make
  the version test environment-dependent, which D2 forbids; the pin and its hash are the control. It never reaches an
  Apple build (the tool is Linux-only in `mise.toml`, the target is Linux-only in the manifest, the tripwire checks
  both, and `otool -L` is read on Apple builds, D3). A Linux pass is evidence about the store's logic and the SQLite
  API, not about the SQLite that ships. What could make one misleading:
  - *The version.* Linux has 3.55.0; a device has the one its operating system carries, back to iOS 17's and macOS 14's.
    SQL or a pragma newer than those passes here and fails there.
  - *The build options.* conda-forge's report `ENABLE_UPDATE_DELETE_LIMIT`, `ENABLE_MATH_FUNCTIONS`, FTS3 to FTS5 and
    R-tree, so a statement that needs one passes here; `MAX_VARIABLE_NUMBER=250000`, where SQLite's own default is
    32,766, so one with more parameters than that passes here and could fail on a device; and `USE_URI`, so a path that
    begins `file:` is read as a URI (the stores open absolute paths). They report no `SECURE_DELETE`: `SQLiteConnection`
    sets the pragma, and a test asks for it. Apple's options are unverified: nobody has run `PRAGMA compile_options` on
    the systems this supports.
  - *What a commit waits for.* `sqlite3.h` says of `SQLITE_SYNC_NORMAL` and `SQLITE_SYNC_FULL` that among the systems
    SQLite supports only Mac OS X cares about the difference ("Mac OS X style fullsync instead of fsync()"). So
    durability across a power cut there is not what a Linux run shows, and no test here cuts the power.
  - *The files.* The data-protection class, the App Group container and the extension's own process exist on Apple
    platforms alone.

  A build that finds another SQLite (the cloud image carries 3.45.1) compiles, and its unconditional version test fails
  (D3).
- **mise's swift backend trusts its bundled key set**, any key in it rather than one pinned fingerprint, and records
  no checksum of its own accord. The committed one, the digest of a tarball that passed the single-key verification, is
  what makes installs strict, and `audit:mise-lock` keeps a URL-only entry from being committed; the trust event is that
  verification, and a bump repeats it.
- **A Linux build outside the tasks either fails to compile (no `sqlite3.h`) or compiles against a
  system SQLite and fails its version test** (D3): a developer needs mise's library and the tasks.
- **Linux exercises a different transport from the one that ships** (the cost of a transport port, D1). The client's
  logic is the same code everywhere, but its I/O is `URLSessionTransport` on Apple platforms and
  `CorelibsURLSessionTransport`, a test transport, on Linux. What catches a divergence between them is the shared
  `HTTPTransport` contract, run against the shipped transport on macOS and the test one on Linux, as for SQLite and the
  emulated Keychain: a behaviour the contract does not state is checked on one side only. On Linux a reported redirect
  traps before any code can refuse it, so that obligation is checked there only as an expected trap (D1, D2); a real
  server's redirect on Linux is reached by no test. The TLS floor and the connectivity setting exist only in
  the Apple transport and are checked by its configuration test, never on Linux.
- **The data-protection class is composed in, not compiled in.** It arrives through `FileAttributePolicy` (slice
  4b-2; before it each store set it under `#if os(iOS)`), so a composition that passed the Linux no-op would ship
  unprotected files. The port has no default; only the production composition constructs the Apple implementation;
  "Production composition" reads from the disk the backup flags that it sets and the no-op does not; no Xcode
  target may link the Linux no-op (D1), or `WatchwordCommonServices`, whose stores take a policy (`yaml-audit.py`); and
  `assert-portable-core.sh` refuses a service constructed in `Apps/` outside the factory (D2). No
  test reads the class back from a file, because the runner's Mac reports one class for every file whatever was asked
  (`docs/02-architecture.md` §6): `classReadsBack` stays declared `manual`, and its case reads it on a device, for the
  vault's, the device-local and the staged files. That a service *writes* a file with the class it was given is seen by
  no test, and for a device-local record, whose class `apply` sets again, by no step of the case either. A tripwire
  holds it by text: `required_lines` in `assert-unsafe-confined.sh` has the lines of `FileDeviceLocalStore` and
  `FileStagingFiles` that ask and write. It does not see what happens around them.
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

Each is a reviewed pull request, stacked on the one before. **Each updates the documents that describe what it changes,
in the same pull request**: `CLAUDE.md`, `02-architecture.md` §15, `04-test-plan.md` (which suites run where),
`07-supply-chain.md` and `09-cloud-sessions.md`. Until then those documents describe the tree as it is. A port and its
contract land together. CodeQL's default setup builds the package with an Xcode 26 compiler (Swift 6.2 or 6.3), which is
no reason for a compiler conditional (D8.1); check `Analyze (swift)` on each slice's pull request.

1. **The ADR and this guide** (documents only).
2. **CI on Linux** (built). mise Swift at Xcode 27's version (D5), locked for `linux-x64` only, with the BLAKE3
   cross-check recorded in its pull request; `audit:mise-lock`; the `plan`, `linux` and `scripts` jobs and the rule for
   leaving a Mac job out (D6); the Mac jobs folded into two; `test:scripts`' two compiler flags; `ci:swift-version` on
   both platforms. The package tests on Linux are the code as it is then (the SQLite
   suites still compiled out), so CI lands before the restructure and guards it.
3. **SQLite on Linux** (built). `conda:libsqlite`, locked for `linux-x64`, also in cloud sessions; `CSQLite`;
   `mise-tasks/swift.sh` and the check that every script builds through it; the version test and its constant in
   `audit:mise-lock`; `required-suites.txt`; the two checks that Apple builds use the SDK's library; the tripwires'
   one exception; the Keychain suite split out, the SQLite guards removed, and the SQLite suites and "local vault store"
   required on Linux; the nightly Linux fuzz job; `cloud-verify.sh` without its fallback (D3, D5, D6).
4. **The restructure and the core rules**, in four stacked pull requests:
   - **4a. Modules** (built). `WatchwordCommonServices` (not `WatchwordLinuxServices`: an empty target cannot be
     committed, so it arrives in 4b with its first members), the rename to `WatchwordAppleServices`, the SQLite and file
     services moved out of the core, `SyncStoreMarker`, `AutoSyncDriver` and `PendingDownloads` into it,
     `WatchwordAppleServicesTestSupport` with the one copy of each Apple fake (D7), and the manifest half of the
     dependency tripwire with the product and `yaml-audit.py` checks (D1). `LockedValue` lands here with its fixed
     signature and conformance tests, because the fakes' move needs it (D7), and `FakeCloudKitDatabase` keeps its
     unrecognised queries itself, with the CloudKit suites asserting none. `Fuzz/Package.swift` depends on
     `WatchwordStore` and `WatchwordSync` by name: update it here if either product changes. Moves only, as far as
     production code goes: no behaviour changes (`AutoSyncDriver.systemSleep` moves unchanged; it takes a clock in
     4b-1), so the existing suites are the evidence.
   - **4b. Ports and seams, each with its contract**, itself four stacked pull requests, since it has four independent
     subjects and each is security-relevant:
     - **4b-1. Contracts and small seams** (built). `ContractDeclaration`, the `contract-ran:` line and
       `contract-runs.txt` with its check, complete for the two contracts that existed: `SyncTransport`'s and
       `BandTransport`'s, with every conformer; and the small seams of D7 and D8.6 #2: the injectable calibration
       clock, `AutoLockSettings.default(for:)`, the capability cast, and `AutoSyncDriver.systemSleep`'s clock.
     - **4b-2. File attributes and the composition** (built). `WatchwordCommonServicesTestSupport`;
       `WatchwordLinuxServices`, with its first member, `NoFileAttributePolicy`. `FileAttributePolicy`, declared in the
       common services (asked by purpose, creation-time options, no default), with its contract, both implementations
       and the Apple purpose mapping's test, its `manual` declaration with the iOS case it names
       (`docs/manual-tests/file-protection.md`), and the stores' `#if os(iOS)` blocks gone, each consuming service's
       existing suite gaining its "asks before creating" test over `RecordingFileAttributePolicy` in the same commit
       (D1: the record store, sync state, device-local and marker suites, and a new "SQLite sharing store" suite);
       `FileCreationAudit` and `RecordingFileAttributePolicy`, which 4b-3's contract and the other consuming contracts
       in 5 use too; the production composition factory in the Apple services (taking `HygieneOptions`, never
       `HygieneSettings`) and its `DEBUG`-only Keychain entry point, with the call sites D2 lists for them moved to it.
       It built `HygieneSettings` over the `HTTPClient` there was; 4b-4 put the transport under it.
     - **4b-3. Staging** (built). `StagingFiles` (stage, remove, sweep) with its contract, exclusive creation and Z129
       among its obligations, `FileStagingFiles` and `StagingLayout` in place of `StagingFolder`, `StagingSweeper` over
       the port, the factory's `stagingFiles(temporaryDirectory:)` with the `.standard` defaults removed and the call
       sites D2 lists moved to it, `Data.WritingOptions` out of `ExportModel.stage` and `EmergencyKitModel.stagePDF`,
       both staging borrowed `SecureBytes` (zeroised by the caller when done: a `defer`, and `discardFile()`), the
       Emergency Kit renderer handing over `SecureBytes` through `SecureBytes(wiping: NSMutableData)` with its `package`
       overload `pdf(for:observingBuffer:)`, `FileStagingFiles.writeExclusively` (both registered in `test_hooks` and
       `hook_lines`, their production calls required by a floor in `assert-unsafe-confined.sh` with its `test:scripts`
       case), "Emergency Kit PDF"'s exclusive-creation test over `writeExclusively`, and "Adversarial: staging files"
       and the two "Adversarial: Emergency Kit staging" suites.
     - **4b-4. The network** (built). `HTTPTransport` in `WatchwordHygiene` with its contract, `ScriptedHTTPTransport`
       and the one `StubURLProtocol` in `WatchwordTestSupport`, `TransportHTTPClient` taking the client's logic,
       `URLSessionTransport` in the Apple services with today's hardening, its timeouts from the client's `Limits` and
       its configuration test, `HTTPTransportError` and the client's mapping of it, `CorelibsURLSessionTransport` in
       `WatchwordLinuxServices` over `LockedValue` in its one guarded file, the contract run on both platforms (the
       Linux reported redirect declared `unmet`, an exit test matching corelibs' message), and the adversarial suite
       divided into "Adversarial: HTTP client" and the two transport suites (D8.1), with `required-suites.txt` following
       and `adversarial-suites.sh`'s `linux:` prefix, which its Linux suite is the first to need.
   - **4c. Store semantics** (built). `StoreChange.plan` and the sync-state decisions as core functions (D8.5), with
     `RecordStoreContract` and `SyncStateStoreContract` in `WatchwordTestSupport` and their `contract-runs.txt` entries.
   - **4d. The audit and the source tripwire**, in two pull requests:
     - **4d-1. The tripwire** (built). `assert-portable-core.sh` with its allowlist (D8.1, D8.6), its import checks
       (D1, D8.1) and its two rules for `Apps/` (D2, D8.4), run by `mise run audit` and the `linux` job (D6), with
       `test:scripts` cases; and what had to go before it could pass: the draws of an identifier in core logic
       (D8.6 #2), white space trimmed by Foundation's tables (`02-architecture.md` §15), errors made of a Foundation
       type.
     - **4d-2. The audit** (built) of the services and `Apps/`, with what it moved and what it kept (D8.4).
5. **Contracts, the emulated Keychain, the composition test and the primitives' conformance**, in three pull requests:
   - **5a. The stores' contracts and the primitives** (built). Contracts for `SharingStateStore`, `VerifiedContactStore`,
     `DeviceLocalStore` and `SyncStoreMarker` in `WatchwordTestSupport`, with their `contract-runs.txt` entries; "asks
     before creating" an obligation of every store that keeps files, in place of the tests slice 4b added for it; the
     transports' contracts completed (of two writers of one name at once one wins, an object of exactly the limit is
     read, starting a store again takes nothing away); the primitives' conformance suite (D8.2).
   - **5b. The Keychain** (built). `EmulatedKeychain` and its biometric gate over one `EmulatedDevice` in
     `WatchwordLinuxServices`, with `FakeKeychain` and `FakeBiometricGate` as controls over it; the contracts of
     `KeychainStore`, `BiometricGate` and `DeviceKeyStore`, with their `contract-runs.txt` entries;
     `WatchwordKeychainContractTests` running the Keychain contract in the signed scheme, and built by the one CI tests
     (its driver under `Apps/`, its shared sources in `OUTSIDE_SOURCES`), the `.enabled(if:)` conditions gone, and
     `app:test-keychain` checking the `keychain-host:` entries.
   - **5c. The composition test.** The composition's package test, its smoke path (also in the signed scheme) and its
     on-disk backup-exclusion check, pointing at slice 4b's iOS manual case for the protection classes (D2).

## Out of scope, recorded as follow-ups

- Ports for the app-only services (clipboard, sleep notifications, window protection, the scanner): the audit of slice
  4d found one decision in them, which locks clear the clipboard, and it is the core's (D8.4).
- Splitting `SecureMemory` into a primitive module and a bindings module (D8.2): the owner's decision.
- A signed CloudKit test host (the live CloudKit test, `CloudKitTransportTests`, is set up by no task or host).
- Any production Linux product.
- Narrowing the macOS package leg to the platform subset, once the Linux job has a record.
- The half of the nightly long run that uses the primitives on Linux as well as macOS (D6 keeps it on macOS, on those
  that ship).
- swift-crypto 5.x: a supply-chain decision for the owner (`07-supply-chain.md` §2), not taken here.
