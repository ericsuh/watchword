# Watchword — Implementation Plan

Version 0.1 (draft). Milestones are ordered so that every security-relevant layer exists, with its
tests, before any UI depends on it. Each milestone lists its exit criteria; the matching test
obligations are in `04-test-plan.md`. Each milestone from 2 onwards also records the environment
it has to be built in — a Mac with Xcode, or a remote/Linux session — summarised in the table
below.

## Where each milestone is built

Two execution environments are available, and the split between them is not a preference. It is the
Apple SDK boundary described in `09-cloud-sessions.md` §1.

- **Local macOS session** (or Remote Control into one): full Xcode, simulators, `xcodebuild`, the
  Xcode MCP server, and every Apple framework. The only environment in which the `app-tests`,
  XCUITest and AutoFill suites can run at all.
- **Remote/Linux session** (cloud session, `claude --cloud`, routines): `swift build`, `swift test`,
  both test frameworks, the adversarial suite and `-strict-memory-safety` — what `ci.yml` runs on
  Linux, and `.github/scripts/cloud-verify.sh` reproduces — and `swift format`, which `ci.yml` runs in
  its Mac package job only. No Apple SDKs, ever.

| Milestone | Remote/Linux with no loss of verification | Needs a Mac, and for what |
| --- | --- | --- |
| 0 — repository, toolchain, CI (done) | Yes; this is why cloud sessions work on this package at all | — |
| 1 — cryptographic core (done) | Yes since ADR 0006: every crypto suite runs, against swift-crypto's BoringSSL | The implementation that ships (CryptoKit, CommonCrypto), Security.framework |
| 2 — local vault and unlock (done) | No | Keychain, LocalAuthentication, App Group container, PDF generation, the `Apps/` project, XCUITest, on-device QuickType |
| 3 — sync (portable half and vault side done) | The change log, Lamport merge and multi-client simulation — done, with signing and encryption behind a port; multiple vaults, the device registry, enrolment over the transport and the automatic sync policy — done, portable, against swift-crypto; the account screens' models (`WatchwordPresentation`) | done: the production keyring in `VaultSession`, SQLite sync state, the conflict UI and its XCUITest, and the vault, device and quarantine screens with theirs; tested on a Mac over fakes and local folders: `CloudKitTransport`, the coordinated iCloud Drive transport and the sync driver; open: a run of the transports against CloudKit and in a real iCloud Drive container, `CKSyncEngine`, sync in production builds, the manual CloudKit workflow, the Secure Enclave device-key adapter |
| 4 — sharing (protocol core done) | The protocol core — membership chain, verified contacts, invitations, key grants, rotation plans — with real Ed25519 and HPKE through swift-crypto (ADR 0006), and its adversarial suite | the implementation that ships (CryptoKit); wiring into `VaultSession` and sync; `CKShare`, `UICloudSharingController`/`NSSharingService`, the folder-share flow; UI tests of leaving, removing, roles and rotation |
| 5 — AutoFill (portable core done) | The request model, TOTP, the passkey authenticator, identity planning, `VaultSession`'s conformance and the extension's screen model — done | the extension's password adapter and views compile, and their screen tests pass over a stand-in for the system's request; not run in a signed app on a device; open: every other request, identity publishing, device QA |
| 6 — hygiene (portable core done) | HIBP clients, scheduling, strength estimator, reuse/age/2FA checks, the report and `HygieneEngine` — done; the device-local file store, tested here too | done: the report UI and the `URLSession` transport, built and tested on macOS in CI, and the driver that runs checks in the apps; open: a run of the production wiring against the live service, a setting to turn the checks off, background-task glue, the report's snapshot tests |
| 7 — interchange (parsers, exporters, fuzz targets, session wiring and the encrypted archive done) | Parsers, adversarial parser tests, and the fuzz targets — a better host for them; the session wiring and the encrypted archive, portable through swift-crypto; done | the screens, built and UI-tested; the archive's suites pass on a Mac, over CryptoKit and CommonCrypto; open: Credential Exchange on iOS 26/macOS 26 and a device check of the screens' file protection |
| 8 — hardening and release | Reading the source for external review | performance and accessibility passes, TestFlight |

Four rules this split implies, all of which outlive the milestones they came from:

1. **A remote session can draft Apple-framework code; it cannot verify it.** Pair such a session with
   a Mac one that runs the suites before the pull request opens. The adversarial-test obligation in
   the working agreements below is discharged on the Mac, not in the session that wrote the test.
2. **`#if canImport(…)` fails silently.** On Linux a guarded suite is *absent*, not red: `swift test` goes green
   with whole files never compiled. Since ADR 0006 the crypto core, `VaultSession` and their suites have no guard and
   build there against swift-crypto, and since ADR 0012 the SQLite stores against a pinned library; the Keychain, the
   PDF and the other Apple adapters still compile out. A suite in a file one platform compiles is named in
   `mise-tasks/test/required-suites.txt` or `adversarial-suites.txt`, and an implementation of a port with a contract in
   `contract-runs.txt`, so that each is required where it compiles. Treat
   Linux green as a signal, never as the gate (`09-cloud-sessions.md` §4).
3. **Remote-capability is a design lever, not a fact about a milestone.** Milestone 3's merge logic is
   portable exactly as long as segment signing stays behind a port with a fake in
   `WatchwordTestSupport`; the moment `WatchwordSync` imports CryptoKit, the whole milestone becomes
   Mac-only. The ports list in `02-architecture.md` §15 is what keeps the boundary movable, and the
   same reasoning already keeps `WatchwordMatching` free of AuthenticationServices.
4. **No step may exist only as an Xcode MCP call.** The MCP server is a local-macOS convenience over
   the same toolchain CI uses; every milestone step must stay expressible as shell, or CI cannot run
   it (`CLAUDE.md`, and `09-cloud-sessions.md` §1 on Remote Control as the only way an agent reaches
   `xcodebuild`).

## Milestone 0 — Repository, toolchain, CI (done)

- SwiftPM package `Watchword` with the first pure modules (`WatchwordModel`, `WatchwordMatching`,
  `WatchwordGenerator`, `WatchwordEnvelope`) and both Swift Testing and XCTest targets.
- GitHub Actions on macOS runners: `swift build`/`swift test` on Xcode 16.4 (macOS 15) and Xcode 26
  (macOS 26), a dedicated adversarial-suite job, a strict-memory-safety job, formatting lint, and
  an Xcode app-test job that activates when the app project lands. (Amended 2026-12-10: the package tests run on
  Xcode 27.0 / macOS 27 only. The owner dropped Xcode 16 and Swift 6.0/6.1, and both manifests declare
  `swift-tools-version: 6.2`, the lowest that excludes them and still builds under CodeQL's default setup. The jobs
  as they are, on Linux and macOS, are in `04-test-plan.md` §7.)
- Exit: CI green on the pull request; docs in `docs/`.

## Milestone 1 — Cryptographic core (done)

- `SecureMemory`: `SecureBytes` with zeroisation, page locking where available, every unsafe
  construct marked `unsafe`.
- `WatchwordCrypto`: Secret Key generation/formatting/checksum; 2SKD (`PBKDF2` via CommonCrypto,
  `HKDF` via CryptoKit, combined with HKDF rather than XOR — ADR 0003 amendment); keyset creation and wrapping; vault key creation; HPKE wrap/unwrap;
  Ed25519 signing of membership and log segments; KDF calibration.
- `WatchwordEnvelope`: full encoder/decoder with AAD binding and version/kind/key checks.
- Exit: known-answer tests for every primitive, property tests for round-trips, adversarial tests
  for tamper/swap/replay/downgrade, KDF calibration test (≥300 ms on CI hardware is informational).

Status: delivered as specified, with these scoping notes.
- Signing is delivered as domain-separated primitives (`SignatureDomain.membership`, `.logSegment`).
  The membership-record and log-segment *formats* that use them belong to milestones 4 and 3.
- Replay of a record's *older* version is rejected by the sync layer's monotonic check
  (milestone 3); milestone 1 binds the version into the AAD so an old ciphertext cannot be
  presented as a newer one.
- `VaultKeyGrant` has no persisted encoding yet; it arrives with the membership records it travels
  in (milestone 4).
- Secure Enclave wrapping of the Secret Key was planned for the Keychain adapter (milestone 2) and was **not built**:
  the adapter stores the Secret Key as a Keychain item of class `WhenPasscodeSetThisDeviceOnly` and nothing more
  (`02-architecture.md` §4; review finding Z107). Open, with the Enclave device key of milestone 3.
- Crypto tests need CryptoKit and run in CI's Mac package job; since ADR 0006 they also run on Linux against
  swift-crypto, which is evidence about the logic and not about the implementation that ships.

## Milestone 2 — Local vault and unlock (done)

- `WatchwordStore` (SQLite ciphertext store in the App Group), `WatchwordKit.VaultSession`
  (create account, unlock, lock, CRUD items, history, trash), `UnlockPolicy`, Keychain and
  LocalAuthentication adapters, Emergency Kit PDF generation.
- `Apps/`: XcodeGen project with iOS and macOS app targets and AutoFill extension targets; minimal
  SwiftUI screens: onboarding (password + Emergency Kit), unlock, item list/detail/edit.
- Exit: scenario tests S1–S4 pass against `VaultSession` with in-memory ports; XCUITest smoke test
  of onboarding and unlock on both platforms; on-device verification of QuickType behaviour with
  overlapping domain identities (document the result in `02-architecture.md` §9).
- Environment: **Mac with Xcode.** Everything new here is Apple-framework-bound — Keychain,
  LocalAuthentication, the App Group container, Emergency Kit PDF generation — and this is the
  milestone in which `Apps/` first exists, so `xcodebuild`, the simulators and the Xcode MCP server
  become usable (and necessary). A remote session can draft the `WatchwordStore` schema and the
  `VaultSession` state machine, but cannot run S1–S4: those need real keysets.

Status: delivered, with these scoping notes.
- Modules: `WatchwordStore` (port, `InMemoryRecordStore`, `SQLiteRecordStore`), `WatchwordKit`
  (`VaultSession`, `UnlockPolicy`, `AutoLockPolicy`, `ItemCodec`, `EmergencyKit`, the ports) and a
  new `WatchwordPlatform` (Keychain and LocalAuthentication adapters, Emergency Kit PDF). The
  adapters are in the package rather than `Apps/` so every CI gate covers them; the four
  pointer-typed system calls they need live in `SecureMemory` (ADR 0001, milestone 2 amendment). (ADR 0012 has since
  renamed `WatchwordPlatform` to `WatchwordAppleServices` and moved `SQLiteRecordStore`, with every other service that
  needs no Apple framework, to `WatchwordCommonServices`. Its slice 4c is built too: what a commit does, and what the
  sync state store does with something it holds already, are decided in the core, and one contract runs over every
  store, `02-architecture.md` §6 and §7.6. So is its slice 4d: the core's sources are held to its rules
  by `mise run audit:portable-core`, and what the services and the apps decided is the core's or kept with its reason,
  the guide's D8.4.)
- `Apps/project.yml` exists, so the `app-tests` job is live: iOS and macOS apps, AutoFill extension
  *shells* (they cancel every request; answering arrives with milestone 5), and one XCUITest smoke
  test of onboarding, the Emergency Kit confirmation, item creation, lock and unlock, run on both
  platforms with in-memory ports (`--uitest`, Debug builds only).
- S1–S4 pass against `VaultSession` with in-memory ports for everything a single person's vault can
  show: S1's fill decisions over items read back from the store, S2's passkey and recovery codes
  (marking a code used is a new version with history), S3's three security questions, S4's PIN and
  card number. The two-member halves of S3 and S4 need the membership chain (milestone 4).
- **Not done:** on-device verification of QuickType behaviour with overlapping domain identities.
  It needs a physical device with the extension publishing identities, which is milestone 5's
  work; it is carried there and stays open in `02-architecture.md` §16.
- Also deferred: the encrypted per-item index record (§5) to milestone 5, the `changelog` and
  `sync_state` tables and tombstones to milestone 3, device-to-device enrolment to milestone 3
  (Emergency Kit entry works now: `unlock(password:secretKey:)`), and the F11.7 add-a-mismatched-host
  confirmation UI to milestone 5, where the mismatch is first observable. That confirmation is now built below
  the view (review finding Z61): `VaultSession.save(_:confirmingHosts:)` refuses a look-alike host the caller
  has not named, and `ItemEditorModel` asks; the editor's dialog is built and UI-tested. The
  assessment banner on revealing a secret (`05-anti-phishing.md` L6) is not built and stays open.
- The real Keychain needs an entitled, signed process; `swift test` and CI have none
  (`errSecMissingEntitlement`) and check the query attributes instead. On a Mac,
  `mise run app:test-keychain --team <ID>` runs the Keychain's contract signed, in the app-hosted
  `WatchwordKeychainContractTests` bundle (a free Personal Team is enough; `04-test-plan.md` §6.2).

## Milestone 3 — Sync

- `WatchwordSync`: change-log segments, snapshots, Lamport merge, `SyncTransport` protocol,
  `InMemorySyncTransport` for tests.
- `CloudKitTransport` with `CKSyncEngine`; `FileTransport` for the iCloud Drive container and
  Files-app folders.
- Exit: multi-client simulation tests (N clients, random partitions, concurrent edits) converge;
  CloudKit integration test against a development container runs in a manually triggered
  workflow with repository secrets; transport contract tests prove no plaintext leaves the core.
- Environment: **split, and worth keeping that way.** The change-log segments, snapshots, Lamport
  merge, `InMemorySyncTransport` and the N-client partition simulation are pure logic and belong in a
  remote session — provided segment signing and record encryption reach them through a port with a
  fake, so nothing in `WatchwordSync` imports CryptoKit. `CloudKitTransport` and the iCloud Drive
  `FileTransport` are Mac-only, as is the manually triggered CloudKit integration workflow.

Status: **portable half delivered** from a remote session, as the split above intended; **the vault side of the Mac
half delivered** on a Mac; the transports are open.

- Delivered (`WatchwordSync`, verified by `swift test` on Linux): the object layout and names; the `SyncTransport`
  port with `InMemorySyncTransport` and `FileSyncTransport` (a plain directory: create-once by hard link, no
  symbolic links followed, sizes capped); signed, sealed segments and snapshots with a bounded canonical parser;
  the `SyncKeyring`, `RecordMerger` and `SyncStateStore` ports; conflict-keeping merging (`ItemMerge`: a
  multi-value register per field with version vectors, concurrent values kept in `Item.conflicts` until resolved,
  notes merged line by line by `NoteText`; PRD F7.6, F7.7); and `SyncEngine` — download while locked, in-order merge
  that never skips a gap, explicit deletions whose erasure summary removes only what their author had seen
  (`DeletionRecordingStore`), publishing, snapshot election, garbage collection, a quarantine that keeps what it
  refuses, and reconciliation against local rollback. Supporting changes: `StoreChange.expectations` (compare-and-swap
  commits) and envelope kind 5, `snapshot`. Architecture §7.5 describes it.
- Exit criteria: the N-client simulation (random partitions, an eventually consistent server that delays,
  reorders and duplicates, concurrent edits and deletions, devices locking) converges, a device joining afterwards
  from snapshots sees the same vault, and no title or secret reaches the transport — every push, and 2,500-step
  five-device runs nightly. It also checks that no field value any device saved is lost, and models a stray object
  and rolled-back sync state. It found three convergence bugs (`06-adversarial-review.md` §H, Y1–Y3); an independent
  review found six more (Y8–Y13); each now has a regression test that reproduced it. The suite "Simultaneous edits
  across devices" covers the everyday cases end to end: separate fields, separate items, a long note edited in
  different places and on the same line, one field edited on three devices, trash or permanent delete against a
  concurrent edit. The transport contract runs against both transports. The CloudKit
  integration workflow is not built.
- **Audit of the merge as a CRDT, delivered** (remote session; `10-sync-correctness.md`, `06-adversarial-review.md`
  §H, Y18–Y30). The item merge is now an exact join on every component — field order included (a stored
  last-writer-wins register), and resolutions' discards (a version vector per group) — on any metadata, not only on
  honest devices'; a permanent deletion is one deterministic write to the versions it does not cover; and a record's
  metadata is bounded by the record's own version as it is read. Checked against the specification of a multi-value
  register under random histories, over every history of small configurations (counts asserted), and on arbitrary
  metadata (suite "sync log, item metadata"). Thirteen findings: ten fixed with regression tests, three outside the
  merge tracked with tests recorded as known issues or a named remedy — the engine must pass a tombstone's version to
  the merger (Y28, fixed when the sync-core work merged: the engine passes the joined erasure's stamp, and a record's
  erasures are joined as a set of deletions, `ItemErasures`), `VaultSession.save` must refuse a draft made from an
  older version (Y29), and the session should show items as the merge reads them (Y30); both fixed when the session
  integration merged (`versionConflict`; every read is `ItemMerge.canonical`).
- Adversarial suite "sync log" (A1, insider and former devices, A8): byte flips anywhere, moved and replayed
  objects, withheld segments, forgeries, record swaps inside a validly signed segment, versions for another device
  or vault, implausible versions (U5), stale snapshots, local rollback, tampered staging, parser mutations and
  planted symbolic links. Signatures and encryption are fakes there; real primitives are the crypto core suite's.
- **Vault side, delivered (Mac):** `VaultSession` is the production `SyncKeyring` and `ItemSealer` (AES-GCM under the
  vault key; the account's Ed25519 key over the object's name and envelope, checked while locked against a Keychain
  copy of the public key) and runs `SyncEngine` from `sync()`; the merger is `ItemRecordMerger`, moved into
  `WatchwordSync` so the app and the simulations share it. Every save is stamped through `ItemMerge.stamped`,
  ignoring the caller's sync metadata, and committed conditionally on the row it read; the session's deletions go
  through `DeletionRecordingStore`. `resolveConflict`, `quarantinedVersions` and `discardQuarantined` are the
  person's side of F7.6 and F7.7. `SQLiteSyncStateStore` persists the state in `sync.sqlite` beside the record store.
  The app has Sync Now in Settings, a conflict badge in the list and a conflict section in the item detail;
  `SyncConflictTests` (XCUITest, iOS simulator and macOS) renames one item on two devices — the second is `UITestPeer`,
  an in-process session of the same account — and resolves the conflict through the UI. Architecture §7.6 describes
  it. Tests: suite "Vault session: sync between devices" (two real sessions: round trip, ciphertext only, conflict
  and resolution, locked download, deletion against an unseen edit, the purge, SQLite across a relaunch), "Sync state
  store contract" over both stores, and the adversarial suite "sync with real keys" (byte flips, a foreign signer,
  moved objects, an insider's record swap, a missing Keychain key, the adapter after lock).
- **Sync core, delivered (portable; written and run in a remote Linux session, against swift-crypto):**
  - *Multiple vaults* (F2.1–F2.3): vaults the account owns are created, renamed, listed and deleted, each with
    its own key wrapped under Ksym and a sealed description; items are listed per vault and across vaults,
    copied, and moved (a copy and the original trashed in one commit, then deleted like any permanent deletion);
    search runs over decrypted items in memory. `sync()` syncs every vault. Architecture §7.7.
  - *Account objects and enrolment* (F5.2, F10.2): the account header, the registry and a vault directory on the
    transport; `VaultSession.enrol` joins a second device from the transport, the password and the Secret Key
    alone; a password change is the account's and reaches every device. Tests enrol devices for real over
    `InMemorySyncTransport` (`TestVault.enrolledDevice`). Architecture §7.7.
  - *Device registry* (review findings D9, Y5, Y6): a device signing key behind the `DeviceKeyStore` port
    (software Ed25519 in the Keychain; P-256 verification in place), both signatures on everything written, a
    grow-only registry of signed entries with password changes as checkpoints, revocation with or without a
    password change, revoked devices retired from garbage collection and snapshot election. Architecture §7.8,
    which also states what revocation does not do.
  - *Automatic sync policy*: `AutoSyncPolicy`, pure and clock-injected. Architecture §7.9.
  - Tests: suites "Device keys and signatures", "Device registry", "Published account header" (crypto);
    "Automatic sync policy", "Account object names", "Sync engine: revoked devices" (sync); "Vault session:
    vaults", "…vaults across devices", "…enrolment from the transport (F5.2)", "…devices, revocation and
    password changes", "Multi-device vault simulation" (`LongRunningVaultSimulationTests`: real sessions,
    several vaults, moves, enrolment and a revocation mid-run; converges and loses nothing); the adversarial area
    "account enrolment and device registry", and more threats in "sync with real keys".
  - The package tests above run on Linux and on a Mac; the real Keychain needs a signed process.
  - **`Apps/`:** `UITestPeer` now joins as any new device does, `VaultSession.enrol` with the Emergency Kit's setup
    code over the shared in-memory transport, after the app's session has synced once (`SyncConflictTests` does).
    The screens for vaults, devices, a changed password and revocation are below ("The account screens").
- **Transports and the sync driver, drafted (remote session; now in
  `WatchwordAppleServices`, the driver in `WatchwordKit`; architecture §7.2, §7.3, §7.9).**
  Written on Linux, where only the portable parts compile. **The Apple code compiles and its tests pass on a Mac, over
  fakes and local folders; none of it has run against CloudKit or a real iCloud Drive container.**
  - Portable, run on Linux: `SyncTransportError` gained `rateLimited(retryAfter:)`, `quotaExceeded`,
    `notAuthenticated`, `storeReset` and `conflictingVersions`, and `stopsSync`; the engine and the session stop a sync
    on each stopping error as they always did on `unavailable`, and the reports carry the reason
    (`transportFailure`); `AutoSyncPolicy.syncThrottled(retryAfter:)` lengthens the backoff to the wait asked, within
    its cap; `FileSyncTransport` exposes synchronous forms for coordinated callers and lists iCloud placeholders;
    the transport contract moved to `WatchwordTestSupport` (`SyncTransportContract`); `AutoSyncDriver`, the timer,
    with an injected clock. Tests: "Sync transport failures", "File sync transport: iCloud placeholders", "Automatic
    sync policy" (throttling), "Automatic sync driver".
  - Mac only: `CoordinatedFileSyncTransport` (file coordination, placeholders and evicted files; conflicts were
    refused then, and are handed to the engine now, below)
    with `SyncFolderPresenter`; `CloudKitTransport` (private database, custom zone, create-only saves, typed errors)
    over the `CloudKitDatabase` seam. Tests: "Coordinated iCloud Drive transport", "CloudKit transport" (the contract
    over a fake database with CloudKit's save-policy semantics; a real-container test only with
    `WATCHWORD_CLOUDKIT_CONTAINER` in a signed host), and the adversarial suites "Apple adapters: iCloud Drive
    transport" and "Apple adapters: CloudKit transport".
  - *After the adapters' review* (`06-adversarial-review.md` §P, AD1 to AD10): the sync outcome is read from every
    vault and shared vault, and one sync asks a stopped transport once (`transportStopped`); CloudKit never recreates a
    zone this device has seen (`SyncStoreMarker`), caps listings (`listingTooLarge`) and refuses one broken record alone
    (`objectUnreadable`); the coordinated transport gives up at a deadline and re-checks downloads inside the read;
    the HTTP client clamps its limits and sends minimal headers; the device-local store checks its whole path and
    never writes through a link. The first macOS run (Xcode 27) compiled the adapters and found two test faults (AD9,
    AD10), fixed. Linux tests: "Automatic sync outcome", "Sync transport failures", "Sync store marker", the
    device-local store's suites and "sync log"; the rest are Mac only.
  - **Decisions for the owner:** what to do with an iCloud Drive object that has conflict versions and with iCloud's
    `N 2.wwe` copy of a duplicate create — decided on 2026-11-17, "try to detect and merge them", and built (next
    point); and the flow to start again after a `storeReset` — decided on 2026-11-17, re-upload, "but ask the user
    first", and built (the point after).
  - **Conflict copies** (owner decision, 2026-11-17; architecture §7.5 "Conflict copies", §7.3). Portable, run on
    Linux: `SyncTransport.listWithCopies` and `fetchCopies` (default: one copy), with `InMemorySyncTransport`,
    `FileSyncTransport` (renamed duplicates `N 2.wwe` to `N 64.wwe`) and `SimulatedServer` able to hold copies; the
    engine checks each copy alone (container, kind and context, signatures; then the usual checks at merge), refuses a
    name none of whose copies verifies, uses the one that does, merges every verifying copy of a fork in a vault of
    one account (acknowledgements by minimum, snapshot coverage by maximum, late copies applied like a stale
    snapshot, a forked device owing a hand-on snapshot, `SyncState.handOnOwed`), and refuses several verifying copies
    in a shared vault (`conflictingVersions`); bounds per name and per sync; nothing is resolved on the provider and
    the count examined is remembered (`SyncState.examinedCopies`); staged copies are stored together
    (`StagedObject.storageBytes`). Tests: "Conflict copies: transports", "… what is staged and remembered", "… the
    engine", six in "sync log" and two in "sync with real keys", and the long simulation plants junk and forked
    copies. Mac only, tested there with renamed copies in a local folder: `CoordinatedFileSyncTransport.listWithCopies`/`fetchCopies`
    (conflict versions and renamed copies under coordination; `fetch` no longer refuses a conflict; `delete` removes
    the versions with the object), `SQLiteSyncStateStore`'s staged rows through `storageBytes`, and their tests
    ("renamed duplicates…", "an engine reads the genuine object…", "planted renamed copies…"). `NSFileVersion`
    conflict versions themselves exist only in a real ubiquity container: no test creates one.
  - **Before relying on any of it:** run the CloudKit test from a signed host against a development container (its
    schema needs `WWObject.name` queryable) and the coordinated transport in a real ubiquity container (downloads and
    evictions by iCloud itself are not exercised by any test).
- **The account screens, built (CI's `app-tests` runs them on macOS and an iOS simulator):** the remaining UI of this milestone and of milestones 4,
  6 and 7, over portable view models in a new target, `WatchwordPresentation` (`02-architecture.md` §15), whose
  logic `WatchwordPresentationTests` runs on Linux against real sessions. Settings opens each screen in a sheet of
  its own: **Vaults** (list, create, rename, a vault filter in the item list, and for a shared vault its role and a
  banner where it cannot be changed, including "update Watchword" for one gone on in a later format); **Devices** (the
  list, removal with a new password by default or, with both statements confirmed, keeping it; a sync status with
  `requiresNewerVersion` as "update the app" and `snapshotWithheldBy` naming the devices); a password changed on
  another device is a notice after sync, and the unlock screen explains `passwordChangedOnAnotherDevice` and offers
  `ignoringPasswordChange` for the person who did not make the change; **Held-Aside Changes**, the quarantine
  (`VaultSession.quarantine()`, new: each version with its vault, so shared vaults' held-aside writes are listed
  first, as review finding S49 requires), discarded only through a confirmation. XCUITests: `DeviceRevocationTests`
  and `QuarantineTests` (`04-test-plan.md` §5), with `UITestPeer` able to join, change the password and write a
  version past the UI-test launch's version-jump ceiling of 16.
- **The trash, the Secret Key at unlock, and the editor's fields** (architecture §10, §15; built and
  UI-tested): a **Trash** screen in Settings (what becomes of each item, Restore, Delete
  Permanently, each of the version shown); the unlock screen asks a device that has no Secret Key for the one on the
  Emergency Kit; and the item editor, for every kind of field but a passkey (below). Logic in `TrashModel`, `UnlockModel`
  and `ItemEditorForm`; the session's deletion and restore take the version shown.
  XCUITests: `TrashTests`, `SecretKeyEntryTests`. Open: a way to take an item out of a deleted vault (it can only be
  deleted), and the restored-device case on two devices (`manual-tests/keychain-and-device-binding.md`).
- **Changing the account password** (PRD F10.1; architecture §7.8, "Changing the password from Settings"): Change Account
  Password in Settings, over `ChangePasswordModel`, for an account with sync or without; before it, removing a device
  was the only way to a new password. The session refuses a change beside one that stands from another device and the same
  password, derives off the actor, and settles a commit that failed by what the file holds. XCUITest:
  `ChangePasswordTests`, on a Mac and an iPhone simulator. Open: changing the Secret Key; the account re-key, which alone
  would take the keys from someone who has opened the vault; and a view for following a change made at the same time on
  another device (`DevicesModel.follow`, below), until which such a device is removed and set up again. Open too:
  removing a device with a new password says beforehand that devices set up with a waiting change are left out
  (`DevicesModel.revocationWarning`) and does not ask, as Change Account Password does (`passwordChangesPassedOver`; §7.8,
  the third limit); and nothing on this device can show or remove a device left out that way.
- **The full item editor** (PRD F1.2; architecture §15): fields of every kind but passkeys, added, renamed, moved and
  taken out one by one; one-time codes from a setup link or key, with the live code on the item's screen; security
  questions; recovery codes, marked used one by one; tags; and going on from the item as it is now where it changed
  elsewhere before the save. Logic in `ItemEditorForm`, `ItemEdits`, `UnappliedChange`, `ItemEditorModel`,
  `FieldDisplay` and `ConflictDisplay`, tested on Linux; the views and UI tests (`ItemEditorTests`) build and run only
  on a Mac. Open: scanning a setup key's QR code; a screen for the values an edit put aside
  (`Item.retainedValues`); the generator's options in the editor.
  Open too: a password the person saves from AutoFill over one in conflict (`updateLogin`) settles the conflict for the
  password just used, and the value kept beside it goes to `Item.retainedValues`; the extension would have to say so
  first.
  Open too, on the screens as they were before the editor and are still: Generate replaces a password that is there
  without asking (Cancel brings it back); Save is not offered to an item without a title and does not say why; hidden
  values to choose between read alike to VoiceOver; the question about a website speaks of the item's password where it
  has none; and an iPhone's secure field may clear an old password at the first letter (`manual-tests/item-editor.md`).
  Open too: the question about a look-alike website can name one the person did not add. Websites are judged before the
  version is (`VaultSession.save`), so one the item had when the editor was opened, and lost elsewhere since, counts as
  added. Nothing is saved by the yes: the version is refused then, and the editor opens again.
  Open too: **the size of an Apple Passwords export**. The CSV has a row for each website of an item and repeats its
  notes in every row (`PasswordCSV`), so an item that another member of a shared vault makes writes a file that grows
  with the one times the other. Measured on Linux: 250 websites and 50 kB of notes (68 kB stored) give 12.5 MB, 500 and
  100 kB (136 kB) give 50 MB, and 1,000 and 200 kB (272 kB) give 200 MB in 2.5 s: four times as much for an item twice
  as large, or about 3 GB for one of 1 MiB. It is written off the session's actor, so `lock()` does not wait for it. The
  fix changes the format: one row that has the notes, or a bound on what is written, reported.
- **An item's earlier versions** (PRD F1.4; architecture §15): what each held and when it was replaced, an old secret
  shown and copied, and one old field put back. Logic in `ItemHistoryList`, `EarlierVersion`, `EarlierField` and
  `ItemDecisionModel.putBack`, tested on Linux; the views and the UI test (`EarlierVersionsTests`) build and run only on a
  Mac. Open: a version records the item's fields alone, so an earlier title, website, tag or note cannot be shown.
- **Starting again after a reset** (owner decision, 2026-11-17: re-upload, "but ask the user first"; architecture
  §7.10). Portable, run on Linux:
  - *Engine.* `SyncEngine.sync(handingOn:)`: one snapshot of everything the device holds, written only on that
    argument and only where the store lacks something it merged; `SyncState.ownUnlistedThrough`, `handedOn`,
    `storeResetSuspected` and `highestOwnSnapshot`; `SyncReport.storeLacksObjects`, `reuploadRefused` and
    `replayPostponed`. While a reset is suspected and unanswered: no snapshot, no collection, no replay. A replay is
    also postponed whenever the log cannot be listed. `SyncTransport.startStoreAgain` (default: nothing).
  - *Session.* `VaultSession.reuploadPlan()` and `reuploadAfterStoreReset(confirming:)`;
    `AccountSyncReport.storeNeedsReupload` and `reuploadRefusals`; a store that holds none of the account's objects
    is reported as `storeReset` once this device has synced, and nothing is published into it (`syncAccountObjects`,
    `hasSyncedBefore`); the sharing pass is skipped at a reset store. Shared vaults are refused
    (`ReuploadRefusal.sharedVault`).
  - *Presentation.* `SyncNotice.storageNeedsUpload`, `sharedVaultsNotUploaded`, `vaultsTooLargeToUpload`;
    `ReuploadQuestion` (the wording); `DevicesModel.askToUploadAgain`, `confirmUpload`, `declineUpload`.
  - *Test support.* `ResettableSyncTransport` (a store that says it was reset, and records every create);
    `InMemorySyncTransport.removeEverything` and `SimulatedServer.removeEverything` (an emptied folder).
  - *Mac only:* `CloudKitTransport.startStoreAgain` and `CloudKitDatabase.deleteZone`, with
    tests against the fake database ("CloudKit transport" and its adversarial suite); the alert and button in
    `Apps/Shared/DevicesView.swift`.
  - Tests: "Store reset: the engine", "Store reset: the session", "Screen models: after the sync storage was
    reset", and adversarial tests in "sync log", "sync with real keys" and "account enrolment and device registry"
    (`04-test-plan.md`); `LongRunningSyncSimulationTests` resets the store mid-run. Review: `06-adversarial-review.md`
    §S.
  - **For the owner:** (1) a shared vault is not uploaded again and its log does not sync after a reset; restoring
    it needs devices to keep the signed log, or a later membership format (§7.10). (2) Nothing tells a second device
    that the first person declined: each device asks its own person. (3) At an emptied store new edits also wait for
    the answer; in a store another device has started again they are published behind a gap. (4) A vault over the
    64 MiB envelope limit cannot be uploaded again in one snapshot.
- **Still open (Mac):** sync in production builds (choosing a transport, enrolment and settings; until then the app is
  built without `SyncSettings`), with the app creating an `AutoSyncDriver` and registering for CloudKit pushes;
  `CKSyncEngine`, if its scheduling is wanted over the driver; a run of `CloudKitTransport.startStoreAgain` against
  CloudKit, of a deleted zone and a reset key (§7.10: Apple's prescription is followed, unverified);
  uploading a shared vault again after a reset (refused: §7.10); a run of the conflict-copy adapter
  in a real ubiquity container, where alone an
  `NSFileVersion` conflict exists; merging a forked position in a shared vault (refused: `02-architecture.md` §7.5);
  the manual CloudKit workflow; the Secure Enclave `DeviceKeyStore` adapter; and item history in records of its own, so
  the never-pruned history (F1.4) no longer counts against an item's 1 MiB payload.
- **Still open (design):** an account re-key — new keyset and Secret Key, vault keys rotated — which is what ends a
  revoked device's reading if it held the keyset (architecture §7.8, §16); it belongs with vault-key rotation in
  milestone 4. It is also the only cure for what a revoked device that kept the account key can still do to the
  other members of a shared vault: keep that member's devices in question (review finding Z6, architecture §8.10).
  Collecting a deleted vault's objects from the transport.
- **The log engine gets no new work** (ADR 0011, owner decision of 2027-01-01). Of what this list still calls open,
  everything about segments, snapshots, streams, positions, conflict copies and a shared vault's judge goes with it.
- **Owed by the change that connects the band engine to the session** (ADR 0011, change 5): what is saved between a
  registration's look at the old device ID's rows and its commit is sent by nobody today (`02-architecture.md` §6.1,
  "Open"). The engine looks for what a given-up ID wrote in the rows at every sync, never once at registration. Its test
  saves a new item and an edit in between, and both reach another device.
- **Still open, from the audit of 2026-11-17 (`06-adversarial-review.md` §Z, Z20 to Z29):** keying the record store by
  (vault, record, kind), with its migration, so that a record ID in one vault cannot collide with another's (Z22; the
  engine now confines a collision to the one entry); a skip the author signs and readers honour, for an unsigned object
  squatting at a device's next sequence number (Z24); refusing at download a segment that an ended account's cut cannot
  admit (Z27); an intent row in the record store's own transaction, for a crash between a deletion and its tombstone
  (Z28). From the review of those fixes (Z30 to Z39): signing the quarantine's rows and taking out a kept version once a
  version that supersedes it is merged (Z37), which want a column and an index in that schema; charging a snapshot's
  entries to the snapshot's author rather than to the device each names (Z38), which wants a column too; and, for a
  device that has never published in a vault, an unfetchable name in its stream still holds its publishing there (Z31).
  From the review of the second round (Z135 to
  Z143): a keyed or cryptographic digest for the quarantine's index, a schema version 4 migration (Z141); a rule for a
  restored device whose collected floor is older than its stream, which would let the anchor survive a store that
  withholds a device's head and re-lists an older object of its own (Z135; the floor itself is in the signed state since
  Z149); and coverage recorded per signer, so that a claim an honest device carried on can be traced to an insider
  (Z139). From the review of the third round (Z144 to Z149): handing on, in a shared vault, what only a revoked device's
  own versions carried, which a device joining after the revocation never receives (there is no snapshot to carry it,
  Z144); keeping the report of another account's segment in a device's own stream beyond the sync that met it (Z146);
  and the owner's choice for a crowded digest, between withholding snapshots until the person discards entries (built)
  and counting the drop without remembering it (Z147). From the review of the fourth round (Z150 to Z156): a replay when
  a registry changes which accounts list a device, without a revocation (Z153); Z150's planted listing and Z152's
  promotion window and rotation are gone with Z157. From the review of the fifth round (Z157 to Z161): reading a revoked
  device's segments for the index alone, up to its account's cut, so that a device that built its index after the
  revocation of a device of an account that may no longer write judges as the others do (Z158); and an author-signed
  skip that readers honour, so that an object at a device's next number (junk, or since Z157 another member's signed
  object) stops nothing (Z24, Z157's owner decision). From the review of the sixth round (Z162 to Z166): re-enrolling a
  device of an account from before IDs committed as a new device from inside the app (today: erase and enrol again), and
  finding, at `shareVault`, values stamped by such a device, which members hold aside (Z162); the signed skip of Z24
  (Z164); a bound on what a removed member's own streams add to the index (Z166). From the review of the seventh round
  (Z167 to Z169): the in-app re-enrolment must park the old ID's pending deletions while a shared vault holds an edit of
  the old ID that nobody received, as a restore onto other hardware does (`vaultsHoldingEditsNobodyReceived`,
  `releaseParkedDeletions`, Z167, Z170). From the review of the eighth round (Z170 to Z172): the Devices screen and
  Settings show the copies that hold deletions back (`SyncNotice.copiesReachedNobody`) as text only; a button that moves
  each out of its vault, and a way out for a copy this device may not move or delete (read-only, no key here), are open
  (an owner decision, Z170).
- **Still open (views, after the audit of 2026-11-17):** choosing between pending password changes on the Devices
  screen (`DevicesModel.passwordChanges`, `describe` and `follow`, over `pendingPasswordChanges`,
  `describePasswordChange` and `followPasswordChange`, which takes the current password as well as the change's,
  Z13 and Z14; the lock screen reports `tooManyPasswordChangesPending` and `passwordChangeRevokesThisDevice` in
  words, Z1 and Z8, and what the first advises, to choose the device under Devices, waits for this view); the member list's warning that a member's devices disagree (Z6). The models are written and
  tested; no SwiftUI view uses them.
- **Still open (settling a member's contested devices, Z11):** the twelve-digit member devices code is gone
  (`memberDevicesCode`, `verifyMemberDevices`, `DevicesModel.devicesCode`, `SharedVaultModel.verifyDevices`): about
  40 bits of a value the member's key holder can grind. Re-verifying a member's devices after a fork is to be part
  of the vault sharing code session of ADR 0010; until it is, a contested member registry stays contested and is
  reported, and comparing safety numbers again does not settle it.
- **Still open (keys, tracked by the review of the audit's fixes):** the pins of other members' registries are
  local state that A8 can delete or roll back (Z15; a digest or counter in the Keychain next to the registry anchor,
  and a rule for a mismatch); account header names carry no digest, so a name created first keeps a genuine header
  off the store, and planted headers under invented device IDs still use up enrolment's three derivations (Z16).

## Milestone 4 — Sharing (protocol core and session integration done; transports and UI open)

- `WatchwordSharing`: membership chain, invitations, fingerprints, rotation on removal/leave,
  the client's refusal of a former member's writes; CloudKit `CKShare` and `UICloudSharingController`/
  `NSSharingService` integration; folder-share flow for the file transport.
- Exit: S3 and S4 pass end-to-end with two simulated users over `InMemorySyncTransport` and over
  CloudKit (manual workflow); adversarial tests for forged membership, stale-admin signatures,
  key substitution by the server, and post-revocation access.
- Environment: the protocol core was built and tested on **Linux**, which ADR 0006 made possible after this plan
  was first written: Ed25519 and HPKE run there through swift-crypto, so the chain-walking logic and the adversarial
  tests use real primitives, not fakes. Everything else is **Mac**: CryptoKit (the implementation that ships),
  `CKShare`, the sharing controllers and the UI.
- **Before sharing ships:** a removal can take the member's older work out of the vault on every device, where it is only
  held aside (`06-adversarial-review.md` Z304, Z305). ADR 0011's decision 3 does away with what causes both. Its
  decision 4 is **implemented**: every member writes and may rename the vault, there is no read-only role, and a change
  of role carries no cut (`02-architecture.md` §8.1, §8.7).

**Delivered: the protocol core** (`02-architecture.md` §8), in `WatchwordSharing`, depending only on
`WatchwordEnvelope`, `WatchwordCrypto` and `SecureMemory`:

- the membership chain: `MembershipRecord` (canonical binary, bounded parser), `MembershipRules` (who may sign what),
  `MembershipLedger` (verification from the pinned owner and the records already held; a grow-only tree of valid
  records with the accepted chain a deterministic function of it, so concurrent administrators and any order of
  arrival settle the same way everywhere; removals that lose a fork owed and carried out again; proposal status;
  signed persistence), `writePermission` and `writeStanding` (F4.5): whether an account may write now, and which of
  its writes count once it may not, by the **write cut** that the record ending its permission carries, the same on
  every device;
- fingerprint verification: the typed full code (the 60-digit fingerprint) and the scannable `FingerprintCode`, `VerifiedContacts` (signed
  pins behind the `VerifiedContactStore` port), the `KeyBundleDirectory` port, and both sides of an invitation
  (`OutgoingInvitation`, `IncomingInvitation`) as state machines that cannot wrap or accept a key before the
  fingerprint is confirmed (F4.1, F4.2), and `MemberKeyCheck`, the comparison of a chain's member keys with the
  pins that anything wrapping a key must present;
- key grants: `KeyGrantCodec`, and `MembershipLedger.grantSender`/`openGrant`, which accept a grant only from the
  account the chain entitles;
- removal, leaving and rotation: `RotationPlanner`, `RotationPlan` (data, signed, resumable), `LeaveRequest`,
  `PendingRotation` (F4.3, F4.4), and `recordsToReseal`; the per-item-keys question decided against (ADR 0007,
  closing D10);
- tests: unit suites for every encoding and transition, known answers from an independent Python implementation,
  the two- and three-member simulation over a hostile store (`SharingScenarioTests`: S3 and S4 at the protocol
  level), and the adversarial area "sharing and membership" (`04-test-plan.md` §6.4). Reviewed three times:
  `06-adversarial-review.md` §I (S1 to S16 by the author, S17 to S27 from independent reviews, S28 from the final
  verification and S29 to S31 from the work on it, each fixed with a regression test or recorded as accepted).

Verified on Linux only (swift-crypto over BoringSSL). A macOS run against CryptoKit is still owed; the one place
the two are known to differ, randomised Ed25519 signing, is why bundles are compared by key rather than by value.

**Delivered: the integration into `VaultSession` and `SyncEngine`** (`02-architecture.md` §8.10), on Linux: per shared
vault a ledger, keys from grants, at most one rotation plan, the pending proposals and a signed stream index, behind
the `SharingStateStore` and `VerifiedContactStore` ports (in memory, and `SQLiteSharingStore`);
the sync pass of §8.8 inside `syncAll`; `SyncKeyring.verify` from the ledger's keys, `writeStanding` and the
members' device registries; the write cut over sync's own segments, applied value by value through each value's
revision and taken out of what was merged (S28 closed in the product); re-sealing through `ItemMerge.written`; the
session API a UI calls (verify, share, invite, accept, leave, change role, remove, rotate, status); `SyncEngine`
quarantining a version whose merge cannot be sealed (Y37); scenarios S3 and S4 through `VaultSession`s of different
accounts over `InMemorySyncTransport` (`SharedVaultScenarioTests`) and the adversarial suite "shared vaults through the
session" (a removed member's late writes, a forged grant, objects swapped between vaults, a rotation
interrupted by `lock()`). The integration's review (`06-adversarial-review.md` §I, S36 to S43) found S28 still open
through stamps a writer chooses, the vault's description and erasures; values are now judged by their bytes against
the segment that carried them, descriptions by the write that chose them, and a replay rebuilds erasures. Key IDs
another vault holds are refused, member registries are anchored per vault, and a replay that is asked for is written
down. Note-line removals, discards and history entries name the write that made them and are judged like values
(S32, S43), and a version whose clock holds an edit outside a cut is held aside with it (S44), as is one claiming
edits a current member has not published (S46) and a tombstone whose erasure summary does either (S45). Descriptions
merge by the stamp of the write that chose them (S54), and a device seals again, after a rotation, only what it has
judged against the new head (S59; `02-architecture.md` §8.7, §8.10). From 2026-11-17 until ADR 0011's decision 4 only
the owner and administrators could rename a shared vault (`06-adversarial-review.md` §T).

**Delivered: vault sharing codes** (ADR 0010, the owner's option A; `02-architecture.md` §8.4), on Linux: the
`SharingBoard` port with `InMemorySharingBoard`, the session's three board messages and the transcript
(`VaultSharingCode.swift`), both sides as state machines (`SharingCodeStarter`, `SharingCodeJoiner`) that yield
`SharingCodeEvidence` only from a typed code or a scan that matched, `VerificationMethod.sharingCode`, the scanned
`ScannedSharingCode`, and the invitation sent inside the session; in `VaultSession`, the session in memory with the
lock checked before anything reaches the board, the pins it makes, "keys changed" settled only to keys a chain lists,
and the invitation through it (`VaultSession+SharingCode.swift`); the screen models (`InvitationModel`,
`AcceptInvitationModel`, `MemberVerificationModel`), with the full code as the fallback and "I compared them myself"
removed (G3); a fuzz target (`sharing-code`); and the SwiftUI screens, a VisionKit scanner on iPhone and iPad, and
XCUITests over a Debug-only stand-in for the other person and the camera, run by CI's `app-tests`. Tests:
"Vault sharing codes" (`WatchwordSharingTests`, known answers from Python `hashlib`), "Vault sharing codes through
VaultSession", the screen models in "Screen models: sharing", and the adversarial areas "sharing and membership"
(`AdversarialSharingCodeTests.swift`) and "shared vaults through the session"
(`AdversarialSharedVaultSharingCodeTests.swift`); reviewed in `06-adversarial-review.md` §U. The manual cases are
`docs/manual-tests/camera-scanning.md` and `vault-sharing-code.md`.

**Still open:**

- A macOS run of all of it against CryptoKit, and a session test over `SQLiteSharingStore`, which has only a suite of
  its own.
- The sharing board's production adapter, beside the key directory's (neither exists): until then a vault sharing
  code session runs only in tests and a `--uitest` launch, and a release build offers none.
- Sharing state on a member's other devices (review finding S35): today each device accepts the invitation itself,
  and until it has, holds the vault closed and says so (Z41: the account's signed marker and the granted key's wrap
  tell it the vault is shared). The vault's screen offers "Set Up on This Device" (`setUpSharedVaultAgain`, V33) and
  shows the invitation to paste into the accept screen. Syncing the ledger and pins between an account's devices,
  signed by the account, is not built.
- A shared vault this account was removed from whose ledger is lost on a device (V33): it stays readable and closed,
  and no invitation can set it up again. Whether the person gets "Stop using this vault on this device" (dropping the
  local copies) is an owner decision. An unavailable vault is also downloaded and refused again at every sync (V37,
  bandwidth only).
- A vault whose owner the account's devices disagree about (one of them was led into another chain, Z59) is held
  closed on all of them, and nothing ends that: no marker is retired. A retirement the person chooses, signed by the
  account and a device registered now, with the joined chain forgotten on the device that joined it, is the design;
  it is the owner's to decide.
- Settling a contested member registry with a vault sharing code session (owner decision, open). Z11 removed the
  twelve-digit member-devices code and left `membersWithDisagreeingDevices` reported with nothing that settles it,
  pointing at ADR 0010's session, whose transcript could cover the member's registry tip. With this branch merged the
  session exists and every device ID commits to its account (Z157), but a session authenticates account keys, which
  both branches of a forked registry share: settling one would need the transcript to carry the registry entry each
  side follows and a new pin-moving step (`MemberRegistryPin`, Z6, Z12) on that evidence. That is a protocol change
  (a new transcript version under its own ADR), not wired here; until the owner decides, a contested registry stays
  contested and reported.
- Sharing a vault whose log was compacted is refused (`historyCompacted`, Z42): values that survive only in a
  snapshot have no attribution in a shared vault. A rule for them (the owner account vouching for its own devices'
  pre-sharing values) is open, and is the owner's decision.
- An addition that loses a fork alone and is never replayed leaves its grant of the current key standing, unreported
  (Z43 covers the addition its branch went on to undo). A member who writes into a device's stream before that
  device's first segment in a vault takes the stream there (Z46, an insider's denial of service). A leaver's device
  cannot take itself off the transport's share (`ShareAccessControl` has no leave operation, Z45).
- An erasure summary claims what a late writer had seen when the deleting device had merged its version (S45), and a
  late version's claims about current members' future edits are carried on (S46).
- The transports' own sharing: `CKShare` with `UICloudSharingController`/`NSSharingService`, the folder-share flow
  for the file transport (the `ShareAccessControl` port is the seam), and the key directory's adapter (the account
  record; `KeyBundleDirectory` is the port, `VaultSession.publicKeyBundle` what it publishes).
- The sharing UI is **built** (milestone 3's account screens above); UI tests cover sharing, inviting and joining, and
  leaving, removing a member, changing a role and rotating have model tests only. It does this: share a vault,
  invite by vault sharing code (show the number and its QR code, type or scan their code, show this device's, choose
  a role, the invitation sent inside the session) or by the full code (name the account by ID or fingerprint code,
  type their sixty digits, send the invitation as text), accept (type or scan their number, the codes both ways, join
  once the invitation arrives; or paste and type the owner's full code), the member list with unverified members and
  changed keys shown as such (D17) and a session offered with each, roles changed and members removed as the rules
  allow, leave, rotate, "pending rotation" (F4.3), the held-aside count linking to the quarantine, and this account's
  own full code with a QR code. `VaultSharingTests`
  invites `UITestPeer`'s second account by code and by scan, and joins its vault. Still open: the camera on a real
  device (manual cases), and the transports' own share sheets.
- The manual CloudKit run of S3 and S4.
- The screen that tells the person to update when a shared vault has gone on in a later format is **written**
  (the vault's banner and row, the item detail's read-only banner with Edit and Move to Trash disabled, and "update
  the app" in the sync status; `SharedVaultStatus.requiresNewerVersion`, `02-architecture.md` §8.10); not in the
  screenshot tour, since no session API makes a later-format record.

## Milestone 5 — AutoFill

- `AutoFillExtension` targets for iOS and macOS: credential list, passwords, passkey registration
  and assertion (with `prf`), one-time codes (iOS 18+/macOS 15+), text to insert, save-password
  and generate-password requests, credential-update reports; identity publishing to
  `ASCredentialIdentityStore` with ranks from `WatchwordMatching`.
- Exit: extension view-model tests cover every request type with fakes; manual AutoFill QA
  checklist executed on device for S1 and S2; best-effort XCUITest that enables the provider in
  Settings on the simulator runs as a non-blocking job.
- Environment: **Mac with Xcode, plus a physical device.** The strongest Mac case of the nine: every
  request type is an AuthenticationServices entry point, the targets are app extensions, and the exit
  criteria name simulator and on-device QA. This is the milestone the Xcode MCP server exists for.
- Status: **the portable core is delivered** (`WatchwordAutoFill`, `02-architecture.md` §9.2), which moved
  everything but the adapter off the Mac (rule 3 above): `CredentialProviderModel` answers every request type
  through the `CredentialVault` port, with `TOTP`, `PasskeyAuthenticator` (registration, assertion, `prf`,
  `largeBlob`), `PasswordRules`, and `CredentialIdentityPlanner` with the `CredentialIdentityPublisher` port.
  The first exit criterion is met on Linux: `WatchwordAutoFillTests` covers every request type with
  `FakeCredentialVault`, S1 and S2 run through the model, and the adversarial area "AutoFill request model"
  attacks every request type. That is against swift-crypto's P-256 and HMAC; the macOS matrix runs the same
  suites against CryptoKit, and until a run there passes the module is verified on Linux only.
- Still open, all needing a Mac:
  - the `AutoFillExtension` targets fill a **password** (written; `02-architecture.md` §9.3): an
    `ASCredentialProviderViewController` that converts each request to the model's value types and returns its one
    answer, over `AutoFillRequestModel`, which is tested on Linux. To do: a macOS build and a run of its UI tests
    (`AutoFillRequestTests`, tour part 10), and `docs/manual-tests/autofill.md` on signed devices. No security decision
    belongs in the adapter;
  - next, in this order: the `ASCredentialIdentityStore` adapter for `CredentialIdentityPublisher`, on with the provider
    and with a note in Settings (owner decision, 2026-12-25); then one-time codes, passkeys, text insertion with a
    search for one item where no site is named, and saving;
  - `VaultSession`'s conformance to `CredentialVault` is **done** (Linux; `02-architecture.md` §9.2): the
    compare-and-swap inside the actor's `write`, `isBackedUp` from whether sync is configured, `confirmUnlocked`
    as the actor's own lock check, one ID per item across vaults, and the extension unlocking through quick
    unlock or the password. S1 and S2 run through it ("Request model over a real vault session"), with the CAS,
    a lock between read and release, moves between vaults and the extension's unlock in "Vault session as the
    AutoFill vault";
  - what makes the shared store and Keychain safe with a second process is **done** (Linux;
    `02-architecture.md` §10, "The extension's session"): the session's role, the ports that refuse writes, the
    store opened for reading, Keychain items replaced in place, and quick unlock's state read again after its
    prompt. The Keychain part compiles on a Mac; its round trips still need a signed run. The extension that
    builds that session over the App Group store and the shared Keychain access group (`AutoFillServices`)
    compiles, its screen tests pass over a stand-in for the system's request, and it has not run in a signed app on a
    device;
  - saving from the extension, whose session writes nothing. A login saved from a page is for that exact host, so one
    saved on `example.com` is not offered on `www.example.com` (`02-architecture.md` §9.2): to be looked at again then;
  - the encrypted index record, so the extension lists without decrypting every item: deferred until N2 has been
    measured on a device (`02-architecture.md` §5);
  - on-device QA for S1 and S2, including three things only a device can answer. First, what the system
    hands back for a QuickType tap and on which hosts it offers a stored identity: the core assumes the
    stored identity with no page, offered anywhere under the registrable domain, and so publishes password
    and code identities only for whole-site scopes that nothing else shares or undercuts (`02-architecture.md`
    §9.1). If the system matches exact hosts, that rule can be relaxed; if it hands back the page, the gate
    can be asked. Then whether the system passes `prf` salts unhashed (the model applies WebAuthn's prefix
    hash), and how it treats a conditional registration with UP = 0;
  - an owner decision the review left open: with no host named, text insertion gives only fields that are not
    secrets, which narrows F6.4 (recovery codes, security answers and PINs insert only where the system names
    the host). `ManualChoice.isInsertable` is the one place to change it;
  - the UI test in `04-test-plan.md` §6.7 of the F11.7 confirmation in the app ("no override affordance" is written,
    `AutoFillRequestTests`, and passes on macOS and the iOS simulator; the confirmation's logic is tested on Linux,
    `AdversarialItemEditorTests`, review finding Z61).

## Milestone 6 — Hygiene (portable core done)

- `WatchwordHygiene`: HIBP range client with padding, caching and lenient parsing; scheduling;
  zxcvbn-class estimator (vendored); reuse/age/2FA checks; Watchtower-style report UI.
- Exit: HIBP client tests against recorded fixtures including padded and malformed responses;
  scheduling tests with a fake clock; UI report snapshot tests.
- Environment: **mostly remote/Linux.** The HIBP range client (recorded fixtures, no live calls, so
  nothing to add to a session allowlist), the scheduler against `FakeClock`, the vendored estimator
  and the reuse/age/2FA checks are all portable, and so is the HTTP client, over a transport port (ADR 0012, D1). Only
  the shipped transport, the report UI and its snapshot tests need a Mac.

**Done** (`02-architecture.md` §13; all of it built and tested on Linux, none of it Apple-bound):

- `PwnedPasswordsClient` (five-character prefix, `Add-Padding`, `User-Agent`, bounded lenient parser,
  constant-time suffix comparison, typed retryable outcomes with bounded `Retry-After`), the `PwnedRangeCache`
  port with a 7-day expiry and `InMemoryPwnedRangeCache`, and `BreachedAccountClient` (F9.4, opt-in per call).
- `ScanSchedule` and `ScanLedger`: on create and edit, changed since the last scan, a weekly pass that
  resumes after a lock, nothing while keys are absent; token-bucket rate limit, jitter and backoff.
- `StrengthEstimator`, written here, with embedded word lists (`07-supply-chain.md` §2.2).
- `ReuseIndex` over HMAC tokens, password age, plain-`http` addresses, and the `SiteDirectory` seam with the
  opt-in `EmbeddedSiteDirectory` for two-step verification and passkeys (F11.8).
- `HygieneReport` and `HygieneEngine`, the actor the session will drive.
- The `HTTPClient` port, with `FakeHTTPClient` and `SimulatedPwnedPasswords` in `WatchwordTestSupport`.
- Tests: `WatchwordHygieneTests` and the adversarial suite "hygiene and breach checks" (`04-test-plan.md` §6.6).
- Hardened after the first security review (each with a regression test): the lock path (the prefix cache is
  emptied at lock, `unlock` is interruptible, pacing survives a lock), stale item copies, the estimator's cost on
  non-ASCII input and its rating of cheap patterns in a row, a failing range no longer stalling the scan, the
  report never calling a partly checked item clear, the breached-account parser's bound, and what prints.
  After the second: failed checks are remembered in the ledger, so a refused range no longer stalls the scan
  across locks and restarts either; a clock put back is waited out once, within the policy's bounds, not for
  the difference; a scan a lock interrupts pays for the requests it sent; and an unlock over an unlocked
  engine, failed or cancelled, leaves the prefix cache empty.
  The fixtures are written to the API's documented format; the live service is not reachable from a cloud
  session and is never called by a test.

**Open:**

- The network is **done** (`02-architecture.md` §13.8): `TransportHTTPClient`, the client's logic, in the core, over
  `URLSessionTransport` in `WatchwordAppleServices` (Darwin only): ephemeral, nothing stored, redirects refused, the
  decoded body cut at the limit, idle, resource and overall time limits, each clamped, `User-Agent: Watchword` by
  default and a fixed `Accept-Language`. Tests: "HTTP client", "HTTP transport contract", "corelibs URLSession
  transport", "Adversarial: HTTP client" and "Adversarial: HTTP transport, Linux" on Linux; "URLSession transport" and
  "Adversarial: HTTP transport" on a Mac. Open: a compressed body expanding past the limit,
  which a stub cannot produce (URLSession decodes only what its own HTTP stack received); and a capture of real range
  responses on a Mac to check the fixtures against.
- Breach checks in the shipping apps are **written** (`02-architecture.md` §13.8): `ProductionComposition` configures
  hygiene with the two adapters, `BreachCheckDriver` (portable, over real sessions on Linux) runs the scan between an
  unlock and the next lock, and the Mac app alone may open outgoing connections (`07-supply-chain.md` §2.3). Tests:
  "Breach check driver: rules", "Breach check driver: over real sessions", "Screen models: what the security report says
  about checks" and the driver's part of the adversarial suite "hygiene in the vault session". CI's Mac jobs compile the
  app's side. Open: one check on a Mac and an iPhone that a Release build finds a known breached password (the live
  service; nothing in CI asks it), and a setting to turn the checks off, on by default (owner, 2026-12-25: not needed to
  ship).
- Wiring into `VaultSession` is **done** (Linux; `02-architecture.md` §13.8): the reuse key and the device-local
  key derived from `Ksym` under labels of their own, the ledger and the prefix cache as sealed per-device records
  in the `DeviceLocalStore` port, the engine updated on every commit and reconciled with the store before every
  query and after every sync, `unlock`/`lock` in that order around the keyset, and `runHygieneStep()` for the app
  to drive. Tests: "Vault session: hygiene" and the adversarial suite "hygiene in the vault
  session". The file adapter, `FileDeviceLocalStore`, is **done** (portable; the backup flag and iOS protection class
  come from its `FileAttributePolicy`, §6): App Group, excluded from backup,
  `completeUntilFirstUserAuthentication` on iOS, atomic writes, fail-closed reads. Tests: "Device-local file store" and
  the adversarial area "device-local store files" (A8's links, directories, huge and stray files). Both pass on macOS in
  CI. The protection class is checked by hand, on a device (`docs/manual-tests/file-protection.md`), and has not been
  yet.
- Breach results and scan times synced with the vault is **done** (Linux; owner decision 10, ADR 0005 amendment of
  2026-11-16, `02-architecture.md` §13.9): a `scanStatus` record beside each item, a join per device, results bound to
  each password under a vault-derived key, a synced "not found" only postponing this device's own check (within an
  interval, and 28 days in all) and never hiding a breach it saw. Tests: "Synced scan results", "Vault session:
  synced hygiene" and the adversarial suite "synced breach-check results", on macOS in CI too.
- `BGProcessingTask` / `NSBackgroundActivityScheduler` glue that wakes the loop.
- The report UI is **done**: breached, reused, weak and other findings in sections, a
  breach another device of the vault reported named as such (`ItemHygiene.breachSource`), and Check Now driving
  `runHygieneStep()` until the schedule is idle or asks for a wait longer than ten seconds. `--uitest` launches check
  against `UITestPwnedPasswords`, in process. Still open: per-item badges in the item list, settings for the site
  directory and the HIBP API key, and the UI snapshot tests (the screenshot tour's `security-report` is the
  picture for now).
- The embedded EFF list came from a mirror (eff.org was unreachable). **Verified** on 2026-11-16 against EFF's
  own file, https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt (downloaded that day; SHA-256
  `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`, identical to the mirror's; all 7,776 words
  equal, in order). Still open: keep one copy when the generator gains its own.

## Milestone 7 — Interchange (parsers, exporters and fuzz targets done)

- `WatchwordInterchange`: 1PUX, 1Password CSV, Apple CSV, CXF import/export; Credential Exchange
  integration on iOS 26/macOS 26; encrypted Watchword archive; in-app instructions.
- Exit: fixture-based round-trip tests; adversarial parser tests (zip-slip, bomb, formula-shaped
  values kept exact, oversized rows); fuzz targets registered in the nightly workflow.
- Environment: **mostly remote/Linux, and the better fuzzing host.** The parsers and their
  adversarial tests (zip-slip, bomb, formula-shaped values, oversized rows) are pure, and libFuzzer with
  the sanitisers on Linux x86\_64 is more comfortable than the macOS nightly leg — so keep the `Fuzz/`
  harnesses free of Apple imports and either host can run them. Credential Exchange on iOS 26/macOS
  26 and the encrypted Watchword archive (crypto) are Mac-only.
- Done, on Linux (`02-architecture.md` §14): the module with its hard limits; the ZIP reader, DEFLATE
  inflater and stored-only ZIP writer; the RFC 4180 reader and writer, exact in both directions (formula
  neutralisation removed by owner decision, 2026-11-16: the CSV is not for spreadsheets); the
  1Password 8, 1Password 7 and Apple Passwords CSV mappings and the Apple Passwords CSV export; 1PUX import
  and 1PUX-compatible export; CXF 1.0 import and export; the mapping into item drafts (injected identifiers,
  scopes only through the normaliser and the policy, one-time passwords through `OTPParameters`, passkeys
  through `PasskeyCredential`) with its report; duplicate detection; the instructions as data. Tests: fixtures
  and round trips for each format, DEFLATE vectors from Python's `zlib`, archives from Python's `zipfile`, the
  `import parsers` adversarial area, and the `Fuzz/` package with fourteen libFuzzer targets (fifteen with the
  archive's) and a seed
  corpus, run by `mise run fuzz` and the nightly workflow.
- Done after the first security review of the module (`02-architecture.md` §14): a merge never widens an
  existing item's scopes or adds to its sign-in fields without a per-host, per-field choice (`MergeChoices`);
  import-wide budgets for fields and for URL parsing, CSV rows streamed, a block budget in the inflater, and
  drafts measured as the vault will store them; URLs keep their text beside the scope and are written back
  on export; dates before 1970; saved-form text, mistyped values, CXF numbers, subtitles and Android apps no
  longer dropped in silence; export reports for unresolved sync values (which are now written), history,
  scope restrictions, archived state, tags and recovery-code marks; 1PUX export of email sign-in names and of
  remembered categories.
- Done after the second review: a merge adds no `url` field without a per-field choice either, an accepted
  URL is a website only where the item is scoped to its host, and merged fields drop the hints that speak
  for their entry (category, subtitle). The first fix had left a road open: a URL kept as text was merged
  as a field and then written by every exporter as a sign-in URL of the existing item. Exporters now write
  a sign-in URL only for a host a scope of the item covers (or a URL no scope can come from), report the rest
  (`ExportWarning.websiteNotScoped`), and the CSV export no longer puts an arbitrary `url` field in its URL
  column. The `1pux`, `cxf` and `password-csv` fuzz targets check that an export, read back, names no host
  that no scope of the items covered.
- Done on the owner's decisions of 2026-11-16: an imported `www` host also matches its apex (a further scope,
  same subdomain setting, through the policy, reported as `apexScopeAdded`; opt-out with
  `ImportOptions.matchApexOfWWWHosts`, which replaced the opt-in `stripsLeadingWWW`), and through the
  session: `previewImport` takes the options, `matchApexOfWWWHosts` on by default, and the preview lists each
  addition as `apexScopeAdded`.
- Done, on Linux, with the session wiring (`02-architecture.md` §14.1): import as preview then commit through
  `VaultSession` (drafts held inside the actor and dropped by `lock()`; every decision checked before anything is
  written; new items through `ItemMerge.stamped`, `ScopePolicy` and `commitItem`, keeping imported history and
  timestamps and none of a file's sync metadata; merges over the item as the write reads it, with only the
  person's `MergeChoices`); plaintext export (CSV, 1PUX, CXF) only with the account password re-verified in the
  same call, and the standing warning from `InterchangeGuide`; the encrypted Watchword archive (`AccountArchive`,
  envelope kind 9, wrapped under the archive passphrase and the Secret Key, ADR 0008), its export and import
  through the same preview and commit, `ArchivedItems` for its items, a known-answer vector and a whole archive
  from an independent Python implementation, the "encrypted Watchword archive" and "interchange through the
  session" adversarial areas, and an `archive` fuzz target with that archive as its seed. Every long step runs off
  the session's actor (`awayFromSession`), so a lock never waits for one: a plaintext file's parse, an archive's
  parse, derivation and decoding, and an export's password check and archive derivation. On a Mac the
  archive's PBKDF2 is CommonCrypto's and its AES-GCM CryptoKit's; the suites pass there too.
- The import, export and restore screens are **built and UI-tested** (milestone 3's account screens):
  import as choose, review, commit, with a duplicate screen that needs a choice for every duplicate and, for a
  merge, names each host it would add (`DuplicateMatch.newHosts`) and shows each sign-in field (secrets hidden until
  shown) and URL with its own switch, all off (`MergeAdditions`, `MergeChoices`); export with the standing warning on
  screen for as long as it is open, the password asked for every time, and the `ExportReport` shown before the file
  is saved; the CSV exactly as stored; the restore screen showing `ImportPreview.archiveCreatedAt` first. The file
  is written by the app into its swept staging folder (`StagingFiles`), with `completeUnlessOpen` on iOS, and handed to
  the file mover (not yet checked on a device; review §Z, Z80), and the Emergency Kit PDF takes the same route behind
  the account password (Z84, Z86). A backup is a `.watchwordbackup` file of a type the apps export and do not open
  (architecture §14.1). `ImportExportTests` covers both. Done after review §Z, on Linux: the import-wide stored-size
  budget (Z81), the archive's own limits and the export's restore check (Z82), the export's bytes in `SecureBytes`
  (Z83), dates bounded by the clock and no AutoFill state from an archive (Z85), sync's trash exported live (Z87).
  Open from it: the Security framework's `CFData` copy of a Keychain secret read (Z98), and the device checks that
  `docs/04-test-plan.md` lists under F5.1 and F5.7 and for Password AutoFill (Z95 to Z97). Open: restoring an archive's vaults as vaults (today every archived item goes
  into the one vault the person chooses, naming the vault it came from); the OS Credential Exchange calls and the
  extension's Info.plist keys; the instruction screens; a CXF file export (the format names the exporting app's
  relying-party ID, its associated domain, which the app does not have yet). Before shipping: a check of the CXF and
  1PUX field names against the published
  formats and real exports from 1Password and Apple Passwords (the specifications were unreachable from the
  session that wrote the parsers), and of the 1PUX export against 1Password's importer. The nightly `fuzz`
  job runs on the macOS runner, whose toolchain may lack the libFuzzer runtime; the task then replays the
  seeds and mutates them blindly and says so, and a Linux leg is the way to get real fuzzing there.

## Milestone 8 — Hardening and release

- External review of `WatchwordCrypto`, `WatchwordEnvelope`, `WatchwordSharing`.
- Performance (N1, N2) and accessibility (N4) passes; TestFlight. The sources need no privacy manifest so far
  (`08-repository-hardening.md` §10.5): look again when they first use an interface Apple requires a reason for.
- **Written, run as far as the unsigned apps:** `release.yml` signs, notarises and publishes the Mac app and uploads the iOS app to
  TestFlight when a version tag is pushed (ADR 0013). Open: the owner's setup
  (`08-repository-hardening.md` §10), a first release, and the real icon.
- Environment: **Mac.** The external crypto review reads source anywhere, but the performance (N1,
  N2) and accessibility (N4) passes measure a running app, and TestFlight goes through App Store Connect.

## Later (after the first release)

- **Ownership transfer of a shared vault** (owner decision, 2026-11-16: wanted, in a future version). The design is
  `02-architecture.md` §8.9: a `transferOwnership` record in a later `WWMR` format version, signed by the current
  owner and accepted by the new one; rules that read "the owner" as the owner of the state before each record; a fork
  rule that counts transfers first, then records signed by the owner of their time; an invitation that names the
  current owner. Already in place: devices on this version fail closed on a later-format record the owner signed
  (`MembershipLedger.continuesInLaterFormat`), so the first release with sharing is the minimum version a transfer
  can rely on. To do then: the operation and its acceptance, the rule and fork-rule changes with
  `LongRunningMembershipForkTests` extended to transfers, the invitation change, and the screens.

## Working agreements

- Every pull request that touches `WatchwordCrypto`, `WatchwordEnvelope`, `WatchwordSharing`,
  `SecureMemory`, or any adapter for Keychain/LocalAuthentication must add or update an adversarial
  test and must be reviewed by a second person.
- No new third-party dependency without an ADR.
- `docs/` is updated in the same pull request as the behaviour it describes.
- A nontrivial fix writes down the rule it restores, its approach (every path that reaches the governed state) and the
  tests that fail before it, before any code changes (`CLAUDE.md`, "Fixes: write the rule and the approach down
  first"). Reviews check the code against that written rule.
- A flaky test is a bug. The retry CI makes is a safety net that reports what it caught, and its pass counts only for
  a test `mise-tasks/test/known-flakes.txt` names with the branch fixing its root cause, for 14 days from the entry's
  date (renewed only with a reason), never for an adversarial test; each test that needed it is fixed at its root
  cause on its own branch, never by a longer timeout, a sleep or a skip.
- Mutants are run with `mise run test:mutate`, each in a warm copy of HEAD in a private directory of the user's cache
  (kept between runs, removed by `--clean-slots`), never by editing a checkout and restoring it; a kill is a failed
  test of the mutant's filter, named in the run's xUnit files.
- A pull request that adds or changes a screen adds it to the screenshot tour (`04-test-plan.md` §5.1: one
  `Screens.capture` line in `ScreenshotTourTests`) and carries the `screenshots` label, so its screens are captured
  on both platforms and linked from the pull request for review by eye (`screenshots.yml`).
