# Watchword — Test Plan

Version 0.1 (draft). The goal is that every security-related feature and user flow can be exercised
quickly in CI, without devices, and that the adversarial behaviour of each layer is tested
explicitly, not just its happy path.

## 1. Test pyramid and where each kind runs

| Layer | Framework | Runs where | Target time |
| --- | --- | --- | --- |
| Unit and property tests for pure modules | Swift Testing (parameterised tests, tags) | `swift test`, on Linux in every CI run and on macOS in every run whose Mac jobs run (§7) | < 2 min |
| Legacy-style and `XCTestCase`-based tests (measure blocks, expectations, UI tests) | XCTest | `swift test` (package) and `xcodebuild test` (apps) | < 5 min |
| Scenario / integration tests against `VaultSession` with in-memory ports | Swift Testing | as above | < 3 min |
| Multi-client sync and sharing simulations | Swift Testing | as above (short), and nightly (long, randomised; the sync suites on Linux, the rest on macOS, §7) | 2 min / 30 min |
| Adversarial security suite | Swift Testing, suites named `Adversarial…`, tag `.adversarial` | on Linux a step of its own in the `linux` job, in every CI run; on macOS part of the package job's `mise run test`, in every run whose Mac jobs run (§7) | < 3 min |
| App UI tests | XCUITest | `xcodebuild test` on macOS and the iOS simulator, in every CI run whose Mac jobs run (§7) | < 15 min |
| The Keychain's contract over the real Keychain | Swift Testing in an app-hosted unit-test bundle (`WatchwordKeychainContractTests`) | signed, locally on a Mac (`mise run app:test-keychain --team <ID>`); CI cannot sign, so it compiles the bundle (`app:test macos`) and does not run it | < 1 min |
| CloudKit integration | Swift Testing against a development container ("CloudKit transport": the transport contract against the real private database) | a signed host with `WATCHWORD_CLOUDKIT_CONTAINER` set; skipped everywhere else, CI included. The manual `workflow_dispatch` with secrets is not built | < 10 min |
| Fuzzing of parsers and envelope decoder | libFuzzer via `swift build -sanitize=fuzzer` | nightly | 30 min |
| Manual QA checklist (AutoFill on device, Credential Exchange) | checklist in `docs/qa/` | before each TestFlight | — |

Both Swift Testing and XCTest live in the same package; `swift test` runs both (Apple documents
that a test target may contain both as long as a single test does not mix their APIs).

## 2. Architecture for testability

- **Ports and fakes.** Every effectful dependency is a protocol in the core with an in-memory fake
  in `WatchwordTestSupport`: `FakeKeychain` and `FakeBiometricGate` (controls over one `EmulatedDevice` of
  `WatchwordLinuxServices`, which has the person at the prompt, the enrolment, the lock, the passcode and device-only
  items, so an enrolment changed for one is changed for the other), `FakeClock`,
  `SeededRandom` (deterministic CSPRNG stand-in for tests only; production uses the OS CSPRNG),
  `FakeHTTPClient` (records every request; scripted or `SimulatedPwnedPasswords` responses), `InMemorySyncTransport` (shared between simulated clients,
  supports partitions, reordering, duplication, and a "malicious server" mode that mutates or
  substitutes records), `FakeIdentityPublisher`.
- **The real services have test targets of their own** (ADR 0012, D1): `WatchwordCommonServicesTests` and
  `WatchwordLinuxServicesTests` on every platform, `WatchwordAppleServicesTests` on a Mac. The contract suites (record
  store, sync state store, sharing state store, verified contact store, device-local store, sync store marker, sync and
  band transport, Keychain, biometric gate, device key store) stay with the port in the core and run each implementation
  there, but the two Apple ones about the Keychain. Every implementation in `Sources/` of a port with a contract is in
  `mise-tasks/test/contract-runs.txt`, with where its contract runs, what its run declares it cannot meet, or why it is
  not run; an unfiltered `test` holds the run's output and the sources to the list (§7)
  [`mise-tasks/test/contract_runs.py`; `Tests/ScriptTests/test_contract_runs.py`; "Contract declarations"]. That a core
  module depends on no service, and a product on no test support, is held in the manifest [`assert-no-dependencies.sh`;
  `Tests/ScriptTests/test_dependency_tripwire.py`, `LayerTests`], and in the sources, with what a core module may name
  [`assert-portable-core.sh`; `Tests/ScriptTests/test_portable_core.py`]. **What a store decides is tested twice**
  (`02-architecture.md` §6; ADR 0012, D8.5): on values ("Plan of a store change", "Sync state decisions"), and through
  every store ("Record store contract", "Sync state store contract", "Deletion-recording store"), which shows that it
  asks and writes the answer, in one step: SQLite with two connections writing and, for the records, a third reading as
  the AutoFill extension does. Each obligation is shown to find a store that is wrong in one way. **Files are asked for
  before they are created** (`02-architecture.md` §6): over a policy that records, every file and directory each service
  that takes one creates was named to it first, for the service's purpose (every such port's contract,
  `asksBeforeCreating`; "Staged files", by its own; the check itself: "File creation audit"), and directories are
  created with its answer and protected before use ("SQLite record store", "SQLite sync state store", "SQLite sharing
  store", each `protectsItsFiles`; "Device-local file store"; "Sync store marker"). The Apple policy's table for iPhone
  and Mac and its backup flags are "Apple file attributes" (*Mac only*); the class on disk is
  `manual-tests/file-protection.md`. A fake that must be `Sendable` and stay synchronous keeps its state in one
  `LockedValue` (`SecureMemoryTests`: "Locked value").
- **Scenario builders.** `Scenario.household()` yields two simulated users, each with two devices,
  pre-seeded with the PRD scenarios S1–S4, so a test reads like the requirement.
- **One façade.** UI code calls `VaultSession`; tests call the same API. UI tests pass launch
  arguments (`--uitest --scenario S3 --fresh`) that make the app construct itself with fakes and a
  deterministic seed.
- **No sleeping.** Timers depend on `Clock`; tests advance time explicitly. One recorded exception, in the script
  tests: `test_the_tools_own_clock_ends_an_input_that_never_returns` (`Tests/ScriptTests/test_fuzz_fallback.py`) lets
  the fuzz fallback's watchdog end a genuinely hung input on the real clock, about one second, because it checks the
  one thing an injected clock replaces: the tool's own clock (monotonic time, a real thread sleep) driving the
  watchdog. It asserts no duration. Every other rule of the fallback is tested on a fake clock (§6.8).
- **A test never holds a thread.** Swift's tasks and actors share one pool, with a thread for each core, and every test
  of a target runs on it at once. A test that blocks a thread (a semaphore, a lock held while waiting, a sleep) can
  take the last one from the code that would release it. So what a test holds back waits suspended, and the test
  releases it, never a clock.
  - A suspended step gives up its actor too, as a blocked one would not, so a lock that gets through while a step is
    held does not show that the step was off the actor. That is checked apart.
  - Each of `VaultSession`'s long steps awaits `awayWorkHook` before its work, and `HeldStep` (`WatchwordTestSupport`)
    holds the step there. It fails the test at once if the call ends without the step (`neverReached`), if the hook is
    called on an actor (`onAnActor`), or if it is used a second time (`usedAgain`) ["A held step"].
  - The tests named `lockWinsDuring…`, and `eventDuringDerivation`, show that each step goes through `awayFromSession`,
    that a lock meanwhile takes effect, and that what the step made is then dropped.
  - `awayWorkIsNotOnTheActor` shows that the work itself is not on the session's actor, for a stand-in given to each of
    the two `awayFromSession`s. For the real steps that rests on the code: both hand the work to one function outside
    the session, `runAwayFromSession`, which is given no session to go back to. Neither covers a step whose own code is
    given the session, which is for the review of the call.
  - Nothing in production sets the hook [`assert-unsafe-confined.sh`; `Tests/ScriptTests/test_unsafe_tripwire.py`].
- **A test may run across midnight.** A script that a script test runs reads the date itself, minutes after the test
  module noted its own. So a test that runs a script uses dates that mean the same a day on, and never expects the
  script to print the test's date; a limit counted in days is tested to the day in the test's own process, with the
  date passed in (`KnownFlakesListTests`, `Tests/ScriptTests/test_package_retries.py`).
- **A test makes the state it needs.** It never relies on what the machine happens to do with an input: an error the
  code should survive is injected, not provoked by an input that raises it under one Python, stack size or compiler and
  not another (`test_an_unexpected_error_ends_in_a_warning_and_success`,
  `Tests/ScriptTests/test_diagnose_attachments.py`).
- **An argument with a zero byte is a `PrintedArgument`.** Swift Testing prints a line as a C string, so one that shows
  such an argument ends at the zero byte, without its line break, and what is written next stands behind it. The type
  shows the argument escaped. The gates that read a run's output take whole lines and fail on one that is not: a
  suite's `passed` line behind a cut one counts as missing. A contract's line is whole behind one too, since it begins
  with a line break of its own ["Contract declarations"; `Tests/ScriptTests/test_contract_runs.py`].
- **Extension logic without the extension.** `CredentialProviderModel` takes a request as a value and returns
  an outcome, and `TestVault.autoFillSession` is the extension's session beside the app's, over the same store
  and Keychain; the real `ASCredentialProviderViewController` is a thin shell.

## 3. Coverage obligations by requirement

| Requirement | Tests |
| --- | --- |
| F1.x items/fields | Codable round trips; property test "any item survives encode→decode"; history kept whatever its age or length, with `FakeClock`, and an edit past the payload limit refused rather than pruned; `WatchwordModelTests`: "Binary text encodings", "OTP parameters" (the canonical `otpauth` URI round trip, issuers and accounts containing a colon included), "Passkey credential field", "Byte-exact equality of item values", "Sync metadata as stored" |
| F1.2 the item editor (docs/02 §15) | `WatchwordPresentationTests`: "Screen models: the item editor's form" — over random items (every kind, several of one, a field ID held twice, a one-time code that makes none, marks past the list's end, sections, conflicts, history, odd scopes): one opened and saved unchanged is equal byte for byte; rows typed in, removed, added and moved in any order give the item made by hand, no other field changed; the changes as data applied to the item give the same; a title, field, website, tag or switch in conflict not changed. A new item's two rows; what is refused and what adds nothing; one-time code text; recovery marks following their codes; tags; every bound, in bytes, and what was over it kept; line breaks; which password AutoFill uses, and nothing of it where AutoFill never offers the item; which kinds are typed exactly; what each box is called to someone who hears it alone; what is given back. "Screen models: the item editor" — through a real session: nothing written when nothing changed, a refused row, an item gone or changed, after a website's question too, a website that blocks the save named, a full item, activity at every change, a lock before and during a save, a yes about a website saved though its question closes before the save or after it and a no, a second save or a lock saving nothing, the line that names what stopped a save and goes with it, when Cancel asks, and that from Save on it is not offered and the form takes no change until the save was refused, a field asked about by name before it goes, a recovery code marked on the list shown and on no other, AutoFill filling the password the editor says it fills. `WatchwordKitTests` "Vault session: items" — a draft of an item that is gone or moved makes none. "Adversarial: account screens" (`AdversarialItemEditorFormTests`), where an item with very long lists, shown, edited, exported, listed and reported on by a site, costs in proportion to them, counted (Z295). XCUITest `ItemEditorTests`. Going on where the item changed elsewhere: "Screen models: the editor's form opened again on an item that changed" — over random items and edits, against a slow model of the rule: every change is in the form, listed or in the item already, exactly one of the three; a part nobody changed is the item's byte for byte; several changes of the item in a row, some of them undone, end as one would, in the form, on the list and in each entry; with edits, removals and entries used between refusals, the newest change of a part is the one in the form or listed first, and an earlier one is never in it and has no action; what is saved differs from the item by what was applied or used; and by example each entry's words, name, buttons, copy and reasons. "Screen models: the item editor, going on after a refused save" — through real sessions, two devices' among them: a difference nobody could see saved without asking, once, with the websites already confirmed; what was left out not saved with it, nor through a second refusal, a website's question or a lock; of two changes of one part the newer; a change the item held and lost again; everything else saved only after Save is pressed again; the item trashed, gone or unreadable; a second refusal; the question about what is left out, and the save that waits until it is closed; a control of the form before; a website's question asked again; a lock at each await. "Notes: the lines a person added". "Adversarial: account screens" (`AdversarialReopenedEditorTests`) — a long item counted, hostile names, secrets in no name, sentence or description, nothing revealed carried over, a conflict not settled, a row that took another's place under its number. XCUITest `ChangedMeanwhileTests`. Manual: `manual-tests/item-editor.md` |
| F1.2, F5.6, F6.3 what a screen shows of a field | "Screen models: what is shown of a field" — what is shown, hidden and copied for every kind; a passkey as its site, name and date; the place of each of several alike, for identifiers no two share; a one-time code against RFC 6238's vectors, at the date asked about; two conflicting choices that differ in a name, a question, a mark, a website's reach (wherever it stands), a kind of space, marks nobody can see or something no screen shows say so; none of the types that hold a value says it in a log or a debugger. "Adversarial: account screens" — a passkey's key in nothing shown, copied, described or given back; names with line breaks and bidi marks on one plain line. "Adversarial: AutoFill request model" — a recovery code is not marked where its place holds another; no mark, report or largeBlob is written to a field in conflict (Z296). `WatchwordKitTests` "Vault session: sync between devices" — nor by the session, for the item's screen, until the person has chosen |
| F1.4 an item's earlier versions (docs/02 §15) | `WatchwordPresentationTests` "Screen models: an item's history" — every version listed newest first with the names of what changed, fifty at a time, found again by the same name once there are more; unknown times; through a real session one field put back as a new version, with everything else and the whole history kept, refused over an item that changed since and in a locked vault; a field taken out back whole under its ID, in its place, without a new order; name and question with the value, a site's report gone and its last date kept; a recovery code marked in any version, a conflict or a retained value used, on screen and once put back, whatever became of its list (taken out, regenerated or removed beside a later version of another device, through two real sessions; typed in again; dates or numbers out of order), a mark taken back in place not, equal codes in order; another passkey under an old one's ID named as such; a file's past password; each reason a field is not put back, for the button and for the call; a field in conflict between two devices left alone while another is put back, one removed on one of them included; what is revealed hidden again and never standing for another value. "Adversarial: account screens" (`AdversarialItemHistoryTests`) — no value in a name, a sentence, a description or a dump, a passkey's key nowhere, hostile names on one line; a long history costs in proportion, counted, with any number of fields under one ID; a planted version adds no website and makes no spent code new, in the item still or gone from it. XCUITest `EarlierVersionsTests` |
| F1.5 the trash | `WatchwordPresentationTests`: "Screen models: the trash" — each row's fate and date, the purge taking the item on that date and not a second before, items sync kept given no date and never purged, a deleted vault's leftovers, a removed member told why and refused by the session, restore, permanent deletion, an item changed since it was shown neither deleted nor restored, a conflict found by the commit, one action at a time, unreadable items counted and the trash not called empty, no value in a row, a lock at every read of the list leaving no rows. "Adversarial: account screens" — an edit synced before each of the session's reads during a confirmed deletion survives on both devices; another device's version with the same number is not the one shown, nor another merge by the same device (`sameNumberSameWriter`), nor is either purged for the expired one; a device that may not take part, or whose key cannot be read, is offered nothing; an item whose place in the trash is chosen in a conflict 35 days old is kept for 30 days from the choice, on both devices, two devices that choose at once converge and are purged for neither, and no other change of an old trash makes it one the purge takes (Z288). "Record store contract" — a change decided on one row refuses every other, down to a byte of its envelope. "Screen models: the vault's list" — nothing read across a lock is handed over. XCUITest `TrashTests` |
| F3.x generator | Parameterised tests over all knob combinations; statistical uniformity test (chi-square over 100k samples, seeded); entropy formula tests; site-rule mapping tests |
| F4.2 checking a contact (ADR 0010) | `WatchwordSharingTests` "Vault sharing codes" (typed and scanned input parsed exactly, every board message at its one length, the commitment and codes against Python `hashlib`, the whole transcript and both codes against `hashlib` (`transcriptKnownAnswer`, V30), the transcript binding every input and ignoring a re-signed bundle, an honest session, a scan each way, the invitation inside a session); "Fingerprint verification and invitations" (`reservedMethodIsNoPin`: a pin carrying the removed "compared by eye" is no pin). `WatchwordKitTests` "Vault sharing codes through VaultSession" (pins both ways, the invitation through the session joins the vault, a scan each way, a lock ends the session, no board, a malformed number). `WatchwordPresentationTests` "Screen models: sharing" (`inviteBySharingCode`, `memberVerification`, `memberCheckAgainstTheListedKeys` (V24), `screensDoNotShareASession` (V25), `checkTheOwnerThenJoin` (V27), the fallback by full code, and `fallbackShowsOnlyOwnDigits`: the fallback shows this device's own code and none of the directory's, V17), "Screen models: waiting for the other device" (a look every two seconds while the screen waits, none after the step moved on or the wait was cancelled, and no invitation shown to a person who went back while its owner was looked up: one a look found, one kept while they checked its owner, one pasted) and the wording tests. Adversarial: "sharing and membership" (`AdversarialSharingCodeTests.swift`) and "shared vaults through the session" (`AdversarialSharedVaultSharingCodeTests.swift`), §6.4. Fuzz: `sharing-code`. UI: `VaultSharingTests`. Manual: `camera-scanning.md`, `vault-sharing-code.md` |
| F4.x sharing | Every member writes, nobody else does, and only a removal or departure carries a write cut (which ADR 0011's decision 3 drops later, with its tests). Scenario S3/S4 over `InMemorySyncTransport`; revoke then verify former member cannot decrypt new versions and remaining members can; a former member's client refuses writes (protocol core, milestone 4, `WatchwordSharingTests`: "Membership record format", "Retired read-only role" (value 3 read as a member, its bytes, hash and signature kept, never written), "Sharing formats: known answers", "Membership chain rules", "Membership ledger", "Fingerprint verification and invitations", "Key grants and rotation", and "Shared vault simulation" — two and three members with real keysets over a hostile store: create, invite, verify, accept, write, role change, removal with rotation, leaving, an interrupted rotation, concurrent administrators, deletion; through `VaultSession`s of different accounts over `InMemorySyncTransport`: `WatchwordKitTests` "Shared vaults through VaultSession", S3 and S4 with invitation, verification, a member's edit, removal with rotation; over CloudKit: open) |
| F4.7 renaming a shared vault | Any member renames it, a former member and a stranger do not, and concurrent renames merge. `WatchwordKitTests` "Shared vaults through VaultSession": `renamingASharedVault`. `WatchwordPresentationTests` "Screen models: sharing": `whoMayRename`. Adversarial: "shared vaults through the session" (`AdversarialSharedVaultRenameTests.swift`), below. The view's control (`VaultsView`): on a Mac only |
| F5.x unlock | `UnlockPolicy` table tests for every expiry reason; a change of enrolment on the emulated device, which removes the key or keeps and refuses it, ends quick unlock; lock zeroises (inspect `SecureBytes`) |
| F5.1 Emergency Kit | `WatchwordKitTests`: "Vault session: account and unlock" (the kit again, with the password, and not while locked); "Adversarial: unlock and quick unlock" ("a quick-unlocked session cannot read the Emergency Kit without the account password", Z86); `WatchwordPresentationTests`: "Screen models: Emergency Kit and revealed secrets" (the password asked for from Settings, the PDF staged in the swept folder and removed after the save and on lock, Z84); "Emergency Kit PDF" (*Mac only*: the page, the QR code, the staged file, never written over, the storage line); "Adversarial: Emergency Kit staging" and, *Mac only*, "…, renderer" (every buffer of the PDF the app owns is zeroed, whoever kept a reference, and when staging fails); "Screen models: the app's screens" (no account while the two passwords typed differ). Manual, on a device: save the kit, cancel once and complete once, and list the container's `tmp/` and `Library/Caches` for a PDF |
| F5.2 the Secret Key at unlock | `WatchwordPresentationTests`: "Screen models: unlocking" — a store restored without its Keychain asks for the key and opens with the printed key, the setup code or a pasted one; then the password alone, a new device ID, quick unlock, the kit, a save, a sync and the AutoFill extension all work; a mistyped key, another account's and a wrong pair worded apart as far as the session does; a device without a passcode; a damaged stored key; typed text dropped at sleep and after the idle timeout and not for leaving the app, and by a device that sleeps while the unlock runs; the shown key hidden again by every concealment and drop; a password changed elsewhere. "Screen models: the app's screens" — a new account's kit, then the list; an account made while a lock came is locked, says so, and has its kit and a vault for a new item from the first unlock; a kit or list that a lock overtook is not shown; a window's late start, and one that fails; an unlock another one beat leaves the vault to it; a call that fails takes nothing from one still reading, and the last one locks what nobody shows. "Adversarial: account screens" — one failure at every call to the store and the Keychain, on every way in, leaves the vault shown or locked behind a screen that refuses a wrong password, prompts for biometrics and shows no kit, and locks, unlocks and windows between any two calls do the same (Z281; "Screen models: the app's screens" adds a read that never ends: neither a new window nor anything typed shows the vault); a wrong key, another account's and a wrong password give one message and store nothing; a lock during the unlock wins and takes what was typed; the texts do not outlive the unlock, the screen or a lock. `Tests/ScriptTests/test_secret_fields.py` — no plain text field of the apps has a password, a passphrase or the Secret Key anywhere in its call or its modifiers, label and identifier included. XCUITest `SecretKeyEntryTests`; manual: `manual-tests/keychain-and-device-binding.md` |
| F5.5 auto-lock in the running app (docs/02 §10) | `WatchwordPresentationTests`: "Screen models: auto-lock" — on a clock and a sleep of the test's: a check every 15 seconds, the lock at the first one past the idle timeout and not a second before, its reason told once; typed text gone from a locked app at a check and at sleep, before the session has answered; one set of checks however often they are started, and none once the driver is gone or its sleep fails. The policy itself is `WatchwordKitTests`' ("Auto-lock policy"). *Mac only*: that sleep, the screen lock and the scene changes arrive |
| F5.6 the clipboard at a lock (docs/02 §10) | `WatchwordPresentationTests`: "Screen models: a lock and the clipboard" — a save or a list being read when the person leaves the app ends in `locked` and takes nothing off the clipboard; every other reason for a lock does. *Mac only*: what the app does with the reason (`AppModel.didLock`, one line), and the pasteboard itself |
| F5.7 screen privacy | What is promised: entry fields are `SecureField`; the iOS app-switcher snapshot is covered (`PrivacyShield`); every revealed secret (item fields, conflict and merge values, the Secret Key on the kit or typed at unlock) is hidden again when the app resigns active and when the screen starts to be captured, and none can be revealed while it is (`ScreenPrivacy`, `RevealedSecrets`, Z95: "Screen models: Emergency Kit and revealed secrets"); macOS windows are excluded from screen capture (`sharingType = .none`); they stay restorable (Z96, tracked: marking them non-restorable made the next launch open no window). Not promised: anything against a camera, or a capture iOS does not report. *Mac only*, not automated: start a screen recording on a device, reveal a password, and play it back (the value must be hidden as the recording starts); share a Mac window in a call (it must show blank). A Debug `--uitest` launch keeps macOS windows capturable and does not hide on resign-active, so the UI tests and the screenshot tour can see them |
| F5.x Password AutoFill on the app's own fields | Manual, on an iPhone signed in to iCloud Keychain with AutoFill on (Z97): create an account, lock, unlock, then edit an item and save; and unlock a restored device with the Secret Key (`manual-tests/keychain-and-device-binding.md`). The check is whether iOS offers the QuickType Passwords key over the account-password field, the Secret Key field or the item's password field, and whether a "Save Password?" sheet appears afterwards. If either does, try `.textContentType(.oneTimeCode)` on those fields and repeat; record the outcome in `docs/06-adversarial-review.md` Z97 |
| F6.x AutoFill | `HostMatcher` tests (S1), IDN/userinfo/port edge cases, and "Public suffix: the broadest site of a host" (the site a QuickType identity is assumed to reach); request-handler tests per request kind; identity publishing diff tests (`WatchwordAutoFillTests`: "One-time codes (TOTP)" — every vector of RFC 6238 appendix B and RFC 4226 appendix D —, "Passkey authenticator" — known answers from an independent Python implementation for the COSE key, authenticator data, attestation object and `prf`, and a signature that implementation verified —, "Site password rules", "Credential identity publishing", "Request model: credential list and passwords", "… one-time codes and text to insert", "… passkeys", "… saving and generating passwords", "… credential-update reports", "… pages loaded over plain http" (F6.9: every list, release, save and generate request refused for an `http` URL, by choice too; `https` pages and domains unchanged; identities unaffected, and an `http` URL in an identity's place refused), "Scenarios S1 and S2 through the request model", "Request model over a real vault session" — S1 and S2 again over a `VaultSession` as the model's `CredentialVault` —, and "Vault session as the AutoFill vault" in `WatchwordKitTests` — the compare-and-swap, including a save landing between the session's read and its commit, a lock between the model's read and its release, one ID per item across vaults after a move, `isBackedUp`, and the extension's quick unlock; milestone 5) |
| F7.x sync | Convergence under random schedules; offline edits; snapshot GC; locked-device download-only (`WatchwordSyncTests`: "Multi-device sync simulation" — convergence and no lost value —, "Simultaneous edits across devices" — separate fields, separate items, a long note, the same line, one field on three devices, trash or delete against an edit (F7.6), and which trash the 30-day purge may remove (F1.5, F7.7) —, "Sync engine", "Field-level item merge", "Item merge audit regressions", "Item merge laws under random histories" and "Item merge, every small history" — the merge as a CRDT (`10-sync-correctness.md` §7): the specification of a multi-value register at every step, the semilattice laws on whole items, every update inflationary, the same versions in any order with repeats, convergence and nothing typed lost, with the number of histories explored asserted —, "Sync review regressions", "Sync payload format", "Sync transport contract", "Sync state store contract", "Sync state decisions", "Sync state encoding" (and `WatchwordCommonServicesTests`: "SQLite sync state store"); record kinds a device does not know (ADR 0009, N7): "Record kinds a device does not know" — an earlier version merges items past results it cannot read, keeps them byte for byte, acknowledges, writes no snapshot while it holds them so collection loses nothing for a later-version newcomer, and processes them after an upgrade without downloading again, from segments and from snapshots; a critical kind stops the stream at its segment or snapshot, skips nothing, sets `requiresNewerVersion` and stays staged; past the stash's cap entries are dropped, the stream still merges and the upgrade replays the log —, "Unknown record kinds in the payload", "Record kind criticality" (every kind's raw value in the range of its intended criticality), "Sync stash encoding" (round trip, truncations, planted rows) and the state store contract's stash row; in "Record kinds a device does not know" also a revoked device's own entries across a replay, a superseded snapshot entry not kept, a covered critical segment passed without a stop, and an unsaved stash rebuilt; "Record kinds a device does not know, in a shared vault" — a held-aside segment keeps nothing aside, a revoked device's kept tombstone is held aside while its versions are judged as usual, and a replay neither drops a revoked device's kept versions nor processes any kept entry twice; "Record kinds a device does not know: the stash under review" — another carrier's attribution suppresses nothing, crowded-out entries are blamed on nobody and come back once room is freed, a stash row of another generation is rebuilt; "Sync stash encoding" also a row of 8,192 entries in one slot parsed in time and over-cap rows refused from their header; `WatchwordCommonServicesTests`: "SQLite sync state store" the migration from version 1, and "SQLite sync state store: the quarantine" — the migration of the quarantine from versions 1 and 2 at 0 to 500 rows, below, at and past its page of 16 and over gaps, against the in-memory store given the same entries, and the cap on the entries of one digest: at it, one past it, room made again, another digest and another vault —; `WatchwordKitTests`: "Vault session: one vault's report over two engine runs"; `WatchwordKitTests`: "Vault session: sync between devices" — two real sessions, AES-GCM and Ed25519: round trip, ciphertext only (F7.3), a conflict kept on both devices and resolved by the person, locked download, a deletion against an unseen edit, the purge, SQLite stores across a relaunch; XCUITest `SyncConflictTests`; milestone 3) |
| F7 what the last sync did (docs/02 §15) | `WatchwordPresentationTests`: "Screen models: Sync Now" — over a real session, with a report that names items: a lock from inside the sync and at every call its reads make of the store, heard of, not heard of, and followed by an unlock, leaves no summary; so does a lock the app reports itself; the last summary gone while a sync runs and after one that failed, and the items read again either way; a refused action thrown with no sync after it. "Screen models: after the sync storage was reset" has the unheard lock for the upload's summary. *Mac only*: Settings' status line, notices and error |
| F7.7 what a decision applies to (docs/02 §7.6) | "Adversarial: account screens" — choosing between conflicting values never discards one that arrived after they were shown, and the next choice is about all of them; a deletion, a restore, a move to the trash, a choice between conflicting values, a draft from the app or AutoFill, a move to another vault, the purge and a vault's deletion never apply to another row of the same number, put in place before the call, at its read, after it or at its commit; an edit that arrives while an item is moved to the trash is never purged with it; an edit saved while another device's deletion is applied stays; a sync's merge, a vault's new name and a breach check's result are never written over a row they were not made from. "Adversarial: shared vaults through the session" — a take-out removes the row it judged and `removeLocalCopies` the rows it counted, never another in their place. "Item decisions" — a refusal is said about that item only, until the next decision or a lock, and the item is read again; none is kept that a lock came before, though the vault be open again; one that comes after the person left the item is said in the list, by its title; one decision at a time. "Screen models: read again after a change" — with the store failing from every call in turn, a trash, an archive, a restore, a permanent deletion and a new vault name are said to be done exactly when they were, and creating a vault, sharing it, its key, its roles and its members, removing a device, following a password change and discarding say so when only the reading after them failed; an error with no sentence of its own never says that the vault is unchanged. "Record store contract" — `changesOnlyTheRowThatWasRead`, for every store, on Linux as on a Mac. "Sync review regressions" — a tombstone is made from the row its caller names. "Screen models: the vault's list" — the items are read again after a sync that failed once it had merged, and the failure is still said. "Adversarial: account screens" and "shared vaults through the session" (`AdversarialRowConditionTests`) — the end of a move, a version kept after a deletion, a pending deletion settled, a record sealed again and a restore's carry, each over a row that took the place of the one read. XCUITest `ChangedMeanwhileTests` — a refusal beside the item, and an editor going on. Not covered: the list read again when a sharing screen closes, and a notice said in the list, neither of which a UI test can bring about yet |
| F2.3 search (docs/02 §7.7) | `WatchwordKitTests`: "Item search" — each word found in the title, a site, a sign-in name, a tag or the notes, never in a secret; the list's order kept, and the whole list for no word; the dotless `ı`; and over random text in twelve alphabets, in English and in Turkish, whatever whole characters a search by case alone finds is found. Run on both platforms, whose folding is not the same code |
| F2.x vaults | `WatchwordKitTests`: "Vault session: vaults" — create, list, rename; each vault its own key and a sealed name; items per vault and across; copy; move, and a move interrupted at each commit (never neither, never falsely moved); vault deletion confirmed by item count, the Personal vault undeletable; search over decrypted items, never a secret (F2.3); directory rows edited in the file. "Vault session: vaults across devices" — a vault, its name and items reaching another device; concurrent renames; a move against an unseen edit (kept, in the trash: F7.6); the same move on two devices; unresolved values refused; a vault deleted against concurrent work (what the deletion had not seen is kept: F7.7); a vault deletion outliving the revocation of the device that made it; a move whose copy could not be published (the original stays on the other devices, never neither); a locked device learning of a vault. "Vault session: a lock during the account's objects" — a lock landing in a vault-key fetch or in the reconciliation after an unlock wins, and traps nothing |
| F5.2, F10.1, F10.2 enrolment and devices | `WatchwordKitTests`: "Vault session: enrolment from the transport (F5.2)" — a device joining from the transport, password and Secret Key alone; wrong credentials one failure, leaving nothing behind; an approved device; an account from before the registry; a store restored onto other hardware, and the edits and deletions its old device had not synced reaching the others. "Vault session: devices, revocation and password changes" — a password change reaching other devices (old password refused, quick unlock destroyed, nothing merged or published until the new one is entered); enrolling after a change; revocation with and without a password change; a password change the person did not make, undone; a registry rolled back in the local file. `WatchwordCryptoTests`: "Device keys and signatures", "Device registry", "Published account header". Section 6.9 |
| F10.1 changing the account password | `WatchwordPresentationTests`: "Screen models: changing the account password" — over real sessions, each asking in the end which password opens the vault and whether that is the one the person was told: the change made and said; what the form still lacks; strength shown and a weak one not refused; a wrong current password; a second tap; a sheet closed midway; a lock during either derivation, over a refusal, and after the commit, as the unlock screen says it; what is typed gone on submitting, closing and locking, not written back while it works, and never printed; quick unlock said to be on, off or waiting for the new password as it is; sent at once with sync, and the other device's old password until its own sync; offline; a change waiting from another device, and a removed device; the question about a removed device's change: asked with nothing changed and once for a sheet, answered either way, dropped with what was typed by closing or a lock (said on the unlock screen), and nothing kept where it comes after either. "Screen models: a password changed by someone else" — a device not known here named and marked as such; what a removal with a new password says while a change waits, and only then. "Adversarial: account enrolment and device registry" — a lock while either key is derived takes effect at once and leaves the old password, for a change and for a device's removal; a commit the store refused, here and after a relaunch; no second change beside one from another device, known before or arriving during the derivation; one by a device since removed not in the way, nor one by a device that one let in (removed before or after, replacing its change or this device's own head); a genuine one standing though a later one is by an unknown device; one the anchor remembers and the file lost standing while another device counts; what a device that followed a removed one's change does; every change passed over asked about by name first, one that arrives before the answer, while deriving or at the last read asked about too, none waiting afterwards, and what each answer brings and costs (`setUpFromARemovedDevice`, `arrivesAfterTheQuestion`, `moreThanTheAnchorRemembers`); the password of a device not known here opening this one, and such devices taking no attempt from one that is (`passwordOfAnUnknownDevice`, `puppetsComeLast`), and no header another device signed taken for its author's (`headerSignedByAnother`); a new device's ID used by a removed one under another key, on a branch of its own or among what counts here, with a chain longer than the fetches an author gets, taking neither the unlock nor `followPasswordChange` from it, and its change weighed by its key (`anotherKeyUnderItsID`, `namingFetchesItsOwn`, `standsByItsKey`); the same under the ID of a device registered here listed last and never followed; accounts whose IDs commit to nothing keeping the registered key; 64 devices not known here keeping no known one's header from being fetched (`fetchedInTheOrderTried`); a view read during a step not kept; a view read across a step read again; quick unlock not enrolled with a key from before; a header planted ahead of the anchor; for a change, a removal, an adoption and a following each, a commit made and reported as failed, readable or not; a reader, a writer, a late answer and a second step meeting one being written; a removal of this device or a device added while the change is signed; the cost timed off the actor; both keys wiped when they should be; a change overtaken on the same device; a device added meanwhile sealed; the same password refused however it is typed, with a removal too. "Adversarial: unlock and quick unlock" — a lock after the commit still reports success. XCUITest `ChangePasswordTests` (not the question, which takes a device removed with its password kept: `WatchwordPresentationTests` alone); manual: `manual-tests/quick-unlock.md` |
| F7.x band sync (ADR 0011 phase 1, prototype) | Not wired into `VaultSession`; the engine beside `SyncEngine`, over fakes (`WatchwordSyncTests`): "Band format" and "Band assignment (P5)" (the container, payload and entry grammar, refusals by kind and version, the band of a record as a function of its ID and the vault's alone), "Band sync, a file that was relied on" (work of a device that does not count, handed on by one that is then put back; or of one whose own band went before it was ever read here; a deleted or overwritten band of a device that never comes back, or an own one, overwritten with junk, a file over the limit or more copies than are read; each written once, and nothing for what its writer's own band holds), "Band sync engine" (enrolment writes all N; convergence with conflicts kept, F7.6; deletions; the quarantine; high-water marks, frozen and missing bands, rollback, P3; lost compare-and-swaps; hostile listings; a refusal for the bytes read again once the registry or keys move; the refusal epoch's inputs each move it and are the values the checks enforce, `refusalInputsMoveTheEpoch` and `refusalInputsAreTheValuesEnforced` in "Band format"), "Band passed-over entries" (a kind this build does not carry kept byte for byte and written on, ADR 0009 under bands), "Band retirement and hand-on" (P7: a revoked ID's work handed on and its bands changing nothing after; flat cost as retired IDs' bands pile up), the delivery rule (`docs/02-architecture.md` §7.11, rules 2 and 3): `BandRewriteTests` (a device that changes key and dies after any number of uploads: every item readable, by a new device with both keys and after the next sync by one with the new key alone), `BandBasisTests` (each thing that marks every band, and each that must mark none: a registry that could not be read, a device that came and went; the devices that count saved before the first join; a finished enrolment taken over under a new device ID, stopped before any step), `BandOldKeyTests` (an edit and a deletion that arrive under the old key after the rewrite), `BandWentBackTests` (a device put back with its folder gets its own lost work back, whoever's row held it: its own, a merge, a later deletion; also where copies of its band were left unread), and `LongRunningBandDeliveryModelTests` (two devices, two items, two bands, the real engine: one event of ten, a running copy, a hidden own band and the other device put back with its folder among them, before every step of two syncs, pairs of them sampled on a pull request and whole nightly, triples sampled nightly; no own band ever shrinks, and a newcomer with the newest key alone reads everything held), `BandIdentityTests` (a device put back, then edited, writes nothing under its ID, and under a new one both edits stand; a claim of an unsent edit waits for one upload, and never for a clock; a write is known whenever it turns up; eight writes in question; a file that has not settled), `BandAlreadyThereTests`, `BandPaddingTests` and `BandReadAgainTests` (what waits for anything but room in the stash is read again, whatever else the band lacks room for; copies left unread are named; a band the transport refuses holds up no other; enrolment counted from a fresh start; a band, or every band, that goes from a store which never lets enrolment end; a failed join taken back alone), a lock at each step of a publish, and a lock and an unlock at each call a sync waits for (`BandLockTests.swift`, in "Band sync engine"), "Band transport contract" (a write over a stale token refused, or kept beside as a file provider does; the hostile wrapper's listings), and the item merger's classification of `admit` ("Band sync engine", `itemMergerAdmitClassifiesOnlyTheRowsFailures`); `LongRunningBandSyncSimulationTests` (P1 and P2 over every subset and order of delivered bands, with and without deletions, key changes and devices that stop counting; and both band sets of a vault side by side; widened nightly) and `LongRunningBandSizeTests` (exit criterion 4, the sizes at N = 16, 32, 64); `WatchwordKitTests` "Item payload codec": the codec's admission epoch moves with each value it enforces, the field kinds and every case of a conflicting value included, and the required keys (every case's payload's too) are pinned to `ItemCodec.decodingRevision` (merge gate M1, and its round 2). Adversarial: "sync state (prototype)" (§6.4). `06-adversarial-review.md` §AA is the round-by-round record of its reviews |
| F7.x band sync (ADR 0011 phase 2, the band keyring; PR #25) | Still not wired into `VaultSession`. `WatchwordKitTests` "Vault session: the band keyring" (`VaultBandKeyring` over real sessions: seal and open, refused contexts and keys, sign and verify, a revoked author, locked and verifying while locked from the Keychain copies, the registry reads that throw or wait, the record store's errors mapped, the epoch's encoding and its refusal inputs, shared vaults and a sharing state not yet known refused, a lock during any await of a keyed operation reported as `locked`, unlocked again meanwhile or not, whatever the await answered (the directory check, merge gate r2's finding 5; a store error at it, the shared-vault check's `notPermitted` and the device key's signature, merge gate r3's finding 1), a `StorageFailure` thrown as it is; no account row answered `trustedKeyUnavailable` at `verifyBand`, finding 4) and "Vault session: band sync over the real keyring" (`BandSyncEngine` over the production keyring between two enrolled devices: an edit both ways, an own band filling the room exactly, a revoked device's bands never read, a vault shared after its bands were written stopping the pass). `WatchwordSyncTests`, the engine over fakes: "Band sync engine: the keyring's answer about the vault" (a keyring's stop or a lock at each call of a pull and a publish ending the pass where it stands, reported, with nothing refused, kept aside, stashed or remembered for it), "Band sync engine: where a stop comes from" (a keyring's, a merger's, a state store's, a record store's and a transport's failure each reported or thrown as its own, never taken for another's), "Band sync engine: an own band's unopened version beside a stop or a lock" and "Band sync engine: the own share of unopened versions beside a stop or a lock" (an own band's version this device cannot open, and the share past which the band is held, never lost to a stop or a lock), "Band sync engine: the refusal epoch's layout" (two splits of the same bytes between the keyring's epoch and the rest differ, merge gate r1's finding 3) and "Kind-routing merger: the admission epoch" (it moves with each routed merger's and keeps their boundaries). Adversarial: "sync with real keys" (`AdversarialVaultBandKeyringTests`, §6.4) |
| F7.5 automatic sync | `WatchwordSyncTests`: "Automatic sync policy" — unlock, debounced saves and their cap, a save during a sync, coalesced hints, periodic intervals locked and unlocked, backoff and retry, spacing, a clock moved backwards, a transport's requested wait held to the cap — all with dates, no sleeping; `WatchwordKitTests`: "Automatic sync driver" — the timer started and re-armed as the policy decides, download-only while locked, a throttled sync waiting as asked, nothing after `stop()`, against a manual clock, and its own sleep as long as that clock says is left |
| F7.x transports | `WatchwordSyncTests`: "Sync transport contract" (`SyncTransportContract`, held copies included, over the in-memory, directory and simulated transports, and each obligation over a transport that breaks it), "File sync transport: what a look finds" (`WatchwordCommonServicesTests`: another writer's first create between any look and what follows from it, and a file, a copy, a placeholder and a folder that could not be looked at), "Sync transport failures" (each stopping error stops the sync like being offline, with the reason in the report), "Sync store marker contract" (§7.2), with "Sync store marker" (`WatchwordCommonServicesTests`) for what a missing store means and a marker that could not be read counting as seen; `WatchwordCommonServicesTests`: "File sync transport", "File sync transport: iCloud placeholders"; on a Mac, `WatchwordAppleServicesTests`: "Coordinated iCloud Drive transport" (the contract under file coordination, renamed duplicates as the held copies, placeholders, concurrent creates of one name, the folder presenter, two engines over it) and "CloudKit transport" (the contract over a fake `CloudKitDatabase` with CloudKit's save-policy semantics, held copies declared unmet and run as a known issue, the record layout, create-only saves, paging, assets, the zone, every error mapping, failures reaching the report; the real container only when enabled); adversarial suites "Apple adapters: iCloud Drive transport" and "Apple adapters: CloudKit transport" (§6.10) |
| F8.x interchange | Fixture round trips for each format; instruction text snapshot tests (`WatchwordInterchangeTests`: "CSV reader and writer (RFC 4180)", "Password CSV import and export", "1PUX import and export", "Credential Exchange Format import and export", "ZIP reader and writer", "DEFLATE inflater and CRC-32" — against streams from Python's `zlib` and archives from Python's `zipfile` —, "Bounded JSON reader and writer", "Import mapping into the vault", "Duplicate detection", "Interchange instructions"; milestone 7). Through the session and the encrypted archive (`02-architecture.md` §14.1): "Vault session: import, export and the encrypted archive" (`WatchwordKitTests`; with `apexOfWWWHosts`: a `www` host gains its apex by default, each addition in the preview, and the opt-out), "Items from an encrypted Watchword archive" (`WatchwordInterchangeTests`), "Encrypted archive key derivation" and "Encrypted archive format" (`WatchwordCryptoTests`, a vector from Python `cryptography` and a whole archive written by an independent Python implementation), and the adversarial areas "encrypted Watchword archive" and "interchange through the session" (with `AdversarialSessionLockTests.swift`: a lock during each step the session runs off its actor, through the public call, wins and ends the call in `locked`), and "Forked generator" (`WatchwordCryptoTests`). "Reading an import file" (`WatchwordPresentationTests`): at most the limit and one byte are read, over sources that hand over little at a time or state their size falsely or not at all. Still to come: file protection (the app's) and the Credential Exchange calls; the backup's file type: "Screen models: import, export and restore" holds `Apps/project.yml`'s exported type to `ExportKind`'s identifier and `.watchwordbackup` extension, on both apps, and fails if a document type is registered (architecture §14.1) |
| F9.x hygiene | HIBP prefix/suffix logic with padded and malformed fixtures; cache TTL; scheduling with keys absent (`WatchwordHygieneTests`: "Pwned Passwords: digest and prefix", "…: range parser", "…: cache entries", "…: client", "Breach scan scheduling", "Scan ledger", "Strength estimator", "Password reuse", "Item checks", "Hygiene report", "Hygiene engine", "Breached-account lookup", "Synced scan results"; `WatchwordKitTests`: "Vault session: synced hygiene"; milestone 6, synced results per owner decision 10, §6.6) |
| F11.x phishing | Section 6.7: never-release on look-alikes, warn-not-silence, false-positive guards, scope policy, normalisation |
| SEC1–SEC10 | Section 6 below |

## 4. End-to-end scenario tests (normative)

Each test is written once against `VaultSession` and once as an XCUITest where UI is involved.

- **E2E-S1 Amazon vs AWS.** Seed both items. Request credential list for
  `https://signin.aws.amazon.com/signin` → the list contains only the AWS item, and retail (shadowed)
  is neither listed nor released, by choice included; request for `https://www.amazon.com/ap/signin`
  → only retail. Assert the
  TOTP returned for each matches the right item. Assert that with both items in the vault neither
  has a QuickType password or code identity, and that the retail identity a stale store still holds,
  handed back as stored, releases nothing (`02-architecture.md` §9.1: a tap does not name the page).
- **E2E-S2 Google passkey + recovery codes.** Register a passkey for `google.com` via the request
  handler; assert on assertion the signature verifies with the stored public key and the `prf`
  output is stable; mark a recovery code used and verify the item version and history.
- **E2E-S3 Shared bank.** User A creates the item in a shared vault, invites B, both verify
  fingerprints, B fills password + TOTP, B edits the password, A observes the change after sync, A
  revokes B, A rotates automatically, B's client fails closed on the new version.
- **E2E-S4 Shared library.** Same as S3 with PIN and card number inserted via the text-to-insert
  handler.

Lifecycle flows also covered end to end: onboarding with Emergency Kit confirmation, second-device
enrolment via Secret Key entry, password change, device loss recovery, account deletion, export
with password re-entry, import of 1PUX/CSV fixtures.

## 5. UI tests (XCUITest)

- macOS and iOS simulator jobs run the same test plan: onboarding, unlock (password), quick-unlock
  settings UI (biometrics are simulated with `FakeBiometricGate`; the simulator's Face ID
  enrolment menu is driven where possible), item CRUD, share invite UI up to the system share
  sheet, export warning flow, import picker flow.
- AutoFill in Safari cannot be reliably enabled from automation on the simulator; the job that
  attempts it (via the Settings app) is non-blocking and its result is recorded as an artifact.
- Milestone 2 status: `OnboardingAndUnlockTests` (onboarding with the errors for a short password and for two that
  differ, the
  Emergency Kit confirmation, item creation with a generated password, lock, wrong password, unlock, Archive and
  Unarchive, and Move to Trash, which only takes effect once its confirmation is accepted)
  runs on the iOS simulator and macOS from `Apps/UITests/Shared`. Milestone 3 adds `SyncConflictTests`: an item
  renamed here and, concurrently, on another device (`UITestPeer`, a second `VaultSession` of the same account in the
  app's process, driven from a Debug-only Settings section) shows both names after Sync Now; keeping the other one
  clears the conflict and is published like any edit. `AutoFillSettingsTests` skips
  itself: a provider is turned on by a person, in a signed build (`manual-tests/autofill.md`). The accessibility audit
  is not wired in yet.
- `TrashTests` and `SecretKeyEntryTests`, on both platforms: an item
  restored from the Trash screen and one deleted there after its confirmation; and the unlock screen of a device with
  no Secret Key, opened with the key read off the Emergency Kit at onboarding, typed with no tap on its box first
  (docs/02 §15), and hidden until Show is tapped. A Debug-only hook in the Settings section ("Forget this device's
  Keychain") empties the launch's in-memory Keychain, which no other step can do.
- `ChangePasswordTests`, on both platforms: a wrong current password refused in Settings'
  Change Account Password, the change made, and after a lock the old password refused and the new one unlocking.
- `ItemEditorTests`, on both platforms: an item with two websites that resemble each other, a user name, a one-time code
  and a tag ended with Return, saved with the dialog's Add Anyway (Z294), read back with its live code hidden and then
  shown, and edited, with Cancel asking first; the code then moved, renamed (the name takes the focus with no tap, as
  the value did when the code was added) and taken out from its More menu, whose question names it as it is called now.
  And a password typed while it is shown, and
  recovery codes, with two hyphens and both kinds of quote, read back exactly (docs/02 §15), and a code marked used. And
  two items, of which the list's search shows the one that holds both words typed (F2.3). The
  menus' items are buttons on iOS and menu items on macOS (`chooseFromMenu`).
- `ChangedMeanwhileTests`, on both platforms: an item that changed since it was shown. Moving it to the trash is refused
  on its own screen, and the same answer given again is carried out. An editor opens again on it: the new title is in
  the form, the password both changed is listed and hidden until Show, Save asks before it leaves it out, and then about
  a website that resembles another (one question after the other), and the item has the new title and the other device's
  password. Use Mine is in the tour. A Debug-only hook in the Settings section ("Change every item before the next
  decision or save") changes every item's notes and passwords once just before the next answer, because a sync cannot be
  timed to fall there. Open: no UI test shows the list read again after a sharing sheet closes, which needs the other
  person to change an item while the sheet is open.
- `EarlierVersionsTests`, on both platforms: a password is overwritten, seen in the item's earlier version, hidden until
  Show, put back, and is the item's password again, with two earlier versions.
- `AutoFillRequestTests`, on both platforms (milestone 5): the AutoFill extension's own view and
  model in the app, over a second session in the extension's role on the launch's in-memory store and Keychain. Debug-only
  buttons stand in for the system: the saved site, a look-alike, an `http` page, a request that names no page, a
  suggestion, and one out of date. It checks that nothing is listed before the unlock, that a fill and a cancel are each
  answered once and the next request is locked again, and that after every refusal the one control is the one that
  closes. What each button comes to is checked on Linux too (`AutoFillRequestModelTests.uiTestRequests`).
- The account screens (vaults and sharing, devices, the quarantine, the security report, import, export and
  restore) add, on both platforms: `VaultSharingTests` (a vault created, renamed and shared, and the other person
  invited with a vault sharing code: no role offered before both codes are checked, a wrong code refused with the
  tries left, the invitation sent inside the session and accepted by `UITestPeer`'s second account, the member listed
  with the role given; the same with their screen scanned through the camera's stand-in; and this account joining the
  other person's vault, number typed, codes both ways, the invitation arriving inside the session), `DeviceRevocationTests` (a password changed on the other device announced after a sync, the
  old one refused with the way out shown and taken, then that device removed with a new password, which then
  unlocks), `QuarantineTests` (a version jumping past the
  launch's ceiling held aside, listed by item and discarded only through the confirmation) and `ImportExportTests`
  (an import whose duplicate must be decided first, a merge naming the `www` host it would add, off until accepted,
  with the password hidden; a CSV export's report and the standing warning; a backup restored with its date shown;
  and a lock, through a Debug-only "Lock now" on the screen, with the merge review or the export report open, after
  which neither is there).
  `--uitest` gives them what a release build lacks: sync and sharing over in-memory ports shared with `UITestPeer`
  (another device of the account and another person's account, in the app's process), a version-jump ceiling of 16
  so the peer can produce a quarantined version through the real sync path, no auto-lock (a slow simulator run
  locked part way; the tests lock through Lock and a Debug-only "Lock now"), breach checks answered by
  `UITestPwnedPasswords` (only SHA-1("password") is breached; nothing reaches the network), a sample CSV and the
  last exported archive in place of the system's file picker, and Settings' Debug-only section to drive the peer.
  Elements are found by `AccessibilityID` (`Apps/Shared/AccessibilityID.swift`), compiled into the UI-test bundles
  as well, so the identifiers are one list both sides share; they are stable, and a rename changes every test that
  uses it. The steps they share (`AccountScreenSteps.swift`) are platform-aware: on iOS a form is scrolled by
  swiping; on macOS by a scroll-wheel event on the scroll view that holds the target, or else the frontmost sheet's,
  never one a sheet covers (the first macOS run failed with "unable to find hit point" scrolling the main window under
  Settings). Opening and closing a screen retry a click that did not take, Sync Now and the UI-test hooks work from any
  screen (an open account screen is closed and Settings opened first), waits are bounded (a missing element fails in
  seconds), and every such failure attaches the whole element tree (`attachTree`), kept whether or not the test
  passes. To keep the iOS job short, `DeviceRevocationTests` is one launch; `ImportExportTests` is three (import with a
  lock during the review; export, its report and a lock; a backup and its restore), each within its allowance. The
  export and the backup were one test until it ran 439 s of its 600 on a good CI run and out of time on a slow one:
  every query walks the app's whole accessibility tree, one to two seconds on a CI simulator and, while the
  simulator's own services were crashing, 17 to 28 s four times running; the test made 331 of them. So the helpers
  count queries: an element in view costs `reveal` two (a snapshot for its frame, then whether it can be hit) where
  it cost five or six, and `enter` ends its text with Return on iOS, so no keyboard is left over the next field to be
  found and dismissed (a dozen queries each time). A stalled query is also an error of its own: after three
  30-second attempts XCUITest records "Failed to get matching snapshots: Timed out while evaluating UI query." as a
  failure of the test (the tour failed that way looking for a Settings row, the app idle, nothing it checks wrong).
  The rules below keep a slow simulator from turning that into a hang or a false failure (iOS legs killed at their
  600 s allowance, the single tour test that once ran under 1800 s included, and the runner restarted, losing the
  report; `ios-sim-ui-query-stall-hang`), and the last keeps each test independent of the ones before it, but for one
  exception it names:
  - **A lookup names the element type it expects.** A query for any element (`descendants(matching: .any)`) took
    three times a typed one on CI simulators (median 1.5 s against 0.5 s over 24 passing iOS legs), drew most of the
    "Timed out while evaluating UI query" stalls, and a tap on an element found that way makes a second, typed lookup
    before the touch: together a third of the iOS UI tests' time. `tap`, `tapWhenEnabled`, `openScreen`,
    `runPeerHook`, `syncNow` and `chooseExportKind` look for buttons, `enter` for a text field unless told
    `.secureTextField`, and a caller that knows a plain button, single-line field or `Text` passes it
    (`element(_:as:)`, `reveal(_:as:)`, `waitForText(_:in:as:)`). Not every target of `tap` is a SwiftUI `Button`:
    a vault's row, Invite Someone, Accept an Invitation and the own full code's link are `NavigationLink`s
    (`VaultsView`), and no run has shown what type a link in a form reports on either platform (on macOS it may be a
    cell or a row). So those calls pass `as: nil`, and a link is looked up as an identifier with no type named is
    (next), until a Mac run (and an iOS one) shows its type and the calls name it. Every lookup by identifier that
    names no type uses the type that identifier was first seen with in the test, learnt from the snapshot
    `reveal` takes anyway (`ElementTypes`, `Apps/UITests/Shared/UIQuery.swift`; iOS), and asks for any element only
    for one not yet seen. The table is per test (below, "what a test learns lasts no longer than the test"). The cost,
    on iOS: the table learns only from the snapshot `details(of:)` takes, which only the helpers' iOS branches reach
    (on macOS it never learns, and nothing changes), so every lookup a test makes of an identifier without a type,
    before its first such snapshot of it in that test or with none at all, is untyped, about a second more than a typed
    one (the 1.5 s against 0.5 s above).
    Prefix predicates (`identifier BEGINSWITH`) stay untyped: the rows they find are typed differently by platform. On
    iOS this also ended a failed wait in every typed field: `hasKeyboardFocus` never became true of a field looked up as
    any element, so `enterText`'s focus check waited out its three two-second attempts and tapped three more times
    before every field the sharing and export screens type into (the vault's
    name: 43 retried taps against 7 checks that succeeded; the export password: 46 against 1), up to 155 s of one
    test's run (§5.2).
  - **Look before waiting.** `waitForExistence` and a predicate expectation look first about a second after they
    start, and on the iOS legs about 97 % of the waits for an element succeeded at that first look (285 of 291, 104
    of 108 and 113 of 125 in three runs' logs). So `appears(within:)` reads `exists` first and waits only if the
    element is not there yet, `disappears(within:)` likewise, and `focusForTyping` reads the focus before each of its
    waits: one read of a fraction of a second where a second was spent. The checkpoint is the same: the step goes
    on only once the element is there (or gone, or focused).
  - **No timed wait for what may simply be out of view.** `reveal` waits up to two seconds for a target that is not
    there yet before it scrolls, except where the caller says the target is a row of a screen already shown
    (`onShownScreen`, also taken by `runHook`). Where a target is (`.top`, `.below`, `.either`, `.outsideForm`) says
    which way to scroll, never whether its screen has arrived: a sheet just presented has its first field at `.top`,
    and on iOS a swipe down over a dismissable sheet still arriving closes it. Only the steps whose screen is shown
    by construction say so: `openScreen`'s Settings row and `runPeerHook`'s (each after `showSettings`), `syncNow`'s
    Sync Now, and the rows of a screen whose arrival the test has just waited for (the export report's Save and
    standing warning after its count, the accept screen's own account check after the scanned account). There an
    absent row is out of view and the scrolling starts at once: the wait had failed every time at those steps, about
    two hundred times over 24 passing iOS legs, each with XCUITest's triage of a failed wait on top.
  - **A form's row is scrolled to before it is read or tapped, wherever it was in other runs.** The rows above it may
    hold text that differs from run to run. The Emergency Kit's Continue is the last row, below the Secret Key, and the
    key is random: mac-run 51799424516 (iPhone 17, the form at its top, no keyboard) drew it on three lines, which put
    the row at y 881 in a window 874 high, so the form had not made it and a tap by its identifier found nothing. By
    the same heights a key on two lines puts the row's top about 15 points inside the window, enough to be made and
    tapped. The failing key has a letter after `WW-` and a digit after each of the next four hyphens; if a line does not
    break between a hyphen and a digit, which fits that run and is not confirmed, about one key in 400 takes three
    lines. So every test takes the step through `confirmEmergencyKit`, which reveals the switch and then Continue, and
    scrolls whichever key it gets. A repeated run is too short to show the fix by not failing; its log shows it: on an
    iPhone 17, a swipe between finding `kit.secretKey` and every tap on `kit.continue`.
  - **A switch is touched once, and once more only where the test would otherwise fail** (`toggleOn`). This goes round
    issue #34 and does not fix it. A touch the app has not acted on yet looks like one it dropped, so a second touch may
    undo the first. The helper used to tap, wait two seconds and tap again, up to three times. Run 51904447451 took all
    three, each more than ten seconds after the one before, and the switch was off at the end; reading its value there
    took about 1 to 11 s, and the log cannot say which taps were dropped and which came late.
    So on iOS it waits until the switch and the keyboard stand still, holds one press for 0.3 s, waits up to ten seconds
    for the value and looks again. If that says off, it presses once more, unless the switch has come on by the time it
    stands still, and waits again. No wait proves that the first press will not still arrive. If it does, the two
    normally leave the switch off and the test fails, as it would have without the second. On macOS it is one click. A
    switch that is still off fails the test with the element tree.
    Why held: issue #34 measured the first touch on the Emergency Kit's switch. 9 taps in 66 were dropped (they began
    and ended on the switch and nothing acted on them), and no press of 0.3 s or longer in 74. The import's switches
    are the same kind of control and were not measured.
    Why a second press: a held press was dropped too, in CI run 53064387528, the one such in 880 found in the logs at
    hand. The switch and the keyboard were at rest. The first look at the value came 3.4 s after the press where 2.3 s is
    usual; that one and the next three were answered in under 0.2 s each, and the switch still read off at least 15 s
    after the press. Whether the short pause has to do with it is not known.
    A slide was tried in place of the second press, because one that only ever turns a switch on could be repeated
    freely. In the simulator it does not: 168 slides towards on, made on a switch that was on, all turned it off
    (mac-run 53071909905).
    **Every second press is a warning** of `app:test` ("Switch touched twice") and a line of the log naming the switch.
    More than a rare one is a reason to look at the app again.
    **What this hides:** in those runs 3 presses in 26 of about 0.11 s, as short as some people's taps, were dropped
    too (none in 16 at 0.15 s), and a held press cannot show that. A second press also hides an app that ignores a full
    press once, and one that takes the press and then loses it, as a view built again with its state reset would: the
    warning cannot tell these from a touch iOS dropped. Whether a finger on a device meets any of this is not known:
    issue #34 stays open for it, as a possible defect of the app.
  - **The app does not copy the system log to its standard error.** Launched by xcodebuild, it otherwise does, which
    is what the environment variable `OS_ACTIVITY_DT_MODE` turns on, and for every element a query visits XCTest logs
    several lines from inside the app. That came to 5,058,381 lines in one run of the tour (CI run 52505801919,
    attempt 5, one part of it run twice). When nothing takes the lines in fast enough, the app waits in the middle of
    the query: in that run's spindump its main thread is in `writev` to a character device in all 238 samples, and
    `testTour07Import` failed. The spindumps of two earlier stalls, which `app:diagnose` cut short, show the same write
    in 70 of the first 77 samples and in 18 of the first 39. So every launch goes through `XCUIApplication.underTest`
    (`UIQuery.swift`), which sets the variable to `NO`; `test:scripts` lets nothing else make the app or replace its
    whole environment. The variable is not documented for this. Measured on Xcode 27, on the iOS simulator (mac-run
    52546283071): one short test wrote 65,910 and 65,897 lines as it was, and no line of the log with `NO`, with an
    empty value or with `OS_ACTIVITY_MODE=disable`. A later Xcode that stops honouring it shows only in a failed run,
    where `app:diagnose` prints how many lines the app wrote: tens of thousands mean that the copy is back.
    Seven runs of the tour with `NO` (mac-runs 52558442418, 52558445497, 52558448809, 52558452637, 52558456023,
    52558459104, and 52598700495 with a sampler beside it) passed with no query timing out or tried again.
  - **The app does not animate.** XCTest counts the app's animations as they start and end, and waits before and after
    every step until the count is back at none, a minute at most ("App animations complete notification not received").
    On a loaded runner it waited that minute at nearly every step: two tests reached their 600 s that way (CI runs
    52904613100, attempt 2, and 53113363651, attempt 1), and single waits of a minute are in five more logs. The cause
    is inferred, not seen. In the one wait that was looked into, no layer was animating and the app's main thread
    answered the probe every two seconds (mac-run 52943094065), so XCTest seems to have missed an end. Made on purpose,
    a start that nothing ended did the same: three waits in a row took a minute each, and they stopped once the probe
    supplied the end, 200 s after the start (mac-run 53123382834). Which animation's end is missed on a loaded runner,
    if that is it, is not known.
    So on iOS a `--uitest` launch turns UIKit's animations off (`PlatformLifecycle.stopAnimating`, Debug only). In the
    same run the probe then saw some 160 events of XCTest's count in a launch, its own questions among them, in place of
    some 1,800, and opening and closing the editor took 1.0 s in place of 2.0. It makes the wait rarer and cannot rule
    it out. `test:scripts` holds the app to it.
    **What this hides:** a fault of an iOS screen that only shows while it animates. The macOS tests run most of the
    same screens with their animations, but those are AppKit's: a fault in one of UIKit's own transitions is no longer
    covered by any test.
  - **The app's own redraw loop.** In mac-run 52558456023 the app did not answer for 329 seconds after the tap on
    Invite Someone, though it copied nothing to its standard error; the test passed all the same. The same tap took 46 s
    in mac-run 52692773216 and 18 s in CI run 52682132677. No stacks were taken of those three. Two later runs logged
    each redraw of Settings, the vault list, the vault screen and the invitation screen (mac-runs 52704245419 and
    52704232677): in 5 of 33 openings the last two redrew each other, for 8 to 161 seconds, at typically 115 to 240
    times a second each. All five were the first opening after a launch, of 18 such. How often it comes varies: 225
    openings in two other runs, 18 of them the first after a launch, took at most 13 seconds (mac-runs 52598673876 and
    52598686995). The rule that keeps it out is in `02-architecture.md` §15, and `test:scripts` holds the pushed
    screens to it (`test_pushed_screens.py`). With it, 40 fresh launches opened the screen in at most 2.3 s (mac-run
    52722139775); without it, the same run froze in 3 of 40, for up to 137 s (52711155314). No UI test opens the member
    check, one of those screens.
  - **A pause records itself.** A pause of the app of about 30 s or more in the iOS UI tests leaves in the job log,
    whether the run passes or fails, when it began and how long it was, the last line before it, what the app and the
    Mac were doing, and from 60 s on the app's stacks. The recorder (`mise-tasks/app/stall-recorder.py`, which
    `app:test` runs beside the iOS tests wherever it keeps their output) only observes: it never decides a run's status
    nor writes to its log, and the task's ending it, by force included, adds no line to the output. Its `sample`, below,
    can slow the tests while it runs.
    A pause is xcodebuild's output not growing, looked at once a second (one `stat`). A line that XCUITest prints while
    the app still does not answer, every 31 s or so while it repeats a query, therefore ends one pause and begins the
    next: the 329 seconds above are two, of 60 and 269, and a stall made only of such short pauses leaves no stacks. At
    25, 60 and 240 s into a pause a record is taken: one `ps`, which gives the app's state and processor time so far
    (two records tell whether it was computing) and the ten busiest programs. At 60 and 240 s `sample` then reads the
    app that this `ps` found, twice a run at most. The app is found by its path under the simulator's own directory,
    never by its name, since on a person's Mac their own Watchword may be running. Where `ps` finds none, as before the
    first launch, nothing is recorded. A run lists twenty pauses at most. Records run beside the looks, one at a time:
    one that falls due meanwhile waits, and is not taken if the pause is over by then. The last line names every pause
    of 30 s or more that has no record, by its start and length, twenty at most. `sample` has taken 40 s to reach the
    app, so stacks written once the pause was over may show the app after it, and their heading says so.
    No look waits for a command, and time in which nobody looked is taken for a pause only where the log's size or date
    shows that nothing was written in it. A `ps` that has not answered after 60 s, or a `sample` after 240 s, is killed
    and said to be given up at once; until it is gone, which can take minutes, no other is started. One thing can still
    hold up a look: starting a command, on a Mac too busy to start one, and the first `ps` is started inside the very
    pause it is to record. A pause that ends while nobody looks is therefore given as a range, "26 to 300 s": from a
    second past the last look that saw it to the last write before the next look, which can be long after the pause
    ended. It counts as one of 30 s or more if it may have been one, so a shorter pause can be named too. The time a
    command took includes its start, its limit does not, and the last line gives the longest time between two looks.
    After the tests the log has the pauses in a group, each stack from its call graph on and cut at 200 lines (the main
    thread is first), and `TestResults/iOS.stalls.txt` has all of it. A run without a pause has one line. The last
    line says how many looks were made in how many seconds, and its count takes in every pause with a record, one of 25
    to 30 s too. It is written before the recorder waits, five seconds at most, for a command it killed at the end. A
    recorder that has to be killed leaves its temporary directory behind, with at most two of `sample`'s reports in it.
    What it costs, on two runners with a load of 300 to 700 (mac-runs 52660617998 and 52670094718): 103 `ps` of every
    process took 1.2 s in the median and 55 s at most. `sample` for 2 s at 50 ms was run there once, with other probes
    running beside it: it took 89 s, most of it after the sampling, and the main thread's frames had names, the app's
    entry point among them. The part of the tour beside it took 125 s, and 70 to 160 s in fifteen other iOS runs, so
    what `sample` costs the tests is not known. It may slow them for as long as it runs, up to 240 s and past the end of
    the pause too, and is started only in pauses longer than any seen in nine tours that did not stall (33 s). At its
    usual 1 ms `sample` took 143 s and its call graph was empty.
    A Mac has run the version before the last changes beside the whole iOS tour, which passed, with its thresholds
    lowered to two seconds (mac-run 52692773216). It made 1026 looks in 1224 s, at most 4 s apart, though two `ps` had
    to be given up after 61 s. It listed 17 pauses, 15 of them with the app and the busiest programs, and named the 46 s
    one above, which had no record because a `ps` that had been given up was not gone yet, for three minutes at least.
    `sample` ran twice, for 133 and 35 s; both call graphs reached the job log, the main thread first, under a heading
    that said the pause was over. No Mac has yet given a range for a pause whose end nobody saw, read an answer only
    after a look, or had a recorder that could not be killed. A trial with lowered thresholds, on a scratch branch, sets
    `RECORD_AT` to `(2, 2, 240)`, so that a pause of a few seconds, which a healthy run has, is sampled. That is an edit
    and not an option, so no ordinary run can be started with it, and `test:scripts` fails on a branch that has it.
  - **A stalled query is reported once, where it happens.** XCUITest has already tried three times, 30 s each,
    before it records the timeout; the helpers no longer take that failure as expected and ask again (they did,
    through `UIQuery.tolerating`, up to nine 30-second attempts for one read, which ran tests into their allowance
    instead of failing at the step that stalled). Every UI-test class sets `continueAfterFailure = false`, so the
    test ends there with its `STEP` line and the tree. `app:diagnose` prints the 150 lines of the session log before
    a query's timeout, which is where XCUITest says what it saw while it waited.
  - **What a test learns lasts no longer than the test.** State a test writes, in the app it launched, on the device or
    in the test runner, is gone when the next test starts, so that no test's outcome depends on which tests ran before
    it in the same runner. Each test launches the app itself over in-memory ports, and the tour's parts each launch on
    their own. The tour's captures (`Screens`) are kept per run of a part, from `begin` to `end`, and an iPad toured in
    landscape is put back in the orientation it found it in, in its `tearDown` (`Screens.restoreDevice`; a runner
    killed during a part runs no `tearDown`, and leaves it turned). `ElementTypes`' table
    (`Apps/UITests/Shared/UIQuery.swift`) is emptied as each test starts, by an observer XCTest calls then (registered
    once, on the table's first use, so no class's `setUp` has to remember to); its cost is under the first rule above. A
    new cache in the runner goes behind the same observer. The one exception is the macOS scroll sign (`macScrollSign`,
    `AccountScreenSteps.swift`), which way the machine's scroll wheel moves a form: it is learnt only from a scroll that
    moved its target, so forgotten at each test it would expose every test to a form whose target does not move until
    the sign is right; kept for the runner, the tests before a scroll in the runner has moved its target are exposed,
    and so are the tests after a scroll that read a movement not its own (a row appearing above the target) as the
    wrong way and turned a right sign wrong, until a scroll that moves the form turns it back.

  The long tests
  (the tour, import and export, sharing, devices, the quarantine) print `STEP <time> [<test>] <step>` before each step
  (`XCTestCase.step`), which `app:diagnose` gathers at the end of a failed job's log (below). Sheets the account screens open close by clearing
  their presenting state, not through `dismiss`, which did not close a sheet over a sheet on macOS. The macOS window
  (820×600) and every sheet fit a 1024×768 screen with the menu bar, as the CI runners have: content scrolls, and
  Done, Cancel and confirm buttons are toolbar items, always in view (a 780-point window put Settings' Done below the
  runner's screen). `reveal` decides by an element's frame before asking whether it is hittable
  (which fails outright for an iOS row scrolled out of view): above the visible area it scrolls back, below it
  scrolls on, not there yet it scrolls the way the caller says, and on screen it waits; on macOS it scrolls only a
  scroll view no sheet covers and learns which way the wheel moves the form. Only after its bounded scrolls does it
  fail, with the element tree, the window's frame and a screenshot attached. A form's row is judged against its
  scrolling container, kept clear of the bars at its edges; a toolbar item (Done, a sheet's + button) against the
  window, since it is in no container (judging Done against the form failed every close of Settings on macOS). Every
  helper failure also prints a compact account to the log (the target's frame and state, the window's and sheets'
  frames, the area judged by, the buttons on screen, the start of the tree), and `mise run app:diagnose` prints the
  failed tests' text attachments (`xcresulttool export attachments --only-failures`, capped), so a failure can be
  read from the job log alone. Of a spindump (XCUITest attaches one when a UI query times out; known by its header,
  `Date/Time:` and `Steps:` before its first `Process:`), only the app's processes are printed, since its main thread is
  what says why the query went unanswered (`mise-tasks/app/diagnose-attachments.py`). On iOS a row is judged against the
  window, with no query for its container: those queries, made on every check, made each step of an iOS run several
  seconds long, and the window is the app's own frame there (one query, not two). The window alone is not enough at the
  top, though: a form in a sheet runs under the sheet's navigation bar, and XCUITest calls a row there hittable while a
  tap on it lands on the bar. So a form row (`reveal(_:at:)` with `.top`, `.below` or `.either`) whose middle is in the
  top quarter of the window is in view only if its middle is below the frontmost navigation bar (two more queries, the
  bars and then one snapshot, made only for a row that high and at most once a `reveal`; the window's frame, which the
  check needs too, is the one the visibility check already asked for, kept for the whole call, since it does not move
  while a form scrolls); one above it is scrolled back, and one still under the bar after the scrolls fails as that,
  never as tapped. The tour's tap on "Change the password on the other device" missed this way (run 48025582954: the
  row's middle at y 39, the sheet's top at 62, the app idle at once after the tap, the status line unchanged), after a
  swipe at the hygiene row had left Settings scrolled up by a distance that depends on the swipe's momentum, which is to
  say on host load. Every helper that reveals takes the position from its caller, with no default (`reveal`, `tap`,
  `enter`, `chooseExportKind`, `tapWhenEnabled`, `runHook`): a form's row is `.top` or `.below` where the form shows its
  place, and `.either` (down a little, then up) where it depends on what came before; only a control in no form (a
  toolbar item such as a sheet's Create, Save or Remove, the unlock screen's button) is `.outsideForm`, judged by the
  window alone, and `runHook` refuses it. `tapWhenEnabled` reveals the row again once it is enabled, so the tap acts on
  the layout after the wait. In mac-run 48243340462, `tapWhenEnabled` found the scan's "It Is Theirs" by the window
  alone. Its middle was at y 53, above the accept sheet's bar, after the form had scrolled to its foot to show this
  device's account check. The hook status section had made that form a section longer. The screen never moved on. Plain
  `tap` judged by the window alone too, until the round-9 review of PR #32 found the same shape on the sharing sheets'
  Join, Send Invitation and Check, each tapped just after a hook's reveal had scrolled the form: a miss there would have
  failed 15 to 20 s later as a step that did not appear. The window-only position was called `.anywhere`, which read as
  "a row, anywhere in the form"; it is `.outsideForm` now, and no caller gets it without writing it. The keyboard is not
  part of the window's frame either, so a row under it passed as on screen and was not hittable (the export report's
  Save File… after the password was typed): once the quick check fails, `reveal` puts away a keyboard that covers the
  target or that a row below the fold would scroll under (Return, else a downward swipe), and the password screens
  (export, restore, a device's removal) end editing when they run and dismiss the keyboard on scrolling, as people need
  too. A button inside a section made an accessibility container (`.accessibilityElement(children: .contain)` on a
  `Section`, which keeps the report rows' own identifiers) was never hittable on iOS, though in full view and enabled,
  so the export report's Save File… and Lock buttons sit in a section of their own, and the form scrolls to them when
  the report appears. Every test sets its `executionTimeAllowance` with `allowance(600)`, which `app:test` turns on
  (`-test-timeouts-enabled YES`, a default and a ceiling of 600 s), so a hang fails that test with a report
  (§5.2). A text expected below the fold (an export's report) is scrolled to as well.
- **Nothing slow inside XCTest's start-up wait.** The iOS runner must not do work of unbounded length inside a wait
  XCTest watches. As it starts, XCTest switches the simulator's accessibility on if it is off, and the runner then loads
  the accessibility bundles on its main thread inside such a wait. On a cold CI simulator that load can outlast the
  watch, and XCTest aborts the runner before any test runs ("operation never finished bootstrapping", the crash in
  `-[XCTWaiter(StallHandling) handleStalledWait:]`; seen twice, in CI runs 48478953887 and 52700903785). So `app:test`
  switches it on itself (`AccessibilityEnabled` and `ApplicationAccessibilityEnabled` in the simulator's
  `com.apple.Accessibility`) once the boot has finished, and the bundles should load at the runner's launch, before
  the wait. From the runner's "Running tests..." to its first test took 8 to 43 s without it (median 15, the 41 iOS runs
  read that reached a test) and 2 to 5 s with it (three Mac runs, one of which opened the app). The load is moved, not
  bounded: what limit xcodebuild puts on the runner's launch is not measured, so a runner that dies before "Running
  tests..." is to be looked for here first. A simulator that refuses the setting is tested all the same, with a warning.
- **A tap that starts work is followed through the app's report of it.** The UI-test hooks change the app's state some
  time after the tap, so a test that waited for a text to change could not tell a tap that missed from a hook still
  running or one that failed, and failed the same way, late, for all three. Every Debug-only button that drives
  `UITestPeer` is a hook: Settings' "UI test: another device" section (`debug.peerRename`, `peerJoin`, `peerPassword`,
  `peerImplausible`, `householdAccept`) and the sharing screens' "(UI test)" buttons, which act for the other person or
  stand in for the camera (`debug.memberJoins`, `fillMemberCode`, `memberTypes`, `memberAcceptsSession`, `memberStarts`,
  `memberInvites`, `scanMember`, and the full code's `debug.inviteFill`); so is `debug.changeBehind`, in that section,
  which drives no peer. Each runs through `AppModel.runHook`, and the
  sharing screens draw theirs with `UITestHookButton`. Each hook button's accessibility value is the number of runs
  begun so far, and the status line (`AccessibilityID.Debug.peerStatus`, its text starting "UI test:") carries a
  machine-readable report of the latest run as its value (`AccessibilityID.Debug.HookReport`, Debug builds only: `<run>
  <hook> started|succeeded|failed`), set to `started` before the hook's first await and to `succeeded` or `failed` (with
  the error's wording and value in the label) when it ends, only if no later run has begun by then (`uiTestHookEnded`: a
  sharing screen's hook buttons stay enabled while a hook works, and an earlier run's end must not replace the report of
  the run a test is following; its failure still shows on the app's error line). A hook whose result the screen takes
  hands it over inside the run, so `succeeded` means the screen has it: a code or a session's number is filled in before
  the run ends (`then:`); their answer (`memberJoins`) or their invitation (`memberInvites`) is looked for until the
  screen's step leaves waiting (`uiTestScreenTakesAnswer`: the screen's own timer refresh, if one is running, is let
  finish first, on Observation and not a timer, then the screen looks once more, and only once: their step has returned,
  so what it wrote to the in-memory sharing board is there (`memberJoins` only writes there; `memberInvites` has also
  synced, through `checkPublished`), each screen's `refresh` reads the whole answer in one call, and the look cannot be
  skipped by a timer refresh starting in between, so a screen still waiting after it is a regression and fails the run
  as `screenStillWaiting(looks: 1)`); and a scan (`scanMember`) must move the screen's step on (`SharingCodeScreen`, the
  sharing models as the hooks see them). A refresh or a scan the screen refused (its error line), a session that stopped
  there (`.failed`), a scan the screen did not take and a screen still waiting each fail the run with the reason. The
  line is the last row of Settings' section, and on a sharing screen a section of its own after the step's sections
  (`UITestHookStatusSection`), so it stays on screen when a run moves the screen to a step with no hook (their
  invitation arriving). Nothing a hook asks for fails silently: a guard that used to return without a word (no peer, no
  invitation, nothing to scan, no session number, nothing to rename, in `AppModel` and in `UITestPeer`) fails the run
  now; a step of theirs that returns a status instead of throwing has it checked (a code their device refused,
  `codeRefused` with the tries left; a session that stopped; any step but the one the action leads to), and so has every
  sync of theirs (`UITestPeer.checkPublished(syncing:)`, over `syncAll`'s per-vault report, decided by
  `UITestPublishCheck`), which fails the run when the report says something was not published or a stream stopped: the
  transport; a standing in the device registry that is not active (revoked, not registered, or a registry that could not
  be evaluated) or a registry unavailable; a password change not given to it; a move of its sync records incomplete; its
  own device key unreadable or a registration under way; its stream's next number taken, exhausted or not verified as
  its own, or a record kind this version cannot read; a shared vault's pass stopped (transport, an ID that does not
  commit, a key that could not be read, a later format, a failed step); a vault held for a restore's carry or an
  unfinished take-out; and any vault whose engine only downloaded (`deferredUntilUnlock`), with one exception the
  session states after the sync: a shared vault it holds with no verified ledger (`VaultInfo.isSharedUnavailable`),
  which by design has no key to write with here. The other device has no sharing configured, so after the tour's sharing
  section its password change only downloads in the two shared vaults while the change and every other vault are
  published. The Personal vault is never excused, and every reason that holds a whole sync to downloading (locked, its
  own key, a registration, its standing, a new password, a move) sends the Personal vault down that path too, so a
  locked session's sync, which the check before passed, fails. Each hook's path was run on Linux, `UITestPeer` compiled
  over the package and the sharing screens' models driven through the hooks, to show what a successful run reports, that
  one look takes each answer, and that the locked case fails. Those runs reach only the check's passing branch, so the
  decision has a committed test of its own, `PublishCheckTests` (below). The other person's screen, which looks for the
  app's answer on a timer after `memberStarts`, outside any run, records why it stopped (an error, a session that
  stopped, no answer in two minutes): every later hook that acts for them fails with it, the reason stays on the status
  line for the rest of the launch (`AppModel.uiTestStatusLine`), and `memberStarts`'s report becomes `failed` if it is
  still the last run. In a vault sharing code flow, every wait for the screen's next step after the other person has
  been asked to act (`waitForStep`: their code, the scanned account, their invitation, the invitee a lookup finds)
  prints that line when it times out, so the reason reaches the test that waited for their reveal; and so does every
  failure of the step helpers (`reveal`, `tapWhenEnabled`, `waitForText`, `runHook`, through `failShowingHookStatus`,
  which reads the line only once the test is failing). It reads the line without moving anything, so that the screen
  XCUITest records with the failure is the one the step failed on: from the Done button of the account screen's sheet,
  or else of Settings, which carry the line as their accessibility value (`AccessibilityID.Debug.DoneStatus`, the
  report, a line break, the words) wherever the form is scrolled and on screens that draw no line (the vault's members
  after they joined, the vaults list after joining theirs), or else from the line itself where it is drawn; a failure
  there scrolls, taps and closes nothing. Its words name where they read the line (`on screen.done`, `on settings.done`,
  `as drawn`) or, for each Done button there, why it gave none (no line, which means no hook has run in this launch, or,
  in the check after a hook run that succeeded, that the button's value is not reaching XCUITest; a query that did not
  answer). `runHook` (and `runPeerHook`, from any screen) reveals the button as a form row (`.top`, `.below` or
  `.either`, never `.outsideForm`, which `runHook` refuses, so the check for a row under the top bar applies), waits for
  it to be enabled, reads the count, taps once, and waits for a report of a later run: none within 10 s is "the tap did
  not start it", a report of `failed` fails with the app's own words, and `started` that never ends fails as a hook that
  had not finished, after `finishWithin`: 20 s, and 30 s for a launch's first peer hook that edits, which also enrols
  the other device and syncs it twice (`SyncConflictTests`, `QuarantineTests` and the tour's parts 2 and 9;
  `peerJoin`, whose whole work is the enrolment and one sync, keeps 20). A run that succeeded must then be on a Done
  button too (the sheet's, or else Settings', as a failure
  reads them), the same words and report within 5 s, as the line read when the run ended or as it reads now (the
  household member's screen can stop looking just after), so that every hook run checks the read a failing step relies
  on, and a Done button whose value never reaches XCUITest fails there, by name, rather than as a later failure's "no
  hook has run". While a run is followed, it scrolls for the line only when the line is absent from the hierarchy after
  a run has begun (the button's count has risen), never for one that gave no snapshot or that no run has drawn yet. Each
  timeout is only a bound on a hang; the test proceeds the moment the app reports. Sync Now is followed the same way
  (`syncNow(expecting:)`): in a `--uitest` launch its accessibility value is the number of syncs the app has finished
  (`AppModel.uiTestSyncsFinished`, counted after the sync's status line is stored), read before the one tap; the step
  goes on only once it has risen, and only then is the status line judged. Matching the line alone could match the
  previous sync's, still on screen right after the tap ("." after a "." sync), and go on before this sync had run, with
  the next tap landing while the app was busy (review of PR #33, M2). `debug.lockNow` (export and import) is not a
  hook: it locks this device at once, and the test waits for the lock screen itself. The report's parser has a
  test of its own, `HookReportTests`, which launches nothing and runs with the other UI tests: each field reads back
  against values written out by hand (runs of one to three digits, three hooks, every phase), anything but one report as
  the writer writes it is refused ("+4" and "04" included), and a report of another hook, or of this hook's run before
  or at the count read before the tap, is not the tap's. It kills a parser that ignores the run or the hook or reads a
  run's first digit only, and a writer that writes its last digit only (mutants run on Linux, in a scratch package). It
  also reads the Done buttons' value back (`DoneStatus`): split at the first line break only, an empty report kept, and
  a value with no break no status, so a reader that split at the last break or took a value with no break for a line
  fails. It stays XCTest, as the rest of the bundle: the flaky-test report of `app:test` names a retried test from
  xcodebuild's XCTest lines when the result bundle cannot be read, and no Swift Testing test has run in `Apps/` yet.
  `PublishCheckTests` is the other such test, for the same reasons: the check of a sync's report
  (`Apps/Shared/UITestPublishCheck.swift`, Debug only) is compiled into both UI-test bundles, which link `WatchwordKit`
  and `WatchwordSync` for it, and runs over real `AccountSyncReport` values with no app launched. Each reason fails
  alone over a report that otherwise passes, with its own words (the transport, account-wide and a vault's; standing
  revoked, unknown or not evaluated; the registry; a new password; a move; the own key unreadable or registering; a
  stream taken, unverified or exhausted, or a newer format; each shared-vault flag and failure; a carry; a take-out; the
  Personal vault missing or only downloaded); the Personal vault is excused by no list, nor is a sync with no Personal
  vault ID; a vault that only downloaded fails unless it is in the closed set; and the closed set taken from the
  session's list (`closedSharedVaults(among:)`, generic so that `VaultInfo`, which has no public initialiser, goes in as
  it is) is the shared-unavailable vaults that are neither disputed nor Personal. It kills a check with the Personal
  vault's test dropped, the closed set ignored or round 4's (no download-only check), standing `nil` accepted, the
  own-key wait, the registry, the carry or a shared vault's failure unchecked, a report with no Personal vault accepted,
  and a closed set that takes every listed vault, a disputed one or the Personal one (mutants run on Linux, each a copy
  of the file in its own test target of a scratch package over the same `Sources/`).
- Their logic is tested on Linux without a simulator: every account screen's state and decisions are a model in
  `WatchwordPresentation` (`02-architecture.md` §15), and `WatchwordPresentationTests` drives those models over real
  `VaultSession`s ("Screen models: vaults", "… devices", "… a password changed by someone else", "… held-aside
  changes", "… the trash", "… unlocking", "… the item editor's form", "… the editor's form opened again on an item
  that changed", "… the item editor", "… the item editor, going on after a refused save", "… what is shown of a
  field", "… sharing", "… member trust", "… hosts a merge would add", "… security report", "… import, export and
  restore", and the wording suites; with `WatchwordKitTests` "Vault session: held-aside versions and the lock
  signal"). The adversarial area "account screens" (`AdversarialAccountScreenTests`) attacks them: a pasted
  fingerprint code taken for a comparison, a look-alike host from an import file, a shared vault a member renamed
  "Personal", a device named to pass for this one; and "shared vaults through the session" has the member list after a
  relaunch with a substituted key (`06-adversarial-review.md` §Q). What only an XCUITest checks is that the views lay
  the models out and pass the taps on.
- Accessibility audit (`XCUIApplication.performAccessibilityAudit()`) runs on every screen.

### 5.1 The screenshot tour

`ScreenshotTourTests` (`Apps/UITests/Shared`, iOS simulator and macOS) goes through every flow the app has and attaches
a picture of each major screen, so the screens can be audited by eye and a pull request that changes the UI can carry
fresh ones. Its parts are end-to-end tests in their own right: `app:test`, and so `ci.yml`'s `app-tests` job, runs them
with the other UI tests, and a flow that breaks fails there.

- **Its parts.** The tour is one test per flow, `testTour01ItemsAndLock` to `testTour11TrashAndRestoredDevice` (XCTest
  runs them in the order of their names, which the two-digit numbers make numeric, so the tenth part runs after the
  ninth; `test:scripts` checks the names run from 1 to `parts` with no gap, each beginning the part its name says; the
  set's order comes from the number in each part's index, not from the order the parts ran in), each from a launch of
  its own with the setup its flow needs (an account, an item, a first sync, as the other UI tests make them), and each
  under the same 600 s allowance as every other test. It was one test through every flow in one launch, with an
  allowance of 1800 s, until it took 43 to 79 % of that on the iOS legs and the sharing test, the same flows in
  miniature, ran past 600 s: no margin was left (§5.2). The parts are the item flows with the lock; the conflict and the
  quarantine; vaults, sharing and the invitation; the full codes (the other person's looked up, and this account's own);
  joining the other person's vault; the security report; import; export, backup and restore; a password changed
  elsewhere and that device removed; the AutoFill extension's screen; and the Trash with a restored device's unlock. A
  part numbers its screens from one, and `Screens.begin(part:of:)`, where the part starts, says which part of how many
  (`ScreenshotTourTests.parts`) its index is.

- **What is on screen.** The app is launched with `--uitest`: in-memory ports, an account the test creates, and
  `UITestPeer` as the other device and the other person. `Screens.capture` refuses any other launch. The Secret Key and the generated
  password in the pictures belong to that throwaway account and differ on every run; no real vault, Keychain item
  or secret can appear. The Settings picture includes the Debug-only "UI test: another device" section, which no
  release build has, and the sharing screens' pictures their "(UI test)" buttons and, once any hook has run in the
  part's launch, the hooks' status line ("UI test: …", §5), which says what the last hook did. Each part launches on
  its own, so `invite-sharing-code`, captured in part 3 before its first hook, shows no line, and a later sharing
  screen shows the last hook of its own part (in part 3, what the other person just did).
- **The screens today**, in flow order: `onboarding`, `emergency-kit`, `item-list-empty`, `item-edit` (a new item,
  its password filled in by the generator), `item-edit-fields` (a one-time code and recovery codes added), `item-list`,
  `item-detail` (password hidden), `item-detail-revealed`, `item-detail-codes` (the live code, and a recovery code used),
  `trash-confirmation`, `locked`, `unlock-failed`, `settings`, `item-edit-reopened` (the item changed
  while it was edited, the password both changed listed), `item-list-conflict` (the badge after a concurrent
  rename), `conflict-resolution` and, of the account screens, `quarantine` (a held-aside version with its item, vault
  and device), `vault-list`, `vault-new`, `vault-detail` (not shared
  yet), `invite-start` (what a vault sharing code session asks of both), `invite-sharing-code` (the eight digits and
  their QR code), `invite-their-code` (typing the six digits on their screen), `invite-own-code` (this device's six
  and the role), `invite-sent`, `vault-members` (owner and member after the acceptance), `own-full-code` (the full
  vault sharing code and its QR code), `accept-number`, `accept-codes`, `accept-confirm` (their invitation arrived,
  asked before joining), `accept-invitation` (the fallback: pasting), `security-report` (a
  breached password reused by two items, after Check Now), `import`, `import-review` (a duplicate waiting for a
  choice), `import-merge` (the `www` host and the sign-in details a merge would add, none accepted, the password
  hidden), `import-done`, `export` (the standing plaintext warning), `export-report`, `restore-review` (the date the
  backup was made, first), `sync-password-changed`, `unlock-password-changed` (the old password refused and the way
  out), `devices`, `device-revoke` and `devices-after-revoke`; then `autofill-unlock`, `autofill-list` and
  `autofill-look-alike` (the Debug-only stand-in's buttons are behind the extension's screen, not in it); then `trash`
  and `unlock-secret-key` (a device with an empty Keychain asking for the Secret Key). Files are numbered in that order across the parts
  (`01-onboarding.png`). Not in the tour: a shared vault gone on in a later format (closed to changes, "update
  Watchword"), which needs a later version's membership record that no session API can make; its wording is tested in
  `WatchwordPresentationTests`.
- **Adding a screen** is one line where the tour reaches it: `Screens.capture("vault-list", in: app, showing: "…")`.
  Names are lower-case words joined by hyphens and unique across the tour; the number comes from the order of capture,
  part by part, so a screen added in the middle renumbers the later ones (`test:scripts` refuses a name captured in two
  places). A new flow is a new part (a `testTour<nn>…` test and `parts` raised), not more steps in one that is near a
  third of its allowance. Every milestone that adds a screen adds it to the tour (AutoFill's part of Settings is still to come).
- **No sleeping.** A capture follows a tap or keystroke (XCUITest waits for the app to be idle around those, which
  covers a sheet or a push animating in) or a wait for the element that proves the screen is complete (the editor's
  title field gone after Save, the error text after a wrong password). Where only the keyboard is moving, the tour
  taps something inert first.
- **The picture.** On macOS it is the app's window, not the screen, so nothing else on the machine is in it; on
  iOS it is the whole screen, so the keyboard and system dialogs are. Attachments are kept whether or not the test
  passes (`XCTAttachment.lifetime = .keepAlways`), and each part ends by attaching `screens-index`, the list of what
  it captured after a `part<TAB>n<TAB>count` line. That list is the run's, not the test process's:
  `Screens.begin(part:of:)` where the part starts empties it and `Screens.end()` in `tearDown` closes it, and a capture
  outside the two fails. Every iteration of a test runs in one process (`app:test`'s retry, `--repeat`), and a list kept
  for the process failed the retried tour on its first screen, "already captured" by the run before (run 48025582954).
  A capture of a rotated device (the iPad set) is redrawn before it is attached, because the screen's pixels arrive in
  portrait with the rotation as metadata a PNG does not keep. Two things a reader of the pictures
  should expect: iOS leaves the keyboard out of a capture while a
  password field has the focus, so `onboarding` and `locked` show an empty band where it is on a device; and where
  the list and the item share the window (macOS, an iPad in landscape) `item-list-conflict` and
  `conflict-resolution` are the same picture, because the conflicted item is already selected.
- **`mise run app:screenshots [ios|macos|all]`** runs the tour alone, exports the result bundle's attachments with
  the selected Xcode's `xcresulttool export attachments`, and writes `Screenshots/<set>/<NN-name>.png`, `index.md`,
  `index.html` (a contact sheet over the files beside it) and `Screenshots/watchword-screens-<set>.png` (every
  screen in one picture, each under its name, drawn by the task's own helper from `sips` thumbnails). The parts' lists
  are put in part order and their screens numbered again across the tour; a part listed twice (a retry, a repeat) lists
  the same screens each time, and two different lists for one part number (two tests that say they are the same part),
  parts that disagree on how many there are, or a name two parts use, are refused. It fails if the tour failed, if a
  part's index is absent (that part stopped part way), if a listed screen has no picture, if a picture is not a PNG or
  is one flat colour, or if the pictures are not in the appearance the set was asked for.
- **Only a complete set is a set.** A capture that fails in any of those ways writes nothing to
  `Screenshots/<set>/`, no contact sheet, and announces no screen names to the workflow. What there is goes to
  `Screenshots/<set>-incomplete/`: the pictures, an `index.md` and `index.html` that begin by saying the set is
  incomplete and why and that keep the tour's own numbering (a missing screen is a row that says so, not a gap
  closed up), what a part that did not finish captured before it stopped (under its part's own name, unnumbered,
  after the listed screens), and, when the tour stopped part way, XCUITest's own screenshots of the failure as
  `failure-<n>.png`.
  The job summary gets the same statement instead of an index.
- **Appearance and device.** The task tells the tour which appearance its set is in, and the tour launches the app
  with `--uitest-appearance=light` or `=dark` (Debug only, beside `--uitest`), which fixes the appearance whatever
  the machine's is: the default sets `ios` and `macos` are light on a Mac in Dark Mode, and `--appearance dark`
  gives `ios-dark` and `macos-dark` without a setting changed. Run through `app:test`, with no set asked for, the
  tour follows the system like every other UI test. `--device ipad` tours on an iPad simulator in landscape for
  `ios-ipad`. Neither the dark nor the iPad set runs by default.
- **In CI.** `screenshots.yml` (§7) captures both platforms for a pull request and comments with links;
  `mac-run.yml`'s `app:screenshots` gate does the same capture on a branch for a session without a Mac
  (`09-cloud-sessions.md` §5).

### 5.2 A margin under every allowance

**The rule.** Every UI test keeps a real margin under its execution-time allowance on the slowest CI leg: its
typical duration there is at most a third of the allowance. A test that cannot keep it is split into tests that each
prove one flow, with setup of their own, before anything else is tried; the allowance is never raised to make room,
and the work of a step (the queries it makes) counts as its cost: one check that usually succeeds before a wait, no
wait that fails by design.

Why a third: the iOS legs' durations for one test varied by two to three times between runs of the same commit
(host load, a simulator's stalls), so a test that typically used half its allowance ran past it on a bad day. PR
#32's `VaultSharingTests/testCreateRenameShareAndInviteWithAVaultSharingCode` took 294 to 412 s against 600 on
five runs and 643 s on the sixth (CI run 48104472769), every step succeeding: 211 to 233 queries, of which up to 155 s
went on focus checks that could not succeed (§5) and about a second each on waits that looked late. The tour took
772 to 1418 s against its 1800.

What keeps it:

- `allowance(_:)` (`Apps/UITests/Shared/UIQuery.swift`) sets a test's allowance; `app:test` sets the default and the
  ceiling to 600 s, so no test can run longer. Because xcodebuild clamps quietly and XCTest rounds an allowance up to a
  whole minute (at least one), a larger number or one that is not a whole number of minutes is refused where it is
  written (`allowance(_:)` fails the test), so the number a test's source names is the limit it runs under. Nothing else
  may set `executionTimeAllowance`, and every `allowance(…)` call passes an integer literal (`test:scripts` checks the
  sources).
- A test's durations are read from the result bundles and xcodebuild logs `app:test` keeps (`TestResults`, uploaded by
  the app-tests job). A test that drifts towards a third of its allowance is split or made to do less, on its own
  branch, as for a flaky test (CLAUDE.md, "Flaky tests are bugs"). A report that sets every run against its allowance
  and warns in the job was drafted and is held back for a later pull request (branch `claude/ui-test-duration-report`).
- The sharing test was split into `testCreateRenameAndShareAVault` and `testInviteWithAVaultSharingCode`, and the tour
  into its parts (§5.1), nine then and ten now; the third part, vaults and the invitation, measured 160 to 271 s on its
  first runs, so the full codes went to a part of their own. After that it took 160 to 215 s on the iOS simulator (runs 48203356492 and
  48203381479): typically under the line, its slowest run over it, so it is the part to split next if its typical run
  reaches 200 s. That a vault renamed before it was shared keeps its name once a member has
  joined, which only the one long test showed, is checked by the session's tests instead, on the member's device too
  (`SharedVaultScenarioTests.renamedBeforeSharing`).

## 6. Adversarial security tests (explicit requirements)

These are mandatory, live in `Tests/WatchwordAdversarialTests` (and later per-module `Adversarial*` suites), are tagged
`.adversarial`, run in CI on Linux as a step of their own and on macOS with the package's tests (§7), and must fail the
build. Each bullet is a test or test group that must exist before the corresponding milestone closes.

### 6.1 Envelope and crypto

**Implemented in milestone 0** (header-level):
- Change `kind` byte, unknown kind, wrong magic, version 0/2/0xFFFF → rejected before any payload
  is touched.
- Truncation at every offset in the header → rejected.
- A declared AAD length longer than the data → rejected.
- Every single-byte flip in the header is either rejected or changes a bound field.
- Downgrade: `iterations` below `KDFParameters.minimumIterations`, short salt, unknown algorithm,
  non-32-byte output → rejected, including at `Decodable` init so a tampered header cannot decode.
- Ceiling: `iterations` above `KDFParameters.maximumIterations` and absurd salt lengths → rejected
  (availability; review finding C3).

**Implemented in milestone 1** (`AdversarialCryptoTests`, suite "Adversarial: crypto core", and the
context-binding tests added to `AdversarialEnvelopeTests`):
- Flip every byte position of a sealed record (two bit masks each; sampled for a 200 KB record) →
  open throws for the right reason: header fields by an `EnvelopeError` before decryption, nonce,
  ciphertext and tag by `CryptoError.authenticationFailed`; nothing is returned. Truncation at every
  length likewise. A 1 MB envelope offered where a wrapped key is expected is refused by size first.
- Copy a record into another vault's slot → `EnvelopeError.contextMismatch` before decryption.
  Rewrite the embedded AAD to match the new slot → still fails, because the AEAD authenticates
  the whole header.
- Relabel a record as another record ID, a newer `recordVersion`, another schema version, another
  kind or another key ID → rejected before decryption.
- Replay of an *older* version presented as itself → cannot displace newer values: the merge keeps the latest
  revision of every group (milestone 3, suite "sync log": `withheldSegment`, `staleSnapshot`); presenting it as
  newer is rejected by the AAD.
- Nonce uniqueness over 1e5 encryptions under one key (1e6 when `WATCHWORD_LONG_TESTS=1`), and a
  generator that repeats is caught by the key's nonce ledger before the second encryption — including
  across two separate key wraps under the same Ksym, and across copies of the key value.
- HPKE grant to a substituted recipient key is unopenable by the real recipient; a grant signed by
  anyone but the expected sender, or with any field altered, is rejected; a validly signed grant
  found in another vault's or key's slot is refused before decryption (entitlement is per vault);
  a vault-key wrap moved to another slot likewise. A re-signed grant relabelled to another vault
  also fails HPKE (info binding), a narrower layer against a party that can sign but not decrypt. "Signed by a non-*admin*"
  needs the membership chain (milestone 4); "signed by an unexpected key" is tested now.
- Published keys: low-order X25519 points (libsodium's blocklist), small-order Ed25519 keys with
  either sign bit (for which the identity "universal signature" would verify everything), and
  substituted keys under the original self-signature are rejected; a re-signed substitute shows a
  different fingerprint.
- Signatures for one domain never verify for another, nor without the domain prefix.
- Keyset wrap opens only under its own AUK, account ID and version; wrong password or wrong Secret
  Key → `authenticationFailed`; tampered KDF parameters and salt-length mismatch are refused
  before deriving.
- Timing: checksums, fingerprints and `SecureBytes` comparisons go through `ConstantTime.equal`
  (no early exit); this is asserted by code review, not measured — a timing micro-benchmark on
  shared CI runners would be noise.
- Zeroisation: after `zeroise()`, every buffer of a keyset, vault key and Secret Key reads as
  all-zero across its whole allocation; `deinit` wipes before release (observed through a probe,
  since freed memory cannot be read); reading after zeroise, and zeroising during a same-thread
  read, trap (exit tests, which need Swift 6.2+; every supported toolchain has them).

**The primitives' conformance suite** (ADR 0012, D8.2) is one specification for CryptoKit, CommonCrypto and BoringSSL,
run on macOS and Linux alike, with no condition on either. `SecureMemoryTests`, "Primitives' conformance: SecureMemory":
`SecureBytes` (wiped, and a read by any way trapping after it; what is best effort, page locking, in "Secure bytes: best
effort"), "Constant-time comparison" (one bit anywhere), "PBKDF2-HMAC-SHA256 known answers", "Nonce ledger" (full, it
gives none), "Shared executor" (what `lock()` rests on) and "Locked value". `WatchwordCryptoTests`, "Primitive known
answers": SHA-1, SHA-256, SHA-512, HMAC, HKDF, AES-GCM and X25519 by vectors; Ed25519, P-256 and HPKE, which are
randomised, by vectors verified or opened and by properties, never by comparing what they make.

Known-answer tests (that suite's, `TwoSecretKeyDerivationTests`, `SecretKeyTests`, `CanonicalCBORTests`) use RFC 3174,
4231, 5869, 6234, 6979, 7748, 7914, 8032 and 8949 vectors and the GCM specification, plus vectors from independent Python
implementations for PBKDF2's other lengths, HPKE with associated data, 2SKD, the Secret Key format, fingerprints and the
canonical AAD.

### 6.2 Unlock (milestone 2)
- Quick unlock refused after enrolment change, after N failures, after interval expiry, after app
  version change, after password/Secret Key change.
- A `FakeBiometricGate` that returns success without the Keychain releasing the LUK must not
  unlock (guards against the "boolean bypass").
- An enrolment changed and changed back leaves no key to release (`enrolmentPutBack`).
- Background → foreground after the grace period locks; secrets absent from memory.

**Implemented in milestone 2**, each test documenting its threat model:
- `AdversarialUnlockTests` ("Adversarial: unlock and quick unlock"): the gate alone never unlocks
  (Keychain fails, cancels or reports the item invalidated); bytes other than the enrolled LUK fail
  authentication and destroy the enrolment; three failures delete the LUK and stop prompting; each
  F5.4 reason (interval, update, re-enrolment, biometrics off, clock wound back) refuses before any
  prompt and deletes the key; an OS-invalidated item forgets quick unlock; a pre-password-change
  enrolment replayed with its counter edited still fails; wrong password and wrong Secret Key are
  indistinguishable; a setup code for another account is refused; idle, sleep, foreground and
  zero-grace backgrounding lock and zeroise every key; a `lock()` landing inside an unlock or a save
  wins; account deletion re-checks the password. An event during an unlock (Z280), each for the password, the
  password with the kit's key and quick unlock, the derivation held off the actor or the prompt up: sleep, leaving the
  app, and returning after the grace period lock it and it says so; becoming active again, the idle timeout, a short
  absence and sleep where that does not lock leave it alone. Also an event after the keys were installed, during the
  kit form's first read, while an account is made or a device enrolled, before the unlock began, and an app left during
  the unlock and brought back late; after the extension's keys were installed; before the prompt is up, which then never
  comes up and counts nothing, unless the attempt was being counted; two unlocks at once, with and without a lock between;
  and keys that come too late to be installed are zeroised.
- `AdversarialVaultStoreTests` ("Adversarial: local vault store"), tampering through a raw SQLite
  connection: no title, host, field value or password anywhere in the database files; swapped
  envelopes, and rows relabelled with another version, key or record ID, become unreadable; an item
  envelope planted as a key wrap fails the kind check; a deleted key wrap is an error, never a new
  key; KDF iterations tampered below the floor or to `UInt32.max` are refused before deriving, in
  under five seconds; a substituted salt, keyset, keyset version or account ID fails closed; a
  correctly sealed record whose payload claims another identity is refused; malformed values are
  reported; a symlink at the database path is refused; over-broad scopes are refused at save.
- `AdversarialKeychainAttributeTests` ("Adversarial: Keychain item protection"): every item is
  device-only, non-synchronisable and in the shared access group; the LUK requires the current
  biometric set with no passcode or any-biometry fallback.
- These check the query `SystemKeychainStore` sends, because the data-protection Keychain refuses
  an unsigned process (`errSecMissingEntitlement`). What the core relies on of a Keychain is
  `KeychainStoreContract`. Its portable conformers meet it under `swift test` ("Keychain store contract": the emulated
  Keychain all of it, `InMemoryKeychainStore` with four obligations declared `unmet`), and there each obligation is
  shown to fail on a Keychain that breaks it. The real one runs it in `WatchwordKeychainContractTests`, hosted by
  `WatchwordKeychainHost`, a do-nothing macOS app whose only entitlement is its own `keychain-access-groups` entry, so a
  free Personal Team can provision it (it cannot provision the main app's App Group or AutoFill entitlements). Run it
  signed with `mise run app:test-keychain --team <ID>` (or `DEVELOPMENT_TEAM=<ID>`): it passes
  `-allowProvisioningUpdates` and the team on the command line, never in `Apps/project.yml`, and holds the output to the
  `keychain-host:` lines of `contract-runs.txt`. Every test of the bundle fails in a host signed without its
  entitlement. The three obligations about the Local Unlock Key are declared `manual`, `quick-unlock.md`'s, and the
  three about a locked device, a device without a passcode and a restore `keychain-and-device-binding.md`'s. CI's
  `app:test macos` runs the other bundle of that host, `WatchwordKeychainTests`, which needs no entitlement: the mapping
  of errors (`SystemKeychainStoreTests`).
- **The emulated device never does for the session what the session must do itself.** Apple does not say what becomes of
  an invalidated Local Unlock Key, so `EmulatedDevice` is told (`InvalidatedKey`: gone, or kept and refused), keeps it
  by default, and the tests that change an enrolment run over both (`expiryReasons`, `invalidatedByOS`,
  `passwordAfterAChangedEnrolment`, `foreignDomainState`, `extensionUnlock`, `ChangePasswordScreenTests.quickUnlock`).
  That the session destroyed a key is asserted of its own call (`FakeKeychain.hasDeleted`), never of a device that may
  have removed it.
- One enrolment from the comparison to the stored key (`AdversarialQuickUnlockEnrolmentTests.swift`, same suite):
  `enrolmentChangesWhileSettingUp` adds a finger, or takes biometrics away, at each step of setting quick unlock up
  (the question, the key's store, the second question, the state's store), for turning it on, a password unlock and a
  password change, over both answers to an invalidated key. At every later step, as where the app is killed there, and
  afterwards, the extension and then the app are asked to open for the new finger, and neither does.
  `enrolmentChangesWhileAChangeIsFollowed` does it while another device's password change is followed, and
  `lockWhileAskingAgain` with a lock at the second question. `enrolmentWithoutAName` holds both to an enrolment the
  system does not name, with a state an older build recorded empty; "Quick-unlock policy" has the tables
  (`namelessEnrolments`, and `namedByItsParts` for what each system passes on: a Mac with only a companion, macOS 14).
  `takenAwayWhileSettingUp` turns quick unlock off, or erases the account, while a password unlock sets it up again, in
  every order of the deletes and the stores: nothing is left. `keyGoneBeforeItsState` takes the key alone.
  `erasedWhileTurnedOn` erases the account while quick unlock is turned on, in every order of the deletes and the
  stores, and enrols the same account again afterwards; `enrolledAgainWhileTurnedOn` does so before turning on has
  ended, and `erasedOnceTurnedOn` begins the erasure before its end and lets it go on after: nothing is left, and
  quick unlock is off for the account enrolled again.
  A delete that the Keychain refuses is not among them: the fakes' never fails.
- "LocalAuthentication gate" (*Mac only*) runs `BiometricGateContract` over the real gate wherever `swift test` does, a
  runner with no biometrics included: two answers agree, and an enrolment that is there has a name.
  `DeviceKeyStoreContract` ("Device key store contract") holds `KeychainDeviceKeyStore` and the fake to one behaviour.
- Added by the milestone-2 review (`06-adversarial-review.md` §G): a quick-unlocked session cannot
  restart the password interval; cancels count towards the failure limit; activity after the idle
  timeout locks; a committed password change reports success even if the vault locks; a planted
  vault-key row does not block unlock; a planted trigger, view, table or index makes the store refuse
  to open; erasing leaves no ciphertext in the write-ahead log; SQLite refuses oversized values.
- What `SQLiteConnection` sets on every connection is asked of the connection itself, in "SQLite record store":
  `trusted_schema`, `cell_size_check` and `secure_delete` (`pragmas`), WAL (`writeAheadLog`), foreign keys, by an orphan
  row in a schema of the test's own, since no store's has one (`foreignKeys`), and `SQLITE_LIMIT_LENGTH` at its exact
  bound (`valueLimit`). `eraseEmptiesTheLog` holds the sync state store's `eraseAll` to its truncating checkpoint.
- Added by the audit of 2026-11-17 (§Z): an app killed while the biometric prompt is up has still
  used an attempt (`killedDuringThePrompt`, Z7: three prompts that never return, each from a new
  launch, then no prompt and the password; a prompt that ends in the key takes its attempt back).
  Suite "Vault session: a lock during the account's objects" gains three cases (Z4): a lock while a
  password unlock waits on the Keychain, while a quick unlock writes its state, and while a granted
  vault key is being stored. Each trapped before.
- The AutoFill extension's session (`02-architecture.md` §10; `AdversarialAutoFillSessionTests.swift`, in the same
  suite). Over the app's own ports, so that the role is what is tested: an unlock with every follow-up step due writes
  the attempt count and nothing else, byte for byte (`extensionWritesNothing`); each refusal deletes nothing while the
  app still destroys the key for it (`extensionRefusalDeletesNothing`, `extensionWrongKeyDeletesNothing`); a foreign
  domain state (`foreignDomainState`); three failures shared between the processes in either order
  (`countSharedBetweenProcesses`, `extensionKilledDuringThePrompt`); an enrolment made before the count or made or
  turned off during the prompt stands, in both roles (`enrolmentBeforeTheCount`, `enrolmentDuringThePrompt`); quick
  unlock turned off between the read of its state and either write of the count stays off, over the plain Keychain and
  the refusing one, and the next password unlock does not turn it on (`turnedOffBeforeTheCountIsWritten`); an extension
  that unlocks between a password change's intent, commit and pin leaves the anchor's bytes alone and the app finds its
  own step (`passwordChangeInterruptedByAnExtension`); a missing, damaged or unreadable anchor
  (`extensionNeedsTheAnchor`, `extensionOpensAnAccountWithoutARegistry`); a pending password change
  (`extensionFollowsNoPasswordChange`), and one learned while the prompt is up, in both roles
  (`passwordChangeDuringThePrompt`); a fork's header at the followed generation, refused by both
  (`extensionRefusesAForkOfTheSameGeneration`), and by quick unlock, with a rolled-back file
  (`quickUnlockRefusesAnotherHeader`); and a second vault, read as private until the app shares it and withheld at the
  next unlock, by either way (`extensionReadsWhatIsShared`). The Personal vault's binding is tested in both roles and
  both ways of unlocking in `personalVaultIsTheHeadersNotTheRows` and `grantedKeyIsNeverThePersonalKey`. Each refusing
  port is called directly for every member (`extensionKeychainStores`, `extensionKeychainReads`, `extensionDeviceKeys`;
  `ReadOnlyRecordStore` in "Record store opened for reading"). That suite (`ReadingStoreTests`) also shows, against real
  SQLite files, that opening creates no database and migrates none, takes no write lock, and works with the app's store
  open or closed.
- The extension's screen (`02-architecture.md` §9.3). `AutoFillRequestModelTests` holds what each request comes to and
  each sentence, among them a database from before an update and quick unlock set up again meanwhile. In the area
  "AutoFill request model" (`AdversarialAutoFillScreenTests.swift`) a scripted vault is stopped at every call a fill
  makes, before and after, while a cancel, the view going away, or a second request lands: never two answers, never a
  login after the request ended, the vault locked before the answer unless an unlock was under way
  (`SteppedAutoFillVault`). What a request that names several sites is offered is held by
  `AdversarialAutoFillNamesTests.swift` in the same area, through every list and every release: the page beside a
  broader domain, both orders, exclusions, shadowing, `http`, look-alikes, unreadable names, and random lists against
  what each name alone is offered (`randomNames`). Every look-alike signal beside the real site, before and after it
  (`noNameAnswersForAnImitation`), what the one exception takes (`answeredNames`, `sharedItemAnswersForNoOtherSite`),
  which name the warning is about, how many names are compared before a request is refused (`tooManyNames`), and,
  counted, that the saved sites are prepared once for a request (`preparedOnce`). That a page below a saved site is not
  its look-alike is held in "phishing resistance" (`pageBelowASavedSite`). In "unlock and quick unlock" the same model
  fills over real sessions composed as the extension's is. What the targets may be made of, and what their sources may
  name, are script tests (`test_dependency_tripwire.py`, `test_autofill_extension.py`), as is that a release's
  extension names the group and the Keychain group it is signed for (`test_distribute.py`).
- For a Mac: that an item stored again is never absent meanwhile and that a replacement never adds are obligations of
  the Keychain's contract (`isNeverAbsentWhileStoredAgain`, whose reader is a task of the same process, and
  `replacesOnlyWhatIsThere`), and run over the real Keychain only signed (`mise run app:test-keychain`), as does
  `SystemKeychainStoreContractTests.protectionRenewed`. "Adversarial: Keychain item
  protection" checks unsigned that only the Local Unlock Key is deleted first, that no other item has an access control
  an update could keep, and what each status of an update or an add leads to (`storingInPlace`, `replacedOrNotThere`).
- What only a Mac can show: whether macOS 14 names an enrolment for the biometrics-or-Watch policy, and whether the
  companions' hash stays the same while a paired Watch is out of reach (`docs/manual-tests/quick-unlock.md`).
- What only a signed device can show: that a reader in another process never finds an item absent while it is
  updated; that the domain state differs between the two processes; that the Keychain's own prompt meets the system's
  biometric lockout; whether an update whose query also matches an attribute of the item is atomic between processes,
  which would let the attempt count be written by compare-and-swap (`02-architecture.md` §10); that a Watch or companion
  approval works from the extension, and that after a new finger it may release the key there (§10, a limit of F5.3);
  and which protection class iOS gives the `-wal` and `-shm` files when the extension's connection makes them.

### 6.3 AutoFill matching (milestone 2/5)
- Service identifiers with user-info (`https://amazon.com@evil.example/`), ports, trailing dots,
  mixed case, IDN homographs (`xn--` forms) and raw Unicode, IPv6 hosts, `file:` and `data:`
  schemes → never match an unrelated item.
- Public-suffix boundaries once PSL is integrated (`co.uk` scope must not match everything).
- Shadowed items are never listed or auto-selected; the request handler refuses to return a credential for a
  service identifier the chosen item does not match (defence in depth against UI bugs).
- Passkey assertion for a relying party different from the stored `rpID` is refused.

Milestone 5 status: the last two obligations, and the rest of this list as seen from the request handler, are
`Tests/WatchwordAdversarialTests/AdversarialAutoFillRequestTests.swift` ("Adversarial: AutoFill request model"),
against `CredentialProviderModel` with `FakeCredentialVault`:

- *Every request type, one sweep.* A helper asks for everything an item holds through every request that
  releases a secret (password by choice, one-time code by choice, text for every field, passkey assertion by
  choice and by identity, with and without an allow-list; and the two QuickType requests with the page's
  identifier put where the identity's own belongs, which is what a confused adapter would send). For thirty
  hostile identifiers (look-alikes, user-info, percent-escapes, non-web schemes, public suffixes) nothing is
  released for any item; on each real site nothing of any *other* item is released, and the site's own item is,
  which keeps the sweep honest; stuffing a request with extra identifiers widens nothing.
- *QuickType, the request that names no page.* A randomised property test (the nightly widens it) builds vaults
  of items scoped across three sites, a country-code site and two tenants of a shared host, and checks every
  identity the model publishes or answers against the gate itself, page by page: on every host of the
  identity's site, parents and siblings included, the item must be released by choice and be the one account
  offered under that name; and nothing unpublished is answered when handed back. A second test replays the
  retail identity of S1 from a stale store after each change that should retire it (the AWS item arriving, an
  exclusion, a narrowed scope, an exclusion from AutoFill, archiving, a renamed user). Inputs to these requests
  are built only from published identities (`handedBack` in `AutoFillFixtures`).
- *No override.* A look-alike gets the warning in place of a list; repeating the request, raising the presence
  level or omitting the identifier releases nothing (F11.4, F11.7). With no host named, no secret of any kind
  inserts as text, for an item holding a field of every kind, and the host-checked text request without its
  identifiers is refused rather than answered as the hand-picked one.
- *Passkeys.* A relying party ID in any spelling but the canonical one is refused before the vault is read; a
  conditional registration cannot plant an item, and a loop of three hundred of them, each with a fresh user
  handle and any relying party the page could claim, adds one passkey to an item; no registration, silent or
  confirmed, changes an existing item's scopes; a passkey planted in another site's item is asserted for
  neither party.
- *Records no honest client wrote* (a malicious vault member, a crafted import): an over-broad stored scope
  matches nothing; malformed passkey, `otpauth` and recovery-code fields are refused field by field without a
  crash and without taking the item's other fields down; an item ID that two readable items share releases
  nothing on either item's site, through any request, and the twin still ranks.
- *Remote parties.* A randomised run of reports, silent saves and silent registrations, from any party, leaves
  every item, field, secret value and scope in place (the nightly widens it); a report flood adds one version;
  a save cannot widen a scope, pick a title or reach another site's item; hostile `passwordrules` end in a
  refusal or a bounded, conforming password.
- *Locked.* Every request type reports the lock and releases nothing; a lock that lands mid-request wins for a
  write, and for every kind of release when it lands after the items were read (each request type is run
  unlocked, where it must release, and again with the vault locking as its one read returns).
- *Plain `http` pages (F6.9).* An attacker on the network path serves `http://bank.example` (and its
  upper-case and `www.` spellings) for a site with a saved item scoped `bank.example`: the sweep releases
  nothing, by choice included; the credential, one-time code and text lists are `insecurePage`; no save, asked
  or unasked, is made; the same item over `https` is released (`plainHTTPPage`).
- *Excluded from AutoFill (F6.8).* An item excluded on another device is not released for the identities a
  stale store still holds, is not listed, and is not released when chosen.
- *The identity store* learns hosts, user names and opaque IDs only, and nothing of excluded, archived or
  trashed items.

### 6.4 Sync and sharing (milestones 3–4)
- Malicious server mode: substitutes a member's public key → fingerprint mismatch blocks the
  invitation; reorders/duplicates/drops segments → convergence still holds or sync fails closed;
  injects an unsigned or wrongly signed membership record → ignored; serves a stale snapshot →
  Lamport check rejects regression.
- Former member: after revocation, replaying their old wrapped key cannot decrypt new versions;
  their pushed segments are rejected by remaining members.
- An account the chain never listed: what it writes and names is never stored, though it holds the vault's key
  (`accountNeverListed`).
- Two admins remove each other concurrently → deterministic outcome, no vault lock-out.
- Vault sharing codes (ADR 0010, its security analysis), "sharing and membership": an adversary in the middle of two
  sessions it runs back to back, in either interleaving, gets codes that do not match and evidences nothing
  (`middle`); a directory that lies to one side (`directoryLiesToOneSide`); a bundle published after a device fixed
  its own (`bundleFetchedLater`); a reply replaced after the reveal, never read and never revealed for
  (`replyReplacedAfterTheReveal`); a reveal planted early (`earlyReveal`); a reply and a commitment with its reveal
  replayed from another session (`replay`); a sniper answering first (`sniping`); three wrong codes and input that
  is not a code (`wrongCodes`); ten minutes without progress (`timing`); the same account on both ends
  (`sameAccount`); a scan of another account or other keys (`wrongScans`); evidence and an invitation used for another
  account or session, forged or altered (`evidenceStaysInItsSession`); junk under a session's names
  (`junkOnTheBoard`). "Shared vaults through the session": a lock while a step waits on the board reveals and pins
  nothing (`lockMidSession`, which failed before the lock was checked ahead of the reveal); two steps at once
  (`oneStepAtATime`); an administrator's invitation accepted only once the owner is checked by the invitee
  (`noVouching`); a directory that changes the invitee's keys after the session (`directoryChangesAfterTheSession`);
  an invitation planted in a session's slot (`plantedInvitation`); a "keys changed" warning settled only to keys the
  chain lists (`keysChangedSettledOnlyToListedKeys`); a joiner's scan pinned only after the starter's reveal and the
  person's yes to the account named, and nothing pinned by an ending, a spoiled reveal or a lock
  (`scannedJoinWaitsForRevealAndYes`, V18; "Screen models: sharing" `scanNamesTheAccountFirst`); a shared vault whose
  ledger no longer restores (the owner's pin deleted) unavailable, never the member's own: no write, rename, share,
  acceptance, publication, snapshot or collection, nothing taken in, restored once the owner is checked
  (`unrestoredSharedVaultIsUnavailable`, V19; "Screen models: sharing" `unrestoredSharedVaultOnScreen`).
  A lock while a joiner waits on the board publishes no reply (`lockWhileJoining`, V9's other half); an end while a
  start or a join waits on the board is not undone (`endWhileStartingOrJoining`, V20), and a step of a replaced session
  reveals nothing (`replacedSessionRevealsNothing`, V20). A taken invitation slot leaves the invitation to hand over
  as text and a retry invites nobody again (`invitationSlotTaken`, V22; "Screen models: sharing"
  `undeliveredInvitationAsText`). A joiner never answers one number twice, across Start Over and a lock, so a fresh
  commit buys the middle no second try (`noSecondAnswerToOneNumber`, V23). No pin is replaced from a session while a
  shared vault here cannot be restored (`noPinReplacedWhileAVaultIsUnrestored`, V28). With no member-key comparison on the current head
  no other member's object verifies (`noComparisonNoVerification`, V29). A shared vault whose `.ledger` and `.owner`
  rows are deleted (A8, after a rotation) stays shared and closed: no write, rename, deletion, move in, share, record
  or publication, nothing sealed under any key, and set up again it seals under the chain's key
  (`deletedLedgerRowsKeepTheVaultShared`, V31, the security-audit branch's Z41 ported); the owner's own deleted state
  (`ownersDeletedSharingState`) and a member's second device (`newDeviceHoldsTheVaultClosed`) likewise; "crypto core"
  `grantedKeyWrapClass` (the wrap authenticates whether a key arrived by grant). Rows planted in the sharing state close
  no vault, the Personal one included (`plantedRowsCloseNothing`, V32). A ledger that does not verify is `notSetUp`
  and set up again from the account's marker with every item kept, and only the owner of an unavailable vault is
  refused a pin replacement (`damagedLedgerIsSetUpAgain`, `pinReplacementScopedToTheOwner`, V33; "Screen models:
  sharing" `damagedSharedVaultSetUpAgainOnScreen`). A load that read the pins before a new pin settles nothing
  (`staleLoadSettlesNothing`, V36). An invitation issued by a session that is then replaced is kept and delivered by a
  later session (`invitationOutlivesItsRun`, V35). "Screen models: sharing" `accountCheckOnEveryStep`: the starter's
  step at the joiner's scan confirmation shows the account check the scan names (V34). UI tests:
  `testJoinByScanningTheirScreen` (iOS) reaches the joiner's scan confirmation (V37). After the merge with
  the security-audit branch (V38): `ownersDeletedSharingState` finishes the owner's share from the listed chain (Z50,
  Z122) as well as by invitation; a device enrolled after a rival marker reached the account follows neither owner
  (`laterDeviceFollowsNeitherMarker`, V39, the review's M1); an owner's rotated vault with its marker rows deleted and
  the marker withheld stays shared and closed, and two key IDs mark a vault shared (`rotatedOwnersVaultWithoutMarker`,
  `moreThanOneKeyIDMarksAVaultShared`, V40); a chain that names no granted key held is not joined
  (`stalePrefixIsNotJoined`, V41); with no marker no pin is replaced on a session's word (`noMarkerNoPinReplacement`,
  V42); a kept invitation is delivered only in its role while the chain lists the invitee
  (`keptInvitationFollowsTheChain`, V43).
- A later format (ownership transfer, `02-architecture.md` §8.9): a record of a later format version, or of this one
  with an unknown operation, signed by the owner as of the record it follows, stops the chain there in every order
  and batching and after a smaller listing, and the device proposes, plans and writes nothing; the same bytes signed
  by an administrator or a writer, unsigned, for another vault or at the wrong epoch change nothing, at one
  signature check each at most (`laterFormatStopsTheChain`, `laterFormatImpostors`, in "sharing and membership").

**Implemented in milestone 3** (`AdversarialSyncTests`, suite "Adversarial: sync log", with the fake keyring):
the server's reorder/duplicate/drop/stale-snapshot cases, a byte flipped anywhere in a segment, objects moved to
another stream, sequence, vault or slot, a withheld or replayed segment (the stream waits at the gap), forgeries
rejected before staging, a former device's segments, a record swap or relabel inside a validly signed segment, a
segment carrying another device's versions, a record ID of another vault, implausible versions (U5), no plaintext
on the transport, a row rolled back or deleted in the local file (A8) restored by reconciling, a tampered staged
download, mutated payloads and containers, sequence numbers and vectors near the integer limit, and symbolic links
planted in a file transport's directory (at the file and higher up). Quarantined versions are kept, not dropped.
Record kinds a device does not know (ADR 0009, `AdversarialSyncUnknownKindTests.swift`, in the same suite): A1
flipping an entry's kind byte, and with it its criticality, in the malleable ciphertext fails authentication and
nothing is skipped or kept (`kindFlip`); an insider filing an item's envelope under an ignorable kind is refused, not
passed over (`itemUnderIgnorableLabel`); an insider flooding ignorable unknown entries hits the stash's caps, stalls
no stream, crowds out honest results only until the upgrade's replay brings them back, and causes one replay, not
one per sync, with one stash write for the pass (`flood`); an entry kept from a device since revoked does not stop
snapshots or the hand-on of its work (`revokedAuthorsStashDoesNotStopSnapshots`), nor does a trusted insider's
(`handOnDespiteStash`); A8 planting a stash row with an item deletion, or one over the caps, erases nothing and the
stash is rebuilt (`plantedStash`). With real keys ("sync with real keys"): a stash row planted in the local state — unsigned, garbage-signed, or another vault's genuine row — is never processed (`plantedStashRow`).
The end-to-end audit of 2026-11-17 (`06-adversarial-review.md` §Z, Z20 to Z29; `AdversarialSyncAuditTests.swift` in
"sync log" unless another suite is named). The state row (A8, "sync with real keys"): a planted erasure signs no
tombstone and erases nothing, and the replay puts the row back (`plantedErasure`); a planted merged vector mutes no
other device (`plantedMergedVector`); a row signed for another vault, or edited after signing, is no state
(`stateRowOfAnotherVault`); every field of the state is in what is signed (`SyncStateAuthenticationTests`). Snapshots
("shared vaults through the session"): a member's snapshot claiming every stream at 2^48 is refused and mutes no device
(`memberSnapshotCoverage`), its tombstone erases nothing (`memberSnapshotTombstone`), and the owner's snapshot's
tombstone is judged like a segment's (`ownerSnapshotTombstoneIsJudged`, `snapshotTombstonesAreJudged`); a vault with a
judge still crosses the gap collection left before it was shared, at a replay too
(`snapshotsBridgeWhatWasCollectedBeforeSharing`); in any vault a snapshot's coverage of the reader's own stream does
not move its numbering (`coverageOfOwnStream`), and a number no reader lists is never published at
(`exhaustedStream`). A device's own stream: an unsigned object named far ahead, or just ahead, in it moves nothing and
loses no edit (`junkFarAheadInOwnStream`, `junkJustAheadInOwnStream`); an own segment that cannot be read yet holds
publishing back and no collected number is reused (`unreadableOwnSegment`); a planted version in the device's own
name does not mark its unpublished edit as sent (`plantedOwnVersionDoesNotSuppressPublishing`). One key space: a record
ID another vault holds costs one entry, in a segment and in a snapshot (`collisionCostsOneEntry`,
`collisionInSnapshot`, `crossVaultRecordID`). The jump ceiling: a device joining from a snapshot is not cut off by a
jump every earlier device accepted (`lateJoinerAcrossAJump`), and a version met before the ones below it is merged
once they have been (`jumpThatIsOnlyAnOrderOfReading`). The quarantine: capped per vault and per writing device, each
entry kept once, at a replay too (`quarantineIsCapped`, `heldAsideSegmentsAreCapped`, and `keepsAnEntryOnce` and
`countsWhatItHolds`, state store contract); a device that kept a version aside writes no snapshot covering it
(`quarantineWithholdsSnapshot`). Version columns at their last value (A8; "account enrolment and device registry" and
"sync with real keys"): typed errors, never a trap (`headerRowAtTheLastVersion`, `directoryRowAtTheLastVersion`,
`fetchedDeletionOverTheLastVersion`, `metadataRowAtTheLastVersion`). Not an adversary's: a lock as a deletion commits
loses no tombstone, and one before it deletes nothing (`DeletionLockRaceTests`).
The review of those fixes (`06-adversarial-review.md` Z30 to Z39; `AdversarialSyncReviewTests.swift` in "sync log",
`AdversarialSharedVaultOwnStreamTests.swift` in "shared vaults through the session"). A device's own stream in a
shared vault: a member's segment far ahead in it, or at the last number, does not move its numbering
(`memberPlantAheadInOwnStream`), and another member's object there holds back nothing, deletions in other vaults
included (`memberPlantInOwnStream`). The hold: an unfetchable name far ahead does not mute a device whose
stream shows its own (`unfetchableNameFarAheadInOwnStream`), and a device whose state is behind its collected stream
does not publish over a collected number while a trusted snapshot covers more of it
(`olderStateUnderACoveringSnapshot`).
A lock before the retry of an out-of-reach version does not leave it out (`lockBeforeTheRetry`); a retried version whose
merge fails stops nothing (`retriedEntryThatDoesNotMerge`). The owner's snapshot's tombstone naming a member's device is
judged against that device's stream (`ownerSnapshotTombstoneNamingAMember`); a planted deletion in the device's own
name marks nothing as sent (`plantedOwnDeletionDoesNotSuppressPublishing`). The quarantine: a version it could not keep
withholds snapshots and is offered again when there is room (`droppedVersionIsRemembered`), sizes near the integer
limit read as full (`quarantineSizesNearTheLimit`), and a failing store stops the sync instead of refusing an object
(`storageFailureStopsTheSync`). The withheld snapshot is combined and worded (`SyncReportCombinationTests`,
`WordingTests.snapshotWithheldForReview`), and the two fields added to the state are signed, and only when set
(`SyncStateAuthenticationTests`).
The review of the second round (`06-adversarial-review.md` Z135 to Z143; `AdversarialSyncFollowUpTests.swift` in "sync
log", `AdversarialSharedVaultFollowUpTests.swift` in "shared vaults through the session"). Collection: a name planted far
ahead in a device's own stream is not kept in place of its head (`plantedNameIsNotTheNewestToKeep`), collection stops at
a segment missing from the listing (`collectionStopsAtAGap`), deletes lowest first and stops at a delete that fails
(`collectionOrderAndAFailedDelete`). The hold: a snapshot's claim about a stream that lists nothing holds nothing back
(`claimAboutAStreamWithNothingListed`), and a claim ends with its signer (`claimEndsWithItsSigner`). Shared vaults: a
deletion claiming the edits of a member who has never published erases nothing, from the owner's snapshot or a writer's
segment (`claimAboutAMemberWhoNeverPublished`); a member's segment in another member's stream is refused and
nothing of it kept (`memberPlantCountsNowhere`), and a taken place is worded
(`WordingTests.ownStreamHeldBack`). What this device published: a planted deletion for a record it does not hold yet
marks nothing as sent (`plantedDeletionBeforeTheRecordExists`). The jump ceiling: failed retries do not lift it
(`failedRetriesDoNotLiftTheCeiling`), and a version a snapshot carries ahead of the ones below it is merged by the retry
(`jumpInsideASnapshot`). The quarantine: a version its store refuses to keep is counted and remembered
(`refusedByTheStoreIsADrop`), a revoked device's dropped version holds no snapshot back
(`droppedVersionOfARevokedDevice`). Local state: a staged object past the listed bounds is dropped
(`stagedPastTheBounds`), and a store that fails while staging stops the sync (`stagingFailureStopsTheSync`).
The review of the third round (`06-adversarial-review.md` Z144 to Z149; `AdversarialSyncEngineReviewTests.swift` in "sync
log", `AdversarialSharedVaultEngineReviewTests.swift` in "shared vaults through the session",
`AdversarialVaultSyncEngineReviewTests.swift` in "sync with real keys"). Shared vaults: the items a revoked device
edited stay visible and converge on a device of its account enrolled after the revocation, on a member who joins after
it and on a device whose stream index was rebuilt (`revokedDeviceWorkStaysVisible`, Z144); a member's segment
at segment 1 of another's stream does not take the stream, and its owner is told (`memberPlantAtSegmentOne`,
`WordingTests.ownStreamHeldBack`, Z146). The hold for this device's own stream: a junk name where a snapshot's claim
points does not hold back a device that never published (`junkNameWhereAClaimPoints`), a restored state whose head is
missing from the listing does not publish over a collected number (`restoredStateWithItsHeadMissing`), a store emptied
of the vault publishes on (`emptiedStoreDoesNotHold`), and `claimEndsWithItsSigner` now holds a device whose head is
missing (Z145). The quarantine: a version refused for a crowded digest is not offered again at every sync, only once
something has left the quarantine (`crowdedDigestDoesNotReplayEverySync`, Z147), and the two state fields that carry
this and the collected floor are signed only when set (`SyncStateAuthenticationTests`). The deletion gate: a move's copy
known only by a planted tombstone still holds its original's deletion back (`plantedTombstoneForAMovesCopy`, Z148). A version kept after this device's own deletion holds nothing back; restored and edited it holds the others back where its vault is not published, and goes out behind its tombstone where it is (`keptVersionBehindOwnDeletion`, V44, V46).
Collection: a name planted below what a device collected does not stop it collecting
(`plantedNameBelowTheCollectedRun`, Z149).
The quarantine in `sync.sqlite` itself (`AdversarialSyncStateFileTests.swift` in "sync log"; A8 with the file, on Linux
and macOS alike). A stored size no entry can have makes its device's share full beside any others and never fails the
count (`plantedSizes`, `sizeThatIsNoInteger`, Z297), and sizes entries can have are summed exactly (`honestSizes`).
Through the engine, one such size fills the whole vault's quarantine: another device's versions are all left out,
counted and remembered, no sync replays the log for them, and they are kept once the person has discarded the entry
(`plantedSizeThroughTheEngine`). The
migration to schema version 3 carries every rowid (`rowidsAtTheEnds`, Z298) and a row it cannot read
(`unreadableRowIsCarried`), and a refused database keeps its earlier rows (`refusedMigrationTakesNothing`). A crowded
digest: rows planted under it keep an entry out and the caller is told (`plantedDigest`), and entries really crafted to
share one (`CrowdedDigestFixtures`), through the engine over the SQLite store, cost one version, counted, and no replay
at every sync (`craftedDigestThroughTheEngine`, Z141, Z147).
A shared vault's take-out over the SQLite store with a crowded digest
(`AdversarialSharedVaultCrowdedTakeOutTests.swift` in "shared vaults through the session", Z299): this device's
unpublished edit and a move's copy are held aside, the original's deletion waits until the person discards them, and a
store that cannot write them leaves them in the vault (`unpublishedWorkUnderACrowdedDigest`); so is an unpublished edit
whose version number this device published before (`reusedVersionNumberUnderACrowdedDigest`), and what the person's own
revoked laptop published, while another member's revoked device's version is refused and counted, once
(`revokedDeviceUnderACrowdedDigest`, two cases). Another member's late write goes out of the vault, is counted once
though its replay is refused too, holds nothing of this device's back, and returns from the log once its author may
write; it is held aside where no segment recorded here carried it, and not counted where the quarantine held it already
(`lateWriteUnderACrowdedDigest`, three cases). Two such versions refused at both replays of one sync count as two, in
the vault's report and the account's, and as none where the second replay found room for them or their author may write
again (`refusedAtTwoReplays`, three cases). A process that ends between two rows of a take-out has saved the name of
each row it removed, so both originals' deletions still wait after a relaunch (`interruptedTakeOutNamesWhatItRemoved`),
and names that cannot be saved leave every row in the vault (`unsavedNamesLeaveTheRows`). A take-out that runs while
the deletion gate lists the quarantine keeps the name it saved, and a name that nothing bears any more goes
(`takeOutWhileTheGateReads`). A take-out during which another call takes in the record that lets the member write again
stops there, reported: the unpublished edits stay, a queued deletion is not withdrawn, and the next sync finishes and
sends both (`takeOutOvertakenByANewHead`, before the first row is held aside and while it is, where the version is in
both places, the held-aside list says so, and it holds no deletion once it has gone out;
`withdrawalOvertakenByANewHead`); so does one during which a device is revoked that the judgements waited for
(`takeOutOvertakenByARevocation`, before the row is held aside and between the two checks; once that revocation stands,
a take-out that relies on it finishes), and one whose row the person edits meanwhile, where the second sync holds the
edit aside (`editBetweenJudgementAndRemoval`). A revocation no judgement rests on stops none
(`takeOutDuringAnUnrelatedRevocation`). A version held aside stops holding the deletions only where the vault's row is
it, nothing else is held aside under its number, and exactly it was published (`heldAsideIsReleasedOnlyOncePublished`,
five cases). A person's rotation whose take-out is overtaken is reported as `.resealing`, and the next sync finishes it
(`rotationOvertakenByANewHead`). A member's own late write that was published holds no deletion when it is taken out
(`ownPublishedLateWriteIsNotNamed`), and a row vouches only for the versions it holds, not for a deletion, a later edit
or another vault's record (`keptByTheRow`). Both stores keep what a take-out removes once, whatever its digest
(`holdsWhatATakeOutKeeps`), and the engine names what it counts as not kept (`heldAsideSegmentsAreCapped`).
The review of the fourth round (`06-adversarial-review.md` Z150 to Z156; `AdversarialSharedVaultEngineRound4Tests.swift`
in "shared vaults through the session", the end of `AdversarialSyncEngineReviewTests.swift` in "sync log", and the
stream index suite `SharedStreamIndexTests`). A current and a removed member each revoke a device ID of another
member's, one that has published and one that has not: neither stops being read, nor its own device syncing
(`memberRevokesAnotherMembersDevice`, Z150). An owner's stream whose first segment is withheld from a joiner is not
taken for one collected before sharing, and judging again when it arrives agrees with every other device
(`ownerStreamMissingItsFirstSegment`), while a stream a snapshot covers still is (`collectedOwnerStream`, Z151). A
revocation learnt after a version was held aside for that device admits it, and the vault settles
(`revocationLearntAfterTheHold`, Z153). A segment's acknowledgement does not hold back a device of a vault that keeps
its whole log (`acknowledgementInAWholeLog`, Z154). The deletion gate of Z148 opens once the copy is published
(`plantedTombstoneForAMovesCopy`, Z156). Since Z157 the Z150 test checks the rule that replaced its own: a revocation of
another member's device ID retires nothing because no registry but its own account's counts it. Z152's and Z155's tests
went with the read-only role: each needed an account on the chain that could not write.
The review of the fifth round (`06-adversarial-review.md` Z157 to Z161; `AdversarialSharedVaultStreamIdentityTests.swift`
and the end of `AdversarialSharedVaultEngineRound4Tests.swift` in "shared vaults through the session", the end of
`AdversarialSyncEngineReviewTests.swift` in "sync log", `DeviceIdentifierTests` in the crypto tests and the stream index
suite). Device IDs commit to their account: known answers from Python's `hashlib`, and a registry counts in a shared
vault only the devices whose IDs commit to it, another account's listing of one (under its own key or the device's)
counting for nothing (`knownAnswers`, `committedDevicesOnly`, Z157). A stream holds one account's segments in any order
of arrival (`oneAccountPerStream`). A member's segment in another member's stream verifies nowhere, before and after
a rotation, on the victim's device and others, and versions that saw the victim's edits count there
(`plantInAnotherMembersStream`, round 5's M1); a removed member's plant at a new device's segment 1 and revocation of
its ID retire it nowhere, and its work arrives once the object is gone (`removedMemberRevokesANewDevice`, M2); the
Z46, Z51, Z120, Z137 and Z146 tests (`segmentsInAnotherMembersStream`, `streamOwnerForSomeoneWhoJoinedAfterARotation`,
`anotherAccountsSegmentIsNeverRecorded`, `replayRequestedDuringAReplay`, `memberPlantCountsNowhere`,
`memberPlantAtSegmentOne`) check that another account's object squats like junk, says so, loses nothing and is
stepped over by nobody. A device restored to an older state in a vault that keeps its whole log publishes above what
its own account's other device merged, never at a number that device read, and a member's claim moves nothing
(`restoredStateAboveItsOwnAccountsWitness`, Z159). What an owner's collected stream carried of one record bounds no
claim about another (`collectedOwnerStream`, Z160). A registry that cannot be read takes nothing out and settles
nothing (`unreadableRegistrySettlesNothing`, Z161).
The review of the sixth round (`06-adversarial-review.md` Z162 to Z166; `AdversarialSharedVaultDeviceIdentityTests.swift`
in "shared vaults through the session", the end of `AdversarialAccountReviewTests.swift` in "account enrolment and
device registry", the end of `AdversarialSyncEngineReviewTests.swift` in "sync log", `DeviceIdentifierTests` and the
stream index suite). A device whose ID does not commit accepts no invitation, writes and moves nothing into a shared
vault, publishes nothing there and says so (`nonCommittingDeviceTakesNoPart`); a copy an earlier build published there
holds the original's deletion back, so the account's other device keeps the original (`moveByANonCommittingDevice`,
round 6's L-M1); a device of an account from before IDs committed does not share (`legacyDeviceDoesNotShare`); an
identity whose ID does not commit is neither approved nor enrolled as (`approvalRefusesNonCommittingIdentity`,
`enrolmentRefusesNonCommittingIdentity`, Z162). A device that published above a witnessed floor merges its own
segments below it once a lagging listing shows them (`ownSegmentsBelowTheFloorMergeWhenListed`, Z163). The member whose
object holds a device's next number is named, junk names nobody (`plantInAnotherMembersStream`,
`removedMemberRevokesANewDevice`, Z164). An ID two registries list counts in neither in either order
(`listedTwiceCountsNowhere`), and a stream forgotten leaves the index of a device that never recorded it
(`forgottenStream`, Z165). The review of the seventh round (Z167 to Z169): such a device restored onto other hardware
keeps the move's deletion parked, reported, until the copy is moved out from the new ID, which then goes out first
(`restoredNonCommittingMove`, Z167); the package's test hooks are refused outside their file and test support
(`test_unsafe_tripwire.py`, Z168); a device key that cannot be read for a moment refuses as a retry and publishes
nothing that sync (`unreadableDeviceKey`, `deviceKeyUnreadable`, Z169). The review of the eighth round (Z170 to
Z172): a second restore keeps the deletion parked (`twiceRestoredNonCommittingMove`, Z170); the original deleted again
while its move's deletion is parked does not go out, and the report names the copy (`deletionWhileParked`, Z170,
Z171); the notice names the copy, its vault and the way out (`copiesReachedNobody`, wording, Z171); the tripwire
refuses a hook split over lines, backticked, unapplied, the session's state and the initialiser, and a new line in a
defining file (`test_unsafe_tripwire.py`, Z172). The review of the ninth round (Z173 to Z178): a writing member's
clock claim, or a value relabelled, naming another account's non-committing ID holds none of its deletions back
(`clockClaimHoldsNothingBack`, Z173); a lock while the report is made names no copy, and a directory that cannot be read
then keeps the report (`lockWhileReporting`, `unreadableDirectoryWhileReporting`, "Vault session: the copies nobody
received, in the sync report", Z174, Z175); a lock clears the Devices screen's summary (`syncSummaryClearedOnLock`,
Z176); parked deletions that cannot be read fail a restore's registration rather than stranding
(`parkedDeletionsUnreadableAtRegistration`, Z177); a copy of an allowed line in its file is refused
(`test_unsafe_tripwire.py`, Z178). The review of the tenth round (Z179 to Z184): a writing member's version superseding,
or deletion claiming, the values of a copy under this account's unreceived ID is held aside and the copy and its parked
deletion stay (`supersedingClaimOverAnUnreceivedCopy`, `erasureClaimOverAnUnreceivedCopy`, Z179); a clock claim naming
this device's own non-committing ID holds none of its deletions back (`clockClaimNamingThisDevice`, Z180); a restore's
move of its old ID's deletions that fails once is made again at the next unlock, or at a sync, publishing nothing until
it is complete, and a move record the session did not sign moves nothing (`interruptedDeviceMigration`,
`incompleteMigrationPublishesNothing`, `plantedMigrationMovesNothing`, "account enrolment and device registry", Z181;
`keepsTheMigrationUnlessTold`, record store contract); a failed registration leaves no device key behind
(`parkedDeletionsUnreadableAtRegistration`, Z182); a lock after the sync but before its summary is stored leaves none
(`lockBeforeSummaryLeavesNone`, `lockSignalGeneration`, "Screen models: devices", Z183); the empty state the move saves
verifies (`migratedStateIsSigned`, Z184). The review of the eleventh round (Z185 to Z190): a restore's deletion in a
shared vault held closed is parked, the move completes and the device publishes in its other vaults, and the parked
deletion goes out once the vault opens (`restoreWithASharedVaultHeldClosed`, "shared vaults through the session", Z185;
`deviceMigrationIncomplete`, wording); an account write that does not name the migration keeps it, and a password
change across a completed move does not bring it back (`keepsTheMigrationUnlessTold`, record store
contract; `passwordChangeKeepsACompletedMove`, Z186); a database of an earlier version opens with its
rows (`upgradeFromEarlierVersions`, "SQLite record store", Z187); a summary made across a lock nobody has announced yet
is dropped (`unheardLockLeavesNoSummary`, `lockSignalMark`, Z188); a registration that fails before its commit leaves
no device key (`failedRegistrationLeavesNoKey`, Z189); the unlock's retry of the move carries a private vault's
deletion (`unlockRetryReadsMarkersFirst`, Z190). The review of the twelfth round (Z191 to Z196): a restore's
unpublished edit and deletion in a shared vault reach the vault's members, and stay on the restored device through a
replay (`restoredEditAndDeletionReachMembers`, "shared vaults through the session", Z191; `ItemReattributionTests`,
"Item reattribution"); a restore's unpublished move into a shared vault held closed keeps the original until the
copy is carried and published, naming it meanwhile, and the person can stop waiting for a vault that will not open
(`restoredMoveIntoAClosedVault`, `stopWaitingForRestoredWork`, Z192; `restoredWorkWaiting`, wording;
`everyFieldIsCovered`, `laterFieldsOnlyWhenSet`, "Sync state authentication"); a registration interrupted by an unlock
leaves no registered device without its key (`registrationDuringRegistration`, "account enrolment and device
registry", Z193); a deletion parked for want of a key is reported held back (`restoreWithASharedVaultHeldClosed`,
Z194). The review of the thirteenth round (Z197 to Z202): a restore's carry never rewrites another device's stamps and
keeps what another device saw of the old ID as that ID's (`neverRewritesAnotherDevice`, `linesRaiseTheBound`, "Item
reattribution", Z197), and its laws hold under random and every small history (`reattribution` in
`LongRunningItemMergeLawTests`: commutes with merges, idempotent, keeps supersession and coverage, never rewrites a
third device from a bound read too low, and with old hardware going on, the carry, its later version and any other
converge in every order and hold every value; every run also checks one scripted history that reaches each case its
counts assert, so they hold for every seed, as `randomHistories` does for conflicts, resolutions and deletions;
`LongRunningItemMergeExhaustiveTests`, each pair of a last-device version and another's); a restore from a backup older
than the device's last publish, with its state or with it edited, brings back nothing it replaced
(`restoreFromALaggingBackup`, Z198); the person stops the wait through the notice's action, and work left in a vault the
account was removed from is kept here and holds nothing back (`stopWaitingForRestoredWork`, `restoredWorkInAVaultLeft`,
"shared vaults through the session"; `restoredWorkAction`, wording, Z199); the hold survives a damaged state
(`restoredWorkSurvivesAnEditedState`, Z200); a registration from a stale account record does not register over the one
that finished, and a refused one happens at the next sync (`registrationFromAStaleAccount`, `registrationAtTheNextSync`,
"account enrolment and device registry"; `updatesTheAccountThatWasRead`, record store contract, Z201); and a version
kept after a device's own deletion in a vault deleted elsewhere holds nothing back (`keptAfterOwnDeletionInADeletedVault`, "Vault
session: vaults across devices", Z202). The review of the fourteenth round (Z203 to Z207): a pending deletion planted in
the state file for a move's copy does not open Z148's gate (`plantedPendingDeletionForAMovesCopy`, "sync with real
keys", Z203); the carry renames the backup before anything pulled is merged into it, and the law tests draw the restored
ID at random (`reattribution`), the exhaustive exploration below and above every device, which "two devices, every
history from a fresh item" must meet as a field order's tie (Z204); Stop Waiting is one action per vault that will not
open here, refused for one that opens (`restoredWorkAction`, wording; `publishingHeldForTheCarryIsNamed`,
`stopWaitingForRestoredWork`, Z205); an ID planted in an unverified state as a restore's earlier ID is not another
account's device (`plantedChainIDOfAnotherAccount`, Z206); and a vault whose publishing waits for the carry is named
until the carry is done (`publishingHeldForTheCarryIsNamed`, "shared vaults through the session";
`publishingHeldForCarry`, wording, Z207). The review of the fifteenth round (Z208 to Z215), all in "shared vaults
through the session": a member's claim, in a downloaded and not yet judged version, to have seen the earlier ID's work
does not stop the carry, which counts only that ID's own stream (`inflatedClaimInAStagedSegment`, with a control, Z208);
a carry that does not finish keeps the replay pass from merging into its vault (`replayWaitsForTheCarry`, Z209); the
session carries before it merges, for three device IDs whose order makes the two orders differ, every device ending with
`R(a) ⊔ b` computed by `ItemMerge` (`carryBeforeTheMergeKeepsTheFieldOrder`, which fails with the session's order
reverted, Z210); a sibling device named in an edited state as an earlier ID keeps its published work, with its stream
withheld too (`plantedChainIDOfASiblingDevice`, Z211); a lock at each read of a carried record stops the sync without a
trap and loses nothing (`lockDuringTheCarry`, Z212); and each Stop Waiting action names its vault (`restoredWorkAction`,
wording, Z215).
The review of the sixteenth round (Z216 to Z221), in "shared vaults through the session": a sibling device enrolled
before a restore, named in an edited state of the restored device as an earlier ID, keeps its published work, with its
stream withheld too, since the chain comes from the move's signed chain row and never from a state that does not verify
(`plantedChainIDOfASiblingEnrolledBeforeARestore`, Z216; `restoredWorkSurvivesAnEditedState` keeps Z200's hold from
that row); and the lock test lands a lock inside each read or record of the vault's pending deletions and inside the
carry's commit of a row whose record also has a tombstone to rewrite (`lockDuringTheCarry`, which traps with either
re-read replaced by keys held across the suspension, Z217). Merged into the branch with conflict copies, "sync log":
in a vault with a judge a staged name with conflict copies, and every later segment of its author's stream, counts
for nothing as carried, as the merge refuses that name (`stagedCopiesCountForNothingWithAJudge`, Z221); so does a
position past a forked name the judged download refused, at once and one sync after an unjudged staging
(`refusedForkCountsNothingAfterIt`, `refusedForkCountsNothingOnTheNextSync`, V56). In "shared vaults through the
session": the stream index counts for the carry only as far as a merge reaches, so a restore's work that only a forked
name of its earlier ID carried reaches a member who saw the fork first (`forkedNameOfTheEarlierIDCountsForNothing`,
V56); a move made again after its vault's state was damaged keeps an earlier restore's work there
(`moveMadeAgainKeepsAnEarlierRestoresWork`, V57); and a placeholder of the earlier ID's first segment at the first
sync after a restore from a lagging backup, with the backup's state as it was and edited, renames nothing that ID
published (`placeholderAtTheFirstCarryRenamesNothing`, V58). In "sync log": a staged snapshot that covers a refused
forked name lets the reach pass it, as the merge does (`stagedSnapshotCoverPassesARefusedName`, V58); junk names with
copies ahead of a forked name do not get one copy of it merged in a judged vault
(`junkCopiesAheadOfAForkDoNotGetItMerged`, the review's PoC), and with the sync's bound of copies spent such a vault
leaves the name unfetched, counts nothing past it, and refuses it at the next sync with budget
(`spentBudgetLeavesAForkUnfetched`, V59). Each fails at the commit before its fix, or, where it names what that
commit lacks, with the fix reverted (`refusedForkCountsNothingAfterIt` and the V58 and V59 tests).
The review of the fifth merge into this branch (V60 to V65): in "shared vaults through the session", a sync while a
restore's move waits for sharing leaves the vault's state for the move, and Stop Waiting is refused then
(`downloadWhileTheMoveWaitsLeavesTheState`, V60), and a junk copy beside the earlier ID's first segment with the bound
of copies spent makes the carry wait rather than rename (`spentBoundAtTheFirstCarryRenamesNothing`, V62); in "sync
log", a judged vault does not merge a forked name whose other copy is listed and unread
(`unreadCopyOfAForkIsNotMerged`, V61), a junk copy beside a genuine name with the bound spent makes no stop
(`junkCopyBesideAGenuineNameMakesNoStop`, V62), and names with copies a stream waits on are examined in name order
(`junkAheadByNameSpendsTheBoundInOneOrder`, V64). Each fails at 121589c (the last unless the hash order happens to fall
right in both of its cases, about 16 runs in 289), and with its fix reverted.
The review of the seventeenth round (Z222 to Z228), in "shared vaults through the session": a restore's uncarried copy
holds deletions back after its vault's state is damaged however sharing came to be configured, before the unlock that
made the move, after it, while locked before a password or a quick unlock, and with the chain row lost after the move
(`restoredChainWhateverSharingWasConfigured`, five cases, the four late ones failing before the row was filled in from
verified states, Z222); a chain row signed for a sibling device, for the earlier ID itself, for another vault or by or
for another account, or unsigned, edited, under another row's magic, or not in its one form, names nothing
(`restoredChainRowRefusesEveryOtherBinding`, which fails with the row's device binding removed, Z223); a crash between a
started-over state and its chain row, with the other vault's carry then removing the earlier ID, leaves the chain naming
it (`restoredChainRowWrittenBeforeTheState`, which fails without the row written before the state, Z224); and a store
restored twice keeps its first restore's uncarried copy held, both where the middle ID's state does not verify in the
backup and where the second restore's first attempt at the move failed and its state was then damaged
(`restoredTwiceAfterADamagedState`, both failing before the move found the rows its chain row names, Z225, Z226;
V57's `moveMadeAgainKeepsAnEarlierRestoresWork` above is the same bug, and both tests now run over the one fix).
The review of the eighteenth round (Z229 to Z233), in "shared vaults through the session": a store restored twice
whose middle ID's state does not verify keeps its first restore's uncarried copy held when sharing is configured only
after the unlock, with a sync in between: the move waits, publishing nothing, and `configureSharing` makes it
(`restoredTwiceWithSharingConfiguredLate`, which fails at round 17's end: the move finished without the chain row and
the waiting sync deleted the original on the other device, Z229).
The review of the nineteenth round (Z234 to Z238): in "shared vaults through the session", Stop Waiting is refused while
the move waits and the first restore's copy stays held (`stopWaitingRefusedWhileTheMoveWaits`, Z234); an ordinary move
finishes without sharing, at its first attempt and when made again over a first attempt's states
(`ordinaryMoveFinishesWithoutSharing`, and `.afterTheUnlock` of `restoredChainWhateverSharingWasConfigured` checking the
record at the unlock, which fail with either of `moveAwaitsSharing`'s checks removed, Z235); a chain row the sharing
store fails to read fails the move, which the next sync makes (`unreadableChainRowFailsTheMove`, Z236); in "account
enrolment and device registry", a sync during the unlock's move does not make it again or publish, and a move from an
account read before it finished changes nothing (`moveIsMadeOnceAtATime`, Z237); and the notice's wording
(`deviceMigrationIncomplete` in `WordingTests`, Z238). All but Z235's fail at 54ce459.
The review of the twentieth round (Z239 to Z244): in "shared vaults through the session", an ordinary restore's move
finishes and its deletions go out while every chain row read fails, reading none
(`ordinaryMoveWithEveryChainRowUnreadable`), and so do a never-restored device's deletions
(`deletionsGoOutWithEveryChainRowUnreadable`), both failing at 1b228ab (Z239); where the row is the only record of a
restore's uncarried copy, a row that cannot be read holds the deletions back and is reported, and the Personal vault's
row is not read on the way (`unreadableChainRowHoldsWhereItIsTheOnlyRecord`, pinning the gate's fail-closed read, which
no test did, Z239, Z240); a move that keeps failing on a row it needs is reported at each sync and made once the row
reads (`lastingChainRowFailureIsReported`, Z240); `configureSharing` during a waiting move's read still makes it
(`configureSharingDuringAWaitingMoveMakesIt`, Z241); Stop Waiting is refused for a move recorded in the store after the
session read the account (`stopWaitingRereadsTheAccountBeforeItsSave`), and for a pending move before the vault's own
reasons (in `stopWaitingRefusedWhileTheMoveWaits`, Z244). In "account enrolment and device registry", a lock and unlock
during the unlock's move still has it made (`turnedAwayMoveIsMadeAfterwards`, Z241). The two Z241 tests fail with
their fix reverted; the Stop Waiting and gate tests pin behaviour that was already right, each failing with the check
it pins removed. The notices' wording is in `WordingTests` (`deviceMigrationIncomplete`, `restoredChainUnreadable`,
Z240, Z243). Merged into this branch, Z234's Stop Waiting tests and V60's `downloadWhileTheMoveWaitsLeavesTheState`
pin the same refusal (one implementation, PR #23's) and are all kept; only V60's pins the download's guard.
The review of the twenty-first round (Z245 to Z252), in "shared vaults through the session": a vault directory listing
that fails as a restore's chain is read holds the deletions back where the chain row is the only record of a copy
(`directoryListingFailingInTheChainHolds`, the review's PoC, failing only the chain's own listing; Z245), and so does an
item listing that fails as the gate reads this device's own rows (`itemListingFailingInTheGateHolds`, Z246); a move
turned away by one waiting for sharing is made again even when a caller holding another record asked last
(`turnedAwayMoveIsMadeFromTheStoresRecord`; that it is the store's record, not the holder's, is pinned since Z259), and
a move that fails keeps its failure when such a caller asked meanwhile (`turnedAwayMoveKeepsTheFailure`, Z247; it passes
with the failure dropped, since the rerun throws again, so the kept failure is pinned only since Z259); Stop Waiting
reads no chain row for a vault that is not shared or whose state verifies, and throws, writing nothing, on a row it
needs and cannot read (`stopWaitingReadsTheChainOnlyWhereItDecides`, failing with the read unguarded, eager or read as
empty; Z248). All five fail at 131dd94. A sync begun locked saves no vault state across the unlock that registers a
restored device, whether the move waits for sharing or is made there (`lockedSyncAcrossTheUnlocksRegistration`, Z249):
it passes at 131dd94 and fails with a download that saves its state (PR #22's shape) or with the per-vault branch
reading the keys late. `restoredChainUnreadable` in `WordingTests` checks the notice no longer says the device was
restored (Z250).
Merged into this branch, where the download saves what it learnt of conflict copies, Z249's scenario with one listed
name whose copy cannot be read is `lockedSyncWithAnUnreadCopyAcrossTheUnlocksRegistration` (the review of the sixth
merge's PoC, both halves; V66): at the merge (8a2cfb8) the download's save, signed for the new ID, replaced the damaged
state under the waiting move or the state the move had just saved, the copy was not recorded, the hold ended and the
other device lost the original. `syncStateWritesAreCheckedAtSigning` pins each clause of the check made as a sync's
state or stash is signed (begun locked, another device ID, a lock and unlock since); with that check disabled it fails,
and the first test fails only at its probe that nothing may be signed while the move waits. PR #23 ported that test
with the mechanism (Z253); merged, the two copies were identical and one is kept, in
`AdversarialSharedVaultLockedSyncTests.swift`. The review of the seventh merge found the bindings themselves unpinned
(V66): PR #23's `lockAndUnlockAcrossAPush` and `lockAndUnlockBeforeAStashSave` (Z257, below) pin them here too, and
`lockAndUnlockAcrossADownloadThatSavesCopies` pins this branch's own path, a download that saves what it examined of
copies in a sync begun unlocked and locked and unlocked as it lists the vault. With the engines' store unbound the three
fail (4, 1 and 2 issues), with `saveState` unchecked the same three (4, 1, 1), and with `signedStash` unchecked the
stash test (1). `deviceMigrationIncomplete` in `WordingTests` checks that the error no longer promises the next sync,
and says when the move is tried again (V69).
The review of the twenty-second round, and of PR #22's seventh merge (Z253 to Z261). In "shared vaults through the
session": a sync begun locked writes nothing as a restored store's earlier ID while the unlock registers it, whether the
registration is under way at the sync's own registration step or the keys arrive just before the decision
(`lockedSyncDecidesOnTheAccountAfterItsAwaits`, the review's PoC and a second landing; five issues each at 5b43bc5, two
each with `mayWrite`'s new clauses removed); a sync during a pending move takes nothing out
(`pendingMoveTakesNothingOut`, whose failing state reads stop the take-out on their own since Z258, so the gate is
pinned by `pendingMoveOnAChainRowTakesNothingOut`, Z263); no state is signed while the move waits (in
`lockedSyncAcrossTheUnlocksRegistration`); `syncStateWritesAreCheckedAtSigning` pins each clause of the signing check;
a release of parked deletions, and a chain row, are signed only for a sync still entitled to
(`releaseIsCheckedAtSigning`, Z256, failing with the release's check removed and with the chain row's). In "sync with
real keys", each layer of `SyncStateWrites` alone (Z257): `lockAndUnlockAcrossAPush` fails with
the engines' store unbound and with the state's check removed, and records the cost (the next sync's
`ownStreamConflict`, recovered by the one after); `lockAndUnlockBeforeAStashSave` fails with the stash's check removed.
One failed state read anywhere in a restored device's sync still carries its work before the vault merges
(`carryWaitsForAFailedStateRead`, twelve reads, Z254), a vault whose re-record failed merges nothing first
(`unrecordedVaultWaitsForTheCarry`), and a failed read at the take-out takes nothing out
(`takeOutWaitsForAFailedStateRead`, ten reads, Z258); each fails with its fix reverted. A move made again keeps an
unreadable chain row over a later lock (`turnedAwayMoveKeepsTheUnreadableRowOverALock`), keeps a failure when the
attempt made again waits for sharing (`turnedAwayMoveKeepsAFailureWhenTheNextWaits`, `z247-keep`), and is made from the
store's record, not the holder's (`turnedAwayMoveIsMadeFromTheStoreNotTheHolder`, `z247-reread`; Z259); a vault state
that cannot be read as the chain is read holds and is not reported as a chain row (`stateReadFailingInTheChainHolds`,
`z245-state` and `z245-rowonly`, Z260). Each fails with the part it pins undone.
The review of the twenty-third round (Z262 to Z266). In "shared vaults through the session": a take-out that fails on
its state read in a sync where a replay was owed is not settled away by that replay, and a removed member's late write
merged before the removal was known is taken out in the same sync (`takeOutThatFailedIsNotSettledAway`, the review's
PoC; fails at 4bf9f9d, the late write kept, Z262); a sync while a restore's move waits on an unreadable chain row takes
none of the earlier ID's rows out (`pendingMoveOnAChainRowTakesNothingOut`, the review's PoC; fails with the take-out's
`writing` gate removed, two issues, Z263); an unlocked sync held back by this device's own key reports why
(`ownDeviceKeyWait`: `.registering` in `lockedSyncDecidesOnTheAccountAfterItsAwaits`, `.unreadable` in
`unreadableDeviceKey`, which also checks that a key read that throws makes no device key, Z264, Z265). In
`WordingTests`, `ownDeviceKeyWait` and `ownDeviceKeyWording` check that neither state says "when you unlock" and that
each says it is tried again (Z264). Merged into the hygiene branch: `storeResetWithTheKeyUnreadable` (`WordingTests`)
checks that a sync stopped at a reset store with the key unreadable says the reset first and the key beside the
question, with no notice saying changes were downloaded, and that the upload's refusal is a retry (V70); and in
"shared vaults through the session" `takeOutThatFailedAtTheHeadItLastSawIsNotSettledAway` pins `takeOutsOwed` where
S65's `takenOutAgainst` still names the current head, which the relaunched PoC above does not (Z262's merge note).
The review of the twenty-fourth round (Z267 to Z272, with Z271, found merging round 24 into PR #22). In "shared vaults
through the session" (`AdversarialSharedVaultOwedTakeOutTests`): a sync whose two take-outs fail (the sharing pass's and
the replay loop's, scripted) publishes nothing, holds every deletion, names the vault, and a relaunch takes the late
write out (`replayLoopTakeOutThatFailsHoldsDeletions`; fails with `try?` in `prepareSharedReplay` or the hold removed,
Z267, Z268); an owed take-out found at the judged basis asks for the replay that rebuilds what it took out
(`owedTakeOutAtTheJudgedBasisReplays`, Z269); an owed vault's first pass publishes nothing, with a replay owed and
without, and it publishes again once a take-out finishes (`owedTakeOutPublishesNothingFirst`, Z270); a replay's take-out
that fails after a first pass that published holds deletions (`replayTakeOutFailsAfterAPassThatPublished`, Z270); a held
key with a registration under way reports `.registering` (`heldKeyWhileRegistering`, Z272). In "account enrolment and
device registry", `incompleteMigrationPublishesNothing` checks `movePendingWhileUnlocked` (Z271). In `WordingTests`,
`takeOutUnfinished` (Z268, Z270), `movePendingWhileUnlocked` and `ownDeviceKeyWording` (Z271).
Merged into the hygiene branch: `owedTakeOutPublishesNothingInItsReplay` ("shared vaults through the session") checks
that a vault still owed after its replay's take-out decided nothing (the registry unreadable for that moment) publishes
nothing in the replay, is named and holds the deletion, and publishes again once a take-out finishes (Z270's merge
note); `storeResetOverAMovePendingAndAnUnfinishedTakeOut` (`WordingTests`) pins the headline's precedence, a reset store
over a move pending over the key's wait, with `takeOutUnfinished` beside the reset (Z271's).
The review of the twenty-fifth round (Z273 to Z278). In "shared vaults through the session": a take-out that took a row
out and threw, the basis since come back to the judged head, is replayed after a relaunch and the item rebuilt
(`partialTakeOutReplaysAfterARelaunch`, the real take-out over `ListingFailingStore`; fails at 2476dc7, Z274); a vault
owed while its index is rebuilt publishes and settles (`owedWhileRebuildingIsNotWedged`; fails with the rebuilding
guard's clearing of the owed entry removed, Z275); the owed take-out tests assert `takeOutUnfinishedSentNothing` and the
notice's `changesWait` (Z273). In `WordingTests`, `takeOutUnfinished` and `takeOutUnfinishedAfterSending` (Z273), and
`deletionsHeldBackWording` (Z278). The replay's publishing while owed (Z276) has no test on PR #23, whose guard is
unreachable without a hook in `Sources/`; on this branch `owedTakeOutPublishesNothingInItsReplay` above pins it.
The review of the twenty-sixth round (Z279). `partialTakeOutReplaysAfterARelaunch` pins that the take-out nulls the
judged head before its first row goes, not that it saves it at once: there the sync's after-logs pass saves the vault,
nil head included, so a take-out that only nulled it passes too. The immediate save matters only where the process ends
between the take-out and the end of that sync, which no test reaches without simulating a kill (a sync cut short by
the transport does not stand for one: the ledger the sharing pass ingested is unsaved too, so the relaunch's basis is
not the old head anyway); it is argued by reading. So is the same save before the take-out withdraws pending deletions
(Z57's withdrawal): `deletionUnpublishedAtRemoval` ("shared vaults through the session") runs it, a withdrawal with no
row taken out, and passes with it, but pins only the withdrawal.
Review of this branch's eighth merge (V71): a rotation carried on after a take-out that did not finish leaves its
reseal for the next sync, the record and the revocation going out, and completes there with every record under the new
key, nothing missing meanwhile (`rotationAfterAnUnfinishedTakeOutResealsAtTheNextSync`, "shared vaults through the
session", routine and removal; fails before the fix, the item missing).
Pinned since that review (V72): a vault owed only from its replay on is named, holds the deletion and is said to have
sent changes (`vaultOwedOnlyFromItsReplayIsNamed`), an owed replay holding a new item is not said in the generic notice
(`owedReplayHoldsANewItemInItsOwnWords`), and the upload after a reset is refused while a registration is under way
(`reuploadRefusedWhileRegistering`, "sync with real keys").
Review of this branch's ninth merge (V75): a person's rotation carried out while an automatic sync is under way is
reported, not thrown as `syncInProgress`, and the next sync replays what its reseal took out and leaves every record
under the new key (`rotationWhileASyncIsUnderWayIsReported`, "shared vaults through the session"; fails without the
fix, the error thrown). The replay's `publishedIn` insert and Z279's save are pinned by nothing (by reading, V75).
`LongRunningVaultSimulationTests` restores one device from a backup taken a sixth of the way in, a quarter of the way
in, while the device it came from goes on under its old ID, and asserts that it happened once per run; its vaults are
the account's own, so it exercises the carry and the move, not the renaming, which the law tests cover.

**Implemented in milestone 3, the item's own metadata** (`AdversarialItemMergeTests`, suite "Adversarial: sync log,
item metadata"; the adversary is an insider device, or from milestone 4 a vault member, A4, who can seal any payload
that decodes): counts up to `UInt64.max` in stamps, clocks and line IDs (read as at most the record's version, so a
later edit still supersedes); removed note lines planted under the IDs of another device's next edit, made before it
merges the record; canonically equivalent spellings of one value; stamps whose vector omits their own revision; cyclic, dangling,
self-anchored and repeated note lines and a chain thousands deep; values filed under groups they do not belong to,
unknown groups and second spellings; repeated field IDs, devices and stamps, and stamps that claim to supersede each
other; records at the payload limit full of mutually incomparable values, of vectors naming hundreds of devices
(incomparable, or each covering the next), of values sharing one vector, of values beside as many discards, or of
copies of one note-line ID, the cost of merging, resolving, editing and deleting them counted (`MergeWork`: lines,
coverage checks and their walks, everything else read and written) against stated bounds and against a record twice
the size, never timed, on records an eighth of the payload limit's size (the nightly run adds the payload limit; each
record at the limit is merged once, for what it must keep), the copies' join held by a lower bound on what it charges,
the counts the same whatever order a set iterates in (`countsDoNotDependOnHashOrder`: vectors of equal weight, built
in every order into sets laid out differently; `coverageOrderIsCanonical`: the order they are tried in is weight, then
`CanonicalWriter` bytes, for every permutation), and the module's sources read to hold that a counter is made only at
an entry point, spelt `MergeWork()`, that a counted step charges only its caller's (`work: &work`, never a copy,
another name or a new one), and that every use of an entry point, call or reference, passes one on
(`countedWorkHasNoBypass`, with the bypasses it must refuse in `sourceCheckFlagsBypasses`; a helper that charges
nothing is not seen); a clock naming thousands of devices, deleted (the tombstone must still be accepted); the semilattice laws
and "no honest value dropped unless a value of its group claims to supersede it" on randomly corrupted records
(widened nightly); erasure summaries that overflow, lie or do not decode; and records that open to different items.
`mergeOverThePayloadLimit` checks that the engine quarantines a version it cannot merge and carries on with the
stream (Y37). A tombstone whose summary names a far higher row (Y28), passes since the engine gives
the merger the tombstone's stamp.

**Implemented in milestone 3, with real keys** (`AdversarialVaultSyncTests`, suite "Adversarial: sync with real
keys", `VaultSession` as the keyring): a byte flipped anywhere in a segment sealed with AES-GCM and signed with
Ed25519; a genuine envelope signed by a key of the attacker's own, refused locked (Keychain copy) and unlocked
(keyset); a genuine segment moved to another stream or number, refused at download while locked because the name
is signed; an insider's record swap inside a validly sealed and signed segment, refused by the record's own AEAD
context; a locked device with no trusted key in the Keychain, which refuses everything (`trustedKeyUnavailable`)
until the next unlock; pending deletions planted in the local sync state (A8) — unsigned, badly signed, signed by
another key, or another device's — none of which is published; the sync adapter used after `lock()`; and the
keyring refusing to sign as another device. The Keychain item protection suite checks the new `accountSigningKey`
item like the others and that every item has its own account name. With the device registry the same suite
adds: the account key alone, and a device key alone, refused (each object needs both signatures); a registered
device writing in another device's stream; a revoked device's segments and snapshots, refused locked and unlocked
while what it wrote before arrives through a trusted device's snapshot; a registration the store withholds; and
records and a vault's description that do not cross from one vault to another. Member key substitution,
membership records and revocation of members are the sharing suite's, below, until sharing
is wired into the session and sync.

`WatchwordSyncTests`, "Sync engine: revoked devices" (fake keyring): a revoked device's objects not read and not
waited for; staged objects dropped; garbage collection resuming (Y6); snapshot election skipping it; what one
device had merged handed on in a snapshot; a revoked device's own engine publishing nothing. "Sync engine:
several erasures of one record": a deletion published although another device's later-stamped erasure is known
(W13), a second deletion by the same device of a version its first had kept, published although its stamp is
the lower (W18), and an erasure already applied not trashing a restored item again. "Item merge audit regressions"
adds the join of a record's erasures itself (`ItemErasures`): commutative, associative and idempotent in one
canonical encoding, an undecodable summary a deletion that had seen nothing, a version erased when the deletions had
between them seen it all, and the same item kept whichever deletion a device learned of first.
`WatchwordKitTests`, "Multi-device vault simulation" (`LongRunningVaultSimulationTests`, nightly at 700 steps):
real sessions over the eventually consistent server, several vaults, moves and copies, vault deletions, a device
enrolling mid-run and a device revoked mid-run with or without a password change; every device left in the
account converges, a device enrolling afterwards sees the same, no value anyone typed is lost unless a person
discarded it, and nothing typed reaches the transport.

**Implemented in milestone 4, session integration** (`AdversarialSharedVaultTests`, suite "Adversarial: shared
vaults through the session", real `VaultSession`s of different accounts over one `InMemorySyncTransport`): a removed
member's late writes, merged by a device the store had not shown the removal, taken out again there and counted by no
device, a member invited afterwards included, while what the cut held counts everywhere (S28);
a grant of a stranger's key filed under the current key's ID, alone and ahead of the genuine
one; segments and membership records copied from one shared vault into another; a stream index altered in the sharing
state, and another account's saved ledger planted there (A8); a removal interrupted by `lock()`
while publishing its grants, resumed and completed by the next sync. From the integration's review
(`AdversarialSharedVaultAttributionTests.swift`): a late value relabelled as a remaining member's revision, and one
back-dated to its author's in-cut revision (S36); a late rename stored again by an unaware member (S37); a late
permanent deletion merged before the removal was known (S40); an invitation whose key ID is another vault's (S38); two
vaults listing one account with different keys (S39); a replay asked for by a late stream, cut short by a lock and
run after a relaunch (S41). From the fourth round (`AdversarialSharedVaultLateWriteTests.swift`): a late removal of a
note line, made through the session and from a modified client that names no writer (S32); a late discard of
retained values, back-dated to an in-cut revision, and a late history entry naming no writer (S43); and a removed
member's late title, whose knowledge an unaware member's rename on top of it carried (S44). From the fifth round
(`AdversarialSharedVaultLateKnowledgeTests.swift`): a late version claiming the owner's future edits, which an unaware
member's rename on top of it carried (S46), and a permanent deletion of a copy that held a late write (S45); and
(`AdversarialSharedVaultTakeOutHygieneTests.swift`) the hygiene report of an item a take-out rebuilt (S47). Each is merged by a
device the store had not shown the record, written on top of, and counts on no device once it is shown, the two
devices holding the same item. For the vault's name (F4.7, `AdversarialSharedVaultRenameTests.swift`; the findings are
`06-adversarial-review.md` §T's, whose rule about roles is withdrawn): every member's renames converging on every
device; an account the chain never listed naming nothing and writing nothing, though it holds the key
(`accountNeverListed`); a name labelled as the owner's revision held aside everywhere (`renameLabelledAsTheOwners`); a
removed member's late rename taken out again on the device that merged it, and the same late name stored again by an
unaware member's device as its own row; the vault's name published again late by its removed author, which a member who
joined after a rotation, and can read no other segment that carried it, keeps (S56, `ownNamePublishedAgainLate`), while
a late name another member's device stored again under the older key does not reach that member
(`lateNameStoredAgainVouchesForNothing`), and whose name a version can vouch for at all (`whoseNameIsVouchedFor`: no
stranger's, and nobody's whose removal is owed); an older name sealed again above the current one, and a description
dated above its row (S54); a device shown a removal before the stream it bounds
(`removalHeardBeforeTheNamesItBounds`); a late name
on a device that learns of the removal as it rotates, taken out before the re-seal (S59,
`lateRenameSealedAgainWhileRotating`); every member's device sealing the name again after a rotation, for a newcomer
(`memberResealsTheDescription`); a member's snapshot carrying a description row labelled as the owner's, refused (S61,
`forgedDescriptionInAMembersSnapshot`), and the same row in a later segment of the owner's device's stream, signed by a
member (`forgedDescriptionInALaterSegmentOfTheOwnersStream`);
a forged rename at the version ceiling, after which the next rename and a member's item still land
everywhere (S62, `forgedRenameAtTheCeiling`); a replay that saw the head move settling the head it began with
(S65, `replaySettlesTheHeadItBeganWith`), and the same race through `syncAll` with the head moving between the take-out
and the replay, where a removed member's late write merged earlier would otherwise stay (S67,
`headMovedBeforeTheReplayThroughSyncAll`); and a member's deletion of the description, which erases it nowhere
(`descriptionDeletedByAMember`, a property that held before the rule). Below them, `ItemMergeWriterTests` (`WatchwordSyncTests`) checks that each of those
parts names its writer and that a merge's attributed parts are exactly its inputs', and
`LongRunningLateWriteSimulationTests` checks, over random histories, that a device that held late versions aside as
they came and devices that merged them and rebuilt from what counts hold the same item, with nothing late in it and
no honest version held aside. Scenarios S3 and S4 through the session are
`SharedVaultScenarioTests` (`WatchwordKitTests`). A chain stopped at a later format (§8.9) through the session is
"Vault session: a shared vault in a later format" (`WatchwordKitTests`): the vault read-only and reported, nothing
published, planned or left, the owner's device stopped too, a member who may still write merged; and, in this suite
(`AdversarialSharedVaultLaterFormatTests.swift`), a later record the store shows before the record it follows, offered
again until it stops the chain, and later records signed by a member or by nobody, which leave the vault writable.
From the end-to-end audit (`AdversarialSharedVaultShownKeysTests.swift`, Z40): a key directory that changes its answer
between the safety number shown and the pin, for each kind of evidence and for each entry point (`verifyContact`,
`invite`, `acceptInvitation` with a chain the store's own bundle signed, and the two screens' full-code fallback, which
replaced the comparison toggle at the merge with ADR 0010: V15, V38);
nothing is pinned, wrapped or joined. A shared vault with no ledger on the device
(`AdversarialSharedVaultWithoutLedgerTests.swift`, Z41): a member's second device after a rotation (no write, rename,
second genesis or vault deletion, nothing of its own in the log, then the invitation accepted there and the next item
sealed under the chain's key); the owner's second device, told by the marker, joining its own chain with the key the
directory gave it; a member's device whose ledger, owner row or owner's pin was deleted; the store
withholding the marker while serving the granted key; a marker row deleted from the file and one planted; a sharing
state that cannot be read at unlock; and an invitation naming another owner refused on a second device. In "crypto
core", that the class of a vault key's wrap is authenticated (`grantedKeyWrapClass`). "Screen models: sharing" has the
vault's label and the accept screen setting it up. Sharing a vault that already holds work
(`AdversarialSharedVaultExistingVaultTests.swift`, Z42): one that two devices of the owner wrote to, where nothing is
held aside on the owner's device or an invitee's; and one whose log was compacted, which is refused. An addition and
the removal that undid it losing a fork together (Z43): through the session
(`AdversarialSharedVaultUndoneAdditionTests.swift`: the addition not replayed, no second grant, nothing sealed again
towards the key the outsider holds, the key reported and then rotated by the administrator's own next syncs, and what
the administrator wrote under the losing branch's key reaching the others, Z47), and in the ledger
(`AdversarialSharingUndoneAdditionTests.swift`, "sharing and membership": order and restart, a routine rotation ending
it, an addition that lost alone, a branch that added the member again); `LongRunningMembershipForkTests` compares
`exposedKeyHolders` across orders and batches with the rest. The deletion paths
(`AdversarialSharedVaultDeletionPathTests.swift`, Z44): a removed member's permanent deletion, purge and move out,
each refused with nothing queued, then allowed once they are a member again; and a move whose copy was written after a
removal, whose deletion waits until the person discards the held-aside copy. A vault the account left
(`AdversarialSharedVaultFormerMemberTests.swift`, Z45): still a member and still on the share until the rotation, then
listed for what it is, not given to AutoFill, unwritable, and removed from the device by the person without anything
published; and a vault with no ledger not given to AutoFill. A stream's owner
(`AdversarialSharedVaultStreamOwnerTests.swift`, Z46): a member's device enrolled under the owner's device ID writing
into the owner's stream over an unpublished edit, held aside on the owner's device and everyone's, the stream carrying
on. "Screen models: sharing" has the texts (`sharingStatementsAreTrue`) and the left vault on screen.
From the review of those fixes (Z48 to Z59; each failed first unless its row in `06-adversarial-review.md` says
otherwise): a second device that cannot name a vault's owner and is offered an invitation naming someone else, the
held key that stands in for a grant only in one's own vault, and markers that disagree
(`AdversarialSharedVaultOwnerUnknownTests.swift`, which also records Z49's owner's-other-device residual as a known
issue); a share cut short after the marker, a genesis record the store lost, rows planted in the sharing state, and
the owner's other device taking a vault up by sharing it (`AdversarialSharedVaultInterruptedShareTests.swift`); a
stream's owner on a device that joined after a rotation, and the replay when an earlier segment changes it
(`AdversarialSharedVaultStreamOwnerReviewTests.swift`), with "Shared vaults: the stream index"
(`SharedStreamIndexTests`, `WatchwordKitTests`) for the index itself: order of arrival, refiling, unopened segments
and their completion, and the saved form. A key a dead branch says was handed out, a demoted administrator's branch
that removes and re-adds, and what is kept (`AdversarialSharingUndoneAdditionTests.swift`, Z53). The deletion gate
(`AdversarialSharedVaultDeletionGateTests.swift`): an entry planted under this device's name that must not stop its
deletions (Z54), and a second replay in one sync that must not publish the deletion a move's held-aside copy is
waiting on (Z55). A log the account's other device compacted after the vault was shared, which holds nothing of the
owner's aside and stops the first invitation, and the marker published before the chain
(`AdversarialSharedVaultLateCompactionTests.swift`, Z56), with the ledger's "its owner's alone" in "sharing and
membership". A deletion unpublished at a removal, withdrawn and not published at a new invitation
(`AdversarialSharedVaultDeletionGateTests.swift`), and a left vault's removal from a device that holds unsynced work
of its own, refused until the number is acknowledged (`AdversarialSharedVaultFormerMemberTests.swift`), with the
confirmation's text in "Screen models: sharing" (Z57). Claims of rows Z40 to Z47 that had no test of their own (Z58,
which also lists those still without one): every remaining write path under `ledgerUnavailable`, a marker outliving
its device's revocation and a newly enrolled device before its first sync
(`AdversarialSharedVaultClosedWritePathTests.swift`); the whole-log check by the device's own sync state; the
deletion gate's first clause; a key no record introduced; and, in "sharing and membership", both sides of an
invitation refusing evidence for a bundle other than the one shown.
From the second review of those fixes (Z59, then Z120 to Z125; each failed first unless its row says otherwise): a
member's new device led into another owner's chain, which never seals the account's items under that chain's key
whether the store then hands it the directory whole, the real key alone, or the real key alone with the other chain
naming its ID; a vault whose owner the account's devices disagree about held closed on both, ledger or not, across a
restart; and a device whose directory listing names the vault, or that has not listed it yet, refusing a stranger's
invitation (`AdversarialSharedVaultImpostorChainTests.swift`, Z59). A replay asked for during a replaying pass, driven
through sessions with an insider and a withholding store, and a chain that lists only its owner judged on a member's
device (`AdversarialSharedVaultReplayTests.swift`, Z120, Z124). The deletion gate with the saved index, or the set
itself, gone (`AdversarialSharedVaultDeletionGateTests.swift`, Z121), with the rows' saved form in "Shared vaults: the
stream index". The owner's other device taking up the listed chain without a sync, on every platform
(`AdversarialSharedVaultInterruptedShareTests.swift`, Z122). What `unsharedWork` counts, in "Shared vaults through
VaultSession" (`SharedVaultUnsharedWorkTests.swift`, Z123). Z48's `markShared` refusing a second owner and a revoked
device's marker starting no dispute (`AdversarialSharedVaultOwnerUnknownTests.swift`, Z125). Not tested: a quarantine
read that fails at the deletion gate (Z121).

**Implemented in milestone 4, protocol core** (`AdversarialSharingTests`, suite "Adversarial: sharing and
membership", real Ed25519, HPKE and AES-GCM; each test names its adversary):

- *Forged membership*: every single-bit flip of a genuine record; unsigned records, records signed with the
  attacker's key under an administrator's name, by an account that was never a member; a genesis the verified owner
  did not sign; a signature made under another `SignatureDomain`; a copy with a spoilt signature listed ahead of the
  genuine record.
- *Stale administrators and former members*: signing after demotion or removal; going back to an epoch at which
  they were still an administrator with a hash ground down to win (refused on a device that has the real chain, on a
  fresh device in either order, and corrected on a device shown only the attacker's branch); adding themselves back
  with a new record, the owner's old signature, or the old record.
- *Key substitution*: the directory substituting the invitee's key (caught by the comparison; nothing is wrapped),
  substituting a pinned contact's key (refused and reported), returning another account's bundle or a low-order key,
  substituting the owner's key towards an invitee; an administrator putting a key of their own under the invitee's
  account in the chain; an invitation to a vault ID already held under another owner.
- *After revocation*: the old vault key against records sealed since, also relabelled with the new key ID; an old
  grant replayed under the new key's name; a fresh grant of a planted key from a former administrator, from an
  administrator demoted since, and from an administrator of another vault; a former member asking for the new key;
  writes by a former member reaching the store and counting for no remaining member; a write in another member's name.
- *Writes around a revocation* (the write cut, §8.7): a former member's write, aimed at a
  device the store has not yet shown the record (merged there, taken out again and held aside once the record
  arrives, never published by that device, read by nobody else); the same write sealed again by that device as a
  version of its own before it knew (refused everywhere for the work it carries); objects claiming places in the
  former member's own stream that the cut covers; a stream prepared in advance of which the removing device was
  shown only the end; part of a stream withheld from a member who joins later (delays, never widens); a cut on a
  record that ends no membership, a cut altered or over its bound; a removal
  displaced by a fork, whose cut still governs while it is owed; and a former administrator's cut on a dead branch
  built from a genuine leave request. An administrator whose role the owner ended stays a member through a branch of
  their own from before it, an altered record and another administrator's record (`endedRoleStaysEnded`).
- *Fork and rollback*: a store serving an older chain; a saved ledger truncated, spliced, altered byte by byte or
  planted; a store showing two halves of a household different branches; a former administrator's rewrite fed a
  page, or an object, at a time in any order; a record signed on a stale head and released after the chain was built
  on (displaces nothing) or before (the removal it displaces is owed, the member's writes stay refused, nothing is
  re-sealed towards their key, and another administrator carries it out again); a stale device of the owner's, one
  record and two; removals a former administrator signs on a dead branch (owed by nobody); a member invited back
  while the store hides everything since their removal.
- *Role escalation*: every way a member or an administrator can sign for more than their role, including roles
  changed on the side inside another operation's member list; an administrator using up the chain's epochs.
- *Leave requests*: replayed after the member was invited back, into another vault, relabelled, or signed by
  someone else; a genuine request behind thousands of junk objects in the leave directory and hundreds filed as the
  member's own.
- *Two administrators*: removing each other at once (nobody is removed, the owner can still act); the owner's
  removal of an administrator against that administrator's own record at the same epoch, in every order.
- *Names and proposals*: a predictable record's object created first with a signature nobody made (a role change
  and a deletion); a change that loses a fork proposed again by its author's device.
- *Pins against the chain*: a member removed and added back under the same account ID with other keys: reported,
  nothing wrapped to them by a rotation or a grant, a stale comparison refused, resolved by removal or by replacing
  the pin.
- *Local state*: pins planted in the contacts store; a rotation plan altered byte by byte, with the departing
  account replaced, or planted (another administrator's, a stranger's, re-signed).
- *Oversized and malformed*: seeded damage to every format (throws, or returns exactly what the bytes say);
  megabyte inputs to every parser; inflated counts; tens of thousands of candidates in one call; thousands of junk
  objects in the membership directory, some shaped like the next record (the next record is still adopted, and the
  flood is paid for once); a flood of unsigned records naming a reused key (one signature check each, no walk); a
  comb of signed branches reusing one key ID (work bounded by each record's own path); grant objects filed in a
  member's own grant directory.

Beside the adversarial suite, `LongRunningMembershipForkTests` holds the property the fork rule is built on: over
randomly generated histories with forks at many depths (stale owner and administrator devices), a ledger fed random
subsets in random order, with repeats, is at every step exactly what a fresh device makes of the same records, and
ends equal to the ledger fed everything at once (`orderAndBatchingDoNotMatter`; the nightly `test:long` widens it).
`SharingScenarioTests` covers what a removed member wrote reaching those who remain and a member
invited afterwards, and two concurrent removals ending with both members gone.

Known answers for the formats (records, hashes, a leave request, published bundles, the fingerprint code) come from
an independent Python implementation (`SharingKnownAnswerTests`). Still to come with integration: the same
adversaries against `VaultSession` and `SyncEngine` (a former member's *segments* refused in `SyncKeyring.verify`), and
anything that depends on the device registry.

**ADR 0011's band sync, phase 1 (prototype, not wired into `VaultSession`)** (`AdversarialBand*Tests.swift`, suite
"Adversarial: sync state (prototype)", over the fakes of `WatchwordTestSupport`, so these show that each check is made,
in order, against the right expectation; the cryptography is the log engine's and PR #25's). Each test names its
adversary: A1 (the store: bands moved, relabelled, replayed, withheld, rolled back, duplicated, tampered with, oversized
or unreadable; `AdversarialBandSyncTests`), a trusted device of the account that signs junk under its own name (records
a band should not carry, P6; versions far above anything held, U5), and a revoked device's bands written or served after
the revocation (P7). By file: `AdversarialBandAdmissionTests` (a version that does not open is kept aside for its bytes
only where the merger says the bytes are at fault, K4-1; a merger's or keyring's failure of its own is never taken for
the bytes'; the share of versions not yet opened), `AdversarialBandFitTests` (an own band's size and fit at the shipped
constants, R7-1, R7-4), `AdversarialBandOwnCopyTests` (when a publish may judge an own band too large from the store
alone, R9-1), `AdversarialBandStashTests` (what a device that passes a kind over keeps, writes on and joins, R5-1 to
R5-6, and every exit from a slot), `AdversarialBandUnopenedTests` (a version this device has not opened is never written
under its signature, R10-1; a slot keeps an entry until it joins, for any carrier, R20-1; a former device ID's band,
R20-3; registry reads that wait or fail part-way, R20-2, R20-4; and a band refused for a version this build cannot open
is read again once the merger's admission moves, the item merger's derived from the codec, merge gate M1).
`AdversarialBandLaterFormatTests` ("bands of a later format"): A1 relabels a band as a later format's, or a genuine one is
there: only the signed one is held, and never written over. `AdversarialBandKindTests` ("record kinds in bands"): a record
of one kind never reaches another's merger, a band of one set is refused under the other's name, a member's name at the
ceiling makes nothing else implausible, and a member's deletion of the vault's name takes it from nobody.
`AdversarialVaultSyncTests` in "sync with real keys" checks the production sealer's side: only the row's own failures
are `doesNotOpen` (K4-1, R10-2, R11-4), the band merger's admission epoch is `ItemCodec.admission`'s, with the envelope
cap `openItem` enforces (M1), and admitting a version stores nothing and leaves the session's write clock where it was
(`admissionLeavesTheWriteClock`, merge gate r3: S62's failure in the band merger). "sync state (prototype)" also shows
the refusal epoch holds every value a refusal is checked against (`refusalEpochHoldsEveryInput`, merge gate r3).
`AdversarialVaultBandKeyringTests`, in "sync with real keys", runs the band engine over the production keyring
(`VaultBandKeyring`, built in PR #25) with real keys and stores: its refusals, stops and registry reads (review K1 to
K10; a registry the store cannot read is a `StorageFailure` or a stop, never an empty answer, K10-1; a vault the
account's directory does not list stops the sync before listing, or defers the band part-way, and its own band is
neither refused, remembered nor written over, `unlistedVaultStopsAndNeverRefusesTheOwnBand`, merge gate r1 on PR #25,
finding 2); the band adapter's merger answering the codec's admission epoch (M1), and the stored refusal epoch laid out as the
engine builds it, the keyring's part after its length (merge gate r1 on PR #25, finding 3; that the length keeps two
splits of the same bytes apart is "Band sync engine: the refusal epoch's layout") and holding the keyring's own
refusal inputs (`bandAdapterAdmissionEpochIsTheCodecs`, merge gate r3's item 12; the inputs themselves in "Vault
session: the band keyring", `keyringRefusalInputsMoveTheEpoch` and `keyringRefusalInputsAreTheValuesEnforced`);
and a version the band engine admits out of reach leaving the write clock (`bandAdmissionLeavesTheWriteClock`, r3's
item 11). The round-by-round record is `06-adversarial-review.md` §AA, and what is accepted for phase 2 is in
ADR 0011's guide ("Phase 1 status"); the package-level suites are in §3 (F7.x band sync).

### 6.5 Interchange (milestone 7)
- Zip-slip entry names, nested zip bombs beyond the ratio cap, 1PUX with 10^6 items, CSV cells
  starting with `=`, `+`, `-`, `@`, a tab or a carriage return (imported and exported byte for byte,
  never neutralised: owner decision, 2026-11-16), rows with embedded
  newlines/quotes, invalid UTF-8, BOMs, and a 2 GB declared size → bounded time and memory, no
  crash, clear error.
- CXF payloads with unknown types, duplicate IDs, and oversized blobs.

Done in milestone 7, as "Adversarial: import parsers" (`AdversarialInterchangeTests`, adversary A7), with
every case above and the attacks a parser author would add to them (and, from review §Z, a file whose small rows
store as large items failing on the import-wide stored-size budget, Z81, which the fuzz harness's `check` asserts
too; dates beyond the clock and an archive's AutoFill state, Z85, are in "Adversarial: interchange through the
session"):

- ZIP: twenty-four escaping member names (four of them hiding a separator before a combining mark, which a
  check by characters does not see), in an archive whose wanted member is a good one; undecodable and empty
  names; a bomb that is honest about its size (refused on the declaration), one that lies (stopped at the
  lie) and the bare stream (stopped at the ratio); declared sizes of 2 GB and 4 GB; a nested archive that is
  never opened and a nested bomb; overlapping members; more members than the limit; encryption, ZIP64,
  multi-disk and nine unknown compression methods, each refused by name; archives that can be read two ways
  (repeated names, local headers that disagree, a wrong CRC-32, a directory that is not where the end record
  says, trailing bytes); and every prefix and every single-byte change of a valid archive, each ending in a
  typed error or the true contents.
- DEFLATE: hand-assembled streams for each defect (reserved block type, stored-length mismatch, a distance
  before the start of output, reserved symbols, too many codes, missing, incomplete and over-subscribed code
  sets, a repeat with nothing to repeat, a run past the declared lengths, a block that cannot end), every
  prefix of valid streams, and seeded random damage.
- `www` hosts (owner decision, 2026-11-16): `www.example.com` gains `example.com` beside it, with the same
  subdomain setting, and the report says so; `www.co.uk`, `www.github.io`, `www.1.2.3.4`, `wwwexample.com`
  and `www.www.example.com` gain nothing, so exporting and importing again, in each format, adds no host that no scope
  covered (`importingAnExportAddsNoHost`, with a `www` URL past the number an import considers,
  `importingAnyExportAddsNoHost`, which the nightly widens, and the seeds of the `password-csv`, `1pux` and `cxf` fuzz
  targets), and an item for a `www` host alone gains its apex once (`apexOfAWWWOnlyItem`); a website is written as one,
  or kept as one by a merge, only where a scope covers its host (`websiteOfAnUncoveredWWWHost`,
  `websiteOfAScopeThatExcludesIt`), and a scope that excludes its own host is in no export
  (`scopeThatExcludesItsHost`, `scopeThatCoversItsHost`); an apex the entry lists itself
  is not an addition; opting out (`matchApexOfWWWHosts: false`) keeps exactly the recorded host; a merge into an
  item scoped `www.example.com` offers `example.com` as a choice and never adds it unasked (`ImportMappingTests`);
  every apex a random URL yields passes the scope policy (`importedScopesPassPolicy`, and the `host` fuzz target).
- CSV: formula payloads (and values with an apostrophe already in front) imported, exported and imported
  again byte for byte (`formulaInjection`, `formulaCellsAreExact`); record structure hidden inside quoted cells;
  invalid UTF-8 and UTF-16; a byte-order mark before the header; an unterminated quote, an over-long row, too
  many columns and 50,001 rows, each stopped at its limit; a file over 100 MB refused in every format before
  it is parsed.
- 1PUX and CXF: 10^6 items; 200,000 levels of nesting wherever it can sit; oversized items skipped while
  their neighbours import; a flood of warnings capped; repeated keys refused; hostile URLs that never become
  scopes, and the property that every imported scope passes `ScopePolicy`; an entry that names an existing
  item's identifier, another vault, a version or a trash date, none of which reach the draft; unknown
  credential types, repeated identifiers, an oversized key and a bomb in a passkey's large blob; a collection
  tree built to multiply its own size; and one-time passwords that could not work, which never become working
  fields.
- Every parser over seeded random and mutated files: a value or an `InterchangeError`, nothing else.
- Amplification, added after the module's first security review: a CSV file inside every per-entry limit
  stopped at one million fields under the standard limits, and one a thousand columns wide stopped at its
  header; a URL repeated 999 times in each entry parsed once, distinct URLs capped per entry and per file with
  the rest kept as fields and reported; 100,000 empty dynamic DEFLATE blocks (valid to zlib) refused bare
  and as an archive member of any declared size, as is a stream of one literal per block; entries that are
  small as written and megabytes as stored (control characters, quotes, slashes, a quarter of a million
  blank lines, 990 fields, 900 earlier passwords) skipped and listed, with every draft that *is* returned
  stamped by `ItemMerge.stamped` and encoded by `ItemCodec` within its limit; and, as a seeded property,
  the stored-size estimate never below what the vault encodes.
- Duplicates: a hostile entry sharing one host and user name with an existing item, merged, leaves the set of
  hosts on which `AutoFillGate.decide` fills that item unchanged and adds no sign-in field; the match names
  the host the file tried to add, and only a host accepted by name is added. Merging notes built to make a
  string search quadratic completes in one pass.
- Duplicates, through an export (added after the second review): the same entry with URLs an import keeps
  as text (a sign-in page, another port, a look-alike subdomain, a URL the policy refuses, a link in a
  section), merged with nothing accepted, leaves the existing item equal to what it was; merged with every
  URL accepted and no host, it leaves the sign-in URLs of the 1PUX, CXF and CSV exports (read off the files'
  own structure) and the hosts on which `AutoFillGate.decide` offers the real password after export and
  re-import unchanged; with the host accepted by name, every sign-in URL written derives to a scope of the
  item. An item with no site is given none by a merged link, in any export. An item holding a website field
  for a host it is not scoped to (a removed scope, a shared-vault member's write) exports no sign-in URL
  for that host and reports it, in every format, and website fields beyond the per-entry URL count are not
  written as sign-in URLs.

Done with the session wiring (`02-architecture.md` §14.1), as "Adversarial: encrypted Watchword archive"
(`AdversarialArchiveTests`; adversaries A1, holding the archive file, and A7, handing one over) and
"Adversarial: interchange through the session" (`AdversarialSessionInterchangeTests`; A7 and A3):

- An archive cut anywhere, extended by a byte, shortened by a whole entry with its count rewritten, its
  entries reordered or relabelled, an entry spliced from another archive, and a vault item record put where an
  entry goes: each refused by the parser, before any key is derived.
- KDF parameters below the floor and above the ceiling (and a salt below its minimum) refused before
  deriving; a count no file could hold refused before anything is allocated; parameters inside the bounds
  but altered change the key.
- A wrong passphrase, an empty one, a wrong Secret Key, and one changed byte in the creation time, the salt,
  the wrapped key, the manifest or an entry: all one `CryptoError.authenticationFailed`.
- An archive of another account opens only with that account's Secret Key, and cannot be relabelled as this
  account's.
- An archive made under the attacker's own account and handed over with its Secret Key, naming an existing
  item's ID, the victim's vault, huge sync counters, a planted conflict and a scope the policy refuses: imported
  as a new item, with a new ID, in the chosen vault, scoped as the policy allows, stamped by this device alone,
  the existing item untouched.
- A CSV entry matching the bank item, with an attacker's password and a sign-in URL leading to the attacker's
  site, merged without choices, adds nothing that signs in or is offered anywhere, and a later export names no
  other host.
- No plaintext export and no archive without the account password; a preview's drafts gone with a lock, and
  neither `importAdditions` nor `commitImport` reaching them after the next unlock.

- An archive this app wrote restores past 50,000 items and with an item between 768 KiB and 1 MiB stored, and
  what a restore would still not bring back is found when the archive is made (`WatchwordInterchangeTests`: "Items
  from an encrypted Watchword archive"; `WatchwordKitTests`: "the archive's limits are the vault's and the format's
  own", Z82); a staged export left by a process that died is removed by the next launch's sweep, and by every lock
  whatever the model remembers ("Screen models: staged files", Z80); a file, directory or link planted at any path the
  app stages at is not written into or through, and a failed write leaves nothing ("Adversarial: staging files", Z129,
  over `StagingFilesContract`, whose other obligations are in "Staged files"); the plaintext export's bytes are the
  session's `SecureBytes` (Z83); only the person's own trash is left out of a plaintext export ("Export reports", Z87).

That the file on a device has the protection class §14 names is `manual-tests/file-protection.md` (steps 6 and 8). No
test shows it: a file on Linux has no class, and the runner's Mac reports one for all. That a staged file and a
device-local record are created with the class the policy answered is held by the text of the lines that do it, which
`assert-unsafe-confined.sh` requires (`required_lines`; `test_unsafe_tripwire.py`); it does not see what happens around
them. Still to come: that the sweep at termination runs (by hand: stage an export, quit or kill the app with the mover
up, relaunch, and list the container's `tmp`).

### 6.6 Hygiene (milestone 6)
- HIBP responses with padding, missing padding, non-hex lines, huge bodies, HTTP 429/5xx; the
  client never sends more than 5 hex characters and sets the required headers (asserted on the
  fake).
- With keys absent, the scheduler performs no hashing and persists nothing derived from passwords.

**Implemented in milestone 6** (`AdversarialHygieneTests`, suite "Adversarial: hygiene and breach checks"; the
adversaries are in `02-architecture.md` §13.1). Every request is asserted on `FakeHTTPClient`, which records what
a real adapter would have been asked to send:

- *The service and the network path.* Over a full scan, a weekly re-scan and retries after 429, 503 and a
  dropped connection, every request is exactly `GET https://api.pwnedpasswords.com/range/<five hex>` with exactly
  `Add-Padding: true` and the `User-Agent`, and no request contains a sixth character of any digest; redirects and
  URLs in bodies never produce a request to another host; a scan never sends an email address or contacts the
  breached-account API; an API key, address or version string cannot inject a header, a path or a host. A 200
  that cannot be read (empty, HTML, JSON, 60,000 lines) is never "not breached"; a listed suffix is found
  wherever it is in the range and a near miss is not; `Retry-After` of zero, a negative number or 10^12 neither
  spins the scanner nor stops it. An hour of locking and unlocking every minute after a 429 with
  `Retry-After: 3600` sends nothing more, and a lock does not buy a new burst; refusing one range (503, or a
  dropped connection, every time) does not stop the other items being checked, and the refused range is retried
  at the backoff's pace, and the same holds for a vault unlocked for 20, 45 or 300 seconds every ten minutes
  for a day, with the ledger carried by the session and the process either kept or new at each unlock (503, a
  dropped connection, or a page of HTML with status 200): every other item is checked by the second unlock; a breached-account response of 160,000 tiny breaches is refused at entry 2,001, without
  decoding what follows.
- *Readers of the device at rest (A2, A3, A8).* With keys absent the schedule answers `.locked` for any ledger and
  items and does not touch the ledger; the engine refuses every entry point that hashes or hands out derived
  data, touches neither network nor cache, and has zeroised the reuse key; a lock while a request is in flight
  drops the response (nothing cached, ledger untouched), including when the vault is unlocked again before the
  response arrives; the ledger's encoding holds no hash, prefix or token, and the types that do hold
  password-derived material are not `Encodable`; digests, tokens, keys and the API key print as redacted, and so
  do strength estimates (the rank of a common password names it), analyses, range prefixes, cached ranges,
  ledgers, the email address, URLs and header values; a planted cache entry that is misfiled, post-dated or
  stale is not believed. After a lock the default prefix cache holds no prefix, including when the lock lands
  while a range is on its way into the cache. A lock during `unlock` completes after one item's analysis, not
  the vault's (asserted with a gate between items, three items into five hundred), and a cancelled unlock
  leaves the engine locked with the reuse key zeroised; cancelled over an engine that was unlocked, it leaves
  no prefix in the cache either.
- *A malicious household member (A4).* Two thousand new items produce at most the burst and then one request per
  spacing, and a save cannot bypass the limit; one item with 3,000 password fields, megabyte passwords and a
  megabyte title costs sixteen checks and is paid for at the usual rate, and is reported `incomplete`, never
  clear; a breached password cannot hide behind a duplicate field ID or beyond the per-item cap; a stale copy
  of an item cannot mark its newer, breached password as checked; a password of combining marks and look-alike
  digits costs no more dictionary work (counted in table steps) and no more than ten times the time of a
  password of words, measured against it in the same run; text from the breached-account API is stripped of
  control and bidirectional characters and never carries the service's HTML.

**In the session** (`AdversarialSessionHygieneTests`, suite "Adversarial: hygiene in the vault session";
`02-architecture.md` §13.8): after `lock()` the engine holds nothing (ledger, reuse lookups and report refused),
already when `lock()` returns, before any task it queued has run (L2); the
session's device-local key and its record of what the engine saw are gone, the sealed cache answers nothing, and
every byte in the device-local store is ciphertext (no record magic, ledger key, item ID or prefix in hexadecimal),
under names that are keyed digests; a scan whose response is held until after the lock reports `interrupted`,
leaves the device-local store byte for byte as it was, and after the next unlock the item is still due and is
asked for again; the device-local key differs per device of an account and per account, and from a key derived
with this device's ID but another device's secret, is never the raw key, and a sealed record opens neither under
another device's or account's key nor under another name; a ledger and range planted from another account's device
under this device's names, for an item given the same ID and version, are not believed; a holder of the account's
keyset that knows this device's ID can neither open its ledger nor plant one saying a breached password is clear
(L1); an older ledger of this device's own, put back, defers no check (L3); a range cached for one vault does
not answer a check in another, so a member's probe items always go to the network (Z88); and sealed range records
have one length whatever their range holds (Z89). Functional: "Vault session: hygiene" (reports, reuse, an edit due at once, rows the
sync engine wrote reconciled, the ledger and cache surviving a relaunch, eviction and erasure with the account,
an account deletion that could not erase them saying so and erasing the rest, no account created
before that erasure has ended,
the device secret kept in the Keychain and its loss making the sealed records open as nothing; an engine that could not
start: `hygieneUnavailable`, never `locked`, with the vault open, one attempt a call, shared by calls that arrive
together; a row that does not open counted, set aside without holding up the others or losing its result, and taken in
again; a read that failed not taken for damage; a breach found kept across unlocks in which its row does not open, its
vault is in no directory or a take-out has it, and forgotten once the row is deleted, while locked or not, also on disk;
a take-out that begins or ends while the store is asked, and one that begins after the row was read; a lock during that
question; the ledger stored after a deletion and not again, stored later when the write was refused or a lock came
first, and left alone by an engine that did not start; one written while another is, by a deletion or a check, being the
one on disk at the end, with a refusal, a lock and an unlock during a write, and the bound). "Vault session: synced
hygiene": that breach still shown as this device's own when another device's "not found" for the same password arrived
meanwhile. Adversarial too: a lock during a second attempt to start the engine wins, and no check starts once the
auto-lock is due. "Hygiene engine": a check that fails after its item was deleted, trashed, set aside or left without a
password, or rebuilt with another at the same version, leaves the backoff and nothing of the item; one that ends after
such a rebuild records no result, and a wait from before it does not hold the new password back; an older copy of an
item set aside stays refused. "Vault session: hygiene": an item that was forgotten and comes back at the same version is
in the report and checked again; one deleted, and one saved again, right after its row was read is not put back.

**The driver in the apps** (`BreachCheckDriver`, `02-architecture.md` §13.8). Adversarial, in the same suite
(`AdversarialBreachDriverTests.swift`): a lock while its request is held returns without the answer, and the late answer
starts, stores and shows nothing; a timer from before a lock asks nothing; a lock and an unlock around a held request
never put two in flight; checks, and the report they refresh, never put off the auto-lock; a report read across a lock
is not shown; a day of driving sends each password's range request once and nothing else; a scan that could not reach
the service is never worded as a clean result. Functional (`WatchwordPresentationTests`): "Breach check driver: rules"
(every answer's wait and bound, one step at a time, what ends a wait's doubling, a lock's end), "Breach check driver:
over real sessions" (everything checked with nobody asking, an edit, an unannounced change within the hour, offline, a
relaunch, a device-local store that fails, an engine that could not start, a lock heard of after the next unlock, an
auto-lock that is due, or was and did not come, a replaced timer) and "Screen models: what the security report says
about checks" (every ending's sentence, items that could not be read, archived items left out and not asked about, a
lock during or at the end of Check Now). No test waits: a `SteppedSleep` ends the driver's timers when the test says,
and a test that waits for a timer or a held request fails once nothing is left that would set or send one. Not covered
by any test: `AppEnvironment`'s wiring, which only a Release build on a device or a Mac exercises. What it calls,
`ProductionComposition`, is run by "Production composition" (*Mac only*), which opens no vault.

The functional suites (`WatchwordHygieneTests`) cover: SHA-1 prefix and suffix and the reuse HMAC against
vectors from Python's `hashlib`/`hmac`; the parser on padded, unpadded, malformed, oversized and
line-limit responses; cache expiry, `freshAfter`, the cache codec and its damage cases; every status class;
the schedule's table (create, edit, changed since last scan, weekly, resume after a lock, pacing, jitter,
backoff, per-item retry, clock rollback, a failing item going to the back of the queue, a pass that cannot
finish not blocking the next, a pass start slightly ahead of the clock, pacing handed on across a lock, a
refused range across locks and across restarts, a failure's time of its own holding for its version only, the
bound on failures kept, an interrupted scan paying for its requests, `Retry-After` bounded in the schedule
itself, and after a clock is put back thirty days: a backoff, the weekly jitter and an item's own time each
waited for once and within the policy's bound, and a failure dated ahead not keeping its item at the back) with
`FakeClock`; the ledger's codec, with failures, and its damage cases; the estimator on known-weak and known-strong passwords (including a word, a year and a symbol,
and keyboard columns and zigzags, none of which may score strong), generated passwords and passphrases, each
pattern's explanation, the embedded lists' counts and uniqueness, the word table, and bounded time and
bounded dictionary steps on hostile input; reuse, age, `http` addresses, the site directory; the report's
severities, ordering, determinism and totals, and `incomplete`; the breached-account parser's leniency and
its bounds; and the engine end to end, including stale copies, a save during a scan, a copy from before a
trash or deletion, an unlock still analysing, a second unlock superseding the first, a failed check in the
ledger and out again, twenty scans each interrupted by a lock at one instant sending no more than the burst
(whether the vault is unlocked again before or after the response), a `Retry-After` that arrives just after a
lock still honoured, and an unlock over an unlocked engine locking first (and leaving the engine locked with
an empty cache when it then fails).

**Synced results** (`02-architecture.md` §13.9; ADR 0005, amendment of 2026-11-16; owner decision 10).
Adversarial (`AdversarialSyncedHygieneTests`, suite "Adversarial: synced breach-check results", real sessions of two
accounts sharing a vault): *a current member (A4)*, who can read the password, syncs a "not found" for a password the
owner's device found breached, dated ten years ahead and then fresh every day for forty-five days: the owner's device
shows the breach as its own finding throughout, checks again one pass after its own last check (the far-future time
postponed nothing), and makes its own check within the deferral limit plus a pass; an observation the member forges in
the owner's device's name is held aside by the write judge and changes nothing. *A former member (A5)* whose store
withholds the removal reports a breach after it: the owner's report stays clear and the version is held aside (S28).
*A4 again* trashes and restores the item, or takes its password out and puts it back, and then reports it clear: the
owner's device still shows the breach as its own (review finding N1, `removalCannotEraseAnOwnBreach`).
Functional: "Synced scan results" (`WatchwordHygieneTests`): the binding against Python's `hmac`, and bound to one
item, one password and one key; the record's canonical encoding and every damage case (trailing or missing bytes,
magic, devices out of order, a revision above the record's version, too many results); the join per device and its
laws (commutative, associative, idempotent, bounded) over random records; erasure keeping only later observations;
evidence matched by password, ignoring this device's own observations and keys it cannot derive; and the engine: a
synced check standing in for this device's (nothing asked, the source labelled), a changed password rechecked, an edit
that keeps the password keeping its result, this device's own breach never hidden, a reported breach outlasting a later
synced "not found" until this device's own check, a report older than this device's own clear check not taken in,
future times ignored or counted as now, postponement by at most an interval, the deferral limit under a daily
"not found", that limit and this device's own breach kept through a trash and restore or a password taken out and put
back (N1), no deferral for an item the ledger has no room to mark (N2), the ledger's binding key no reuse token (N3),
and the ledger's new keys round-tripping. "Vault session: synced hygiene" (`WatchwordKitTests`, two
devices of one account): B does not repeat A's check and labels it A's; a breach A found reaches B; a password changed
after A's check is checked again on B and A then takes B's result; checks and their sync add no item version, history
entry or conflict on either device over two passes; deleting an item deletes its results on every device.

The regression tests added after the first review of this module for the scheduling, locking, staleness,
report, parser and rating faults were each checked by putting the fault back and seeing the test fail; the
estimator's cost was measured before and after with the same inputs (`02-architecture.md` §13.4).

Not covered, and why: no test calls the live service, and the fixtures are written to its documented format,
not captured from it (it is not reachable from a cloud session); a capture on a Mac is open in milestone 6.
The comparison's constant-time property is by construction and review, not measured. The HTTP client's and its
transports' obligations are §6.10's; a compressed body expanding past the limit and "nothing
logged" are not tested (a URL-loading stub bypasses URLSession's own decoding, and logging is by review).

### 6.7 Phishing resistance (PRD F11)

Implemented in `Tests/WatchwordAdversarialTests/AdversarialPhishingTests.swift`. Two distinct
guarantees, tested separately, because passing one and failing the other still harms the person:

*Nothing is released on a look-alike host.* For each of `arnazon.com`, `amaz0n.com`,
`аmazon.com` (Cyrillic), `amazon.com.evil.example`, `secure-amazon.example`,
`amazon-login.example`, `amazom.com`, `xn--mazon-1nf.com`, `firstbank.co.uk.evil.example`,
`firstbamk.co.uk`, and `www.amaz0n.com`, `amaz0n.net`, `www.аmazon.co.uk` (Cyrillic), `firstb4nk.example`,
`amaz0n-login.example`, `login.arnazon.com.evil.example`:
- `AutoFillGate.decide` does not return `.fill`;
- `AutoFillGate.authorize` refuses for *every* item, including when a (hypothetically buggy) UI
  asks for one explicitly;
- `authorizeOneTimeCode` refuses, so a replayable TOTP is never released.

*The person is warned rather than left in silence.* The same hosts must assess as `.suspicious`
with at least one signal; all but the punycode one must also name their target
via `impersonatesSavedSite`, so the warning can say which site is being imitated. A saved name
spelled otherwise warns under any host or suffix and in any label (`confusableNameAnywhere`), and through each
caller: an app's names, a member's item, the editor and an import entry. A hyphenated or common name is found whole
(`wholeNameOutOfPosition`). Punycode is flagged with the weaker, unnamed warning because it cannot be decoded without
an IDNA table.

*Warnings stay credible.* `example.com`, `wikipedia.org`, `news.bbc.co.uk`, `some-startup.io` assess as
`.unrecognized`; `amazon.de` and `amazon.co.jp` are not flagged against a saved `amazon.com`. No saved name whose
spelling or fold is a listed common word warns on the hosts tried that hold that word alone, without its domain
(`commonWordsAreNoNames`, `everyCommonWord`), nor an odd spelling of a listed registry's word on the sites below it
(`registryWordsAreNoNames`, `countriesSecondLevels`), nor a member's login for a hosting operator on its tenants
(`operatorsNameInASharedVault`). Such an item of a member's refuses no login of another shared vault, no app with a
second domain and no new host on the hosts tried (`memberScopeRefusesNoClassOfHosts`); an unlisted word or a near miss
still can. A false-positive regression fails the build just as a false negative does — a warning people learn to
dismiss is not a control.

*Machinery.* Skeleton equivalence for confusables and digraphs; per-label mixed-script detection
(the whole-host version flagged every legitimate IDN and was caught by test, review finding C4);
distinctive-label extraction across public suffixes; bounded edit distance.

*Scope policy.* `com`, `co.uk`, `github.io`, `herokuapp.com`, `localhost`, `appspot.com` refused;
`amazon.com`, `firstbank.co.uk`, `signin.aws.amazon.com`, `tenant.github.io` accepted. One test
asserts the matcher *would* have matched an over-broad scope, so the policy test keeps its meaning
if the matcher changes.

*Normalisation (F11.6).* In `HostNormalizerTests`: ASCII percent-escapes rejected, non-ASCII
escapes accepted, zero-width/bidi/soft-hyphen rejected, over-long hosts and labels rejected,
user-info rejected, and the IDNA compatibility mapping asserted as honoured so a future
"hardening" change cannot silently break legitimate matching. A host normalises alike as a domain and as a
URL (fullwidth, Kelvin sign, ideographic full stop, compatibility characters), a non-ASCII domain the URL
parser cannot read is refused, and the `host` fuzz target checks the same agreement on arbitrary input.

*At the request model (milestone 5):* "no override" is a property of `CredentialProviderModel`'s API, not of a
view: there is no call that releases after a refusal, which `AdversarialAutoFillRequestTests` checks request by
request (§6.3).

*At the session and screen model (review findings Z61, Z62, Z65):* F11.7 is enforced in
`VaultSession.save`, which refuses a host a save adds that resembles a saved site, or cannot be read
by eye, unless the caller names it as confirmed; `AdversarialItemEditorTests` ("Adversarial: account
screens") holds the refusal, the question naming the site and the item, and that an ordinary host asks
nothing. An import entry that would hide or stand beside a saved account, in any vault, or name a
look-alike, is refused at commit without a decision (`AdversarialImportTakeoverTests`, "Adversarial:
interchange through the session"), and `InterchangeScreenTests` drives the screen model. Look-alikes are
judged against `SavedSites`, the gate's own view (`MergeHostTests`: a trashed item, a policy-refused scope
or a member's item scoped to the look-alike recognises nothing).

*From the review of those fixes (Z70 to Z79):* every other write path that adds a host is held the same way, in
the session: a merge's accepted hosts (`AdversarialImportReviewTests`, "a merge that adds a host taking over
another saved login…"; the merge screen's second confirmation in "Adversarial: account screens"), a copy or move
out of a shared vault (`AdversarialSharedVaultTransferTests`), the credential-vault save
(`AdversarialAutoFillPublicSurfaceTests`), trashed import entries and look-alikes within one entry
(`AdversarialImportReviewTests`), and only the item's own trust domain vouches for a host being added
(`AdversarialAutoFillReviewTests`). The keyboard's suggestions are withdrawn where the two trust classes meet at a
host, and a member's passkey beside the person's own is not suggested (`AdversarialAutoFillReviewTests`); every
write made for a remote party has the item budget (`AdversarialLargeBlobTests`, `PasskeyRequestTests`).

That the extension's screen presents no override affordance on a suspicious host is `AutoFillRequestTests` (§5), and
the editor's F11.7 dialog is driven by `ItemEditorTests`. *Still to come:* a UI test that drives the import's concern
section (milestone 5). Milestone 2 enforces F11.2 at the vault boundary: `VaultSession.save` refuses
over-broad scopes whatever the UI sends.

### 6.8 Fuzzing (nightly)
- libFuzzer harnesses for the envelope decoder, CBOR item decoder, CSV parser, 1PUX JSON mapper,
  `otpauth://` parser, and `HostMatcher.normalize`.

Done in milestone 7: the `Fuzz/` package builds one executable, `WatchwordFuzz`, with fifteen targets
selected by `WATCHWORD_FUZZ_TARGET`: `csv`, `password-csv`, `inflate`, `zip`, `1pux`, `1pux-archive`, `cxf`,
`amplify`, `envelope` (`Envelope.parse`), `sync-payload`, `signed-object`, `host` (`HostNormalizer` and the
import's scope derivation), `otpauth`, `passkey` and `archive` (`AccountArchive.parse`, everything checked before a key
is derived; its seed is the archive an independent implementation wrote), and since ADR 0010 a sixteenth,
`sharing-code` (what a vault sharing code session reads from the camera, a keyboard or the board: `ScannedSharingCode`,
`FingerprintCode`, typed numbers and codes, and the three board messages, each held to its one spelling), and since
ADR 0011's change 2 `journal-row` and `given-up-row` (the signed rows of §6.1 past their signature). Each target
runs a parser over arbitrary bytes and then checks what must hold of anything it accepted (a CSV file re-reads as
itself, an export re-imports and names no host that no scope of the exported items covered, the items' `www` scopes also
taken away and the others narrowed to one host or to exclude every `www` host, an inflated stream is within its caps,
every imported scope passes `ScopePolicy`, every one-time-password and passkey field decodes, an accepted envelope
serialises to its own bytes); a broken invariant traps, which is a finding. `mise run fuzz` builds it with
`-sanitize=fuzzer`, splits its time budget between the targets, reads the committed seeds in `Fuzz/Corpus/<target>` and
writes findings to `artifacts/`. Built without the sanitiser the same executable replays inputs (`WatchwordFuzz replay
<target> <file>`), which reproduces a finding on any toolchain, and mutates a corpus blindly; the task falls back to
that, with a warning, where the toolchain has no libFuzzer runtime (`--require` fails instead).

The time budget is a bound on the run, in both modes: `mise run fuzz --max-total-time <T>` ends within `T` plus the
builds plus a bounded overrun a target, whatever the runner's speed. Each target stops at its share of `T` by a clock,
never after a count of inputs: an input of `amplify` costs several thousand times one of `csv` (about 21 ms against
about 6 µs on a Mac runner, in the fallback), and the count the fallback once derived from the budget (2,000 a second)
ran `amplify` alone for 78 to 86 minutes, so on one commit the nightly job passed in 81 to 90 minutes on eleven nights
and was cancelled at its 90-minute limit on nine (a twenty-first run was cancelled at 15 minutes with the rest of its
workflow, and ended neither way). The two modes read different clocks at different times: the fallback reads a
monotonic clock (`ContinuousClock`) before every input; libFuzzer reads the wall clock (`system_clock`) between batches
of inputs, as below. An input that runs past the per-input timeout (30 seconds, libFuzzer's `-timeout`) is a finding in
the fallback as under libFuzzer, written to `artifacts/<target>-timeout-…`. The overrun differs by mode. In the fallback
a watchdog thread ends the process when an input is still running 10 seconds after the timeout, so once its corpus has
replayed a target ends within its share plus 40 seconds; the input it ends is named (a corpus seed with its path, or a
mutation with its number), because a hung input never returns to be written out. The corpus replays in full whatever
the share, because it is the regression check, each seed under the same 40-second bound; the bound above leaves it out
because today's corpora (at most 8 seeds, none slower than a second on a Mac runner) replay well inside a share, and
would need restating for a corpus that does not. Under libFuzzer the overrun is larger, because neither limit is checked
before every input (compiler-rt at llvm-project `eec153d7cb0fd334d6e1f71d66bbfa3619333809`, `compiler-rt/lib/fuzzer/`).
The time budget is checked only between batches of up to `-mutate_depth` units, 5 by default (`FuzzerLoop.cpp:752`,
`:900`; `FuzzerFlags.def:42`), in whole seconds of the wall clock since the process started, with a strict `>`
(`FuzzerInternal.h:42-45`, `:52-55`, `:147`). The timeout is checked by an alarm every `timeout/2 + 1` = 16 seconds
(`FuzzerUtilPosix.cpp:122`) that ends a unit only once it has seen 30 whole seconds, also by the wall clock
(`FuzzerLoop.cpp:290-296`). So one unit runs at most about 46 seconds, but a batch can hold five slow units: the first
can run just under 46 seconds without an alarm seeing 30, and, the alarms being periodic, each of the next four just
under 32, the last ended by the alarm. Once its corpus has replayed, a target ends within its share plus 46 + 4 × 32 +
1 = 175 seconds (the 1 for the whole-second check), about three minutes, as long as the runner's wall clock is not
stepped during the run: a step back lengthens both the budget and the unit timeout by the step. Either way a hang is a
finding and never a job timeout. The nightly job's 90 minutes cover the worst case of either mode: its 1800 seconds
give each of the 16 targets a share of 112, so the fuzzing ends within 16 × (112 + 175) = 4,592 seconds (76.5 minutes)
under libFuzzer and 16 × (112 + 40) = 2,432 (40.5 minutes) in the fallback, and the builds take about three minutes
each (a fallback run whose targets used their shares took 32.5 minutes in all): about 83 minutes at worst. The `fuzz`
gate of `mac-run.yml`, the same run, has the same 90 minutes for the same reason.

That bound costs the fallback most of its nightly work on `amplify`, the target built to find a cost out of proportion
to its input, and the trade is accepted: an equal share of the time for every target is what bounds the job, so the
target whose inputs cost most gets the fewest. The old count gave every target 240,000 mutations with the fifteen
targets of the time (1800 / 15 = 120 seconds at 2,000 a second; `amplify` took 78.5 minutes of nightly run
46142161184), and would give 224,000 with sixteen. In its 112 seconds `amplify` now runs about 5,000, 5,241 in
`mac-run.yml`'s `fuzz` gate (run 48236006751), about a 46th of the old count, while `csv` runs about 19 million. A
super-linear cost that shows only after more recipes than that goes unfound by the fallback. Weighting the shares
towards `amplify` buys back only part of it within the 90 minutes above: all 1800 seconds would run about 84,000, a
third of the old count, which alone took 78.5 minutes.

The fallback's mutations are a sequence fixed by `--seed` and the corpus they are drawn from (the files under
`Fuzz/Corpus/<target>`, in order), so a replay runs from the repository root on the run's commit; the budget decides
only how far along it a run gets. Every replay it suggests is bounded by the same timeout, so a replay of a hang ends
too: a corpus seed or a timeout artifact replays alone (`WatchwordFuzz mutate <target> 0 <seed> --timeout 30 <file>`),
and a mutation by a count that runs the mutations before it and then it (`WatchwordFuzz mutate <target> <n + 1> <seed>
--timeout 30 <corpus>`), which the timeout or hang message prints in full. A trap prints no count, so it replays by
time: the same seed, which each target's log header names beside its share, for ten times the share, and the run stops
at the trap (`mise-tasks/fuzz` has the command). The original trapped inside its share, so on a machine at least a tenth
as fast the replay passes that point in the sequence. A trap that reproduces ends the replay as it ended the run, killed
by the same signal; one that does not ends at the time bound with the line a run with no findings prints (`<target>:
replayed <n> inputs, then <m> mutations (seed <seed>) in <t>s; …`) and exit status 0, so it depended on something the
replay does not repeat. That reading needs the replay to have run the inputs it names, so `replay` and `mutate` refuse a
path that names none, with exit status 2 and the path before any input runs: one that does not exist, or a directory
with no file directly inside it (empty, or holding only subdirectories, as an unzipped download can). A file is one
input whatever its length. A replay run from the wrong directory, or against an artifact laid out differently, fails by
name instead of running nothing and passing. So the tool's exit status says how a command ended, and `mise run fuzz`
reports each target that failed by it, in the mode that ran it, with the files its run wrote to `artifacts/` (those
changed after the target began) or "nothing written". In the fallback, 1 is a finding (an input past the timeout is
written out, one the watchdog ended only named), 2 a refusal (nothing ran), and death by a signal a trap, which writes
nothing, so its line carries the replay by time. Under libFuzzer, which prints no replay command, 70 is a timeout, 71
out of memory and 77 a crash, each written out first: libFuzzer writes its current-input buffer whatever is running
(`DumpCurrentUnit` skips only a buffer never allocated, and the constructor allocates it, `FuzzerLoop.cpp:160`,
`:176-189`), so with no input running it writes an empty file. Its memory check runs on a thread once a second
(`FuzzerLoop.cpp:313-325`, `FuzzerDriver.cpp:314-321`), so an `oom-` file is the input running when it noticed, not
necessarily the one that grew the heap, and between inputs it is the empty `oom-da39a3ee…`; the task marks an empty
file libFuzzer wrote as "the empty input, or no input was running". 72 is SIGINT or SIGTERM (`FuzzerLoop.cpp:270-277`),
reported among the other failures with that meaning, and 1 an error of libFuzzer's own. It dies by a signal, writing
nothing, when it has no handler for the signal (SIGKILL) or its handler cannot run: libFuzzer keeps `SA_ONSTACK` only
where it was already set (`FuzzerUtilPosix.cpp:83-86`), and with no ASan and Swift's backtracer off nothing sets up an
alternate signal stack, so a stack overflow, a plausible bug in the nested JSON of 1PUX or CXF, dies by SIGSEGV. One
`::error::` line each for findings, refusals, crashes and other failures; any of them fails the run, and a refused
target is never called a finding with inputs in `artifacts/`. A count larger than any run reaches would replay a
reproducible trap as well, but when nothing traps it does not end in any useful time (about 21 ms an input of
`amplify`). The fallback's time rules are tested without building the harness: `test:scripts` compiles the file that
holds them (`Fuzz/Sources/WatchwordFuzz/Mutate.swift`) beside a stand-in target, which runs `mutate` on a fake clock
(`RunClock`) that moves only by the milliseconds each input spells and has the watchdog's thread decide on every new
time before the input returns, so every outcome and every duration printed is exact under any load. It checks the
parsing of budgets and options, the watchdog's grace of 10 seconds (in the run built by the initialiser `mutate` uses; the other
tests shorten it), the exit statuses (the driver runs `mutate` through the same two functions `WatchwordFuzz` does,
`mutate(target: arguments:…)` and `exitStatus(of:)`: 0 passed, 1 a finding, 2 a refusal or bad arguments), a path that
names no input refused before any input runs, a time budget spent exactly (twenty inputs of 100 ms in two seconds,
then the run ends) and overrun by at most the input under way, a long run of quick inputs left alone by the watchdog,
the timeout and the watchdog's limit to the millisecond (an input of exactly the timeout passes, one a millisecond over
is a finding, one at timeout plus grace is ended), a slow seed written out, a hung seed and a hung mutation ended and
named with their replay commands, and a replay by count ended in the same way. One test runs on the tool's own clock
and lets the watchdog end an input that truly never returns, about a second (the exception recorded in §2). A run still
going after 30 seconds has hung and fails its test by name instead of hanging the job; that guard decides no pass. And it runs `mise-tasks/fuzz` itself against a stand-in `swift`, `swiftc` and harness, and pins each target's
fallback call to a time budget (`mutate <target> <share>s <seed> --timeout 30 --artifact-prefix artifacts/<target>-
Fuzz/Corpus/<target>`), the line whose count form caused the timeouts, and how it reports targets that fail in either
mode, by status and by the files written (an earlier run's files are not this run's; an empty file libFuzzer wrote is
marked as one; libFuzzer's 72 and a death by SIGSEGV each have their line) [`Tests/ScriptTests/test_fuzz_fallback.py`].

Item payloads are JSON decoded by
Foundation after authentication (§5), so there is no CBOR item decoder to fuzz; the canonical CBOR encoder
has no decoder at all.

Those targets run with limits a hundredth of the standard ones and inputs of at most 64 KiB, which keeps a
run in the parsers and means they cannot see cost that only a large file incurs: a file that keeps every
per-entry limit and spends their product (the review finding that led to the import-wide budgets). Two
things address that. `amplify` reads its input as a recipe (a format, a repeat count and a unit) and expands
it to as much as 1 MiB of CSV rows, 1PUX or CXF items, or the URLs or fields of 1PUX items, imported under
the **standard** limits; what comes back must be inside the import-wide budgets and every draft inside the
stored-size bound, and libFuzzer's memory limit and timeout judge the rest. And `mise run fuzz --max-len
<bytes>` lifts the input length for a run aimed at one target.

The harness is a package of its own so that the shipped manifest does not know it exists; the dependency
and unsafe-confinement tripwires cover it (`07-supply-chain.md` §2). The first run found one defect, fixed
with a regression test and a seed: the CSV writer wrote a first cell beginning with U+FEFF bare, and the
reader then took it for a byte-order mark.

### 6.9 Account enrolment and the device registry (milestone 3)

`AdversarialAccountTests`, suite "Adversarial: account enrolment and device registry", real keys throughout.
Adversaries: A1 with the store, A8 with the local file, a revoked device that kept the keyset and its device key,
an insider device in hands that do not know the password.

- The published header (A1): KDF parameters out of bounds on either side refused before any derivation (SEC5,
  SEC9); a byte flipped anywhere stops enrolment; another account's header, as it is or relabelled, enrols
  nobody; an older header replayed beside the current one, in its place, and with the registry's record of the
  change withheld too; planted objects among the headers.
- The local header rolled back to before a password change (A8): refused even with the old password.
- The registry: entries the account key did not sign never admitted; a second genesis entry signed with the real
  account key; a revoked device registering again under its ID, under a new ID with its key, by enrolment with
  the old password, and back-dating a revocation of the device that revoked it — nothing of it counts once the
  password has changed; the stated limit of a revocation that keeps the password; a registered device announcing
  a password change without the password; a revoked device flooding the transport with 4,096 entries the account
  key signed (no parents, back-dated under its own key, in another device's name) — none is stored, the revoking
  device still syncs, a later revocation and password change still spread, a new device still enrols; the same
  flood in the names of puppet devices it registered itself — one registration with a garbage author signature,
  one signed by its own revoked key, and a second puppet registered by the first (`puppetFlood`, W26) — with the
  same outcome; an entry appended after a checkpoint trying to reorder the layer it sealed.
- The vault directory: a wrap copied or re-signed under another vault's name or another key ID, another account's
  wrap, deletions unsigned, by a stranger, copied from another vault, of the Personal vault, or vouched for by a
  revoked device; a vault description that is too large or has an endless name. Vault-key wrap rows edited in
  the local file (A8): one moved under another vault, one deleted, another account's planted with a directory row
  to list it — none opens, no vault is listed or written under a key that is not its own, the items are reported
  unreadable, and the next sync restores the genuine wraps from the transport.

Added by the audit of 2026-11-17 (`AdversarialAccountForkTests.swift`, the same suite; `06-adversarial-review.md` §Z,
Z1 to Z8), the adversary being a device revoked with a password change, a registered device in hands that know a
retired password, and A8:

- Password changes that are not the person's (Z1, Z8): a change made with the retired password under a new salt,
  sealing a back-dated revocation of the revoker, is refused when the retired password is typed, followed by
  nothing under `ignoringPasswordChange`, and described to the person (who made it, what it revokes); a chain of
  four changes under one device's name leaves the genuine one reachable by unlock and by enrolment; a change whose
  own history revokes the device is refused there; with four devices claiming a change, none of them registered
  before the checkpoint the device follows, the unlock reports that and the genuine one is followed by naming its
  device from an unlocked session; a fork made with a retired
  password does not open a device that follows the new one, and is followed only from an unlocked session.
- The list of pending changes (Z2): 96 planted credential entries, half without a valid signature of the previous
  generation's enrolment key, cannot keep the genuine change off it, over four seeds, asserting that sixteen sort
  first.
- A pending change outlives the file (Z3): with the candidate header's row deleted, that and the credential
  entry, a registry row the anchor names, or the header withheld on the transport, the retired password and quick
  unlock are refused; a sync restores what was taken and the new password is followed. The anchor's encoding
  round-trips its pending changes, reads the form from before it recorded any, and refuses anything else.
- Which vault is the Personal one (Z5): the account row redirected to another vault with the real one kept in view
  by a planted directory row, the same with the header row removed, and with the header row replaced by another
  account's, are each refused at a password unlock and at a quick unlock; a key that arrived by grant is never
  the Personal vault's key, on a store with neither header nor anchor.
- Another member's registry (Z6), through two sessions sharing a vault (`AdversarialSharedVaultMemberDevicesTests.swift`,
  suite "shared vaults through the session"): a member's laptop, revoked with a password change, forks the member's
  registry two generations long and writes into the vault as the member; the owner, who had followed the genuine
  change forward from where it first anchored, and another member who sees both branches at once, alike read
  neither contested device (Z12), keep what the laptop wrote while it was the member's and report it; comparing
  safety numbers again settles nothing, and the saved anchor stays where it was (Z11). And as a function over
  `RegistryFixture`: the member's own change followed when it is all there is; a forged branch two generations long
  ignored and reported once the genuine one is anchored at first sight; both arriving together followed by neither,
  with only the uncontested device counting; the forged branch alone followed and then held to, the genuine one
  reported; a disagreement settled by an earlier version not reported again and a new entry reported; a second
  genesis entry neither replacing nor removing the anchored one, and two anchoring neither; the saved anchors
  refused whole on any edit, another vault's ID or another key.

Added by the review of those fixes (`AdversarialAccountReviewTests.swift`, the same suite unless named;
`06-adversarial-review.md` §Z, Z9 to Z17):

- A header ahead of the anchor (Z9): the revoked device's change, made with the retired password and written into a
  laptop's file as its own header, is refused when that password is typed, whether or not the laptop had been told
  of the genuine change; with `ignoringPasswordChange` it opens and follows nothing, a sync moves nothing, and the
  new password still reaches the genuine change. The same on a device that lost its Secret Key, with the key typed
  beside the password: a pair that does not open the device's own header opens and saves nothing. A password change and an adoption interrupted between commit and
  pin are completed from the intent (a fork made with the retired password then stays a fork; a pending list does
  not outlive the adoption that followed it); an intent the file does not bear out is dropped if nothing was
  committed and is no licence if a planted header is there; the anchor's third form round-trips an intent and reads
  its second.
- Another member's registry (Z10, Z12): one refresh follows at most eight of a 20-change chain and the pin carries
  the rest over three refreshes; a lock while the replay is held off the actor takes effect at once and the replay
  is dropped ("shared vaults through the session"); a branch followed forward from the base loses its standing when
  a sibling arrives later beyond the base, the tip being kept; nine competing changes hold every device in question;
  the saved pins' second format carries the base, the first reads with the base at the tip.
- The way out of too many pending changes (Z13): seventeen puppets registered with the retired password, each with
  a two-step chain, neither fill the lock screen's three attempts nor push the genuine change off the list, which
  holds all eighteen authors, sealed first, sixteen described and the rest on request.
- Following a change (Z14): from a quick-unlocked session it takes the password the device follows (a wrong or
  retired one is refused and nothing moves); keys replaced meanwhile end with the new Account Unlock Key resident; a
  lock while a candidate's key is derived, from a follow or at the lock screen, takes effect at once and adopts
  nothing.
- Claims nothing held before (Z17): the flag tries no candidate; a sync keeps one header per author, its newest; a
  follow fetches a header no sync kept; sync's merge-and-publish gate asks the anchor when the file and the
  transport have lost the change (the test fails with that term removed); in "unlock and quick unlock", each quick
  unlock that opens the keyset takes its attempt back, and a released key that opens nothing destroys the
  enrolment.
- Tracked, as known issues: member pins deleted from the file are anchored again from the transport, base and all
  (Z15); a header name created first by someone else keeps the genuine header off the store (Z16).

Registry rules themselves, including the back-dating case the suite found, are in `WatchwordCryptoTests`
"Device registry" (among them `puppets`: entries relying on a registration that can never count — forged, by the
revoked device, sealed as void by a checkpoint, two puppets deep, or an enrolment under the revoked device's own
password change — are void and not retained, at the size limit too, while an honest device added after the
change still writes; and `manyKeysForOneDevice`: 2,048 registrations of one device ID under distinct keys and
2,048 entries descending from them all are void, and the evaluation's signature verifications, counted through
`DeviceRegistry.VerificationCount`, stay within two per entry, W27); P-256 device signatures (low-S only) and the enrolment key have known answers from Python
`cryptography`.

### 6.10 Apple platform adapters (milestones 3 and 6)

The adapters in `WatchwordAppleServices` and the files of `WatchwordCommonServices` face the same adversaries as the
ports they implement; each suite's doc comment names its threat. One runs everywhere; the rest need Apple frameworks and
run on a Mac only, so their lines in `mise-tasks/test/adversarial-suites.txt` carry a `darwin:` prefix: required on
macOS, where a rename fails CI as any other does, and reported as not required on Linux, where they cannot compile.

- **"Adversarial: device-local store files"** (`AdversarialDeviceLocalStoreTests`, portable, listed). A8 with write
  access to the App Group container: a link planted under a record's name is neither read nor written through (the
  write replaces the link, the target is untouched); a store directory replaced by a link is refused, and erasing the
  account removes only the link; a link anywhere on the path below the container is refused; a record has one file
  name, and a case variant of it is a stray only on a case-sensitive volume (AD10); a sparse 8 GiB file is refused from its size before any byte is read; a planted
  directory is not a record; stray and look-alike names are never records and are erased; a truncated record reads
  back as exactly its bytes, for the session to refuse.
- **"Adversarial: HTTP client"** (`AdversarialHTTPClientTests`, every platform). A1 at the Pwned Passwords endpoint, and
  a transport that does not do its part: a body one byte and 14 MiB over the limit, handed over all the same, refused; a
  server that never answers, and one that sends a few bytes and stops, given up on at the deadline (injected: it passes
  once the request arrived, so no test waits on a clock); time limits of infinity, NaN or less than nothing held to
  their range; the caller's headers and the two defaults sent and nothing else; a redirect returned as it is and read as
  a failed check. "HTTP client" (`TransportHTTPClientTests`) has the errors case by case, cancellation and what prints.
- **"Adversarial: HTTP transport"** (`AdversarialHTTPTransportTests`, Mac, over `URLSessionTransport`, which ships) and
  **"Adversarial: HTTP transport, Linux"** (`AdversarialHTTPTransportLinuxTests`, over `CorelibsURLSessionTransport`),
  the same cases (`AdversarialHTTPTransport`) through a real `URLSession` with `StubURLProtocol` for the network, asked
  of the port's contract and again of the client that ships: bodies one byte and 16 MiB over the limit, and one that
  reaches it and keeps coming, refused; silence and a stall ended by cancellation; an answer from another host, port,
  path or query, or over plain HTTP, refused; a body that breaks off an error; a redirect's status returned and its
  location never opened; a reported redirect to another host or to plain HTTP never followed (on Linux corelibs ends the
  process first, an exit test); no cookie sent back by the transport and no kept answer beside the next request. Not
  covered, since `StubURLProtocol` stands in for the part of URLSession that would do it: a compressed body decoded; a
  cookie stored or sent by URLSession itself, or a header it adds; a request it sends again on a lost connection; and an
  answer kept in a cache, unless the loading system offers it to the stub (corelibs did not; Apple's is not
  established). On the shipped transport the tests of its session's settings (`configuration()`) and of its request
  (`requestShape()`) hold the cookies, the cache and the added headers.
- **The `HTTPTransport` contract** (`HTTPTransportContract`; ADR 0012, D2) runs over `ScriptedHTTPTransport` everywhere
  ("HTTP transport contract", which also runs it against a transport with one fault at a time and expects each to be
  found), over `URLSessionTransport` on a Mac ("URLSession transport", with the test of every setting of its session)
  and over `CorelibsURLSessionTransport` on Linux ("corelibs URLSession transport").
- **"Adversarial: Apple adapters: iCloud Drive transport"** (`AdversarialCoordinatedFileSyncTransportTests`, Mac). A1
  writing the sync folder: a stream directory replaced by a link is neither listed, read nor written through under
  coordination; planted placeholders outside the layout are not objects, and one beside a present object changes
  nothing; an oversized object is refused. "Coordinated iCloud Drive transport" adds a read held past its deadline by
  another writer, given up as that object's failure alone. Renamed copies (`N 2.wwe`) planted beside an object are
  handed over as bytes, with a link, a directory and an oversized file among them counted and never read or deleted
  through; "Coordinated iCloud Drive transport" runs the contract's `heldCopies` and an engine reading the genuine
  object from behind a junk file under coordination. Not covered: `NSFileVersion` conflict versions and downloads by iCloud
  itself, which need a ubiquity container.
- **Conflict copies** (architecture §7.5; portable, Linux). *Transports*:
  `SyncTransportContract.singleCopies` on every transport and `heldCopies` on all but CloudKit's, which declares it
  ("Sync transport contract"); "Conflict copies: transports": only an exact `<name> <n>` (2 to 64) is a copy; a copy
  whose object is gone is still listed; a link or
  directory under a copy's name is counted and never followed; a copy known only by its iCloud placeholder
  (`.N 2.wwe.icloud`) is counted once, with or without its downloaded file, and read as unread, and an inexact one is
  nothing (R18, `duplicatePlaceholder`, `duplicatePlaceholderAlone`, `inexactDuplicatePlaceholders`). *State* ("… what is staged and remembered"): staged
  copies round-trip and a hostile row is no object; "Collecting a device's own objects": a deletion refused for one
  object is reported and tried again, never the sync's end (SR23, `refusedDeletionIsOneObjectsFailure`); the state's new fields (`unreadCopies` and their turns among them, R17, R19) survive encoding and an older row.
  *Engine* ("… the engine"): junk beside an object; the object behind a junk current file; no copy verifying refused
  alone; two verifying copies merged, in either order to the same items; a late copy; the forked author's hand-on;
  acknowledgements by minimum; snapshot copies; both bounds; a judge refusing a fork, at download and from an edited
  staging row; a copy that verifies and does not open stopping the position whole. *Adversarial*: "sync log"
  (`AdversarialSyncConflictCopyTests`: planted junk of five kinds, the genuine object hidden, two verifying forks
  reaching devices past the position, a flood, a shared vault's fork, a copy planted in the staging area, a copy
  that cannot be read yet, read once it can be and never collected before, R11, `unreadableCopyReadLater`; junk under
  names a device waits on, which no longer keeps a late copy from being read, R13,
  `junkUnderWantedNamesStarvesNothing`; copies that never become readable under many merged names, which no longer
  keep a late fork from being read and are still looked at, R17, `unreadableCopiesStarveNothing`; more such names than
  the bound covers, which take turns so a fork under the last of them is read, and whose changing counts bring none
  forward, R19, `unreadNamesTakeTurns`) and "sync
  with real keys" (planted copies while locked and after unlock; a really signed fork merged by every device and
  handed on). `LongRunningSyncSimulationTests` plants junk copies (at least one in every run, at a seeded step, so
  the check that it did holds for every seed) and forked copies of a device's newest segment and still converges,
  loses nothing, and leaves no hand-on owed.
- **Starting again after a reset** (architecture §7.10; portable, Linux). *Engine* ("Store reset: the engine",
  over the fakes): no sync, replay included, uploads again what the store held; a store never set up is not a
  reset; one device hands on everything and a new device reads all of it, with sequence numbers and state kept;
  asked twice it hands on once; a device whose stream another device's snapshot covered still notices its own
  newest segment gone (SR19, `coveredStreamStillNoticesAReset`); a device holding only a revoked device's work,
  handed on in a snapshot the store lost, is asked and writes nothing unasked (SR27, `revokedWorkIsAskedAbout`); an offline device that holds more is asked, and its new edits wait behind a gap
  until it answers; two devices in either order, and at once without seeing each other's snapshot, converge; a
  device whose own stream another device's upload stands for is still asked about a third stream; a second reset is
  noticed by the missing snapshot, and no snapshot name is used twice; a pending deletion and a merged erasure
  travel; the quarantine and the stash stay (a stash narrows the snapshot's coverage to the uploader's own stream);
  a vault that keeps its whole log refuses; an honest store with snapshots, collection and a restored state file
  never raises the question; a snapshot a device owes is never named like one it wrote before (R15,
  `owedSnapshotNamesAreNotReused`); a replay is postponed offline and rebuilds from the snapshot afterwards; the state's
  new fields survive encoding and an older row. *Session* ("Store reset: the session", real sessions, both kinds of
  reset — the transport saying so, and a store merely emptied): nothing uploaded unasked, locked or not, new edits
  included; a store that never held the account publishes; after the call a brand-new device enrols and reads every
  vault, a deleted vault and a trashed item as such; a stale plan, a locked vault and a revoked device are refused;
  two devices in either order converge; an offline device returning is asked and merges; a deletion made before the
  reset is not undone; a shared vault is refused by name and does not keep the question open. *Screens* ("Screen
  models: after the sync storage was reset"): the notice and headline, the question's wording (counts, deleted and
  shared vaults), Not Now, Upload Again, a stale question renewed, a lock dropping the question, the refusals, and a
  success notice that asks only after the vaults the upload was for, so a shared vault waiting for its key does not
  hold it back (SR28, `successAsksOnlyTheUploadedVaults`).
  *Automatic syncing* ("Automatic sync outcome"): at a reset store, of either kind, every sync the policy starts is
  a failure it backs off from, and no number of them uploads anything or starts the store again.
  *Adversarial*: "sync log" (`AdversarialSyncStoreResetTests`: an emptied store with a replay planted in the state
  file; a device's own objects deleted one by one; resets repeated after every upload; a store rolled back to an
  older copy; a whole-log vault with a judge asked to hand on), "sync with real keys"
  (`AdversarialVaultStoreResetTests`: nothing put back unasked under either kind of reset; a reset only claimed;
  repeated resets reusing no name; an old copy of the store put back; the quarantine and an unpublished deletion; a
  shared vault never uploaded from one member's device; a lock while the store is started again, and an upload
  stopped part-way, which asks again until the device has handed on: SR21, `lockWhileStartingAgain`,
  `uploadStoppedPartWay`; and a restore onto other hardware, whose device move keeps what the installation knew, V49:
  into a store the person emptied it asks and publishes nothing, then hands on everything on the yes,
  `restoredIntoEmptiedStoreAsks`; a never-synced installation restored publishes, `neverSyncedRestorePublishes`; an
  upload stopped part-way before the backup still asks after the move, `interruptedUploadAsksAfterMove`; and the upload
  is refused while the move is incomplete, V51, `reuploadRefusedDuringMove`, and while this device's own key cannot be
  read or is absent, V70, `reuploadRefusedWhileTheKeyIsUnreadable` (which also reports the key beside the question,
  `ownDeviceKeyWait`) and `reuploadRefusedWithoutAKey`, or while a registration is under way, V72,
  `reuploadRefusedWhileRegistering`; once the moved installation has handed
  on and that snapshot was collected, a later reset another device answers ends here without asking, V52,
  `movedThenHandedOnAsksOnlyOnce`) and "account enrolment and device registry"
  (`AdversarialAccountStoreResetTests`: no account on an emptied store until the person says so, then enrolment; a
  revoked device cannot answer and stays revoked; a password change survives). The signed state's layout where a
  restore's entries and the reset's fields meet is pinned byte for byte, failing for a layout that kept the pre-merge
  form verifying ("Sync state authentication", `restoredAndResetFieldsApart`, V55). `LongRunningSyncSimulationTests`
  resets the store mid-run and still converges; in runs 1 and 2 every device publishes before the first reset, so each
  finds its own objects missing at its first sync after one, the first such suspicion to end is ended by a person's
  answer, and the check that someone was asked and answered holds for every seed; run 3 first resets the store once a
  device has merged the others' streams and published nothing, which is not asked and may end their suspicions with an
  ordinary snapshot, and checks there that the devices converge and lose nothing. Mac only,
  over a fake database: "CloudKit transport" (the zone recreated by `startStoreAgain` alone, left alone when it
  exists and found by a zone fetch and a one-record `BEGINSWITH` query, never `TRUEPREDICATE` (SR20), deleted first
  after a key reset that only the records answer, the zone's metadata still fetching as the fake now models it (SR26),
  under each of three readings of how a query reports the reset, for every query, only one asking for encrypted fields,
  or per record (`ResetReporting`, SR29), saved even when that deletion finds no zone (SR20), nothing decided on a probe
  query that fails after the zone fetched or on an empty zone (SR29), nothing created offline; each operation that
  missed the zone just before another made it goes on, and one whose zone is gone again is a reset and makes none, the
  same rule as "Sync store marker" holds on Linux over `HeldSyncStoreMarker`) and its adversarial suite
  (a faked reset repeated; no deletion of a zone that answers; a zone another device started again between the two
  looks, and a reset flag the second look contradicts, are not deleted, SR30; a reset reported per record stops a
  listing, SR29). "Pending downloads" (`PendingDownloadsTests`, portable, runs on Linux): a version download is asked
  for once while it waits and at most the capacity at once (R20). Not covered: a vault too large for one snapshot
  (`ReuploadRefusal.tooLarge` needs 64 MiB of records), CloudKit itself, and the SwiftUI alert.
- **"Adversarial: Apple adapters: CloudKit transport"** (`AdversarialCloudKitTransportTests`, Mac, over the fake
  database, which keeps each query it does not understand: both CloudKit suites assert after every test that there was
  none). A1 as the CloudKit store: records whose `name` disagrees with their ID, or whose names are outside the
  layout, are not listed and are refused when fetched; a payload in a plain field is never read, two payloads are
  refused, an oversized one is refused; a listing over the cap, or one of endless cursors of duplicate or invalid
  records, ends in `listingTooLarge`; one record with a missing asset is refused alone and the device still publishes
  (AD4); a stated wait of years is held to the policy's maximum backoff; a refused create is `objectExists`, and no save
  ever uses an overwriting policy. "CloudKit transport" adds the person's deletion of the zone (a reset, never
  recreated) and an unreadable marker (counts as seen). The fake reads the query rather than evaluating it (AD9).
- **"Adversarial: sync log"** gains, portably, one unreadable object (`objectUnreadable`) in another device's stream:
  refused alone, the stream waits, and the device publishes (AD4).
- **Not adversarial, Linux:** "Automatic sync outcome" (a vault throttled is a throttled sync, and one sync asks the
  transport once; the longest wait wins; sharing failures count), "Sync transport failures" (`transportStopped`), "Sync
  store marker" (with what a missing store means, for one seen, unseen and unreadable).

### 6.11 Manual cases (real devices)

What no runner can check is written down as cases a person runs, in `docs/manual-tests/` (one file per area, each
case a heading and numbered steps whose **Expected** lines are the checks): Face ID and Touch ID with the Secure
Enclave, what the Keychain keeps on one device and a restored backup does not carry, exported files and the
`.watchwordbackup` type as the Files app and Finder treat them, the Emergency Kit on paper, what the keyboard does to
what is typed into an item (`item-editor.md`), what the app switcher shows, the camera scanning a vault sharing code on
iPhone and iPad (`camera-scanning.md`: the permission,
the live camera only, a code that is not Watchword's, the stand-in absent from a release build), and a vault sharing
code session between two people (`vault-sharing-code.md`: what each reads and types, a wrong code, the ten-minute
limit, a lock mid-session, VoiceOver reading the digits; it needs the sharing board's production adapter, which does
not exist yet, so until then it runs as far as the cases say). A feature that adds something only a person can check adds its cases in the same pull request;
they are run before a release and after any change to the adapters or screens they name. They are not a gate: no
CI job reads them.

### 6.12 What the band engine keeps in the record store (ADR 0011, change 2)

`02-architecture.md` §6.1, rule by rule. Nothing in production reads or writes the journal or the saved state yet, so
what is checked is the store, the bytes, and what a registration and the session's writes do now.

- *Rule 1.* "Adversarial: signed rows of the record store" (A8), with the account's real signatures: a bit changed at
  every offset of a journal row and of a record of given-up IDs, a byte more or less, a row moved to another vault,
  record, kind, version or device, one signed by another account or for any other purpose: none is signed. A planted
  journal row erases nothing. A sibling's genuine record, and this device's own from before its last new ID, verify for
  no other ID and are not taken over by the next registration. A later version's record is held, never replaced, and the
  registration waits: at 32 IDs, at a byte more and at the 64 KiB bound, and the sync's summary asks for the update,
  where a registration the store refuses is said to be registering and is made by the next sync. "Signed rows of the
  record store" (`WatchwordStoreTests`) has the bytes against a layout written out by hand, and that every signed row of
  another form is held, up to each row's permanent bound. Fuzz: `journal-row`, `given-up-row`.
- *Rule 2.* `BandStateRowsContract`, over the in-memory store and the database: rows come back whole and in order; no
  deletion on record is replaced unasked, or taken out but by its bytes; a refused change, and a write that fails at the
  journal or at the state, leaves the records, the journal and the state as they were; two parts of a state are read
  from one save. Each obligation also over a store that breaks it ("Band state rows contract"). `RecordStoreContract`
  has the record of given-up IDs (`keepsTheGivenUpUnlessTold`) and the kit's confirmation
  (`keepsTheKitConfirmationUnlessTold`).
- *Rule 3.* "Device identity during a write" (`WatchwordKitTests`): each of the person's writes reaches the store after
  a registration gave the installation another ID, and lands under the new one, once, and is received by another device;
  one over a row the registration wrote again is refused with nothing lost; a second new ID, another writer's conflict
  and a lock each end it. A password change, following one and a revocation are refused whole and done when asked for
  again. A kit confirmed during each whole write of the account row stays confirmed, in the store and in the session.
  What the session holds of the account after a write: an answer another write overtook, one that could not be read, a
  write that returns last or after an erasure, and what was derived from the row before it (the registry, the key a
  registration signs with, the key of the local records). A registry evaluated between a change of credentials and its
  anchor, by a caller with the old row or one that could not settle the step: after a lock the new password opens the
  account. Nothing is written to the Keychain for an account erased meanwhile. *Not tested:* sharing a vault, accepting
  an invitation and removing local copies across a registration. Every session of the test support runs over
  `IdentityCheckingRecordStore`, which fails a commit that names no device ID. The adversarial suite has the record of
  given-up IDs: written with and without syncing, added to by a second registration, kept by every other account write,
  and written together with the new ID or not at all.

## 7. CI implementation

Workflows live in `.github/workflows/` (see `ci.yml` and `security-nightly.yml`). Every step after checkout and Xcode
selection is a `mise run` task (`mise.toml`, `mise-tasks/`), so each job below reproduces locally with the task named in
brackets; `mise run check` runs all of them but the app tests (its `test` also checks every adversarial suite ran, so it
skips the separate adversarial run) and `ci:swift-version`, which is about CI's compiler and not the code. Every macOS
job uses the one supported toolchain, Xcode 27.0 (Swift 6.4) on `xcode-27`, and the `linux` job the same release of
Swift for Linux.

The Mac jobs (`package-tests` and `app-tests`) are left out of a run that shows they could report nothing new (a ready
pull request that changes documents only, over a tested commit of `main`; a push to `main` of a tree that was tested,
over one that was too) and of a draft pull request's run, which cannot let anything merge. The first two also need the
last scheduled or dispatched run of `main` to have passed. Every Sunday a scheduled run on `main` has all of them.
`08-repository-hardening.md` §5 has the rule, the evidence each case needs, and who sees that run fail.

- `plan` (`Plan`, Linux): decides that, from the event and the API, and says why. Whatever it cannot show runs
  everything. Its inline script is tested by `test:scripts` [`Tests/ScriptTests/test_plan_job.py`].
- `linux` (`Package tests (Linux)`, `ubuntu-24.04`): the portable package on Linux, over swift-crypto's BoringSSL and
  with the SQLite `mise.lock` names, without the Apple adapters: that its Swift is the pinned release and mise's own,
  the dependency tripwire, the build, the tests (the SQLite stores' and contracts' among them, and "SQLite version",
  which fails on any other library), the security suite as a step of its own (so that a regression in it is visible as
  its own red step; it fails if any area's suite is missing, any of its tests skipped, or any failed: a failed test is
  re-run once, alone, for diagnosis only, `adversarial-flaky-tests.txt` names one that then passed, and the job fails
  either way), the strict build, which is the one place the Linux-only branches of `SecureMemory`, `CSQLite`'s included,
  are compiled with `-strict-memory-safety`, and the one script test that compiles Swift [`ci:swift-version`,
  `audit:dependencies`, `audit:portable-core`, `build`, `test`, `test:adversarial`, `build:strict`,
  `test:scripts --only-compiler`].
- `package-tests` (`Package tests (Xcode 27 / macOS 27)`): `xcode-27` (macOS 27) with Xcode 27.0; every package gate
  that needs the Apple toolchain, in one job. It checks that Xcode's Swift is the release Linux is pinned to, runs the
  dependency tripwire, `swift format lint --strict` with the repository `.swift-format`, `swift build -v` and
  `swift test --parallel --enable-code-coverage`, fails unless both test frameworks and every adversarial area's suite
  executed tests and no adversarial test was skipped (this is the security suite's one run on macOS, with the suites
  only an Apple platform builds; a test that cancelled itself with `Test.cancel` would be read as passed, so
  `audit:unsafe` refuses one), builds with `-strict-memory-safety` and `-warnings-as-errors`, runs the
  unsafe-confinement tripwire, and uploads the log and coverage report as artifacts
  [`ci:swift-version`, `audit:dependencies`, `lint`, `build`, `test --coverage`, `build:strict`, `audit:unsafe`].
  On either platform an unfiltered `test` also fails unless every suite that only this platform compiles ran a test and
  skipped none, by the run's xUnit files (`mise-tasks/test/required-suites.txt`; the adversarial ones are in
  `adversarial-suites.txt`), so a guard that compiles a file out where it should run, or a disabled test, is a failure
  and not fewer tests. The same holds for the contract runs (`contract-runs.txt`): each prints a line, and `test` fails
  if a listed one is missing or an unlisted one appears, if the obligations a run declares differ from the list, or if a
  type in `Sources/` or `Apps/` conforms to a port with a contract and has no entry where it compiles. The list names
  the one test that needs a signed process and may be skipped, in "CloudKit
  transport", and no other may be. `test:scripts` compares both lists with the suites
  `Tests/` declares, so a line deleted from either fails there, and `audit:mise-lock` holds "SQLite version" to its
  exact code. On a Mac it then reads, with `otool -L`, that the test bundles load the system's SQLite and no other
  (`mise-tasks/system-sqlite.sh`). A failed test is re-run once, alone, and each test that passed
  only then is reported as the app tests' retry reports one (a `Flaky test` annotation, a "Flaky tests (passed only on
  retry)" section in the job summary, `flaky-tests.txt` in the artifact, beside both runs' logs and xUnit files). The
  job passes on such a pass only for a test `mise-tasks/test/known-flakes.txt` names with the branch or issue fixing
  its root cause, for 14 days from the entry's date (`added=`, or a `renewed=` with its reason); any other fails it
  with an error saying to fix the test or list it, and an adversarial test always
  fails it: its re-run is diagnosis, never a pass, and the list refuses one (`known_flakes.py`; a list that cannot be
  read or parsed is an error, never an empty list). So a new flake blocks the pull request that met it, and the
  retry is relied on only for tests whose fix is under way. The package tests aim to be deterministic (seeded
  randomness, an injected clock, no sleeps), but a month of runs found four that flake, each a bug to fix at its root
  cause. The re-run
  (`mise-tasks/test/rerun.sh`, `rerun.py`) selects exactly the failed tests by the identifiers in the xUnit files
  `swift test --xunit-output` writes (Swift Testing's console names a test only by its display name), each filter
  anchored on module, type and function; it re-runs nothing when it cannot account for the whole failure (a Swift
  Testing run that did not finish, failed tests the console counts and the files do not name, a target swift's closing
  note says reported failures with no failed test of it named, no named failure, or more than 20), and a second
  failure, a retried test missing from the re-run or skipped there, fails the job. The framework and suite gates read
  the first run: an adversarial suite that failed there is an error whatever its re-run showed (the re-run's pass is
  printed as diagnosis), as is one missing, skipped, or reported two ways. Both toolchains CI ran then wrote the
  Swift Testing xUnit file the re-run needs (Xcode 16.4 has since been dropped): at b7aedac, `Package tests (Xcode 16.4 / macOS 15)` (job 147301930680) and mac-run
  48014824309 (Xcode 16.4), and `Package tests (Xcode 27 / macOS 27)` (job 147301930652, Xcode 27.0, log lines
  70807-70808), printed `xUnit file written: test-output.xunit.xml` and `xUnit file written:
  test-output.xunit-swift-testing.xml`; a toolchain that wrote none would not re-run a Swift Testing failure, which
  fails closed. The re-run itself has run for real only on Linux (Swift 6.4.1, a package with a failing-once test of
  each framework and an adversarial one, merge-gate review of PR #26, round 4): it is unverified on macOS until a
  macOS `package-tests` leg runs it at this branch's head.
- `scripts` (`Scripts and audits`, Linux): the script tests, all but the one that needs a compiler
  (`Tests/ScriptTests`, Python `unittest`): `screenshots-index.py` over made-up exports (a complete set; a missing,
  blank or non-PNG picture; a tour that stopped; the wrong appearance; names, captions and paths a test run should
  not be able to smuggle through; the BMP reader), the `app:screenshots` task with stand-ins for `mise`, `xcrun`
  and `sips` (what it writes, announces and summarises when a capture fails), and the two inline scripts of
  `screenshots.yml`, read out of the file and run against a stand-in `gh` and `curl` (who can start a capture, what
  the comment job will and will not post or link, and which comment it will overwrite). Since the audit of
  2026-11-17 (`06-adversarial-review.md` §Z) the script tests also hold the supply-chain gates themselves, each run
  as it is in a scratch directory: `audit:actions` over every spelling of `uses:` a grep did not read; the
  adversarial-suite check over logs in which a suite is missing, skipped, or named only inside another's name;
  `audit:mise-pins`; `install-mise.sh` with a tarball that is not the pinned one (refused before anything of it is
  unpacked) and the settings it leaves for the rest of the job, as a whole; `audit:mise-lock` over a lock whose Swift
  entry is only a URL, names macOS or disagrees with the pin, or that holds a kind of table the audit has no rule for;
  `ci:swift-version` with each platform's banner, and with a Swift that is not the one mise installed; `ci.yml` as a
  whole (`test_ci_workflow.py`: what each job runs, under which condition and with how much time; that no checkout in
  any workflow leaves the job's token behind; that nothing but `install-mise.sh` changes how mise installs; that every
  script-test module runs in one job, asked of `test:scripts` itself; and that no Swift file, manifest or
  `Apps/project.yml` names in a string a document that a pull request may change alone); every gate of
  `cloud-verify.sh`; the
  dependency tripwire with a stand-in `swift` (the `Apps/project.yml` allowlist over each
  planted bypass, and a manifest that reads its environment or leaves Swift 6 mode); the check of the core's sources over
  a small checkout with a directory of every class (`test_portable_core.py`: every form of each rule and what is no
  finding, comments and strings between them; a target, a directory or a source path of the Xcode project with no class;
  what the message says of a listed line that moved, was copied, reworded or taken out); the app tasks with a stand-in
  `xcodebuild` that checks packages out with real git (no build unless the checkouts are the pinned commits,
  unchanged; every call given the source-packages directory; a Release product holding a Debug-only marker; the retry
  of a failed app test and the report of each test that passed only on it, from a result-bundle tree and xcodebuild's
  output together, failing where they disagree, where either cannot be read or is in a form it does not know (every
  combination of a tree that is missing, not JSON, empty or of an unknown node type with an output that is missing,
  empty or names no XCTest result, and the review's `Attempt` nodes, each unknown type named with its place in the
  tree; a skipped test and an expected failure, the two node types the newer schema adds, read; a failure followed by
  a skip, an expected failure or a run with no result, in the tree and in both forms of the output, reported, a skipped
  retry or one with no result refused listed or not and an expected failure refused unless listed, and a skip one
  source misses failing as a disagreement), and on a retried
  pass the known-flakes list does not name or names past its date, with `--no-retry`, `--repeat` and `ci:gate
  --repeat`); `test` and `test:adversarial` with a stand-in `swift` that prints a run's output and writes its xUnit
  files (the re-run selects exactly the failed tests and does not widen to the caller's filter, a pass only on the
  re-run reported three ways and counted only for a
  listed test whose entry is in date, never for an adversarial one, listed or not, a list that cannot be read, a
  second failure, a test
  skipped or missing on the re-run, and each failure the re-run must not paper over: a crash, an unnamed failure, a
  stale file, a target with failures and no named test, too many; the adversarial-suite check across the re-run; the
  checked-in list parses (judged at its newest date: a test does not go red with the calendar, the audit does), every
  line's date is checked and `audit:known-flakes` fails on an entry past 14 days; no bytecode written beside the
  scripts;
  `test:long` runs once); `test:mutate` with a stand-in `swift` in a made-up repository (each
  status and the exit status for each, the baseline on every run, every mutant starting from HEAD in a reused slot,
  slots kept warm for the next run, shared by worktrees and never by two runs, lock files kept across a clean, a slot
  that will not build HEAD an ERROR, one built with other flags built again from empty, the checkout unchanged and the
  results allowed inside it, the slots back at HEAD after a SIGTERM, `--clean-slots`, a kill only for a failed test of
  the filter named in the xUnit files (a crash SwiftPM names as a test's failure is one; an unnamed crash, other tests,
  a known flake or a timeout are not), verdicts from real `swift test --parallel` output of Swift 6.4.1 for XCTest-only,
  Swift-Testing-only and empty filters (a passing XCTest-only run, whose console names no test, survives; one that
  passes fewer tests than its baseline is an ERROR), the slots' private directory (a link, mode 770, another user's, or
  under a directory others can write, refused), the review's round-2 demonstrations (a slot checkout or `.build` linked
  to the checkout's, which emptied `.git` and `.build`, now left alone; `--results` on `.git/config`, an ignored file, a
  file outside the checkout or a link, now refused; no directory removed but a slot; a removal that fails reported, exit
  1), and unmarked slots left alone; round 3's: a logs directory whose marker `test:mutate` did not write (the review's
  empty marker in a directory of the person's own) left alone, and the results' temporary file its own and never left
  behind; round 4's: mutants `a` and `a-swift-testing` on real output, two at a time, each judged and kept from files
  of its own (`mutant-<n>-<name>.*`, n its place in the file), and names equal ignoring case refused); and
  `cloud-setup.sh` with stand-ins for `curl`, `mise` and the toolchain (every install is locked; a Swift that is refused
  leaves none on `PATH`, tries nothing else and is reported to the session, and so is a SQLite that is refused). Which
  SQLite a build uses, and that it takes no package version but `Package.resolved`'s, is held in
  `test_swift_sqlite.py`: `mise-tasks/swift.sh` with a stand-in `swift`, on Linux (the
  isolated directory, its flags, a missing or changed library) and on a Mac (the trap `sqlite3.pc`), and every script of
  the repository, none of which may run `swift build`, `swift test` or `swift run` itself; and in the audits' own tests,
  which fail if their one exception for `CSQLite` widens (another system library, another dependent, no Linux condition,
  other contents, another file that names the module, a conda package without its checksum or for another platform). The
  tests also compile the fuzz fallback's time rules with `swiftc` beside a stand-in target on a
  fake clock (§6.8; the one module that needs a compiler, so it runs in `linux`; without a flag and without a compiler
  it is skipped, except under GitHub Actions), and
  run `ci:gate fuzz` against a stand-in `mise` (the failure summary carries the lines that name a slow or hung input,
  and those that sort the targets into findings, refusals and crashes). The job then runs the audits that need no
  compiler, the last failing on a known-flakes entry more than 14 days old [`test:scripts --without-compiler`,
  `audit:actions`, `audit:mise-pins`, `audit:mise-lock`, `audit:unsafe`, `audit:known-flakes`]. No CI job runs the
  script tests on macOS, whose bash is 3.2 and `python3` Xcode's 3.9; `mac-run.yml`'s `lint` gate does.
- `app-tests`: `xcodebuild test` for the macOS app and the iOS simulator on `xcode-27`: one leg for macOS, and the
  iOS UI tests split over four legs that run side by side, because one simulator running them all took longer than a
  job may: the tour; `ImportExportTests`; `VaultSharingTests` and `DeviceRevocationTests`; and the rest (the other
  three groups skipped, so a new class lands there), each passed to `app:test` as comma-separated `--only-testing` or
  `--skip-testing` identifiers, each with a job limit of its typical total (a build, the simulator's boot and its tests
  at their typical durations) plus headroom, not of the sum of its tests' allowances (§5.2). The last leg
  also makes the AutoFill Settings attempt, marked `continue-on-error`. The macOS leg and the `ImportExportTests` leg,
  the two with room, also build their app's Release configuration (`app:release`, below). An iOS leg boots its
  simulator and waits for the boot to finish (`simctl bootstatus -b`) before testing, because a UI-test runner
  started on a half-booted device dies before any test runs, and then switches the simulator's accessibility on
  (§5, "Nothing slow inside XCTest's start-up wait"). When a leg fails, `app:diagnose` prints its
  result bundle's summary, runner logs and crash reports into the job log, and last of all each failed test's
  failure messages and last 30 `STEP` lines (from `app:test`'s copy of xcodebuild's output and the runner's own) and
  one line, `UI-test summary: N passed, N failed: <names>` (`diagnose-summary.py`, tested by `test:scripts` over
  made-up summaries and logs). A failed test is retried once (`-retry-tests-on-failure -test-iterations 2`), and every
  test that needed it is reported: a `Flaky test` annotation, a "Flaky tests (passed only on retry)" section in the
  job summary, and `TestResults/flaky-tests.txt` in the leg's uploaded artifact (`flaky-tests.py`), beside the raw
  tree it was read from (`<platform>.tests.json`, as `xcresulttool get test-results tests --compact` printed it) and
  `xcresulttool-version.txt`, so the parser can be checked against a real run's output on any machine. An iOS leg's
  log and artifact also have what the app did in each pause of about 30 s or more (`iOS.stalls.txt`; §5, "A pause
  records itself"). The leg
  passes on a retried pass only for a test the known-flakes list names, in date (as `package-tests` above). The
  report is the union of the tree and xcodebuild's output, and the leg fails where they disagree about a test both
  mention, and where either cannot be read or is in a form the report does not know: one real retried run has gone
  through both parsers (Mac run 48253798933, macOS on Xcode 27, which both read correctly), too little to trust either
  alone, and what the readable one shows is still reported. A run xcodebuild failed in which neither source names a
  test (a scheme that did not compile, a runner that died bootstrapping) is not a flaky-test question: one plain line
  says so, with no annotation, and the leg fails on xcodebuild's status (merge-gate review of PR #26, round 7). A
  source names no test only in a form the report knows (no tree printed, or a known tree holding no test suite, case
  or run; an output with no line of any test's activity), so a run that did run tests and whose format changed still
  gets the errors, as does every run xcodebuild passed. A test needed
  the retry when it has a failed run and a run that did not fail, whatever that was (passed, skipped, an expected
  failure, any other result): only a failure makes a second run, so each is reported (merge-gate review of PR #26,
  round 4: a failure then a skip was in neither report). The list excuses only a retry that passed or ended as an
  expected failure: a skipped retry (or one with any other result) is no evidence the test passes and fails the leg,
  listed or not, as the package re-run fails a test skipped on its re-run. On macOS the retry
  probe (Mac run 48253798933, Xcode 27) showed both: each retry was two `Repetition` nodes with these results, its
  `failed (`, `passed (` and `skipped (` lines matched the readers, and the leg reported the retried pass as unlisted
  and failed the skipped retry. Unverified on iOS until a simulator run retries a test: that its tree has that shape and
  its lines (a skip's `skipped on '` included) match; and until an `app-tests` leg
  passes at this branch's head, that its output names XCTest results in a form they know (if not, the rule that an
  output naming none fails the leg fails every leg, closed). The tree's
  node types are those of Xcode's published schemas for `get test-results tests` (16 in 0.1.0, 18 later: "Skip
  Message" and "Expected Failure"), taken from third-party copies of the schema because no real tree of this
  repository's could be reached when the list was written; every leg prints the tree's node types and skeleton to its
  log. The first real tree read, the macOS retry probe's (Mac run 48253798933, Xcode 27), held only listed types; the
  list is unproven on iOS until the simulator legs pass with it. A flaky test
  is a bug, fixed at its root cause and checked by repetition with
  no retry (`app:test --repeat`, or `mac-run.yml`'s `repeat`). A retry can double a failing test's time within the
  leg's limit. The package tests re-run a failed test once too (`package-tests` above). The job no longer skips: a
  missing `Apps/project.yml` fails `app:generate` [`app:test macos`, `app:test ios`]. The macOS scheme includes the app-hosted
  `WatchwordKeychainTests` bundle, unentitled. It builds `WatchwordKeychainContractTests` beside it and does not
  run it: the bundle is in the scheme's build action and not among its test targets, so a change that stops it compiling
  fails this leg, and the leg's results do not name it. Running it is local only (`app:test-keychain`, §6.2), because CI
  has no provisioning profile.
- The Release configuration, a step of two `app-tests` legs: both apps, macOS and the iOS simulator, in the
  configuration nothing else compiles before a release. The task fails on a build error and then if the app bundle or
  its embedded AutoFill extension contains the text of a Debug-only UI-test facility (`--uitest`,
  `WATCHWORD_UITEST_PASSWORD`, the Settings sections and the "Lock now" button): the evidence that the `--uitest` switch
  of §5 does not ship. Each marker must still be in the sources, and a script test holds that each is used only inside
  `#if DEBUG`. The same search must find one literal the app always compiles in (the positive control), or it has shown
  nothing. It fails too unless the app itself loads SQLite, and it and its extension only the system's (ADR 0012). Each
  architecture is taken out of each binary and read alone; the script tests' `otool` shows one half of a universal
  binary whatever it is told, as LLVM's does [`app:release macos`, `app:release ios`].
- `release.yml`, on a version tag (ADR 0013): its two inline steps run as they are in the file against a stand-in `gh`
  (a tag that is malformed, moved or not on `main`; checks red, absent, unfinished or another workflow's; a version not
  above every release; an environment with a reviewer besides the owner, another rule or a bypass; a digest that does
  not match; a release that exists, or that GitHub does not call immutable), and the file is held to its shape: which
  job has which permission, environment, secret and checkout [`Tests/ScriptTests/test_release_workflow.py`]. The command
  in `README.md` asks for the workflow, the tag and the commit, and never without a commit [same file].
  `review-release.sh`, which the owner reads before approving, runs on a real repository that an account with write
  access has worked on: a release called `zzz` on the same commit, a rejected version, a deleted run that would hide a
  revert, branches and tags called like `main`, `origin/main` or the last version, `.gitattributes`, control characters
  and settings of the owner's that would hide a line, every changed path in exactly one part, and each case that has to
  end in `REJECT` or `STOPPED`, with what each such message tells the owner and the one answer it offers, and the
  owner's answer refused where GitHub shows a rejection or a run without an approval [`test_review_release.py`].
  `distribute.py` runs against stand-ins for Apple's tools and App Store Connect, `openssl` aside, which is real: a
  missing or wrong secret, a key written before the app has passed, a zip with an entry that is not a plain file of the
  app, a profile or certificate that does not fit, an entitlement or executable too many, a signature that codesign
  reports otherwise than asked, every command written out, a rejected notarisation, an upload that fails with exit
  status 0, removal of the material after each failure, and no secret and no workflow command in any output
  [`test_distribute.py`]. `app:archive` runs against a stand-in `xcodebuild`, and refuses a Debug-only marker or another
  SQLite as `app:release` does [`test_app_tasks.py`]. The app icon is compared with what its script writes
  [`test_app_icon.py`], the one set of files besides Swift and the spec that `audit:unsafe` admits under `Apps/`, by
  whole name, as plain files and PNGs. The same audit refuses a link or submodule anywhere, and two paths that differ in
  capitals alone [`test_unsafe_tripwire.py`]. `audit:mise-pins` refuses every other place mise would take configuration
  or a task from [`test_audit_tasks.py`]. None of it shows that Apple's tools behave as the stand-ins do.
- `security-nightly.yml`: scheduled fuzzing, long randomised sync simulations and the action pinning audit again
  [`fuzz`, `test:long`, `audit:actions`]. The fuzzing runs twice: on macOS against what ships, where Xcode's toolchain
  may have no libFuzzer and the task then mutates blindly, and on Linux (`fuzz-linux`), coverage-guided, with
  `--require` so that it fails rather than fall back. The long run is two jobs with one seed, the run's ID. Every long
  suite runs in exactly one of them, and each is expected to end within half its limit, so that a slow runner or a
  grown test shows in the times before it stops the job:
  - `long-adversarial` (macOS, `test:long --without-sync`): the adversarial target, the vault simulation and the
    membership forks, over the cryptography and SQLite that ship. On `xcode-27` they took 12 minutes on 2026-12-21,
    after 6 of build; the slowest of each on the nights measured come to 21 minutes together. The limit is 60.
  - `long-sync` (Linux, `test:long --only-sync`): the merge's exhaustive histories and laws and the sync simulations, over
    fakes. Not covered at this depth: the merge and the engines as Apple's compiler builds them, over Apple's
    Foundation, which run only at a pull request's depth, in `package-tests`. Unoptimised, on a macOS runner, they took
    80 to 106 minutes, and the one job there was reached its limit of 120 on five nights in December 2026. They are
    built with `-O` (assertions kept): on one Linux machine the longest exhaustive check then took a quarter of the time
    and the simulations a seventh. That check, `twoDevicesInConflict`, is one serial test and takes about 10 minutes
    there, and the whole half took 28 on that machine's four cores while they were shared with other work, so the job is
    expected to take 20 to 35 minutes with its build. The limit is 90.

  Each half fails unless every suite assigned to it ran, by name (`mise-tasks/test/long-suites.txt`, and
  `adversarial-suites.txt` for the first), and if any test was skipped: a suite whose tests are all disabled is reported
  as passed. `test_package_retries.py` holds that list to every long suite in the tree and each half's filter to its
  lines, and refuses a long XCTest class, which the Linux half's runner would not start; `test_ci_workflow.py` holds the
  jobs to the two halves and their limits. A seed replays on the commit of the night it comes from: which values a test
  draws from it is the test's code (the AutoFill harness adds it to a seed of its own).
- Mutation checks are not a CI job: a fix names the mutants its tests must kill (`CLAUDE.md`, "Fixes"), and they are run
  with `mise run test:mutate <mutants.json>` [`test:mutate`], each in a copy of HEAD in a private directory of the
  user's cache, never by editing a checkout (a run interrupted mid-mutant once left a mutant in a real worktree). Every
  filter is first run unmutated, so a filter that fails without the mutant never records a kill, and a kill is a failed
  test the filter selects, named in the run's xUnit files and not a known flake. Results are KILLED, SURVIVED,
  BUILD-FAILED (the compiler's refusal, not a kill), TIMEOUT (a hang with no failed test named) and ERROR (a `find` that
  does not match exactly once, a filter that ran no test, a failed baseline, a crash no test is named for, a failure
  only of other tests or of known flakes, fewer tests passed than the baseline did); a crash SwiftPM records as a
  selected test's failure (XCTest under `--parallel`) is a kill, since that test passed on HEAD. The run exits 0 only if
  every mutant was KILLED (`--report-only` reports without failing). The checkout's `git status` and the mutated files
  are checked unchanged, and the copies (slots) are put back to HEAD on exit or interruption and kept warm for the next
  run, shared by the repository's worktrees, so after a slot's first full build a mutant costs an incremental build and
  its tests; `--clean-slots` removes them. The tool removes and writes only what it made: its slots live in a directory
  only the user can write (mode 0700, refused otherwise), it removes or resets only a slot it marked whose checkout and
  `.build` are real directories, creates files without following links, removes no directory but a slot, writes its
  results only to a new file or its own earlier one and never in a git directory, and refuses a slots directory that is,
  holds or is inside the checkout, its git directory or a worktree (`mise-tasks/test/mutate.py` has the rest, and the
  measurements behind the default of half the cores).

- `required` (`Required checks`; `Draft checks` for a draft and `Branch checks` for a pull request into a branch other
  than `main`): needs every job above and fails unless each succeeded, or `plan` succeeded and left the Mac jobs out and
  each is listed as skipped. Branch
  protection requires this one check (`08-repository-hardening.md` §5), so every job above blocks a
  merge, including every app-test leg, and a runner bump or a regrouping
  that renames a matrix leg needs no protection change. Legs are judged one by one from the API listing of the run
  attempt's jobs, not from `needs.*.result`, which read `success` for a matrix job with a leg cancelled before it ran
  (`06-adversarial-review.md` Z119); a leg not finished, not listed or not expected fails it. Its inline script is
  tested by `test:scripts` [`Tests/ScriptTests/test_required_checks.py`].

- `screenshots.yml`: not a gate. On the `screenshots` label (and each push while a pull request carries it), a
  same-repository head commit whose message has a line that is exactly `[screenshots]`, or a dispatch, it runs the
  screenshot tour (§5.1) on the iOS simulator and macOS, uploads each set and its one-PNG contact sheet as
  artifacts, writes the index to the job summary, and creates or updates one comment on the pull request linking
  to them [`app:screenshots ios`, `app:screenshots macos`]. Its controls are in `07-supply-chain.md` §3.2, and its
  two inline scripts are tested by `test:scripts` in the `scripts` job. It is not part of `required` and must not be
  added to branch protection.
