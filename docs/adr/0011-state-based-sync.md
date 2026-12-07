# ADR 0011: Sync exchanges each device's joined state in a fixed set of band files, not a per-device log

Status: proposed. Date: 2026-12-02; owner decision recorded 2026-12-07; revised 2026-12-07: banded files; no read-only
or administrator-only naming; a restore registers a new device ID; retired device IDs' bands may accumulate, and an
administrator may clean them up. Drafted at the owner's request from the proposal the owner agreed to have written up;
nothing here is implemented in the app; phase 1 of the prototype is built beside the log engine (Prototype plan, "Phase
1 status"). Figures marked as estimates are estimates, and judgements are marked as such.

**Owner decisions (2026-12-07).**

- **Every member of a shared vault is fully trusted.** A member may write anything a member can write, and nothing a
  current member wrote is ever taken out again. Removal and departure take effect from the key rotation onwards and are
  not judged retroactively. This settles decision 3 below and the questions it left open: the laundering residual and
  A4's and A5's weaker positions are accepted, as 1Password's file-synced vaults accepted them (one trust domain per
  vault password).
- **No read-only access and no administrator-only naming.** Both are removed, not kept as rules of the user interface:
  every member may write, and any member may set the vault's description (decision 4). Administrators remain, for
  membership only. The PRD is amended with this ADR (F4.1, F4.5, F4.7).
- **Banded files.** A fixed number of files group the records, as 1Password's OPVault did (decision 1).
- **A restore registers a new device ID** (decision 2, variant (c)): each device keeps its hardware-bound key,
  `ThisDeviceOnly` as today, which leaves the Secure Enclave plan open.
- **Retired device IDs' bands may accumulate for now**, as long as a sync's cost does not grow with them beyond one
  listing entry each; an administrator may clean them up (decision 1, "Retired bands").

## Context
Sync was built as a per-device, append-only, numbered log on a store we do not trust (`02-architecture.md` §7.1, §7.5;
PRD F7.2), and around it grew the review that is now `06-adversarial-review.md`: 27 audit rounds on the security branch
(PR #23, rows Z1 to Z279) and nine merges into the hygiene branch (PR #22, rows V38 to V75). The rows show where the
cost is. It is not the merge.

**The merge is already a state-based CRDT.** `ItemMerge.merge` over `ItemState` is a join (commutative, associative,
idempotent on whole items and on any metadata), every update contains the version it was made on, and
`LongRunningItemMergeLawTests` and `LongRunningItemMergeExhaustiveTests` check both on random and on every small history
(`10-sync-correctness.md` §2–§7). The one exception is stated there: erasing a covered version whole is not a join (§5),
and what holds instead is safety (no unseen edit erased) and convergence once every kept row has been delivered.
`VaultMetadataMerger` (a last-writer-wins register on the choosing write's stamp, §7.7) and `ScanStatusMerger` (a join
of each device's latest observation, §13.9) are joins too. A state-based CRDT needs only that every replica eventually
receives some state containing every update: no order, no sequence, no log.

**Three choices layered around it carry the complexity.** Classified by reading every row of `06` (a keyword pass, then
by hand; approximate, about ±10%, and some rows fall in two classes):

- **1. Sync as a per-device, append-only, numbered log on a dumb folder.** What it brought: sequence numbers and the
  next-number anchor; gaps and "never skip"; forks and conflict copies at one position; snapshots, election, collection
  and acknowledgements; own-stream conflicts and squatted names; the copy budget; whose stream a segment is; the stash's
  snapshot withholding (ADR 0009). Rows: about 90 (36 Z, R1–R21, N8–N20, 8 SR, 5 Y, 6 V). Representative: Z24 (one
  unauthenticated name in a device's own stream muted its publishing), Z32 and Z145 (a rolled-back state against
  collected segments), Z135 and Z149 (collection and the anchor), Z157 (whose a stream is, inferred and attacked for six
  rounds: Z46, Z51, Z146, Z150, Z152, Z155), R11 (copies counted as examined when unreadable), SR4 (a snapshot name
  reused after a reset), N14 (a planted stash row erasing records), V64 and V68 (one name starved by the copy budget).
- **2. A restore onto other hardware gets a new device ID.** What it brought: the move of the old ID's sync state, its
  signed record and retries; the carry and its published bound; chain rows and their backfill; parked deletions; the
  cross-vault deletion hold and its predicate; moves that wait for sharing; Stop Waiting. Rows: about 110 (about 90 Z,
  from Z162 to Z265 with few exceptions, and Z271; about 20 V, from V44 to V73). Representative: Z181 (the move
  recorded, signed, retried), Z191, Z197, Z198, Z204 and Z208 (the carry's bound, three of them Medium, one a regression
  of another), Z200, Z216, Z222, Z225 and Z229 (chain rows; Z222 a regression of Z200 brought by Z216), Z253 (Medium: a
  sync begun locked wrote under a restored store's old ID), V58 (Medium, a regression bringing back Z198).
- **3. A removed or demoted member's late writes judged retroactively.** What it brought: write cuts; the stream index;
  value-by-value judging; the judged basis; take-outs, replays, owed take-outs; held-aside edits holding every deletion;
  the reseal that waits. Rows: about 72: S25, S28, S30–S32, S35–S37, S40–S51, S53, S55–S68 (35), about 30 Z (Z27, Z34,
  Z42, Z54, Z55, Z57, Z120, Z121, Z124, Z136, Z144, Z150, Z153, Z161, Z166, Z258, Z262, Z266–Z270, Z272–Z279), V48, V50,
  V54, V71, V72, V74, V75. Representative: S28 (the rule the cut replaced), S36, S40, S44, S45 and S46 (the cut escaped
  through attribution, erasures, knowledge and claims), S59 and S65 (vouching and the judged head), Z262 (a take-out
  settled away by a replay), Z270, V71 and V75 (publishing and re-encryption waiting on the take-out).

Together that is about 255 of the roughly 620 rows in `06`, and most of the rows from Z162 on. The rows themselves say
how this goes: "Whose a stream was was inferred for six rounds, and each inference was attacked" (after Z161), and, of
the restore's deletion hold, "five rounds of fixes to one mechanism … Each round found a new gap" (the assessment after
Z266). Twelve of the 24 numbered items in the owner's list of open decisions (`owner-decisions.md`, items 2–7, 9, 12,
16–18 and 23) exist only because of choices 2 and 3.

In code: `SyncEngine.swift` is about 2,600 lines (163 KB), `VaultSession+SharingSync.swift` about 1,800,
`VaultSession+RestoredWork.swift` about 930, `SharedVaultState.swift` (stream index and cut bytes) about 660; the
adversarial suite "shared vaults through the session" has about 227 tests, of which about 79 test the restore and about
58 the judge, and "sync log" about 89.

**What any replacement must keep.** Never lose data (PRD F7.6, F7.7) and never prune history (F1.4); the purge removes
only what a person trashed (F1.5); downloading needs no keys and merging does (F7.5); transports carry ciphertext only
(F7.3) bound to its location (SEC2); removal rotates the key and re-encrypts (F4.3, ADR 0007); who may write is a rule
the clients keep, not cryptography (F4.5, as amended by decision 4); iCloud Drive or another file provider as well as
CloudKit (PRD G5, F7.2); A1 can read, withhold, replay, reorder and invent objects (§2) and must not be able to inject
or swap one undetected.

## Decision (proposed)

### 1. State sync in banded files instead of a log
**Bands.** For each vault, each enrolled device keeps exactly N files on the transport, its **bands**, numbered 0 to
N − 1, named `vault/<vaultID>/band/<deviceID>/<index, two digits>`. N is fixed per vault for the life of the format, and
the band format's version states it (format 1: N = 32, below); a different N is a later format, which every device would
meet by rewriting all its bands. A record's band is its keyed digest modulo N: the first 8 bytes of
`HMAC-SHA256(K_band, recordID)`, big-endian, with `K_band = HKDF-SHA256(vault key, salt: vaultID ‖ keyID, info:
"WW-sync-band-v1")` under the key that seals the band. N is a power of two, so the reduction has no bias. Record IDs
never reach the store (they are inside sealed bands), and the key keeps even a former member, who knows record IDs and
the keys of their time, from telling which band a record is in after a rotation: the store learns which band of a device
changed, and its size, never which record. A record's scan status carries the item's record ID, so it shares the item's
band.

OPVault grouped items into `band_0.js` to `band_F.js` by the first hex digit of the item's UUID
(https://support.1password.com/cs/opvault-design/; not re-read while revising, as the site was unreachable from the
drafting session), where the Agile Keychain format before it had one file per item. The previous draft of this ADR was
the Agile Keychain shape, one object per record (Alternatives, (E)).

**Who writes a band: each device its own (recommended).** A band is written only by the device it is named after, so a
vault holds N bands per device. The alternative is OPVault's: N bands per vault, shared, each device rewriting the same
`band_i` and relying on the provider's conflict copies. Per-device is recommended here because:

- *Only its owner writes a file, so a provider's last-writer-wins on overwrite cannot silently drop another device's
  change.* When two devices change one file outside the `Documents` scope (where Watchword's root is, §7.3), iCloud
  Drive picks a winning version and keeps the other as an `NSFileVersion` conflict version, which syncs to every peer
  until an app removes it (Apple TN2336, https://developer.apple.com/library/content/technotes/tn2336/_index.html). A
  shared band's losing change then survives only in a version every reader must look for, and is gone once any device
  removes it unread. A 2026 preprint on iCloud's synchronisation (https://arxiv.org/html/2602.19433v1; not
  peer-reviewed, and not re-read while revising, as the site was unreachable from the drafting session) is cited by the
  owner for the same risk. With per-device bands a band has a conflict version only when its own device wrote it twice
  (below), and no other device's change is at stake.
- *The per-device counter and the high-water mark still work.* A band has one writer, so its counter orders its
  versions and a reader's high-water mark per (device, band) tells a stale one. A shared band would need a vector of
  counters to order versions written by several devices.
- *There are no write races between devices.* Two devices editing at once never contend for one file, on iCloud Drive
  or on CloudKit, where a shared band would make concurrent edits lose the compare-and-swap and retry.

*Shared bands, fairly.* N files per vault instead of N per device (32 instead of 192 for a household of 6 devices), so
listing is cheaper and a new device's first sync downloads the vault about once, not once per device; and it is what
OPVault did over Dropbox for years (a judgement from its design, not measured here). What it costs: every device must
examine every conflict version of every band and re-assert its join until the band's current version shows it, since
another device's overwrite can leave its change only in a losing version; and a band holds several writers' work under
the signature of whichever device wrote it last, which then vouches for everyone's records in it. Not chosen, for the
three reasons above; a judgement.

**Band count: 32 (recommended; a judgement for the prototype to confirm).** Three things move with N. Figured for a
household of 6 devices and about 4.5 KiB a record ID (an item sealed at about 4 KiB with modest history, ADR 0007's
figure, plus a scan-status record of about 0.5 KiB; estimates), so a device's whole state is about 4.4 MiB at 1,000
items and about 22 MiB at 5,000:

| N | Bands listed per vault (6 devices) | Records per band (1,000 items) | Upload per edit, 1,000 items | 5,000 items |
| --- | --- | --- | --- | --- |
| 16 | 96 | about 62 | about 280 KiB | about 1.4 MiB |
| 32 | 192 | about 31 | about 140 KiB | about 700 KiB |
| 64 | 384 | about 16 | about 70 KiB | about 350 KiB |

Upload per edit is about the device's state divided by N, since the whole band is rewritten. Today a sync that changed
something uploads a segment of about 4 KiB and, amortised, a share of a whole-vault snapshot every 64 segments (about
4.4 MiB / 64, about 70 KiB): about 75 KiB (estimate). What the store learns is which band changed and its size, so the
fewer records a band holds, the closer that comes to which record changed. 32 is the middle: one CloudKit page of 400
names lists the bands of up to 12 devices (a shared vault counts every member's devices); an edit costs about twice
today's amortised upload at 1,000 items; and a change hides among about 31 records (about 3 in a 100-item vault). 16
would cost about four times today's per edit; 64 would leave a 100-item vault with one or two records a band, close to
per-record metadata, and take a 7-device household past one listing page. Long histories (64 KiB an item, ADR 0007's
other case) multiply every upload figure by about 16 at any N, as they multiply today's snapshots.

**Band contents and integrity.** Band i of device D holds D's joined state of every record in band i that D holds, of
every kind D can join: items, the vault's description, scan status, and the tombstones and erasures of deleted records
(below). It carries D's counter, is sealed under the vault key, and is signed as one object, as segments are now
(`SignedObject`, the account key and the device key; §7.8). Its authenticated context states the vault, the device, the
band index, the band format's version (and so N), the key and the counter, so a band moved to another name, index,
device or vault fails before decryption, as segments do now (§7.5, "Objects"). Inside it each record keeps its own
envelope and context, as now. A reader also checks that each record's keyed digest maps to the band it was found in,
so a record lives in exactly one band of a device and withholding a band hides exactly that band's records.

A band that fails any check (signatures, kind, context, AEAD, payload, a record's own context, a record in the wrong
band, a size over the limit) is **ignored whole**: nothing in it is joined, and it is looked at again only when its
change token moves (below). What that costs: until D writes that band again the reader lacks D's contribution to about
1/32 of the vault, and with lazy writing (below) that can be long. Why it is acceptable: only A1 tampering (or junk a
member planted under D's name), or a bug in D's client, makes such a band; A1 can withhold the band outright anyway, so
ignoring it gives A1 nothing it lacked; other devices that hold the same records publish them in their own bands; and
accepting part of an object signed as a whole would have the reader decide which parts of a damaged object to believe,
the kind of inference the audit rows kept finding gaps in (`06`, after Z161). A band that cannot be opened *yet* (a key
this device does not yet hold, after a rotation) has not failed: it is retried at every sync, as now.

**The counter is per device, per vault**, one number that only goes up across all the device's bands in the vault, not
one per band. Reasons: (1) a device then persists one number per vault outside its rolled-back files (a reservation
in its `ThisDeviceOnly` Keychain, taken in blocks before upload, so a crash or a restored file never reuses a value;
skipped values are harmless), where per-band counters would need N Keychain values per vault; (2) readers can still keep
a high-water mark per (device, band), which is what telling a stale band needs; (3) the highest counter seen per device
is a cheap rollback check (Consequences, "Rollback"), and comparing a device's band counters shows which of its bands
are newest (Consequences, "Withholding").

**Writing (lazy).** A device rewrites band i when one of its own writes changes a record in band i: an edit, a
resolution, a trash or restore, a permanent deletion, a version kept after a deletion (§7.5), a scan observation
(§13.9), a re-seal under a new key (ADR 0007), or a hand-on (decision 3). The new band holds its whole current join of
band i, including what it has merged from others since it last wrote that band. Merging alone is no reason to write:
anyone can compute the same join from the bands it merged. Before rewriting band i, the device joins every copy of its
own band i on the transport (it may hold more than a rolled-back store), so the new band contains the previous one.

**Every band once at enrolment (recommended).** When a device first takes part in a vault (it creates the vault, or
its first sync of one finishes), it writes all N bands, empty where it holds nothing in a band. From then on an enrolled
device's set on the transport is always complete, so a reader can tell a missing band (withheld or deleted: reported,
as a withheld segment is now) from an empty one (a signed statement that the device holds nothing there). That is what
a signed per-device manifest would give for presence, at no further object (Consequences, "Withholding"). Its cost
is one upload of the device's whole state per vault it joins, about 4.4 MiB here (estimate), the same as a hand-on. A
device never has fewer than N bands, and never deletes one of its own.

**Conflict copies of a device's own band.** A name holds several copies when its device wrote it again before it had
seen its own earlier write (a same-hardware restore from an older backup, decision 2; a write racing its own older
upload), or when A1 or a member planted junk beside it. Every copy is checked like any band and never trusted because
the provider calls it current. A reader joins every copy that verifies and then takes the highest verifying counter as
its high-water mark for (device, band). The owning device, after joining them all, writes its next band and removes the
conflict versions of its own file, which only it may do. Copies of another device's band are just more inputs to the
join. Readers resolve nothing.

**Reading.** List the vault's `band/` prefix with each name's change token. Fetch a band only if it is new or its token
moved since this device last accepted it; check signatures before staging (no keys needed, §7.4); then, with the vault
key, check kind, context, AEAD and payload in that order, and each record's own context and band, as now. A band below
the high-water mark for its (device, band) is joined like any other (joining a contained state changes nothing, and a
rolled-back device's band may hold writes nobody else has) and reported as a rollback; at an equal counter with
different bytes, both copies are joined (above). In a shared vault, ask decision 3's question of the band's account.
Join what remains through the existing `RecordMerger` (`KindRoutingMerger`, `ItemRecordMerger`, `VaultMetadataMerger`,
`ScanStatusMerger`) and commit conditionally on the row read (`StoreChange.expectations`), as now. Nothing waits for
anything else: there is no sequence to keep and no gap to stop at. U5's ceilings, the payload limit (Y37) and the
quarantine stay, record by record: an implausible or unsealable version is kept aside for the person exactly as now.

**Retired bands cost one listing entry each** (owner decision: they may accumulate for now, as long as a sync's cost
does not grow with them beyond that). A device remembers, for every other device's band, what it last accepted: the
counter, and the provider's change token for the name where it has one (a file's modification date and size; a CloudKit
record's change tag). It does not download or verify a band whose token has not moved. Of a device ID that the registry
shows revoked (§7.8; a restore's old ID once it is retired, decision 2), or that an administrator has cleaned up
(below), it stops fetching the bands once it has joined them, and only lists them. A retired ID therefore costs each
sync N listing entries and nothing else; on CloudKit, listing by change (`CKSyncEngine`) would not even list them. The
token is the provider's, so A1 controls it: a token moved without a change costs a download and a verification; a token
held still over a change hides that band, which is withholding, which A1 can do anyway. That a sync's cost stays flat as
retired bands pile up is an exit criterion of the prototype.

**Cleaning up a retired ID** (owner decision). An administrator may remove a device ID's bands from a vault's sync
folder: a restore's old ID, or a revoked device. Who: in a shared vault, a device whose account is the owner or an
administrator on the head it holds (§8.1); in a private vault, any registered device of the account, signing as itself.
Which IDs: only one that its account's registry shows revoked (§7.8; a restore's old ID is retired by exactly such a
revocation, decision 2); a device that is merely silent is never cleaned up. The cleaning device, in this order:

1. joins every copy of every band of that ID that it accepts (for a restore's old ID, all of them, since the restored
   device revokes it only after its own bands contain them; for a lost device, what was accepted before the revocation);
2. rewrites all N of its own bands, so that they contain everything it joined from that ID, and confirms they are on the
   transport;
3. writes a **retirement record** in that ID's place, `vault/<vaultID>/retired/<retired deviceID>/<own deviceID>`: the
   vault, the retired ID and its account, the registry entry that revoked it, and for each band index the highest
   counter it accepted from that band (none where it accepted nothing); sealed and signed like a band, of a new critical
   kind;
4. only then deletes that ID's band files and their conflict versions, as far as the transport lets it (a shared
   folder's permissions; the vault's CloudKit zone).

Nothing is lost, even for a device that never read the retired bands: whatever the cleaner accepted from them is in its
own bands before anything is deleted, and whatever it did not accept is refused by every device that holds the
revocation (decision 3's forward-only rule). A device that had accepted more than the record's counters, having heard of
the revocation later, keeps it, and rewrites at once the bands of its own that hold it, so it no longer rests on the
deleted files. (As built in phase 1, every device hands on every band that brought it something of the retired ID before
it acts on the record, whatever the counters say: they are the cleaner's word, and an equal counter need not mean equal
content. "Phase 1 status", departure 4. And a cleaner deletes nothing unless every band of that ID listed now was
accepted at that token or, read once more, adds nothing to what it holds; it holds nothing of the ID only in its
quarantine; and the bands it wrote hold, byte for byte, every row and erasure it holds and every record of the ID of a
kind it passes over: "Phase 1 status", departures 15, 17 and 21.) A reader acts on a retirement record only once its own
copy of that account's registry shows the ID revoked, and holds it unused until then. Then it stops expecting that ID's
bands (their absence is no longer withholding), stops tracking them, and treats any band of that ID that turns up later
as junk. An exception for a band whose counter is above the record's is not needed: the reader acts only once it holds
the revocation, after which it refuses every band of that ID it had not already accepted, whatever the counter, so the
exception would let through nothing that is accepted. Two administrators cleaning up at once write two records under two
names; either suffices.

**Never lose data (F7.6, F7.7).** A band is replaced only by the same device's later band, and that band contains it
(the device joined every copy of it first; A1 withholding them is the case under "What gets worse"). Records leave a
band only when a rotation re-bands them under the new key, and then they are in the other bands the same re-seal
writes; absence from a band is never a deletion (deletions are explicit, below), so a reader keeps whatever it has
joined, and a re-seal interrupted half-way delays records, never removes them. The only files deleted by a device other
than their writer are a retired ID's bands, after their content is in the cleaner's own (above). So the join of all
accepted bands only grows, and contains every write any device published. A merge never drops a value except for one
that supersedes it (`10-sync-correctness.md` §3), so nothing is lost but by a person's discard. A device that receives
an older band than one it has seen gains nothing and loses nothing: joining a state already contained changes nothing.
The exception is the same one `10` §5 states, and the prototype has to settle it (Open questions): permanent deletion
erases a covered version whole, which is not a join, so a device that folds bands in different orders can, for a while,
keep more or less covered content beside a kept edit. What holds is what holds now: no unseen edit is erased, a device
that keeps a version writes it into its own band, and once those bands are delivered every device holds the same item.

**Deletions** live in the joined state, as they do in the store now: a record's state is the item (or none) and its
`ItemErasures`, the set of every deletion of it, each a write by its deleting device (`ItemMerge.settle`). A tombstone
is a record in its band like any other, whose state holds erasures and no item. No separate pending-deletion table is
needed on the transport, and the deletion gate shrinks to one ordering rule: a move's source deletion is written only
after the band holding the copy is on the transport (Z44's case, without the restore's part).

**History (F1.4)** is inside the item's state, as now (a set that only grows, joined by union), so every band carries
it and no merge shortens it. An item at the payload limit refuses further edits (F1.4, SEC9), as now.

**Transports.** A device overwrites only its own bands, so the port gains one operation, a replacement of an object
this device owns, conditional on what it last wrote, and a listing returns each name's change token. Nothing else is
ever overwritten, and the only objects a device deletes that it did not write are a retired ID's bands, after its
retirement record (above). This reverses the invariant "never add an update to `SyncTransport`" (`CLAUDE.md`, §7.5) on
purpose.

- *iCloud Drive* (§7.3): one file per band, replaced under file coordination; the change token is the file's
  modification date and size. A band has a conflict version only when its own device wrote it twice (above), and every
  version is checked like any band, never trusted because the provider calls it current. The owning device, after
  joining them all, writes its next band and removes the conflict versions of its own file. Readers resolve nothing.
  How iCloud Drive carries a file of about 140 KiB rewritten several times a day (how fast another device sees it,
  whether it keeps or evicts old contents, whether date and size are a dependable token) is for the prototype to
  measure on a Mac.
- *CloudKit* (§7.2): one record per band, saved with `.ifServerRecordUnchanged` and the change tag of the record it
  last wrote; the change tag is the token. A save that loses the compare-and-swap (the device's own earlier write it had
  not seen, or a response lost after a save that succeeded) is not an error to recover from: the device fetches the
  server's record, verifies it, joins it and saves again, and since every save is a join, any order of those saves gives
  the same state. This is the conflict pattern `CKSyncEngine` is built for, which the transport does not use yet
  (`03-implementation-plan.md`, milestone 3).

**Kinds a reader does not know** (ADR 0009). A record of an ignorable kind (10–127) in a band is passed over; it stays
in the bands of the devices that wrote it, and an updated version fetches every band once again, whatever its token,
and reads it. A device's own bands hold the kinds it can join and, unread, what it keeps of the others (below), so an
older device's bands drop nothing of anyone else's. A band holding a record of an unknown critical kind, or of a later band format, is
refused alone, and `requiresNewerVersion` is reported; nothing else stops. ADR 0009's criticality rule stays, and so
does its stash, in a narrower form; its snapshot withholding goes. A passed-over record's writer's bands are its only
carrier once the writer is revoked (never fetched again) or cleaned up, so the reader keeps it byte for byte with its
carrier and writes the latest such version on in its own bands from then on ("Phase 1 status", departure 21; review
findings N5 and NEW-3). A version that learns the kind joins what it kept, and from then on writes the kind as records
(departure 25).

**Reset** (§7.10). "After a reset nothing is uploaded again unasked" stays. The upload, when the person says yes, is
each device writing all N of its bands again with counters above its Keychain reservation, so no name or counter is
reused and the snapshot-naming rows (SR4, SR15, SR19) have nothing to apply to.

### 2. A restore registers a new device ID; no move, carry or hold (settled by the owner decision above)
Each device keeps its hardware-bound signing key, `ThisDeviceOnly` as today, so the Secure Enclave key §4 and §7.8 plan
stays possible. A store restored onto other hardware arrives without it and registers a new device ID, as it does now
(§7.7); each restore adds a registry entry (§7.8). What goes is everything that followed. The old ID's unpublished work
had to be moved, carried and held for because the log's bookkeeping is per stream, and because a shared vault's judge
credits a value only through a segment of the stream its stamp names (§8.10). With bands (decision 1) and bands judged
by the account that signed them (decision 3), that is cheap: the restored installation first joins every band on the
transport, its old ID's included, then writes all N bands of its new ID at enrolment (decision 1), publishing its joined
state, old-ID stamps and the backup's unpublished work included, as its own, which is accepted because its account may
write. The old ID's bands are then stale: everything in them is contained in the new bands, so they are dominated and
change nothing in any join. No move, carry, chain row, parked deletion or deletion hold is needed, and a revision cannot
be reused (C1, `10-sync-correctness.md` §1, §8), since the new ID starts its own revisions and counter.

**The old ID.** Its registry entry stays, and its bands stay on the transport: no device can write them again, the
restored device included, since it cannot sign as its old ID. They cost each later sync one listing entry each and
nothing more (decision 1, "Retired bands"). Nothing retires the old ID automatically, because the old hardware may still
be in use (a Mac migrated with the old one kept): the person retires it, which is a revocation (§7.8), and the restored
device signs that revocation only after its own bands are on the transport. Once it is revoked, an administrator may
clean up its bands (decision 1).

**Same hardware, older backup.** An encrypted backup restores `ThisDeviceOnly` Keychain items to the same hardware only
(Apple's documented behaviour; not re-verified on hardware). A device restored over itself therefore keeps its ID and
key and gets back an older counter reservation. Before it writes, it joins its own bands from the transport and raises
its counter and revision above everything they show; if A1 withholds them at that moment, a counter can repeat, readers
join both copies (decision 1, "Conflict copies"), and C1's stated limit applies, as it does now. Two installations
restored from one backup onto two other machines get two new IDs, so there are no twins under different hardware.

**Rejected:** (a) *a synchronisable signing key in iCloud Keychain*, so that a restore keeps its ID: every device of an
Apple Account would hold its siblings' keys, so revoking a lost device alone would not stop it signing as them (the
person would have to remove it from the Apple Account, revoke it and re-key that account's devices); the key would leave
its hardware and the Secure Enclave plan would go; and a restore from an older backup could reuse a revision if A1
withheld the device's newest bands while the synchronised Keychain values were behind (`10` §8). (b) *No per-device
keys*, bands signed with the account key only and the device ID a label: no device could be revoked short of an account
re-key (§7.8, "What revocation does not do", not built), undoing what §7.8 and review findings D9, Y5 and Y6 added.

**Relation to §7.8:** unchanged. The registry, its entries, checkpoints and revocation, and the hardware-bound key.

### 3. Forward-only revocation in shared vaults (settled by the owner decision above)
On a removal or departure the vault key is rotated and every record re-sealed (ADR 0007, unchanged). The re-seal no
longer waits for a take-out (V71, V75), and it doubles as the hand-on: the rotating administrator's device rewrites all
its bands under the new key, so it then publishes every record. From then on a device accepts an account's bands only
while the membership chain says that account is a member, judged on the head the device holds
(`MembershipLedger.writePermission(for:)`, owed removals included, §8.3; with no read-only role, decision 4, that is
membership alone). Whatever honest devices had already joined stays: it is in their states, attributed in item history
by its stamps (which keep naming their writers, §7.5 and `10` §2), and the person can revert it like any edit. A change
of role ends no permission to write (decision 4), so it rotates nothing and hands nothing on.

**The hand-on.** When a band a device has joined stops being accepted (its device is revoked, §7.8, or its account is
removed or has left), the device rewrites each of its own bands whose records hold what that band brought, so that a
device joining later still finds it; the re-seal of a removal does this for every band.

**What this gives up, compared with S28 and the write cut** (§8.7). The cut makes "which of a member's writes count" the
same on every device whenever it hears of the record: a device that merged a late write before it heard takes it out
again. Forward-only does not. A write accepted by a device that had not yet seen the record stays there, goes into that
device's later bands, and is accepted from them by everyone, since that device may write: a late write can be
**laundered** through any honest device that hears of the record late. Who can do it: a removed member, or one who
left, who can still put a band on the transport (on CloudKit, once `CKShare` is built (milestone 4), only through A1,
since removal from the share comes first, F4.3 (a); on a file provider, as far as its own sharing permissions allow),
and only toward a device that has not yet ingested the record, which every sync pass does first (§8.8, step 1), or that
A1 keeps from seeing it. What it costs the vault: content written by someone who no longer may, attributed to them in
history, revertible, and not secret from them (they wrote it). Writes a member made while entitled and that no honest
device had merged when it heard of the record are refused everywhere and stay only on the member's devices; under the
cut, the same writes are lost unless the signing device had merged them (§8.7, "What is still lost").

**Why this is consistent with F4.5 as amended** (decision 4). F4.5 will say that who may write is membership, kept by
every member's client and by the transport where it can, and not by cryptography beyond the rotation of F4.3. A client
rule is applied with what the client knows; "judged on the head this device holds" is that rule and nothing more. The
cut went further, making the rule retroactive on every device, and that is the part that cost the take-outs, replays
and owed state.

**Unchanged:** the membership chain and its format, the fork rule and "removal wins" (§8.3), verified contacts and vault
sharing codes (§8.4, ADR 0010), grants (§8.5), rotation as data (`RotationPlan`), the owner fixed (§8.9). The record
format keeps its `WriteCut` field; records are signed with it empty and nobody reads it (removing it is a format
question for §8.9). Committed device IDs (Z157) stay, because they are what tell a device's account.

### 4. Every member writes, and any member names the vault (settled by the owner decision above)
- **No read-only role.** Every member may write every record a member can write. The role is no longer offered when
  inviting or changing a role, and a vault's transport share gives every participant write access (§7.2's "the
  transport permission mirrors the vault role", and §7.3's shared folder).
- **Any member names the vault.** The vault's description is a record like any other: any member may set it, and
  `VaultMetadataMerger` merges it as now, a last-writer-wins register on the stamp of the write that chose it (§7.7;
  §8.7, "A name is chosen, not only written", S54, which is about the merge and stays). No role is checked on a
  description, by its writer's client or by anyone else's; concurrent renames resolve like any concurrent write to the
  register.
- **Administrators remain, for membership only:** adding members, removing members who are not administrators, rotating
  the key, and cleaning up a retired ID's bands (decision 1); the owner alone grants or revokes the administrator role,
  removes an administrator and deletes the vault (§8.1, §8.3, `MembershipRules`). With read-only gone, the only change
  of role left is between member and administrator, which only the owner signs, so an administrator who is not the
  owner re-roles nobody. The membership chain's role set keeps `administrator` for this purpose; `readWrite` is the
  member; `readOnly` is no longer offered.
- **Format.** A role's raw value is part of the record format and is never renumbered (`MemberRole`). A record that
  lists the read-only value (3) is read as a member, who may write; proposals never write it. Nothing is released
  (`owner-decisions.md`, item 21), so such records exist only in tests and development stores; whether the verifier
  should also refuse the value in a new record is a format question (open question 7).
- **No write cut on a change of role.** The cut on a demotion to read-write existed only to bound a former
  administrator's names (§8.7); with no role check on names, and no cut at all (decision 3), a change of role carries
  none.
- **The PRD is amended in the same pull request as this ADR:** F4.1 (an invitation "with `read-write` or `read-only`
  permission" becomes an invitation as a member, or by the owner as an administrator); F4.5 (read-only goes; what stays
  is that who may write is membership, kept by the clients and the transport and not by cryptography beyond the key
  rotation of F4.3); F4.7 (any member may rename a shared vault, and concurrent renames merge as other writes do); and
  the non-goal "Cryptographic enforcement of *read-only* access" (`01-prd.md` §2), which goes with the role. With them,
  `04-test-plan.md`'s rows for F4.x and F4.7, E2E-S4's read-only step, and its adversarial line "Read-only member's
  writes are rejected by the transport fake and never merged".

## Consequences

### What becomes simpler
Deleted, or reduced to a small part (estimates of size from today's files):

- **`WatchwordSync`:** the log engine's sequencing, anchoring, gap handling, snapshot election and collection,
  acknowledgements, hand-on snapshots, own-stream verification, conflict-copy examination and budget, and replays (most
  of `SyncEngine.swift`, about 2,600 lines, replaced by a smaller state engine; judgement: well under half its size);
  `SyncStash` (300 lines); most of `SyncState` and its encoding, signing and SQLite schema (about 1,400 lines, reduced
  to high-water marks and change tokens, the counter reservation's local copy and the quarantine); `WriteJudge`
  (replaced by one question to the ledger); `ItemReattribution` (`ItemMerge.reattributed`) and the judge's use of
  `ItemMerge.attributedValues`; `SyncPayload`'s segment and snapshot vectors.
- **`WatchwordKit`:** `VaultSession+RestoredWork.swift` (930 lines: the carry, chain rows, backfill, Stop Waiting); the
  device move, parking and `releaseParkedDeletions`, `AccountRecord.migration` and `completeDeviceMigration` in
  `VaultSession+Account.swift`; `holdsUnpublishedWork`, `vaultsHoldingEditsNobodyReceived` and `SyncStateWrites`'
  restore cases in `VaultSession+Sync.swift`; the judge, take-out, replay loop, `takeOutsOwed`, `judgedBasis` and
  `OwnTakenOutRow` in `VaultSession+SharingSync.swift` (most of its 1,800 lines; the membership pass of §8.8 stays);
  `SharedStreamIndex` and `SyncWriteCut` in `SharedVaultState.swift` (most of its 660 lines); the shared-vault refusal
  to re-upload (`ReuploadRefusal.sharedVault`), since a state has no segment for a cut to judge; "a shared vault keeps
  its whole log" (`maintainsLog` off), and with it `historyCompacted` (Z42), so an existing vault can be shared after
  compaction.
- **Role checks in the session (decision 4):** `checkSharedWrite` keeps only the membership question, and
  `writePermission` loses its read-only refusal (`MemberRole.mayWrite`, `WriteRefusal.readOnly`) and answers
  membership alone, which is also the one question asked of every band read; F4.7's enforcement goes whole:
  `mayRenameSharedVault`, `SharedVaultError.renameRefused`, `SharedVaultStatus.mayRename`, and the description cases
  that ask `administratorStanding` in `VaultSession+Sharing.swift` and `VaultSession+SharingSync.swift`.
- **`WatchwordSharing`:** `writeStanding`'s cut branches, `administratorStanding` whole, and `requiresWriteCut`,
  including its demotion case.
- **`WatchwordPresentation`:** the wording of the move, the carry, the hold, Stop Waiting, the unfinished take-out and
  the copy waits; the read-only role among `SharingModel`'s choices and its wording; `ErrorWording.renameRefused`.

Owner decisions (`owner-decisions.md`), checked one by one against the mechanism each is about:

| Item | Under this ADR |
| --- | --- |
| 2 Damaged state before the first unlock with sharing (Z222) | Goes: no chain row, no hold. |
| 3 A process without sharing waits during a move (Z229) | Goes: no move. |
| 4 Counting past gaps (V58) | Goes: no carry, no positions. |
| 5 A forked old stream on a store restored twice | Goes: no streams. |
| 6 The old device's record of what it published (V56) | Goes: nothing is "published" per position. |
| 7 Not-yet-downloaded copies (V61, V67) | Goes as a carry question; such a copy delays one band only. |
| 9 Planted unsigned move record (Z259) | Goes: no move record. |
| 12 Unreadable chain row with an unverified state (Z254) | Goes: no chain rows. |
| 16 A take-out that doesn't finish (Z262, Z270) | Goes: no take-out. |
| 17 An edit made over a late write (Z270, S44) | Goes: what was joined stays; an edit over it is ordinary. |
| 18 Re-encryption waits for the take-out (V71, V75) | Goes: the re-seal runs at once. |
| 23 Re-upload during a restore's carry | Goes: no carry. |

All twelve verified. Also going, by the same reading: **10** (the move's wording), **13** (a lock during a push: a
device that finds its own signed band above the counter it remembers joins it and carries on; there is no "place
taken"), **15a** and **15b** (the sharing store holds no chain rows, and there is no take-out to save before), **21** (a
one-way upgrade replaces those rows anyway) and **24** (no parked deletions or pending-deletion exemptions); of the
earlier open items, the rule replacing the legacy non-committing-ID machinery, "send my deletions anyway", the
author-signed skip (Z24) and a floor for restored devices; and K10 (`06` §T: the cut chosen over the role alone for
names), with administrator-only naming. **Changed but staying:** 11 (a Keychain read that fails stops publishing only;
merging needs no device identity, so it can go on), 14 (examined copies are still bounded per sync, but nothing waits on
them), 19 (a member or A1 flooding copies can delay one band of one device on iCloud Drive, not a stream, a carry and
every deletion; CloudKit has no copies), 20 (the reset's headline stays, the move's goes). **Staying:** 1, 8 (closed),
22 (Upload Again wording; resets remain), the contested registry, the disputed owner, "Stop using this vault on this
device", pinning replacements to unlisted keys, the sharing code's details, quarantine crowding and the keyed digest
(the quarantine stays), the stale-reset flag for CloudKit, the Secure Enclave key (kept open by decision 2) and
ownership transfer. The Keychain high-water mark against rollback becomes part of this design.

### What gets worse
Figures are estimates for a household of 6 devices and 1,000 items, with hygiene on, at about 4.5 KiB a record ID (an
item sealed at about 4 KiB, ADR 0007's figure, and its scan-status record at about 0.5 KiB), so a device's whole state
is about 4.4 MiB, and N = 32.

- **Objects and listing.** 32 bands per enrolled device: 192 for 6 devices, one CloudKit page (400 names,
  `CloudKitTransport`'s default), about 23 KB of names at roughly 120 bytes a name; on iCloud Drive, a coordinated walk
  of 192 files. Each retired ID adds 32 more until it is cleaned up, a listing entry each and nothing else (decision 1).
  Today a private vault lists the segments since its last snapshot plus a few snapshots (a snapshot is due every 64
  uncovered segments), a few hundred objects; but a shared vault keeps its whole log and lists every segment ever
  written, which grows without bound (6 devices syncing changes a few times a day would add several thousand a year).
  So listing is about what a private vault lists now, and bounded for a shared one; the previous draft's per-record
  objects would have been 2,000 to 12,000.
- **Upload per edit.** A whole band is rewritten: about 140 KiB at 1,000 items and about 700 KiB at 5,000 (decision 1's
  table), against about 4 KiB for today's segment, or about 75 KiB with today's snapshots amortised: about twice
  today's at 1,000 items. A sync that changed records in k bands writes k bands where it now writes one segment, so
  requests per sync are higher; there are no snapshots and no election.
- **Scan status shares the bands, and is the largest cost found while revising.** A scan observation rewrites the band
  that holds its item, items included. §13.9 checks every password about weekly, shared across the household's
  devices, and a batch of checks spread over 1,000 items touches nearly all 32 bands, so each batch uploads about a
  device's whole state (about 4.4 MiB) where it now uploads the scan records alone (about 0.5 KiB each), and every other
  device downloads those bands. Depending on how checks are batched, each device would download from about 4.4 MiB to
  about 30 MiB a week for scanning alone, against about 0.5 MiB now (estimates). A set of bands of scan status's own
  (same N, same assignment) would bring it back to about the scan records' size; open question 2.
- **Download.** Another device's edit costs a reader one band (about 140 KiB) instead of one segment (about 4 KiB) and
  its share of snapshots.
- **First sync of a new device.** Every band of every device, since each holds its device's join of what it held when
  it last wrote the band: about 6 × 4.4 MiB, about 26 MiB (estimate), against one snapshot of about 4.4 MiB and the
  segments after it now. Fetching one device's newest bands first makes the vault usable after about 4.4 MiB; fetching
  less in all needs more than names (open question 3).
- **Rollback.** Readers keep a high-water mark per (device, band) in the signed sync state, and the highest counter
  seen per device in the Keychain (6 numbers per vault, out of A8's reach). A band served below its high-water mark is
  reported, and joining it changes nothing a reader has; A1 serving a device's whole set older than the Keychain's mark
  is detected. In a join a stale band changes nothing on a device that has the newer one, so the harm of a rollback is
  the harm of withholding.
- **Withholding** (revisited for bands). Withholding one band hides about 1/32 of one device's changes. Because every
  device writes all N bands at enrolment (decision 1), a *missing* band is detectable: an enrolled device's set always
  has N, so a band withheld or deleted, with no retirement record for its device, is reported as withheld, as a
  withheld segment now stops its stream and shows `waiting`. A *frozen* band (an old version served in place of a newer
  one the reader has never seen) needs more, and it can be had without a manifest object: each band carries, sealed,
  the counter of every band of its device that the device had already uploaded when it wrote it (N × 8 bytes, 256 bytes
  at 32), so a reader holding a later band of a device knows the least counter every other band of it must have, and
  reports one served below it; and since a band names only bands already uploaded, a crash mid-sync never makes a
  device claim a band that is not there. That settles what a signed per-device manifest was for (the previous open
  question 6). What stays undetectable is A1 freezing a device's whole set at one consistent earlier point for a reader
  that has seen nothing later, unpreventable without a trusted clock, as Y7 records.
- **Metadata to A1.** Today record IDs are inside sealed segments and A1 sees per-segment timing and size. With bands
  A1 sees which of a device's 32 bands changed when, and each band's size: roughly how many records it holds, an edit
  returning to the same band, and §13.9's checking cadence. That is more than segments show, and far less than
  per-record objects (which band of about 31 records, never which record). A small vault shows more: about 3 records a
  band at 100 items. Padding bands to a size step is possible; it is not proposed.
- **A band that fails a check** is ignored whole (decision 1): up to about 1/32 of one device's contribution, until that
  device writes the band again.
- **Late writes.** As decision 3 says: laundering through a device that hears of a removal or departure late, which S28
  closed. On CloudKit it needs A1; on file providers it depends on the provider's share permissions.
- **A device with a rolled-back store** must join its own bands before writing (decision 1), and A1 withholding them
  then can leave a band on the transport that lacks what only its predecessor held; A1 can delete bands anyway.
  Conversely a band A1 deletes is written again by its author at the next sync, and its absence meanwhile is reported
  (above; but see Open questions on resets).
- **Each restore leaves a retired ID** (decision 2): a registry entry, and 32 bands that cost one listing entry each
  until an administrator cleans them up.

### What is reused unchanged
`WatchwordModel`; `ItemMerge`, `ItemState`, `NoteText`, `ItemErasures` and the record mergers, with the laws and their
tests; the envelope format and the cryptographic core; `WatchwordSharing`'s membership chain, ledger, fork rule,
contacts, sharing codes, grants and rotation planning; the device registry (§7.8) and its hardware-bound keys; the
account's own objects on the transport (§7.7: headers, registry entries, the vault directory), which are not part of the
log; the quarantine and U5; the transports' adapters, which stay thin and gain one conditional replacement of an own
object, change tokens in listings, and the clean-up's deletion; AutoFill, hygiene, interchange; and the presentation
layer, less the wording listed above.

### Migration
Nothing has been released (`owner-decisions.md`, item 21), so the upgrade is one way and needs no long coexistence.

- **Logs are read once and folded.** The first sync of the new version in a vault downloads and merges the log as now
  (the existing download, verify and merge code, kept as a read-only `LegacyLogReader`), writes all N of its bands (its
  enrolment, which is also a hand-on), and records in its signed state that the vault is folded. It goes on folding new
  segments of devices that have not upgraded, judged by decision 3's rule (the signer's membership on the head), until
  every registered device has written its bands; then the reader goes.
- **Mixed versions.** An old client lists only `log/` and `snapshot/` and would silently see nothing new. So each
  upgraded device writes one last segment in its old stream holding an entry of a new **critical** kind (raw value 128
  or above, ADR 0009): an old client stops that stream at it, merges nothing past it and reports `requiresNewerVersion`
  ("update the app"), which is ADR 0009's rule doing what it was made for. Bands carry a format version, which fixes N;
  a later one is refused alone, as a critical unknown kind is.
- **Shared vaults** migrate the same way per member device; the chain is untouched, and a record listing the read-only
  role is read as a member (decision 4).
- **Docs in the same change:** PRD F7.2 ("per-device append-only logs and periodic snapshots"), F4.1, F4.5, F4.7 and the
  read-only non-goal (decision 4); `02` §7.1–§7.3, §7.5, §7.7 (the restore), §7.10, §8.1 (the role table), §8.7, §8.8,
  §8.10; `04-test-plan.md` (decision 4); `10` §8 (rollback), §9 (the judge, replaced by a statement of forward-only
  acceptance) and §10 (the vault's description, with no role); ADR 0007 (the re-seal no longer waits and is a hand-on),
  ADR 0009 (the stash retired); `CLAUDE.md`'s `SyncEngine`, `VaultSession` and shared-vault invariants.

### Tests
- **Retire:** "sync log" extensions about sequencing, copies, the budget, the stash and snapshots
  (`AdversarialSyncAuditTests`, `…FollowUpTests`, `…ConflictCopyTests`, `…CopyBudgetTests`, `…UnknownKindTests`,
  `…EngineReviewTests`, `…ReviewTests`, about 89 tests); in "shared vaults through the session" the restore files (about
  79 tests: `…CarryGapTests`, `…CarryReadTests`, `…ChainRowReadTests`, `…ForkedCarryTests`, `…MoveAgainTests`,
  `…PendingMoveTests`, `…RestoredChainTests`, `…WaitingMoveTests`, `…DeletionGateTests`, and others), the judge files
  (about 58: `…LateWriteTests`, `…LateKnowledgeTests`, `…OwedReplayTests`, `…OwedTakeOutTests`, `…ReplayTests`,
  `…StreamIdentityTests`, `…StreamOwnerTests`, `…OwnStreamTests`, `…SnapshotTests`, and others) and the role checks
  (the read-only refusals, and the administrator-only cases of `AdversarialSharedVaultRenameTests`; renames merging
  stays, without a role); in "sharing and membership", `administratorStandingFollowsTheOwnersRecord`;
  `AdversarialAccountDeviceMigrationTests` and `AdversarialVaultStoreResetMoveTests`; `LongRunningSyncSimulationTests`
  and `LongRunningLateWriteSimulationTests`. Each retired test's threat is reread first: one that still applies is
  rewritten against the state engine, not dropped.
- **Rename** the adversarial area "sync log" to "sync state" (and "sync log, item metadata" to "sync state, item
  metadata"), with `mise-tasks/test/adversarial-suites.txt` in the same change, as `CLAUDE.md` requires.
- **Keep:** `LongRunningItemMergeLawTests`, `LongRunningItemMergeExhaustiveTests`, `LongRunningMembershipForkTests`, the
  item-metadata suite (renamed as above), "sharing and membership", the transport contract (`SyncTransportContract`,
  extended with conditional replacement and change tokens).
- **New properties, model-checked** (exhaustively for 2–3 devices, 1–2 records, a small N and short histories, randomly
  and widened nightly beyond): (P1) any subset and any order of the accepted bands, folded, gives the same state;
  stated exactly only once the deletion question below is settled, and until then "the same state once every kept
  version has been republished, and never an unseen edit erased", as `10` §5 states now; (P2) nothing is lost but by a
  person's discard, against ground truth kept apart from the metadata (as the late-write simulation does now); (P3) a
  band below the reader's high-water mark is reported and joining it removes nothing, and a device whose stored state
  was rolled back never writes a band that lacks what its previous band held; (P4) in a shared vault, no band of an
  account is accepted on a head where it is not a member, and everything accepted before stays; (P5) the band
  assignment is total and stable: every record ID maps to exactly one band in 0 to N − 1 under a given key, the same on
  every device and every run, with known-answer vectors from Python's `hmac` (not from our own code), and a band holding
  a record that maps elsewhere fails; (P6) a band that fails any check never removes anything from the join: folding a
  set of bands with it gives exactly the fold without it (as built, a check of the band itself refuses the copy whole,
  and a record's own check refuses that record alone, which then adds nothing to the join and removes nothing from it:
  "Phase 1 status", departures 7 and 19); (P7) a clean-up loses nothing: after a retired ID's bands are
  cleaned up, a device that never read them reaches the same state as one that did, and a band of that ID served later
  changes nothing.
- **Flat cost:** with a counting transport, the downloads and verifications of a sync do not grow with the number of
  retired IDs (0, 10, 50), only its listing entries, N for each.
- `LongRunningVaultSimulationTests` adapted: restores take new IDs and leave the old ones' bands, the person retires
  some, administrators clean some up; A1 withholds, rolls back, deletes and duplicates bands and moves change tokens;
  same-hardware restores repeat counters; compare-and-swap saves are lost.

### Threat model (`02-architecture.md` §2)
- **A1 sync store.** Still cannot read, forge or move a band (signatures, AEAD, context, the band check). Can no longer
  stall a stream by squatting a number (Z24, Z31, Z164) or a copy budget (V64, V68), or make a device reuse a number
  after a reset. Still withholds, replays and serves stale bands: rollback below what a device saw is detected; a
  missing band of an enrolled device is detected (all N are written at enrolment), and a frozen one whenever the reader
  holds a later band of that device; a device's whole set frozen at one point for a reader that has seen nothing later
  is not detected. Learns which of a device's bands changed when and their sizes, more than segments show and less
  than per-record objects. Controls change tokens: it can force downloads, or hide a band's change, which is
  withholding. Can delete bands, which their authors write again and whose absence is reported; a clean-up's deletion
  is told apart from A1's by the retirement record, which A1 cannot forge (an account's device signs it, and it counts
  only for an ID that account's signed registry shows revoked); withholding a record only makes readers report the
  retired ID's bands missing (a false alarm: their content is in the cleaner's bands); replaying one changes nothing;
  serving deleted bands again gets them refused. Weaker on late writes in a shared vault (decision 3).
- **A2 thief, locked device.** Unchanged from today: the device key stays `ThisDeviceOnly` and bound to its hardware.
- **A3 thief, unlocked device, app locked.** Unchanged.
- **A4 current member.** Out of scope by the owner decisions: a member is trusted like the account's own devices, may
  write every record, the vault's description included, and changes membership only as an administrator. No longer
  able to squat another member's stream position or name a stream (Z164); can still plant junk copies under another
  device's band name on a file provider, delaying that one band of that device.
- **A5 former member.** Weaker, and accepted by the owner decision: a late write reaching a device that has not heard
  of the removal is kept and spread (decision 3). Reading is unchanged: rotation and re-encryption (ADR 0007), now
  without waiting.
- **A6 web page, A7 import file.** Unchanged.
- **A8 local files.** Unchanged from today in what it can reach: the device key, the counter reservation and the
  per-device high-water marks are in the `ThisDeviceOnly` Keychain. What it can plant shrinks: no stash, chain rows,
  move record, owed take-outs, stream index or pending-deletion table; it can still roll back the sync state's
  high-water marks and change tokens (a rollback of them costs downloads, and is harmless in a join) and the record
  store (the device joins its own bands before writing).
- **Revoked device of the account.** Its bands are refused; what it brought is handed on by devices that joined it
  (decision 3), and once handed on an administrator may clean its bands up (decision 1).

## Alternatives considered
- **(A) Keep the log and keep hardening it.** It works, and the merge underneath is sound. Not chosen because the
  findings have not stopped: of the rounds from the thirteenth to the twenty-fifth, all but the twenty-fourth found Low
  or Medium rows, several of them regressions brought by the previous round's fix (Z204 → Z208, Z216 → Z222, Z236 →
  Z239, Z258 → Z262, V56 → V58), and twelve open owner decisions are about states only this architecture has. Its
  strongest argument is that the work exists and is tested; nothing in this ADR is.
- **(B) CloudKit as the authority.** One record per item, compare-and-swap with server change tags, `CKShare`
  participant permissions enforced by Apple's server (removal would then be the server's rule, closing the late-write
  window except to A1), `CKSyncEngine` for scheduling and push. Fairly: it is probably the simplest design that could
  ship, and Apple maintains the hard parts. Not chosen because it trusts Apple's server for ordering and write
  authorization, which A1 includes (§2: compromised iCloud account, Apple insider), unless our signatures are kept, at
  which point it is this ADR over CloudKit; because it drops "any file-based cloud" (G5, F7.2) and iCloud Drive; and
  because none of it can be tested on Linux, where every other sync gate runs. The state design runs over CloudKit as a
  transport, with `CKSyncEngine`, so this choice can be revisited without redoing it.
- **(C) Automerge with Keyhive.** Automerge is a mature CRDT library and Keyhive and Beelay would add capability-based
  access control and sync. Not chosen: Keyhive and Beelay are still in development per Ink & Switch's notebook
  (https://www.inkandswitch.com/keyhive/notebook/; not re-checked while drafting, as the site was unreachable from the
  drafting session); without Keyhive, anyone with an Automerge document's ID can write to it; the Swift package is a
  Rust core shipped as an XCFramework, a binary target, which `CLAUDE.md`, `07-supply-chain.md` and
  `assert-no-dependencies.sh` refuse (no third-party dependency without an ADR, no `.binaryTarget`); and Automerge keeps
  history, which sits badly with permanent deletion: a 2023 paper notes Automerge lacked garbage collection
  (https://arxiv.org/pdf/2311.09929), which may be out of date. It would also replace `ItemMerge`, whose semantics
  (F7.6's kept conflicts, F7.7) are specified and checked here.
- **(D) MLS (RFC 9420).** It solves continuous group key agreement, with forward secrecy and post-compromise security
  for messages. It does not decide who may write stored state, nor how concurrent states merge, which is what this ADR
  is about; it assumes a delivery service that orders commits; and no implementation is among the primitives the project
  ships. Rotation on removal (ADR 0007) already gives the key property needed here.
- **(E) One object per record per device** (this ADR's previous draft, the Agile Keychain shape). An edit uploads about
  4 KiB instead of a band, and a scan observation only its record. Not chosen: a vault would hold 2,000 to 12,000
  objects (30 CloudKit pages, and a walk of up to 12,000 files on iCloud Drive, which is slow to sync very many small
  files; a judgement), A1 would see which record changed when, and withholding would have no complete set to be
  measured against. Shared bands are weighed in decision 1.

## Prototype plan
A spike behind the existing `SyncTransport` port: a new `StateSyncEngine` beside `SyncEngine` in `WatchwordSync`, which
stays portable (Foundation only; keys only through `SyncKeyring` and `RecordMerger`, the band key included), using the
existing mergers.

Scope (an estimate in files, not time):
- `WatchwordSync`: about 7–9 new files (the band and its context, names and the band assignment, the engine, its local
  state (high-water marks, change tokens) and store port with an in-memory store, a counter-reservation port, a
  write-admission port for decision 3, the retirement record and clean-up), and `SyncTransport` plus
  `InMemorySyncTransport` and `FileSyncTransport` gaining the conditional replacement of an own object and change tokens
  in listings.
- `WatchwordTestSupport`: the transport contract extended; a state-sync test client; a hostile store that withholds,
  rolls back, deletes, duplicates, moves change tokens and makes conflict versions; a counting transport; fakes for the
  reservation and admission ports.
- Tests: 4–6 new files (engine, the exhaustive delivery model, a `LongRunningStateSyncSimulationTests`, an adversarial
  suite not yet in the CI list).
- Phase 2, only if phase 1 passes: an engine switch in `VaultSession` (2–4 files in `WatchwordKit`) to run
  `LongRunningVaultSimulationTests` on it; drafts of the replacement and change tokens in `CloudKitTransport` and
  `CoordinatedFileSyncTransport`, which only a Mac run (`mac-run.yml`) can build.

Exit criteria:
1. `LongRunningItemMergeLawTests` and `LongRunningItemMergeExhaustiveTests` pass unchanged (they test the merge, which
   the spike must not touch).
2. The delivery model check (P1–P7) passes exhaustively at its small bounds, with P1 stated exactly.
3. The long vault simulation, adapted, converges with partitions, restores, retirements and clean-ups, rollbacks, A1's
   withholding, deletion and duplication, lost compare-and-swaps and repeated counters, and loses nothing against
   ground truth.
4. Measured band sizes at N = 16, 32 and 64, for 1,000 and 5,000 items and 2 and 6 devices: bands per vault, listing
   bytes and pages, upload bytes per edit and per sync, the weekly cost of scan status in the item bands and in a set of
   its own, a new device's first download; against the log engine on the same histories.
5. Measured on a Mac against iCloud Drive: how a rewritten band file behaves (how soon another device sees it, conflict
   versions when the same device writes twice, eviction and dataless files, coordination time for a vault's bands,
   whether modification date and size are a dependable change token). Not knowable on Linux.
6. Flat cost: a sync's downloads, verifications and time do not grow as retired IDs' bands pile up, beyond one listing
   entry each.
7. A go/no-go list, answered honestly: go only if (1)–(3) and (6) hold, the deletion question has an answer the owner
   accepts, the upload per edit and the scanning cost are acceptable, iCloud Drive carries rewritten bands (5), and the
   owner accepts decision 3's late-write semantics; no-go, or go for CloudKit only, if iCloud Drive cannot.

### Phase 1 status (2026-12-07, revised after review)
Built on Linux, beside `SyncEngine`, which is untouched and passes as before; `WatchwordSync` still imports only
Foundation and the package's own modules, and reaches keys only through ports. Nothing is wired into `VaultSession`.
The review of phase 1 (findings 1 to 22) is answered below: each finding is fixed, with a test, or accepted here with
a reason. So is the second review (findings N1 to N5, notes I1 to I7), which found that two of the first round's fixes
had traded one problem for another (finding 5's for a stall, finding 2's for a fetch at every sync) and that the
clean-up's confirmation did not cover everything the cleaner held: each is fixed with a test that fails without the fix
(departures 17 to 23), or accepted below at its full strength. The third review (findings NEW-1 to NEW-5, notes A to
E) found the clean-up's confirmation still weaker than stated, an upgrade that wrote bands nobody could read, a hand-on
that dropped a later version, a clean-up that one token move stopped for good, and a held-back edit that was never
released; each is fixed with a test that fails without the fix (departures 15, 17, 19, 21 and 25), and its notes are
fixed or accepted below. Where a fix trades one cost for another, the trade is stated beside it.

**What was built.**

- *Two envelope kinds,* `syncBand` (128) and `syncRetirement` (129), critical by ADR 0009's ranges. Every reader
  checks an envelope's kind before its context, signature or AEAD, so a band cannot be read as any other kind of
  object nor the reverse. Tested (`AdversarialBandSyncTests`): a band presented to the log engine as a segment, a
  segment presented to the band engine as a band, a band and a retirement record for each other, and a band copied
  into another vault. A band presented as a snapshot or an item record, and the reverse, goes through the same kind
  check and is not tested. A band holding a record of a kind that is never a record (a segment, a snapshot, a band, a
  key wrap) is malformed (`notARecordKind`), not of a later version (review finding 18).
- *A band transport port,* `BandTransport` (`BandTransport.swift`), beside `SyncTransport` rather than in it: the
  "never add an update to `SyncTransport`" invariant stands until phase 2 decides. Listing returns a token per name;
  `put` replaces everything under a name, current object and copies, conditional on the token read (`nil`: nothing
  there); `delete`; `create` (written once) for retirement records. `InMemoryBandTransport` refuses a stale write as
  CloudKit does, or keeps both as a file provider does and then lists the name under a token the writer was not given;
  it can plant copies, tamper, roll back to any earlier contents and move or hold a token. `HostileBandTransport`
  (test support) wraps any band transport to drop, freeze, duplicate and shuffle listings, withhold fetches, serve
  random earlier versions, race a second installation's write, and count everything. `BandTransportContract` runs
  against all three.
- *The band format* (`BandLocation.swift`, `BandPayload.swift`): names `vault/<vault>/band/<device>/<NN>` and
  `vault/<vault>/retired/<retired>/<cleaner>`; a container (`BandObject`, `WWBO`) carrying the format version, band
  count and counter before the signature and envelope; a payload (`WWBD`) with the vault, device, index, count,
  counter, the device's table of band counters, and records sorted by ID and kind, each with its live row (the sealed
  record envelope as stored), its joined erasure, or both; a retirement payload (`WWBR`). Binary and canonical in the
  manner of `SyncPayload`: the envelope's context is canonical CBOR as everywhere, but `CanonicalCBOR` has no decoder
  by design, so what must be parsed has a bounded reader of its own.
- *A key port,* `BandKeyring`: the current key ID, the band digest, sealing, opening, signing and verifying bands, the
  retired devices, and a verification epoch (what a band is checked against: trusted and revoked devices, vault key
  IDs). `FakeSyncKeyring` implements it over its keyed checksum; `VaultSyncAdapter` is phase 2.
- *A merger port,* `BandRecordMerger`: a `RecordMerger` that can also open a version alone (`admit`), so that the
  engine opens every version on arrival (departure 7). A protocol of its own, so `SyncEngine`, its mergers and
  `VaultSession` are untouched; `ItemRecordMerger` conforms, and phase 2's `KindRoutingMerger` would route it.
- *Assignment* `BandFormat.band(ofDigest:bandCount:)`: the digest's low bits, N a power of two; the digest only through
  the keyring.
- *The engine,* `BandSyncEngine`, with its state (`BandSyncState`: counter, own counters and tokens, dirty bands, the
  versions its bands carry and the merge results it stored, by stamp and sealing, erasures and the deletions recorded
  before their commit, accepted tokens, tokens refused for their bytes with the epoch they were checked against,
  high-water marks, floors, the quarantine, cleaned-up and handed-on devices) behind `BandStateStore` with an in-memory
  store. `pull`, `publish`, `sync`, `erase` (a permanent deletion) and `cleanUp(retired:)`, as decision 1 describes;
  details below where they differ.
- *Tests* (Swift Testing). `Tests/WatchwordSyncTests`: `BandTransportTests`, `BandFormatTests` (format, P5, kinds that
  are never records), `BandSyncEngineTests` (enrolment, lazy writing and a merge result that uploads nothing, conflicts,
  deletion and its order against a stop, rollback, frozen and missing bands and a junk name, a commit per band, registry
  lag and the refusal epoch, a rolled-back device, a store-only rollback, an own band that cannot be joined whole or has
  copies left unread, a replay that forces no rewrite, a reused stamp, lost compare-and-swap on both kinds of store,
  locking, hostile listings, an erasure above the ceiling, an own band over the size limit, a quarantined version
  superseded, an own band that carries on what its join refused or kept out of reach, one with two refused versions that
  waits, and a held-back edit, or another device's held-back row, written once the carried version joins as the local
  row), `BandRetirementTests` (P7, a clean-up whose rewrite stops, whose pull stops, that finds the retired ID's version
  only in its quarantine, any quarantined entry of the ID, or a band changed after its check, its byte-exact containment
  check, a held retirement record, the hand-on before a record, passed-over records kept through a clean-up and a
  hand-on, a full stash and two different passed-over versions at one version that refuse one of two clean-ups, the
  later of two passed-over versions handed on, an upgraded device whose bands it and others read, a learned kind joined
  from the stash, kept aside for its context or left there out of reach and never written beside the store's row, the
  stash's cap per carrier, a retired band read again that passes over a version the stash does not keep, flat cost at 0,
  10 and 50 retired IDs), `BandFormatTests` also refusing to encode two entries for one record and kind,
  `LongRunningBandSyncSimulationTests` (P1 and P2 over random histories) and `LongRunningBandSizeTests`.
  `Tests/WatchwordAdversarialTests`: `AdversarialBandSyncTests`, "Adversarial: sync state (prototype)", listed in
  `mise-tasks/test/adversarial-suites.txt` (review finding 19), with the kind swaps above, P6 against A1 and against an
  insider's signed band (each with its exact reason, finding 8), a poisoned row, U5's jump bound, a replayed band, a
  retirement record with its counter relabelled, a junk and an unreadable retirement record, and a swapped envelope of a
  record the reader does not hold, an author no registry lists remembered under the epoch (with a retirement record
  whose cleaner the registry does not list), an oversized copy of an own band replaced, a passed-over record in the
  wrong band or above the ceiling refused and never kept, a clean-up that deletes nothing while a band it wrote carries
  another version in a row's place, and a retired band whose token moved after the revocation, deleted when it holds the
  same bytes and kept when it holds a version written after the revocation, junk, or a late copy past what a fetch
  reads.

**Measured sizes** (`LongRunningBandSizeTests`, `WATCHWORD_LONG_TESTS=1`; one device's state; fake sealing, whose
envelope is the production header and AAD with a 16-byte tag, so record sizes are production sizes, and whose
signature is one 64-byte tag where production has two; a synthetic login of four fields, two note lines and one
history entry seals to about 4.4 KiB with its sync metadata, ADR 0007's figure; upload per edit is the mean of 20
single-item edits; listing pages at CloudKit's 400 names; first download for six devices is six whole states):

| N | items | sealed item | device state | average band | largest band | upload per edit | names, 2 / 6 devices | listing pages (400), 6 devices | first download, 6 devices | log: segment per edit | log: snapshot |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 16 | 1000 | 4476 B | 4439 KiB | 277 KiB | 364 KiB | 299 KiB | 32 / 96 | 1 | 26632 KiB | 5 KiB | 4446 KiB |
| 32 | 1000 | 4476 B | 4449 KiB | 139 KiB | 200 KiB | 152 KiB | 64 / 192 | 1 | 26692 KiB | 5 KiB | 4446 KiB |
| 64 | 1000 | 4476 B | 4481 KiB | 70 KiB | 111 KiB | 78 KiB | 128 / 384 | 1 | 26884 KiB | 5 KiB | 4446 KiB |
| 16 | 5000 | 4516 B | 22360 KiB | 1398 KiB | 1539 KiB | 1414 KiB | 32 / 96 | 1 | 134163 KiB | 5 KiB | 22368 KiB |
| 32 | 5000 | 4516 B | 22371 KiB | 699 KiB | 792 KiB | 685 KiB | 64 / 192 | 1 | 134223 KiB | 5 KiB | 22368 KiB |
| 64 | 5000 | 4516 B | 22403 KiB | 350 KiB | 470 KiB | 367 KiB | 128 / 384 | 1 | 134415 KiB | 5 KiB | 22368 KiB |

A band's name is 87 bytes (`vault/`, two UUIDs, `band/`, two digits), so a listing of 192 names is about 17 KB of
names plus tokens, on one CloudKit page; for two devices, halve the names and divide the first download by three. The
log's segment for the same edit is about 5 KiB and its snapshot about the device state, so the band engine uploads
about 30 times a segment per edit at N = 32 and 1,000 items, or about twice the log's per-edit cost with a snapshot
amortised over 64 segments (about 5 + 4,446 ÷ 64 = 75 KiB), as decision 1 estimated.

Against decision 1's table, the per-edit uploads match the estimates (state ÷ N, with the luck of the assignment).
What the table does not show: **every write of a band is preceded by a download of the same band**, because the
engine joins its own band before rewriting it (decision 1, "Writing (lazy)") so that a rolled-back store never writes
a band lacking what the last held; a device's own tokens cannot tell it its store was rolled back. An edit therefore
costs about twice the upload figure in transfer. Phase 2 may keep a digest of the last band written somewhere the
store's rollback does not reach (the Keychain beside the counter) and skip the download when the store still holds
everything that band held; that needs a design.

**Where the build departs from, or had to add to, the ADR.**

1. *The counter cannot come from the name,* as a segment's sequence does: a band's name is fixed. The reader needs it
   before decryption, to build the context it expects, so the container carries it (with the count and the format),
   believed only because the envelope's context binds all three and the signature covers that envelope.
2. *`EnvelopeContext` has six fields and a band needs eight bound* (vault, device, index, count, format, key,
   counter, kind): the prototype packs format, count and index into `schemaVersion` (`format << 32 | count << 16 |
   index`). Phase 2 decides whether the context map grows a field instead.
3. *Dirtiness must be decided by edits, not by stamps.* A merge result is written by this device, so a stamp-based
   rule ("an own row not yet published") cannot tell an own edit from a merge; and once a merge has replaced an own
   unpublished edit, the edit's stamp is gone. The engine marks a band when it first reads an own unpublished row,
   before merging over it, and records the merge results it stored so that they alone are no reason to write.
4. *The hand-on is needed without a clean-up too, and comes before any retirement record.* With lazy writing a device's
   bands need not hold what it merged from a device that is then revoked; decision 3 says the device rewrites what that
   band brought, and the prototype does so for every band of the revoked device that held a record (empty bands bring
   nothing). Without it P7 fails for a device that joins later. The hand-on runs before a retirement record is acted on,
   whatever the record's counters say (review finding 10): they are the cleaner's word, an equal counter need not mean
   equal content, and a cleaner can be buggy. It costs one rewrite per carrying band, once. The record's counters are
   carried and decide nothing.
5. *A revoked device's bands are never fetched,* not only "once joined": under forward-only acceptance a band not
   accepted before the revocation is refused whatever it holds, so fetching it can only cost. Flat cost then holds
   from the first sync, not after it.
6. *A file provider's conflict version reaches the owner after the fact.* The in-memory model lists the name under a
   token the writer was not given, the owner's next pull fetches both copies and the owner writes once more, which
   removes them. Whether iCloud Drive's date and size do this is exit criterion 5.
7. *Every record is opened on arrival, U5 is built, and a record's own failure costs that record alone* (review finding
   3; this replaces the departure that said a record the merger never opens is not checked). Decision: the engine opens
   every version on arrival (`BandRecordMerger.admit`) unless it already holds exactly those bytes, so that a version
   which does not open is never stored, never shown as an unreadable item, and never carried on in a band under the
   reader's own signature. The cost is about one opening per version a device first sees: where it holds the record,
   the merge opens the version anyway, and a band is fetched again only when its token moves. This departs from the log
   engine, which in a vault with no judge stores such a version unopened. U5 is built as the log engine has it:
   versions and erasure stamps above `maximumVersion` (2^62), or more than `maximumVersionJump` (2^20) above the highest
   this device holds, are kept aside and never stored; jumps are tried again, lowest first, once the rest of the pull is
   joined, and a device that holds nothing takes what it reads as its baseline (Z25). A record that fails its own checks
   (its context, its band, opening, U5, the merge) is kept aside alone in the quarantine (`BandSyncState.quarantine`,
   capped per carrying device; never stored, merged from or written into a band) and the rest of its copy is joined.
   That is sound, and P6 holds per record, because the copy's signature and AEAD have already vouched for the band as a
   whole: the record's own failure says nothing about the others, which its author stated as genuinely as any band,
   and a refused record adds nothing to the join and removes nothing from it. In an owner's rewrite of its own band, a
   record refused for its bytes is not written again (decision above: no version that does not open is carried on
   under the reader's signature), while one refused for a reason of the owner's own (a merge that failed, an invalid
   merge result, a version out of reach) is carried on as it was (departure 19). One exception, which the reader cannot
   avoid: a record of a kind it does not carry is carried on unopened, under its own signature, since it cannot open
   it (departure 21; review note E). A later version that carries the kind and refuses such a record keeps it aside as
   carried by the device whose band held it (departure 25), which can keep that device's clean-up waiting (accepted,
   note C). A check of the band itself (container, kind, context, signature, AEAD, payload, location) still refuses the
   copy whole. So one bad record, of a buggy signer in phase 1 or any member in phase 2, can no longer make every
   genuine band carrying it unacceptable for good. Phase 2's admission (decision 3) is per account, not per record,
   so this opening on arrival is what keeps the gap from reaching shared vaults.
8. *What is remembered of a refusal* (review findings 2, 14 and N4). A name is remembered as accepted, or as refused
   for its bytes (container, kind, context, payload, a bad signature by an author the registry lists, a signature by an
   author the registry does not list, a failed AEAD, what the payload says against where it was found, a record's
   context, band, opening or ceiling; and a retirement record held because its device is not revoked here), until its
   token moves or the reader's refusal epoch does: the keyring's verification epoch (trusted and revoked devices, key
   IDs), the band format and the kinds carried. An author the registry does not list is in that class since review
   finding N4: anyone can create a name under a device ID they made up, and fetching it in full at every sync made each
   such name a cost per sync; the epoch moves when the registry does, so a band of a device the registry listed late is
   read once it catches up (`registryLag`), at the cost of every remembered refusal once more per change of registry.
   `GatedBandKeyring`, the test keyring that hides devices from a reader, now moves its epoch with what it hides, as
   the contract asks. A refusal of the reader's own (a merge that failed, a version out of reach, the vault locked, a
   storage failure) is not remembered, and the name is fetched again at the next sync, as the log engine retries a
   refused object, until its author is revoked: from then on its bands are never fetched (departure 5), so that retry
   never comes. What such a band held stays in this device's quarantine for the person (reported, while it holds a
   revoked device's version, as `retiredHeldAside`), and no clean-up of that device by this one deletes anything
   (departure 17). Cost: a band with a record that keeps failing to merge, or stays out of reach, is fetched at every
   sync until its token moves or the record joins; every change of registry or keys fetches every band refused for its
   bytes once more.
9. *Each band's join is committed alone* (review finding 15), conditionally on the rows it read, and its token
   accepted only after that commit: a save that lands during a pull costs the band its join touched, never the pull,
   so a busy device's first sync of a large vault finishes. `sync` goes on to publish after such a band.
10. *An own band is written only over what that attempt joined whole* (review findings 5, 6, 7, N2 and N3).
    Publishing joins the band first, and the `put` names only the token of that join: every copy read (bar copies over
    the size limit, which are provably not this device's, departure 18), none deferred, the join committed, and every
    record of every copy either joined or carried on as it was (departure 19); or nothing there at all. A band whose
    fetch failed, was withheld, had copies past `maximumCopiesPerBand`, or held two versions of one record this device
    could join with neither the other nor what it holds, is not written; it stays dirty and is reported
    (`ownBandsNotJoined`). A withheld band reads as nothing there, so its write names no token and a store that can tell
    refuses it.
11. *An own band is written again after a pull only for what it must carry on* (review finding 16): a copy above the
    counter this device last wrote there (a restore, a racing write), or one whose join changed what it holds. A stale
    or replayed copy, or junk beside the band, costs no upload; junk goes at the owner's next genuine write.
12. *A permanent deletion is recorded before it commits* (review finding 11, Z28's order): the erasure, the dirty band
    and a pending mark are saved, then the deletion commits, then the mark goes; a save meanwhile withdraws them. A
    deletion recorded and not known to be committed is committed at the next load if the row is still the one read,
    and its erasure kept if the row is gone or was written since (it removes only what this device had seen). Phase 2
    signs the recorded erasure, as the log signs its prepared tombstone. One consequence, accepted (review note I6): if
    the app stops between the record and the commit and the person edits the item before the next sync, the edit stays
    here and the erasure goes out, so other devices trash their earlier version of the item while this one shows the
    edit; the edit then reaches them as a version kept after a deletion, as any edit concurrent with a deletion does.
13. *Published versions and merge results are matched on their sealing* (review finding 12): the stamp and the
    envelope's header through its nonce, unique to each sealing under a key. After a rollback of the record store a new
    edit given a published stamp is still written. Phase 2 may keep a SHA-256 of the envelope instead, through the
    keyring.
14. *Bands are expected only of a device whose band this reader accepted,* and of itself once enrolled (review finding
    13): a name in the listing alone is anyone's to create.
15. *The clean-up confirms what it wrote* (review findings 1, N1, N5 and note I2). It deletes the retired ID's bands
    only if its pull neither locked nor met a save, the bands its publish wrote hold, byte for byte, every row the store
    holds and every erasure this device knows once the publish is done, every record of a kind it does not carry that
    the retired ID's bands held is in what it wrote byte for byte, and every own band is listed with the token it wrote.
    Otherwise it throws (`ownBandsNotConfirmed`, `retiredBandsNotJoined`) having deleted nothing. (A later version or an
    erasure used to count as holding a row, so a band that carried another version in the row's place, departure 19,
    passed, and the retired bands, the row's only carrier on the transport, were deleted: finding NEW-1.) One byte-exact
    rule replaces two checks: one for held-back rows (a held-back row is by definition not what its band holds) and one
    that every own band was written after the join (a publish that stopped early fails the rule unless what it left
    unwritten holds nothing, which loses nothing; the third review's mutation run showed it decided nothing more). Cost:
    a clean-up waits while any own band carries a version in a row's place, whoever wrote it. P7 rests on this order
    together with departure 17's checks before it; with both, everything the cleaner accepted of the retired ID is in
    its own bands before anything is deleted, and what it did not accept it refuses, as every device holding the
    revocation does.
16. *A retirement record's container counter is fixed at 0,* and any other is refused (review finding 17), so the
    record has one encoding.
17. *A clean-up needs every band of the retired ID to add nothing, and nothing of it held only aside* (review findings
    N1 and NEW-4). A band of the retired ID this device refused for a reason of its own (a merge that failed, a version
    out of reach, the quarantine full), deferred, or never read before the revocation is fetched no more (departure 5),
    so a version of it held only in the quarantine would be in no band once the retired bands are deleted. The clean-up
    therefore throws `retiredBandsNotJoined`, deleting nothing, while the quarantine holds an entry the retired ID
    carried or its stash dropped one. A listed band of the ID that this device did not accept at its single listed token
    is fetched once more, every copy whole, and goes ahead only if every copy passes the band's own checks (container,
    kind, context, AEAD, payload; not a record's own checks, which decide what is accepted, and nothing here is) and,
    joined in a dry run against what this device holds, would change no row and no erasure, and every record it passes
    over is the one the stash keeps for that device. Nothing of it is committed or accepted (decision 3), and its
    signature is not asked for: a revoked device's never verifies, and a band that adds nothing loses nothing when
    deleted, whoever wrote it. (Before, any token move after the revocation stopped every clean-up of the ID for good:
    finding NEW-4.) At deletion it lists again and goes ahead only if the names and tokens are those of its first
    listing. That narrows the race and cannot close it: `delete` takes no token, so a write between the second listing
    and the deletion is deleted unread (review note A), which loses nothing that decision 3 would accept from a revoked
    ID. Costs, accepted: a device that heard less of the retired ID than the latest it wrote can never clean it up,
    since what it never read adds something; another device that accepted everything can, unless a band of the ID holds
    what was written after the revocation, or junk, which adds something or does not open and keeps every clean-up of it
    waiting for good (whether to delete content decision 3 refuses anyway is for the owner), or unless it holds a record
    of the ID in its quarantine (note C, below). The lagging device hands on what it holds and acts on the other's
    retirement record. Nothing but the person brings a quarantined version of a revoked device back (as in the log
    engine, nothing is merged from the quarantine); the screen for that is phase 2's.
18. *A device never writes a band over `maximumBandLength`* (review finding N3), so a copy of its own band over the
    limit is provably not its own (it never wrote one) and is replaced unread, reported as `ownCopiesOversized`. One
    planted oversized file used to stop the owner writing that band for good. A band whose join would pass the limit is
    left dirty and reported (`ownBandsTooLarge`), and the counter it reserved stays used; what a device does then is
    open question 2. The argument rests on every device of a vault using the same limit, and on the transport reporting
    sizes truthfully; one that lies about a size can have the owner replace a band unread, which is no more than A1's
    power to delete it.
19. *An own band carries on what its join refused for a reason of the owner's own* (review finding N2). A record of an
    own band's copy that fails to merge, gives an invalid merge result, or is out of reach used to be dropped from the
    band's next write, though it was genuine and opened; with the quarantine full, it was then on no device. Now the
    write carries that record on as the band held it (its erasure joined with this device's), and the store's version
    of it waits, held back (`BandSyncState.heldBack`; reported as `ownWritesHeldBack` when this device wrote the row,
    review note D). It is released when a whole read of that band carries nothing in its place: the carried version
    joined, whether the join changed the row or kept the local one (review finding NEW-5: a join that kept the local row
    used to leave it held back for good), or a later band of this device's own written over it. The band is then dirtied
    and the store's version written. An edit made while the join still fails is held back again; it does not end the
    wait. A version out of reach is carried on only once it opens (decision 7). Two such versions of one record that
    neither holds the other cannot share the slot: the band is not written (`ownBandsNotJoined`) and waits. Cost: a band
    that carries such a record is not remembered as accepted, so it is fetched again at every sync until the join
    succeeds; the owner's edit of that record reaches nobody meanwhile. `heldBack` stays: without it a stuck band would
    be rewritten at every sync, and it also covers a retired device's row that a band carries in place of the store's.
20. *A retirement record's cleaner revoked later* (review note I5): it is refused for its bytes under the epoch like a
    band of an unlisted author (departure 8), so it costs one fetch per change of registry, not one per sync.
21. *Records of a kind the reader does not carry are kept and written on* (review finding N5). The reader keeps each
    byte for byte with the device whose band carried it (`BandSyncState.stash`, the latest that carrier's bands held,
    capped per carrier by `maximumStashedPerDevice`), after the checks it can make unread: U5's ceiling and its band.
    Its own bands write on, per record and kind, the latest version (by version, then by bytes) that it or a device
    revoked, handed on or cleaned up here carried. (Its own band's entry used to win, so the hand-on dropped a retired
    device's later version: finding NEW-3.) That rests on an assumption, as every rule for versions it cannot open must:
    a higher version of an ignorable kind holds a lower one, as a version written knowing the earlier does. Residual: an
    entry of a cleaned-up device whose only carrier left is this device's own band, concurrent with a revoked device's
    higher version, is displaced from the transport and stays only in this device's stash; phase 2 decides it with the
    kind's merger. A live device's records stay in its own bands (lazy writing). So the hand-on and a clean-up carry the
    latest on, and a device of a later version that joins afterwards reads them from the cleaner's bands
    (`cleanUpKeepsPassedOverRecords`, `handOnCarriesPassedOverRecords`, `handOnWritesTheLaterPassedOverVersion`). A
    clean-up still refuses unless every such record of the retired ID is written byte for byte, and the stash had room
    for all of them: of two versions of one record at the same version with different bytes, only one fits, and the
    other device's clean-up waits. The payload keeps such entries as encoded (`OpaqueBandRecord`), so a band written
    with them parses back to the same entries, and a reader that carries the kind reads them as records.
22. *A quarantined version leaves once its carrier's later version is joined* (review note I1). A carrier's band is its
    joined state and contains what it carried before, so a version joined from the same carrier that holds the
    quarantined one (equal, or a later version and erasure) takes it out; before, only identical bytes did, and stale
    entries filled the carrier's share.
23. *Two small checks* (review notes I2 and I4): a clean-up whose pull locked or met a save throws
    `ownBandsNotConfirmed`, as one whose publish did; and `erase` refuses (`ItemMergeError.versionOverflow`) an erasure
    whose stamp would pass `maximumVersion`, which every reader would refuse for good.
24. *Not built in phase 1:* the counter reservation in the Keychain (the counter is in the band state); the
    write-admission port of decision 3 (no shared vaults here; P4 is untested); staging while locked (signatures are
    checked without keys, but nothing is kept between syncs, so a locked sync downloads again when unlocked);
    persistence and signing of the band state, the quarantine and the deletions recorded before their commit (all
    in memory); a way for the person to see or discard what the quarantine holds; scan status and vault metadata (only
    items are carried); re-banding at a rotation; who may clean up (any device of the account may); the registry entry
    in a retirement record (an opaque field); fetching again, when a version learns an ignorable kind, what the stash
    dropped when it was full (`stashDropped`; what it kept is joined, departure 25); persistence and signing of the
    stash; a store that lists none of a device's own bands throws `resetSuspected` and uploads nothing (open question 4
    stays open).
25. *One entry per record and kind, and the stash joined once its kind is carried* (review finding NEW-2). (A version
    that learned a kind used to write the stash's entries on beside its records of the same slot, two entries for one
    record and kind, which every reader, itself included, refuses whole.) Each pull, after the hand-on, joins the
    stash's entries of a kind this device carries through the path a band's record takes: its own context, U5's ceiling
    and jump, opening, the merge, one commit conditional on the rows read. An entry joined, or refused for its bytes and
    kept aside in the quarantine with its carrier, leaves the stash; one refused for a reason of this device's own stays
    and is tried again. Joining the stash stands in for fetching the carriers' bands again, which a revoked device's are
    not. Only kinds this device does not carry are written on unread, and `BandPayload.encoded` refuses (`notCanonical`)
    a band with two entries for one record and kind, so a writer never seals one: such a band is left dirty and reported
    (`ownBandsNotCanonical`). Tested (`upgradedDeviceWritesReadableBands`, `learnedKindJoinsTheStash`): an upgraded
    device's bands are read by itself, an older device and another upgraded one.

**Accepted, with reasons.**

- *An insider can keep an owner from rewriting one of its bands* (residual of review finding 5, stated at full
  strength after the second review). Anyone who can create files beside the owner's band (A1, or a member on a file
  provider, A4) and plants more than `maximumCopiesPerBand` copies of it, each within the size limit, stops the owner
  writing that band, once and for good: it is reported (`ownBandsNotJoined`), nothing already written is lost, and
  nothing is written over what was not read, but the owner's later edits of records in that band reach nobody until the
  copies are gone. One oversized copy no longer does it (departure 18). A1 could stop the band's readers by withholding
  as well, but has to keep withholding from every reader, where a planted file works once; and A4 cannot withhold at
  all. Phase 2 pages through every copy of an own band (an offset, or a higher bound for own names), which ends this.
- *A record refused for its bytes is not carried into the owner's rewrite of its band* (residual of P3): if a copy of
  an own band holds a record that does not open, or fails its context, band or ceiling, the next write of that band
  lacks it; it stays in the local quarantine for the person. Carrying such bytes on under this device's signature is
  what decision 7 above forbids. A record refused for a reason of the owner's own is carried on (departure 19).
- *A device's whole first pull is its baseline for U5's jump* (review note I3), as the log engine's Z25 baseline is: a
  device that holds nothing of the vault takes every version it reads in that pull within the ceiling. So one buggy
  signer's version near the ceiling is accepted by each new device and written into all its bands at enrolment, under
  its own signature, while devices that held the vault before keep it out of reach and fetch that band at every sync.
  Accepted for phase 1, where only the account's own devices sign; phase 2, where any member signs, must decide
  whether the baseline is a band or a pull, or takes the median of the devices' bands.
- *A kind this version knows as never a record refuses a band as malformed* (review note I7), not as of a later
  version (`notARecordKind`, review finding 18). If a later version ever carries one of those kinds in bands, this
  version will report the band malformed rather than ask for an update. Such a later version bumps the band format
  (`BandFormat.version`), which this one refuses as `laterFormat` and reports as `requiresNewerVersion`; and the
  refusal is remembered under the epoch, which an upgrade moves, so the upgraded reader reads the band again.
- *An own band copy at the same counter with different bytes is not told apart* (residual of review finding 16): a
  racing write at the counter this device last used is joined, and forces a rewrite only if it changed what this
  device holds. Telling it apart needs the sealing of the last band written, which phase 2 may keep beside the counter.
- *Two decoders accept rows of kinds 128 and 129* (review finding 18): `SQLiteRecordStore.storedRecord` and
  `EncodedState.Stamp.decoded` now read them where they refused them as malformed. Harmless: no code writes such a
  row, every reader queries the store by the kinds it carries, and a stamp of such a kind matches no row; changing them
  would touch the log engine's state encoding, which phase 1 leaves alone. The log engine reports a segment entry of
  kind 128 as `unsupportedRecordKind` and an envelope headed 128 as `kindMismatch`, refused either way.
- *A record of a revoked device refused for its bytes keeps its clean-up waiting for good* (review note C). It is
  kept aside in the quarantine as carried by that device, a passed-over record refused for its band or ceiling is never
  kept, and either way its band is never accepted; nothing in phase 1 discards a quarantine entry (departure 24). Phase
  1 can make one only through a buggy client of the account's own; in phase 2 a member can do it to its own clean-up.
  Accepted for phase 1: phase 2's quarantine screen, where the person sees and discards such a record, is the remedy.
- *The stash only grows* (review note B). Entries of retired and cleaned-up devices stay, because the bands written on
  need them; it is bounded per carrier (`maximumStashedPerDevice`), and a carrier's count is now taken once per copy
  rather than once per record.
- *The hand-on and the dirtying after a retirement map a retired device's band index to the same index here* (review
  finding 21): that holds only while both bands are under the same key. Re-banding at a rotation (phase 2) must hand
  on by record, not by index.

**Open question 1, as built.** The prototype keeps `10-sync-correctness.md` §5's semantics. What holds, and is tested
(`LongRunningBandSyncSimulationTests`): without permanent deletion, P1 exactly (every reader that folds the store's
current bands with any subset of earlier versions, in any order, holds the settled devices' items); with permanent
deletion, (a) every reader and device holds the same erasures (their join is a set union, exact), (b) nothing saved of
an item nobody erased is missing anywhere, and (c) once every reader has published its bands (a version kept after a
deletion is its own write) and everyone has synced until nothing is written, all hold the same items. In the standard
runs (3 seeds, 3 readers each) and the long ones (3 seeds, 5 devices, 1,500 steps, 52 to 67 items erased, 8 readers
each) no reader differed before republishing; §5 shows that one can.

**Exit criteria, phase 1.**

1. *Met:* `LongRunningItemMergeLawTests` and `LongRunningItemMergeExhaustiveTests` pass unchanged; nothing in the merge
   was touched.
2. *Partly met:* P1 (as stated above), P2, P5 (over the fakes), P6 (per copy for a band's own checks, per record for a
   record's own, departure 7) and P7 (with the clean-up's checks and confirmation, departures 15, 17 and 21) hold,
   randomly and in targeted tests. P7 did not hold before the second review: a clean-up could delete a version the
   cleaner held only in its quarantine (N1), or a record of a kind it passes over (N5); nor before the third, when a
   band that carried another version in a row's place passed the confirmation (NEW-1). P3 holds as tested and with the
   residuals stated above: a band below the mark is joined and reported; a rolled-back device, and a device whose record
   store alone was rolled back, joins its own band before writing it; an own band is never written over a copy it did
   not read, or after a fetch that failed or was withheld. It did not hold before the review (findings 5 to 7), nor, for
   a record an own band's join refused for a reason of the owner's own, before the second (N2). The delivery model is
   not yet *exhaustive* at small bounds, and P4 needs shared vaults (phase 2).
3. *Not met:* the vault simulation needs `VaultSession` (phase 2).
4. *Partly met:* bands per vault, band and edit sizes, listing pages and a new device's first download at N = 16, 32,
   64 for 1,000 and 5,000 items, against the log's segment and snapshot. Not measured: scan status (not carried yet;
   an older device keeps it unread, departure 21, which costs its bands that much more),
   and the log engine on the same histories rather than the same vault.
5. *Not met:* needs a Mac.
6. *Met for retired bands, with stated costs elsewhere:* with 0, 10 and 50 retired IDs a sync after one edit fetches
   and verifies one band, a quiet sync none, and a new device the live devices' bands only; only the listing grows, by
   N per retired ID. A retirement record held because its device is not revoked here was fetched, verified and opened
   at every sync until review finding 14; it is now fetched again only when its token or the registry moves. A name
   under a device ID no registry lists, which anyone can create, was fetched in full at every sync until review finding
   N4; it is now remembered under the epoch like any refusal of its bytes (departure 8). What still costs a fetch per
   sync is a band refused for a reason of the reader's own (a merge that failed, a version out of reach), including an
   own band that carries such a record on (departure 19): only a genuine band of a trusted device can be one, so
   anyone's junk cannot. A change of registry or keys fetches every band refused for its bytes once more, junk
   included.
7. *Not yet answerable:* (3) and (5) are open, and the transfer per edit above is about twice decision 1's figure.

**Phase 2 needs:** `VaultSyncAdapter` as a `BandKeyring` (RecordCipher, `DualSignature` under a band signature domain,
the band digest with Python `hmac` known-answer vectors); the engine switch in `VaultSession` and the adapted
`LongRunningVaultSimulationTests`; scan status and vault metadata in the bands (`KindRoutingMerger`, which must conform
to `BandRecordMerger`); fetching again what the stash dropped once a version carries the kind; persistent, signed band
state, quarantine, stash and recorded deletions, and the Keychain counter reservation; the quarantine's screen, which
also ends note C's wait; which of two concurrent passed-over versions is written on (departure 21); staging while
locked; the write admission of decision 3 and P4; re-banding under a rotated key, handing on by record; paging through
an own band's copies; a baseline for U5 that one signer cannot set (note I3); what a device does when a band's join
passes the size limit; an exhaustive delivery model; decisions on departures 2 and 3 and the accepted items above;
drafts of the band transport over CloudKit and iCloud Drive, and a Mac run for exit criterion 5.

## Open questions
1. **Permanent deletion and P1.** Keep `10` §5's semantics (order may decide how much covered content rides along with a
   kept edit, until every kept version is republished), or erase value by value, which makes the fold a join exactly but
   splits items, which `10` §5 rejects.
2. **Scan status and band size**, by measurement: whether scan status shares the item bands (as decided) or gets a band
   set of its own, given the weekly cost above; whether 32 holds; the limit on a band's size (SEC9: up to 64 MiB an
   envelope, 1 MiB an item, so about 64 items at the payload limit fill a band, where today a snapshot holds the whole
   vault) and what a device does when a band's join would pass it; and record tombstones, which stay in their bands for
   good, as they do in snapshots now.
3. **A new device's first sync**: whether to fetch less than every band of every device (a device's newest set first is
   the minimum), which needs more than names.
4. **Self-healing against resets.** A device rewrites an own band A1 deleted; a store that lists none of its bands is a
   reset, and the person is asked first (§7.10). Where the line falls between the two.
5. **A frozen or missing band** (Consequences, "Withholding"): how it is reported, and whether a device whose bands look
   withheld should stop anything or only say so.
6. **Clean-up in the user interface:** when it is offered (after the person retires a restore's old ID, after a
   revocation, once retired bands pass some count, or only on request), whether a restore should prompt the person to
   retire its old ID, and whether clean-up should extend to the devices of an account removed from a shared vault,
   which the registry does not show revoked.
7. **The membership format** (§8.9): the `WriteCut` field left empty in this format or removed by a later one; and the
   read-only role's value (3), read as a member, or also refused by the verifier in a new record (a change to the
   unreleased format 2, where nothing is released to keep compatible with).
