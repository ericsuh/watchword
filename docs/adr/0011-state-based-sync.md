# ADR 0011: Sync exchanges each device's joined state in a fixed set of band files, not a per-device log

Status: proposed. Date: 2026-12-02; owner decision recorded 2026-12-07; revised 2026-12-07: banded files; no read-only
or administrator-only naming; a restore registers a new device ID; retired device IDs' bands accumulate, at no cost to
a sync, and their clean-up is deferred ("Deferred: retired-ID clean-up"). Drafted at the owner's request from the
proposal the owner agreed to have written up; nothing here is implemented in the app; phase 1 of the prototype is built
beside the log engine (Prototype plan, "Phase 1 status"). Figures marked as estimates are estimates, and judgements are
marked as such.

**Owner decisions (2026-12-07).**

- **Every member of a shared vault is fully trusted.** A member may write anything a member can write, and nothing a
  current member wrote is ever taken out again. Removal and departure take effect from the key rotation onwards and are
  not judged retroactively. This settles decision 3 below and the questions it left open: the laundering residual and
  A4's and A5's weaker positions are accepted, as 1Password's file-synced vaults accepted them (one trust domain per
  vault password).
- **No read-only access and no administrator-only naming.** Both are removed, not kept as rules of the user interface:
  every member may write, and any member may set the vault's description (decision 4). Administrators remain, for
  membership only. The PRD is amended with this ADR (F4.1, F4.5, F4.7), each requirement marked as decided but not
  yet implemented, with the rule the build keeps until the pull request that implements decision 4.
- **Banded files.** A fixed number of files group the records, as 1Password's OPVault did (decision 1).
- **A restore registers a new device ID** (decision 2, variant (c)): each device keeps its hardware-bound key,
  `ThisDeviceOnly` as today, which leaves the Secure Enclave plan open.
- **Retired device IDs' bands may accumulate**, as long as a sync's cost does not grow with them (decision 1, "Retired
  bands"). An administrator's clean-up was first allowed; after the fourth review of phase 1 it was taken out of the
  prototype and deferred, the owner accepting the files piling up while a sync's cost stays flat ("Deferred: retired-ID
  clean-up").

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

**Retired bands cost a sync nothing** (owner decision: they may accumulate, as long as a sync's cost does not grow
with them). A device remembers, for every other device's band, what it last accepted: the counter, and the provider's
change token for the name where it has one (a file's modification date and size; a CloudKit record's change tag). It
does not download or verify a band whose token has not moved. It lists bands device by device: its own, and those of
each device its copy of the registry trusts. A device ID that the registry shows revoked (§7.8; a restore's old ID once
it is retired, decision 2) is not listed, fetched or verified again, whether or not this device had joined its bands:
under forward-only acceptance a band not accepted before the revocation is refused anyway (decision 3). A retired ID
therefore costs a sync nothing. It costs the store its N files, about a device's state in all, which nobody reads.
Listing takes one call per trusted device rather than one per vault (on iCloud Drive one directory per device; on
CloudKit a query per device, or a change feed, in which a retired ID's unchanging bands never appear). A device the
reader's registry does not list yet is not listed until it is, as a band of an unlisted author is refused until then.
The token is the provider's, so A1 controls it: a token moved without a change costs a download and a verification; a
token held still over a change hides that band, which is withholding, which A1 can do anyway. That a sync's cost stays
flat as retired bands pile up is an exit criterion of the prototype, met in phase 1 ("Phase 1 status", exit
criterion 6).

**Retired IDs are not cleaned up** (deferred: "Deferred: retired-ID clean-up"). No device deletes a band. What a
device joined from a revoked device before the revocation it carries on in its own bands (the hand-on, decision 3;
"Phase 1 status", departure 4), so that a device that joins later, which never reads the revoked device's bands, finds
it there.

**Never lose data (F7.6, F7.7).** A band is replaced only by the same device's later band, and that band contains it
(the device joined every copy of it first; A1 withholding them is the case under "What gets worse"). Records leave a
band only when a rotation re-bands them under the new key, and then they are in the other bands the same re-seal
writes; absence from a band is never a deletion (deletions are explicit, below), so a reader keeps whatever it has
joined, and a re-seal interrupted half-way delays records, never removes them. No device deletes a band, its own or
another's. So the join of all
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
ever overwritten, and nothing is deleted. This reverses the invariant "never add an update to `SyncTransport`"
(`CLAUDE.md`, §7.5) on purpose.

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
older device's bands drop nothing of anyone else's. A band holding a record of an unknown critical kind, or of a
later band format, is refused alone, and `requiresNewerVersion` is reported; nothing else stops. ADR 0009's criticality
rule stays, and so does its stash, in a narrower form; its snapshot withholding goes. Once a passed-over record's
writer is revoked its bands are never fetched again, so the reader keeps every such entry byte for byte with its
carrier and writes them all on, side by side, in its own bands from then on ("Phase 1 status", departure 9; review
findings N5 and NEW-6). A version that learns the kind joins what it kept, and from then on writes the kind as records.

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
restored device included, since it cannot sign as its old ID. While the old ID is trusted, each later sync lists them
and fetches none, since their tokens never move; once it is retired, they cost a sync nothing (decision 1, "Retired
bands"). Nothing retires the old ID automatically, because the old hardware may still
be in use (a Mac migrated with the old one kept): the person retires it, which is a revocation (§7.8), and the restored
device signs that revocation only after its own bands are on the transport. Nothing cleans up its bands ("Deferred:
retired-ID clean-up").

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
  the key; the owner alone grants or revokes the administrator role,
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
- **The PRD is amended in the same pull request as this ADR**, each amended requirement marked as decided but not yet
  implemented and followed by the rule the build keeps until then (merge-gate review of PR #24, round 2): F4.1 (an
  invitation "with `read-write` or `read-only` permission" becomes an invitation as a member, or by the owner as an
  administrator); F4.5 (read-only goes; what stays is that who may write is membership, kept by the clients and the
  transport and not by cryptography beyond the key rotation of F4.3); F4.7 (any member may rename a shared vault, and
  concurrent renames merge as other writes do); and the non-goal "Cryptographic enforcement of *read-only* access"
  (`01-prd.md` §2), which goes with the role. The pull request that implements this decision (the role checks under
  "Role checks in the session", below) rewrites or retires, with the code, `04-test-plan.md`'s rows for F4.x and F4.7,
  E2E-S4's read-only step and its adversarial line "Read-only member's writes are rejected by the transport fake and
  never merged", and `02-architecture.md` §8.1 and §8.7; until then they describe and test the build as it is, and say
  so.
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

- **Objects and listing.** 32 bands per enrolled device: 192 for 6 devices, about 23 KB of names at roughly 120 bytes
  a name, listed device by device (as built in phase 1): six listings of 32, each one CloudKit page (400 names,
  `CloudKitTransport`'s default) or one coordinated walk of a device's directory on iCloud Drive. Each retired ID
  leaves 32 files that no sync lists or reads (decision 1).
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
  has N, so a band withheld or deleted of a device the registry does not show revoked is reported as withheld, as a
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
- **Each restore leaves a retired ID** (decision 2): a registry entry, and 32 bands that stay on the transport,
  unread: storage, and nothing in a sync.

### What is reused unchanged
`WatchwordModel`; `ItemMerge`, `ItemState`, `NoteText`, `ItemErasures` and the record mergers, with the laws and their
tests; the envelope format and the cryptographic core; `WatchwordSharing`'s membership chain, ledger, fork rule,
contacts, sharing codes, grants and rotation planning; the device registry (§7.8) and its hardware-bound keys; the
account's own objects on the transport (§7.7: headers, registry entries, the vault directory), which are not part of the
log; the quarantine and U5; the transports' adapters, which stay thin and gain one conditional replacement of an own
object and change tokens in listings; AutoFill, hygiene, interchange; and the presentation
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
  "Phase 1 status", departures 7 and 11); (P7) a revocation loses nothing a trusted device held: a device that never
  read a revoked ID's bands reaches the same state as one that did (the hand-on), and a band of that ID written or
  served later is never fetched.
- **Flat cost:** with a counting transport, the listings, downloads and verifications of a sync do not grow with the
  number of retired IDs (0, 10, 50).
- `LongRunningVaultSimulationTests` adapted: restores take new IDs and leave the old ones' bands, the person retires
  some; A1 withholds, rolls back, deletes and duplicates bands and moves change tokens;
  same-hardware restores repeat counters; compare-and-swap saves are lost.

### Threat model (`02-architecture.md` §2)
- **A1 sync store.** Still cannot read, forge or move a band (signatures, AEAD, context, the band check). Can no longer
  stall a stream by squatting a number (Z24, Z31, Z164) or a copy budget (V64, V68), or make a device reuse a number
  after a reset. Still withholds, replays and serves stale bands: rollback below what a device saw is detected; a
  missing band of an enrolled device is detected (all N are written at enrolment), and a frozen one whenever the reader
  holds a later band of that device; a device's whole set frozen at one point for a reader that has seen nothing later
  is not detected. Learns which of a device's bands changed when and their sizes, more than segments show and less
  than per-record objects. Controls change tokens: it can force downloads, or hide a band's change, which is
  withholding. Can delete bands, which their authors write again and whose absence is reported (no device deletes a
  band, so a missing band of a trusted device is always withholding or damage); a revoked device's bands are never
  read, so deleting, replaying or rewriting them changes nothing. Weaker on late writes in a shared vault (decision 3).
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
  store (the device joins its own bands before writing). Deleting a registry row the anchor names makes every
  registry read fail, which stops every band sync (`stoppedBy == .other`, review findings K10-1 and R20-2), as the log
  engine refuses every object then: a denial of sync on this device, never a version let go.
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
  authorisation, which A1 includes (§2: compromised iCloud account, Apple insider), unless our signatures are kept, at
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
  write-admission port for decision 3), and `SyncTransport` plus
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
3. The long vault simulation, adapted, converges with partitions, restores and retirements, rollbacks, A1's
   withholding, deletion and duplication, lost compare-and-swaps and repeated counters, and loses nothing against
   ground truth.
4. Measured band sizes at N = 16, 32 and 64, for 1,000 and 5,000 items and 2 and 6 devices: bands per vault, listing
   bytes and pages, upload bytes per edit and per sync, the weekly cost of scan status in the item bands and in a set of
   its own, a new device's first download; against the log engine on the same histories.
5. Measured on a Mac against iCloud Drive: how a rewritten band file behaves (how soon another device sees it, conflict
   versions when the same device writes twice, eviction and dataless files, coordination time for a vault's bands,
   whether modification date and size are a dependable change token). Not knowable on Linux.
6. Flat cost: a sync's listings, downloads, verifications and time do not grow as retired IDs' bands pile up.
7. A go/no-go list, answered honestly: go only if (1)–(3) and (6) hold, the deletion question has an answer the owner
   accepts, the upload per edit and the scanning cost are acceptable, iCloud Drive carries rewritten bands (5), and the
   owner accepts decision 3's late-write semantics; no-go, or go for CloudKit only, if iCloud Drive cannot.

### Phase 1 status (2026-12-08, after ten reviews)
Built on Linux, beside `SyncEngine`, which is untouched and passes as before; `WatchwordSync` still imports only
Foundation and the package's own modules, and reaches keys only through ports. Nothing is wired into `VaultSession`.
Five reviews found about 56 problems, a sixth four more (R6-1 to R6-4) and six notes (Info F to K), a seventh four
(R7-1 to R7-4) and notes, and an eighth nothing rated Medium: two Lows (R8-1, R8-2), two Info findings (R8-3, R8-4) and
notes; each is fixed with a test, or accepted below with its reason (R8-1's loss at a carrier's revocation is accepted,
reported with the carrier, and its fix recorded for phase 2). A ninth (this round's review of the engine and of the
band keyring port) found two Lows, R9-1 (R8-2's store-only decision had stopped a publish from healing a rolled-back
store) and K4-1 (a merger's failure of its own was taken as a version's bytes), and Info findings R9-2 to R9-5; all are
fixed with tests but R9-3, which is accepted under departure 8. A tenth found one Low, R10-1 (a stashed version this
device had not opened was written under its signature by the hand-on), and Info findings R10-2 to R10-7: R10-1 to
R10-4 and R10-7 are fixed with tests, and R10-5 and R10-6 are recorded below for phase 2. An eleventh found one Low,
R11-1 (an entry this device carries itself, held at a write while unopened, was on no band once it opened until an
unrelated edit), and Info findings R11-2 to R11-6: R11-1, R11-2, R11-4 and R11-5 are fixed with tests, R11-3 corrects
R10-2's premise and names its residual (accepted below), and R11-6 is recorded for phase 2. A twelfth found one Medium,
R12-1 (an own band whose copy held a version that never opened here was never written again, so a member revoked
after planting such versions could keep every later edit of a device from leaving it), one Low, R12-2 (a failure of
local storage that is not a `RecordStoreError` was taken for a record's refusal), and Info findings R12-3 (an error the
keyring's port does not name was classified per caller, and labelled a malformed entry) and R12-4 (wording); all are
fixed, the first three with tests, R12-3 at the band digest only (the thirteenth review found it missing at the other
two keyring calls). A thirteenth found three Lows, R13-1 (a failure of local storage while a copy was verified refused
the copy, so an own band was written over it unread), R13-2 (the versions an own band held that this device has not
opened, kept in the stash since R12-1, had no bound: a second installation under the device's ID could grow them
without end) and R13-3 (R12-3's rule at `verifyBand` and `openBand`), and Info findings R13-4 (the note for the merge
with PR #25), R13-5 (wording) and R13-6 (four branches no test reached); R13-1 to R13-3, R13-5 and R13-6 are fixed, with
tests, and R13-4 is in R13-3's commit message. A fourteenth found one Low, R14-1 (a band held past that share borrowed
the flag of a copy left unread, so its passed-over entries were added to the own slot at every write instead of
replacing them), and Info findings R14-2 (the claim that the band bounds marked own entries), R14-3 (the share's
sizing), R14-4 (four mutants no test killed) and R14-5 (wording and costs): R14-1 and R14-4 are fixed, with tests, and
R14-2, R14-3 and R14-5 are recorded below. A fifteenth found no fault in the code: one Low, R15-1 (R14-1 was pinned on
one of the three arms that hold a band, so the deferral arm, R13-2's threat in production form, and the arm for a
reader's own error could go back to adding with every test passing), and Info findings R15-2 (a held band costs two
fetches, joins and passes over the stash per sync, not one) and R15-3 (wording); R15-1 is fixed by running
`heldBandReplacesItsPassedOverEntries` once per arm, and R15-2 and R15-3 are recorded below (`deferred` lists
occasions, so it is not de-duplicated; `ownTokens` stays, as a record tests read). Review K6 of PR #25 (the band
keyring, built on this branch) found one Low in this branch's code, K6-1 (a version this device kept for its own band as
one of a kind it carries that it could not join, unopened since R12-1 or parked, was replaced away by the first whole
read of the band after a downgrade to a build that does not carry the kind, so it was in neither the stash nor the
transport, unreported), and Info findings K6-3 (an error taken for the bytes' from the stash join's placement) and K6-4
(four mutants no test killed). K6-1 is fixed here (`StashedEntries.unjoined`, below;
`unopenedOwnVersionSurvivesADowngrade`, `versionLearntBeforeTheUpgradeSurvivesADowngrade`,
`parkedVersionLeftOutForRoomSurvivesADowngrade`); K6-3 does not arise here, since `band(of:)` maps every answer but a
deferral or a storage failure to the keyring's failure, which stops the sync with nothing saved, and a test pins it
(`intrinsicPlacementErrorKeepsTheEntryStashed`) for PR #25, whose `band(of:)` passes errors through; K6-4's gaps are
closed with tests where they exist here (`catchAllStashIntoState` was already killed here, where an unknown store error
reaches that arm). K6-2, K6-5's test name and K6-6 concern PR #25's stop reporting and are its own. In PR #25 (the
merge of this sixteenth round), K6-2 is fixed by making every record store call of a pull or a
publish report an error of no known type as a stop (`stored`, `StoreStop`; `StorageFailure` is still thrown), K6-3 and
K6-6 by taking every answer about the current key that is neither a deferral, a stop nor a storage failure for the
keyring's failure (`aboutTheCurrentKey`, `placedBand`: the stash join's and `settle`'s placements and every
`currentKeyID`), K6-5 by renaming the test `unclassifiedStoreFailureStopsBeforeTheShare`, and K6-4's gaps by
`knownStoreErrorBeforeAdmissionStashesTheVersion` (later renamed `knownKeyringErrorBeforeAdmissionStashesTheVersion`,
and replaced at the merge of round 20 below by `knownKeyringErrorBeforeAdmissionStopsTheSync`) and a check that a
parking lock names its band in `deferred`; the mutant `parkingLockKeepsJoined` stays equivalent. A sixteenth review
(R16, of that fix) found one Low, R16-1 (the fix marked an entry the earlier build took from a copy of its own band only
in a pull or when a copy met it, so an upgraded build that published before it pulled wrote the band without such an
entry left out for room, unmarked, and a downgrade lost it), and Info findings R16-2 (a planted mark added its entry to
the slot; and the mark protects only a downgrade to a build that persists it), R16-3 (a mark left on an entry that left
the slot could bring back one refused for its bytes), R16-4 (the cost of the marks set at an upgrade was understated)
and R16-5 (wording). R16-1 is fixed by settling the marks when an entry point loads the state, saved before anything
else, so that no path writes a band before every own entry of a carried kind is marked (`settleMarks`; the PoC is
`versionLearntBeforeTheUpgradeSurvivesADowngrade(waitingForRoomPublishAlone)`); R16-2 and R16-3 by keeping a mark only
on an entry its slot holds, settled at the same load (`plantedMarkAddsNoEntry`, `joinedEntryTakesItsMarkWithIt`), with
R16-2's phase-2 requirements recorded below ("Phase 2 needs"); R16-4's cost is stated below (the stash residual), with
no new bound (round 17 gave a wrong reason for that, that any bound would lose a version: R17-1 below); R16-5's texts
are corrected. A seventeenth review (R17, of that fix) found no way to lose a version, and five Info findings: R17-1
(R16-4's reason was wrong: K4-1's hold, which leaves the band unwritten, protects an entry left unmarked, so a bound
that loses nothing exists; the choice between it and retention is now recorded as a choice in the stash residual, and
retention kept), R17-2 (release builds compiled the tripwire out: the marks are settled again before each band's
counter reservation, which traps in a debug build and repairs and saves them in a release one), R17-3 (an entry refused
for its bytes stayed in the own slot, marked, so a downgrade before the next pull signed it and handed it on, and one
that did not parse stayed for good: the record loop's and the retry's refusals take it out with its mark, but for
`wrongBand`, which says where a copy put it, not what it is, and the stash join refuses one that does not parse:
`entryRefusedForItsBytesLeavesTheOwnSlot`, since narrowed by R18-1, below, `misfiledCopyTakesNothingOutOfTheSlot`,
`unparsableStashEntryIsRefused`),
R17-4 (a mark planted on another carrier's slot pinned its entry against that carrier's later bands: the load drops
every mark on a slot not this device's own, `markOnAnotherCarriersSlotPinsNothing`) and R17-5 (wording, "unmarked"
for "not marked opened" above all). An eighteenth review (R18, of that fix) found two Lows and six Info findings, each
reproduced by a failing test before its fix. R18-1: R17-3 took an entry out of the own slot for any refusal it called
the bytes', though the quarantine may have kept nothing (its share full, so the version was gone from the device) and
though `recordDoesNotOpen` and `recordContextMismatch` are also the reader's (a codec too old, R10-6; a genuine version
under a squatted key ID, R11-3; a later schema), and it evicted an entry marked opened. Now an entry leaves a slot this
device writes into its bands only for a refusal of its bytes alone (U5's ceiling), once the quarantine holds it, and
never one marked opened (`unstashRefused`); an own band's record refused otherwise stays on the device, kept for the
band unopened where the quarantine had no room (`versionRefusedForTheReadersReasonStaysInTheOwnSlot`,
`ownVersionRefusedPastAFullQuarantineStaysOnTheDevice`, `entryAboveTheCeilingLeavesTheSlotOnlyOnceKeptAside`,
`openedEntryRefusedLaterStaysCarriedBeside`; `learnedKindJoinsTheStash(2)`, whose retired carrier's version refused for
schema skew left the stash for the quarantine, now keeps it in the stash too). R18-2: R17-4 dropped the marks of a
restored installation's earlier device ID, so decision 2's restore onto other hardware lost K6-1's version once the old
ID wrote its band again; the state now records the IDs it was loaded under (`BandSyncState.device`, `formerDevices`),
whose slots keep their marks (`marksOfAnEarlierDeviceIDSurviveARestore`). R18-3: the parking loop swallowed
`recordDoesNotOpen`; it names it and keeps the version as the record loop does. R18-4: a refusal of the bytes alone left
the same bytes in a retired carrier's slot, which a downgrade handed on; they leave every slot `handOn` writes into the
band (`retiredCarriersEntryAboveTheCeilingIsNotHandedOn`). R18-5 to R18-8 are texts: the retention comparison below,
R17-2's silent repair and its cost (below), the entry grammar ("Phase 2 needs"), and the wording R17 left. The pass that
refuses an own version keeps it, the retry's refusal included, and counts on no later read of the band's copy (a pull
alone, in `ownVersionRefusedPastAFullQuarantineStaysOnTheDevice`); an entry marked opened stays for a refusal of its
bytes too (`openedEntryRefusedLaterStaysCarriedBeside(aboveTheCeiling:)`); and nothing the band check throws evicts,
whatever its type (round 19 tagged it `RefusalSource.bandCheck`, removed by R19-5 as inert: only `checkRecord` throws
the ceiling). A nineteenth review (R19, of that fix) found one Low and seven Info findings. R19-1 (reproduced by a test
that failed before its fix): the stash join took a former device ID's slot for a live carrier's and evicted its entry
whatever the refusal, so a restore onto a build that carries the kind lost K6-1's version where the old ID's share of
the quarantine was full, and kept it in the quarantine alone otherwise; a former ID's slot now keeps R18-1's rule
(`formerIDsEntryStaysThroughACarryingRestore`). R19-6 (reproduced likewise): an own band's version refused for a reason
that may be the reader's was kept in the stash only where the quarantine had no room, so with room it lived in the
quarantine alone, which phase 1 never joins from, and never came back once a codec upgrade could open it; it is now
kept for the band in the stash whatever the quarantine holds (`ownVersionRefusedWithRoomInTheQuarantineRejoins`).
R19-2 and R19-3 are phase-2 requirements below (the screen's discard reaches stash entries; former IDs only from the
signed migration chain). R19-4: U5's ceiling is part of the band format, and binding the writers to it is a phase-2
requirement; the eviction it allows waits for the quarantine to hold the bytes, so it loses nothing either way. R19-5:
`RefusalSource` removed. R19-7: comments rewrapped. R19-8: the missing tests (above, and
`stateNamingNoDeviceIsTakenAsThisDevices`: a state saved before `device` existed records no former ID). PR #25's
review K10-1 (reproduced there, folded into round 20): the registry ports could not say "unknown", and PR #25's keyring
answered an unreadable registry with no retired devices, so the stash join took a retired carrier for a live one and
let its version go, lost where that carrier's quarantine share was full; the registry ports throw now, and only a
carrier the registry lists live lets an entry go (`retiredCarriersSlotSurvivesARegistryLapse`). What was a phase-2 item
(ports that cannot fail) was a phase-1 loss. A twentieth review (R20, of that fix) found one Low and four Info findings.
R20-1 (reproduced by the reviewer and by tests that failed before the fix) was no regression but R8-1's and K10-1's
premise, false: "a live carrier's bands are fetched again at each sync". An accepted band is read again only when its
token moves, and a band refused for its bytes only when its token or the refusal epoch moves, and the epoch did not hold
the merger's admission; so a live carrier's entry the stash join let go, and a version the record loop refused for a
reason that may be the reader's, never came back at the codec upgrade that would open them, nor ever once their carrier
was revoked. The rule since round 21: an entry leaves a slot, and a version is left out of every slot, only where what
it relies on to come back is actually true, stated at the site (the round's plan audits every eviction, unstash and
"read again"). Two facts make it so. Every slot keeps R18-1's rule, a live carrier's too: an entry leaves only for a
refusal of its bytes alone, once the quarantine holds them (`liveCarriersUnopenedEntryStaysUntilItJoins`); the live
arm, and the stash join's read of `trustedAuthors`, are gone, so no registry answer lets a version go. And the refusal
epoch holds the merger's admission (`BandRecordMerger.admissionEpoch`, no default; `ItemRecordMerger` answered a
constant under R10-6's rule until the merge gate, below), so a band refused for a version that did not open is read
again at the codec upgrade (`bandRefusedForAnUnopenedVersionIsReadAgainAtTheUpgrade`). Forgetting the carrier's accepted
tokens instead was rejected: a passed-over entry the band carries would come back to the slot and go again at every
pull, a refetch per pull. R20-3: a former device ID's band left a version this build cannot open in the quarantine alone
(nowhere past its share), lost once the person retires the old ID; it is kept in that ID's slot as an own band's is,
within the share of unopened versions, which counts former slots now
(`formerIDsBandVersionRefusedHereStaysOnTheDevice`). Past that share the band is held, not remembered, and read again at
every pull while the old ID is listed; retired before there is room, what only that band held is lost from this device
(the residual of R13-2's bound, which an own band does not have, since this device reads its own bands for good). A
former ID's band record refused for a reason of the reader's own (a merge or an admission that failed, a key not held)
goes to the quarantine, its band read again at every sync while the old ID is listed: R8-1's residual at its retirement,
until phase 2's re-key makes those bands own. R20-2: a registry read that must wait (locked, a key not held yet) is a
wait, as the band digest's: a lock is reported, never thrown, by a pull as by a publish, and the others are thrown as
they are (`registryWaitIsReportedAsAWait`); "before anything changes" is "before its step changes anything". R20-4: each
registry read fails on its own and part-way through a sync, and nothing is saved after it
(`registryLapseStopsWhereItStands`). R20-5: "Phase 2 needs" lists every slot for the discard. In PR #25 (the merge
of round 17), every write there into an own slot of a carried kind is `park` or `stashUnopened`, which
mark what they insert, and every stop PR #25 adds (`endsPass`, `PublishStop`, `StoreStop`, `placedBand`'s) discards
the state it would have saved, except `settle`'s, which saves the committed join with the unplaced keys, and every
insert in that join is `park` or `stashUnopened`, which mark: so the tripwire needed no marking of its own (corrected
after review K8-3, which found the exception left out). PR #25's seventh review (K7) found one Low, K7-1 (a record
store error of a type the engine knows, outside the port's contract, kept that type's meaning, so an own band's version
was refused for its bytes and, with the quarantine full, lost, or stashed for a "lock", or in the stash join kept aside
and taken out of the stash that was its only copy), and Info findings K7-2 (a publish's placement threw an answer about
the current key that `settle` reported as a stop), K7-3 (a store stop in a publish's join of its own band discarded that
join's report, a lock included) and K7-4 (texts). K7-1 is fixed by taking every record store error that is not a
`StorageFailure`, whatever its type, for a stop, `.other` (`stored`; a store's `locked` sets no `locked`, since the
store holds no key and the keyring's first question at the next sync reports a lock that is real;
`knownStoreErrorAtAJoinsReadStopsTheSync`, `knownStoreErrorInTheStashJoinKeepsTheEntry`), with the catch-all's
not-opened arm then reached through the keyring's digest, until the merge of round 20 below
(`knownKeyringErrorBeforeAdmissionStashesTheVersion`, `heldBandReplacesItsPassedOverEntries`'
`knownErrorBeforeAdmission` case, renamed from their store versions); K7-2 by
placing through `placedBand` inside `keyed` (`publishPlacementAnswerIsAStop`: every placement of a publish is under the
key it asked for, so K5-1 never applies there); K7-3 by absorbing the join's report before any error leaves it
(`publishJoinStoreStopKeepsTheLock`, and three more cases of `unclassifiedStoreFailureAtAnyCallStopsTheSync`: the stash
join's commit, the publish's own-band commit and `contents` alone); K7-4's texts are corrected. The review also accepted
that the state store's errors are thrown, never reported as a stop: a stop promises the saved state as committed before
the band in hand, which a failing state store cannot keep, while a throw leaves the in-memory state unsaved and every
step is idempotent at the next sync (a re-fetch, a re-join, the counter reserved before the put), as the log engine
treats local storage. PR #25's eighth review (K8) found one Low, K8-2 (K7-1's rule stopped at the engine's own
store calls: the production keyring's `verifyBand` reads the store too, the account, the registry's rows and the vault
directory, and passed a store's error through, so an `EnvelopeError` at the directory read refused the own band's copy
for its bytes and, after a rollback (A8), the band was written over a version only that copy held), and Info findings
K8-1 (the renamed K6-4 test no longer checked that the catch-all's not-opened arm, with room in the share, leaves the
band unheld; a mutant holding it always survived every band test) and K8-3 (texts). K8-2 is fixed at the keyring, since
the engine cannot tell a relayed store error from the port's answer about the band: each of those reads goes through
`bandStoreRead`, which throws a `StorageFailure` as it is and anything else as `SyncKeyringError.other`, a stop, while
the registry's own answer that it cannot be evaluated stays `trustedKeyUnavailable`; a store's `locked` is `.other`, as
K7-1 decided for the engine's store calls, and the keyring's own `locked` is never inside the helper
(`storeErrorAtTheKeyringsReadNeverRefusesTheOwnBand` in the adversarial suite, at the directory and registry reads, and
`verifyBandStoreReadsAreTheReaders` at all three). The keyring's ports that could not throw then (`trustedAuthors`,
`verificationEpoch`, `retiredAuthors`) kept their `try?`, on the argument that a failed read trusts nothing, moves the
epoch or retires nothing, which refuses nothing; review K10-1 found that retiring nothing makes a retired carrier look
live (below). K8-1 is fixed by checking, after the pull, that the band is not named in `deferred` and its token moved;
K8-3's texts are corrected (above, and the over-long lines PR #24 added; round 17's were left to PR #25, and
are wrapped at the merge of round 18). In PR #25, the merge of round 18 places R17-3's two unstashes
in the catch-all arms of the record loop and of the retry. A stop (the keyring's `.other` or `notPermitted`, an error of
no known type, a `StoreStop`, a `StorageFailure`) never takes an entry out, because no stop is of an intrinsic type:
each boundary maps what a port throws outside its contract (`stored`, `aboutTheCurrentKey`, `admitted`, and since the
merge of round 20 `checkedBand` for the band check's digest; the keyring's `bandStoreRead` maps its own store reads,
which are about a band or the registry, never a record's), not because the stop arms come first, since the predicates
are disjoint (review K9-2, which also found that the stop test, `refusedEntryStaysThroughAStop`, pins those mappings
rather than the order of the arms). A stop met later in the same copy or retry discards the unstash with the state it
would have saved; a lock met later commits what the run joined and saves it, the eviction with it, beside its
keep-aside, as a lock does everywhere (K5-2; review K9-4 corrected "every stop met later discards it"). `settle`'s
placement stop, which saves, saves an eviction only beside its keep-aside, since R18-1 an eviction needs the quarantine
to hold the bytes (`settleStopSavesAnEvictionBesideItsKeepAside`, in the stash join; review K9-3 found this cited
`refusedEntryStaysThroughAStop`, which meets no placement stop). The stash join's parse calls no port, so its refusal is
never a stop's, and a stop later in that join discards it (`knownStoreErrorInTheStashJoinKeepsTheEntry`). R17-2's
settling sits after PR #25's `contents` and `handOn` reads, immediately before the counter reservation, and nothing
there writes the stash between the reservation's save and the `put`, the engine's only band write. PR #25's
`band(of:)` passes the keyring's digest answer through (K5-1): review K9 of the merge of round 18 found one Low, K9-1
(round 18's `refusesTheEntry` let such an answer of an intrinsic type, K5-1's `authenticationFailed` among them, take a
genuine own entry out of its slot, a new path into R18-1's loss), and Info findings K9-2 to K9-4 (above). Round 19's
narrowing closes K9-1 by itself: only `versionAboveCeiling` evicts, and only `checkRecord` and `checkPassedOver` throw
it (round 19's `RefusalSource.bandCheck` tag was inert, and R19-5 removed it). Such an answer was still named as the
record's reason and took a quarantine place (`keepAside`); the merge of round 20 closes that (below). The parking loop's
`recordDoesNotOpen` arm keeps into the loop's copy of the state, which it saves, as PR #25's other parking arms do;
the stop test keeps round 19's outcome once healed (the version stays, refused for a reason that may be the reader's)
and gains a lock and the merger's stop and lock, met in the record loop and inside the retry (K9-2); and
`evictionIsSavedOnlyWithTheRunThatMakesIt` pins that a stop met later in the copy discards an eviction and a lock met
later saves it (K9-4). The merge of round 20 (PR #25's round 17) classifies the band check's digest answer
(`checkedBand`, review K9's residual): a storage failure is thrown, a deferral defers, the keyring's stop stops, and
anything else, K5-1's `authenticationFailed` and any `BandRejectionReason` included, is the keyring's failure
(`.other`), a reported stop. A band sealed under a key held for another vault is judged at `openBand`, before any record
is checked, so at the band check the band has already opened under that key ID and an answer other than a number is the
keyring contradicting itself. So no band-check answer but `wrongBand` takes a quarantine place, is named as the record's
refusal or is kept in the stash (`bandCheckAnswerTakesNothingOutOfTheOwnSlot`, each trip now a stop with the copy's
state discarded; `bandCheckAnswerOnAPassedOverEntryIsAStop`), and the record loop's not-opened catch-all branch is
reached by no port there; it stays as defence, and the digest trips that reached it are stops now
(`knownKeyringErrorBeforeAdmissionStopsTheSync`; `heldBandReplacesItsPassedOverEntries` loses its
`knownErrorBeforeAdmission` case). K10-1 there: the registry reads go through `registry(_:)` (a `StorageFailure` thrown,
anything else `.other`), each asked before its pass's state changes and reported as a stop (`stoppedBy == .other`, where
PR #24 threw `keyringFailure`): the pull's three before the epoch resets anything, the stash join's before its
copy of the state, `fetchAndJoin`'s before the band loop, and a publish's hand-on through `keyed`. The production
keyring is a type of its own, `VaultBandKeyring`, since the log engine's `SyncKeyring.retiredAuthors` cannot throw and
one type cannot witness both; its registry reads throw (`bandStoreError` for the store, `deviceRegistryUnavailable`
where the registry cannot be evaluated) and none answers through `try?`
(`registryLapseStopsThePullAndKeepsTheRetiredSlot` over real sessions: a store failure thrown, an unnamed store error
and deleted registry rows a stop, the retired carrier's entry kept in every case; the keyring's three reads are asked
directly too, since the engine's live check would keep the entry from an adapter that answered nothing). Review K10-2
found that `refusedEntryStaysThroughAStop` could pass with the retry's lock arm removed; the test now counts the
merger's admissions of the version, which a lock taken there for a key not held repeats in the parking loop. The merge
of round 21 (PR #25's round 18) keeps PR #25's reported stops at the registry. A registry read's answer is
classified as a publish's keyring call's (`keyed`, `askRegistry`): a storage failure and a key not held are thrown; a
lock is thrown to the pull, reported as locked, and nothing is saved after it; the keyring's failure and a trusted key
not held yet are stops reported as the answer they are (`.other`, `.trustedKeyUnavailable`), where PR #24 threw
`keyringFailure` and `trustedKeyUnavailable`. The production keyring's registry reads throw `SyncKeyringError.locked`
where the Keychain refuses the registry anchor or the account key's copy because the device is locked
(`KeychainError.interactionNotAllowed`: both are `WhenPasscodeSetThisDeviceOnly`), never `deviceRegistryUnavailable`,
which the engine takes for the keyring's failure (`registryTheKeychainWithholdsIsAWait`, with the session's keys
resident and without). Every eviction there comes after the stop arms, the former-ID arm included: it sits in the record
loop's catch-all beside the own-band arms, after `isFatal`, `endsPass` and `defers`. `KindRoutingMerger` answers an
`admissionEpoch` built from its routed mergers' (each kind with its merger's bytes), though it is not yet a
`BandRecordMerger`: that conformance, with an `admit` that routes, is phase 2's. The merge-gate review of PR #24
(finding M1, Low) found round 21's own rule broken by its one production merger: `ItemRecordMerger.admissionEpoch` was
the constant `[0x01]`, resting on R10-6's convention that every item-codec change an older build cannot decode moves
`ItemCodec.schemaVersion`. Nothing enforced that, and the codec's history does not follow it (it has grown by
`decodeIfPresent`, never by a schema bump, which would be a record-format change): a later build raising
`maximumPayloadLength`, or adding a `FieldKind`, would leave a version refused in a live carrier's band unread after the
upgrade, lost at that carrier's revocation where its quarantine share was full. The epoch is now derived from what
decides admission, by the code that decides it: `ItemSealer.admissionEpoch` (no default), in production
`ItemCodec.admission.epoch`, over the schema version, the payload limit, the envelope cap `openItem` enforces
(`ItemCodec.maximumEnvelopeLength`, one constant for both), the field kinds and `ItemCodec.decodingRevision`;
`ItemRecordMerger` answers its sealer's (`itemBandRefusedUnderAnOlderCodecIsReadAgainAtTheUpgrade`,
`admissionEpochIsTheCodecs`). Pinning the limits to `schemaVersion` instead was rejected: it would make a limit's rise a
record-format migration, and a failing pin invites updating the pinned number. Only the decoding rules no value names
are pinned, to `decodingRevision`, by a test of the keys whose absence refuses an item
(`requiredKeysArePinnedToTheDecodingRevision`). The second merge-gate review (round 2, Low) found a closed vocabulary
the epoch missed: `ItemGroupValue`, whose synthesised coding refuses an item holding a conflicting or retained value of
a case the build lacks, so a case added by a later build moved nothing, and M1's loss recurred for conflict values. Its
cases are now in the admission (`ItemCodec.Admission.groupValueCases`, from `ItemGroupValue.Kind.allCases`, kept
complete by the exhaustive `ItemGroupValue.kind`; `admissionNamesEveryConflictValueCase`), and the required-keys walk
covers every case's payload. `FieldKind` and `ItemGroupValue` are the only closed enums in the item's coding
(`ItemGroup` is open). The residual: a decoding rule loosened inside a decoder, custom or synthesised, with no
value, vocabulary or required key changing, moves nothing unless its author raises the revision. The third merge-gate
review (two Lows) found review finding S62's failure in the band merger: `ItemRecordMerger.admit` opened through
`openItem`, which raises the production session's write clock (`highestVersionSeen`) to the version opened, though a
band reader admits versions it then keeps aside, and the stash join and the parking of an own band's versions admit
before U5's reach check, up to the ceiling; so a trusted writer's version at 2^40 that this device stored nowhere put
its next edit above every other device's reach. Admission now opens through `ItemSealer.admitItem` (no default), in
production `openItem` under `withoutRaisingWriteClock`, as the log engine's judge does
(`admissionLeavesTheWriteClock`). The order of admission and the reach check stays: only an entry marked opened is handed
on in this device's bands, and one out of reach still is; with admission moving nothing, the order costs nothing. A
merge's and an erasure resolution's opens and seals still raise the clock as the log engine's do, after U5's reach
check (or at a baseline, Z25), so by at most one jump for a join that then fails ("Phase 2 needs"). It also found the
refusal epoch short of the values its refusals are checked against (above, decision 8): they are now derived into it
(`BandRefusalInputs`). The merge of the merge gate into PR #25 (PR #25's round 19) takes the
derived epoch unchanged, and the merge of its round 2 (PR #25's round 20) the conflict-value cases with it: the
band adapter's merger is `ItemRecordMerger` over `VaultSyncAdapter`, so its epoch is the item codec's
(`bandAdapterAdmissionEpochIsTheCodecs`, with an envelope one byte over the cap refused for its length), and
`KindRoutingMerger`'s epoch holds that epoch length-prefixed under the item kind (`epochFollowsTheRoutedMergers`). The
merge of its round 3 (PR #25's round 21) takes `admitItem` and `BandRefusalInputs`; there the band engine over the
production keyring admits a version out of reach, at the parking of an own band's versions, and leaves the write clock
(`bandAdmissionLeavesTheWriteClock`), and the refusals the engine takes for the bytes include the production keyring's,
so the values those depend on (the dual signature's version, account length and device bound, the band signature domain,
the band-key derivation's label) are in the keyring's verification epoch (`BandKeyringRefusalInputs`,
docs/02-architecture.md §7.11), ahead of 0xFE and `BandRefusalInputs` in the engine's layout, after its length (since
merge gate r1 on PR #25, finding 3: the port lets a keyring's epoch have any length). R7-1, the earlier Medium,
is older than the seventh round: a publish sealed a band before measuring it at least since the fifth, and only this
round's claims about the fit made it matter. After the fourth,
retired-ID clean-up was taken out of the prototype (about 500 lines of `Sources/WatchwordSync/Band*.swift`), and with
it the retirement record and envelope kind 129: about a third of all the findings, and half of those rated Medium or
worse, had lived there ("Deferred: retired-ID clean-up"). This section says what holds now; the reviews' reports keep
the history.

**The invariant of this device's bands** (after the sixth review, whose findings R6-1 to R6-3 each came from a special
case of carrying, stashing or handing on, and the seventh, whose R7-2 came from the last exception left in it; the
code follows this statement, and nothing else ends a carry).

- *What a band holds.* A band of this device holds the store's rows and erasures of its records, and then everything
  this device keeps for that band beyond them. That second part is in the stash, under the device whose band carried
  it to this one (this device for its own band): entries of kinds it passes over, and versions of kinds it carries
  that it could not join (a merge that failed, an invalid merge result, a version out of reach). Versions of an own
  band that this device has not opened are kept there too, for the band, but held out of it until they open (below:
  only what this device opened goes into its bands; review finding R12-1). There is no other
  place a version waits for this device's bands. A version this device could not join from the band of a carrier that
  is neither this device, nor a former ID of this installation's (review finding R20-3), nor revoked here is not this
  device's to carry: it stays on that carrier's band, and in this device's quarantine, which keeps it after the carrier
  is revoked, until exit 1's same bytes or exit 3, within that carrier's share of the quarantine
  (`maximumQuarantinedPerDevice`). The band is read again whenever the answer could change (departure 8): at every
  sync while the refusal was the reader's own (a merge that failed, a key not held), and, for a refusal of its bytes or
  one that may be the reader's (it does not open here, a later schema), whenever its token or the refusal epoch moves,
  which holds every value such a refusal is checked against, the merger's admission included (review finding R20-1:
  before round 21 it did not, and a codec upgrade did not read the band again; the merge gate's third round added the
  envelope header version, the entry and erasure caps, the signature allowance, the kind ranges and U5's ceiling),
  besides the band count, fixed for the state, and the formats' grammar, which moves only with their versions. Past
  the share it is not kept here, and the report names
  the carrier (`quarantineFull`, `quarantineFullCarriers`); once that carrier is revoked before the answer changes,
  such a version is on no band a reader fetches and in no quarantine of this device's, so it is lost from this device,
  and from every device that did not join it (review finding R8-1, accepted below). A share fills without any failure
  lasting: during a schema skew (a writer whose items this device cannot read yet) every version written meanwhile is
  kept aside, and after the upgrade only the current one is joined and leaves.
- *Nothing leaves a slot on a premise.* An entry leaves a slot, and a version is left out of every slot, only where
  what it relies on to come back is actually true (review finding R20-1). A slot's entry, whoever its carrier (this
  device, a former ID, one retired here, or a live device: one this device kept from a band its earlier build passed
  over), leaves only by exit 1, by `keep`'s replacement with the carrier's later band read whole (passed-over kinds
  only, never a marked entry), or for a refusal of its bytes alone once the quarantine holds them (R18-1). Round 8 let a
  live carrier's go "to its bands" (R8-1), and round 20 only where the registry positively listed the carrier live
  (K10-1); but a band this device accepted is not read again until its token moves, nor ever once its carrier is
  revoked, so that was a loss with nothing bringing the version back. The stash join reads no `trustedAuthors`, and no
  registry answer, right, wrong or missing, lets a version go. Its cost: a live carrier's entries that never open here
  stay in its slot, in that carrier's share of the stash, admitted at every pull, until they join, its revocation
  (then R18-1's rule as a retired carrier's), or the person's discard (phase 2). A registry that cannot be read is a
  stop where the sync stands (the registry ports throw: a `StorageFailure` passes through, a wait is a wait, R20-2,
  anything else is the keyring's failure, a stop reported as `stoppedBy == .other`, where PR #24 threw
  `keyringFailure`), never an empty answer.
- *When a version may leave.* A version this device's bands held, or that it keeps for them, leaves them only when
  one of these holds, and anything else stays:
  1. the store's row contains it, because its join into that row succeeded here (the row is what is written), or
     because it is the same bytes. A writer's later version is not taken as proof that it contains the earlier one:
     not this device's own, whose store may have been rolled back (A8), and not another device's, whose writer the
     entry names unauthenticated (Info G). The quarantine, which is not a band, follows the same rule: a version
     leaves it only when the same bytes are joined, whichever band brought them (departure 17; review finding R7-2,
     where a carrier's later version released an earlier one its own band still carried unjoined);
  2. a permanent deletion that saw it erased it (its join with the erasure is `.erase`). Where two erasures of a
     record cannot be joined (past the merger's limits), the later is kept, which erases no more than their join
     would: a version only the earlier had seen stays, which errs towards keeping;
  3. the person discarded it (the quarantine's screen, phase 2).

  The band and the stash count together here: a version of an own band that this device has not opened leaves the band
  at its next write and stays in the stash (review finding R12-1), where only these exits end it; past the share of
  such versions it is not stashed, and the band is not written over the copy that holds it (review finding R13-2). A
  later copy of the band is not an exit either: what this device keeps in its own slot as a version of a kind it
  carries that it could not join (parked, stashed unopened, or found there by a build that carries the kind:
  `StashedEntries.unjoined`) may be missing from the band because this device left it out (held unopened, or past the
  room), so the copy says nothing about it. `keep` replaces only what the slot took from copies of the band, and never
  these, even when a build that no longer carries the kind reads the band whole after a downgrade (review finding
  K6-1, `unopenedOwnVersionSurvivesADowngrade`, `versionLearntBeforeTheUpgradeSurvivesADowngrade`,
  `parkedVersionLeftOutForRoomSurvivesADowngrade`). That holds because no path writes a band of this device's before
  every entry of an own slot of a kind the build carries is marked and the mark saved: the marks are settled when an
  entry point loads the state, before it reads or writes anything (`settleMarks`), which covers an entry an earlier
  build took from a copy of the band, unmarked until the upgrade (review finding R16-1); within a run every write into
  such a slot marks what it inserts, and before each band is written the marks are settled again: a debug build traps
  if that changes anything, a release build repairs them, and the counter reservation saves them before the `put`
  (review finding R17-2). A mark names only an entry its own slot holds (the same load drops any other, and every mark
  on another carrier's slot but a former device ID's of this state, a restore's: review findings R16-2, R17-4 and
  R18-2), so a mark keeps an entry and never adds one. An entry of a slot this device writes into its bands (its own,
  and a retired carrier's), or of a former device ID's slot (a restore's own, review finding R19-1), leaves it for a
  refusal only where the refusal is its bytes' alone (U5's ceiling, part of the band format, so no reader of this
  format passes the bytes: review finding R19-4), only once the quarantine holds those bytes, never where it is marked
  opened, and then from every such slot, with its marks, in the run that refuses it (the stash join or a band's record
  loop; the retry and the parking loop refuse nothing for the bytes alone), and is never brought back (review findings
  R16-3, R17-3, R18-1 and R18-4). An entry that does not parse leaves the stash join as well, dropped, since the
  quarantine keeps records (R17-3; see R18-7 in "Phase 2 needs"). A refusal that may be the reader's
  (`recordDoesNotOpen`: a codec too old, a key squatted, R10-6 and R11-3; `recordContextMismatch`: a later schema) takes
  nothing out, nor does a copy that misfiled it (`wrongBand`). A build that does not carry the kind hands them on
  unread, as every entry of a kind it does not carry (departure 9), and an upgrade joins those that open; the rest stay,
  as below ("A version no reader can open").

  A record that does not open here, or whose envelope names another place, is refused, and never written under this
  device's signature (departure 7): it is kept in the quarantine. It may still be a genuine version (R10-6, R11-3, a
  later schema), so from an own band it is also kept for the band in the stash, unopened (as a version whose admission
  failed), whatever the quarantine holds, and past that share the band is held (review findings R18-1 and R19-6): in
  the stash it is admitted again at every pull and joins once it opens, where the quarantine alone waits for phase 2.
  Only a record above U5's ceiling is dropped past the quarantine's share, counted (`quarantineFull`): no reader of
  this format passes it, and its writer's store keeps the row (binding writers to the ceiling is phase 2's, R19-4).
- *Only what this device opened goes into its bands* (decision 7; review finding R10-1). Of a kind this device carries,
  an entry the stash keeps for an own band (carried beside the store's row or handed on; alone in its slot or beside
  others; carried by this device or by a device revoked here) is written only once `admit` has succeeded for its bytes
  here (`StashedEntries.opened`, marked by the join that admitted it: `park`, and `joinStashedVersions`, which admits an
  entry not marked opened before U5's reach check). A mark records that admission ran for that version: the record loop
  of an own band's copy parks a version marked only once its join recorded it opened (`admitted` returned, the store's
  own row byte for byte, or an erasure alone), and a refusal of the reader's own after that (a merge that failed, an
  invalid merge result, a merge waiting for a key) parks it marked, carried beside. One not opened (its admission
  failed or waited for a key, or something before admission failed for a reason of the reader's own) is neither parked
  nor marked opened: it is kept in the stash under this device, not marked opened, and the band is written without it
  (review findings
  R11-2 and R12-1, `unclassifiedStoreFailureMarksNothing`). The keyring's own failures are not among them: an error its
  port does not name, from the band digest, `verifyBand` or `openBand`, stops the sync (R12-3 and R13-3,
  `unclassifiedPlacementFailureMarksNothing`, `unclassifiedKeyringFailureLeavesTheOwnCopy`), on another device's band
  as on an own one: a keyring outside its contract stops the whole sync, this device's publish included, where another
  device's band was once rejected for a retry and the sync went on (review finding R14-5; PR #25's `endsPass` has the
  same reach), as a failure of local storage does, while a copy is verified too (R13-1,
  `storageFailureVerifyingAnOwnCopyStopsTheSync`). Since PR #25 that stop ends the pass with a report,
  `stoppedBy == .other`, at all three calls, as does any record store call of a pull or a publish throwing an error
  that is not a `StorageFailure`, of whatever type (review K6-2: once only the join's read; K7-1: once only of no known
  type), and
  `sync()` publishes nothing after it, so its reach is the same; there the catch-all's unopened branch is defence in
  depth, reached by no port since the merge of round 20, which maps the band check's digest answer too (`checkedBand`:
  anything but a number, a deferral, a stop or a storage failure is the keyring's failure, a stop; it was reached
  through that digest and pinned from the merges of rounds 12 to 15 and K7-1 until then, and is a stop now,
  `knownKeyringErrorBeforeAdmissionStopsTheSync`). An entry with no
  live version has nothing to open; one of a kind this device does not carry is handed on unread (departure 9). Every
  path from the stash into a band reads it through one function (`handOn`), which holds back each entry not opened
  and names its record at every write of the band and at a band decided too large (`unopenedHeld`). A held entry is
  admitted again at every pull: one whose admission fails for a reason of this device's own is named there
  (`recordsRefused`, `admissionFailed`) and stays, for as long as that
  lasts; one that opens is marked and, whoever carried it (this device or a device revoked here: every carrier whose
  entries `handOn` reads), its band is marked dirty, whether or not a write held it: an entry handed on unread before
  an upgrade was never held, and a write that held one spent the band's dirty mark and forgot it was waiting (review
  findings R10-1 and R11-1, `ownEntryHeldThenOpenedIsWrittenAgain`). Its band is placed before it is marked, so a
  placement that defers leaves neither mark, for the next pull (`lockWhilePlacingAnOpenedEntryLeavesItUnmarked`). One
  refused for its bytes is kept aside and leaves the stash. The cost is at most one write per band per pull in which
  such entries open, typically once per upgrade, and no new state: the dirty mark is saved with the opened mark, in one
  state, so nothing remembers which band held which entry. Holding takes a version out of an own band only when this
  device has not opened it: before each write the band's copy is joined, which admits every version the copy holds,
  and one that does not open here for a reason of the reader's own is kept in the stash under this device, not marked
  opened, named, and left out of the write (review finding R12-1, `unopenableHandOnFreezesNoBand`,
  `foreignAdmissionFailureCostsTheVersionAlone`). Until round 12 such a version left the band unwritten instead (K4-1),
  for as long as it did not open: a member who planted versions this device can never open, before its revocation and
  their hand-on, kept every later edit of this device's in every band that held one from leaving it. A lock still
  leaves the band unwritten (the pass ends, reported, in the parking loop too: `lockWhileParkingEndsThePass`), as does a
  copy not read whole (P3), and so does an unopened version that the share of such versions has no room for
  (`maximumStashedPerDevice` and its bytes, times `(1 + R)^2` for R devices revoked here; `ownStashFull`, review finding
  R13-2, `secondInstallationFillsOnlyItsShare`): K4-1's hold, kept as the fallback, so the copy keeps the version. A
  revoked carrier's hand-on brings at most its own share, `(1 + R)` times the bound, so the R of them never reach it. A
  held entry whose carrier is revoked here is on that carrier's bands, which nobody reads any more, and in this device's
  stash; if no device that read the carrier's bands could open it, no band a reader fetches has it (accepted below).
- *What goes into the fit.* The store's records, whole; then, whole slots at a time, the versions carried beside (its
  own band's first, then a revoked carrier's), then what its own band handed on before, then what it newly hands on
  of a revoked carrier. Whatever does not fit stays in the stash, reported (`handOnDeferred`), and the band is written
  again at the first publish whose fit could differ (`handOnWaiting`; for a change of the store's records alone, only
  once more slots would fit, review finding R7-4). The size is decided on the plaintext, under a bound on what sealing
  adds that is certain to seal (review finding R7-1). Only the store's records can keep a band over
  `maximumBandLength` (`ownBandsTooLarge`): that band is reported and stays dirty, and the publish writes the rest.
  A band is decided on, written or decided too large, only over its own copy joined into the store as the store is
  now: the join is skipped only where it can change nothing (review finding R9-1). Joins are idempotent and monotone
  (`10-sync-correctness.md`), so once this engine has joined the copy the listing names, the store contains it, and
  the engine's own later joins keep it so; anything else that changed the band's records in the store (the person's
  edit or deletion, a store rolled back or restored, A8, which looks exactly like an edit not yet published, a new
  key) may hold less than the copy. So an own band too large for its store's records alone is decided from the store,
  without a fetch (review finding R8-2: a band that stays too large costs no download or encoding at a quiet sync), only
  while the listing names the token this engine last joined for it, under the current key, and the band's rows and
  erasures in the store are as that join and this engine's later commits left them (`JoinedOwnCopy`: a keyed,
  order-independent fingerprint, kept in memory and moved by every commit the engine makes, so a merge of another
  device's edit costs no fetch). Anything else fetches and joins the copy first: one download after each change the
  engine did not make, a new engine, or a listing that names another token or none. The pre-check and the write measure
  a band with one function (`BandPayload.measuredLength`, review finding R9-4). Nothing is written to a band too large,
  so nothing leaves it.
- *A lock is a report, never a half-saved state* (review findings R9-2, K4-6). A lock met anywhere in a pull or a
  publish is reported (`report.locked`) and ends it: every keyring call of a publish (the current key, placing a
  record in its band in the scan, the waiting bands, the store-only decision and the write, the own copy's join,
  sealing, signing) reaches one catch, and every save made before it was of a complete state; what the publish marked
  in memory only (a dirty band, a waiting band's inputs) is worked out again at the next. A lock while placing an own
  write a committed join produced (or no current key) keeps the record's key (`unplacedOwnWrites`, saved with the
  join); the next publish's scan places it and marks its band alone, whatever the merge made of the row, so the next
  sync fetches and writes that band, where it used to mark and write all 32 (review finding R10-3). A lock during that
  scan throws before the keys are forgotten. Since PR #25 the keyring's stop (`stoppedBy`) is met there
  the same way: the first lock or stop while placing keeps every key not yet placed and asks nothing more, and the
  scan's placement of the kept keys reports a stop rather than throwing it (docs/02-architecture.md §7.11). Only
  `erase`, the person's own call, throws it. A pull reports a lock wherever a keyring or merger call meets it too, and
  makes no further call but `settle`'s: at a band's verification (the fetch loop ends), in the parking of an own band's
  versions out of reach, and at the stash join's or publish's question for the current key, which used to read a lock as
  "no current key" and so report an own band not joined in its place (review K5-2).
- *What survives a loss of the sync state (A8).* The store's rows, and every entry this device's bands hold on the
  transport: the next read of an own band joins each again, or keeps it in the stash again. What only the stash held
  does not: a hand-on that did not fit, and versions carried beside that the store's records pushed out of the band, or
  that a band too large to be written at all would carry (review 8's note).
  For a live carrier's entries that costs nothing (with no token remembered, its bands are fetched again); for a
  revoked carrier's it loses them from this device, and from every device if none wrote them. The same holds for this
  device's own band (the seventh review's note): a version it carried beside the store's row that the store's records
  pushed out (any trusted device can grow those records) is in this device's stash alone, so a loss of the sync state
  loses it from this device, and, once its writer is revoked, from every device that did not write it.

**What was built.**

- *One envelope kind,* `syncBand` (128), critical by ADR 0009's ranges, checked before an envelope's context, signature
  or AEAD (`AdversarialBandSyncTests`: a band presented to the log engine as a segment and the reverse, and a band
  copied into another vault; a band presented as a snapshot or an item record goes through the same check and is not
  tested). A record of a kind that is never a record (a segment, a snapshot, a band, a key wrap) makes the band
  malformed (`notARecordKind`).
- *A band transport port,* `BandTransport`, beside `SyncTransport`, whose "never add an update" invariant stands until
  phase 2 decides: a listing by prefix with a token per name, and `put`, which replaces everything under a name
  conditionally on the token read. Nothing deletes. `InMemoryBandTransport` refuses a stale write as CloudKit does, or
  keeps both as a file provider does, and has A1's seams (copies, tampering, rollback, deletion, tokens moved or held).
  `HostileBandTransport` (test support) drops, freezes, duplicates and reorders listings, withholds fetches, serves
  earlier versions, races a second installation's write and counts everything. `BandTransportContract` runs against
  them.
- *The format:* names `vault/<vault>/band/<device>/<NN>`; a container (`WWBO`: format, count and counter before the
  signature and envelope); a payload (`WWBD`: vault, device, index, count, counter, the device's table of band
  counters, and entries ordered by record ID, kind and bytes, each a live row, a joined erasure or both). One record and
  kind may have several distinct entries (departure 9). Binary and canonical, read by a bounded reader of its own.
- *Ports:* `BandKeyring` (current key, band digest, sealing, opening, signing and verifying bands, revoked and trusted
  devices, a verification epoch) over `FakeSyncKeyring`; `BandRecordMerger`, a `RecordMerger` that can also open a
  version alone (`admit`), which `ItemRecordMerger` conforms to. `admit` names a version's bytes at fault only by
  throwing `BandAdmissionError.doesNotOpen`; an item sealer says which of its failures are the row's
  (`ItemSealer.rowDoesNotOpen`: the envelope, the AEAD, the codec, an item that is not the row's), and a key it does not
  hold or any other failure is the reader's own (review finding K4-1). A key ID the reader holds for another vault is
  the row's (`VaultError.recordMismatch`, `VaultSession.vaultKey(opening:keys:)`): S38 (`keyIDInUse`) never lets this
  vault's key in under that ID on this device, so no retry here can open the record (review finding R10-2). It may
  still be genuine, since whoever introduces a key chooses its ID (review finding R11-3, accepted below), which is why
  it is kept aside and not dropped. So is a row whose shape is wrong for its opener (a vault description filed under
  another record, a row of another kind given to the scan status opener: `openMetadata`, `openScanStatus`, review
  finding R11-4). The fakes answer as
  production does (`FakeSyncKeyring.openItem` and `openRecord`: `unknownVault` for a key not held, `recordMismatch` for
  another vault's key or an item that is not the row's), so the engine suites run production's path, not a deferral
  production never gives for a record. `BandFormat.band(ofDigest:bandCount:)` assigns.
- *The engine,* `BandSyncEngine`: `pull`, `publish`, `sync` and `erase`, over `BandSyncState` in memory.
- *Tests* (Swift Testing). `BandTransportTests`; `BandFormatTests`; `BandSyncEngineTests` (enrolment, lazy writing,
  conflicts, deletion and its order against a stop, rollback, frozen and missing bands, registry lag, lost
  compare-and-swap, locking, hostile listings, a listing error that stops a sync, versions carried beside an own edit
  and a version carried beside another writer's higher row); `BandRetirementTests` (P7 by the hand-on, flat cost at 0,
  10 and 50 retired IDs, passed-over records, upgrades); `BandPassedOverTests` (several carriers' entries of one slot
  handed on side by side: concurrent versions, a row against an erasure, a lower and a higher version; how the stash
  keeps a carrier's bands, at a later, the same or an earlier counter and with a copy deferred; U5's bound within a pull
  and for an own band; a stash entry joined at an upgrade releasing the quarantine and leaving the slot's other entries;
  an own band with no share of the stash, after a loss of the sync state and in a second-generation hand-on);
  `LongRunningBandSyncSimulationTests` (P1 and P2 over random histories, with revocations, devices of both versions
  passing scan status over or carrying it, an upgrade, merges that fail for a while, a revoked device's planted entries
  handed on, a band limit and a small stash share); `LongRunningBandSizeTests`. `AdversarialBandSyncTests`,
  "Adversarial: sync state (prototype)", listed in `mise-tasks/test/adversarial-suites.txt`: the kind swaps, P6 against
  A1 and against an insider's signed band, a poisoned row, U5's jump bound, a replayed band, a swapped envelope, names
  under device IDs no registry lists (never listed or fetched), an oversized own copy, a passed-over record misfiled or
  above the ceiling, a crafted passed-over version beyond U5's jump, and a revoked device's band rewritten after the
  revocation, never fetched; and, from the fifth review (`AdversarialBandStashTests.swift`), two revoked carriers'
  versions whose join fails at an upgrade, a copy buried past the copy bound, a device whose folder cannot be listed (or
  lists too many names), a hand-on filling an own band to the size limit, an earlier hand-on kept ahead of a later one,
  a quarantined version released only by its own carrier, an entry the stash had no room for raising no bound, a chain
  of passed-over versions in one band, a trusted device's listing padded with another ID's names, the cost of keeping a
  band's entries counted against the stash's size, and the stash's byte bound; and, from the sixth, this device's own
  later edit after a rollback never ending a carry (which only a join here ends), versions carried beside fitted after
  the store's records, the fit filling exactly the room left, a deferred hand-on written again after an upgrade whose
  join of it fails and kept after a loss of the sync state, a band fetched again while the stash has no room for its
  entries, and an own prefix that cannot be listed reported as such.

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

The sizes were measured before listing became per device; the names are the same, in one listing per device (six of
32 names at N = 32 and six devices) rather than one of 192. A band's name is 87 bytes. The band engine uploads about 30
times a log segment per edit at N = 32 and 1,000 items, or about twice the log's per-edit cost with a snapshot
amortised over 64 segments (about 5 + 4,446 ÷ 64 = 75 KiB), as decision 1 estimated. Not in the table: **every write
of a band is preceded by a download of the same band**, because the engine joins its own band before rewriting it, so
that a rolled-back store never writes a band lacking what the last held; an edit costs about twice the upload figure in
transfer. Phase 2 may keep a digest of the last band written beside the counter and skip that download when the store
still holds everything it held; that needs a design.

**Where the build departs from, or adds to, the ADR.**

1. *The counter is in the container,* since a band's name is fixed, and is believed only because the envelope's context
   binds it with the count and the format and the signature covers the envelope.
2. *`EnvelopeContext` has six fields and a band needs eight bound,* so format, count and index share `schemaVersion`
   (`format << 32 | count << 16 | index`). Phase 2 decides whether the context grows a field.
3. *Dirtiness is decided by edits, not stamps:* a band is marked when the engine first reads an own unpublished row,
   before merging over it, and the merge results it stores are recorded so that they alone are no reason to write.
4. *The hand-on needs no retirement record.* With lazy writing a device's bands need not hold what it merged from a
   device later revoked, so a device rewrites, once, every own band that holds what a band of that device brought
   (`BandSyncState.carrying`, `handedOn`), reading the revocation from its keyring. Without it P7 fails for a device
   that joins later.
5. *A revoked device's bands are never listed or fetched,* not only "once joined": under forward-only acceptance a band
   not accepted before the revocation is refused whatever it holds. A device lists bands device by device, its own and
   those of each device its keyring trusts, so a retired ID costs a sync no listing entry, download or verification. A
   device the reader's registry does not list yet is not listed until it is (registry lag), and a name under a device
   ID no registry lists, which anyone can create, is never listed at all, even where A1 adds such names to a trusted
   device's listing: each device's listing is filtered to that device's names (`injectedNameNeverFetched`, review Info
   B). A listing that fails for one device, other than with an error that stops a sync (`SyncTransportError.stopsSync`)
   and bar `listingTooLarge`, defers that device alone: reported (`listingsDeferred`), and listed again at the next
   sync, while the rest of the pull and the publish go on (review finding R5-4); the device's own listing failing
   defers its publish the same way, and is reported on its own (`ownBandsUnlisted`, with the transport's error, review
   Info I), since it is the one listing failure that keeps every edit of this device from leaving it, and A1 can make
   it last by planting names under the prefix. What a revoked device
   wrote after this device last read its bands, or that this device refused for a reason of its own, reaches nobody
   through this device: what is on the transport in that device's bands stays there, unread.
6. *A file provider's conflict version reaches the owner after the fact;* the owner's next pull fetches both copies and
   writes once more. Whether iCloud Drive's date and size do this is exit criterion 5.
7. *Every record is opened on arrival, U5 is built, and a record's own failure costs that record alone.* The engine
   opens every version it does not already hold byte for byte (`admit`), so a version that does not open is never
   stored, shown or carried on under the reader's signature. Only the merger's verdict on the bytes
   (`BandAdmissionError.doesNotOpen`) says a version does not open (`recordDoesNotOpen`, refused for its bytes); a
   failure of `admit` that is the reader's own (`admissionFailed`: a sealer missing a key, a later kind's merger, an
   error of a type the engine does not know) is a refusal of the reader's own, like a merge that failed: from another
   device's band the version is kept aside and the band fetched again (review finding K4-1: the failure was taken for
   the bytes, and the band was remembered refused until its writer wrote it again,
   `foreignAdmissionFailureIsNotTheBytes`); from an own band, where a version that has not opened may not be carried on,
   it costs that version alone: kept in the stash under this device, not marked opened, and named (`recordsRefused`,
   review
   finding R10-4; `unopenedHeld`), and the band is written without it until it opens (review finding R12-1,
   `foreignAdmissionFailureCostsTheVersionAlone`; K4-1 had left the band unwritten, so the version stayed in its copy,
   and a version that never opened here kept the band from being written again). A failure of local storage (any
   `StorageFailure`, as in the log engine) stops the sync and is never a record's refusal (review finding R12-2,
   `storageFailureInAnotherDevicesBandStopsTheSync`); a keyring answering for a record's band with an error its port
   does not name stops it too (review finding R12-3), and so does one verifying or opening a band (review finding
   R13-3) and a failure of storage while a copy is verified (review finding R13-1): a copy is refused only for its
   bytes, so an own band is never written over a copy that a failure of the reader's kept it from reading. An error of
   a type the engine does not know is named as the reader's own (`.keyring(.other)`), never as a malformed entry.
   PR #24's engine threw that stop (`BandSyncError.keyringFailure`); since PR #25 it is reported, never thrown
   (`stoppedBy == .other`), and `keyringFailure` is gone (the merges of rounds 12 and 13). At `verifyBand` and
   `openBand` the catch that meets the keyring's answer classifies it (`endsPass`; review K1-2, K4-3). The band
   digest's answer passes through `band(of:)` unclassified and is classified once by the wrapper that asks for it:
   `checkedBand` in a pull's band checks, `placedBand` for this device's own placements in a pull, and `placedBand`
   inside `keyed` in a publish (`publishedBand`). Each throws a storage failure as it is, passes a wait (`locked`,
   `unknownKey`, `trustedKeyUnavailable`) and the keyring's stop (`notPermitted`, which means at the digest what it
   means at `verifyBand` and `openBand`) through, and takes any other answer for the keyring's failure,
   `SyncKeyringError.other`, a reported stop that is never remembered; in a publish `keyed` then reports the stop, and
   `trustedKeyUnavailable`, as `stoppedBy`. So K5-1's `authenticationFailed` is the band's bytes' only at `openBand`,
   where those bytes are; at the digest it is a stop (review K6-3, K7-2 and K9's residual; decision 8 below). Since
   PR #25 a record store error that is not a `StorageFailure`, of whatever type, is a stop reported the same way
   (`stored`, review K6-2 and K7-1), never a record's refusal: an `EnvelopeError` from a store is not the bytes', nor
   its `locked` the keyring's. A record naming a key ID the
   reader holds for another vault is refused for its bytes, since no retry here can open it (review findings R10-2 and
   R11-3: it may be genuine under a squatted key ID, so it is kept aside); one naming a key it holds for no
   vault is its own refusal, retried at every sync (accepted below). Versions and erasure stamps above `maximumVersion`
   (2^62), or more than `maximumVersionJump` (2^20) above what this device holds, are refused; jumps are tried again,
   lowest first, once the rest of the pull is joined, and a device that holds nothing takes what it reads as its
   baseline (Z25). A record that fails its own checks is kept aside alone (`BandSyncState.quarantine`, capped per
   carrying device; never stored, merged from or written on) and the rest of its copy is joined: the copy's signature
   and AEAD vouch for the band, and a refused record adds nothing to the join and removes nothing from it. A check of
   the band itself refuses the copy whole.
8. *What is remembered of a refusal.* A name is remembered as accepted, or as refused for its bytes (container, kind,
   context, payload, signature, AEAD, a record's context, band, opening or ceiling, or a copy of another device's band
   over the reader's `maximumBandLength`, `overLengthLimit`), until
   its token or the reader's refusal epoch moves (the keyring's verification epoch; every value of the formats and
   settings a refusal is checked against, `BandRefusalInputs`: the band and envelope format versions, the envelope,
   signature, band, entry and erasure caps, U5's ceiling, the record kinds and the raw values passed over unknown, and
   the kinds carried with their schema versions; and, since round 21, the merger's admission,
   `BandRecordMerger.admissionEpoch`, so that a band refused for a version that did not open is read again at the codec
   upgrade that opens it, review finding R20-1). A refusal for the bytes depends on nothing else but the band count,
   which is fixed for the state (`bandCountChanged`), and the formats' grammar, which changes only with their versions,
   which are in the epoch. Until the merge gate's third round the epoch held only the band format, the kinds, the band
   limit and the admission, so a later build that moved the header version or an entry cap without a band-format bump
   left a band refused under it unread after the upgrade (`refusalEpochHoldsEveryInput`, `refusalInputsMoveTheEpoch`).
   The keyring's refusals (signature, AEAD, a band digest's `wrongBand`) depend on values of the keyring's own, which
   its verification epoch holds: the production keyring's, besides the registry and key wraps, holds the dual
   signature's version and lengths, the band signature domain and the band-key label (`BandKeyringRefusalInputs`,
   docs/02-architecture.md §7.11; PR #25, round 21). The port makes that a rule for every keyring (`BandKeyring`,
   merge gate r5 on PR #25): an answer the engine remembers rests only on the bytes in hand and on what the epoch
   holds, and one resting on any other local state (the account's directory or account row, the sharing state, a
   store read) is `trustedKeyUnavailable`, a wait or a stop, or `notPermitted` or another error, a stop, never one the
   engine remembers. A band whose copies were over the limit used to
   be accepted unread under its token, silently, and not read again until its writer wrote it again, even once the
   reader's limit rose (review finding R8-4); now it is reported, held by its token, and read once the limit or the
   token moves. The limit is a
   format constant (`BandFormat.maximumBandLength`, from the envelope cap, the signature allowance and the container): a
   change to it, or to any of its terms, is a version skew, in which a reader below a writer's limit cannot read that
   writer's largest bands until it upgrades (they stay on the writer's bands meanwhile, reported at each fetch). A copy
   over the limit beside a genuine copy the reader joins keeps the band refused all the same, and reported (review
   finding R9-3, accepted): accepted, the band would not be read again at a change of the refusal epoch, so the copy
   over the limit, which may be a later writer's genuine band, would stay unread once the limit rose, until its writer
   wrote again (never, once it is revoked). It costs a fetch of the band per new token or epoch. A refusal of the
   reader's own (a merge that failed, a version out of reach, the vault locked) is not remembered: the name is fetched
   again at the next sync, while its author is trusted. A keyring's answer about the vault itself
   (`SyncKeyringError.notPermitted`, asked once before anything is listed, or an error the port does not name,
   `keyring(.other)`) ends the pass with nothing refused, kept aside or remembered (`BandSyncReport.stoppedBy`; review
   K1-2). A band sealed under a key ID the reader holds for another vault is the bytes' at the production keyring's
   open, as R10-2's record is (review K5-1): refused and remembered; at the band digest the same answer is a stop
   (`checkedBand`, `placedBand`), never remembered.
9. *Records of a kind the reader does not carry are kept, every entry side by side* (review findings N5, NEW-2,
   NEW-6). The reader checks what it can
   unread (U5's ceiling and jump, the band) and keeps each entry byte for byte with the device whose band carried it
   (`BandSyncState.stash`: every entry of that carrier's latest band for the record and kind; a later band of the
   carrier replaces them, read whole, copies of one counter add to them; a read that left a copy unread, deferred or
   past the copy bound for anything but its size, only adds, since the copy it missed may hold what it would replace,
   review finding R5-2). Each carrier has a share of the stash, in entries and in bytes (`maximumStashedPerDevice`,
   `maximumStashedBytesPerDevice`, review Info E), once for itself and once more for each device revoked here, whose
   entries it may have handed on; what passes the share is not kept and is reported (`stashFull`), and stays in its
   carrier's bands, which this device fetches again at each sync, its token not accepted, until the stash keeps
   everything the band holds (review finding R6-4). Such a band is held with its token and the room its carrier's share
   had left once it was read (`BandSyncState.stashFullHeld`), and fetched again only once the token or the refusal epoch
   moves, or that share has more room in entries or bytes; meanwhile each sync reports it (`stashFullWaiting`, review
   finding R7-3: it was fetched at every sync, for as long as the share stayed full). Room that grows during a sync is
   seen at the next. This device's own band has no share (review finding R5-5): it is bounded by `maximumBandLength`,
   and after a loss of the sync state, or in a second-generation hand-on, it is the only band left carrying what it
   handed on. A carrier's share is kept beside the stash, so keeping an entry costs a lookup whatever the stash holds
   (review finding R5-3, counted by `keepCostsALookupPerEntry`). U5's jump is measured from the most this device holds
   or has stashed before the band, and rises only from entries the stash kept once the band's join is committed, never
   within a band (review Info A: a chain of entries one jump apart in one band reaches one jump, not k). Across syncs it
   rises one jump per sync from a trusted carrier's later bands (review Info J): a carrier that writes a later band each
   time can raise it by `maximumVersionJump` a sync, about 2^42 syncs to `maximumVersion`, as the log engine's U5 allows
   (Z25); a device that holds and has stashed nothing takes its first pull as its baseline, as in departure 7. With
   entries side by side the bound no longer protects a genuine entry from being displaced, which nothing can do any
   longer; it keeps a carrier from planting entries at any version it likes, in every reader's hand-on, beyond what U5
   allows a carried record. Its own bands write on, for each record and kind, every entry that it or a revoked device
   carried, each once (`opaqueContents`). No rule chooses between two entries, because a device that cannot read them
   cannot tell which holds the other: a hand-on displaces nothing, and a device that carries the kind joins them all
   through its merger (an erasure and a row of one record both reach it, and its merger keeps the concurrent edit or
   honours the deletion); where its merge of two fails, both are carried on beside the store's version (departure 11). A
   version that learns the kind joins the stash's entries through the path a band's record takes, at every pull
   (`joinStashedVersions`); one joined, or refused for its bytes and kept aside, leaves the stash, and what a joined
   entry supersedes leaves the quarantine (review Info K). One it could not join for a reason of its own (a merge that
   failed, a version out of reach) stays, and where its carrier is this device or one revoked here it is carried beside
   the store's row in this device's band (departure 11; review finding R6-2), once it has opened here: an entry is
   admitted before anything else, and one whose admission fails for a reason of this device's own is held from every
   band until it opens (review finding R10-1, the invariant). Since the format allows several
   entries per slot, encoding cannot fail, and the publish's `notCanonical` branch is gone (review Info G); a band
   whose entries repeat or are out of order is refused on reading.
10. *Each band's join is committed alone,* conditionally on the rows it read, and its token accepted only after that
    commit: a save during a pull costs the band its join touched, never the pull.
11. *An own band is written only over what that attempt joined whole* (review findings 5 to 7, N2, N3, NEW-5, R5-1):
    every copy read (bar copies over the size limit, departure 13), none deferred, the join committed. A record of an
    own band that this device refused for a reason of its own (a merge that failed, a version out of reach) is kept in
    the stash under this device and carried on as the band held it, *beside* the store's version, which is written too:
    a slot holds several entries, so nothing waits on a choice, and an equal-version conflict never stalls the band.
    Every version carried unjoined is reported (`carriedUnjoined`), whoever wrote the store's row (review Info C), at
    every write of the band and at one its size prevented (review finding R6-1). A carried version stops being carried
    only when its join into the store's row succeeds here (it is tried again at every pull), or the row is the same
    bytes (the invariant above). No writer's later version ends a carry: not this device's own, which after a rollback
    of its store (A8) need not contain what its band held (review finding R6-3), and not another device's, whose writer
    the entry names unauthenticated (Info G). The band's token is accepted as written: the stash, not a fetch of the
    band, is what keeps the carried version. A band whose fetch failed or was withheld is not written
    (`ownBandsNotJoined`).
12. *An own band is written again after a pull only for what it must carry on:* a copy above the counter this device
    last wrote, or one whose join changed what it holds.
13. *A device never writes a band over `maximumBandLength`,* so a copy of its own band over the limit is not its own and
    is replaced unread (`ownCopiesOversized`, never a rejection that would remember the band refused,
    `oversizedOwnCopyIsReplaced`, review finding R9-5). The store's records come first, whole; what the band keeps
    beyond them fills the room that is left, whole slots at a time in the invariant's order: versions carried beside
    (its own band's, then a revoked carrier's), then what its own band handed on before, then what it newly hands on
    (review findings R5-6 and R6-1: a revoked signer filling one of its bands to just under the limit, or entries
    carried beside after an upgrade, used to keep an older reader's own band over the limit for good, so its edits there
    reached nobody). The fit fills exactly the room left (`fitFillsTheRoomLeft`), in that order
    (`carriedBesideFittedFirst`). What does not fit stays in the stash, is reported (`handOnDeferred`, and
    `carriedUnjoined` for a carried version, also where the store's records alone pass the limit,
    `tooLargeReportsWhatItKeeps`), and the band records what its fit was made from and how many slots it took
    (`BandSyncState.handOnWaiting`): it is written again at the first publish whose fit could differ (the limit changed,
    or what it keeps beyond the store's records did, an entry joined at an upgrade included), with no edit of its own
    needed (review finding R6-2). Where only the store's records changed, as at a merge of another device's edit, the
    fit is worked out again and the band written only if more slots fit than it holds (review finding R7-4: every such
    merge used to cost a whole band's upload, undoing departure 12 for the fullest bands; the cost now is encoding the
    band a few times at such a publish, with no upload). The size is decided on the band's plaintext against
    `maximumBandLength` less a bound on what sealing, signing and the container add (`sealingOverhead`, at the longest
    counter), so a band within it always seals and is within the limit, and the default limit is exactly the envelope
    cap plus that bound (`BandFormatTests`); a plaintext of exactly the room is written whole and one byte more is not,
    with no slot, one, or two of which the first fills the room exactly (`bandAtExactlyTheRoom`, review 8's note: a
    strict check survived every suite; each of the store-only pre-check, the fit's check of every slot it is given and
    the publish's has a mutant it kills; the binary search's inner comparison is not yet pinned by one), and a keyring's
    signature longer than the bound allows is refused before anything is encoded or uploaded, as a keyring error, while
    one of exactly the bound is written (`overlongSignatureIsRefused`, review finding R9-5; one past 65,535 bytes used
    to trap in the container's length field); a
    sealer that refuses all the same counts as too large (review finding R7-1: the publish sealed first, so at the
    default limit a band past the envelope cap threw out of `sync()`, and every band after it went unwritten for
    good; the fit never ran). Only a band whose store records alone pass the limit stays dirty and unwritten
    (`ownBandsTooLarge`, open question 2), reported with what it would carry and hand on, and the publish writes the
    others. That is decided from the store's records, measured in the publish's one scan of the store
    (`BandPayload.measuredLength`, the same measure the write's encoding is pinned to), before the band's own copy is
    fetched where the invariant allows: deciding it after the fetch,
    the join and the fit's search cost a whole band's download and `log2(slots) + 1` encodings of it at every sync,
    quiet or not, for as long as the band stayed too large (review finding R8-2, `tooLargeBandIsNotFetchedAtEverySync`).
    That decision skips the join of the band's own copy only where the join could change nothing (the invariant,
    review finding R9-1: the pull joins an own band only when its token moved, so a store rolled back under a token
    that held still was healed by the publish's join alone, and skipping it whenever the band was too large left the
    store's older, larger versions in place for good; `rolledBackStoreJoinsItsOwnCopy`,
    `rollbackWhileTooLargeJoinsItsOwnCopy`, `movedOwnCopyIsJoinedByAPublishAlone`,
    `mergedEditInATooLargeBandCostsNoOwnFetch`).
    A device enrols once each band is written or too large and at least one is written, and before that writes only
    the bands it has not written, so a device enrolling beside a full band writes each other band once
    (`lateDeviceEnrolsBesideATooLargeBand`); one none of whose bands can be written stays unenrolled and reports them
    at each sync (review finding R8-3: enrolled with none written, it read its own empty listing as a reset and threw
    `resetSuspected` at every sync, `enrolsOnlyOnceABandIsWritten`). A band that is never written is reported by every
    reader as `missing`, as a band A1 deleted is; phase 2's screen (open question 5) needs to tell the two apart.
14. *A permanent deletion is recorded before it commits* (Z28's order), and committed at the next load if the row is
    still the one read; `erase` refuses an erasure whose stamp would pass `maximumVersion`.
15. *Published versions and merge results are matched on their sealing* (the stamp and the envelope's header through
    its nonce), so a new edit given a published stamp after a rollback of the store is still written.
16. *Bands are expected only of a device whose band this reader accepted,* and of itself once enrolled.
17. *A quarantined version leaves once the same bytes are joined,* from a band or from the stash, whichever carrier
    brought them, and for nothing else: a version of another writer or carrier holds nothing of it (review finding
    R5-1), this device's own later edit may follow a rollback of its store that lost it (review finding R6-3), and a
    carrier's own later version may be one its band carries beside it unjoined, its signed statement that the two are
    apart (review finding R7-2, which removed the carve-out for the carrier's own later version: with it, a live
    carrier's version that every merge failed on was held on no device once the carrier was revoked). The quarantine is
    not a band: what leaves it was refused for its bytes or kept aside, never carried.
18. *Not built in phase 1:* the counter reservation in the Keychain; the write admission of decision 3 (P4 is
    untested); staging while locked; persistence and signing of the band state, quarantine, stash and recorded
    deletions; the quarantine's screen; scan status and vault metadata (only items are carried); re-banding at a
    rotation; a store that lists none of a device's own bands throws `resetSuspected` and uploads nothing (open
    question 4).

**Accepted, with reasons.**

- *Retired IDs' bands accumulate* (owner decision): N files per retired ID, never read, about a device's state each.
  A sync's cost does not grow with them (exit criterion 6); the store's storage does.
- *An insider can keep an owner from rewriting one of its bands* by planting more than `maximumCopiesPerBand` copies
  of it within the size limit (A1, or a member on a file provider): reported, nothing lost, but the owner's later edits
  in that band reach nobody until the copies go. Phase 2 pages through every copy of an own band.
- *A record refused for its bytes is not carried into the owner's rewrite of its band* (P3's residual): carrying such
  bytes under this device's signature is what departure 7 forbids. It stays in the local quarantine for the person.
- *At an upgrade, an entry refused for its bytes leaves this device's bands* (review Info F): the kind is carried now,
  so it is no longer written on unread, and the store does not hold it. Its carrier's bands keep it on the transport,
  since nothing deletes them, and it stays in this device's quarantine.
- *A device's whole first pull is its U5 baseline* (review note I3), for records and for passed-over entries: one
  signer's version near the ceiling is accepted by each new device and written into its bands, while devices that held
  the vault before keep it out of reach. Acceptable while only the account's own devices sign; phase 2 decides.
- *A passed-over entry out of reach is retried at every sync while its carrier is trusted, and never after.* Its
  carrier's band is fetched each time. A genuine version beyond the jump of a carrier revoked before it came into
  reach is not carried on by this device; it stays in the carrier's bands, which nobody reads.
- *What a full stash could not keep is read again only while its carrier is trusted* (`stashFull`, review finding
  R6-4): the band is fetched again until the stash keeps it, once its token, the refusal epoch or its carrier's room
  moves (review finding R7-3). Before that fix it was fetched at every sync: with a share of 8 and 64 status records on
  one device, a quiet sync fetched 24 of its 32 bands each time; at default sizes, a household past 4,096 scan-status
  records (or 16 MiB of them) beside one device that does not carry the kind yet costs that device most of the others'
  state at every sync. Now the band waits, reported (`stashFullWaiting`), and a share whose room grows in a sync is
  read at the next. What is still not kept when the carrier is
  revoked is on no band a reader fetches, unless a device that carries the kind joined it: it stays in the revoked
  carrier's bands on the transport, unread. At default sizes that takes more than 4,096 entries (or 16 MiB) from one
  carrier, twice that once a device is revoked.
- *A version carried beside the store's stays carried until its join succeeds here* (review findings R5-1, R6-3): a row
  of another device's that the person sees as superseding it, or this device's own later edit, does not end the carry,
  so the band holds both until the merge succeeds; a version whose join never succeeds (a revoked writer's version
  that no merge accepts) is carried for good, inside the fit. Every reader joins the two, so this costs bytes in one
  band, not a value.
- *A hand-on, or a version carried beside, that does not fit waits in the stash* (`handOnDeferred`, review findings
  R5-6, R6-1, R6-2): while an own band's store records leave too little room, part of what it keeps beyond them is on
  no band a reader fetches. This device keeps it in its stash, and writes it at the first publish whose fit could
  differ, after an upgrade too, but only while its sync state lasts: a loss of the sync state (A8) loses it from this
  device, and, for a revoked carrier's entries, from every device that did not write them (the invariant). A revoked
  signer can arrange that for as many bands as its share of a reader's stash holds bands' worth of entries
  (`maximumStashedBytesPerDevice`, 16 MiB by default, once more for each device revoked there). Phase 2 decides whether
  a band splits.
- *The writer a band entry names is a claim* (review Info G): the payload encodes each row's device, and the envelope's
  context (`EnvelopeContext`) names no device, so a device trusted while it signed can name any writer. A1 cannot,
  since the band is signed. Nothing believes it any more: only a join ends a carry, and only the same bytes take a
  version out of the quarantine (departure 17, review finding R7-2). Phase 2 binds the writer into the entry's
  authenticated context.
- *Stale quarantine entries stay until the person discards them* (review finding R7-2's cost, and R8-1): a version
  that a later one of its writer supersedes is no longer released by it, so it waits for its own bytes or the
  quarantine's screen. For this device's own band that costs nothing (a parked version is in the stash too, and so is a
  version refused for a reason that may be the reader's, unopened: review findings R18-1 and R19-6). For
  another carrier, its stale entries count against that carrier's share of the quarantine
  (`maximumQuarantinedPerDevice`, 256), and once that is full a later version refused from its bands is not kept here
  (`quarantineFull`, reported with the carrier, `quarantineFullCarriers`); it stays on the carrier's bands, which are
  read again while the carrier is trusted whenever the answer could change (departure 8: at every sync for a refusal
  of the reader's own, at a move of the token or the refusal epoch otherwise, R20-1), and **once the carrier is
  revoked before then it is lost** from every device that did not
  join it: R7-2's outcome, reached through the share. Stale entries need no lasting failure. The common trigger is an
  honest schema-version skew: a device whose items this device cannot read yet (`recordContextMismatch`) has every
  version it writes meanwhile kept aside, one entry each, and after this device upgrades only the current version is
  joined; the superseded ones stay for good (`schemaSkewLeavesSupersededVersions`). A few days' skew can fill a
  carrier's share; the loss then needs one merge of that carrier's later version to fail here, and the carrier's
  revocation before it heals. Phase 2 joins the quarantine's entries of a kind this device carries as
  `joinStashedVersions` joins the stash (a superseded version joins into a row that descends from it and leaves by exit
  1), at each pull or at least when the refusal epoch moves; that merges from the quarantine, a local file, so it waits
  for the quarantine to be persisted and authenticated (departure 18), as the log engine never merges from its own.
- *A1 can keep this device from publishing for good* by planting names under its own prefix until the transport
  refuses to list it (`listingTooLarge`, review Info I): nothing is written without the listing (open question 4), and
  every sync reports `ownBandsUnlisted`. Phase 2's screen must say that this device's changes are not leaving it.
- *A kind known as never a record refuses a band as malformed,* not as of a later version (review note I7); a later
  version that carries one in bands bumps the band format, which is reported as `requiresNewerVersion`.
- *An own band copy at the same counter with different bytes is not told apart*; it forces a rewrite only if it
  changed what this device holds.
- *Two decoders accept rows of kind 128* (`SQLiteRecordStore.storedRecord`, `EncodedState.Stamp.decoded`); no code
  writes one and every reader queries by the kinds it carries. The log engine refuses kind 128 either way.
- *The stash only grows,* bounded per carrier in entries and bytes, the bound multiplied by the devices revoked here
  (the bands written on need the entries of revoked carriers) and not applied to this device's own entries. Of those,
  what it passes over is replaced by each later copy of its band read whole, record by record (a record no later copy
  carries keeps its entries, which may be waiting for room), a band held past the share below included, whichever of
  the record loop's three arms held it (review findings R14-1 and R15-1, `heldBandReplacesItsPassedOverEntries`, run
  once per arm; since PR #25 the third arm is reached by no port, since a record store's error of any
  type but a `StorageFailure` is a stop there (review K7-1) and so, since the merge of round 20, is the band check's
  answer outside the keyring's contract (`checkedBand`), so the test runs the other two arms), but never a version
  it kept as one of a kind it carries that it could not join, after a downgrade
  (review finding K6-1): such a version stays in a build that cannot join it until an upgrade in which it opens joins
  it, or the person discards it, and a second installation's later copies that lack it do not take it out. What is
  marked so includes what an upgrade finds in its own slots at its first load (review finding R16-4), and no share
  bounds that: those that open join at the first pull (a stale version superseded by a later copy included: its join
  is a merge into the newer row); those that do not (a second installation's, a key this installation lacks, a revoked
  device's version this device handed on and read back) count in the share of unopened versions below while a build
  that carries the kind runs, but are not limited by it (past it, the next unopened own version holds its band: a held
  band, never a lost version), and across a downgrade they are kept and handed on, where before K6-1 the next whole
  read trimmed them. Each upgrade adds at most what the own slots held at its load, which in a build that does not
  carry the kind is what the latest whole copy that carried the record held of it, with any copies of that counter,
  plus what reads that left a copy unread added since, plus the marks. The marked set grows only by distinct entries,
  so a cycle in which the own band carried no new version of those records adds nothing: across upgrade-and-downgrade
  cycles it is bounded by the distinct versions that copies of the own band carried, for those records, while a build
  that does not carry the kind ran, and by nothing else (review finding R17-1). Nothing outside this device's
  signature starts it (A1 cannot sign its band, M's versions come in only through its own hand-on, and A8 can plant
  entries outright). No bound is taken, and that is a choice, not a necessity (review finding R17-1: round 17 said any
  bound would lose a version, which is wrong). A bound past which the entries an upgrade finds stay unmarked loses
  nothing if every write of the band that carries their record's row is held instead (K4-1's hold: the band is not
  written, so the earlier build's copy stays as it was, and a downgrade's whole read of a copy that lacks the record
  leaves the slot alone, R15-3, while a copy that carries the record carries the entry, since slots are written
  whole). Retention is chosen over that bounded hold (review finding R18-5 corrects round 17's comparison). Both keep
  every version, and neither avoids a held band: retained entries that never open count in the share of unopened
  versions while a build that carries the kind runs, so once they fill it the next unopened own version holds its band
  (R13-2), while the bounded hold holds a band as soon as its bound is passed. What makes a hold costly is that the
  entries that last are exactly those that never open here (a second installation's, a key this installation never
  gets, a revoked device's version handed on and read back: none of them ordinary), so they accumulate across cycles,
  and a band held for them keeps every later edit this device makes in it on this device. Retention postpones that hold
  until they fill the share, spends storage and that share on them meanwhile, and needs no persisted per-band hold,
  which the bounded hold would. Its
  exits are the invariant's: a join, an erasure that saw it, the person (phase 2's screen). A restore under a new
  device ID keeps the marks on its earlier ID's slots (`BandSyncState.formerDevices`, review finding R18-2), and the
  stash join takes an entry out of them only as out of an own slot (review finding R19-1), but phase 1 hands those slots
  on only once the person retires the old ID; until then they are kept here. A state saved before it recorded its owner
  (`device`) is taken as the loading device's and records no former ID (review finding R19-8), so a restore of such a
  backup keeps no marks of the old ID's slots: accepted, since no released state lacks `device`. The marks are settled
  again before each band's counter reservation (R17-2): in a
  release build that repair is silent (no report field: it is unreachable by construction, the load having settled,
  and a counter of it could not be tested in CI, whose debug builds trap first; the evidence that it repairs is round
  18's manual release-configuration run), and it costs one pass over the stash per band attempt, so `bandCount` passes
  at enrolment, linear in a stash whose own slots have no bound (review finding R18-6). What it opened and could not
  join is carried beside in
  its bands as far as their size allows and kept here until a join succeeds, and nothing else bounds it: the band bounds
  what is written, not what is stashed (review finding R14-2), so a second installation whose versions open here and
  whose merges keep failing adds one per edit. Counting those in the share below too, so that past it a failed merge
  holds the band as an unopened version does, is a phase-2 option. The versions it has not opened are held out of its
  bands and have a share of their own, `(1 + R)^2` times the bound in entries and in bytes, counting only those (review
  finding R13-2; R14-4, `unopenedShareCountsBytes`, `unopenedShareCountsOnlyUnopenedVersionsOfCarriedKinds`). R only
  grows (a revoked ID never returns), so that share does too, and its byte half, `(1 + R)^2` times 16 MiB (64 MiB after
  one revocation, 256 MiB after three, 1 GiB after seven), bounds nothing a phone holds after a few revocations; the
  shares as a whole are O((T + R)(1 + R)S) for T trusted carriers and a bound S (review finding R14-3), beside this
  device's marked own entries above, which no share bounds (review finding R15-3). The sizing is
  sufficient, not tight: an exact one, `(1 + R)` times the bound plus what the revoked carriers' slots hold now
  (`BandStash.shares`, O(R) a count), is a phase-2 option, once it is checked against every way a revoked slot can
  shrink. A band held past that share is fetched and joined twice at every `sync()`: at the pull, since a held band is
  not remembered, and at the publish's join, since it stays dirty (since PR #25, at every `sync()`
  whose pull neither locks nor stops: after one that does, it publishes nothing). So each sync costs two downloads of
  the band, two joins of it and two passes over the whole stash (`unopenedRoom` counts every slot the first time a band
  needs room, and a held band needs it at each fetch), and names the band twice in `deferred`, which lists occasions,
  not bands (review finding R15-2; a pull alone costs one of each). It is not the common path, but it lasts as long as
  the hold. An incremental count beside `BandStash.shares` removes the passes, and skipping the publish's join of a band
  the same sync's pull held under the same token removes the second fetch (both phase 2; review findings R14-5 and
  R15-2). A chain of hand-ons through several older devices, each revoked in turn, is bounded by each one's band size
  alone.
- *The hand-on maps a retired device's band index to the same index here,* which holds only under one key: re-banding at
  a rotation (phase 2) must hand on by record.
- *A version no reader can open is held for as long as that lasts* (review findings R10-1's and R12-1's cost). An entry
  of a kind this device carries whose admission keeps failing for a reason of its own (in production, a key this
  installation never receives) stays in the stash, not marked opened, named at every pull and at every write of its
  band, and
  is never written: there is no rule that ends it but its opening, its refusal for its bytes, the person's discard
  (phase 2's screen), or a loss of the stash (A8). That includes a version an own band's copy held (written by another
  installation of this device, or handed on before an upgrade): since R12-1 it is kept here under this device and its
  band is written without it, so it costs itself alone and never the band's other records. What that gives up (review
  finding R13-5): while it does not open here, the version is on no band of this device's that a reader fetches, even
  one that could open it, and survives only in this device's stash, so losing the device, or A8 on its sync state, loses
  it there and from this device's bands; where the version was written by a second installation that still holds it,
  or handed on from a revoked carrier's bands, or waits for a key that arrives later and is then written again, it
  exists elsewhere, and the loss is real only where this stash was the last place a reader could get it. An erasure
  the version carries waits with it (the record is stashed whole), so until it opens the band shows the store's older
  row undeleted to a reader that never fetched the old copy, which errs towards keeping (F7.6). It is bounded by its
  carrier's share of the stash, and an own band's by a share of its own, `(1 + R)^2` times the per-carrier bound
  (review finding R13-2): past it the band is held as before R12-1, the version stays in the copy, and the report names
  it (`ownStashFull`), so a second installation under this device's ID (a clone, or a restore still running beside the
  original) that keeps writing versions this one cannot open fills the share and then holds that band, which neither
  installation writes again in a round without the second's edits in that band (each edit of the second's there writes
  it again, and this installation reads it whole and holds it again, review finding R14-5). Two such installations
  rewrite every other band they share at every sync of either, unopenable versions or not (each finds a copy above the
  counter it last wrote): measured in round 13 and accepted, since two installations under one ID arise only from a key
  copied off its hardware or a restore over a device still running (§2 of the design). Phase 2's screen words
  `unopenedHeld` as "kept on this device, not in its bands, until it opens", and `ownStashFull` as "not written: waiting
  until it opens or you discard others", each with the discard action. If its carrier is revoked here and no
  device that read the carrier's bands could open it, it is on no band a reader fetches, as R8-1's loss is: carrying
  it on under this device's signature unopened is what decision 7 forbids. A member who is later revoked can so put
  one version per band beyond every reader that cannot open it (M, with write access while trusted); before R12-1 that
  also kept this device's own later edits in those bands from leaving it.
- *A record naming a key ID no reader holds costs a fetch at every sync while it stands* (review finding R10-2, and the
  same for a band sealed under such a key, P18-1b): the key may yet arrive, so the refusal is the reader's own and not
  remembered, and the band is fetched again each time (one write by a trusted writer, unbounded downloads, the same on
  every reader). A key ID the reader holds for another vault is the bytes' (above). Phase 2 may hold such a band by its
  token and the refusal epoch with the keyring's key set in the epoch, so that it is read again only when a key
  arrives. The band-level split (a band sealed under another vault's key is the bytes', `authenticationFailed`, and
  remembered) is made in the production `BandKeyring`'s `bandOpen`, not in `syncOpen`, which the log engine shares
  (review K5-1, `bandUnderAnotherVaultsKey`); `bandDigest` gives the same answer, which the engine takes as a stop
  (`checkedBand`, `placedBand`) and never remembers.
- *A squatted key ID keeps genuine versions aside on the squatted device* (review finding R11-3). Whoever introduces a
  key chooses its public ID, and a removal names the next one before any grant exists, so M (or a member) can make a
  device hold key K′ for another vault before the genuine vault's key K′ arrives; S38 then refuses that key there, and
  every genuine version sealed under it is refused for its bytes on that device: kept aside within its carrier's
  quarantine share, its band remembered refused under its token. Nothing is lost globally (every device holding the
  genuine key opens them), and the squatted device cannot open them under any rule. Phase 2's quarantine screen words
  such an entry as "this device holds this key for another vault", and may exempt it from the per-carrier cap. Since
  `recordDoesNotOpen` cannot tell such a version from junk, an own slot's entry refused for it stays (review finding
  R18-1): held from this device's bands, admitted again and named at every pull, counted in the share of unopened
  versions, and handed on unread by a build that passes the kind over. Junk of that shape (R13-2's second installation,
  M's version this device handed on and read back, A8) costs the same: storage, a name per pull and a place in that
  share, whose `(1 + R)^2` sizing already counts a revoked carrier's hand-on. Telling a later schema from junk by
  parsing the envelope's context (same place, later `schemaVersion`) is a phase-2 option, which would still leave
  `recordDoesNotOpen` undecided.
  The same holds for a band sealed under K′ since PR #25, refused for its bytes there by K5-1's split at `openBand`,
  before any of its records is checked, so no entry of it is read, and none of an own band leaves its slot for that
  refusal; at the band check the digest's same answer is a stop (`checkedBand`), which takes nothing out of a slot
  either (review K9-1 and its residual).
- *What the engine remembers of its own copies lasts as long as the engine* (review finding R10-5): `JoinedOwnCopy` is
  in memory, so a new engine fetches and joins each own band too large for its store's records once before deciding it
  from the store again (one download per such band per launch). Phase 2's rule: one engine per vault per process, kept
  for the process's life. Persisting it (a keyed hash under a stored key, saved after the store commit it describes) is
  possible and waits for the persisted state.
- *A codec too old for a payload refuses it for its bytes* (review finding R10-6): `ItemCodecError` is the row's, so the
  band is remembered refused, and that refusal outlives an upgrade that teaches the codec the payload unless the
  refusal epoch moves. R10-6's rule (any payload change an older codec cannot decode moves `ItemCodec.schemaVersion`)
  was a convention nothing enforced; since the merge gate (M1) the epoch holds the merger's admission derived from the
  codec itself (`ItemCodec.admission`: schema version, payload and envelope limits, field kinds, decoding revision), so
  a limit raised, a field kind or a conflicting value's case added (merge-gate round 2) moves it with no schema change.
  What is left is a decoding rule loosened inside a decoder, custom or synthesised, with no value, vocabulary or
  required key changing: it moves the epoch only if its author raises `ItemCodec.decodingRevision` (the codec's doc
  says so, and the required keys, every case's included, are pinned to it by a test).

**Open question 1, as built.** The prototype keeps `10-sync-correctness.md` §5's semantics. What holds, and is tested
(`LongRunningBandSyncSimulationTests`): without permanent deletion, P1 exactly (every reader that folds the store's
current bands with any subset of earlier versions, in any order, holds the settled devices' items); with permanent
deletion, (a) every reader and device holds the same erasures, (b) nothing saved of an item nobody erased is missing
anywhere, and (c) once every reader has published its bands and everyone has synced until nothing is written, all hold
the same items. Each run also revokes a device part way through (two in a long run): what a trusted device held of its
work at the revocation survives everywhere, and no device or reader fetches a revoked device's band after the
revocation (counted per name). Every other device is of the later version and records scan status; the rest pass it
over into their stash, and one upgrades part way through: every observation a trusted device held at a revocation, in
its store or its stash, is held by every device and every fresh reader of either version. That check counts a stash's
entries whichever carrier they are under, so on its own it does not show a hand-on, nor that the stash, the fit or a
carry was ever used (the sixth review's Info K, whose mutant without the hand-on of a revoked carrier passed it). Since
the sixth review the run reaches those paths and asserts that it did: merges of a changing quarter of the records fail
until the devices settle, so versions are carried beside the store's rows (asserted in every run); a device M plants,
before anything else, a small band of entries of a kind nobody carries and is revoked at the first revocation, and every
entry of it a trusted device kept must reach every fresh reader, which only the devices' hand-on can bring; in run 2 M
also fills another band to just under a band limit every client uses, beside an item in that band, so hand-ons are
fitted and deferred (asserted), and every device keeps every entry it deferred; in run 3 one device of the earlier
version has a stash share smaller than M's band, so its stash overflows (asserted), and that device alone is left out
of the observation checks. What only the revoked device held is printed, not asserted. A long run (2026-12-07, after
the sixth review's fixes, `WATCHWORD_LONG_TESTS=1`, seeds 3125608449 to 3125608451 and 3125608549 to 3125608551: five
devices, 1,500 steps, eight readers, two devices and M revoked in each, 38 to 49 records with scan status) passed in
about 41 minutes (beside another build). Per run, 0 to 54 values and 0 or 1 scan status observations were held only by a
revoked device; 336 to 508 versions were reported carried beside; run 2's two seeds reported 1,535 and 1,882 hand-on
entries deferred (counted at each write, so one entry can count many times) and kept 101 planted entries to the end; run
3's two seeds reported 2,000 and 2,044 entries not stashed (counted at each fetch); every run kept all of M's entries at
its revocation, and the 8 of its small band reached every reader; the upgrade took place in
five of the six runs (in the sixth no device of the earlier version was left at the upgrade step); and with deletion no
reader differed from the devices before republishing.

**Exit criteria, phase 1.**

1. *Met:* `LongRunningItemMergeLawTests` and `LongRunningItemMergeExhaustiveTests` pass unchanged.
2. *Partly met:* P1 (as stated above), P2, P5 (over the fakes), P6 (per copy for a band's own checks, per record for a
   record's own) and P7 (a revocation loses nothing a trusted device held, by the hand-on; nothing is deleted) hold,
   randomly and in targeted tests. P3 holds as tested, with the residuals above. The delivery model is not yet
   exhaustive at small bounds, and P4 needs shared vaults (phase 2).
3. *Not met:* the vault simulation needs `VaultSession` (phase 2).
4. *Partly met:* sizes as in the table. Not measured: scan status (not carried yet), and the log engine on the same
   histories rather than the same vault.
5. *Not met:* needs a Mac.
6. *Met:* with 0, 10 and 50 retired IDs, a sync after one edit lists three times (the two live devices, and its own
   bands for the publish), 96 names, and fetches and verifies one band; a quiet sync fetches nothing; a new device
   lists and fetches the live devices' bands only (`flatCost`). What still costs a fetch per sync is a band refused for
   a reason of the reader's own while its author is trusted (one whose entries the stash had no room for, only once
   its carrier's room grows, R7-3); a change of registry, keys, band limit or the merger's admission (a codec upgrade,
   R20-1) fetches every band refused for its bytes once more. An entry in a live carrier's slot that does not open here
   costs an admission at every pull, no fetch (R20-1). A band over the reader's limit (`overLengthLimit`, R8-4) and an
   own band too large to write (R8-2) cost no fetch at a quiet sync; the latter costs one after each change to its
   records the engine did not make itself (R9-1), and after the engine starts. A band holding a record that names a key
   ID no reader holds costs a fetch at every sync while it stands (R10-2, accepted above). Storage grows by N files per
   retired ID.
7. *Not yet answerable:* (3) and (5) are open, and the transfer per edit is about twice decision 1's figure.

**Phase 2 needs:** a production `BandKeyring` (built in PR #25 as `VaultBandKeyring`; `RecordCipher`,
`DualSignature` under a band signature domain, the band digest with Python `hmac` known-answer vectors); the engine
switch in `VaultSession` and the adapted `LongRunningVaultSimulationTests`; scan status and vault metadata in the bands
(`KindRoutingMerger` conforming to `BandRecordMerger`, its `admissionEpoch` each routed kind's merger's, tagged with the
kind and length-prefixed, and each routed merger's derived from its codec as the item codec's is, `ItemCodec.admission`:
review finding R20-1 and the merge gate's M1); the adapter's registry reads throwing a wait as it is (`locked`,
`trustedKeyUnavailable`), never as another failure (R20-2; `VaultBandKeyring` throws `locked` while the device is
locked); sharing configured (`configureSharing`) before any band pass on every device of the account, since until it is
the keyring defers every vault but the Personal one (review K2-2, §7.11); the log kept for every vault the band keyring
refuses, since a `.ledger` row A8 plants closes a private vault to bands (review K3-5); a pull precheck that tells
"locked" from "not served" for staging while locked (review K3-7); the writer of a band entry in its authenticated
context (Info G); persistent, signed band state, quarantine, stash and recorded deletions, and the Keychain counter
reservation, whose signed bytes include the stash's opened marks (`StashedEntries.opened`) and `unplacedOwnWrites`
(review finding R11-6): a row that does not verify reads as no state, so as no marks (every entry admitted again before
it is written: failing closed, as losing the marks does now), never as all marked; the stash's `unjoined` marks are in
those bytes from the first released format, a build without them being a build that, after a downgrade, replaces the
versions they keep (review findings K6-1 and R16-2); a build never starts the stash over on a row of a later format it
cannot read, but refuses to sync and keeps the row, as a band of a later format is reported (`requiresNewerVersion`),
while a row that does not verify still reads as no state (A8, R13-5's residual), and a decoder that drops fields it does
not know counts as one that cannot read the row; the entry grammar (`readEntry`'s flags and length bounds) is part of
that format, so a stash entry a build cannot read makes the row one of a later format, refused whole, never an entry to
drop (review finding R18-7); the loader keeps a mark only on an entry its own slot holds, and none on another carrier's
slot but a former device ID's, which it records only where the verified device-migration record
(`AccountRecord.migration`, `SignatureDomain.deviceMigration`) or the restored chain (`SharingStateKey.restoredChain`,
the `WWRC` rows) names it, never from a state row's `device` field alone, since a sibling device's genuine row verifies
under the session's signature too (Z206, Z211, Z216; review finding R19-3), and the marks are settled again before every
write, in a release build too (`settleMarks`, done here: review findings R16-2, R17-4, R17-2 and R18-2), with a
diagnostic counter of what that last settling repaired, once a state written by another build can make it act (R18-6);
the restore flow (decision 2) re-keys the earlier ID's own slots, marks included, to the new ID at enrolment, so that
its bands carry them before the person retires the old ID (R18-2), and only the slots of an ID that chain names
(re-keying a sibling's slots as own would sign and hand on its entries, R19-3); `VaultSession`'s saves and merges refuse
a version above the band format's ceiling (`maximumVersion`, never raised without a format bump), which `nextRevision`
and the metadata merger do not today (they stop at `UInt64.max`; note I3's baseline near the ceiling reaches it), and
the band publish checks it of the store rows it writes (review finding R19-4); every band admission opens without
raising the session's write clock, metadata and scan status included (`openMetadata` and `openScanStatus` raise it as
`openItem` does; `ItemSealer.admitItem` is the item's, merge gate r3), and the wiring either keeps a band merge's and
erasure resolution's raise as the log engine's (after U5's reach check, at most one jump above what this device stores
for a join that then fails or is not committed) or raises the clock only for what the band engine commits; and losing
`unplacedOwnWrites` costs no version, since the publish's scan finds every row this device wrote and has not published
(`isUnpublishedOwnWrite`) and the set places only keys whose row is now another device's later version containing the
own write (on that writer's band) or erased by an erasure that had seen it (on its author's band), so at most that
band's rewrite; metadata and scan status in bands go through `VaultSyncAdapter.rowDoesNotOpen`, which reads
`openMetadata`'s and `openScanStatus`'s shape failures as the row's (`recordMismatch`, done here: review finding R11-4);
the quarantine's screen, whose discard reaches the stash's entries in every slot (own, retired and former, and every
other carrier's, live or neither live nor retired: review findings R19-2, R20-1 and R20-5) as well as the quarantine's,
since an entry refused for a reason that may be the reader's stays there for good otherwise, and, once the quarantine is
authenticated, its entries of a carried kind joined as the stash's are (review finding R8-1); staging while locked; the
write admission of decision 3 and P4; re-banding under a rotated key, handing on by record; paging through an own band's
copies; a U5 baseline one signer cannot set; what a device does when a band's join passes the size limit; an exhaustive
delivery model; decisions on departures 2 and 3 and the accepted items above; drafts of the band transport over CloudKit
and iCloud Drive (listing per device), and a Mac run for exit criterion 5; and a device key missing at `signBand`
reported, or gated before the publish as the log's `ownDeviceKeyWait` is (Z264, Z265), never thrown at every sync: the
keyring maps `DeviceKeyError.keyMissing` to `untrustedAuthor`, which a publish throws after its pull was saved, and
neither `other` (the keyring failed) nor `trustedKeyUnavailable` (the vault's service is unknown) would name it to the
person, so the answer is the session wiring's (review K5-7); and, as defence in depth, the engine switch runs no band
engine for a vault the account's directory does not list (the keyring already stops such a pass, below). Done here, and
no longer open: the keyring's three registry answers (`trustedAuthors`, `verificationEpoch`, `retiredAuthors`) throw
where the registry or the store cannot be read, never an empty answer (review K10-1: `bandRegistry`,
`bandRegistryWait`, `bandStoreRead`, and `locked` where the Keychain withholds the anchor while the device is locked,
R20-2); and a vault the directory does not list is `trustedKeyUnavailable` at `currentKeyID` and `verifyBand`, never
`untrustedAuthor`, which the engine took for the bytes' and, for this device's own band, refused the copy and wrote over
it (review K8-2's open item; merge gate r1 on PR #25, finding 2): the directory is not in the verification epoch, so the
pass stops before listing (a publish at its own question), or defers the band part-way, and nothing is remembered.
Merge gate r2 on PR #25 closed the two cases left of that rule: no account row at `verifyBand` is
`trustedKeyUnavailable` too, never `untrustedAuthor` (finding 4), and a lock during `currentKeyID`'s directory read is
`locked` (finding 5). Merge gate r3 made the lock win whatever the interrupted await answered (finding 1): a store
error at the directory read, the shared-vault check's `notPermitted` and the device key's signature or `keyMissing` at
`signBand` are `locked` after a lock; only a `StorageFailure` stays itself, fatal.

## Deferred: retired-ID clean-up
Decision 1 first let an administrator remove a retired ID's bands: hand on what the cleaner joined from them, rewrite
its own bands and confirm them listed, write a **retirement record** in the ID's place (a signed tombstone of a critical
kind, 129, naming the vault, the retired ID and its account, the registry entry that revoked it and the counters the
cleaner accepted), and only then delete the bands. Phase 1 built it. Four reviews found about 17 of their about 50
problems in it, 6 of the 12 rated Medium or worse, and each fix added a check with a stall or a hole of its own; so it
was taken out (the owner accepting the files piling up while a sync's cost stays flat, which per-device listing makes
it). Nothing deletes a band now, and kind 129 is unassigned.

If it comes back, as an administrator-triggered, signed tombstone of a revoked ID that a reader acts on only once its
own registry shows the revocation, the reviews say it must guarantee, before anything is deleted:

1. *A byte-exact confirmation.* The bands the cleaner wrote, listed at the tokens it wrote, hold byte for byte every row
   and erasure it holds. A later version or an erasure does not count as holding a row (review finding NEW-1), and a
   row held back while its band carries another version in its place (N2's carry) is not held. A publish that locked,
   met a save or stopped early confirms nothing (review finding 1, note I2).
2. *Everything it passes over.* Every entry of a kind the cleaner does not carry that the retired ID's bands held, all
   of them side by side (departure 9), is in what it wrote byte for byte; and its stash dropped none of that ID's
   (review finding N5).
3. *Nothing of the ID held only aside.* No quarantine entry the ID carried, and no band of the ID refused for a reason
   of the cleaner's own, deferred or never read (review findings N1, NEW-4; note C: a quarantined entry then keeps the
   clean-up waiting until the person discards it).
4. *Content written after the revocation.* A band of the ID whose token moved after the revocation is read once more,
   checked whole and joined in a dry run that must change nothing; content written after the revocation, or junk,
   keeps the clean-up waiting (whether to delete content forward-only acceptance refuses anyway is the owner's call).
   The deletion takes no token, so a write between the check and the deletion is deleted unread (note A), and a token
   of date and size can repeat (Info H); neither loses what decision 3 would accept, but the check is narrower than it
   reads.
5. *No displacement, then or later.* Same-version entries with different bytes, a crafted higher version, an erasure
   against a row (review finding NEW-6), and a lower version against another carrier's higher one (NEW-7) must all stay
   written after the clean-up and every later hand-on; departure 9's side-by-side entries give this today, and a
   clean-up must not narrow it to "the latest".
6. *Withholding.* A floor of the retired ID above what the cleaner accepted (a frozen band, Info J) stops the clean-up;
   and an unreadable or junk tombstone never stops a sync (review finding 4).
7. *Who and which.* The owner or an administrator on the head the cleaner holds, in a shared vault; any registered
   device in a private one; only for an ID its account's signed registry shows revoked, never a merely silent one.

## Open questions
1. **Permanent deletion and P1.** Keep `10` §5's semantics (order may decide how much covered content rides along with a
   kept edit, until every kept version is republished), or erase value by value, which makes the fold a join exactly but
   splits items, which `10` §5 rejects.
2. **Scan status and band size**, by measurement: whether scan status shares the item bands (as decided) or gets a band
   set of its own, given the weekly cost above; whether 32 holds; the limit on a band's size (SEC9: up to 64 MiB an
   envelope, 1 MiB an item, so about 64 items at the payload limit fill a band, where today a snapshot holds the whole
   vault) and what a device does when a band's join would pass it (the prototype keeps the store's records whole and
   defers what a hand-on cannot fit, departure 13; a band whose store records alone pass the limit stays dirty and
   unwritten while the others are written, reported, at no download per sync, and readers report it missing; a revoked
   signer can fill one band's hand-on to the limit, so whether a band splits is open); and record tombstones,
   which stay in their bands for good, as they do in snapshots now. The 64 MiB of records in one band that the
   default limit takes is not only a size an honest household reaches (the eighth review's note): **one trusted
   device can arrange it for any band it chooses**. Decision 3's adversary M (A4 in phase 2) fills band k with items
   to just under the limit (`lateDeviceEnrolsBesideATooLargeBand` does exactly that); every other device then holds
   M's items in its store, so its own band k is too large once it edits there, and its edits in that band reach
   nobody (reported, `ownBandsTooLarge`). It also blocks every device's hand-on of band k, P7 for M's items. This
   outlasts M's revocation, because M's items stay in every store as ordinary merged rows: only deleting those items
   or splitting the band (phase 2) ends it.
3. **A new device's first sync**: whether to fetch less than every band of every device (a device's newest set first is
   the minimum), which needs more than names.
4. **Self-healing against resets.** A device rewrites an own band A1 deleted; a store that lists none of its bands is a
   reset, and the person is asked first (§7.10). Where the line falls between the two.
5. **A frozen or missing band** (Consequences, "Withholding"): how it is reported, and whether a device whose bands look
   withheld should stop anything or only say so.
6. **Retired-ID clean-up** (deferred, "Deferred: retired-ID clean-up"): whether it comes back and, if so, when it is
   offered (after the person retires a restore's old ID, after a revocation, once retired bands pass some count, or
   only on request), and whether it extends to the devices of an account removed from a shared vault, which the
   registry does not show revoked. Whether a restore should prompt the person to retire its old ID stands either way.
7. **The membership format** (§8.9): the `WriteCut` field left empty in this format or removed by a later one; and the
   read-only role's value (3), read as a member, or also refused by the verifier in a new record (a change to the
   unreleased format 2, where nothing is released to keep compatible with).
