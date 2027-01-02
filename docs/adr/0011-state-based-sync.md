# ADR 0011: Sync by exchanging each device's current state, not a log of changes

Status: accepted, 2027-01-01 (owner decision; proposed 2026-12-02, its four choices settled 2026-12-07). **The app does
not use it yet**: a prototype engine and its key handling are built and tested on Linux. Until the switch,
`VaultSession` runs the log engine, which gets no new work; builds people install configure no sync.
The full design and the prototype's state: [detailed guide](0011-state-based-sync-guide.md).

## Bottom line

**Replace the numbered log of changes that each device writes today with 32 files per device for each vault, each
holding that device's current copy of part of the vault. A reader merges whatever it finds, in any order. The merge
already works this way; the log around it is where most of the bugs have been.**

## Problems and solutions

| Problem today | Solution |
| --- | --- |
| The log needs numbering, gap handling, snapshots and clean-up, and an attacker can stall it at one position. | No log. Each device overwrites only its own files (*bands*), and a missing or damaged file holds up nothing else. |
| Restoring a backup onto new hardware needs about 930 lines of special handling for the old device's unfinished work. | The restored device gets a new identity, reads every band, and publishes everything it has as its own. |
| A removed member's late changes are judged after the fact and taken out again on every device. | A device stops accepting a member's files once it learns of the removal. What it had already merged stays. |
| Read-only members and administrator-only vault names are client rules that cost a lot of code. | Every member may edit and rename. Administrators manage membership only. |

About 255 of the roughly 620 rows in the review log come from the first three.

## Details

- **Who writes what.** Each band is signed, encrypted, and written only by its own device, so two devices never compete
  for one file. A record's ID and its vault's decide which band it is in, the same on every device and for ever. So a
  device that stops half-way through writing its bands again, after a key change say, leaves every record readable.
- **Absence is not deletion.** Deletions are recorded explicitly. A band is replaced only by the same device's later
  band, which contains it, except for versions this device cannot open or has no room for. It keeps those aside on this
  device alone, so losing the device can lose them.
- **Restores and revoked devices** leave their old files on the store. No sync reads them, so they cost storage and no
  time. Cleaning them up was built, found fragile, and deferred.
- **What stays:** the merge, encryption, the membership chain, the device registry, sharing codes, and the rule that
  nothing is uploaded again after a reset without asking.

## Costs and risks

- **More data per edit:** about 150 KB uploaded for a vault of 1,000 items, about twice today's average, and about as
  much again downloaded first. Weekly breach checks would rewrite nearly the whole vault's files, so they have
  files of their own.
- **A removed member's late change can survive** if a device that has not heard of the removal merges it. The owner
  accepted this: it is attributed in the history and can be undone.
- **The file a record is in follows from its ID alone.** Record IDs are only inside sealed files. A former member knows
  the IDs of their time; if they still see the store, they can tell which of a device's 32 files holds a given item, and
  when that file changed. In a small vault that is often the item itself: with 50 items, one in five is alone in its
  file. The provider sees the same changes without knowing which item they are. File names do not change with the key,
  so a file can be followed across every key change. Sizes are rounded up to 16 KiB, so the size of an item, or of an
  edit, shows only in those steps. None of this says what an item holds.
- **iCloud Drive is untested.** Whether it handles files rewritten several times a day can be measured only on a Mac.
- **Two more rare losses are accepted in the prototype.** A device keeps aside changes it cannot merge yet, up to a
  limit. Past the limit, a change can be lost to that device in two cases: its writer is revoked before the device can
  merge it, or it was written under the device's own identity from before a restore, and that identity is retired
  first. The guide has the fixes planned for phase 2.
- **One trusted device can fill a band to its size limit** and block other devices' edits in that band.

## What is left

1. **Members: done.** Every member may edit and rename; the read-only role is gone.
2. **The engine:** connect the prototype to the app, store its state, and accept a member's files only while they are a
   member. Its rules are in `docs/02-architecture.md` §7.11.
3. **Delete** the log engine, write cuts, the judging of merged work, and the special handling of restores, with the
   tests and documents that describe only them.
4. **Meet the exit criteria still open** (guide) before syncing ships, among them measuring on iCloud Drive and
   CloudKit, on a Mac with a real iCloud account. If iCloud Drive does not cope, the owner decides what ships. CloudKit
   alone is one option, and would change PRD G5 and F7.2.

**Nothing is migrated.** No build outside the tests has ever synced, so no vault has a log to read.

**One hidden edit is accepted until the engine is connected.** If two devices are restored from backups one after the
other, an edit can be left in a third device's store and in nobody's files, until the third next writes that file
(`docs/10-sync-correctness.md` §8). When the session drives the engine, a device will also upload, within a week of
syncing, everything it holds that is in no file of its own and that it did not read from its writer's own file. That
weekly limit is planned, not built.

Seven questions are still open, listed in the guide. The main ones are how permanent deletion fits the merge, and what
happens when a band passes its size limit.

## Alternatives rejected

- **Keep hardening the log:** it works, but review rounds kept finding bugs that earlier fixes had introduced.
- **Let CloudKit decide order and permissions:** probably the simplest design, but it trusts Apple's servers for both,
  drops iCloud Drive and other file-based clouds, and cannot be tested on Linux.
- **Automerge with Keyhive:** still in development, and shipped as a binary, which our dependency rules refuse.
- **MLS:** it manages group keys, not who may write or how changes merge.
- **One file per item:** thousands of small files, and the store would see exactly which item changed.
