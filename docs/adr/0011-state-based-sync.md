# ADR 0011: Sync by exchanging each device's current state, not a log of changes

Status: proposed, 2026-12-02. The owner settled the four choices below on 2026-12-07. **The app still uses the log.** A
prototype engine and its key handling are built and tested on Linux, but nothing in the app uses them. The full design
and the prototype's state: [detailed guide](0011-state-based-sync-guide.md).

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
  for one file. A keyed hash decides which band a record is in, so the store cannot tell which record changed.
- **Absence is not deletion.** Deletions are recorded explicitly. A band is replaced only by the same device's later
  band, which contains it, except for versions this device cannot open or has no room for. It keeps those aside on this
  device alone, so losing the device can lose them.
- **Restores and revoked devices** leave their old files on the store. No sync reads them, so they cost storage and no
  time. Cleaning them up was built, found fragile, and deferred.
- **What stays:** the merge, encryption, the membership chain, the device registry, sharing codes, and the rule that
  nothing is uploaded again after a reset without asking.

## Costs and risks

- **More data per edit:** about 150 KB uploaded for a vault of 1,000 items, about twice today's average, and about as
  much again downloaded first. Weekly breach checks could rewrite nearly the whole vault's files, unless they get files
  of their own.
- **A removed member's late change can survive** if a device that has not heard of the removal merges it. The owner
  accepted this: it is attributed in the history and can be undone.
- **The store learns a little more:** which of a device's 32 files for a vault changed, and when.
- **iCloud Drive is untested.** Whether it handles files rewritten several times a day can be measured only on a Mac.
- **Two more rare losses are accepted in the prototype.** A device keeps aside changes it cannot merge yet, up to a
  limit. Past the limit, a change can be lost to that device in two cases: its writer is revoked before the device can
  merge it, or it was written under the device's own identity from before a restore, and that identity is retired
  first. The guide has the fixes planned for phase 2.
- **One trusted device can fill a band to its size limit** and block other devices' edits in that band.

## What is left

1. **Phase 2:** connect the prototype to the app, store its state, add the other kinds of record, and apply the removal
   rule to shared vaults.
2. **Measure** on iCloud Drive and CloudKit, on a Mac.
3. **Decide** whether to adopt it, against the exit criteria in the guide. Go only if the tests hold, iCloud Drive
   copes, and the costs above are acceptable.
4. **Migrate:** read each old log once, write the bands, and stop. Nothing has been released, so there is no old version
   to support for long.

Seven questions are still open, listed in the guide. The main ones are how permanent deletion fits the merge, and what
happens when a band passes its size limit.

## Alternatives rejected

- **Keep hardening the log:** it works, but review rounds kept finding bugs that earlier fixes had introduced.
- **Let CloudKit decide order and permissions:** probably the simplest design, but it trusts Apple's servers for both,
  drops iCloud Drive and other file-based clouds, and cannot be tested on Linux.
- **Automerge with Keyhive:** still in development, and shipped as a binary, which our dependency rules refuse.
- **MLS:** it manages group keys, not who may write or how changes merge.
- **One file per item:** thousands of small files, and the store would see exactly which item changed.
