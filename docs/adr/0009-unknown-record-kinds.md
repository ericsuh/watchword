# ADR 0009: How an older app handles a kind of record it does not know

Status: accepted, 2026-11-16. Exact rules: [detailed guide](0009-unknown-record-kinds-guide.md).

## Bottom line

**The number that identifies a kind of record says whether an older app may skip it. Kinds 10 to 127 may be skipped: the
app keeps such a record aside, unread, and syncs the rest. Any other unknown kind stops at that point, and the app asks
to be updated.**

## Problems and solutions

| Problem | Solution |
| --- | --- |
| Without a rule, one record of a new kind stops an older app syncing with the device that wrote it. | Mark harmless kinds as skippable, and carry on past them. |
| Some records must never be skipped: missing an item, a deletion or a membership change loses data or weakens security. | Those kinds are *critical*. The app stops there, loses nothing, and says it needs an update. |
| An app that does not know a kind cannot know whether it matters. | The number itself says so. It is already signed and encrypted with the record, so nobody can change it unnoticed. |
| Skipped data must not be lost. | It is kept byte for byte, signed, and processed once the app is updated. |
| An app that cannot read a kind could write a summary of the vault (a *snapshot*) that leaves it out, and the original would then be cleaned up. | While it holds unread records from a trusted device, it writes no ordinary snapshot. |

## Details

- **Choosing a number is a security decision.** A new kind may take 10 to 127 only if skipping it can neither lose data
  nor change what is secure. A kind's number never changes after release. Synced breach results (10) are the first
  skippable kind.
- **What is kept is limited**, per vault and per device. Past the limit, records are counted, not kept, and the log is
  read again after the update.
- **When a device is revoked**, what it carried for others is forgotten, but its own records are kept.
- **In a shared vault**, kept records are judged after the update by the same rules as any other write.

[ADR 0011](0011-state-based-sync.md) would keep the numbering rule and drop the snapshot rule.

## Costs and risks

- A trusted device can publish a record of a made-up kind and so stop every device writing snapshots. Nothing is lost,
  but the log grows until that device is revoked, and the app names it.
- An older app refuses to open a store that a newer one has upgraded. Going back to an older version is not supported.

## Alternative rejected

**A separate "critical" flag on each record:** one more value to protect, which could disagree with the kind.
