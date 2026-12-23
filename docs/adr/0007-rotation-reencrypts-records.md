# ADR 0007: Removing a member re-encrypts the vault

Status: accepted, 2026-11-15. Measurements and exact rules: [detailed guide](0007-rotation-reencrypts-records-guide.md).

## Bottom line

**When someone leaves a shared vault, it gets a new key and every record is encrypted again under it. There is one key
per vault, and none per item.**

## Problems and solutions

| Problem | Solution |
| --- | --- |
| A former member still holds the old key, so nothing written after they leave may use it. | A new vault key at every removal or departure. |
| A member added later gets only the current key, and must be able to read everything. | Encrypt every record again under the new key, so that one key reads the vault. |
| Re-encrypting can be interrupted. | The new key and the membership change go out first. The rest can finish at a later unlock, and every device shows the vault as "pending rotation" until it has. |

## Costs and risks

- **The whole vault is uploaded again.** 2,000 items of 4 KiB took 18 ms of processor time and an 8.4 MB upload. For a
  household, that is a few megabytes a few times a year.
- **A former member keeps what they already had.** No scheme can make someone forget, and a hostile store can keep the
  old copies. The app says so.
- **Until re-encryption finishes,** a newly added member cannot read the records still under the old key.

## Alternatives rejected

- **A key per item, wrapped by the vault key.** It would cut that upload to about 0.3 MB. But the former member has the
  item keys too, so each must change at the item's next edit anyway, and it adds a second key to every read, write and
  merge.
- **Re-encrypting an item only when it is next edited.** New members could not read the older items, or would need every
  key the vault ever had.

Revisit this if attachments arrive (each should then have a key of its own), for vaults above about 10,000 items, or if
members change often.
