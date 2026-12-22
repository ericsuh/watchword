# ADR 0005: Breached-password checks run only while the vault is unlocked

Status: accepted, 2026-10-13. Amended 2026-11-15 and 2026-11-16; this is what holds now. Exact rules:
[detailed guide](0005-hibp-while-locked-guide.md).

## Bottom line

**Passwords are checked against Have I Been Pwned only while the keys are in memory. Anything derived from a password is
stored only encrypted. Results sync between devices, but a synced "not found" can only delay a device's own check, never
hide a breach that device has seen.**

## Problems and solutions

| Problem | Solution |
| --- | --- |
| Checking while locked would need each password's SHA-1 on disk, which can be cracked offline. | Check only while unlocked. Nothing is hashed once the keys are gone. |
| The cache of downloaded ranges looks public, but which ranges it holds narrows down each password. | It is emptied when the vault locks. A stored copy is encrypted and stays on the device. |
| Saving a check inside its item would create a new version of every item every week. | Results live beside the item, in a record of their own, and add no history. |
| Every device would repeat the same checks. | Results sync, encrypted with the vault and tied to the exact password checked. |
| A wrong or malicious synced "not found" could hide a breach. | It delays a device's own check by at most 28 days. A breach a device has seen stays until that device checks again. |

## Details

- What survives a lock is the request limit and back-off only. They name no item and come from no password.
- A changed password is never covered by an old result.
- In a shared vault, results reach every member, who can read the passwords anyway.

## Costs and risks

- On iOS, someone who rarely opens the app may see old results, so the report shows when each item was last checked.
- A member of a shared vault can make a breached password look clear on a device that has not checked it, for up to 28
  days. That member could already read and change the password.
- Two devices may check the same password at once. That costs one extra request.
