# ADR 0004: Where the Secret Key lives

Status: accepted, 2026-10-13.

## Bottom line

**The Secret Key stays in each device's own Keychain and never syncs. A new device gets it from the Emergency Kit
(later, also from a device that already has it).**

## Problem and solution

Every device needs the Secret Key, but the sync store must never reveal it.

| Option | Verdict |
| --- | --- |
| (a) Device Keychain only | **Chosen.** The key stays independent of the iCloud account that carries the encrypted vault. |
| (b) iCloud Keychain | Rejected. New devices would get it automatically, but someone with the iCloud account and the account password would then have everything. |
| (c) Device Keychain, with iCloud Keychain as an opt-in | Possible later, with a clear warning (`02-architecture.md` §16). |

Today a new device takes the key typed in, or as the Emergency Kit's setup code. The other route, an authenticated
transfer from an existing device (a QR code or proximity, with a short-lived code), is not built yet.

## Costs and risks

- Adding a device needs the Emergency Kit (or, once built, an existing device nearby), and setup must make that obvious.
- Losing every device and the Emergency Kit loses the account for good (PRD F10.2).
