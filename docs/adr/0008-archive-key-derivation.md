# ADR 0008: A Watchword archive needs both its passphrase and the Secret Key

Status: accepted, 2026-11-16.

## Bottom line

**An encrypted backup opens only with the passphrase chosen for it and the Emergency Kit of the account that made it. A
backup is then no easier to attack than the account itself.**

## Problem and solution

A backup holds every item of the account (PRD F8.4), and it will probably be saved where files sync, within reach of
whoever runs that storage (adversary A1, `02-architecture.md` §2).

| Option | Verdict |
| --- | --- |
| Passphrase alone | Rejected. The backup would open without the Emergency Kit, but it would also be the one object an attacker could guess at offline, only as strong as the passphrase. |
| Passphrase and Secret Key | **Chosen.** The 128-bit Secret Key makes offline guessing hopeless, as it does for the account ([ADR 0003](0003-kdf.md)). |

## Details

The key that wraps the archive (`ArchiveKeyDerivation`):

```
salt' = HKDF-SHA256(ikm: salt, salt: archiveID, info: "WW-archive-salt-v1")
Kp    = PBKDF2-HMAC-SHA256(NFKD(passphrase), salt', iterations)
Ks    = HKDF-SHA256(ikm: SK, salt: accountID, info: "WW-archive-2SKD-v1")
AWK   = HKDF-SHA256(ikm: Kp ‖ Ks, salt: archiveID ‖ accountID, info: "WW-archive-key-v1")
```

- The info strings differ from the account's, and the archive ID salts both steps. So no crafted header can make this
  key equal the account's unlock key, and no two archives share one.
- The derivation settings are the session's (`KDFStrategy`), checked against both bounds when an archive is written and
  again when it is read. A passphrase has at least ten characters (`VaultConfiguration`).
- The archive names its account in the clear, so a restore knows which Secret Key it needs: this account's, from the
  Keychain, or another account's, typed from that account's Emergency Kit.
- Known-answer tests (`AccountArchiveTests`) come from Python's `cryptography`, including a whole archive written by an
  independent implementation.

## Costs and risks

- Restoring on a new device needs the Emergency Kit, and the archive screen says so. If the kit and every device of the
  account are lost, nobody can open the archive.
- The passphrase may be the account password. Nothing stops that, and nothing depends on them differing.
