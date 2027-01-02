# Watchword — Architecture Design Document

Version 0.1 (draft). Read `00-research.md` for the evidence behind the choices and `01-prd.md`
for the requirements (IDs such as F4.3 or SEC2 refer to that document).

## 1. Design principles

1. **Two secrets, generated on the client.** Nothing stored outside a device (CloudKit, Dropbox, an
   exported archive) is useful without both the account password and the 128-bit Secret Key that
   never leaves the person's devices except on their Emergency Kit. This is 1Password's two-secret
   key derivation (2SKD) and is the main reason the design is "least risky" for a sync store we do
   not control.
2. **Transports carry ciphertext only.** CloudKit's own field encryption and a file provider's
   TLS are extra layers, never the layer we rely on.
3. **Every ciphertext is bound to its context.** Record ID, vault ID, key ID and schema version are
   authenticated data, so a malicious or buggy sync store cannot swap, replay, or downgrade records.
4. **Biometrics unlock a key, never bypass one.** Quick unlock releases a Keychain item protected by
   `biometryCurrentSet`; it never consults a boolean.
5. **Rotate on every membership change.** We cannot un-share what someone already saw, but we can
   make sure they see nothing new.
6. **Everything security-relevant is testable in-process.** The core is a set of Swift packages
   with injected ports for Keychain, biometrics, randomness, clock, network and sync transport.

## 2. Threat model

### Assets
Field values (passwords, TOTP secrets, passkey private keys, answers, codes), item metadata
(titles, hosts, usernames), vault membership, the account password, the Secret Key, derived keys.

### Adversaries and what they get

| Adversary | Has | Must not get | Primary mitigations |
| --- | --- | --- | --- |
| A1 Sync-store attacker (compromised iCloud account, Apple insider, Dropbox breach) | All ciphertext, record structure, timestamps, sizes | Any field value or title; ability to inject/replay/swap records undetected | 2SKD (128-bit Secret Key makes cracking infeasible), AES-GCM with AAD binding, signed change log, fingerprint-verified member keys |
| A2 Thief with a locked device | Encrypted flash, Keychain items bound to passcode/biometry | Secret Key, derived keys | Keychain class `WhenPasscodeSetThisDeviceOnly` (passcode- and device-bound through the Keychain's own key hierarchy), no plaintext on disk. No further wrap of the Secret Key is built (§4; review finding Z107) |
| A3 Thief with an unlocked device, app locked | App sandbox, pasteboard | Vault contents | Auto-lock, zeroised memory, pasteboard expiry, password required after interval |
| A4 Malicious household member (current) | Vault key for shared vaults, their own devices | Items in vaults they are not a member of; ability to impersonate the owner | Per-vault keys, signed membership changes, owner-only admin operations |
| A5 Former member | Old vault key, items synced before removal | Items created/changed after removal | Vault key rotation and re-encryption on removal (F4.3) |
| A6 Malicious web page / app | Control of the page requesting AutoFill | Credentials for a different service | Service-scope matching enforced by type and one authorization chokepoint (SEC6), scope policy against over-broad scopes, normalisation that cannot invent a match, no auto-fill of ambiguous or shadowed matches, look-alike warning (§9.1) |
| A7 Malicious import file | Crafted CSV/1PUX/CXF | Code execution, resource exhaustion, data exfiltration | Hardened parsers (SEC7) |
| A8 Local malware with user privileges (macOS) | Can read process memory of unlocked app in the worst case | Long-lived plaintext after lock | Out of scope while unlocked (OS boundary); minimised by zeroisation and short lock timers |

Also disclosed by design, and therefore worth naming rather than discovering later: enabling
QuickType publishes item hosts and usernames to the OS-managed `ASCredentialIdentityStore`. That
is a plaintext index of *metadata* outside this app's control (never secrets), which is the price
of QuickType; F6.8 lets a person exclude an item from it.

Explicitly out of scope: a compromised OS or jailbroken device while the vault is unlocked,
side-channel attacks on the Secure Enclave, and coercion of the person. Also out of scope, but
only because it is unachievable rather than unimportant: zeroising decrypted field values that
have become Swift `String`s (PRD SEC4).

## 3. System overview

```
┌──────────────────────────── Apple device ─────────────────────────────┐
│  SwiftUI/AppKit app      AutoFill extension      (iOS 26+) CX import  │
│      │                          │                        │            │
│      └──────────── WatchwordKit (public API: VaultSession) ───────────┤
│   ┌──────────┬───────────┬──────────┬──────────┬───────────┬────────┐ │
│   │ Crypto   │ Envelope  │ Model    │ Matching │ Generator │ Hygiene│ │
│   │ (2SKD,   │ (record   │ (items,  │ (host    │ (passwords│ (HIBP, │ │
│   │  HPKE,   │  format,  │  vaults, │  scopes, │  phrases) │ zxcvbn)│ │
│   │  wrap)   │  AAD)     │  members)│  ranking)│           │        │ │
│   └──────────┴───────────┴──────────┴──────────┴───────────┴────────┘ │
│   ┌──────────────┬───────────────┬─────────────┬─────────────────────┐ │
│   │ LocalStore   │ SyncEngine    │ Importers/  │ Ports (protocols):  │ │
│   │ (SQLite,     │ (change log,  │ Exporters   │ Keychain, Biometric,│ │
│   │  ciphertext) │  merge)       │ (1PUX, CSV, │ Random, Clock, HTTP,│ │
│   │              │               │  CXF)       │ SyncTransport,      │ │
│   │              │               │             │ IdentityPublisher   │ │
│   └──────────────┴───────────────┴─────────────┴─────────────────────┘ │
│   Adapters: KeychainAdapter · LocalAuthAdapter · CloudKitTransport ·    │
│             FileTransport · URLSession · ASCredentialIdentityStore      │
└────────────────────────────────────────────────────────────────────────┘
          │ ciphertext only                       │ ciphertext only
     CloudKit private/shared DB            iCloud Drive / Files provider
```

Three processes share the core: the app, the AutoFill extension (a separate process launched by
the OS), and, on iOS 26+, the same app handling the Credential Exchange activity. They share an
App Group container (SQLite ciphertext store) and a Keychain access group.

## 4. Key hierarchy

Notation: `||` concatenation, `AES-GCM(k, aad, pt)` AES-256-GCM with a random 96-bit nonce stored
alongside the ciphertext.

```
Account password (user)            Secret Key SK (128-bit random, Emergency Kit)
        │                                   │
        │ PBKDF2-HMAC-SHA256 over NFKD(password)
        │ (salt = HKDF(ikm = saltA, salt = accountID, info = "WW-salt-v1"), iterations ≥ 650 000)
        ▼                                   ▼ HKDF-SHA256
   Kp (256-bit)                         Ks (256-bit) = HKDF(SK, salt = accountID, info = "WW-2SKD-v1")
        └──── HKDF(Kp ‖ Ks, salt = accountID, info = "WW-AUK-v1") ────┘
                           ▼
                 Account Unlock Key AUK (256-bit)
                           │ AES-GCM wrap
                           ▼
                 Keyset {Ksym (256-bit), X25519 private key, Ed25519 private key}
                     │                      ▲                      │
                     │ AES-GCM wrap          │ HPKE unwrap           │ signs membership + change log
                     ▼                      │                      ▼
            Personal vault key  ◄── per-vault VK (256-bit), one per vault, wrapped to each member's X25519 pk
                     │
                     │ AES-GCM(VK, aad = recordID||vaultID||keyID||schemaVersion)
                     ▼
            Item record ciphertext
```

Rationale and parameters:

- **Secret Key.** 128 bits of CSPRNG output, displayed as `WW-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC`:
  26 data characters from a 31-character alphabet (no `0`, `1`, `I`, `O`, `L`) carrying the value in
  base 31 (31^26 ≈ 2^128.8, so every key fits and anything ≥ 2^128 is rejected), plus a two-character
  check group. The check characters are `c₁ = Σ dᵢ·3^(i+1)` and `c₂ = Σ dᵢ·3^(2(i+1))` mod 31 (3 is a
  primitive root mod 31), which detects every one- or two-character error, including every adjacent
  transposition. It is a typo check, not a MAC. Implemented in `WatchwordCrypto.SecretKey`. Stored in the Keychain
  (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, non-synchronisable, Keychain access group
  shared with the extension) as a generic-password item holding the key's bytes: that class is the
  whole of its protection at rest. Earlier versions of this section and of §2 said it was
  "additionally wrapped by a Secure Enclave P-256 key where available". That was never built:
  `SystemKeychainStore` stores every item but the Local Unlock Key with the accessibility class
  alone, nothing under `Sources/` or `Apps/` creates an Enclave key, and ADR 0004 does not mention
  one (review finding Z107). So an adversary who can extract an item of that class (the device
  passcode known or found, a forensic extraction that defeats the Keychain's hardware binding) has
  the Secret Key itself, with no second hardware-bound layer in between; the account password is
  then all that stands between them and the sync store's ciphertext. **Open:** an Enclave-held
  P-256 key that wraps the Secret Key (ECIES, unwrapped per unlock). It would need an amendment to
  ADR 0004 and an adversarial test, and it is worth less than it sounds: an Enclave key with no
  access control is usable by anything that can run as the app, so it adds to the Keychain class
  only against extraction of the item's bytes. Tracked with the Enclave device key (W11).
  It is never placed in iCloud Keychain by default (`adr/0004-secret-key-storage.md`).
- **KDF.** PBKDF2-HMAC-SHA256 from CommonCrypto with iterations calibrated at account creation to
  ≥650,000 and ≥300 ms on the creating device; parameters are stored in the account header and have
  an enforced floor (`KDFParameters.minimum`), so a tampered header cannot weaken derivation
  (SEC5). Argon2id would be preferable but is not available from Apple frameworks; the header
  carries an algorithm tag so Argon2id can be added when an audited memory-safe implementation is
  adopted (`adr/0003-kdf.md`). Because SK contributes 128 bits, PBKDF2 hardness protects only
  against an attacker who already has SK, i.e. a device-level compromise.
- **Combining.** `AUK = HKDF-SHA256(ikm = Kp ‖ Ks, salt = accountID, info = "WW-AUK-v1")`. 1Password
  XORs the two; neither construction lets one input alone yield AUK, but HKDF has no catastrophic case
  if the inputs are ever equal or related (XOR of equal inputs is the all-zero key). Decided in
  milestone 1, settling review finding D7 (ADR 0003). The password is NFKD-normalised and not trimmed.
- **Keyset.** Ksym wraps vault keys the person owns; X25519 receives HPKE-wrapped vault keys from
  others; Ed25519 signs membership records and change-log segments so a sync store cannot forge
  them. Public keys are published in the account record together with a self-signature
  (`PublicKeyBundle`, whose initializer rejects low-order X25519 points, small-order Ed25519 keys —
  for which one signature verifies for every message — and bad self-signatures).
  Every signature covers `"WW-sig-v1" ‖ 0x00 ‖ domain ‖ message`, with one domain per purpose
  (key bundle, key grant, membership, log segment, sync band (§7.11), the device registry and others; `SignatureDomain`
  lists them all, and its raw values are never renumbered), so no signature verifies for another purpose.
  The keyset is wrapped under AUK as an `accountHeader` envelope bound to the account ID.
- **Device keys.** Each device also has a signing key of its own, registered in the account's device registry
  (§7.8): P-256 in the Secure Enclave where there is one, an Ed25519 key in the Keychain otherwise (the only
  kind built so far). Everything a device writes to the sync store carries the account key's signature *and*
  its own, over `"WW-devsig-v1" ‖ 0x00 ‖ domain ‖ deviceID ‖ message` for the device's, so the keyset alone does
  not make a writer, and a device can be revoked.
- **Enrolment key.** `Ed25519(HKDF-SHA256(ikm = AUK, salt = accountID, info = "WW-enrol-v1"))`: a signing key
  whoever knows the password and the Secret Key can derive, and nobody else. A new device registers itself with
  it; a password change is signed with the key of the password it replaces (§7.8).
- **Vault keys.** One per vault; the Personal vault key, and the key of every other vault the account owns, is
  wrapped with Ksym (a `vaultKeyWrap` record named by the key's ID in its vault); shared vault keys are
  wrapped to each member with HPKE base mode (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM),
  info = `"WW-vaultkey-v1"||vaultID||keyID`, associated data binding sender, recipient and the
  recipient's X25519 key, and the whole wrap (`VaultKeyGrant`) signed by the sender's Ed25519 key.
  The recipient checks, before decrypting, that the grant's vault and key IDs are those of the
  storage location it was found in (entitlement is per vault, so a sender entitled for one vault
  must not be able to install a key into another), then sender, signature and addressing.
- **Records.** Each item version is one AES-GCM ciphertext under the current VK with the AAD above.
  A key rotation produces a new `keyID`; old ciphertexts are re-encrypted lazily by the first
  writer and eagerly on membership removal.

## 5. Envelope and record format (`WatchwordEnvelope`)

```
Envelope v1 (binary, little-endian; also expressible as JSON for debugging)
  magic        "WWE1"
  version      u16   = 1
  kind         u8    (0 = item, 1 = vault-key-wrap, 2 = membership, 3 = account-header, 4 = log-segment,
                    5 = snapshot, 6 = vault-metadata, 7 = vault-directory, 8 = device-registry,
                    9 = archive: everything inside an encrypted Watchword archive, §14.1)
  keyID        16 B  (UUID of the key that encrypted this record)
  nonce        12 B
  aadLength    u16, aad bytes  (canonical CBOR map {1: recordID, 2: vaultID, 3: schemaVersion,
                                4: kind, 5: keyID, 6: recordVersion})
  ciphertext   remaining bytes (AES-GCM, tag appended)
```

The AES-GCM associated data is the **entire serialized header**, not only the `aad` field, so a byte
changed anywhere before the ciphertext fails authentication even if no parser check covers it.
`recordVersion` is the record's Lamport version: binding it means a sync store cannot present an old
ciphertext as a newer version. Presenting it as its true older version is harmless: the sync layer's merge only
moves forward (§7.5), so an old version can never displace newer values.

Rules enforced by the decoder (`Envelope.parse`, then `RecordCipher.open`; all covered by
adversarial tests), in order: envelopes over 64 MiB rejected before any copy; magic; unknown
`version` rejected; `kind` mismatch with the caller's expectation rejected; key ID compared with the
expected key; the AAD re-derived from the storage location and compared byte for byte with the
embedded AAD (a record found in vault B claiming vault A fails closed, as does one relabelled as a
newer version or another schema); a ciphertext shorter than the tag rejected — all before
decryption. Decryption either returns the whole plaintext, into `SecureBytes`, or fails with one
undifferentiated error. Nonces are 96 random bits per encryption. Each key also carries a ledger of
every nonce sealed under it, shared by every copy of the key and every caller (record seals and key
wraps alike), and a repeat is refused: a tripwire for a broken generator. Keys are rotated well
before the 2^32 random-nonce limit. Callers that know their record is small pass a tighter size cap
(wrapped keys use 1 KiB), so a hostile store cannot make a 113-byte keyset cost tens of megabytes to
reject.

Plaintext payloads carry a `schemaVersion` (bound into the AAD, so a record relabelled with another
schema fails closed). The item payload is JSON with sorted keys (`WatchwordKit.ItemCodec`), not
canonical CBOR: it is decrypted and decoded but never signed or compared, so it needs no canonical
form, and decoding it needs a parser for strings and nested structures, which `CBORValue`
deliberately lacks so that attacker-supplied CBOR never reaches a parser of ours. Authentication
proves only that a holder of the vault key wrote the payload — from milestone 4 any member of a
shared vault (A4) — so the decoder still treats it as hostile: a 1 MiB cap before decoding, and the
decoded `id`, `vaultID` and `version` must equal the storage location's or the record is refused
(`VaultError.recordMismatch`). Item payload:

```
Item { id, vaultID, title, scopes: [ServiceScope], fields: [Field], tags, notes,
       createdAt, modifiedAt, version(lamport), archived, trashedAt?, keptAfterDeletion, history: [FieldSnapshot],
       revisions: [group: GroupStamp], conflicts: [group: [ConflictingValue]], clock: VersionVector,
       noteLines: [NoteLine] }          // the last four are sync metadata (§7.5); absent before milestone 3
ServiceScope { host, includeSubdomains, scheme?, path?, excludedHosts: [host], nativeAppIDs: [bundleID] }
Field { id, kind, label, value(secret or plain), order, meta }   // kinds listed in PRD F1.2
```

A vault's own description is a record of kind 6 whose record ID is the vault's ID, sealed under the vault key:
`VaultMetadata { vaultID, name, createdAt, modifiedAt, version, writtenBy? }` (`VaultMetadataCodec`: JSON with
sorted keys, 16 KiB at most, a name of at most 256 characters, and the same identity check against the row).
`writtenBy` is the (version, device) of the write that chose the description, present when a row carries a
description on rather than writing one (§7.7); it is never above the row's own version, or the row does not open.
A vault's name is as private as an item's title. Kinds 7 and 8 are not sealed payloads of their own: they name rows of the
local store that hold a vault's directory entry and a device-registry entry (§6, §7.7, §7.8), and kind 8 is also
the kind under which a device's name is sealed inside its registry entry.

Titles and hosts are inside the ciphertext. A separate **index record** per item (also encrypted,
but with a different, smaller payload: `id, vaultID, hosts, usernames, title`) lets the AutoFill
extension build its in-memory index after unlock without decrypting every full item. Watchword writes no
plaintext index of its own; AutoFill QuickType suggestions are instead published to the OS-managed
`ASCredentialIdentityStore`, which the OS protects and which is cleared when the extension is
disabled. That store is still a metadata disclosure outside our control — see the threat model —
so F6.8 allows per-item exclusion. The index record is **deferred**: it needs writes, a migration and a sync
rule of its own. The store holds full item records only, and the extension's first version decrypts them all
(N2 is measured on a device before the index is designed).

## 6. Local storage

- SQLite in the App Group container, accessed through a thin, audited wrapper (no ORM;
  `SecureMemory.SQLiteConnection`, which only binds parameters and never interpolates). Milestone 2
  tables, both `STRICT` with length checks on every UUID column: `account` (one row: account ID,
  device ID, personal vault and key IDs, KDF parameters, salt, AUK key ID, the wrapped keyset and
  its version, the credential generation, Emergency Kit confirmation) and `records(record_id, kind,
  vault_id, key_id, version, device_id, envelope BLOB)` keyed by `(record_id, kind)`. The sync layer's
  state, staged downloads, pending deletions and quarantine (`WatchwordSync.SyncStateStore`) are in a second
  database beside it, `sync.sqlite` (`SQLiteSyncStateStore`, milestone 3), opened and schema-checked the
  same way; a separate file keeps `WatchwordStore` ignorant of sync, and nothing the log engine does needs both in one
  transaction (tombstones are signed before the deletion commits and recorded after it, so a lock in between loses
  none and a crash loses the tombstone rather than publish a deletion that did not happen; and the engine's state
  can be rebuilt by a reconciling sync, so a state row that does not decode, or that the session did not sign, is
  read as no state). What the band engine keeps is in the vault's own database instead (§6.1). Still to come: the
  breach-check
  prefix cache and scan ledger, as sealed local records rather than a plaintext `hibp_cache` table (§13.2,
  §13.3; milestone 6). The schema version is `PRAGMA user_version`; a newer one is refused, not
  misread. A commit names each row it read and was decided on (`StoreChange.expectations`,
  `conditionalDeletions`), so a writer that awaited something in between — the sync engine waiting on its merger while
  the person saves the same item — fails with `versionConflict` instead of overwriting the newer save. A row is named
  by itself, envelope included, and never by its version number, which does not say which row it is (§7.6). The writer
  holds the row and the store reads the whole stored one to check it, so this costs a comparison and no hash: for 10,000
  rows of 2,000 bytes, about what a login takes, 13 ms in a release build (measured on the cloud VM; hashing them took
  20 ms).
- **A store writes and does not decide.** What a commit does is one value of the core, the plan of a change
  (`StoreChange.plan(currentAccount:existing:journalled:)`): the account row to store, with the migration and the record
  of given-up device IDs the change names or else the stored ones, the rows to delete, then the rows to put, and the
  same for the deletion journal (§6.1). Every refusal is made there, on the rows as they are. A store asks for the plan
  inside the step that writes (SQLite's `BEGIN IMMEDIATE` transaction, the in-memory store's one turn), with what it
  reads there, and writes all of it or nothing: a change that is refused, or a write that fails, leaves the store as it
  was, and another process (the app beside the extension) sees all of a change or none of it in one read: the account,
  its migration and its record of given-up IDs, which are three tables, are read by one statement. The same holds of
  what `sync.sqlite` keeps (§7.6). `RecordStoreContract` holds every store to it (§15).
- Account-level rows live in `records` too, under the account's own ID where a vault's would be, so nothing
  about the schema changed: the published account header (kind 3, record ID the account's; any other record ID
  is a candidate header for a password changed elsewhere), one row per device-registry entry (kind 8, named by
  the first half of the entry's SHA-256), and one directory row per vault (kind 7, record ID the vault's:
  `0x01`, or `0x02` and the signed statement that the vault was deleted). None is trusted for being there: a
  registry entry is re-hashed and its signatures re-checked whenever the registry is evaluated, a candidate
  header and a vault deletion count only if the account key and a registered device signed them, and the
  Keychain anchor below says how far the registry had got (§7.7, §7.8).
- Two columns of the `account` row need a check of their own, because nothing derived from them fails when
  they are edited: `personal_vault_id` and `personal_vault_key_id` (review finding Z5). Which vault is the
  Personal one decides where new items, AutoFill's saved logins and new passkeys go, and which vault is never
  shared or deleted. The account header seals the Personal vault's ID under the Account Unlock Key (its
  binding, §7.7), so at every unlock, by password or by quick unlock, once the keyset has opened and before a
  key is installed, the stored header must be this account record's own and its binding must open to the
  vault the row names; the key the row names must be a key of that vault, and never one that reached the
  account by another member's grant (`personalVaultMismatch` otherwise, and the session stays locked). A
  missing header row is refused wherever the Keychain holds a registry anchor. Only a store with neither (an
  account from before the registry, or a backup restored onto other hardware with its header removed) is
  taken at the row's word. That is a residual, not a safe state (review finding Z16): such a store starts a
  registry at its first sync if the transport holds no header for the account (`startRegistryIfAccountPredatesIt`),
  and the header it makes then seals whichever Personal vault the row names, so from there the redirected vault is
  the authenticated one.
- The file is untrusted input (A8 can edit it while the app is locked; a restored backup is anyone's).
  The connection is opened with `SQLITE_OPEN_NOFOLLOW` (the database path is resolved first, since
  `/var` is itself a link), `trusted_schema = OFF`, `cell_size_check = ON` and `secure_delete = ON`;
  every row is re-validated when read and reported as `malformedRow` rather than repaired; SQLite
  itself caps any value near 64 MiB (`SQLITE_LIMIT_LENGTH`). On open the schema must equal exactly
  what this code creates — `trusted_schema = OFF` does not stop plain triggers, and a planted one
  could silently undo writes or deletions. Erasing the account truncates the write-ahead log, which
  otherwise keeps the old pages. Versions only move forward (`versionRegression`), and creating an
  account can never overwrite one.
- Every column except `envelope` is the record's storage location: readers rebuild the expected
  `EnvelopeContext` from the columns, so editing a row's vault, record ID, key ID, kind or version
  makes it unreadable before decryption (adversarial suite "local vault store"). One unreadable
  record is listed as such (`ItemListing.unreadable`), never hidden, repaired or overwritten.
- Rolling a row back: an attacker who can write the file can replace an item with an *older* ciphertext
  together with its older version column, which is self-consistent, or delete the row. Neither is published
  as a change (deletions reach the sync layer only when the session makes them, §7.5), and a reconciling
  sync replays the signed log, which lives outside the file, and restores the newest version (adversarial
  suite "sync log"). A vault that has never synced has no log to restore from.
- File protection: `completeUntilFirstUserAuthentication` for the ciphertext store (needed so the
  AutoFill extension and background sync can read ciphertext while the device is locked after first
  unlock); key material is never in this file. The device's own sealed, unsynced records (the hygiene ledger and
  prefix cache, §13.8) are files beside it, in `DeviceLocal/` (`FileDeviceLocalStore`): the same protection class on
  iOS, excluded from backup, written atomically, and read only as regular files within a size limit.
- **What the common services create has its protection class from the start** (ADR 0012, D1). A service names each file
  and directory to its `FileAttributePolicy`, by purpose and before it exists, and creates it with what comes back; it
  never names a class itself. The policy is a required argument with no default, and only the production composition
  passes the Apple one (`AppleFileAttributePolicy`), whose table is below. (`FileSyncTransport` is the exception and
  takes none: what it writes is the shared log, sealed and signed, in a directory other devices write to.)

  | Purpose | Class on iOS | In backups | Asked by |
  |---|---|---|---|
  | `vault` | `completeUntilFirstUserAuthentication` | yes | the SQLite stores: their directory and database files |
  | `deviceLocal` | `completeUntilFirstUserAuthentication` | no | `FileDeviceLocalStore`, and `FileSyncStoreMarker` over it |
  | `export` | `completeUnlessOpen` | yes, but its folder is not | `FileStagingFiles`, for an exported file (§14.1) |
  | `emergencyKit` | `complete` | yes, but its folder is not | `FileStagingFiles`, for the Emergency Kit's PDF |
  | `stagingFolder` | none | no | `FileStagingFiles`: the staging folder, and the sub-folder of each file |

  On a Mac the policy asks for no class, and the table's backup column holds there too. What a file there
  reports was measured on the CI runner alone (macOS 27, an Apple silicon virtual machine), in the temporary directory
  and in Application Support. The volume says it does not support file protection (`volumeSupportsFileProtection` is
  false). Every file and directory reports `completeUntilFirstUserAuthentication`, whatever class, or none, it or its
  directory was created with. Setting a class on a file that exists changes nothing, and setting `complete` or
  `completeUnlessOpen` on one fails (`NSCocoaErrorDomain` 256). So a test on that runner cannot learn from a file which
  class was asked for. No physical Mac was measured.

  SQLite creates its files itself (the database, `-wal`, `-shm`, a rollback `-journal`), so a store gives the
  *directory* the class before the connection opens, and what SQLite creates in it starts with that; once the database
  is open, the class is set again on the database, `-wal` and `-shm` where they are there, for one an earlier build made
  (a `-journal` is gone by then). The extension's store (`readingExisting:`) creates no file and no directory of its own
  and sets nothing: a `-wal` or `-shm` its connection makes is in the directory the app gave the class. A device-local
  record is marked as excluded from backup under its temporary name, before the move that gives it its own. The staging
  folder and each sub-folder are marked while they are empty; the file staged there gets its class from its creation
  alone, and nothing sets it again. Of the
  directories above the device-local store, those it has to create get the class and stay in backups, since the vault's
  database lives there. No test reads a class back from a file, since the runner's Mac reports the same one for all:
  `docs/manual-tests/file-protection.md` does, on a device.
- Keychain (access group shared with the extension):
  - `secretKey` — `WhenPasscodeSetThisDeviceOnly`, no access-control prompt (unlock already requires
    the password).
  - `quickUnlockKey` — a random 256-bit Local Unlock Key (LUK) that wraps AUK; access control
    `biometryCurrentSet` (iOS) or `biometryCurrentSet .or .companion` (`.watch` before macOS 15)
    (macOS, F5.3), `WhenPasscodeSetThisDeviceOnly`; never `.userPresence`, `.devicePasscode` or
    `.biometryAny`, which would let a known passcode or a newly enrolled face release it. A change of
    enrolment invalidates it for biometrics; on the Mac a paired companion device, such as an Apple Watch, is a
    second way to it that the enrolment does not govern (§10, "What a changed enrolment stops"). A fresh LUK is
    generated on every password unlock.
  - `quickUnlockState` — the policy inputs of F5.4 (password-unlock time, failure counter, app
    version, credential generation, biometric domain state) and the AUK sealed under the LUK as an
    `.accountHeader` envelope bound to the AUK's key ID and the credential generation. Kept in the
    Keychain rather than the database so the failure counter cannot be reset by editing a file. The app and
    the extension keep one count between them (§10).
  - `accountSigningKey` — the account's Ed25519 *public* key, copied from the keyset at every unlock, so
    sync can check signatures on downloads while the vault is locked (§7.4). Not secret; in the Keychain
    rather than the database so that A8, who can edit the file, cannot substitute a key of their own.
  - All items: `kSecUseDataProtectionKeychain` (iOS semantics on macOS), non-synchronisable,
    accessed through `WatchwordAppleServices.SystemKeychainStore`.
  - **Replacing an item never deletes it first**, because another process may read it at any moment and an absent
    one can mean something (no registry anchor, quick unlock off). `SystemKeychainStore.store` updates the item
    (`SecItemUpdate`) and adds one only where there is none. An update keeps every attribute it does not name, so
    it names the accessibility class with the value: a replaced item is protected as a new one is, whatever an
    older build stored
    ([Apple](https://developer.apple.com/documentation/security/ksecattraccessible) has the class changed on an
    existing item). A failed update is reported with nothing deleted, never followed by a deletion. The one
    exception is `quickUnlockKey`, deleted and added: an update would keep the access control of the old item,
    bound to the old biometric enrolment, and an absent key only refuses quick unlock. That a reader in another
    process sees the old value or the new one and never none, while an update runs, is Apple's to keep: unverified.
  - `deviceSigningKey` — this device's own signing key, with which it signs everything it writes to the sync
    store beside the account Ed25519 key (§7.8). Reached through the `DeviceKeyStore` port: a Secure Enclave
    P-256 key where there is one (that adapter is Apple-only and not built yet), otherwise — and today — a
    software Ed25519 seed stored here with the device ID it belongs to (`KeychainDeviceKeyStore`).
  - `deviceRegistryAnchor` — what this device trusts of the device registry: the genesis entry, the credential
    entry it follows, the newest entries it has applied, the password changes it has seen and not been given, and
    a step of its own under way (the credential entry and the exact header row an adoption or a password change is
    about to commit; review finding Z9). Not secret; in the Keychain so that A8 can neither substitute a registry,
    nor roll one back to before a revocation, nor write a header ahead of it that the device takes for its own.
  - `deviceLocalSecret` — 32 random bytes this device makes for itself, mixed with the keyset into the key that
    seals its unsynced local records (the hygiene ledger and prefix cache, §13.8), so that another device of the
    account, which holds the same keyset, can neither read them nor plant its own.

### 6.1 What the band engine keeps here, and the installation's one identity (ADR 0011, change 2)

Three rules, for everything the band engine (ADR 0011) stores on a device and for every write the session makes:

1. **A stored row acts only if this account signed it for the place it is in.** One that is signed and that this version
   cannot read, because a later version wrote it, is *held*: kept as it is, reported, never replaced, and never taken
   for an absent one. Anything else is no row (`SignedRow`: `verified`, `held`, `notSigned`).
2. **A row leaves the store with its deletion on record in the same commit**, and the record goes only when a file of
   this device that holds the deletion has been written.
3. **An installation renames only what it wrote itself under an ID it gave up**, and that ID is named in a record signed
   in the commit that gave it up. Every row a commit writes was sealed as the device ID the store still names at that
   moment (`StoreChange.expectedDeviceID`).

**Where it is kept: in the vault's own database, behind a port of its own.** Schema version 3 adds three tables.

| Table | Holds | Read and written through |
|---|---|---|
| `given_up_devices` | at most one row: the signed record of rule 3 | `AccountRecord.givenUp`, `GivenUpWrite` |
| `deletion_journal` | a signed row per deletion not yet in a written file, by vault, record, kind and stamp | `StoreChange.journal`, `.journalRemovals`, `BandStateRows.deletionJournal(in:)` |
| `band_state` | the engine's saved state, by vault, band set and part, as bytes | `BandStateRows.bandState(_:)`, `commit(_:saving:)` |

The alternative was a file beside it, as `sync.sqlite` is for the log engine. One file is better here:

- *One commit can hold both.* Rule 2 needs the deletion and its record together. The log engine, with two files, signs a
  tombstone first and records it after, and a crash between the two loses it.
- *A backup takes back both or neither.* The state says what this device has merged and written, and the rows are what
  it merged: a store older than its state, which two files allow, reads as edits undone.
- *It costs the AutoFill extension nothing more.* The extension opens the database without migrating, so each new schema
  version makes it wait until the app has been opened once. Rules 2 and 3 need the step anyway, and the extension reads
  none of the three tables itself. It reads while the app saves a state, however large, since the database writes ahead.
- *Same file, same rules:* the protection class of `vault`, in backups, the schema compared exactly when it is opened,
  and an erase of the account that empties all of it.

`BandStateRows` is a port apart from `RecordStore`, which it refines, so that whoever needs only records is given no
more. It is declared in `WatchwordStore`, which knows a state as bytes under a set and a part: what the bytes mean is
`WatchwordSync`'s. `sync.sqlite` stays as it is, the log engine's alone, until that engine is removed (change 6).

**The rows' form.** Both signed rows are `magic ‖ format ‖ place ‖ body ‖ signature`, the signature the account's, over
everything before it, under a `SignatureDomain` of its own (`deletionJournal`, magic `WWBJ`; `givenUpDevices`, magic
`WWGU`). The place is what the row's columns say, or for the record of given-up IDs the account and the device ID the
`account` row names, so a row moved elsewhere does not verify. The order of the checks is fixed: length, magic, place,
signature, and only then the format. So a damaged format byte is no row, and only what the account signed can be held. A
row is one exact encoding; a signed one with a byte more is of a form this version does not know, and is held.

The length is looked at before the signature, so its bound is every format's and not this one's: 64 KiB for the record
of given-up IDs, 32 MiB for a journal row. Both are permanent. A version that took its own longest row as the bound
would call a later version's longer one unsigned, and write over it. How long a row of this format may be follows from
its own counts, which are read after the signature.

They are signed with the account's key, and not this device's: that one is lost with the hardware, and what the rows
hold would be lost with it. So a sibling (another device of the account) signs as validly, and each row names the
installation it is about.

**The journal.** A row holds the deletion's stamp, its erasure summary (what its author had seen), the copy a move's
deletion waits for, and in a shared vault the membership head. The store refuses a second, different row under the same
key (`versionConflict`) unless the change removes the first by name: each may be the only record of a deletion. Taking a
row out names its bytes too. A vault's rows are read whole by `deletionJournal(in:)`, each up to 32 MiB: whoever takes
deletions in goes row by row instead, by a read the port does not have yet, and never holds a vault's journal in memory.
*Nothing in production writes the journal yet*: until the session changes to the band engine (change 5) its deletions go
through `DeletionRecordingStore` (§7.6).

**The record of given-up IDs** is written by every registration that gives the installation a new device ID
(`registerThisDevice`), whether or not syncing is configured, since no later moment knows the old ID: that one after
those given up before it, each once, at most 32, the oldest dropped past that. It is kept by every other write of the
account, as the migration is. One that does not verify names nobody. One a later version signed stops the registration
(`VaultError.requiresNewerVersion`) until the app is updated, because replacing it would forget the IDs it names. An
unlock goes on without it. Each sync tries the registration again, only downloads, and reports
`OwnDeviceKeyWait.requiresNewerVersion`, which the summary words as "Update Watchword", in the headline and in a notice:
no retry ends it. Any other failure of a registration ends by itself: after a lock the next unlock registers; where the
Keychain, the store or the registry failed nothing was written, and the sync says that the device is registering, waits
for its key or is not registered; where the registration landed and the move of its sync records after it failed, the
sync says that. A sync gets that far although the key is missing: what it would sign for the vault directory waits until
the device has registered.

*Nothing reads it yet*: taking over what was written under those IDs comes with the band engine's state. Whoever builds
that keeps to this: with no state and no file of an ID in the store, nothing is renamed, which is what protects a device
that never synced. Not renamed is not "not sent": the new ID's first pass has to write every row the store holds,
whichever device's name is on it. And a listing that merely does not show the ID's files yet (a folder that lags) is no
proof that it never synced, so it may not decide this alone.

**What A8 can still do.** Someone who can edit the file (§2) can make a row vanish or damage it, which each reader sees
as no row, and can put back this installation's own earlier rows with the account row they belong to, which verify. That
is the whole store rolled back (§6), with this in addition: an old record with an old state can have edits this device
has already sent renamed and sent again under its present ID, which shows as conflicts between equal values and as note
lines that appear twice. Nothing is lost by it. A sibling's record or state, planted here, verifies for no ID this
installation has.

**The device ID in every commit.** A write reads the account, awaits, seals its rows as the account's device ID and
commits. A store restored onto other hardware can register a new ID meanwhile (at an unlock or a sync). After that no
row may land under the old one: a name that is given up, and whose numbers another device may know as other edits, would
be used once more, and whoever takes over what the old ID wrote could have finished already. So the store compares,
inside the transaction. The session cannot forget to ask: its store is a `SessionStore`, which has no commit that does
not name a device ID but the one that creates the account, where there is none to name; and the store under every
session in the tests refuses such a commit (`IdentityCheckingRecordStore`). What the log engine commits is bound to the
ID its sync began with in the same way.

A refused write of the *person's* is made once more, from the start and as the ID the store now names
(`VaultSession.asThisDevice`): save, import, a choice between conflicting values, a deletion for good, the purge, a copy
or move, creating, renaming and deleting a vault, approving a device, and confirming the Emergency Kit. Each stamps and
seals again, so nothing of the first try is left in what lands. If the registration itself wrote the item again, the
person's draft is of an older version and is refused as any such draft is (`versionConflict`): the editor asks them to
look again. If the ID changes a second time, or the store still names the same one, the error goes to the caller and
nothing was written. What no person waits for is not repeated (the sync's own writes, a record sealed again, a
take-out), since the next sync does it.

Six things the person does are not repeated either. They end with an error, and asking again does them:

- A password change, following one made elsewhere, and a revocation. Each signs what this device believes of the
  registry, which the registration has just changed. Nothing has changed then, and the old password still opens the
  account.
- Sharing a vault and accepting an invitation. Each is several commits and uploads, and goes on from where it stopped
  (§8.10).
- Removing the local copies of a shared vault the account has left. How much of it nobody else has is counted for the
  ID this device has, and the person has to have seen that number. Nothing was removed.

The person reads "Your account on this device changed while this was being done, so it was not finished. Try again."
(`accountVersionConflict`), or for a change of credentials that noticed earlier, what `deviceRegistryUnavailable` says.

**Open: what is saved while a registration is being made.** This guard does not cover it. `registerThisDevice` reads the
old ID's unpublished rows once, and then waits several times before its commit (the new key, the label, the registry
entry). A save that lands in between names the ID the store still has, so it is accepted, rightly. The registration does
not know of it and carries nothing; once its commit has landed, the log engine publishes only rows of the new ID. So in
a vault of this account's own the save stays on this device, and no sync sends it until the item is edited again. It is
not lost here, and nothing says so. It is older than the guard, no build syncs yet, and the carry it slips past goes
with the log engine, so it is not mended there (owner decision of 2027-01-01). The rule that closes it: *what a given-up
ID wrote is looked for in the rows, at every sync until it has been taken over, and never once at registration.* That
suffices because after the registration's commit the store takes no further row of the old ID. ADR 0011's change 5 owes
the test: a new item and an edit, each saved between the registration's look and its commit, both reach another device.

**The account row is written whole** by four writes that read it before their awaits: a registration, a password change,
following one made elsewhere, and the end of a move (the creation of the account and an enrolment have none to
overwrite). So each field is either guarded or kept by the store (`StoreChange.plan`), never taken from a writer that
did not mean to change it:

| Fields | What keeps another writer's change |
|---|---|
| `kdf`, `salt`, `unlockKeyID`, `wrappedKeyset`, `keysetVersion`, `credentialGeneration` | They change together, and the write names the keyset version it read |
| `deviceID` | The commit names the one it read |
| `migration`, `givenUp`, `emergencyKitConfirmedAt` | Kept as stored unless the change sets them by name |
| `accountID`, `personalVaultID`, `personalVaultKeyID`, `createdAt` | Nothing changes them |

Confirming the Emergency Kit writes its one field and not the row. After each of these commits the session reads the
account back (`VaultSession.remember`), and remembers only an answer that no other write of its own has overtaken. Only
a read that failed says nothing: one that finds no account says that it was erased meanwhile, and none is remembered.

**What the session derived from the account row goes before the first suspension after the commit that changed it.**
Whoever calls in between meets the new row with what was made from the old one.

| Derived from the row | What ends it |
|---|---|
| The evaluated registry | `remember` forgets it with the row. What may be kept afterwards: below |
| The Account Unlock Key | It names the row's `unlockKeyID`. What uses it with the row compares the two: enrolling quick unlock, and a registration, which then writes nothing and is made later |
| The key of the local records (§13.8) | Made for one device ID: a registration under another forgets it before `remember` and derives it again |
| The registry's anchor, in the Keychain | Not the row's: a change of credentials names its step there before the commit, and a reader settles it by the row it holds |
| The sharing state | Nothing in it is the device ID's or the credentials': ledgers, pins, other accounts' registries and markers are the account's. This account's own registry is asked for at each judgement |

**A view of the registry is kept only if the anchor it was evaluated from names no step unsettled**
(`VaultSession.registry`), so that it is always along the credentials of the row the session holds. A sync that read the
row before a password change can evaluate the registry after it, along the credentials from before: kept, that view
shows this device's own change as another device's, and after a lock the new password is refused, and the old one too.

- *Why the anchor and not the row.* Every change of credentials writes its step into the anchor before its commit, and
  only the anchor that follows the change no longer names it. So whoever evaluates along the old credentials after the
  commit has met the step: with the row from before, which cannot settle it, or with the row of now, where what settles
  it could not be read. Comparing rows would catch the first and not the second. An evaluation that began before the
  step is made again (`ownStepChanges`). The view is of no device ID, so a registration matters to it only by its rows.
- *Why not the count of changes* (`registryChanges`). A caller can read the anchor and the rows between two changes and
  meet neither. The count is for the rows, which a registration or an approval changes without a step.
- *Members' registries* are kept under the anchor the vault's chain gives them, move only forward from their pins
  (§8.10), and depend on neither the row nor this account's anchor. No other view is kept: a shared vault's judgement
  asks for this account's own each time.

*After an erasure* (`deleteAccount`) a write that returns late puts back neither the account nor the anchor, and no
keys, since the erasure locks; a caller that waited across it finds no account before it writes an anchor or a new
secret for the local records, and writes none. Two of the Keychain's items can still come back, where a call was already
past its last look at the lock: the state of a quick unlock being enrolled, which opens nothing without the key deleted
beside it, and the Secret Key a person typed in an unlock that runs while the account is erased. Neither is reported;
both belong to an account that is on this device no more.

## 7. Sync

### 7.1 Model: per-device append-only change logs plus snapshots

Each device appends **log segments** (envelopes of kind 4, each containing one or more item
versions or membership operations, signed with the account Ed25519 key and the device key, §7.8) to its
own stream `vault/<vaultID>/log/<deviceID>/<seq>`. No two devices ever write the same object, so
the transport never sees a write conflict. Periodically, the device with the lowest device ID among
those that wrote since the last snapshot writes a **snapshot** (`vault/<vaultID>/snapshot/<lamport>-<deviceID>`;
the device ID keeps two simultaneous snapshots from sharing a name) and older segments are
garbage-collected once every known device acknowledges the snapshot.

Merging: item versions carry a Lamport clock and device ID; the highest (lamport, deviceID) wins per
field group; losers are kept in the item's history (F7.4). §7.5 describes what milestone 3 built. Membership operations
do not travel in log segments: they are a signed chain of their own, beside the log (§8.2, §8.3).

### 7.2 Transport A: CloudKit (primary)

- Container `iCloud.<bundle>`; the private database holds the account header, the personal vault
  zone, and one custom zone per shared vault the person owns; the shared database holds zones
  others shared with them.
- Record types: `WWObject(kind, vaultID, keyID, lamport, deviceID, payload: encrypted bytes)`. The
  payload is our envelope, stored in `encryptedValues` so CloudKit adds its own iCloud-Keychain-based
  layer on top. Fields used for server-side ordering (`lamport`, `deviceID`, `kind`) are
  unencrypted but carry no secrets. (`CKRecord.Reference` cannot be encrypted and is not used.)
- Sharing: a zone-wide `CKShare` per shared vault; invitees are added by Apple ID lookup; the
  transport permission is `readWrite` for every participant (§8.1). The cryptographic grant
  (HPKE-wrapped VK) is a separate membership record, so transport membership without a wrapped key
  yields nothing.
- Engine: `CKSyncEngine` drives upload/download scheduling and push; our merge layer is
  transport-agnostic.
- Failure handling: `CKErrorUserDidResetEncryptedDataKey` / `zoneNotFound` means CloudKit lost its
  own key material; because our envelope is independently decryptable, the client re-uploads from
  local state (the behaviour Apple prescribes) with no data loss. `userDeletedZone` prompts the
  person. As decided on 2026-11-17, every one of these prompts the person first (§7.10).
- Observed cost: encrypted fields cannot be queried, which is fine because the change-log model
  only needs ordered fetches by zone.
- **As built** (`WatchwordAppleServices.CloudKitTransport`, milestone 3; not yet run against CloudKit, and not wired
  into the app): one custom zone, `Watchword`, in the private database for the whole account. Each object is a
  `WWObject` record whose record name is the object's name with `/` written `.` (an exact mapping both ways), with two
  fields: a plain, queryable `name` — no more than the record name says — and the bytes in `encryptedValues["payload"]`,
  or in a `CKAsset` (`payloadAsset`) above 512 KiB, since a record's own fields are capped near 1 MB. The `kind`,
  `lamport` and `deviceID` fields above are not written: the name carries them and nothing queries them. A record is
  saved only new, with `.ifServerRecordUnchanged`, so an existing one fails with `serverRecordChanged` (`objectExists`);
  nothing fetched is saved back. A listing queries `name BEGINSWITH` the prefix, fetching the name only, and follows the
  cursor for at most `maximumPages` pages, twice `maximumListedObjects` raw results and `maximumListedObjects` names,
  past which it is `listingTooLarge` and the sync stops (a store answering without end must not keep one running); a
  record counts only if its ID and `name` agree, and a read takes exactly one payload within the reader's limit, never a
  plain field. A missing or unavailable asset is `objectUnreadable`: that object alone is refused and its stream waits
  at it, so one record broken by A1 cannot keep this device from publishing. **The zone and the person's deletion:** the
  first create makes the zone, never a read, and listing or creating it marks it seen in a `SyncStoreMarker` on this
  device. A zone that is missing once seen was deleted (the person's "delete data" in iCloud settings purges it, and
  CloudKit then says only `zoneNotFound`), so it is `SyncTransportError.storeReset` for every operation, as are
  `userDeletedZone` and a reset encryption key; it is not recreated (one order aside, below) or read as empty by a
  sync, and only the person's choice to start again (`startStoreAgain`, §7.10) recreates it. What a missing zone means
  is the core's
  (`SyncStoreMarker.missing`): it was never created only where CloudKit does not say that it was deleted or reset *and*
  the marker can be read and says that this device never saw it: a marker that could not be looked for counts as seen
  (§13.8). **A zone is taken for deleted only if it is missing when asked after this device is known to have seen it**
  (`SyncStoreMarker.unlessNeverCreated`): of two first creates at once, or a first create and a read, one can miss the
  zone, the other make it and mark it, and the first then hear that it was seen. So an operation that missed the zone
  and hears "seen" is asked once more, and only a zone still missing is a reset; the second look never makes one. A
  listing marks the zone seen at its first page that answers, so one deleted between two pages is a reset too. One order
  is left in which a deleted zone is made again: a create misses the zone and hears "never seen", another operation then
  makes and marks it, the person deletes it, and only then does the first create make it (CloudKit has no save of a zone
  that asks whether it was deleted). Errors
  map to the transport's typed errors (`CloudKitErrors`): throttling with CloudKit's `retryAfterSeconds` (`rateLimited`,
  which `AutoSyncPolicy` honours within its bounds, §7.9), `quotaExceeded`, `notAuthenticated`, the network
  (`unavailable`); each stops a sync as being offline does, and the report says which (`transportFailure`). The
  transport reaches CloudKit through `CloudKitDatabase`, a seam over `CKDatabase` that `SystemCloudKitDatabase` only
  forwards, so every decision is tested against a fake. Not built: `CKSyncEngine` (pushes reach the app's
  `AutoSyncDriver` as remote-change hints), per-shared-vault zones and the shared database (milestone 4), and the
  manual integration workflow; an opt-in test runs the transport contract against a development container from a
  signed host (`WATCHWORD_CLOUDKIT_CONTAINER`). The re-upload after a reset that the failure-handling point above
  describes is §7.10: it is never automatic (that point's "prompts the person" holds for every kind of reset, a
  reset encryption key included), and its CloudKit half, `startStoreAgain`, is drafted with the rest.

### 7.3 Transport B: files (iCloud Drive or any Files-app provider)

- Layout mirrors 7.1 as files: `Watchword/<accountID>/vault/<vaultID>/log/<deviceID>/<seq>.wwe`
  and `.../snapshot/<lamport>.wwe`. Files are immutable once written (write to temp, then atomic
  rename), which removes the KeePass single-file conflict problem.
- iCloud Drive: ubiquity container, every access through `NSFileCoordinator`, an `NSFilePresenter`
  for change notification, and a reconciliation pass that lists the directory on each wake. An
  `NSFileVersion` conflict on an immutable file, or a second create that iCloud renamed, means one
  name was written twice. The transport resolves nothing: it hands the engine every copy, and the
  engine keeps what verifies (owner decision, 2026-11-17: "try to detect and merge them"; §7.5,
  "Conflict copies").
- Other providers: the person picks a folder with the document picker; a security-scoped bookmark
  is stored; polling on foreground and a `BGAppRefreshTask`/`NSBackgroundActivityScheduler` cadence.
- Sharing uses the provider's shared folder; members exchange public keys through the same folder
  (`members/<accountID>.pub`, self-signed) and verify fingerprints out of band as in CloudKit.
- **As built for iCloud Drive** (`WatchwordAppleServices.CoordinatedFileSyncTransport`, milestone 3; not yet run in a
  ubiquity container, and not wired into the app): the portable `FileSyncTransport`, whose rules (names, no links,
  sizes, create-once by hard link) run inside `NSFileCoordinator` accessors through its synchronous forms. A listing is
  a metadata-only coordinated read of the directory it walks; a fetch a coordinated read without changes; a create a
  coordinated write; a delete one for deleting. Its root is `<ubiquity container>/Watchword/<accountID>`, outside
  `Documents`. **A path is missing only when the file system says that nothing is there, in one look** (`FileItemKind`,
  which the device-local store uses too, §13.8): a second look, to see what a failed first one meant, saw what another
  first create had made in between, and refused the name. Whatever else kept it from looking is that object's own
  failure: `objectUnreadable` for a fetch, a create (which then never goes on to the move that could replace a file) or a
  delete (which looks at every file of the name, conflict versions included, before any goes, and then removes none), an
  unread copy for `fetchCopies`, and in a listing the object is
  still named. A folder that a listing walks and cannot look into is `unavailable`, since every object below it would
  read as absent; so that nobody can cause that by nesting folders until a path is too long, a listing does not descend
  below eight components, one more than the layout's deepest name has (one folder that cannot be looked into still does
  it: accepted, `06-adversarial-review.md` AB1). A file iCloud has not downloaded — a legacy `.<name>.icloud` placeholder, or a dataless or evicted file
  (`ubiquitousItemDownloadingStatus` `notDownloaded`) — is listed, fetched as absent after
  `startDownloadingUbiquitousItem`, and counts as existing for a create; absence is safe, as a stream waits at its gap.
  The download status is checked before the coordinated read, so a file known to be absent is not waited for, and
  again inside it, so one evicted in between is still read as absent. Each access gives up at a deadline (two minutes, counting only the wait for the grant; once the accessor runs
  nothing gives it up, so a process too busy to schedule its tasks cannot fail a granted access) or on
  cancellation and cancels its coordinator: a fetch so given up is `objectUnreadable` (that object waits, the sync goes
  on), a listing, create or delete `unavailable`. `SyncFolderPresenter` (`NSFilePresenter` on the root) turns changes
  into remote-change hints. **Conflict copies** (drafted with the rest; §7.5 has the rules and the reasons). One name
  can hold several copies: the file, each unresolved `NSFileVersion` conflict version of it, and a second create that
  iCloud renamed (`N 2.wwe` beside `N.wwe`; the portable `FileSyncTransport` attributes `N 2` to `N 64`, and nothing
  else, to `N`). A listing says which names hold more than the one file and how many copies (`listWithCopies`:
  the count of `NSFileVersion.unresolvedConflictVersionsOfItem` per file, and the renamed files the walk sees), and `fetchCopies` reads them
  all under one coordinated read, each within the reader's size limit, at most as many as the engine asks for. The
  transport chooses none and resolves none: it never calls `NSFileVersion`'s resolution, never renames a duplicate
  into place, and a plain `fetch` reads the current file as before. Only `delete` — the author collecting its own
  object, when the engine says it may — removes the copies with the object (`removeOtherVersionsOfItem`, the renamed
  files). The legacy placeholder of a renamed copy (`.N 2.wwe.icloud`) is attributed like the copy itself and
  counted once with it, and `fetchCopies` counts it unread and asks for its download; unattributed, a copy present
  only as a placeholder was seen by nobody, and its author collected the name with it unread (review finding R18). Not built either: other providers with a security-scoped bookmark, and their polling.

### 7.4 Sync while locked

Downloads and uploads of already-encrypted segments need no keys; merging into the item store needs
VK, so merge is deferred until unlock. The AutoFill extension works from the last merged state.

### 7.5 As built in milestone 3 (`WatchwordSync`, the portable half)

`WatchwordSync` imports no Apple framework: sealing, opening, signing and verifying reach it through the
`SyncKeyring` port, and field-level merging through the `RecordMerger` port, both implemented with fakes in
`WatchwordTestSupport`, so the whole engine — including the N-device partition simulation and the adversarial
suite "sync log" — runs under `swift test` on Linux. The production keyring, the persistent state store and the
app's conflict UI are described in §7.6, the account's own objects and enrolment in §7.7, the device registry in
§7.8, automatic syncing in §7.9 and starting again after a reset in §7.10; the CloudKit and iCloud Drive transports are in §7.2 and §7.3, built but not yet
run against iCloud or wired into the app (`03-implementation-plan.md`, milestone 3). One engine runs per vault; a vault's log carries its items, its
description (`vaultMetadata`) and its items' synced breach-check results (`scanStatus`, §13.9), each kind merged by
its own merger (`KindRoutingMerger`).

**Objects.** A transport holds `SignedObject`s: `"WWSO" ‖ version ‖ signature ‖ envelope`, where the envelope
is of kind `logSegment` or `snapshot`, sealed under the vault key, with the object's location bound into its
context (record ID = author device, record version = sequence number or Lamport time). So an object moved to
another name, stream, vault or slot fails before decryption, and the signature over the stored envelope can be
checked with public keys alone. The plaintext (`SyncPayload`) is a canonical binary list of record versions —
`StoredRecord`s, ciphertext still — and deletions, plus a vector: for a segment, the author's acknowledgement of
what it has merged; for a snapshot, what it covers. Object names reveal vault and device IDs, counters and
Lamport times to the transport; nothing else.

**Download** (no keys, §7.4). List the vault, fetch every snapshot not yet merged and every segment past what has been
merged, check each signature against the author named in the location, stage what verifies. A forged, moved or
damaged object is reported and skipped; it never stops other streams. An object in the device's *own* stream is
looked at more closely, because where its next segment goes follows from it: one that carries this device's *own*
signatures (`SyncKeyring.verifyOwn`: this account's key and this device's key, as this account's registry holds them)
raises its next sequence number; one shown not to be its own (not a signed object, other signatures, over the size cap)
changes nothing. In a shared vault "verifies here" and "mine" now coincide: another member could register a device under
this device's ID (S33), and such an object verified and was held aside in sequence (Z30), but the ID commits to this
account (§7.8, Z157) and another account's registry listing it counts for nothing, so only this account's keys sign
what verifies in this device's stream, and an object there that is not its own numbers nothing. A name alone never moves the number: anyone who can
create a file under the vault's prefix can list one (Z24). What cannot be told (listed and not there, unreadable, no key
to check with) holds publishing back (`SyncReport.ownStreamUnverified`) only where the device's state could be older
than its stream and the stream cannot show which numbers it used: when no object of the stream that is known to be
this device's is listed (one that verified as its own, or the one at the number its signed state last published).
Segments are collected lowest first, as a contiguous run of listed numbers that starts above what the device has
collected already (`SyncState.collectedThrough`, signed with the state, so a name planted in the collected range stalls
nothing, Z149), stops at the first number the listing lacks, and never takes the device's own genuine head (what it
published or verified as its own), whatever names are listed above it (Z135); so while one of a stream's segments is
listed none above it was collected, publishing then cannot reuse a number, and an unfetchable name far ahead mutes
nothing (Z31). A name shown not to be the device's own (junk, another's signatures) is evidence of nothing: anyone who
can create a file can list one. Without an own object listed, a device that has published in the vault (its signed
state says so) also holds back while a device still trusted says, by a snapshot's coverage or a segment's
acknowledgement, that it merged this stream further than the state's next number: a current state's head is listed
unless the store withholds it and nobody can have merged beyond it, so this is what an older state whose head is
missing from the listing sees (Z32, Z145). Only where the vault's log is collected (`maintainsLog`): a shared vault's is
not, so no number there was freed and creating at a used one is refused; there the clause guarded nothing, and a
member's acknowledgement with the device's head deleted held it for good (Z154). It is read from the state as it is now, so the head listed again, or the
claimant revoked, ends it; it never moves the numbering. A device that never published is held by nothing but an
undecided name: a claim about a device that never wrote, which an honest device that merged it carries on in snapshots
of its own, held it for good (Z139), and so did one junk name where the claim pointed (Z145). The price: a state lost
altogether (nothing signed survives) whose head the store makes unusable can reuse a collected number, as Z32 and Z135
record.

**Merge** (needs the vault key). Staged objects are verified again (the staging area is in the local file, which
A8 can edit), then checked and opened in the order kind, context, AEAD, payload. Each stream is merged strictly in
sequence; a missing or rejected segment stops that stream (`SyncReport.waiting`) rather than being skipped, unless a
merged snapshot already covers it. Before any entry is applied the whole payload is checked: a segment carries only
its author's versions, every record envelope's own context must match the entry carrying it (no record swaps inside a
validly signed segment), and acknowledgement and coverage values must be plausible sequence numbers. Then, per record
(PRD F7.4, F7.6, F7.7):

- A version the device does not have is stored.
- Two different versions go to the merger, which opens both and calls `ItemMerge.merge`. Each item attribute and each
  field (`ItemGroup`) is a multi-value register: every value carries a `GroupStamp` — who wrote it and the
  `VersionVector` of everything that writer had seen — so the merge can tell an edit made *after seeing* another
  (which replaces it) from a concurrent one. Concurrent values of the same group are all kept: one is shown, chosen
  the same way on every device (a deletion first, then the later revision), the others are kept in `Item.conflicts`
  until the person chooses (`ItemMerge.resolve`); an ordinary edit of the group settles what is shown and moves the
  others to `Item.retainedValues`, still kept. Identical concurrent values are one value. The version vector records
  edits only, never the versions that carry merge results, so devices that merged the same edits hold the same state.
  Notes are a line-level sequence CRDT (`NoteText`, an RGA over lines): concurrent edits to different lines all
  survive, and two edits of the same line both appear. Histories are unioned, never shortened by a merge. The order
  of the fields is a last-writer-wins register of its own (`Item.fieldOrder`, stored, so a field removed and brought
  back returns to its place); it holds no field's contents, so of two concurrent reorders the later stands. A
  resolution records what the person had before them (`Item.discards`), so the values it discards stay discarded
  when a copy that still holds them is merged in. Every part names the write that made it — a line's removal
  (`NoteLine.removedBy`), a history entry (`ItemHistoryEntry.writtenBy`) and a discard (`ItemDiscard`) as values do
  by their stamps — which is what lets a shared vault's judge tell a late write's work from anyone else's (§8.10;
  review findings S32, S43); one that names none is read as the work of the row carrying it. The merge is a join — commutative, associative and idempotent, so
  the same versions in any order, grouping and number give the same item — and every edit contains the version it was
  made on: an item is a state-based CRDT. `10-sync-correctness.md` states the model and the argument, component by
  component, and how it is checked (random histories, every small history, and arbitrary metadata). The merger
  answers keep, adopt, or a new version above both, and the commit names the local row it read
  (`StoreChange.expectations`).
- Sync metadata is a claim by whoever wrote the record (an account device, or from milestone 4 a vault member, A4),
  so every record is read the same bounded way before it is merged (`ItemState.init`, `10-sync-correctness.md` §6):
  no count in it may exceed the record's own version, a value filed under a group it does not belong to is not read,
  and repeated identifiers are joined rather than chosen from. The laws above hold for any metadata, not only for
  honest devices'.
- Moving to the trash is the `trashedAt` group, so trashing and a concurrent edit give a trashed item that contains
  the edit. A permanent deletion is a tombstone carrying an *erasure summary* (`ItemErasure`): the version vector of
  what its author had seen, the version of the row erased, the erasing device and when that row was last modified. A
  version it covers is erased; a version holding an edit its author never saw is kept, in the trash, with that edit
  as its last version and `keptAfterDeletion` set — on the deleting device as on every other. To such a version the
  deletion is *a write by the deleting device at the tombstone's revision* (`ItemMerge.settle`), the same on every
  device, so devices that kept the same edits hold the same item; a restore made after it supersedes it and is not
  undone when the tombstone is met again, and one made without seeing it stays beside it as a conflict. Erasing a
  covered version whole is the one step that is not a join (an item is never split); `10-sync-correctness.md` §5
  says what holds instead: no edit the erasure had not seen is ever lost, and devices cannot end up different.
- A record can be erased more than once, on devices that had each seen something the other had not; a device
  remembers the *join* of every erasure of a record it knows (`RecordMerger.joinErasureSummaries`), stamped with the
  later of their stamps, and judges a version against that, so which erasure arrives first decides nothing. For items
  the join is the set of the deletions (`ItemErasures`, set union in one canonical encoding), not one erasure standing
  for both: a version is erased when the deletions had, between them, seen all of it, and otherwise each deletion is
  its own write as above, so no deletion is credited with what another had seen and a device that learned of them in
  either order holds the same item. A device publishes its own deletion even when it already knows a later erasure of
  the same record by another device: that one's author may have seen less. The same holds for its own earlier
  erasure: the person may delete a version that erasure kept, and a kept version keeps its own number, so the second
  deletion's stamp can be the lower. A pending deletion counts as published only once this device has published a
  deletion of the record at or after its stamp *and* the join it holds already contains everything this one had seen.
  An erasure a device already holds is not applied to its local version a second time (a later snapshot may carry it
  again): it erased the version or the version was kept, and applied again it would put back in the trash an item the
  person has since restored. Only a reconciling sync judges again. The engine passes the merger the joined erasure's
  stamp, which depends on the erasures alone (a record's versions climb with every merge; its edits, which are all a
  summary names, do not): a summary naming a row above it is not believed (review finding Y28), and a version kept is
  written above that stamp and the row, at a version of the keeping device's own — the item it holds is the same on
  every device.
- The 30-day purge (F1.5) removes only what the person who trashed an item had seen, as a deletion does, and never
  splits an item: it skips one kept after a deletion, one whose `trashedAt` group holds a conflicting restore, and one
  whose version vector holds an edit the trash's `GroupStamp.seen` does not (`Item.isTrashedByPerson`, F7.7). Those
  stay in the trash until the person restores or deletes them; moving one to the trash again makes it theirs. The
  Trash screen (§15) names a date for the purge's items alone.
- Versions above 2^62, or more than 2^20 above the vault's highest, are quarantined rather than merged (review
  finding U5) — and kept in the sync state store until the person discards them (F7.7). The jump is measured against
  what the pass has merged, not against where the device stood when it met the version: what a pass refuses as out
  of reach is tried again, lowest first, once everything else in it is merged, since a log is read one stream after
  another and a segment in record-ID order. A device that holds nothing of the vault (and has no judge) takes the
  snapshots it starts from as its baseline, held to 2^62 alone: it has no history to measure against, and each is
  the state of a device of the account that accepted every version in it (Z25). The list of what is to be tried again
  lives in memory, so the state saved meanwhile says a retry is owed (`SyncState.retryUnfinished`, signed with the
  rest), and a sync that finds it set (a lock or a crash part-way) replays the log (Z33). A retried entry that does
  not merge stays in the quarantine and stops nothing else (Z36).
- A record whose ID a record of another vault holds on this device is kept aside alone (`SyncReport.collided`); the
  other vault's row is not touched and the object and its stream are merged (Z22). The local store keys records by
  (record ID, kind) across vaults; keying them by vault as well is tracked.
- The quarantine is capped: 2,048 entries and 64 MiB per vault, 512 and 16 MiB of them for the versions any one
  device wrote. Past a cap a version is not kept on this device and the report counts it
  (`SyncReport.quarantineFull`, Z27); an entry already kept is found by lookup, never by reading the quarantine. Which
  devices' versions found no room is remembered in the signed state (`SyncState.quarantineDropped`): while one of a
  trusted device's is there the device writes no ordinary snapshot, and once the quarantine has room for every one of
  them again the log is replayed to offer them again (Z38). Like any replay, that offers again what the person
  discarded. A version the store itself refuses (its lookup digest is not keyed, and entries crafted to share it crowd
  it) is such a drop too (Z141), but the caps have room, so a replay at every sync would drop it again: the state notes
  how many entries the quarantine held then (`SyncState.quarantineCrowded`), and the log is offered again only once it
  holds fewer, which the person discarding entries brings about (Z147). Meanwhile the snapshots stay withheld, since one
  would cover a version kept nowhere. Sizes from the file are summed without overflow (Z39), and each is judged before
  it is summed: one no entry can have (negative, past the most that is counted, or not an integer) makes its device's
  share full, whatever the device's other entries hold, and never makes counting fail, which would stop every sync that
  counts (Z297). A full share is past the vault's cap too, so the whole vault's quarantine reads as full: no device's
  version is kept aside in it, each one left out is counted and remembered as above, and the log is replayed for them
  only once the person has discarded the entry with that size. They cannot while a row of any vault's quarantine does
  not read as an entry, since listing what is held aside then fails for all of them (reported): the quarantine stays
  full, and what was left out stays out. A size an entry could have is believed: the rows are not signed (Z37). The
  migration to this table (schema version 3 of `sync.sqlite`) carries every row of the earlier one, whatever its rowid,
  a page at a time and in order, before that table is dropped (Z298), entries past the cap on one digest included: the
  cap is for what is added.
- Every one of these caps is for what the log offers. A version that a shared vault's take-out removes from the record
  store is under none but the store's on a digest, and not under that one if a device of this account wrote it or no
  segment recorded here carried it (`SyncStateStore.quarantineTakenOut`; §8.10, Z299).
- A version found in the log under this device's own name counts as published only if it is the row the device
  holds, and a deletion only if it is this device's own, pending or published at that stamp, never because no row is
  held (Z29, Z35, Z138); otherwise the row is published again.

This is the monotonic check of §5: an older version, replayed by the store or found in an old snapshot, can never
displace newer values, because a value is only ever replaced by one written knowing about it.

**Publish.** Every row this device wrote that is newer than what it last published, and every pending deletion,
goes into the next segment of its stream. Deletions exist only when the session makes them
(`DeletionRecordingStore` records them as it commits them, with the row deleted, so the erasure summary can be made);
a row that has merely gone missing from the database is damage, repaired by a reconciling sync, and is never
propagated as a deletion. A row that came back while its deletion was being made is settled against the deletion
before publishing. Objects are created, never overwritten, and the next sequence number is never below the highest
object of this stream on the transport that carries this device's own signatures (Z30), and publishing waits where
the state may be behind and the stream cannot say how far (above), so a device whose state was rolled back never reuses
a collected number. It comes from nothing else: not from a listed name (Z24), not from another account's object in a
shared vault (Z30), not from a staged row (the staging area is a local file, Z39), and not from a snapshot's coverage
of this device's own stream beyond what the stream can have got (Z21); with one exception, in a vault whose log is kept
whole (a shared vault): where a device of this device's own account, not revoked, says by a snapshot's coverage or a
segment's acknowledgement that it merged this stream at or past the next number, this device publishes above that
claim (`SyncConfiguration.ownStreamWitnesses`, `push`; never saved unless published, so a claim a revocation discounts
moves nothing for good). Its state is older than what it published (a restored backup, A8), and those numbers have been
taken out of the store (a member with delete access): published there again, a device that merged them would never
read it (round 5's L-M2, Z159). The numbers between are not counted as merged: what this stream holds there is merged
in sequence once it is listed (a listing that lagged, Z163), and the stream waits at the first missing one meanwhile.
Another account's word moves nothing (Z154). A number beyond 2^48, which no reader
lists, is never written at (`SyncReport.ownStreamExhausted`). An unsigned object squatting at exactly the next number
stops this vault's publishing while it is there, reported at every sync (`ownStreamConflict`) with nothing marked as
sent; passing it needs a skip the author signs and readers honour, which is open. In a shared vault the same holds of
an object there that another member signed: device IDs commit to their account (Z157), so it verifies nowhere, like
junk, and the device stops at it, reported, with the account that signed it named
(`SharedVaultSyncReport.ownStreamSquattedBy`, Z164), until it is gone. While it waits, any edit the device makes in
that vault holds back the deletions it publishes in every vault, Personal included (Z44): nothing is lost, and nothing
is deleted elsewhere. Z30 and Z137 used to stage such an object and step over
it, which bought nothing against a member able to create files, who can write junk at that number as well, and cost
the inference of Z46 to Z155 about whose a stream was; a member who can do it is an A1 there. A segment of a member
whose writes never count, in that member's own device's stream, is still passed over in sequence keeping nothing
(Z137). `SyncReport.ownStreamSteppedOver` (Z146) stays as a defence: no object that is not this device's own can be
admitted in its stream now.

**Conflict copies** (owner decision, 2026-11-17: "try to detect and merge them"). A provider can hold more than one
copy under one object name although objects are created once: iCloud Drive keeps both when a name is created twice
before it has synced (an `NSFileVersion` conflict, or the second file renamed `N 2.wwe`, §7.3), and whoever holds the
store (A1) can manufacture either. Until this was built the transport refused such an object and its stream waited at
it for good. Now the transport says what it holds and the engine decides, as for everything else:

- *The port.* `SyncTransport.listWithCopies` is `list` plus, for each name the provider holds anything besides the one
  current object under, how many copies it holds in all; `fetchCopies` returns their bytes, the current one first, at
  most `maximumCopies` of them and each within `maximumLength` (a copy over either bound is counted in `omitted`, not
  returned, and never fails the call; one that cannot be read *now*, a conflict version or renamed file iCloud has not
  downloaded or a read that failed, is counted in `unread`, asked for where the provider allows it, and never taken
  for examined: R11). Both default to `list` and `fetch`, so a transport that cannot hold two copies
  (CloudKit saves only new records) implements nothing. `delete` removes every copy under the name. There is still no
  "update", and no call that resolves a conflict.
- *Each copy is checked alone, in the existing order.* Identical bytes are one copy. At download: the container, the
  envelope's kind and context against the name (they need no key, so a genuine object of another name planted as a
  copy is junk before any signature is looked at), then both signatures over `name ‖ 0x00 ‖ envelope` against the
  registry (§7.4). At merge, again for every staged copy: kind, context, the signatures, the AEAD, the payload, its
  location, and every entry's own context. Unsigned junk therefore costs one container parse and at most one
  signature check, and is reported (`SyncReport.copiesRefused`); it is never staged.
- *No copy verifies:* the object is refused alone, as a damaged one is (`SyncReport.rejected`, the stream waits at
  it), and the sync and this device's publishing go on. It is never `unavailable`.
- *Exactly one verifies:* it is used, whichever copy the provider calls current. A junk "current" file in front of
  the genuine object, or junk beside it, changes nothing.
- *Several verify:* the same device signed different bytes under one name, which an honest device does only after
  its state was rolled back (a restored backup, A8) and it wrote again before it had seen what its earlier self
  published. In a vault of one account the engine **merges every verifying copy**: the position holds a set of
  payloads, and the entries of each are applied through the same per-entry path as any segment's. This is sound
  because nothing about applying an entry depends on its being the only one for its stamp: the item merge is a join
  over arbitrary states (`10-sync-correctness.md` §3, §6), so the copies in either order, once or again, give one
  item; two copies may carry the same record *version* by the same device with different contents, and then the
  rows differ in bytes at an equal stamp, which the engine has always sent to the merger rather than treated as "the
  same" (only byte-identical rows are); two tombstones with one stamp and different summaries join
  (`joinErasureSummaries`). It is exactly as sound as a rolled-back device already was without a name collision: the
  two writes under one revision are both kept, and the stated limit of `10-sync-correctness.md` §8 (C1) applies — a
  write that had seen the first is taken to have seen the second. Nothing new is lost by merging; refusing would
  lose the reach of one copy's edits for good.
  - *Sequence.* A stream is still merged strictly in sequence. A position with several copies is one position: all
    its copies are checked and opened before any entry of any is applied, and if one that verified at download does
    not open (a key not yet held, say) nothing is applied and the stream waits there, so the position is never passed
    with part of what it holds.
  - *Acknowledgements.* A segment's vector lets other devices collect their segments, so of several copies the engine
    records the pointwise **minimum**: only what every copy acknowledges.
  - *Snapshots.* Several verifying copies of a snapshot are each merged, and the coverage recorded is the pointwise
    **maximum**: coverage says "the effects of these segments are in the local store", and once every copy's entries
    are applied that holds for each copy's vector.
  - *A copy found late.* A device that merged a position before a second copy appeared never fetches that position
    again, so the listing's count is what tells it: a name whose count differs from the one remembered for it
    (`SyncState.examinedCopies`) is examined again, and its verifying copies are applied *late*, with no change to
    `merged` or the acknowledgements. That is the application of a stale snapshot's entries, which the engine already
    does for every listed snapshot: idempotent, and unable to displace anything written knowing more.
  - *The author hands on.* A device that finds its own stream forked (several verifying copies of one of its own
    names) cannot assume any other device saw both. It owes a snapshot of its own (`SyncState.handOnOwed`), as a
    device owes one for a revoked device's work (below): everything it holds, which now contains both copies. Until
    that snapshot is written it collects nothing.
- *Shared vaults refuse several verifying copies, explicitly* (`SyncTransportError.conflictingVersions` as the
  rejection's reason; the stream waits, as before this was built). A write cut is a chain of segment digests per
  device (`SyncWriteCut`, `SharedStreamIndex`, §8.10): one digest per position. Two verifying copies of one position
  are two chains, and a member whose device signed both could show one to the administrator taking the cut and the
  other to everyone else; which writes are inside the cut would then depend on the copy a device happened to read.
  Nothing here can show that sound, so it is a limit, not a guess: the position is refused until one copy is left (a
  member of the vault, or the provider, removes the other by hand), and a second copy found late at a position
  already merged is reported and not applied. One verifying copy among junk is used in a shared vault as anywhere.
- *Nothing is resolved on the provider; the decision is remembered locally.* Removing a copy deletes bytes another
  device may not have read, and only the engine of a device that has merged a copy knows it is safe to lose there;
  so no device removes another device's copies, ever, and no device "picks a winner" on the provider. Each device
  remembers per name the number of copies it has examined, and looks again only when the provider's count changes,
  or at every sync while one of them could not be read (`unread`); its author does not collect a name of its own
  whose copies it has not examined in full (R11), since `delete` removes every copy. A name whose copies were unread
  when last examined (`SyncState.unreadCopies`), at whatever count is listed now, is examined after every other name,
  so copies that never become readable, honestly or because A1 withholds them, cannot spend the bound ahead of a late
  fork (R17); those names take turns, least recently examined first (`unreadCopiesExamined`), so each is examined
  again within a number of syncs bounded by how many there are (R19). The iCloud adapter asks for a conflict
  version's contents once the copies' read has ended (a detached coordinated read of the version's URL, bounded by
  its own download deadline), once per version while that request waits and at most `PendingDownloads.capacity` at a
  time (R20).
  The copies go when the object goes: its author collects it under the usual rule (every other stream acknowledges
  the position, a listed snapshot covers it, and it is not the stream's newest), after its hand-on snapshot, and the
  transport's `delete` then removes every copy under the name. Junk copies beside another device's object stay until
  that device collects it.
- *Bounds* (`SyncConfiguration.maximumCopiesPerObject`, 16; `maximumCopiesPerSync`, 512). At most 16 copies of one
  name are fetched, each within the object size limit; more are counted (`SyncReport.copiesNotExamined`) and not
  read. Once one sync has fetched 512 copies of flagged names it looks at no further name's copies (the name it is on
  is finished, so the most is 527), and half of that is kept for names already merged, so that junk under names a
  device still waits for, examined again at every sync, cannot keep a late copy from being read (R13): a flagged name the stream needs is fetched as its current file alone, as before
  this was built (its other copies are examined by a later sync, late), and already-merged names wait for a later
  sync. **Not in a vault with a judge** (V59): there one copy of a fork fetched alone was staged and merged, though
  every member that examined the name refuses it, so members could merge different objects at one position. Such a
  vault leaves the name unfetched (`SyncReport.copiesLeftUnfetched`) and its stream waits there for a sync with the
  budget to examine it whole. Nor does it stage a name it examined and could not read whole, one copy verifying (V61):
  a copy listed and not readable yet (an iCloud conflict version not downloaded, or A1's `.N 2.wwe.icloud`, R21), or
  one past `maximumCopiesPerObject`. Staged alone it was merged, and every member that read the other copy refuses
  the name, V59's harm by another door. It is refused for now (`objectUnreadable`, which the sync summary counts as a
  refused object), its stream waits, and every sync examines it again, the iCloud adapter asking for the version,
  until one reads it whole; a copy that never becomes readable stops the stream as a withheld object does (R17).
  Flagged names come after the rest, those at the next position of their stream first, then the others (snapshots,
  later positions), each group by name (V64: it was the order of a set and a dictionary, different in every
  process), so a genuine name a stream waits on is passed over only while 16 or more other streams, ahead of it by
  name, hold copies at their next positions, which an honest household's forks do not reach and A1's junk under
  authors of its own does: a liveness residual held as R17 is (A1 can withhold the object outright), with nothing
  merged from the name meanwhile. So a flood of copies costs a bounded number of reads and signature checks per sync,
  stalls no stream whose current file is genuine (outside a vault with a judge), and cannot stop this device publishing:
  rejections are per object. What the bound gives up is a genuine copy hidden behind more than 15 planted ones, or a
  count that A1 keeps equal while swapping copies; A1 can delete that copy outright, so this is withholding (Y7), not a
  new capability. Copies of the account's own objects, and of the sharing objects, are not examined: those are named by
  their digests or written once per device, and are read as their current file.

**Record kinds a reader does not know** (ADR 0009, review finding N7). Every kind is critical or ignorable by its raw
value (`EnvelopeKind.criticality(ofRawValue:)`: 10 to 127 ignorable, everything else critical; `scanStatus` is the first
ignorable kind), so the kind byte, bound by the payload's AEAD and signature and by each record envelope's own context,
is also its criticality and cannot be flipped alone. An entry of a critical kind the engine does not carry refuses the
object: the stream stops there and skips nothing, the object stays staged, and `SyncReport.requiresNewerVersion` asks
for an update. An entry of an ignorable kind it does not carry is checked as far as it can be without the kind (its
author's, a positive version, its envelope's header naming the same kind and key), kept byte for byte in the stash
(`SyncStash`) with the device whose object carried it, and the stream merges on; the first engine that carries the
kind processes what was kept, through every context check and the kind's merger, without downloading it again (a
shared vault replays its log, for its judge). The stash is a row of its own in the state store, written once per sync;
`SyncState.stashUnsaved`, saved with each merged segment, makes the sync after a crash replay the log rather than
trust a stash that may lack entries. It holds at most 4,096 entries and 4 MiB per vault, 2,048 and 2 MiB of them from
any one device's objects; past a cap an entry is dropped and its kind recorded against that device, the stream still
merges, and the version that learns the kind replays the log, which still holds it. A row that does not parse (only
ignorable kinds, bounded lengths and counts, within the engine's caps) is dropped and rebuilt the same way. What a
revoked device carried is forgotten, as its objects are no longer read, except its own versions from its own stream,
which nothing else carries: those are kept, across a replay too, and hold nothing back. A device holding entries
carried by a trusted device writes no ordinary snapshot (below).

**Snapshots and garbage collection.** Once the segments not covered by a snapshot reach a threshold (never less
than twice the number of streams, so the acknowledgements a snapshot causes cannot trigger the next), the lowest
active device writes one; any device steps in once four times the threshold is reached. A failure elsewhere in the
sync never stops this. Every device merges *every* listed snapshot, not only the newest — its entries too, even when
its coverage holds nothing new, because merging is idempotent and a snapshot can carry what no accepted segment does
(below) — and continues a stream from
the highest coverage any of them has when its next segment is missing. A device deletes its own segment once every
other known stream has acknowledged merging it and some listed snapshot covers it, always keeping its newest; it
deletes one of its own snapshots only when another listed snapshot covers everything it does. A snapshot's contents
are trusted only as far as their signature: existing devices never delete anything because a snapshot omits it.
Only a device that read everything a trusted device carried to it writes an ordinary one (`SyncReport.snapshotWithheld`
and `snapshotWithheldBy` otherwise, ADR 0009): a snapshot from one that kept entries aside would cover their segments
without being able to carry concurrent versions of one record, and once those segments were collected a device that
reads the kind would never see what it left out. The same holds for a version kept in the quarantine instead of
merged (an implausible jump, a join that does not fit in one record, a colliding record ID): its segment counts as
merged, so while the quarantine holds a version a trusted device wrote, the device writes no ordinary snapshot either
(`snapshotWithheldForQuarantine`, Z26, which the summary words, Z37), until the person has discarded what was kept,
nor while a trusted device's version found no room there (Z38). A snapshot's coverage of the
reader's own stream is believed no further than that stream can have got (Z21). The snapshot a device owes for a
revoked device's work is written
all the same, with coverage only of revoked devices' streams, which nobody reads or collects, so it hands that work on
and makes nothing collectable.

**Reconciling** (`sync(reconcile: true)`) forgets everything but pending deletions and the erasures it has merged,
and replays the log. On a healthy device it changes nothing; on one whose file was rolled back it restores the newest
versions. A shared vault's engine, which has a judge and a whole log, rebuilds the erasures from the log as well
(§8.10, S40). A replay is begun only with the log's listing in hand and no sign that the store was reset; otherwise
it is postponed and the state kept (`SyncReport.replayPostponed`, §7.10), since forgetting what was published and
merged in front of a log that is gone would publish every row again and rebuild nothing.

**Revoked devices.** The keyring tells the engine which devices are revoked (`SyncKeyring.retiredAuthors`, §7.8).
From then on the engine does not read their objects at all (`SyncReport.retiredObjects`; staged ones are dropped
unmerged), does not wait for their acknowledgement before collecting garbage (review finding Y6), never waits for
them to write the next snapshot, and stops publishing if the revoked device is itself. What the revoked device
wrote *before* is not lost: a device that had merged any of it that no trusted device's snapshot is known to cover
writes one snapshot of its own, which every other device merges, so an edit made on a phone before it was lost
and received by only one other device still reaches the rest (PRD F7.7), and the devices converge although each
stopped reading the lost device's stream at a different point. The price is stated in §7.8: something a revoked
device wrote after its revocation, but before some device learned of it, is handed on by that device like the
rest.

Known limits, tracked in `06-adversarial-review.md` §H: the store can withhold objects (reported, not prevented); an item's history
lives in its record and is never pruned (F1.4), so an item edited often enough to reach the payload limit (SEC9)
refuses further edits until history moves to records of its own; and a snapshot may attribute versions to any device (its author is
trusted for the vault, so this is an insider's capability). From the audit of the merge (Y36; Y28, the
tombstone's version, Y29, Y30 and Y37 are fixed): the engine does not refuse to publish an over-long erasure
summary (the merger no longer writes one). A version whose merge with the local one is over the payload limit is
quarantined, the local version kept, and the stream goes on (Y37). The session refuses a draft made from another
version than the one stored (`VaultError.versionConflict`, Y29, Z285), and every read it hands out, the UI's included, is
`ItemMerge.canonical` of the decrypted item (Y30).

### 7.6 As built in milestone 3 (the vault side, on a Mac)

**Keyring.** `VaultSession` is the production `SyncKeyring` and `ItemSealer`, through `VaultSyncAdapter`, which
holds the session and never a key: every call goes back to the actor, which throws `SyncKeyringError.locked` once
`lock()` has zeroised the keys. Segments and snapshots are sealed with `RecordCipher` under their vault's
current key, in the context `SyncObjectLocation.envelopeContext` gives; items with the same code path as a save.
Every object carries two signatures, domain `logSegment`, over `name ‖ 0x00 ‖ envelope` (`0x02 ‖ account signature
‖ device signature`): the account's Ed25519 key and the writing device's own key. The envelope already
binds the location, but only once the vault key opens it, so binding the name into the signature also refuses a moved
object at download, while locked. `verify` accepts an object only from a device the registry (§7.8) holds as
registered and not revoked, for a vault of the account, with both signatures verifying — the account's against the
keyset's own public key while unlocked and the Keychain copy (`accountSigningKey`, §6) while locked, the device's
against the key the registry gives for it. The registry is evaluated from public keys, so this is the same check
locked and unlocked. With no account key or no registry to trust, every object is refused (`trustedKeyUnavailable`,
so the report says why) rather than trusted, and the next unlock or sync restores them. The keyring signs only as
its own device, and another device signing in its stream is refused by everyone else.

**Vaults.** `VaultSession.syncAll()` syncs the account's own objects first (§7.7), then runs one engine per vault
in the directory — deleted vaults included, so that what a deletion had not seen still arrives — and returns an
`AccountSyncReport`; `sync()` returns the vaults' reports added up. While locked each engine only downloads. The
same holds, unlocked, while this device is not registered, has been revoked, or has seen a password change it
has not been given (§7.8). A sync decides once, before any vault, whether it may write (`mayWrite`), so one begun
locked only downloads to its end whatever an unlock does meanwhile. A decision made once is not enough while its inputs
are read before awaits (Z253): the account was read at the sync's start, and an unlock that installed the keys before
the decision, while registering a store restored onto other hardware as a new device, left the sync deciding as the
earlier ID, still active with no move recorded, and writing under it while the unlock made the move. So `mayWrite`
also needs a key for the sync's device ID on this installation, read as the last await before the decision (a restored
store has none for its earlier ID, and never gets one back), and no registration under way. That read keeps a failure
apart from an absent key (`ownDeviceKey(of:)`, Z265): only a key the Keychain says is absent registers this
installation as a new device, and either makes the sync a download. An unlocked sync held back by the key alone says
which (`AccountSyncReport.ownDeviceKeyWait`: the key could not be read, or the device is still registering), worded as
such and never "when you unlock" (Z264). A move pending leaves it unset and is said by its own notice and, unlocked, by
the headline (`movePendingWhileUnlocked`: applied once the device has finished moving its sync records, Z271). A store
that was reset (§7.10) is said first in the headline, over either, since such a sync downloaded nothing, with the key's
or the move's notice beside it (merged so at round 25); a reset only suspected is asked about by the next sync that may
write. A download remembers what it learnt of conflict copies in the vault's state (§7.5), but each vault state, stash,
released deletion and chain row the sync signs goes through what the sync began with (`SyncStateWrites`: the device ID,
the lock epoch, and that it began as a writer), checked synchronously before its signature (this branch's V66; PR #23's
Z253, Z256 and Z257 are the same mechanism, ported under the same names and extended to the release, the carry and the
chain row). So a sync that outlives a lock, an unlock or a new ID saves none of what it loaded for the old, and the
download-only pass of a sync that did not begin as a writer saves no state (`savingState: stateWrites.permitted`). The
epoch clause carries the other two across the awaits between a check and the store's write (Z255). Its cost: a lock and
an unlock between a push's create and its save leave the segment published and the state unsaved, so the next sync
reports its place taken (`ownStreamConflict`) and holds deletions for that sync, and the one after recovers, nothing
lost (V66, Z257). An unlock that registers a restored device and makes, or waits for, its move during a sync begun
locked finds every vault's state as it left it (Z249, Z253; `lockedSyncAcrossTheUnlocksRegistration` lands the unlock
after the decision, `lockedSyncDecidesOnTheAccountAfterItsAwaits` before it, and
`lockedSyncWithAnUnreadCopyAcrossTheUnlocksRegistration` leaves a copy unread, which is what makes the download save
here).

**Merger.** `ItemRecordMerger` (in `WatchwordSync`, portable) is the one `RecordMerger` for items: it opens both
versions through an `ItemSealer`, checks that they are versions of one item, calls `ItemMerge.merge` and seals the
result through `ItemMerge.written`; it settles versions against erasures with `ItemMerge.settle`. The app
and the simulations run the same merger; only the sealer differs (`VaultSession` or `FakeSyncKeyring`).

**Saving.** Every write is stamped through `ItemMerge.stamped` with the version the vault assigns, ignoring whatever
sync metadata the caller passed, and is committed conditionally on the row it replaces (`StoreChange.expectations`):
the actor is re-entrant, so a merge can store another version while a save waits, and the save then fails with
`versionConflict` instead of overwriting it. With sync configured, the session's own deletions go through
`DeletionRecordingStore`; the engine writes to the base store, so the deletions it applies are not published again.

> A decision applies to what the person was shown, and a commit to the row it was decided on. Anything else the store
> holds by then is left as it is, the call fails with `versionConflict`, and the screen reads again.

A tombstone covers everything its author had seen, and a choice between conflicting values discards every other one, for
good and everywhere: so the session must not see more than the person did (F7.7). What a screen showed is a
`ShownItemVersion`: the item's ID, its version number *and* its clock, because two devices can write the same number, one
device can merge different edits under it, and a shared vault's take-out can put such a row in another's place without a
higher one (§8.10). The clock is what a tombstone says its author had seen, so two items alike in all three would be
deleted by the same tombstone. The session compares it with the item it opens, and the commit names the row that item came
from (`RecordExpectation.row`, §6). `DeletionRecordingStore` makes the tombstone from the row the caller names and never
from one it reads, so no other row can be signed for. In a vault of one account a row is only ever replaced by one with a
higher number, so nothing is refused there that was not before.

| What is decided | What the person was shown | Compared | Left, and why |
| --- | --- | --- | --- |
| `deletePermanently`, `restore` | the item | version and clock | |
| `trash` | the item | version and clock: the purge deletes, 30 days on and with nobody asked again, all that this write had seen (`Item.isTrashedByPerson`) | |
| `resolveConflict` | the values to choose from | version and clock | the Trash, chosen, is dated now and not when the item was first put there: its 30 days start at this choice (F1.5) |
| `save`, `saveCredentialItem` | the item the draft was made from | version and clock, from the draft or the item the request read; a draft that has a version is of an item somebody stored, and with that item gone, deleted or moved to another vault, it is refused (`itemNotFound`) | only a draft of version 0 makes an item. The editor then goes on from the item as it is now, with another draft made from that one (§15); the refused draft is never given its version or clock |
| an earlier value put back (`ItemDecisionModel.putBack`) | the item, and one field as an earlier version of it held it | as `save`, which it is: the draft is the item shown with that field changed | the value it replaces is in the history |
| `purgeExpiredTrash` | nothing now: 30 days ago or more they trashed the item they were shown | the row opened to find it expired | an item holding an edit its trash had not seen is not purged |
| `deleteVault`, `removeLocalCopies` | how many items, or how much unshared work, there is | the count; then the rows counted | an edit merged before the count is in the count, not shown |
| `move`, `copy` | what the move would hide or resemble (`TransferConcern`) | the concern; then, for a move, the row copied and the trashed row just written | |
| an import's merge | the additions, one by one | nothing: it adds to the item as it is, and removes nothing | |
| `discardQuarantined` | the versions themselves | the versions, whole | |
| `setArchived` | the item | nothing: it applies to the item as it is | it sets one attribute, nothing reads its stamp later as leave to discard the rest, and the same button undoes it. A conflict about the attribute is kept in `retainedValues`. An item trashed elsewhere meanwhile is then not purged |
| a recovery code's mark (`markRecoveryCode`) | the list the code is in | version and clock: a place in a list edited since can be another code's; and that the list is not in conflict (`recoveryCodesInConflict`, Z296) | AutoFill's own mark names the code's text as well as its place, and compares that with the item its request reads |
| `renameVault` | the vault's name | nothing; then the description's row as it was read | the last name wins, on every device (§7.7), and an earlier one is in no history: the person types the whole name, and none is a secret |
| `stopWaitingForRestoredWork` | that what this device changed in one vault before a restore waits to be sent | nothing: it gives up sending whatever waits there then | nothing is deleted here: the rows stay on this device, and are never sent (§8.10). |
| an item's scan results, deleted with it | nothing | nothing: they are derived from the item | |

Whatever nobody decides (the engine's merges and erasures, a take-out, a carry, a reseal, registration, markers and
directory rows, scan results) is committed on the row it read, by the same expectation.

A screen reads again after a decision and after a sync, whether or not they were done (`doing(_:thenReading:)`): a sync
that threw may have merged first, and choices left on screen would otherwise be about an item that is gone. The sharing
screens sync too, so the list is read again when one closes. A question asked in a dialog is about the item it was asked
of, not one a sync puts on the screen under it. A refusal is said on the screen where the decision was made, beside the
item as it is now (`ItemDecisionModel`; the Trash screen's own; the editor's), and on no other. A person who left the
item before the refusal came is told in the list, by the item's title, until they open the item, decide something else or
the vault locks. On an item's screen one decision is made at a time, and none on what is left of an item already decided
on until it was read again.

**Done, and not read again.** A read that fails after something was done says nothing against what was done. It is
`ReadAgainFailed` (`readingAgain`), worded as that: it was done, the screen may be out of date, lock and unlock (or quit
and open, for a screen with no lock button). Never the reading's own error, which would have the person do it again.
This covers every screen that acts and then reads.

An error with no sentence of its own never says that the vault is unchanged either: a sync may have merged before it
failed, and a change of role may be made whose rotation then fails. It says that this could not be finished, and to look
at the screen before trying again (`ErrorWording.unknown`).

`resolveConflict` accepts only a value the item holds for that group, shown or conflicting
(`conflictValueNotHeld` otherwise), and checks a chosen scope with `ScopePolicy` like any save.

**State.** `SQLiteSyncStateStore` (§6). Where a write meets something stored, what becomes of it is a function of the
core on values, which each store asks inside the step that writes, with what it reads there (ADR 0012, D8.5): a pending
deletion replaces none or one with an earlier stamp (`RecordStamp.replacesPending`); a removal takes the deletion with
the very stamp it names, so one recorded since stays (`removesPending`); an entry held aside is added unless it is held
already, or it comes from the log and sixteen entries share its digest (`QuarantineAdmission`, §7.5), and two entries
are one only if they agree in every field; what is held is summed by `QuarantineUsage(held:)`.
`SyncStateStoreContract` pins each (§15).

Deleting the account erases the state with the record store, and the Keychain copy
of the signing key with the other Keychain items. Three things in that file are acted on rather than checked again,
and the session reaches the store through `AuthenticatedSyncState`, which signs each as it is written and verifies it
as it is read. A pending deletion becomes a tombstone that erases the record everywhere: each deletion the session
commits is signed with the account key (`SignatureDomain.pendingDeletion`,
over every field and the deleted row's envelope), before the deletion commits and recorded after it (Z28), and a
pending deletion that is not this device's, or does not verify,
is ignored: never published, never treated as an erasure. A row A8 plants there erases nothing. The state row itself
(Z20): the erasures it remembers become the tombstones of this device's next snapshot, its merged positions the
coverage and acknowledgements of everything the device signs, and its published stamps decide which rows are never
sent again, so the whole row is signed (`SignatureDomain.syncState`, over `"WWSS" ‖ vault ID ‖ device ID ‖` every
field in one fixed encoding) and a row that does not verify is no state: the engine starts from nothing and replays
the log, which rebuilds the erasures. A state is saved only while unlocked. Signatures stop planting, not rollback: an
older row of this device's own costs a replay of what it had merged since. The stash of entries an
earlier version cannot read (ADR 0009) is signed the same way (`SignatureDomain.syncStash`, bound to the vault, the
device and the state's stash generation), because a kept deletion processed after an update would otherwise erase a
record here and go out in this device's next snapshot; a row that does not verify is refused and the log replayed.
The file is at schema version 3 (the stash's table from version 2, and the quarantine in a table with an indexed
digest and a stored size from version 3, each migrated when the file is opened, the quarantine's rows carried over); an older app finds
a later version, throws `unsupportedSchemaVersion` rather than misread it, deletes nothing and syncs nothing until it is
updated again. Downgrading is not supported, and the file is never thrown away to allow it: it holds pending deletions
and the quarantine, which no replay rebuilds. This holds per
vault: a pending deletion counts only for the vault it is filed under.

**App.** Settings has Sync Now and the last report in words; a list row with conflicting values shows a badge, and
the item's detail lists each conflicting group with the shown value first and each alternative after it, every one
behind its own Keep button, secrets hidden until shown. Production builds are built without `SyncSettings`: the
transports exist (§7.2, §7.3), but choosing one, enrolment and the settings for it are a product step not taken yet. UI-test launches (`--uitest`) sync over an in-memory transport with `UITestPeer`, a second session
of the same account in the process, so XCUITest drives a concurrent rename through the real keyring
(`SyncConflictTests`).

### 7.7 Vaults, the account's own objects, and enrolment (as built)

**Vaults** (PRD F2.1–F2.3). An account has the Personal vault and any number of others it owns
(`createVault`, `renameVault`, `deleteVault`, `vaults()`, `items(in:)`; sharing is §8). Each vault has its own
256-bit key, wrapped under Ksym as a `vaultKeyWrap` record whose identity — vault and key ID — comes from where it
is stored, and a sealed description (§5). The Personal vault needs no description to exist (its name defaults
to "Personal"), can be renamed, and can be neither deleted nor shared: the session refuses, and a deletion of it
is ignored whoever signed it. The description merges as a last-writer-wins register (`VaultMetadataMerger`) on
**the stamp of the write that chose it** (`VaultMetadata.descriptionStamp`: `writtenBy`, or the row's own version
and device), not on the stamp of the row that carries it. A row sealed again (the merge of two rows at one
version, a rotation's re-seal, a device registered again) is a carrier: it keeps the description's stamp, and a
carrier at a higher version never brings an older name back over a newer one. Between two carriers of one
description the higher row stamp stands. In a shared vault this is also what keeps the choice of name with its
administrators (§8.10). Every `VaultSession` invariant holds per vault: contexts from the row, identity
checks after decryption, conditional commits, sync metadata owned by the vault. Search (`search`, `ItemSearch`)
runs over decrypted items in memory — titles, scope hosts, usernames and emails, tags, notes, never a secret
field — and nothing is indexed on disk. The app has one: every word typed is found somewhere in the item, with case,
accents and width ignored and the dotless `ı` read as `i`. The app's list keeps its order under it
(`ItemSearch.filter`), and is whole while no word is typed.

**Moving and copying** (F2.2). A copy is a new item with a new ID. A move is a copy under an ID derived from the
version moved and the destination (`SHA-256("WW-move-v1" ‖ item ‖ destination ‖ device ‖ version)`), and the
original put in the trash, **in one commit**; then the original is deleted for good through the path of any
permanent deletion. An interruption therefore leaves either nothing changed or the item in its new vault with
the original at worst still in the trash (where the 30-day purge finds it): never neither, and never a move that
only seems to have happened. Other devices see nothing special — a new item in one vault's log, an item trashed
and then deleted in the other's — so the existing merge rules decide every race: an edit made elsewhere that the
move had not seen is kept, in the trash of the vault it was made in (the deletion removes only what its author had
seen, §7.5), and two devices moving the same version to the same vault create the same item. The two halves are
in two logs, so "never neither" must also hold on the transport: `syncAll` publishes every vault with this
device's deletions held back (`SyncEngine.sync(deferringDeletions:)`; they stay pending and count as erasures
here), and publishes them only once every vault's push in that sync succeeded. A sync that reaches one vault's log
and not another's (offline, locked midway, `ownStreamConflict`) leaves the other devices with the original where it
was until a later sync publishes the copy and then the deletion. An item that holds
values kept for the person to choose between is not moved until they have chosen (`itemHasUnresolvedValues`): the
copy would not carry them and the deletion would discard them, which only the person may do (F7.7).
A copy or move **out of a shared vault** is judged like an import entry (review finding Z72): in the shared vault
the item's scopes were a member's word, shadowing nothing outside it and vouching for no look-alike (§9.2); in the
destination they become the person's. So `transferConcern(itemID:to:)` reports, by `SavedSites`, the accounts the
copy would hide or stand beside and its hosts that resemble a saved site (compared with the item's other scopes for
resemblance only), and `copy` and `move` refuse with `transferNeedsConfirmation` unless `confirming` is that
concern. Between the person's own vaults nothing is asked.

**Deleting a vault** is explicit, confirmed, signed and never inferred from absence. The caller names how many
items the vault holds (`itemCount(in:)`, shown to the person); if that is no longer true, nothing is deleted. In
one commit the vault's directory row becomes a deletion signed by the account key and the device, and every item
is deleted through the path of a permanent deletion, each tombstone carrying what the deleting device had seen.
On another device an item, or an edit, the deletion had not seen is kept: it stays in the deleted vault and is
*shown* in the trash, as kept after a deletion (so the purge never takes it), listed by `items()` with a vault ID
that `vaults()` no longer lists, from where the person moves it to another vault or deletes it. Shown, not
written: a write would be an edit of each device's own, which the next deletion made elsewhere would not have
seen and would have to keep. Nothing new can be
saved into a deleted vault. Its key is kept, so that what arrives later can still be read; its objects on the
transport are not collected yet.

**Objects on the transport** (`AccountObjectLocation`), beside the per-vault logs, all created once and never
overwritten, all with exact names:

```
account/<accountID>/header/<generation>-<deviceID>             the account header (AccountHeaderObject)
account/<accountID>/registry/<sha256 of the entry, hex>        one device-registry entry (§7.8)
account/<accountID>/vault/<vaultID>/key/<keyID>/<deviceID>     a vault key wrapped under Ksym, vouched for by that device
account/<accountID>/vault/<vaultID>/deleted/<deviceID>         the vault was deleted, as stated by that device
account/<accountID>/vault/<vaultID>/shared/<deviceID>          the vault is shared, as stated by that device (§8.10)
```

- **A store that holds none of them.** Every sync publishes what the store lacks of these objects, so a header or a
  registry entry A1 deletes is put back by any device that holds it. The one exception is a store that lists *no*
  registry entry the device retains while the device's sync state says it has published or merged a vault's log:
  that store was emptied, not never set up, and nothing is published into it, these objects included, until the
  person has answered (§7.10).
- **The header** is everything a new device needs to derive the AUK and open the keyset: KDF algorithm,
  iterations and salt, the AUK's key ID, the wrapped keyset exactly as the local store holds it, the IDs of the
  registry's genesis entry and of the credential entry it belongs to, and a *binding*: an AEAD under the AUK over
  the SHA-256 of all of that, carrying which vault is the personal one. It is signed by the account key and the
  device that wrote it.
- **The vault directory** is a pair of grow-only sets: wraps and deletions, each object a `SignedObject` whose
  two signatures (domain `vaultDirectory`) cover its name and body. A deletion wins for good; vault IDs are never
  reused. Every device vouches, under its own name, for each vault key it has opened and each deletion it has
  verified, so a directory object never depends on the signature of a device that is later revoked. The local
  copy follows the same rule: once a device has verified a deletion and can sign (unlocked, registered), it
  replaces the local row with the deletion signed by itself — at the next sync, at the next unlock, and before it
  revokes a device — so revoking the device that deleted a vault does not bring the vault back there. A deletion
  seen only while locked rests on its author's signature, and on other devices' copies on the transport, until
  then. A wrap is
  accepted only if a registered device vouched for it under that exact name *and* its envelope's own context
  names that vault and key; when unlocked, also only if it opens under the keyset. A wrap row in the local store
  that does not open (edited in the file, A8: moved under another vault, corrupted) counts as missing while
  unlocked, and the next sync replaces it with a copy from the transport that passed those checks; until then the
  vault is not listed or written and its items are reported unreadable, never opened under another key.
- **A wrap says whether its key arrived by grant.** The wrap's context (its authenticated data) carries schema
  version 1 for a key the account made and 2 for one another account's grant gave it (`VaultKey.arrivedByGrant`,
  set by `VaultKeyGrant.open`). Either form is accepted from the directory; `VaultKey.unwrap` reports which. So the
  fact that a vault is governed by a membership chain reaches every device of a member's account with the key itself,
  and neither the store (A1, by withholding) nor someone with the file (A8, who cannot seal under Ksym) can take it
  off. **A marker** (`shared/<deviceID>`, body `"WWVS1-shared" ‖ vault ID ‖ the chain owner's account ID`, the same
  two signatures) says the same for a vault its owner shared, whose first key is the account's own and says nothing,
  and gives every device the owner. Markers are a third grow-only set: vouched for by each device under its own name,
  fetched before any vault's log is touched, and kept as a row of the record store that counts on the account key's
  signature alone, so revoking the device that wrote one does not unmark the vault. What a device does with a vault
  marked either way is §8.10's.

Names reveal the account ID, vault, key and device IDs and the credential generation; a device's name is sealed
under Ksym inside its registry entry; vault names are in the vaults' own logs.

**Enrolment** (F5.2, F10.2; `VaultSession.enrol`). A second device joins from nothing but the transport, the
account password and the Secret Key (typed, or the Emergency Kit's setup code, which also names the account):

1. List the account's headers and take the newest first. A header that does not parse, whose name disagrees with
   its contents, or whose KDF parameters are outside the two-sided bounds is skipped before any derivation
   (SEC5, SEC9); at most three that parse are tried, because each costs a derivation, and at most one per
   authoring device (its newest), so a device that publishes a chain of headers spends one of the three (Z1).
   Nothing can be checked against the registry yet: a store that plants well-formed headers under device IDs of
   its own invention still uses up the three, as it can delete the real header (W5, Y7). So can a revoked device
   that can create objects and delete none, and because a header's name is `header/<generation>-<device>`, with no
   digest of its contents, it can also create the name a device will publish its next change under before that
   device does: objects are never overwritten, so the genuine header is not published there and no lagging or new
   device can follow that change (review finding Z16, tracked: a digest in the name, as sharing objects have, S20).
2. Derive the AUK, open the keyset (bound to the account ID), open the binding. Any failure is the one error a
   wrong password and a wrong Secret Key share. The binding is what authenticates the header to a device that
   holds no key yet: nobody without the password and Secret Key can make one, and it fixes the two things a new
   device must not take from the store on trust — the registry's genesis entry and the personal vault.
3. Fetch the registry, evaluate it from that genesis entry and along that credential entry (§7.8), and check the
   header's signatures against it. If the registry already holds a later password change, the header was an old
   one — replayed by the store, or opened with an old password — and enrolment stops (`passwordSuperseded`).
4. Take a new device ID and device key, and register with the enrolment key the AUK yields.
5. Fetch the vault directory: every key a registered device vouched for that opens under the keyset for the
   vault and key its name says. The personal vault's key must be among them.
6. Commit the account, pin the registry in the Keychain, and leave the vault unlocked. The first sync publishes
   the registration, and the others accept the device's writes from then on.

**A store restored onto other hardware** arrives without its Secret Key, which the unlock screen asks for (§10), and
without its device key (Keychain items never leave a device), so
at its first unlock the installation registers as a new device under a new ID. The engine publishes only its own
device's rows, so what the old ID wrote and never published would otherwise stay on this device alone (F7.7): in
the commit that registers it, every row of the old ID that the restored sync state does not record as published is
written again by the new ID, unchanged (`ItemMerge.written`, one version up). A vault's name, being last-writer-wins,
is carried over only when the sync state says it was unpublished, so a stale backup cannot override a later rename.
The same commit records the move of the old ID's sync state (`AccountRecord.migration`: the old ID, signed by the
account key with the account and the new ID under `SignatureDomain.deviceMigration`; review finding Z181), which
`completeDeviceMigration` then makes: each vault's sync state starts over, saved empty and signed for the new ID (the
old ID's stream is not this device's to continue; an unsigned row would read as no state, Z184), each of the old ID's
verified pending deletions is recorded again as the new ID's, stamped above it, and the record is cleared. A deletion
this device cannot sign as the new ID's, for want of a current key for its vault (a shared vault held closed, Z41 and
Z59, or a key not held here), is parked instead (below) and released once the vault has a key, so no deletion stops
the move (review finding Z185). A move that fails part way (a state file that cannot be written) is made again at
each unlock, after the vaults' markers are read (Z190), and each sync until it is complete; until then the device
publishes nothing (`deviceMigrationIncomplete`, shown in the sync summary), and registers no further ID over it. The
record is written and cleared only by the commits that say so (`StoreChange.migration`); every other write of the
account record, a password change read before its awaits among them, keeps what the store holds (Z186). A
registration that fails before its commit deletes the device key it made, and only that one, and two registrations
never run at once (Z189, Z193); one reads the account record again once it runs, goes ahead only while the record
names the ID its caller saw, and commits only over that ID (`StoreChange.expectedDeviceID`), and a restore whose
registration did not happen at its unlock registers at the next sync (Z201). A version this device kept after its own
deletion, which follows that deletion out, holds no deletion back (Z202, the bound of V46's rule where a vault's pass
does not publish, §8.8); only pending deletions the session signed count there (Z203). A record the session did not
sign moves nothing: planted in the file (A8), it would make this device take another device's pending deletions for
its own.

What is carried into a vault that may be shared, from an old ID that commits, has the old ID's work above what it
published written again as the new ID's (`ItemMerge.reattributed`, docs/10 §9): carried with the old ID's stamps, it
held values, and a deletion's summary claimed edits, that no segment of the old ID's stream carried, and every member's
judge held them aside, the restored device's own on a replay (Z191). A carried deletion's erased row is written the same
way, so its summary claims nothing the old ID did not publish. Only the old ID's own parts (and the new ID's) are
renamed: another device's stamps, discards and lines stay byte for byte as its stream carried them (Z197). What counts
as published is the most of three: the last version of the record the old ID's own signed state recorded, the highest
version the old ID's own stream carried as the stream index and that stream's downloaded segments show it once the
vault's log has been pulled (`SyncEngine.stagedEntries`, which opens and checks each segment but asks
nothing of the judge, so only what a segment says of its own author's versions is taken from it), and what the row
itself, whose versions the judge admitted, shows a third device saw of the old ID (Z197, Z198, Z204). Both stream
routes stop before a name a merge here does not pass for its copies (`SyncEngine.mergeReach(of:stoppedAt:)`): one this
sync's download refused (two verifying copies of one name, `conflictingVersions`, which is never staged, so every
download examines it again and refuses it again), and one staged with conflict copies (which the merge refuses); never
at or past it, unless the vault's state or a staged snapshot covers it, as the merge then passes it. A name the
download left unfetched for want of its bound of copies (V59, `SyncReport.copyWaits`) is undecided, a stop if it is a
fork and none if it is not: taken for a stop, A1 made one by planting a junk copy beside a genuine name and spending
the bound, and the carry renamed what the old ID had published (V62). Where one would bound the carry, the carry
waits for the next sync, whose bound refills (a delay only, however long A1 keeps spending it); the hold and the
records a lost state makes count it as a stop, which only holds or records more. A name refused for a copy not read
whole (V61) is a position not here for now, as below. The judge records every staged segment, a later position of a
refused stream included, and the stream is never merged past the refused name (Z221, V56). A position merely not here
(not downloaded yet, an iCloud placeholder, unreadable for now, collected) stops nothing: the move starts every vault's
state over, so a reach that stopped there was the staged run from position 1, and at the first sync after a restore a
placeholder of the old ID's first segment renamed everything it had published, which every member then held twice
(V58, bringing back Z198). The names are the latest download's in the session (`downloadCopyStops`,
`downloadCopyWaits`), so the carry and the hold bound alike. The move, and the records a lost state makes before any
download of the sync (V57, Z225), apply no bound: with no download in hand, and with stops that are this session's
memory, empty after a relaunch, their bound was the pre-V56 one at best, and a row whose work only segments past a
refused fork carried went unrecorded. They record every row of an earlier ID holding its work, and the
carry, with the download in hand, drops what that ID published (V63). The reach is applied in every vault the restore
names, judge or not: where there is none a name with copies is merged, not refused, and the bound is only lower than
what the merge takes, renaming more and losing nothing. Work that only segments at or past the refused name carried is
renamed as the new ID's, and members that merged the name before the fork hold it twice, as conflicts, losing neither.
Never what a downloaded version of a third device claims: nothing has judged it yet, and a member who may write could
claim to have seen all of the old ID's work, so that the carry dropped its entry while every judge held the claim aside
(Z208). In a shared vault the log is whole from the day it was shared, so whatever an honest third device saw of the old
ID since then is in the old ID's own segments. Not what an owner's device published while the vault was private: those
segments may have been collected under a snapshot before the vault was shared (Z144), and the old ID's signed state is
then the only bound; with that state lost or edited (A8) the carry writes the work again as the new ID's, and members
hold it twice, as conflicts, losing neither (Z218, accepted). The old ID's signed state is believed as it stands: a
version it says was published but only a name every member now refuses carried is not renamed, and a member who saw
the fork first holds every version holding that work aside (V56, open).
So registration carries none of a shared vault's items:
the move records each row the old ID left there, before it empties the old ID's state, in the vault's new signed state
with the old ID's last published version of the record (`SyncState.restoredUnpublished`), and each of the old ID's
deletions there; a sync carries them (`carryRestoredWork`) after it has downloaded that vault's log and before it
merges anything it downloaded (`SyncEngine.download`, then `stagedEntries` for the bound, then the pass that merges;
the session test `carryBeforeTheMergeKeepsTheFieldOrder` fails if it merges first, Z210),
so that the pulled versions are merged into the renamed version as every other device merges them (Z204: renamed after
the merge, a field order's tie could fall otherwise there than everywhere else); the vault publishes nothing while
anything is still to carry there, so that no merge of a row still holding the old ID's work goes out, and a carry that
cannot run or finish merges nothing there in that sync, in any pass, a replay asked for included, which waits for the
sync whose carry finishes (Z209), the sync naming the vault (`publishingHeldForCarry`, Z207); the carry reads the keys
again after every suspension, so a lock during it stops it rather than reading zeroised keys (Z212);
the carried rows go out at the next sync, and a take-out leaves such rows alone. While a recorded
row still holds that work every vault's deletions wait (`holdsRestoredWork`), since one of them may be the source half
of a move whose copy it is, and the sync names the items (`restoredWorkWaiting`, Z192). The hold fails closed (Z200): a
state that cannot be read holds, so does one that does not verify while the restore's chain of earlier IDs is known
(the move under way, every ID an entry of a verified state names, and every ID a vault's chain row names, in any vault:
`restoredChain`; never an ID read from a state that does not verify, which A8 can name there, Z206, Z211 and Z216). The
chain row (`RestoredChainRow`, `SharingStateKey.restoredChain`, signed by the account and bound to the vault and to this
device's ID) is written by the move, from what verifies there (`AccountRecord.migration` and the earlier ID's signed
state), before the vault's state, adding to what the row names and never replacing it, so that a move made again narrows
nothing (Z225); and again by each later save of the entries, so that it outlives the state being damaged. It can be
signed only with the keys here and kept only with sharing configured, so it is also filled in from each vault's verified
state, adding what the row lacks, when sharing is configured on an unlocked session, after each unlock and at each sync
that may write (`backfillRestoredChains`, Z222); a state damaged before any of those since the move is lost with its
chain, as before Z200. A restored device registers from the registry it holds, so the registry cannot tell an earlier ID
of this installation from a sibling enrolled before the restore, and only the move's own record can (Z216); the move's
earlier ID counts only from a migration record this session signed (Z227). In a vault whose state is lost or does not
verify, a row still that ID's, holding its work above what its stream carried, holds as if an entry named it
(`rowsLeftByEarlierIDs`), and is recorded again in a state this session signs before the logs; the move does the same
where neither this device's state nor the earlier ID's verifies, for the IDs the vault's chain row names (the row of an
earlier attempt at the move, or the earlier ID's own, from its own restore; Z225, Z226): a second restore's inherited
entries are named by no other record then, and the state the move saves verifies, so the hold would read it and never
look for them. Both find those rows the one way (`rowsLeft`: the hold within the reach of V58, the records with no
bound, V63), from the rows read once, before the parked deletions, so that a chain ID's row wins a key both name (V57
was the same bug, fixed apart and merged into Z225's code). Those rows are read through sharing, so a move that would
read one while sharing is not configured waits, its record kept and nothing published, and `configureSharing` makes it
(through `completeDeviceMigration` and `startSyncStatesOver`, as every move), or the next unlock or sync after it
(`moveAwaitsSharing`, Z229); so does a move into a shared vault with no state at all, where the rows would be read too
(Z238). A vault whose state verifies, for the earlier ID (a first restore) or for this device's own (a move made again),
needs no row, so those moves do not wait (Z235). While a move is pending nothing but the move writes a vault's sync
state or chain row: a sync then only downloads, and its download saves nothing of what it learnt of conflict copies
(`SyncEngine.download(savingState:)`; the move starts every state over anyway, so the copies are only examined again);
the sync's other writes need the move to be complete; Stop Waiting is refused (`VaultError.deviceMigrationIncomplete`,
read again before its save); and the chain backfill, whose rows the move writes itself, waits for it (Z234, which is
also V60's); and so does the sharing pass's take-out, which runs only in a sync that may write (Z253): during the move
it found no restored work in a state that does not verify for the new ID and took the earlier ID's uncarried copy out. A
state saved then was one started over for the new ID where none verified, which the move read as one it had begun,
recording nothing of the earlier IDs' work and none of V49's facts (V60). Nor does a sync that began before the move was
recorded save a state under it: its engines' state store refuses to sign once the vault has been locked, this device's
ID has changed or a move has been recorded since the sync began, and a sync that did not begin as a writer saves none
(`SyncStateWrites`, V66; the same mechanism as PR #23's Z253, Z256 and Z257, §7.5); V60 decided only at the sync's
start, and an unlock during a locked sync registered a restored device and recorded, or made, the move while the
download was still to save. The move is made once at a time, and only while the store still records it
(`migrationInFlight`, Z237); a caller turned away meanwhile (`configureSharing` while the move under way waits for
sharing, an unlock after a lock that stops it) has it made once more when the move under way ends, with the keys of then
(Z241), from the account the store holds then, never a caller's older one, and an attempt's failure stands until an
attempt makes the move (Z247): the first failure, or an unreadable chain row over any other (Z259); each attempt takes
its lock epoch before its first await (Z242). A chain row the sharing store cannot read fails the move, to be made
again, never read as none (Z236), and holds the deletions back; so does a listing of the vault directory or a vault's
state that fails while the chain is read (Z245, a state's failure not reported as a row's, Z260). A vault's state that
cannot be read when a sync asks whether it has a restore's work to carry counts as having some, and a vault whose state
does not verify and whose re-record of what a restore left fails merges nothing in that sync either: merged first, a row
still holding the earlier ID's work becomes the new ID's before the carry (Z254). The take-out, which leaves those rows
alone, does not run on a state it cannot read (Z258), and a take-out that did not finish leaves its judged basis
unsettled: no replay settles a vault's basis while a take-out begun for it has not ended normally (`takeOutsOwed`,
beside S65's `takenOutAgainst`, which a take-out that throws leaves as it was), and a replay whose take-out throws waits
for the next sync (Z262). Settled after one, every later take-out returned at its first guard, and a removed member's
late write merged before the removal was known stayed current here for good. While a vault's take-out is owed it
publishes nothing, in its first pass (the one that hands on after a reset too) or in a replay whose take-out returned
with nothing decided, since what this device holds there may be built on the write to be taken out (Z270, Z276; merged
so at round 25); a vault still owed after the replay loop, or whose replay's take-out threw, holds every deletion back
for that sync and is named (`AccountSyncReport.takeOutUnfinished`, its own notice, never `deletionsHeldBack`'s wording,
Z268), which says its changes there wait only where no pass of the sync published there
(`takeOutUnfinishedSentNothing`), and otherwise that they may (Z273). Only a take-out that finishes ends it, and every
sync that may write and reaches the take-out runs one (a disputed vault, and a sync a transport failure stops, do not,
and neither publishes, Z277). Before its first row goes, and before it withdraws a pending deletion (Z279), a take-out
saves the judged head unsettled, so that what it changed before it threw, or before the process ended, is made good by a
replay after any relaunch, whatever the basis does, not only while `takeOutsOwed` remembers it (Z274, beside S65's
`takenOutAgainst`, which a take-out that throws still leaves as it was); a sharing state that cannot be saved then fails
the take-out, closed. A take-out owed and found at the judged basis (one that took rows out before it threw, the basis
since come back) asks for the replay that rebuilds them (Z269), and records that basis's head as S65's
`takenOutAgainst`; and the rebuilding guard's clearing of an owed entry is what lets a rebuild end (Z275). Nor is such a
vault, nor any other still in `takeOutsOwed` after the passes (one whose carry did not finish, or whose device ID does
not commit), sealed again in that sync, by a rotation's reseal step or the catch-up after the logs: the reseal's own
take-out (S59) would act with no replay after it, and what it took out stood missing until the next sync (V71). A plan
carried on there still revokes the transport's share and publishes its record, and waits at `.resealing` until a sync
whose take-out finishes, where take-out, replay and reseal act together. No owed removal waits for it: nothing is sealed
again while a removal is owed (S19), so a plan resumed then completes and the removal is planned in the same pass; what
waits is a leave request, which becomes a departure on this device only at that later sync (V75). What waits to be
sealed again is either on the transport under the old key already or goes out later inside segments sealed under the
vault's current key, the new one, and the vault publishes nothing while its take-out is owed, so the wait shows a
removed member nothing that sealing again at once would not. But a row is read only where it can decide something
(Z239): by a move only where no state verifies, and to add to it what the vault's entries name, and by the hold, the
report, the re-record and Stop Waiting only for a vault that may be shared whose state does not verify, or that has none
(`RestoredChainRead`; Stop Waiting's read guarded as the gate's is, Z248), so a sharing store that cannot read the rows
holds back only what depends on them, and an ordinary restore reads none, nor does a device never restored while its
shared vaults' states verify. One whose shared vault's state is lost or damaged reads every shared vault's row, the
chain being a union across vaults (Z216), and holds while one cannot be read (Z250). Where one is needed and cannot be
read the sync says so (`AccountSyncReport.restoredChainUnreadable`, worded so that it holds on a device never restored,
Z240, Z250); the move's own notice says only that it is tried again at each sync and unlock (Z243). The hold ends when
the vault opens here and the row is carried, when a version that holds none of the work replaces the row, when the vault
is deleted or this account's membership of it ends (`restoredWorkReleased`: nothing can carry it there, and the sync
reports the rows kept on this device only, `restoredWorkKeptHere`, Z199), or when the person stops waiting for a vault
that will not open (`stopWaitingForRestoredWork`, an action of the waiting notice per such vault,
`SyncNoticeAction.stopWaitingForRestoredWork`, offered and accepted only where the vault has no current key here or its
owner is disputed, Z205), which leaves the rows on this device alone and marks them so that nothing finds them again;
later edits of those items reach no member either, and the confirmation says so. Where the bound understates what the
old ID published (old hardware still running under it that publishes after the carry, or a segment of its stream this
device does not show) members hold the old ID's copy and the new ID's both, as concurrent values: nothing is lost, but
what the old ID later replaced or deleted comes back beside it (Z198, recorded). One exception (review finding Z167):
where a shared vault holds an edit of the old ID that nobody received (the old ID does not commit, Z162, so a copy it
published there reached nobody), the old ID's pending deletions are not carried over but **parked**: signed by the
session under an ID derived from the new one that names no device (`parkedDeletionDevice`), which the engine neither
publishes nor applies, and which no other device's deletion copied into the file can carry; each sync reports the vault
(`deletionsHeldBack`) and, once no such edit remains (the person moved the copy out from this device, or deleted it),
records them again as the new ID's (`releaseParkedDeletions`). Carrying the copy over would not do: its values keep the
old ID's stamps, which every member holds aside. Any future way of moving an installation to a new ID (the in-app
re-enrolment of Z162) parks the same way. One predicate decides the move, the release and the deletion gate (review
finding Z170): any row of a shared vault, whichever device's, holding an edit of a device ID of the account's registry
that does not commit, or of the ID being left (`vaultsHoldingEditsNobodyReceived`). An edit there is a value that ID
stamped (`ItemMerge.attributedValues`, history entries included), never a clock entry or a stamp's `seen`, which are
claims a writing member of another account can make about any ID (Z173); a value another account stamped with such an ID
is held aside by the judge, so only this account's own writes, made here or carried over, count. The move parks again,
whatever it finds, what the old ID had itself parked, so a second restore (from a backup taken under the restored ID,
which commits) releases nothing; and while such a row exists no vault's deletions go out at all, the new ID's own
included, or a deletion made again of an original that came back would go out ahead of its only copy. The sync names the
copies (`AccountSyncReport.copiesNobodyReceived`, Z171) and the summary says what releases them: moving each out of the
shared vault from this device, or deleting it. Where this device may not do either (the account only reads the vault, or
holds no key or ledger for it here) the deletions wait, in every vault, Personal included, until it may.

What a store that replays the account's *entire* earlier state can do: show a new device the account as it was
(only with the password of that time, so the person has to type an old password for it to work). That device
then holds nothing newer than that state and none of its writes are accepted by devices that have moved on;
when the store shows it the change, it refuses the old password like every other device. A device that already
has the account is not affected at all: it follows only newer credentials, and remembers which in the Keychain.

**A password change is the account's, not the device's.** `changePassword` re-verifies the current password, writes a
credential entry to the registry (§7.8) and a new header, and deletes the header it replaces from the transport. Every
other device, from the sync that brings it the credential entry, refuses the old password
(`passwordChangedOnAnotherDevice`), refuses quick unlock (and destroys the Local Unlock Key), and neither merges nor
publishes until the person enters the new password there, which adopts the change's header. That refusal is keyed on
the registry's entry and remembered in the Keychain's anchor, not on the header having arrived or on any row of the
local file (Z3, §7.8). The header is kept as a *candidate* only if the registry lists its credential entry and the
account key and the writing device signed it, one per authoring device. **The writing device need not be one this
device knows.** A device set up with a new password registers itself under that password's enrolment key, so it counts
only on devices that follow the change, and it may be the one that changed the password last: the header before its own
is then gone from the transport, and the password the person uses is one that nothing else here would open. Whether it
counts is asked by replaying along its change, as for any other. The keyset does not change: a password change does not
take the keys away from someone who opened them with the old password (§7.8 says what does).

**Whose change it is** (`passwordChangeAuthors`, the one function that groups these changes, orders their authors and
says under which key a header is checked). A device's ID can be read in object names, and whoever holds the account key
and a password of the account, retired or not, can register that ID again under a key of theirs: on a branch of their
own, or, with the password this device still follows, among the entries that count here. So a change is a device's own
by its key, never by its ID. The rule: *an ID has one key. It is the one the ID commits to
(`DeviceIdentifier.commits`), if a change listed under the ID was signed with such a key; if none was, the one
registered here; if that signed none either, there is none.* The keys looked at are those the entries a change descends
from register its author under and that verify its signature (`DeviceRegistryState.Credential.authorKeys`).

- Only the changes under that key are the device's, wherever something is done by its ID: which header is a candidate,
  which are fetched, which is tried, which row is listed, which one `followPasswordChange` follows. What others publish
  under the ID, however much and however new, takes no attempt and no fetch from it. A change under none (*unproven*) is
  still listed, last, and cannot be followed.
- What this registry says of an ID it says of the key it holds. A change under another key is one of a device *not known
  here*, and neither the standing nor the name registered under the ID is that device's.
- *Accounts from before IDs committed keep what they had.* A device registered here is a candidate under its registered
  key, whatever its ID, and none can commit to such an ID instead: that is a second preimage of it (122 bits). A device
  not known here whose ID does not commit is no candidate, as none not known here was before; the way on is to remove
  the device that set it up, or to set the device up again, which gives it an ID that commits.
- *One order*, for the list, the fetch and the attempts: the devices whose registration the change this device follows
  had sealed; the others registered here, removed ones included; those not known here; those unproven. Within each, the
  newest change first, which is its author's choice and so no defence.

What is left: whoever holds the account key can set up devices with IDs that do commit, as many as they like, with
changes newer than the genuine one of a device not known here. Three of them take the attempts of an unlock, and 64 the
fetches; then the unlock says `tooManyPasswordChangesPending`, and naming the device reaches it. Three that *count* here
do the same, and removing them does not give the attempts back: a removed device is still tried before one not known
here, which is what lets its genuine change be entered after "It was me". And a removal is by ID: where another key
holds a device's ID here, removing that entry removes the genuine device too, whose password then opens this one while
what it wrote that this one had not merged yet does not arrive. They can also take the *name* of a header not yet
published (tracked, Z16). An enrolling device has no registry to tell authors apart by and bounds its attempts instead
(W5, Y7).

**Which header a typed password is tried against** (`openAccount`; review findings Z1, Z8). The device's own header
first: it is the one thing in reach that no adversary wrote, and no derivation under parameters someone else chose runs
ahead of it. If the password opens it while a change is pending, it is the retired password and is refused; it is never
taken as confirming a "change" that happens to use the same password, which a revoked device that knew it can publish.
If it does not open it, each device that published a *pending* change (one that follows the credentials this device
has) gets one attempt, on its newest header, up to three; a change whose own history revokes this device is refused
(`passwordChangeRevokesThisDevice`), and if more devices have published one than were tried, the unlock says that
(`tooManyPasswordChangesPending`) rather than "wrong password". The devices whose registration the checkpoint this
device follows had sealed are tried first (review finding Z13): one registered after it may have been registered with
the password it retired, by anyone who knew that password, and as many of them as they like, so the order of
generations and IDs, both a change's author's choice, comes second. Devices not known here come after all that are, so
that puppets a removed device registered take no attempt from one of those. A change that branches off *before* the
credentials this device follows (two devices changed the password at once, or someone used a password since retired) is
not tried from the lock screen at all, or a retired password would open a device that has moved on. If the change was
not the person's, they unlock a device they still hold with the password it has
(`unlock(password:ignoringPasswordChange:)`, which reads no candidate; the same with an entered Secret Key, which
changes where the key comes from and not what the two must open: this device's own header, §10), revoke the device that
made it and set a password of their own. From an unlocked session `pendingPasswordChanges` lists **every** device that
made a change this device does not follow, sealed ones first, with what following each would revoke worked out for the
first sixteen and for any other the person selects (`describePasswordChange`, Z13). A device not known here is named as
the entries its change descends from register it, and marked as one this device does not know (`isKnownHere`): whoever
set it up chose the name, a thief included. And `followPasswordChange(by:current:password:)` follows the one the person
names, given the password this device follows now, re-derived under its own header (Z14: an unlocked or quick-unlocked
session is not enough), and that change's password. That is how a fork is followed, and how the genuine change is
reached when a revoked device has published more than an unlock tries. Every derivation under a candidate's parameters
(its author's choice, up to the ceiling) runs off the session's actor, so a `lock()` never waits for one (Z14).

**A header ahead of the anchor** (review finding Z9). The local header row is A8's to write, and a revoked device's
holder can make a header for a change of their own with the retired password, so a row one generation ahead of the
Keychain anchor proves nothing. Before an adoption or a password change commits, the device writes into the anchor the
credential entry it is moving to and the SHA-256 of the exact header row it commits; once the commit is pinned the
intent is cleared. A crash between the two, or a commit that failed, leaves an intent that the next read completes (the
row is that header) or drops (the row is still the one the anchor follows). A row ahead of the anchor that no intent
names is not this device's step: a change is pending, the password that opens it is refused like a retired one, with
`ignoringPasswordChange` the device opens and follows nothing, and nothing moves the anchor onto it. Candidates are
judged along the same chain as that question, and none is tried while a step of the device's own is under way. An
anchor left behind its row by a version that wrote no intent reads the same way; the device is opened with
`ignoringPasswordChange`, and the change is followed by naming its own device.

### 7.8 The device registry (as built; review findings D9, Y5, Y6)

Before it, any holder of the account's Ed25519 key could write to every stream, so a lost device could not be
excluded. Now a device writes only if the registry says it may.

**Entries.** The registry is a grow-only set of signed entries on the transport and in each device's store,
named by the SHA-256 of their bytes; each names the entries its author had seen (`parents`), so the set is a
hash-linked graph the store can neither alter nor reorder. Four kinds: *genesis* (the account's first device,
the account's public signing key and the first enrolment key; exactly one), *add* (a device: ID, public key,
sealed name), *revoke*, and *credential* (the account's credentials changed: a new enrolment key, and the entry
it follows). Every entry carries the account key's signature and its author's: a registered device's own key, or
— for a device registering itself — the current enrolment key. A credential entry is signed a third time, by the
enrolment key of the generation it replaces: a device that merely holds the keyset cannot change the password for
everyone. Entries the account key did not sign are never admitted at all.

**A device's ID commits to its account** (review finding Z157). It is the first 128 bits of
`SHA-256("WW-device-id-v1" ‖ 0x00 ‖ accountID ‖ algorithm ‖ keyLength ‖ key)` over the device key's public half, as an
RFC 9562 version-8 UUID (`DeviceIdentifier`): the device makes its key first and takes the ID it gives
(`DeviceKeyStore.createDevice`, at account creation, enrolment, a restore onto new hardware and
`prepareDeviceIdentity`). A registered device's key never changes, so neither does the commitment. Nothing in the
registry's own rules depends on it, and a private vault never asks: its writers are this account's devices. A shared
vault asks it of every registry, this account's own included (`DeviceRegistryState.committedDevicesOnly`): a device
counts there only if its ID commits to the registry's account under the key the registry lists. Any account can still
put any device ID in its own registry, but for another account's device that is a second preimage of 122 bits, so no
account can list, sign as or revoke another account's device where it matters; §8.10 says what that settles. No entry
format changed; an installation whose device IDs predate this has devices that count in no shared vault, and such a
device takes no part in one (review finding Z162): it shares, accepts, writes and publishes nothing there
(`SharedVaultError.deviceIDDoesNotCommit`, `SharedVaultSyncReport.deviceIDDoesNotCommit`), and nothing it published
there under an earlier build counts as published, so no vault's deletion goes out ahead of a copy it holds alone. It
takes part once it is enrolled again as a new device (an owner decision). `approveDevice` and `enrol(as:)` refuse an
identity whose ID does not commit (`VaultError.deviceIDDoesNotCommit`).

**Rules** (`DeviceRegistry.evaluate`, a pure function; the merge is set union, so devices that hold the same
entries and follow the same credentials compute the same registry). The entries are replayed in one order:

1. *Credential changes are checkpoints.* Everything a credential change had seen is replayed before anything it
   had not, generation by generation. An entry that arrives later is judged against the state the checkpoint
   left, however old the parents it names, and cannot reorder what the checkpoint sealed: a revocation moves
   only entries of its own layer (otherwise a revoked device could append a revocation naming one of its own
   back-dated, sealed entries, and so move it in front of its own revocation).
2. Between checkpoints: causal order, each revocation as early as that allows (what it had seen, the
   revocation, then what it had not), ties by entry ID. A revocation that can never count (below) moves nothing.

An entry is applied only if, at its place, its author is a registered device not yet revoked — or the current
enrolment key, for an entry written knowing of it — and its signatures verify. A device's entry must also
descend from an entry that registered that device under that key *and that counted* where it stands in the
replay: a device writes only once it is registered, so every honest entry does, and an entry that registered a
device but counted for nothing registers nobody. A revoked device's ID and key are never accepted again; a
registered device's key never changes; no key serves two devices.

*A bounded number of keys per device* (`maximumKeysPerDevice`, 2). An entry whose ancestors register its author
under more than two distinct keys is void, and no signature of it is checked; otherwise its signature is tried
against each of those keys once, when the graph is built, and every replay reads the answer. So evaluating costs
at most two device-signature verifications per entry, plus one per enrolment and one per credential link replayed:
linear in the entries, whatever a key holder plants (without the bound, thousands of registrations of one ID under
distinct keys and thousands of entries descending from them all were millions of verifications, and every device's
evaluation hung; W27). The rule reads ancestry alone, so it is the same whatever order the entries arrived in. An
honest history registers an ID under one key only (a device's key never changes, and an approved device enrols with
the key it was approved with); the second key is margin. Several keys for one ID reach an honest device's ancestry
only through an entry a registered device wrote while it counted — a device that could as well have revoked it.

**What can never count is not kept.** Some entries are void whatever arrives later: past the last checkpoint, one
whose author was revoked before it; one by a device that nothing it descends from registered under a key that
verifies it; one by an enrolment key it does not descend from, that does not verify it, or whose generation was
replaced. Voidness spreads to what relies on a void entry. Past the last checkpoint, a device's entry is void
unless it descends from a registration of its author, under a key that verifies it, that is not void itself, and
an enrolment is void if the credential entry it cites is; a registration the checkpoints sealed counts for good or
for nothing, so behind the last checkpoint "not void" means "counted". Entries are judged in causal order, each
once, so this is one pass over the graph. Without it a revoked device registers a *puppet* — a device whose key
it made — in a void entry (a garbage author signature, or its own revoked key, or an enrolment under a password
change of its own), and floods in the puppet's name: each entry verifies against that registration, and nobody
ever revoked the puppet (review of the device registry, "puppets"; a puppet registering a further puppet is the
same case one step on). The registry does not retain them (`DeviceRegistryState.retainedEntries`: every other connected entry,
and whatever a retained one descends from): a device does not store them, prunes them from its store, does not
publish them, and does not fetch them again in the same session until a sync keeps something new. The size
limit (`maximumEntries`, 4096) counts retained entries only, and a sync fetches in batches evaluated with what
the device holds (at most `maximumEvaluated`, twice that, at once). So a revoked device that kept the account
key can put any number of entries on the transport, but once a password change has sealed its revocation they
fill no device's registry, stop no fetch of the entries that matter, and keep neither the password change from
spreading nor a new device from enrolling (review of the device registry, "flood"), in its own name or in a
puppet's. A registered device in the wrong hands, or a revoked one before a password change, can still sign
entries that might count (and so can puppets it registers before the change); the limit then
refuses the registry rather than evaluate it without bound, as before.

**Password changes this device does not follow** are *listed* and *followed* by different rules, because a device
that has not been given a new password must at least see that there is one, whatever else is planted. A change is
listed (`pendingCredentials` if it follows the entry this device follows, `forkedCredentials` if it leaves the
chain earlier) from its own signatures and its links back to the chain alone: its author's signature under a key
an ancestor registers, the enrolment key of the generation it replaces, consecutive generations, a predecessor
that is followed or itself listed, and not an entry that can never count on this chain. That is one verification
per entry and no replay, so nothing bounds the list and nothing can crowd the genuine change out of it (Z2: a
budget of sixteen replays, spent in entry-ID order and charged before the replay, let sixteen planted entries hide
it). A change is *followed* only by evaluating with it as the credential, which replays the registry with it as
the last checkpoint and never judges it by where it falls among unsealed entries: otherwise a revoked device
could void the change by back-dating a revocation of the device that made it (W1). The list can therefore name a
change that would not replay; making one takes the account key, a device key and the replaced generation's
enrolment key, and whoever holds those can make one that does.

**What each device trusts.** The genesis entry and the credential entry it follows, the newest entries it
has applied, and the password changes it has seen and not been given are pinned in the Keychain
(`deviceRegistryAnchor`). The genesis entry comes from the account header the person's password opened; the
credential entry moves forward only when this device changes the password or the person unlocks it with a newer
one, and only through the intent such a step writes first (Z9). So the store cannot forge the registry (no account
key), cannot roll a device back (the local file must
still hold everything the anchor names, or nothing verifies until a sync restores it), and cannot fork it in any
way that survives the entries reaching a device (union is the merge). It can withhold entries, as it can withhold
anything (Y7): a device then acts on an older registry until they arrive. A header older than the pinned
credentials is refused at unlock (`accountHeaderRolledBack`). A pending change is the one part of the registry
whose rows can be deleted without the pinned heads noticing (it is no entry on the followed chain), so the anchor
names the pending credential entries seen while the device follows a given entry and keeps them until it follows
another: the retired password and quick unlock are refused on the anchor's word, whatever the file holds by then
and whether or not the registry can still be evaluated (Z3).

**Adding a device.** By enrolment with the password and Secret Key (§7.7), or by a registered, unlocked device
vouching for a device's ID and key before it has them (`prepareDeviceIdentity`, `approveDevice`).

**Revoking a device** (`revokeDevice`, which takes the current password): a revoke entry, optionally followed in
the same commit by a credential change that names it as its parent. From the moment a device learns of it:

- `verify` refuses every object of the revoked device, segments and snapshots, locked or unlocked, and the engine
  stops reading its streams (§7.5);
- it is retired from garbage collection and from snapshot election (Y6);
- its ID and its key can never be registered again, by anyone;
- the revoked device itself, if it runs this app, sees its standing, publishes nothing, and should be erased.

**What revocation does not do, and what the person must also do.** State this in the UI; the API makes the
choice explicit (`RevocationPasswordChoice`).

- *It does not take back what the device holds.* A device that someone unlocked — or whose holder knows the
  account password — has the keyset: the account key, Ksym and with it every vault key, including those of vaults
  created later, for as long as it can reach the sync store. Revocation is about **writing**, not reading.
  To stop the reading, the device must lose access to the store (erase it with Find My, remove it from the Apple
  ID, change the file provider's credentials), and the keyset and vault keys must be replaced — an account
  re-key (new keyset, new Secret Key, every vault key rotated and re-encrypted), which is **not built** and is
  tracked with vault-key rotation (milestone 4, F4.3). Until it exists, the app must say so plainly when a device
  is revoked.
- *Keeping the password* (`.keepPassword`) is sound only if the device was locked when it was lost and nobody who
  may hold it knows the account password. Such a device has no account key: it can write nothing, with or without
  the revocation, which then mainly retires it. If that assumption is wrong, its holder can still enrol a new
  device with the password and Secret Key they know — exactly as the person can — and, holding the account key,
  can sign back-dated entries that the devices judge among unsealed ones.
- *Changing the password with the revocation* (`.change`) is what the app should force whenever the person
  cannot vouch for that assumption — in practice, the default, with keeping the password the exception to
  confirm. The revocation is then behind a checkpoint that only someone knowing the *new* password can have
  made: on every device that has been given it, nothing the revoked device signs afterwards counts — not a
  registration under any ID or key, not an enrolment with the old password, not a back-dated revocation of the
  others — and a device that has not been given it yet neither merges nor publishes, and refuses the retired
  password. What still holds: the reading, above; and whatever the revoked device wrote before a given device
  learned of the revocation, which that device merged in good faith and hands on (§7.5).
- *A competing change.* The revoked device still holds the enrolment key of the generation before its
  revocation, so on a device that has not been given the new password it can publish a password change of its
  own from there, with every signature the genuine one has. Such a device cannot tell the two apart and does not
  try: it adopts neither on the retired password, tries each author's newest once on a new one, refuses a change
  that revokes itself, and otherwise leaves the choice to the person (§7.7, Z1). What the revoked device can
  still do there is delay: plant changes under devices it registered before it was revoked, so that the person
  has to name the device they changed the password on. A device it registered before the revocation is still a
  registered device after it; the person revokes those too.
- *A stolen local header.* A thief with the device's Keychain (the Secret Key) and database can try passwords
  against the header as it was, offline. A password change elsewhere does not change that copy, and the keyset
  it opens is still the account's: again only the re-key ends it. The KDF floor and the Keychain's protection
  class are what stand in the way until then.

**Changing the password from Settings** (`changePassword`, `ChangePasswordModel`; PRD F10.1). The rule: *an error means
that the password was not changed, and a return that it was, a lock at any moment included; and the person is told
which one opens Watchword, on the sheet or, where a lock closed it, on the unlock screen.*

- *Before the commit* every way out is an error and leaves the account as it was: a wrong current password (one failure
  with a damaged record, `authenticationFailed`), a lock, a revoked device, a registry that cannot be read or that
  changed while the step was being signed. *After it* the call returns whatever happens: a lock, an anchor or a quick
  unlock that could not be written then is made up for at the next unlock. A new wrapped keyset, its header and its
  registry entry go in as one commit, so an app that ends at any moment leaves one password or the other, never none;
  the sheet says beforehand to try the new one, then the old.
- *A commit that throws is settled by what the file holds, not by the error* (`commitOwnStep`: this change, a removal
  with a new password, and the adoption of another device's change). The intent stays in the anchor, the account is
  read again, and `trustedAnchor` judges the two as it does after a crash. The row the intent names is there: the step
  was made, and the call goes on as one that was. The row from before is there: the intent is dropped and the error
  stands. If they cannot be read, the error stands with the intent in place, and the next read settles it; so the
  sentence for a change that was not saved names both passwords. An intent taken back on the error alone would leave a
  row ahead of the anchor that nothing names: the old password opens nothing then, and the new one is refused as another
  device's (Z9).
- *One step of this device's own at a time.* From the intent's write to the end of the commit the session holds the
  intent in memory (`ownStep`). A reader that meets it meanwhile, with the row from before still there, answers from
  before and does not drop it; an anchor written meanwhile by anyone else carries it (`writeAnchor`); a second step is
  refused (`accountVersionConflict`), and so is one while the anchor still names another. It ends with the call,
  whatever the call does. A lock does not touch it, and a crash takes it with the process. Nor does what was read
  before a step replace what the step wrote: a reader settles nothing if a step has begun or ended since it read
  (`ownStepChanges`), and a view along a credential entry the anchor has left is not pinned (`pinRegistry`). Nor is it
  kept: `registry(_:)` reads again if a step began or ended while it read, and keeps nothing it read during one. A view
  of the anchor from before with the entries from after shows this device's own change as another's.
- *What is slow runs off the actor*: both derivations, and the timing probe that chooses the new one's cost
  (`AwayWork.passwordChangeCheck`, `.passwordChangeDerivation`), so `lock()` waits for none of them, here or when a
  device is removed. The salt, the new key's ID and every signature are made on it. The key of the current password is
  zeroised as soon as its enrolment key is made. The second derivation is a long suspension, so the account and the
  registry are read again after it: a change made on this device meanwhile fails this one, and a device added meanwhile
  is sealed by it. They are read once more when everything is signed: a removal of this device that a sync brought
  meanwhile refuses the step (`deviceRevoked`), and any other new entry does too (`deviceRegistryUnavailable`), because
  a change is a checkpoint and must follow all this device had seen. The changes waiting from other devices are judged
  on that same read (below); they are not among the entries that count, so nothing else would show that one had come.
  What a sync stores between that read and the commit is beside the step, as if it had come from elsewhere at that
  moment.
- *Not beside another device's change that stands.* While one does, `changePassword` throws
  `passwordChangedOnAnotherDevice`, before anything is derived and again before anything is written: a second one from
  the same generation would leave the devices with two passwords. (One that arrives as the step is being written does
  so all the same, like two changes made at one moment on two devices.) `revokeDevice` never refuses for one, being the
  way out for a person who did not make the change. **A change waiting here stands while a device that counts here made
  it**, that is, while the person has an answer to it on this device. By its author's standing in this device's
  registry, under the key the change was signed with (§7.7, "Whose change it is"):
  - *Active: it stands.* It may be the person's own. They enter its password, or remove the device that made it; with a
    new password, that removal is a checkpoint over every other change waiting too. So whatever is planted under
    devices that count, and however many they are, one removal ends the wait.
  - *Revoked: it does not.* The person removed the device, here or on another of their devices. Removed with the
    password kept, its change stays listed, and nothing but the person's answer (below) would end that wait.
  - *Unknown: it does not by itself*, and nor does one under an ID registered here with another key. A device can sign
    a change that is listed without counting here for one of three reasons: it was enrolled with the password of a
    change this device has not been given, a device since removed registered it, or nothing that counts did. In the
    first case that change is listed as well, for the entry must descend from it, and stands or not by its own author:
    a genuine change is never passed over because a later one follows it. In the others nothing on this device ends the
    wait, since it cannot remove a device it does not know. The registration is what decides, not the change that this
    one says it replaces (`previous`): whoever set a password on a stolen device and enrolled another with it can make
    that one's change replace any link of the chain they hold the key of, this device's own head included.
  - *Remembered by the anchor, its entry gone from the file* (Z3): nothing here says whose it was, so it stands while
    any device but this one counts here, and any of those can be removed. With none it does not stand: the anchor's
    heads require the entries of every device that counted when the change was seen, so its author was removed or
    unknown. Until then the way on is a sync that brings the entry back; the person can also remove another device,
    with a new password, and set it up again.

- *A change that does not stand is asked about, never passed over in silence.* It cannot be told from the genuine one:
  the person may have changed the password on a phone, set up another with it, and then removed the first here. Going on
  would leave the second out for good (the third limit below), and nothing here knows of it. So `changePassword` throws
  `passwordChangesPassedOver` with the IDs of every change that is listed or remembered, unless the call names them all
  (`passingOver`); it asks before anything is derived and again on the last read before the commit. The person has two
  answers, and both work:
  - *It was me*: they lock Watchword and enter that password. The unlock tries the header of a removed device's change,
    and of an unknown device's (§7.7), and following it brings the devices set up with it. It tries three authors, as
    ever; a removed one comes before the unknown. A device removed here with the password kept stays removed.
  - *It was not me*: they go on, and the call names what they were shown. One that arrived since was not shown, and is
    asked about.

  Whoever plants changes can make the person see the question, not hold them at it. Once a change is made, everything
  asked about has become a fork, and a new waiting change needs the new password's enrolment key. Until then, asking
  again takes a change that a sync fetched between the question and the commit: at most one more question for each sync,
  and none while this device is offline. The change itself needs no connection. The question is not about forks: a
  change made since, which the person followed or made, has sealed those off.

  Three limits remain, all of a removal being the account's and not one device's.
  - A device that holds the account key, and was removed with the password kept or not removed at all, can remove the
    one that made the genuine change. A removed device does it with an entry that names parents from before its own
    removal: no checkpoint has sealed that one, and each of two removals not sealed counts by its place among the others
    (above). The person sees that device removed on the Devices screen, and is asked.
  - The person can take their own word back: they change the password on B, and on C, not told yet, remove B with the
    password kept, then sync C and enter B's new password there. On A, B is a removed device; if they go on past the
    question, A's change is a fork of the one C follows, and C never asks for A's password. Counting only the removals A
    made itself would refuse outright, and leave A held for good by the change of a device the person removed on C.
  - A device set up with a password that was passed over is not known here and never will be: it does not ask for the
    new password, what it writes is refused here (`untrustedAuthor`), and it is not in the list of devices, so it cannot
    be removed. What was made on it is on it alone. The question says so beforehand. The sheet says that the other
    devices *should* ask for the new password, and to export what is on one that does not take it before setting it up
    again, whether it is in the list or not.

  *Removing a device with a new password passes over the changes that wait, and does not ask*: it is the way out for a
  person who did not make the change, and the device they remove is, as a rule, the one that did. A device set up with
  that change is orphaned all the same, as in the third limit. So while a change waits here the sheet says, before they
  remove one, that devices set up with the other password stop syncing with this one, and to export what is only on them
  first (`DevicesModel.revocationWarning`). It is a sentence and no question.
- *The same password is refused* (`passwordUnchanged`, compared as the derivation reads it), and so when a device is
  removed "with a new password": someone changing a password that leaked would be told it was done while it still opened
  everything. *A weak one is only said to be weak*, as at onboarding. *A wrong current password is counted nowhere*: the
  vault is open to whoever types it, and each try costs a derivation. Quick unlock's count is of its own prompts.
- *Afterwards.* The Secret Key and so the Emergency Kit are as they were, but for a password the person wrote on it; an
  archive keeps its own passphrase (§14.1); quick unlock is enrolled again where the biometrics are the same ones, and
  the sheet says what `status()` answers after that: on, off, or, where it could not be enrolled again, asking for the
  new password once first (the next unlock with it enrols it). Quick unlock is enrolled with the key the session holds,
  and only while that is the account's: after a step whose outcome could not be read it may still be the one from
  before, and turning it on is refused until the next unlock with the password (`passwordUnlockNeeded`). The app syncs at
  once where it can, and says whether the new header was saved to the storage, which for a folder is written there and
  not yet uploaded. Other devices open with the old password until their own next sync (§7.7). Whoever had opened the
  vault keeps the keys (above): the sheet says so, and names what does help.
- *The model is the app's, not the sheet's*, because a change and its answer outlast the sheet: closing it takes what
  was typed and not the change, a second tap starts nothing, and the answer waits until it is read. What is typed goes
  when it is submitted, with the sheet and at every lock; typing counts as activity (F5.5).

**Seam for sharing (milestone 4).** `VaultSession.syncVerify` is the one place that decides whether an author may
write to a vault. For a shared vault it gains a second question before the registry's — is the author's account
a member with a writing role, per the membership chain? — and then asks that account's registry about the
device. `currentKeyID(for:)` is the one place a vault's current key is chosen: a key received through a
member's HPKE grant is stored wrapped under this account's Ksym like any other vault key, and the membership
record's key ID replaces the rule there.

### 7.9 Automatic syncing (`AutoSyncPolicy`)

When to sync is a pure function of the clock and what has happened, in the style of `AutoLockPolicy`: no timers
or threads in the package. The app records events (`unlocked`, `locked`, `localChange`, `remoteChangeHint`,
`syncStarted`, `syncSucceeded`, `syncFailed`), asks `decide(now:state:settings:)`, and arms one timer for the date
a `.wait(until:)` names. The rules (defaults in `AutoSyncSettings`):

- after an unlock, at once, whatever else is pending (what was downloaded while locked can now be merged);
- after a local change, once 5 s have passed without another, and never later than 60 s after the first of a
  burst; a change made while a sync runs is kept for the next;
- on a remote-change hint from the transport (a CloudKit push, a file presenter), after 2 s, coalescing a burst;
- periodically: every 15 minutes while unlocked, hourly while locked;
- never two automatic syncs within 10 s of each other;
- after a failure nothing until a backoff has passed (30 s, doubling per failure in a row, capped at an hour),
  then a retry; any success clears it;
- while locked every sync is download-only (F7.5, §7.4), and local changes wait for the unlock;
- a transport that asks for a wait (`syncThrottled(retryAfter:)`, from `SyncTransportError.rateLimited`) makes that
  failure's backoff at least the wait, never more than the backoff's cap: the store's word is a claim (A1), and a
  stated wait of years must not switch sync off.

`WatchwordKit.AutoSyncDriver` is the timer: it records the app's events, asks the policy, starts the sync it
calls for, records the outcome (`AutoSyncOutcome`, from the report or the error), and arms one task for the next date.
The outcome is read from every part of the account's report — its own objects, each vault's log, each shared vault's
pass — so a throttled vault is a throttled sync, with the longest wait asked. Within one sync, the first failure that
stops it stops the rest: `syncAll` hands it to every later vault's engine (`transportStopped`), which merges what it
had downloaded and asks the transport nothing, and the sharing pass stops at its first.
It adds no rule, and takes its clock and its sleep as parameters. Remote-change hints come from `SyncFolderPresenter`
and, once the app registers for them, CloudKit pushes. The app does not create one yet.

A clock that moved backwards cannot show that an interval has not passed, so such a wait is treated as over:
syncing early costs a request, waiting for ever would cost the data.

### 7.10 Starting again after a reset (owner decision, 2026-11-17: re-upload, "but ask the user first")

A store can lose everything it held: the person deletes Watchword's data in their iCloud settings, CloudKit discards
the key that protected a zone, a folder is emptied. Every device still holds all it had, sealed and signed as before,
so the store can be filled again from local state. It is filled again only when the person says so, on each device
that has something to add, because the person on another device may have deleted the data on purpose.

**How a device learns of a reset.** Three signals, and none is trusted for more than stopping and asking:

1. *The transport says so* (`SyncTransportError.storeReset`): a CloudKit zone this device has seen
   (`SyncStoreMarker`) is missing, or CloudKit reports `userDeletedZone` or a reset encryption key (§7.2). The sync
   stops where it stands, as when offline, and creates nothing.
2. *The store holds none of the account's objects, and this device has synced before*
   (`VaultSession.syncAccountObjects`): no device registry entry this device retains is listed, and its sync state
   says it has published or merged some vault's log (`hasSyncedBefore`). This is an emptied folder, or a zone deleted
   on a device whose marker was lost too (A8, a reinstall). The session treats it exactly as the first signal: it
   reports `storeReset` and the sync stops before anything is published, the account's own objects included, in
   every vault and in the sharing pass. A store that never held the account is told apart by what the device
   remembers doing, not by what the store shows: a device that has never published or merged a log publishes as ever.
   *A device move keeps the fact* (V49): an installation restored onto other hardware starts each vault's state over
   for its new device ID (`completeDeviceMigration`, Z181), which before V49 read as new, so a restore into a store
   the person had emptied filled it again unasked (the `SyncStoreMarker` is device-local and outside the backup, and
   CloudKit creates a zone nobody marked). The move asks `hasSyncedBefore` of the old ID's states first and saves each
   empty state with the signed fact `SyncState.syncedBefore` (and the old state's `storeResetSuspected`, and the
   one-shot `SyncState.startedOverByMove` of the third sign, V52); a move made again finds the fact in the states a
   first attempt emptied. (The old state is believed if the session signed it, however old: an A8 rollback of that
   row to an older genuine one drops a carried `storeResetSuspected`, the class of rollback signed local state does
   not detect, V53.) `hasSyncedBefore` also answers yes for any item or
   description in the account's vaults that another device ID wrote, which only a merged log brings: a check that
   can only ask. It also asks where a move left a row of the earlier ID behind (one that did not open, or a vault's
   description where the old state was none), and the person's yes then uploads it.
3. *The engine sees it* (`SyncReport.storeLacksObjects`, `SyncState.storeResetSuspected`): at a listing, before
   anything listed is merged, an object this device wrote and did not delete is missing — a segment past what it may
   have collected (`SyncState.ownUnlistedThrough`, named `collectedThrough` on the branch that made it and renamed at
   the merge, where Z149's `collectedThrough` counts only what was deleted; it never reaches the newest segment it published, since it never
   collects that one, except after its own hand-on snapshot: SR19), or a snapshot it remembers writing; a device sees its own objects
   at once and nobody else deletes them, so an honest store lists them all — *and* it has merged something of some
   stream that nothing listed stands for (a segment past what the listed snapshots it has merged cover is missing;
   what it merged from a revoked device, whose segments are never listed, unless a listed snapshot covers it: SR27).
   This is what a device that was offline during a reset finds when it returns to a store another device has
   started again. The first half alone is not enough to ask (a device restored from a backup remembers less than its
   later self collected) and the second alone is not either (a provider that lags can show a snapshot's replacement
   late). The suspicion is remembered until everything the device has merged is listed or stood for again, because
   what another device uploads can stand for this device's own stream, and so hide the first half, while this device
   still holds more of a third stream than the store does. In a state a device move started over and not handed on
   since, finding nothing lacking says nothing (the state has no record of what was merged, the local store holds it
   all), so there the suspicion ends only with this device's hand-on, which writes the snapshot of everything (V49).
   "Not handed on since" is a signed one-shot bit, `SyncState.startedOverByMove`, set by the move with
   `syncedBefore` and cleared by that hand-on alone (V52), never "no hand-on snapshot held now": the hand-on is
   collected once another snapshot supersedes it, and every later suspicion would then have needed the person's yes
   on this device for good, however much another device uploaded. Once cleared, the state's `merged` stands for what
   the device holds, and a later suspicion ends as in any state. The bit is not cleared by another device's snapshot
   covering everything merged: coverage counts stream positions, and the rows a move carried over (the old ID's
   unpublished edits, merges sealed under it) are at no position of any stream, so only a snapshot of the rows
   themselves stands for them. So a move into an intact store keeps the bit until its first hand-on (the first later
   reset asks this device once), and a hand-on that cannot be written (`ReuploadRefusal.tooLarge`, a Lamport time
   past `maximumVersion`, sixteen names taken) leaves the question standing, and with it no snapshot, no collection
   and no replay: it fails safe, losing and uploading nothing. In a shared vault, which hands nothing on, the rule is
   unchanged.

`AccountSyncReport.storeNeedsReupload` is any of the three (the third only for a vault that can be uploaded again).

**Nothing is uploaded again unasked.** At a store that says it was reset, or holds none of the account's objects,
the sync publishes nothing at all, new edits included: they stay local and go out with the upload. In a store
another device has started again, what this device has published is remembered in `SyncState.published`, which a
reset does not change, so the ordinary outbox never re-sends anything; while the engine's suspicion stands and the
person has not answered, the device writes no snapshot (neither elected nor owed: either would carry the whole
vault) and collects nothing. New edits are still published in the device's stream there — they are new, not a
re-upload — and other devices wait at the gap before them until this device's person has answered. **A replay is
postponed** (`SyncReport.replayPostponed`) whenever the log cannot be listed or the suspicion stands: a replay
forgets what the device published and what it merged, and from a log that is gone it would rebuild nothing, publish
every row the device ever wrote, and lose the knowledge of what to hand on. No timer and no policy reaches the call
below: `AutoSyncPolicy` knows two modes, a full sync and a download, `AutoSyncDriver` calls `syncAll` and nothing
else, and a `storeReset` is to it a failed sync that backs off.

**The call** (`VaultSession.reuploadAfterStoreReset(confirming:)`, which only a screen calls, after the person
confirms). `reuploadPlan()` says what would be uploaded — the account's own vaults and how many items each holds,
and the shared vaults that cannot be — for the question; the call takes the plan the person was shown and refuses
(`reuploadNotConfirmed`) if it no longer describes this device, as `deleteVault` does with its count. It needs the
vault unlocked, this device registered, not revoked and following the current password, and no device move incomplete
(`deviceMigrationIncomplete`: the move would start the states over beneath the upload, and the sync publishes
nothing until it is complete, so the store would be started again and left empty; V51), nor a key of this device's
own that cannot be read now (`deviceKeyUnreadable`), is absent, or is being registered (`deviceNotRegistered`): the
sync would write nothing without it (`mayWrite`, §7.5), which left the store started again and empty in the same way
(V70, from the merge of PR #23's round 24, whose `ownDeviceKey(of:)` it reads just before it marks the upload unfinished
and starts the store again: a check, not a guarantee, since the Keychain can close before the sync reads the key itself,
and then the store is started again and the sync only downloads, the question kept open, V73). It holds the session's
sync lock from before the plan is checked, so no ordinary sync merges anything between the answer and the upload, or
runs between the two steps. Then:

1. `SyncTransport.startStoreAgain()`: the one call that may recreate a store this device has seen and found missing.
   CloudKit saves the zone again (deleting it first where CloudKit says its key was reset, and taking a deletion
   answered "no such zone" as done), keeps the marker, and leaves a zone that exists exactly as it is. It learns
   which by fetching the zone and then reading one record under each of the layout's top-level prefixes with a
   listing's own `name BEGINSWITH` query, never a `TRUEPREDICATE` one (SR20), asking for the encrypted payload and
   fetching the record it lists whole: a zone's metadata is not encrypted and fetches after a key reset, only its
   records answer the reset (SR26), and whether a query for plain fields does, or whether the answer comes per record,
   is not documented (SR29). Only CloudKit's explicit reset deletes, never an empty zone or a transient failure, and
   only if a second look just before the deletion says so too, so a zone another device has started again by then is
   left alone (SR30; CloudKit has no conditional zone deletion, so the window narrows and does not close). A
   transport with no notion of a reset does nothing. Before it,
   each of the account's own vaults that has synced (or was started over by a move after the installation had) is
   marked `storeResetSuspected`, which only its hand-on or a
   store standing for everything it holds clears, so an upload stopped part-way (a lock, the network, the app
   killed) asks again; after it, the lock epoch is checked again (SR21).
2. One sync with `reuploadingSince` the epoch of the answer, which counts only while the vault is unlocked at that
   epoch (`reuploadAnswered`): a lock that overtakes it makes it an ordinary sync (SR21). *The account's objects* need no new code beyond skipping the second signal: every
   sync publishes what the listing lacks of the registry entries the device retains, its account header, a wrap
   under its own name of every vault key it has opened, and every vault deletion it has verified (§7.7). They are
   everything enrolment reads: a brand-new device can enrol from one device's upload.
3. *Each of the account's own vaults* runs its engine with `handingOn`. The engine downloads and merges whatever
   the store already holds again (another device may have uploaded first: merges are joins, so this is only more to
   carry), publishes its outbox and pending deletions as the next segments of its stream, and then, if it holds
   something the store lacks, writes **one snapshot of everything it holds**: every row, whoever wrote it, and a
   tombstone for every erasure it remembers, covering what it had merged of each stream. The precedent is the
   snapshot a device owes for a revoked device's work (§7.5): what this device merged from other devices' streams
   exists on the transport nowhere else now, so it hands it on. Every reader merges every listed snapshot, entries
   first, whatever it covers, and continues each stream from the most any snapshot covers.

**Decisions, and why.**

- *Sequence numbers are never restarted, and no snapshot name is used twice.* The device's stream continues at its
  next number. A number once used was read by other devices under other bytes; using it again is the fork of §7.5.
  The snapshot's coverage of the device's own stream is what lets every reader, new or old, pass the gap where its
  segments were. Every snapshot, the hand-on and one owed for a revoked device or a fork alike (R15), is named by a
  number above any this device has used for one (`SyncState.highestOwnSnapshot`): an emptied store would accept an old name again, and a device that had merged
  the earlier snapshot under it would never read the new one.
- *`published`, `known`, `merged`, the erasures and the acknowledgements are kept as they are.* `published` still
  says "on the transport in something this device wrote": the snapshot carries every row. Nothing is forgotten, so
  there is nothing to roll back to: a device that is told of a reset, truthfully or not, is afterwards exactly the
  device it was, plus what it merged.
- *The stash is never dropped and never uploaded.* Kept entries of kinds this version cannot read (ADR 0009) stay in
  the signed stash. A snapshot cannot carry them (one entry per record; the stash may hold several versions of one),
  so the snapshot of a device that holds any covers its own stream and revoked devices' streams and no other: a kept
  entry names the device whose *object* carried it, which for a snapshot is not the device whose segment did, so the
  stash cannot say which streams carried none. A reader passes the gap in the uploader's stream and waits at the
  others until their own devices, which read the kind and hold it as rows, upload again; `snapshotWithheldBy` names
  them. The uploader's snapshot still stands for all it holds (`SyncState.handedOn`), so it is not asked again.
- *Held-aside and quarantined versions stay where they are.* They were refused as implausible or as work that does
  not count; uploading them inside a snapshot would launder them into every device's vault. They are neither
  published nor dropped: only the person discards them (F7.7).
- *Pending deletions* go out as tombstones in the device's next segments, as always (after every vault's other
  writes, §7.7), and the snapshot carries a tombstone for every erasure the device has published or merged: a device
  whose copy predates a deletion does not bring the record back.
- *A device that was offline during the reset* merges the snapshots it finds on the rebuilt store. If they cover
  everything it had merged, its own stream included, it has nothing to add, is asked nothing, and continues at its
  next number. If it holds more — segments of its own that the others had not merged, or more of a third device's
  stream — the engine's signal asks its person, and its own snapshot hands that on. Until they answer, its new edits
  are on the transport behind a gap, where other devices wait (`SyncReport.waiting`); nothing is lost on any device.
  Declining decides nothing for good: the notice stays, and so does the gap.
- *Two devices uploading at once* each write a snapshot under their own name (`<lamport>-<device>`), and each
  merges the other's at its next sync. The item merge is a join and snapshot coverage is a maximum, so either order
  gives the same vault; a device asked twice writes once, because its own listed snapshot stands for what it held.
- *Shared vaults are refused* (`ReuploadRefusal.sharedVault`, reported per vault whether or not the person was
  asked, and worded for them; a shared vault alone never raises the question). A shared vault keeps its whole log
  and writes no snapshots, because a write cut is a chain of digests of a device's own segments and every version is
  judged through the segment that carried its values (`SyncWriteCut`, `SharedStreamIndex`, §8.10). One member's
  device holds the other members' work but not their segments (they are not kept once merged), cannot sign in their
  names, and a snapshot would hand their work on with no segment for any judge to count it by. So nothing is
  uploaded for a shared vault: it stays on each device as that device holds it, readable, with nothing dropped, and
  its log does not sync again (new edits are still published as segments, behind a gap nobody can pass). What a
  sound rebuild would need: every device keeping the signed objects of the shared log byte for byte — they
  authenticate themselves, so any member's device could then create each again under its own name, with every cut
  chain verifying as before — or a membership record that restarts the log under a later format (§8.9). Not
  designed. While a shared vault's log is missing its replays are postponed like any other: a change of head still
  takes out the versions that no longer count, and what a replay would rebuild of such a record stays held aside for
  the person (`06-adversarial-review.md` §S).
- *A vault too large for one snapshot* (the 64 MiB envelope limit, §5) is refused (`ReuploadRefusal.tooLarge`) and
  nothing is written for it; snapshots in parts are not designed, and the question comes back at the next sync.

**Threats.**

- *A1 can fake a reset at will* — delete the zone, empty the folder, delete one device's newest segment, answer
  `zoneNotFound`, or put an old copy of the store back. The device stops or asks; it uploads nothing unasked. If the
  person confirms, the store receives a snapshot of record envelopes it was given before, under the same keys, and
  account objects it held before: it learns nothing new (a store that in fact still holds everything receives
  nothing at all). No device is rolled back: nothing in the path forgets, overwrites or deletes local state (the
  record store, the sync state, the stash, the quarantine and the pending deletions are written only by the ordinary
  merge of verified objects), and every other device merges the snapshot as a join, under the same signature,
  registry, context and version checks as any snapshot. A1 can make the question appear again by deleting again;
  that is withholding (Y7) with a prompt, and declining costs nothing but the sync A1 could stop anyway.
- *A reset must not look like "never set up".* On CloudKit the marker makes a missing zone `storeReset` for every
  operation. Where no transport says so, the second signal does: the account's objects are not put back, and nothing
  else is published. What tells the two apart is the device's own sync state, which the store cannot write. A8, who
  can, can erase it: the device is then a "new" one to itself, and publishes the rows it wrote again, unasked, as
  segments from its first number. The store gains ciphertext it held before, under the same keys; the reused numbers
  are the fork of SR15. A store emptied of everything but one registry entry is not "emptied" either (SR18): the
  account's small objects are put back as ever, and no vault's contents are: a device whose only work in a vault was
  a revoked device's, handed on in a snapshot the store then lost, is asked rather than writing it again (SR27), and a
  snapshot is remembered from the sync that writes it, not only from the next listing.
- *The person deleted the data on purpose, on another device.* Hence the question, and its wording
  (`ReuploadQuestion`): it says the data is gone from the sync storage, that this may have been deliberate, what
  will be uploaded (how many items in how many vaults, and the encrypted keys and device list), that uploading
  undoes a deletion made elsewhere, and what cannot be uploaded (shared vaults). Declining leaves the device as it
  is. **Not undone unasked, but not prevented either:** each device asks its own person, and nothing tells a second
  device that the first person said no.
- *A revoked device* still holds the account key. Its session refuses the call (`deviceRevoked`) and publishes
  nothing. A modified client on such a device could fill an empty store with the registry as it knew it, without its
  own revocation, and a brand-new device enrolling from that store alone would not learn of the revocation until a
  trusted device uploads. That is the limit §7.8 already states for a store that withholds a revocation (A1 can do
  as much without a reset); no existing device is affected, since a registry only grows.

**Limits** (`06-adversarial-review.md` §S). A shared vault's log does not sync again after a reset (SR11). A device
that never published in a vault, was offline during the reset and alone holds more of a stream whose device is gone
is not asked by the engine (SR14). A device whose sync state was rolled back *and* whose store was then reset has no
listing to tell it how far its stream had gone, and can publish under numbers other devices merged under other bytes;
they read its later snapshots, not those segments (SR15). Each device asks its own person, and a refusal on one is not
known to another (SR16).

**Adapters.** `CloudKitTransport.startStoreAgain` is tested on a Mac over a fake database and has not run against
CloudKit (that a zone whose key was reset must be deleted before it is saved again follows Apple's
documentation and is unverified, as are saving a zone again after `userDeletedZone` and a zone fetch succeeding
after a key reset while its records answer the reset, SR26, and how a query reports the reset, SR29). `CoordinatedFileSyncTransport`
needs nothing: its folder is created by the first write, and an emptied folder is the second signal. The Devices
screen shows the notice, an "Upload Again…" button and the question as an alert (`DevicesModel.askToUploadAgain`,
`confirmUpload`, `declineUpload`; `Apps/Shared/DevicesView.swift`). It says the
upload is done only when every vault the plan named ran and nothing is still asked for
(`DevicesModel.uploadFinished`); a vault outside the plan, a shared one waiting for its key say, does not hold it back
(SR28).

### 7.11 The band keyring (ADR 0011 phase 2, first slice; as built, not wired in)

ADR 0011 (accepted) replaces the log with state sync in band files; phase 1 built `BandSyncEngine` in `WatchwordSync` over the
`BandKeyring` port and fakes. This slice gives the port its production implementation: `VaultBandKeyring`, beside the
log's keyring (`VaultSyncAdapter`, §7.6), in `VaultSession+Bands.swift`. It is a type of its own because the band port's
registry reads throw and the log's `SyncKeyring.retiredAuthors` does not, and one type cannot witness both (the merge of
PR #24's round 20, review K10-1). Nothing in `VaultSession` runs a band engine yet; the engine switch is a later slice.
Its suites run in the Mac package job over CryptoKit, and on Linux over swift-crypto (ADR 0006), where a pass is
evidence about the logic only.

- **One adapter, the same rules.** It holds the session and never a key; every key operation reads the keys after its
  last suspension and throws `SyncKeyringError.locked` once `lock()` has run, whatever that suspension answered: a
  value, the keyring's own answer (`trustedKeyUnavailable`, `notPermitted`, `untrustedAuthor`) or a store error mapped
  to `SyncKeyringError.other` (`bandAnswer(after:)`: the shared-vault check, the directory check and the device key's
  signature; merge gate r3 on PR #25, finding 1). A lock always wins, and the engine reports it as `locked`, never as
  a stop. The one exception is a `StorageFailure`, thrown as it is, lock or not: it stops the sync (the engine's
  `isFatal`, asked first).
- **Sealing.** `RecordCipher` under the vault key, in the context the engine derives from the band's location
  (`BandLocation.envelopeContext`: the device as record ID, the counter as record version, format, count and index in
  `schemaVersion`, kind `syncBand`). A band is sealed only under the vault's *current* key: a context naming any
  other is `unknownKey`, and one of another kind `BandKeyringError.notABand`. Opening uses whichever key of the vault
  the context names. A key this device does not hold is `unknownKey` (it may yet arrive: the engine defers the band);
  every other failure, a context of another kind included, is `authenticationFailed`, and so is a key ID this device
  holds for another vault (review K5-1, as R10-2 is at the record level): S38 never lets this vault's key in under that
  ID, so no wait can open the band. At `openBand`, where the band's bytes are, the engine refuses the band for its bytes
  and remembers it rather than fetching it at every sync. The band digest answers the same `authenticationFailed` for
  such a key, but there the engine takes the answer for the keyring's failure, a stop (`.other`: `checkedBand`, and
  `placedBand` through `aboutTheCurrentKey`), and remembers nothing (merge gate r2 on PR #25, finding 3).
- **Signatures.** `DualSignature` (the account key's and the device key's) over `name ‖ 0x00 ‖ envelope` under
  `SignatureDomain.syncBand` (raw value 12), a domain of its own: band and segment messages have the same shape, and the
  domain alone keeps a signature for one from verifying as the other. The keyring signs only a band named after its own
  device, of a vault it holds a key for. `verifyBand` follows `syncVerify`: the author must be registered and not
  revoked, the account key is the keyset's own while unlocked and the Keychain copy (`accountSigningKey`, with the
  registry anchor) while locked, and with neither nothing verifies (`trustedKeyUnavailable`, which the engine defers,
  never remembers). The message must name a band of that author in that vault, the name compared as bytes with the
  canonical name's (review K1-7).
- **Band digest** (`BandKeys`, `WatchwordCrypto`): `band key = HKDF-SHA256(ikm: vault key, salt: vaultID ‖ keyID,
  info: "WW-sync-band-v1")`, and the digest is the first 8 bytes of `HMAC-SHA256(band key, recordID)`, big-endian; the
  engine reduces it modulo N. The band key is derived per call and zeroised before the call returns, so a lock finds
  none to zeroise. Known answers from Python's `hmac` and `hashlib`, the HKDF step included (`BandKeysTests`). The
  keyed digest keeps A1 (and a former member, after a rotation) from computing which band a record is in, but the
  assignment is fixed for the life of the key, and a private vault's key never rotates: a record's band index is a
  stable 1-in-32 pseudonym to A1 for years. Every edit of a record changes the same band of the writer's files, so A1
  sees "band 7 of device B changed" with its time and size, a periodic edit (a password changed monthly) becomes a
  recognisable pattern, and a band's size bounds how many records share it. This is ADR 0011's band-level leak (which
  of a device's bands changed when, and their sizes) made persistent per record (review K1-4).
- **Trusted and retired authors** come from the registry as evaluated (§7.8): the devices registered and not revoked,
  and the revoked ones.
- **Verification epoch.** SHA-256 over a label (`WW-sync-band-epoch-v2`), the vault ID, the evaluated registry (genesis,
  the credential entry followed, the heads, each registered device's ID and key, the revoked IDs), the IDs of the
  vault's key wraps in the local store, and the keyring's own refusal inputs (`BandKeyringRefusalInputs`: the dual
  signature's version, account length and device bound as `DualSignature.decode` checks them, the band signature
  domain's raw value, and the band-key label, which names the digest's derivation and so where a record falls). All
  public: the epoch is the same locked and unlocked and on every device with the same registry and build, moves with
  every registry entry applied, every key wrap added and every build that changes an input, and carries no key
  material. The inputs are PR #24's merge-gate round 3 applied to this keyring: the band engine remembers a band refused
  for its bytes until its token or its refusal epoch moves, so every value a refusal the engine takes for the bytes
  depends on must be in that epoch, and an answer resting on local state the epoch does not hold (the directory, the
  account row, the sharing state, a store read) is never such a refusal, but `trustedKeyUnavailable`, `notPermitted`
  or `SyncKeyringError.other` (the port's rule, `BandKeyring`, merge gate r5 on PR #25; the next items apply it). The
  engine's own values are its `BandRefusalInputs`, after this keyring's epoch and 0xFE, and the merger's admission
  comes last, after 0xFC. The keyring's epoch is preceded there by its length, eight
  little-endian bytes (`BandSyncEngine.refusalEpoch`; merge gate r1 on PR #25, finding 3): the port lets a keyring's
  epoch have any length, and without the prefix two splits of the same bytes between it and the inputs were the same
  epoch, so a move in one could be cancelled by a move in the other. Left out on purpose: the envelope cap and header
  version `openBand` opens under (the engine's inputs hold both), a band name's grammar (the band format's version), a
  key held for another vault (fixed for the key, S38), the signature primitives' grammar (reached only through a new
  device key algorithm, in the registry, or a new `DualSignature.version`), and whether the account's directory lists
  the vault, which no refusal for the bytes rests on (next item).
- **A vault the account's directory does not list** is `trustedKeyUnavailable` ("not known yet whether bands serve the
  vault") at `currentKeyID` and at `verifyBand` (`requireBandDirectoryListing`; merge gate r1 on PR #25, finding 2),
  never `untrustedAuthor`. The directory is rows A8 can delete and the log can bring back, and it is not in the epoch;
  `untrustedAuthor` is an answer the engine remembers for the bytes, so after A8 rolled the store back and deleted the
  row, this device's own band's copy, the only holder of the rolled-back versions, was refused as junk and written
  over. Now the engine's first question stops the pass before anything is listed
  (`stoppedBy == .trustedKeyUnavailable`), as does a publish's, a row deleted part-way defers the band at `verifyBand`
  (an own band held, named in `ownBandsNotJoined`), nothing is remembered, and once the row is back the next sync joins
  the copy
  (`unlistedVaultStopsAndNeverRefusesTheOwnBand`). The engine switch is still to
  run no band engine for such a vault (ADR 0011, "Phase 2 needs"), as defence in depth. A `lock()` that lands while
  `currentKeyID` reads the directory is `locked`, as at every other suspension, not the `trustedKeyUnavailable` of the
  listing it read (merge gate r2 on PR #25, finding 5) nor the `other` of a store error the read then met (merge gate
  r3, finding 1); a `StorageFailure` stays fatal. The account row is not in the epoch either: with none (A8
  deleted it), `verifyBand` has no registry or account key to trust and answers `trustedKeyUnavailable`, as for a
  registry that cannot be evaluated, never `untrustedAuthor` (merge gate r2, finding 4; unreachable through the engine
  today, whose first question needs an unlocked session, which holds the account).
- **Shared vaults are refused** (`SyncKeyringError.notPermitted`, the port's own word for a vault it does not serve) by
  every keyed operation and by `verifyBand`, and list no trusted authors: a shared vault's objects are judged write by
  write against its chain (§8.10), and bands there need ADR 0011's write admission (decision 3) and P4, not built.
  Whether a vault is shared is asked as the log asks it (`isMarkedShared`), after reading both the account's markers and
  the signed sharing state, as the log's sync does before any log (§8.8): the markers are rows A8 can delete, and an
  owner's vault that never rotated is then shared only by its ledger (review K1-1). For bands, every vault the sharing
  state lists is shared, whether or not its ledger restored (`SharingRuntime.listedVaults`, review K2-1): with the
  markers deleted and the vault's `.owner` row deleted or its `.ledger` row damaged, the listing is all that says so. A
  row planted there closes a private vault to bands only; until the switch it stays on the log, so Z50 is untouched. A8
  deleting the markers *and* the vault's `.ledger` row (the row the listing reads) remains Z77's residual.
- **Not yet known is deferred, never private.** Which vaults are shared is known only once the markers are read and the
  sharing state loaded, so until then every vault but the Personal one is `trustedKeyUnavailable`, which the engine
  defers: while sharing is not configured in the session (review K2-2: a keyring that cannot read the state cannot tell
  an owner's never-rotated shared vault from a private one), while locked after a relaunch (the load needs the keys),
  and after a read that failed. **The engine switch must therefore configure sharing (`configureSharing` over the App
  Group's `sharing.sqlite`) before any band pass, on every device of the account**, or every vault but the Personal
  one waits. A lock that lands during the load is `locked`, not `trustedKeyUnavailable`. **It also needs an answer
  for a private vault the keyring refuses because of a planted row** (review K3-5): `listedVaults` grows from the local
  sharing state alone, whose `.ledger` rows A8 can plant under a private vault's ID, and it is never narrowed in the
  session. Such a row closes that vault to bands, fail-closed. The switch deletes the log (ADR 0011), so the row would
  then stall the vault's sync (no worse than A8 deleting the store, but a new way to cause one): to be fixed, or
  accepted, before the switch.
- **Costs of that** (review K2-3). A sharing state that cannot be read is read again at most once per
  `VaultSession.bandSharingRetryInterval` (60 s) at the same lock epoch and load generation, not at every per-record
  `bandDigest`; a lock, a new configuration, a pin made or a clock set back retries at once, and every answer
  meanwhile is `trustedKeyUnavailable`. A new configuration moves the load generation, so a load of the earlier
  configuration's store still in flight settles nothing for it: it neither marks the state loaded nor records a failure
  (review K3-1).
- **A locked pull reads nothing, for any vault** (review K3-7). The engine's first question, `currentKeyID`, needs the
  keys, so a locked session ends a band pull before anything is listed, the Personal vault's included, and the report
  says `locked`, not `stoppedBy`: being locked is no answer about whether bands serve the vault. Before review K1-2 a
  locked pull listed, verified and fetched up to the first band that needed a key, and staged nothing, so nothing is
  lost; meanwhile the log's `syncVerify` verifies every private vault locked, a known availability cost accepted for
  failing closed. Phase 2's staging while locked (ADR 0011) needs a precheck that works locked and tells "locked" from
  "not served": `verifyBand` is the model, since it needs public state only. Even so, after a relaunch every vault but
  the Personal one stays `trustedKeyUnavailable` until the first unlock loads the sharing state (the load needs the
  keys); after a lock in the same launch the markers and the loaded state are kept, and the answer is known.
- **What the engine does with the answer** (review K1-2). It asks once, with `currentKeyID`, before it lists anything:
  on `notPermitted` the pass stops and the report says so (`BandSyncReport.stoppedBy`), with nothing fetched, refused,
  kept aside or remembered, and no publish; on `trustedKeyUnavailable` or `locked` the pass is left for a later sync.
  A vault that stops being served part-way (a marker loaded by a concurrent call) ends the pass where it stands: the
  band in hand is neither joined nor remembered, and no record of it is kept aside. An error of a type the port does
  not name is reported as `keyring(.other)`, never as a malformed band, and ends the pass the same way, a pull's or a
  publish's (review K3-3). **Only what a keyring or merger call threw, or a record store call outside its port's
  contract, is a stop** (review K4-2, K6-2): a publish tags the keyring's answer at each keyring call it makes (`keyed`:
  placing a record in its band, sealing, signing) and reports only that; a failure of anything else in a publish (the
  state store's save, a codec) is thrown, as in a pull, never taken for the keyring's. A pull's catch sites enclose
  keyring and merger calls and checks whose errors the engine names. A failure of local storage stops a sync and never
  rejects the object. The record store throws `StorageFailure` by its port, which stops the sync by a throw, as
  everywhere; any other error from any record store call of a pull or a publish (the join's read, the scans, the
  commits, `contents`, the settled state's read and commit), whatever its type, is outside the port's contract and ends
  the pass with a report, `stoppedBy == .other`, like the keyring's, with nothing refused, kept aside, stashed or
  unstashed (`stored`, `StoreStop`), and `erase`, which has no report, throws it. A type means what its port says only
  from that port: an `EnvelopeError` or `authenticationFailed` from a store is not the bytes', a store's `notPermitted`
  is `.other`, not "bands do not serve the vault", and a store's `locked` is `.other` and sets no `locked`, since the
  store holds no key: only the keyring says the vault is locked, and its first question at the next sync reports a lock
  that is real. The rule holds wherever this device's record store is read on a band sync's path, by the engine or by
  the production keyring (review K8-2): `verifyBand` reads the account (until the session holds it), the registry's rows
  (until it is evaluated) and the vault directory (at every call), and an error there is mapped before it leaves the
  keyring, since the engine cannot tell it from the port's own answer about the band (`bandStoreRead`,
  `bandStoreError`): a `StorageFailure` as it is, anything else `SyncKeyringError.other`, a stop; the registry's own
  answer that it cannot be evaluated stays `trustedKeyUnavailable`. Passed through, a store's `EnvelopeError` at the
  directory read refused this device's own band's copy for its bytes, and the band was written over it, losing a version
  only that copy held after a rollback (A8). The registry's three reads (`trustedAuthors`, `verificationEpoch`,
  `retiredAuthors`) throw since the merge of PR #24's round 20 (review K10-1): the store's errors mapped the same way,
  and a registry that cannot be evaluated (no account, an anchor or signing key unreadable, a row the anchor names
  missing) `VaultError.deviceRegistryUnavailable`, but for one wait: where the Keychain withholds the anchor or the
  account key's copy because the device is locked (`KeychainError.interactionNotAllowed`), the read throws
  `SyncKeyringError.locked` (`bandRegistryWait`, the merge of PR #24's round 21, R20-2), which the engine reports as
  locked, with nothing saved, the vault's keys resident or not. They used to answer a failed read with nothing (`try?`),
  and "nothing retired" made a retired carrier look live, so the stash join let its version go to bands nobody fetches
  again. The engine takes any error from them but a `StorageFailure` or a wait for the keyring's failure
  (`registry(_:)`, `.other`), asked before the pass's state changes and reported as a stop: the pull's three before the
  refusal epoch resets anything, the stash join's before its copy of the state, `fetchAndJoin`'s before the band loop, a
  publish's hand-on through `keyed`.
  (Review K6-2: an error of no known type used to stop the pass at the join's read and be thrown at every
  other call, while the docs said both. Review K7-1: an error of a known type kept that type's meaning, so at a join's
  read an own band's version was refused for its bytes and, with the quarantine full, lost, or stashed for a "lock",
  or, in the stash join, kept aside and taken out of the stash that was its only copy.) Answers about the current key
  are never the bytes': `currentKeyID`, at a pull's first question, part-way and at a publish, this device's own
  placements in a pull (the stash join's, `settle`'s) and every placement a publish makes (the unplaced own writes, the
  scan, `contents`, `handOn`, all under the key the publish asked for, so K5-1's reading never applies there) take any
  answer that is neither a deferral, a stop nor a storage failure for the keyring's failure, a stop
  (`aboutTheCurrentKey`, `placedBand`, and in a publish `placedBand` inside `keyed`, `publishedBand`; review K6-3, K6-6
  and K7-2: an `authenticationFailed` there once refused the entry as the bytes', the first question threw what a later
  one reported, and a publish threw what `settle` reported). The one exception is `erase`, which has no stop and asks
  `currentKeyID` and its record's band raw, throwing whatever the keyring threw; `noteCommitted`'s placement forgets on
  any failure (below). At a keyring call any error that
  is not fatal and does not defer is the keyring's failure, a transport's error included (review K4-3: one used to be
  refused with the record and kept aside); a transport's own errors keep their handling where the transport is called
  (listing, fetch, put), and those calls are inside no catch that asks. Every stop leaves the saved state as it was
  committed before the band, retry or join in hand, with two exceptions: a stop at the seal leaves the counter that
  write reserved used (`BandSyncState.counter`), as `locked` there does (review K3-6), harmless since readers' high
  water and floors come from written bands and no band names the counter; and a stop met placing a committed join's own
  writes (below). A local storage failure is not the keyring's: any `StorageFailure` (`SQLiteRecordStore` lets its
  connection's failure through, and a keyring or merger that reads the store passes it on) ends the sync as a thrown
  error, as in the log engine, at every keyring call whose answer the pass uses, the key a join places its own writes
  under included (review K4-4: that `currentKeyID` was `try?`, and swallowed a stop too). The one keyring call whose
  failure is not acted on is `noteCommitted`'s placement, a cache's invalidation: any failure forgets every remembered
  own copy, which costs a download at the next publish and decides nothing.
- **Beside a lock, and at the merger** (the merge of PR #24's R8 and R9 rounds into PR #25). A lock and a stop are
  both reports, never throws, and each error is one or the other (`locked` defers; it never ends a pass as a stop).
  Neither hides the other: the first met ends the pass, and where one report carries both (a lock and then, finishing a
  join already committed, a stop) `sync()` publishes nothing, the caller acts on `locked`, and the next sync's first
  question asks about the vault again. A publish reports a lock anywhere in it (R9-2, K4-6) and the stop beside it,
  its join of its own band's copy included: that join keeps a report of its own, absorbed before any error leaves it
  (review K7-3: a record store stop at its commit used to discard the lock it had met). A
  stop met while a committed join's own writes are placed in their bands (`settle`) cannot leave that band unjoined any
  more: as with a lock there, the key of that own write and of every one not yet placed is kept
  (`BandSyncState.unplacedOwnWrites`, review finding R10-3; no further keyring call is made), the join's state is
  saved, the stop is reported, and the pass ends after that band. The next publish places each kept key through the
  same tag as its other placements (`placedBand` inside `keyed`), so a stop there is reported, the same answer as in
  `settle` included (review K7-2), and the keys stay saved, and marks that band alone. Of the merge of PR #24's tenth
  round: a stash entry this device has not opened (review finding R10-1) is
  admitted, and where its carrier is retired here its band placed, inside the stash join's own catches, so a stop at
  either leaves it unopened and nothing of that join committed. At a merger call only the merger's verdict on the
  bytes is the bytes' (`BandAdmissionError.doesNotOpen`, review finding K4-1); `notPermitted` reached through the merger
  ends the pass, as at every merger call; a storage failure is thrown; a lock or a key not held defers; and every other
  failure of the merger's, `SyncKeyringError.other` and an error of a type the engine does not know included, is the
  reader's own (`admissionFailed` at `admit`, `mergeFailed` at a merge): the version is kept aside for now and its band
  fetched again, or, in an own band, it is kept in the stash under this device, unmarked and named (review finding
  R10-4), and the band is written without it until it opens (review finding R12-1; until PR #24's round 12 the band was
  not written while the version did not open). The parking of an own
  band's versions out of reach (review K3-2) asks the merger the same way. Review finding R10-2 changes what the merger
  answers, not how the engine reads it: a record naming a key ID the reader holds for another vault is the bytes'
  (`doesNotOpen`), one naming a key it does not hold at all its own (`admissionFailed`).
- **Where a lock is met, and which answers stop** (review K5). A lock is reported wherever a keyring or merger call of
  a pass meets it, and no further keyring or merger call is made: at the first question, at a band's verification
  (which also ends the pull's fetch loop; before, a verification's lock deferred that band and the pull read on), in the
  parking of an own band's versions out of reach (before, a lock there was named as the band's and the pull went on to
  the next, publishing in `sync()` as if no lock had come), and at the stash join's or a publish's question for the
  current key (before, a lock there read as "no current key", and `sync()` reported an own band not joined instead of
  the lock). A pull ended by a lock or a stop before its fetch loop does not start it, and one ended in it does not go
  on to the retry of what was out of reach. The one call made after a lock or stop is `settle`'s, finishing a join
  already committed (above). Which answers stop depends on the call (review K5-5): at a keyring call of a pull
  `notPermitted` and `other` (`trustedKeyUnavailable` defers that band, and the pull reads on), at a keyring call of a
  publish all three (a publish that cannot place a record cannot write its band), at a merger call `notPermitted`
  alone. The report names the keyring's answer as given, also where a publish's tagged call ran inside another
  (review K5-6). Of the merge of PR #24's eleventh round: the record loop parks an own band's version only where its
  join saw it open (review finding R11-2) and otherwise holds the band back; every failure before that
  point is classified above it (a deferral, a lock, a stop, the bytes', `admissionFailed`, a storage failure), so an
  error the engine does not know at the band digest ends the pass as a stop (`.other`, review K4-3) and the hold-back
  is defence in depth. An entry that opens in the stash join marks its band dirty whoever of `handOn`'s carriers
  carried it (R11-1); placing it asks the current key's band digest, where a lock defers the placement and, now, ends
  the pull (K5-2). Of the merge of PR #24's twelfth round: an own band's version this device has not opened (its
  admission failed, or it or the band digest waited for a key that is not a lock) costs that version alone (review
  finding R12-1): it is stashed under this device, unmarked and named, and the band is written without it; only a lock
  (reported, the pass ends) and a copy not read whole still hold an own band back, and a stop holds nothing because
  it ends the pass before any write, with what the band in hand stashed dropped with it. PR #24 classified an error
  the port does not name at the band digest itself, as a thrown `BandSyncError.keyringFailure` (R12-3); now the
  reported stop wins: `band(of:)` passes the keyring's answer through, the wrapper that asks classifies it once
  (`checkedBand` at a band check, `placedBand` at an own placement in a pull, `placedBand` inside `keyed` in a
  publish), and `keyringFailure` is gone. That matters most where R12-1 adds keyring calls: the
  stashed version's placement at every write (`handOn`, through `keyed`) and at the pull where it opens (the stash
  join's catches) report a stop and keep the version unmarked; a lock in the parking loop keeps K5-2's report and
  `break`, with what was parked or stashed before it saved (`BandUnopenedStopTests`). Of the merge of PR #24's
  thirteenth round: PR #24 stopped the sync at `verifyBand` and `openBand` too for an error the port does not name
  (R13-3), and for a failure of storage while a copy is verified (R13-1); here `isFatal` and then `endsPass` stand at
  both catch sites, so the storage failure is thrown and the keyring's is a reported stop, and the copy is never
  refused for either. Such versions now have a share of their own (`(1 + R)^2` times the per-device stash bounds,
  review finding R13-2): past it the version is not stashed, it is named (`ownStashFull`), and its band is held as
  before round 12, not written over the copy that holds it. The share is asked only where a version is about to be
  stashed, after every lock and stop arm, and makes no keyring call, so a lock or a stop met before it leaves it
  unasked, and one met after it in the same pass keeps its own outcome: a stop drops the band's join (with the
  share's count, which is the band's), a lock commits what joined before it without the version, and in either case
  the band is not written (`BandUnopenedShareStopTests`). The parking loop keeps the version within the share in the
  state it saves (`next`), not in the one it then overwrites. Of the merge of PR #24's fourteenth round: a band held
  past the share was read whole, so its passed-over entries replace what the own slot held, and it is still not
  joined whole, its token not recorded and the band not remembered (a flag of its own, `held`, beside the `deferred` of
  a copy left unread, review finding R14-1). Here a lock in the same band also sets `deferred`, so the band, part
  unread, only adds; a stop in it is reported before anything of the band is kept, so the flag is never read; and a
  lock or a stop in a later band of the pass leaves the held band's join as it was committed: replaced, not
  remembered, not written, and fetched again at the next pull, alone or not (`heldBandThenLaterBand`, and
  `pastTheShareThenStopInTheBand`'s pull alone). Each of the three arms that hold a band replaces
  (`heldBandReplacesItsPassedOverEntries`, run once per arm, PR #24's review finding R15-1); here the catch-all's
  not-opened arm was reached only by the keyring's digest at `checkBand` throwing an error of a type the engine knows
  that is neither a stop, a deferral nor the bytes', outside the keyring's contract (a record store's error of any type
  but a `StorageFailure` is a stop, review K7-1), and since the merge of PR #24's round 20 the band check maps that too
  (`checkedBand`), so no port reaches it: defence in depth, and the test runs the two arms that remain. Of the merge of
  PR #24's fifteenth round: PR #24's test, run once per arm, is the one kept; its store-failure case throws
  `mergeFailed` here, where PR #24's store threw an error of no known type, which here would stop the sync before the
  arm (`unclassifiedStoreFailureStopsBeforeTheShare`); from review K7-1 until the merge of PR #24's round 20 the case
  was `knownErrorBeforeAdmission`, which the digest threw, the store's error being a stop too (round 20 removed it, and
  `knownKeyringErrorBeforeAdmissionStopsTheSync` pins what replaced it); and every case also checks that the
  pass neither stopped nor locked (the test is `unclassifiedStoreFailureStopsBeforeTheShare` since review K6-5, which
  found its old name, "holds the band", describing what it does not). Of the merge of PR #24's sixteenth round:
  its K6-1 (`StashedEntries.unjoined`, kept by `keep`, `park`, `stashUnopened` and `unstash`) merged as it is, and
  PR #25's parking-lock tests also check that the band is named in `deferred`; PR #24's
  `intrinsicPlacementErrorKeepsTheEntryStashed` expects the report here (`stoppedBy == .other`, nothing refused) where
  PR #24 threw `keyringFailure`, and `intrinsicSettlePlacementStopsAndKeepsTheKey` pins `settle`'s placement the
  same way; an error of a type the engine knows before admission stashes the version unopened, in the state the band
  saves (review K6-4; after review K7-1 the keyring's digest threw it, since the store's would be a stop, and after
  the merge of round 20 that is a stop too, `knownKeyringErrorBeforeAdmissionStopsTheSync`), and with room in the share
  costs that version alone, without holding the band (review K8-1). Of the merge of PR #24's
  seventeenth round: the stash's marks are settled at every load (`settleMarks` in `loadSettledState`, saved before
  anything else, beside the `stored` settling of pending deletions) and, since the eighteenth, settled again
  before every band's counter reservation in every configuration (a debug build traps there) and checked before every
  `put` in debug builds (`marksSettled`); every write into an own slot of a carried kind is `park` or
  `stashUnopened`, which mark what they insert, and every stop it adds (`endsPass`, `PublishStop`, `StoreStop`,
  `placedBand`'s) discards the state it would have saved, except `settle`'s, which saves the committed join with the
  unplaced keys, and every insert in that join is `park` or `stashUnopened`, which mark: so it needed no marking of its
  own (review K8-3 found the exception left out). Of the merge of PR #24's eighteenth round: an entry refused for its
  own bytes (round 18's `refusesTheEntry`, narrowed by the nineteenth) leaves the own slot with its mark from the
  catch-all arms, and no stop (the keyring's `.other` or `notPermitted`, an error of no known type, a `StoreStop`, a
  `StorageFailure`) takes an entry out, because no stop is of an intrinsic type: each boundary maps what a port throws
  outside its contract (`stored`, `aboutTheCurrentKey`, `admitted`, and `checkedBand` for the band check's digest; the
  keyring's `bandStoreRead` maps its own store reads, which are about a band or the registry, never a record), whatever
  the order of the arms (review K9-2). A stop met later in the same copy discards the eviction with the state; a lock
  met later commits what the run joined and saves it, the eviction beside its keep-aside, as a lock does everywhere
  (K5-2, review K9-4); `settle`'s saving stop saves an eviction only beside its keep-aside, which an eviction needs
  since the nineteenth round (`settleStopSavesAnEvictionBesideItsKeepAside`, in the stash join, review K9-3). The stash
  join refuses an entry that does not parse, a step that calls no port, and a stop later in that join discards the
  refusal (`knownStoreErrorInTheStashJoinKeepsTheEntry`); and the repairing settle sits after the `contents`
  and `handOn` reads, with no stash write between the reservation's save and the `put`. Of the merge of PR #24's
  nineteenth round: an entry leaves a slot this device writes into its bands only for a refusal of its bytes alone
  (U5's ceiling) made by the entry's own checks, once the quarantine holds it and never where marked opened
  (`unstashRefused`); a version refused for a reason that may be the reader's stays on the device, in the stash (the
  record loop, the parking loop; since the twentieth round whatever the quarantine holds, R19-6); a restore's former
  device ID keeps its slots' marks (`formerDevices`), and its slot keeps them in the stash join too (R19-1). Nothing
  the band check throws evicts an entry (review K9-1): only U5's ceiling does, and only the entry's own checks throw it.
  Since the merge of the twentieth round the band check's keyring answer is not the record's at all (K9's residual,
  `checkedBand`): `band(of:)` passes the digest's answer through, and the band check takes anything but a number, a
  deferral, a stop or a storage failure for the keyring's failure, a stop, so it takes no quarantine place and is not
  named as the record's reason (`bandCheckAnswerTakesNothingOutOfTheOwnSlot`,
  `bandCheckAnswerOnAPassedOverEntryIsAStop`); K5-1's `authenticationFailed` is judged at `openBand`, before any record
  is checked. The parking loop's new arm keeps into its copy of the state, which it saves; and the stop test
  (`refusedEntryStaysThroughAStop`) covers a lock and the merger's stop and lock, in the record loop and inside the
  retry (K9-2), and `evictionIsSavedOnlyWithTheRunThatMakesIt` a stop and a lock met after an eviction in the same copy
  (K9-4); since review K10-2 the stop test also counts the merger's admissions, so a lock in the retry taken for a key
  not held (admitted again by the parking loop) fails it. A held band costs two fetches, joins and passes over the stash
  per `sync()`, and is named twice in `deferred`, which lists occasions (R15-2), only where the pull neither locks nor
  stops: after one that does, `sync()` publishes nothing, so the band is fetched once.
- **Open.** A band entry's `device` (who wrote the record version) is the carrier's claim, not authenticated per entry;
  the carrier itself is bound twice (the context's record ID and the signed name). `verifyBand` evaluates this
  account's registry only and does not ask whether an author's ID commits to the account (Z157, Z162): right for a
  private vault, whose every writer is a device of the one account, and the registry's own rules do not ask. Before
  bands carry a shared vault, where a stream is attributed by commitment, committing device IDs are required there too,
  as `sharedVerify` requires them (review K1-11).

## 8. Sharing protocol

As built in milestone 4's protocol core, `WatchwordSharing`. The module is portable (real cryptography through
`WatchwordCrypto`, the key directory and the contacts store behind ports) and is exercised in-process by simulated
members with real keysets over a hostile store. §8.8 says what an integration calls; §8.10 describes the integration
into `VaultSession` and `SyncEngine` as built. A transport's own sharing (CloudKit `CKShare`, a shared folder) is not
wired yet.

### 8.1 Model

A shared vault has **members**, each an account with a role:

| Role | May |
| --- | --- |
| owner | everything an administrator may; and alone: grant or revoke the administrator role, remove an administrator, delete the vault. Exactly one, fixed for the life of the vault: never removed, never re-roled. |
| administrator | everything a member may; and: invite members, remove members who are not administrators, rotate the vault key |
| member (`readWrite`) | read and write every record of the vault, its name included (§8.7) |

**Every member writes, and any member names the vault** (ADR 0011, decision 4). The rule: an account may write every
record of a shared vault, its description included, exactly while the accepted head lists it, its removal is not owed
(§8.3) and the vault is neither deleted nor in a later format (§8.9); nobody else may. A role decides which membership
records an account may sign and nothing else, so no check of a write or a name asks for one. There is no read-only
role. The only change of role is between member and administrator, and only the owner signs it.

**The retired value.** A role is a byte in the signed record: owner 0, administrator 1, member 2. Value 3 was
read-only. A record that holds it is read as listing a member, who may write; its signed bytes are kept as they
arrived, so its hash and signature still hold; no proposal writes it, and it is never given another meaning
(`MemberRole.retiredReadOnly`). A change between 2 and 3 in such a record is a change that changes nothing, and is
accepted; a proposal that would change nothing is refused (`roleUnchanged`). Nothing that wrote the value was released.

Membership is a **chain of signed records**, one per change, each naming its epoch (the previous one plus one), the
hash of its predecessor, the operation, the member list and vault key that result, and signed under
`SignatureDomain.membership` by an account that was an administrator in the state before it. Two consequences of the
table carry the rest of the design:

- **The set of accounts that may sign changes only in records the owner signed.** (Everything that adds or removes
  an administrator is the owner's.)
- **The owner can always sign the next record**, so no sequence of records, honest or hostile, leaves a vault that
  nobody can administer. Ownership transfer is not in this version (the owner wants it in a future one; §8.9 is the
  design it must follow, and what this version already does so that it can); the last 4,096 epochs of a chain accept
  only the owner's signature, so an administrator cannot use the chain up either.

### 8.2 Formats, and what is in the clear

Every format is binary, little-endian, with one canonical encoding, a four-byte magic and a version byte, and a
bounded parser: a size is checked before anything is copied, a count before anything is allocated, and bytes that
would not re-encode to themselves are refused (SEC9). Sizes: at most 64 members; epochs up to 65,535; a write cut of
at most 2,048 bytes; a record is at most 12,090 bytes.

| Object | Magic | Contents | Signed by |
| --- | --- | --- | --- |
| Membership record | `WWMR` | vault ID, epoch, previous hash, signer, operation (`createVault`, `addMember`, `removeMember`, `memberLeft`, `changeRole`, `rotateKey`, `deleteVault`) with operands, vault key ID and the epoch that introduced it, a write cut (opaque bytes; empty unless the operation ends a membership, §8.7), the resulting members (account ID, role, epoch added, X25519 and Ed25519 keys, bundle self-signature) in account order | the signer |
| Key grant | `WWKG` | a `VaultKeyGrant`: vault, key ID, sender, recipient, recipient's X25519 key, HPKE encapsulated key, ciphertext (§4) | the sender (`.vaultKeyGrant`) |
| Leave request | `WWLR` | vault, account, the epoch the member was added | the member |
| Published key bundle | `WWKB` | account ID, X25519 key, Ed25519 key | self-signature (`.publicKeyBundle`) |
| Invitation | `WWIV` | vault ID, owner's account ID | nobody: it only says whose fingerprint to ask about |
| Contact pin (local) | `WWCP` | pinning account, method, time, the contact's bundle | the pinning account |
| Saved ledger (local) | `WWML` | account, vault, digest of the owner's keys, head epoch and hash; then the accepted records, then the records held from losing branches and any later-format records held (§8.9) | the account, over the checkpoint |
| Rotation plan (local) | `WWRP` | planner, vault, base head, new key ID, kind of rotation, the membership record, the grants | the planner's account, over all of it |

Signatures of the membership protocol all use `SignatureDomain.membership`; the leading magic keeps one kind from
verifying as another. A record's **hash** is `SHA-256("WW-membership-hash-v1" ‖ signed content)`: the signature is
left out, so one record has one identity however its signature is encoded.

**Membership records are in the clear, and signed. Nothing of the membership protocol is sealed under the vault
key.** An invitee must check the whole chain back to the owner *before* holding the key, and a member added after a
rotation holds no earlier key at all, so a chain sealed under vault keys could be verified by neither. What the store
(A1) learns is the vault's shape: pseudonymous account IDs and public keys, roles, and when membership changed, which
the transport's own share list (CloudKit participants, a shared folder's members) already tells it by real identity.
What it must not be able to do is *change* membership, which is what the threat model's "vault membership" asset
needs and what the signatures and the hash chain give. Names never enter a record: the label a person sees for a
member is the one they chose when they verified that member's fingerprint, in their own contacts store. The vault key
appears only inside HPKE grants. Envelope kind `membership` (2) stays reserved.

Objects live on the transport under a prefix of their own, beside sync's `vault/<vaultID>/` (§7.1), immutable and
written once like sync's:

```
sharing/<vaultID>/membership/<epoch, 20 digits>-<record hash, hex>-<SHA-256 of the object, hex>
sharing/<vaultID>/grant/<keyID>/<recipient account>/<SHA-256 of the object, hex>
sharing/<vaultID>/leave/<account>/<SHA-256 of the object, hex>
```

Every name ends in a digest of the whole object, so two administrators writing the same epoch write two objects
rather than fight over one, publishing twice is harmless, and **nobody can occupy another writer's name**. That last
property needs the digest and not just the record hash: the signed content of a role change, an invitation or a
deletion is predictable to any member, so a name made of the hash alone could be created first, with a signature that
does not verify, by someone who wants the genuine record never to be published (review finding S20). The record hash
stays in the name because it is the same for every copy of a record, which lets a device skip objects it already
holds (`MembershipLedger.holds`). Names are parsed exactly (`SharingObjectLocation`), as sync's are.

### 8.3 The ledger: verification, forks, rollback

`MembershipLedger` is one device's verified copy of a vault's membership records and the only source of a
`MembershipState`.

**Trust anchor.** Two things, both local: the owner's key bundle, pinned when the vault was created or when the
person accepting an invitation confirmed the owner's fingerprint out of band (§8.4); and every valid record the
device has already seen, which the ledger holds. Everything the store offers is a candidate.

**Verifying a record** against the state before it, cheapest first: the vault, the epoch (exactly the next), the
previous hash; the signer is a member and an administrator of the previous state; the operation is one that signer
may perform (§8.1); the shape of the key change (a removal, a departure and `rotateKey` name a new key, nothing else
changes it); a write cut only where the operation ends a membership (§8.7), or on a change of role, where records from
before ADR 0011 carry one and nothing reads it; the signature, under the key the *previous state* lists for the signer;
and only then what costs work or came with the record: the new key ID must not have been used on this record's own
path, a new member's key bundle is validated, a departure's embedded leave request is checked, and the member list must
be exactly the previous list with the operation applied. Unsigned junk costs exactly one signature check; the
key-history check walks the rotations of the record's own path and nothing else in the tree (S22). Each failure is a
typed `MembershipError`; a refused record changes nothing, and since a record names its predecessor by hash, a refusal
is permanent.

**A grow-only set of records, and a function of it.** The ledger holds the *tree* of valid records it has seen: the
accepted chain and the records on branches that lost a fork (`branches`). `ingest` only ever adds valid records to
that set, and the accepted chain is a pure function of the set, the fork rule below. So devices that have seen the
same records agree, whatever the order of arrival and however the records were split across calls; a record that
lost is still there for a later record to connect to, and can then win (S17). This is the same shape as a
state-based CRDT: a set that only grows, merged by union, with the state read off it by a deterministic function.
`ingest` takes any number of candidates and never refuses for count; a flood costs time in proportion to itself (one
parse each, one signature check for what looks like a record) and hides nothing.

The records kept from losing branches are bounded (1,024; only an account that is or was an administrator can sign
one). Past the bound the ledger keeps the best-ranked, removals that are still owed first, says how many it let go
(`IngestReport.forgotten`), and the integrator then offers the whole listing in each call instead of only what is
new, which is always right.

**The fork rule.** Among all paths from the genesis through the valid records held, the accepted chain is the one
with

1. the **most records signed by the owner**; then
2. the **most records**; then
3. at the first record where two such paths part, the **lower hash**.

Why this rule:

- A **former administrator** can go back to an epoch at which they still were one and publish a branch of any
  length, with hashes ground as low as they like. But the accounts that may sign change only in owner-signed records,
  so their removal or demotion is one, and their branch lacks it: it holds fewer owner-signed records and loses on
  every device however it is timed (S1). A device the store showed *only* their branch follows it until the owner's
  record arrives, which is no worse than not having heard of the removal.
- Between paths that hold the same owner-signed records, every signer is an administrator on both, so the choice is
  between equals, and the **longer** one is the one more devices have built on. A single record signed on a stale
  head and released late therefore displaces nothing that has been built on since (S18). Only when two paths are
  equally long does the hash decide.
- A **stale device of the owner's** is not special: one record it signs on an old head ties on owner-signed records
  with the path that holds the owner's later record, and loses on length (S19).
- The owner can always sign the next record, so no outcome leaves a vault that nobody can administer.

**What the store can and cannot do** (A1). It cannot forge (every record is signed back to the owner's pinned
key). Serving an older or partial listing changes nothing, because that is a subset of what the ledger holds. It can
withhold, as everywhere in sync, and the ledger then stays where it is. And by withholding the newest head from an
honest administrator's device it can have that device sign on a stale one, which **creates a fork between two honest
records**; it chooses *when* the fork becomes visible, never which record wins it. What a fork costs is bounded by
the next two paragraphs.

**Removal wins.** A reorganisation can still displace a record that removed a member: two paths of equal standing
(the narrowest timing the store has), or a device of the owner's that signed twice while isolated. The displaced
record is kept, and while its signer may still remove that member in the accepted state (for a departure: while the
member is still in the same stint) the removal is **owed** (`MembershipLedger.owedRemovals`). Until it is carried out
again: `writePermission` refuses the member's writes (`removalPending`), and of what they have written
`writeStanding` counts what the displaced record's own branch said counts, its write cut included (§8.7), so a
device that learns of a removal this way treats the member's later writes as a device that saw it adopted does;
`recordsToReseal` is empty, so nothing written under the newer key is sealed again under one the member holds;
`pendingRotation` reports it; and the next device whose account may sign the removal plans it again, whichever
device signed the first. This is a function of
the records held, like the chain itself. A former administrator's removals on a dead branch owe nothing: their signer
has no standing in the accepted state. Nor does a removal that its own branch went on to take back by adding the
member again. A *departure* is owed whoever carried it out, because the member's own signature asked for it; but
what such a branch says about the member's writes is believed only if the owed record, and the record that holds the
cut, were each signed by an account that could sign the same on the accepted head. Otherwise the member's writes go
on counting until the departure is carried out again with a cut by an account that may: a former administrator cannot
turn a pending leave request into "set this member's work aside" (S29).

**An addition undone on the branch that lost** (review finding Z43). An administrator's device that has not been shown
an owner-signed record can add someone and remove them again on its stale head; the owner's record then displaces the
addition, the removal and the removal's rotation together. That member is in no accepted state, so no removal is owed
by the rule above. Two things follow all the same. The addition is **not replayed**: of a superseded addition the
ledger says whether a record held on its branch went on to remove that member (`wasUndoneOnItsBranch`), and the device
that signed it then lets it go, where it used to sign the member in again and wrap the current key to them with
nobody asking. And the key that was current on the losing path while they were a member was wrapped to them; where
that is the accepted head's key (the rotation lost too) the ledger lists them in `exposedKeyHolders`: someone outside
the vault holds its key. Until a rotation is adopted, `recordsToReseal` is empty, as while a removal is owed,
`pendingRotation` reports `keyHeldOutsideTheVault`, and any device whose account administers the vault plans a
routine rotation at its next sync. Like `owedRemovals` this is a function of the records held, the records that show
it are the last let go when branches are trimmed, and a branch that went on to add the member again exposes nobody:
what it last meant is that they are a member, and that addition is its author's to replay. And like an owed removal
(S29) the branch is believed only as far as accounts with standing signed it (Z53): the removal by someone who could
remove such a member on the accepted head (a departure needs none, the member's own signature asked for it), the
addition by someone who could add them there, and the key the head's **by the record that introduced it**, which must
be on the accepted chain. A key's ID proves nothing on a branch: whoever could once sign there can name any ID, the
current key's included. Without these a former administrator's dead branch (a rotation naming the head's key ID, a
throwaway account added and removed) stopped re-sealing in the whole vault and had every administrator's device
rotate, as often as it was repeated; and a removal built by a demoted administrator on an honest one's displaced
invitation had it quietly dropped. Not covered, and tracked:
an addition that loses alone and is never replayed (its author's device gone, or no longer an administrator) leaves
its grant standing in the same way with nothing reported.

**Everything else that loses is proposed again by its author.** `MembershipLedger.status(of:)` says whether a record
this device proposed is `awaitingPublication`, `adopted` or `superseded`. A device keeps what it proposed until it is
adopted, asks after every ingest, and proposes a superseded change again on the new head (the proposing functions
throw if it has meanwhile happened). A device's own record is merely `outranked` in the report of its first ingest,
so the report alone does not say this (S27). And a device ingests before it proposes, and never publishes a record
that is no longer `awaitingPublication`.

**Persistence.** `persisted(signedBy:)` writes a checkpoint (this account, the vault, a digest of the owner's keys,
the head) signed by the account's own key, then the accepted records, then the records held from losing branches.
`restore` trusts none of it: the checkpoint must carry this account's signature and name this vault and owner, every
record is verified again from the genesis and must be valid, and the fork rule applied to them must give exactly the
checkpoint's head (`LedgerError.rolledBack`, `savedRecordInvalid`). A saved ledger that was truncated, altered,
extended or planted fails closed. An older blob of the device's own, put back, restores as that older state; the
next ingest moves it forward.

### 8.4 Fingerprints, verified contacts, invitations (F4.1, F4.2, SEC3)

Accounts publish their `PublicKeyBundle` in a **key directory**, a port (`KeyBundleDirectory`) whose adapter is the
account record on the transport. It is a store like any other: what it returns is parsed, validated, must be for the
account asked about, and is then only a *candidate*.

A bundle's **fingerprint** is `SHA-512("WW-fingerprint-v1" ‖ accountID ‖ pkX ‖ pkEd)` truncated to 60 bytes, shown as
a 60-digit **full vault sharing code** (the API's `safetyNumber`; the screens no longer say "safety number", ADR 0010)
in twelve groups of five, and as a QR code carrying
`"WWFP1-" ‖ hex(accountID ‖ fingerprint)` (158 characters; one scan names the account and authenticates its bundle).
A typed number matches only as sixty ASCII digits with ASCII spaces ignored; a scanned payload is parsed exactly;
both comparisons are constant-time.

**Verified contacts** (`VerifiedContacts` over the `VerifiedContactStore` port). Confirming a bundle, by a completed
vault sharing code session (below), by a scan, or by the full code typed, **pins** the bundle: a record signed by the pinning account's own
key. From then on a different bundle for that account is refused and reported (`SharingError.keySubstituted`),
never silently adopted, in the three places the module meets one: the key directory's answer on either side of an
invitation, and the member list of a chain (below). Replacing a pin is a separate, explicit act. A pin that does
not verify is ignored, so an attacker with the file (A8) cannot plant trust, only delete it, which puts the contact
back in front of the person. Bundles are compared by account and keys, not by self-signature, because Ed25519 signing
may be randomised.

A `VerifiedContact` value exists only once a fingerprint was confirmed (or for the account's own bundle), and the two
operations that matter take nothing less: wrapping a vault key to an invitee, and anchoring a chain to an owner.

```
inviter:  begin ─► awaitingVerification ─confirm─► verified ─issue─► issued
                   (show the invitee's number)     (sign addMember, HPKE-wrap the key)
invitee:  begin ─► awaitingVerification ─confirm─► verified ─accept─► accepted
                   (show the owner's number)       (verify the chain, open the grant)
```

- The inviter (owner or administrator) wraps the vault key only from `verified`. A contact pinned earlier starts
  there; one whose published bundle differs from their pin stops at `begin`.
- The invitee verifies the **owner**, whoever invited them: an administrator's key is in the chain under the owner's
  signature, and every other member's under an administrator's. Trust in member keys is therefore transitive through
  the chain, rooted in one out-of-band comparison per person; a member who wants more compares fingerprints with
  another member directly, and the pin then guards that key too (next paragraph). (Review finding D17: the UI must
  show unverified members as such.)
- `accept` builds the ledger from the store's candidates anchored to the verified owner, requires this account to be
  a member **with its own keys** (an administrator who was handed a substituted key for the invitee is caught here:
  `ownKeySubstituted`), and opens the grant of the current key (§8.5).
- An invitation to a vault ID the device already holds under another owner is refused (`vaultOwnerConflict`): vault
  IDs are not secret, and accepting it would let the sender stand in as the owner of someone else's vault. In the
  session the owner it must name comes from what is authenticated (`knownOwner`, V31): the loaded ledger, then the
  account's shared marker, then, for a vault in the account's directory none of whose keys arrived by grant, the
  account itself; a vault holding a granted key with no ledger and no marker accepts no invitation (`ownerUnknown`).
  The owner's own second device, which holds the genesis key from the account's directory and no grant of it,
  accepts an invitation naming itself with that key (`accept(…, holding:)`), and nothing else does.
- A member who was removed and is **invited back** continues the ledger their device already holds
  (`accept(…, continuing:)`); it is not rebuilt from what the store offers. Their earlier membership and the old
  key's grant are a valid prefix of the chain, so a store that hid everything from their removal onwards would
  otherwise have them rejoin a state older than one their own device had verified (S26). A device therefore keeps the
  ledger of a vault it was removed from.

**Pins against the chain.** The chain's rules let an administrator remove a member and add the same account ID back
with other keys, so a ledger accepts that. `MembershipLedger.checkMemberKeys(against:)` compares every member's
listed keys with the device's pins and returns a `MemberKeyCheck` for that head: `substituted` (listed keys differ
from the pinned ones: reported as `keySubstituted`) and `unverified` (no pin; trusted through the chain only).
`RotationPlanner.plan` and `MembershipLedger.makeGrant` *require* that value, made on the current head, and refuse to
wrap a key to a member in `substituted`, so the comparison cannot be left out of anything that wraps a key (S21). The
person resolves it by removing the member (no key goes to the swapped keys) or by verifying the new keys and
replacing the pin.

The session makes the comparison whenever the head changes, **and when it restores a vault at unlock**: a device that
restored the ledger and left the check to the next sync reported nobody as substituted until then, so after a
relaunch the member list called a member with swapped keys verified, and the sync keyring (S39) had no check to refuse
their signatures by (review of the account screens, finding 1). `SharedVaultStatus` carries `verifiedMembers`, the
members the check on the current head found pinned to the keys listed, or `nil` when no such check exists (the vault
locked since the head changed); the member list calls a member verified only from that list, and anyone it does not
name "not checked yet". An empty `unverifiedMembers` is not evidence of anything.

**Vault sharing codes** (ADR 0010; `VaultSharingCode.swift`, `SharingBoard.swift`, `VaultSession+SharingCode.swift`).
Before a key is wrapped to someone, or a chain anchored on an owner, the two people run a **session** over the
**sharing board**, a port (`SharingBoard`) of objects created once and fetched by exact name, never listed, which A1
runs like the directory; no production adapter exists for either yet (`InMemorySharingBoard` serves tests and the
UI-test household). The construction is the ADR's, a short authentication string over a commitment:

```
starter S: number (8 digits), session (16), Ns (32);   C = SHA-256("WWSC1-commit" ‖ session ‖ S.account ‖ Ns)
           board[number]/commit = session ‖ S.account ‖ C
joiner  J: fetch commit; bundle(S) from the directory, fixed now;   board[number]/reply = session ‖ J.account ‖ Nj
S:         fetch reply; bundle(J) from the directory, fixed now;    board[number]/reveal = session ‖ Ns   (once)
J:         fetch reveal; check C
both:      T = SHA-256("WWSC1-code" ‖ session ‖ number ‖ S.account ‖ keys(S) ‖ J.account ‖ keys(J) ‖ C ‖ Ns ‖ Nj)
           joiner's code = T[0..<8] mod 10^6, starter's = T[8..<16] mod 10^6, six digits each
```

Each board object is `"WWVS" ‖ version ‖ kind ‖ session ‖ …` of one fixed length, parsed exactly. The transcript is,
byte for byte, `SHA-256("WWSC1-code" ‖ session(16) ‖ number(8 ASCII digits) ‖ S.account(16) ‖ keys(S) ‖ J.account(16)
‖ keys(J) ‖ C(32) ‖ Ns(32) ‖ Nj(32))`, so each account ID appears twice (once on its own, once as the first field of
its `keys`), with the commitment `C = SHA-256("WWSC1-commit" ‖ session ‖ S.account ‖ Ns)`; a known-answer vector from
Python's hashlib pins it (`transcriptKnownAnswer`, V30). `keys(B)` is `accountID ‖ X25519 ‖ Ed25519`, the fingerprint's
inputs, not the ADR's `KeyBundleCodec` bytes: those carry the
self-signature, which CryptoKit randomises, so a device's own bundle and the directory's copy would hash apart on a Mac
(deterministic BoringSSL signing would hide it on Linux). The person on S reads eight digits; the person on J types
them (or scans S's QR code, `"WWSC1-" ‖ number ‖ FingerprintCode`), reads six back, S's person types them, and only
then does S show its six for J's person to type. Each device compares what was typed with its own transcript in
constant time; three wrong codes, ten minutes without progress (the injected clock), a lock or a restart end the
session, and every ending is shown (G2). Each device looks the other's bundle up **once, before its own nonce is
public**, and S reveals **once, for the one reply it holds**, never again: a bundle or a reply chosen after a nonce is
public could be searched for. A scan replaces typing in its direction and authenticates by the whole fingerprint
(`.scannedCode`); a starter scans the joiner's `FingerprintCode` in place of typing their code. The scanner hands over
only the code the person taps among those in view. A joiner's scan is evidence only once the starter's reveal has
opened its commitment, so the session it names was live when it was scanned (commit and reveal are unsigned, so this does
not show that the account's own device took part; V37); the screen then names the keys the scan read by their **account
check** (`confirmScannedAccount`) and pins them only on the person's yes (`confirmScannedSharingPartner`). Every step of
every session screen, on both sides, shows this device's own account check (`SharingCodeStatus.ownFingerprint`,
`SharingCodeWording.accountCheck`: the first four groups of the fingerprint, twenty digits of SHA-512 over the account
ID and both keys), so the two can be compared whichever step the other screen is on (V18, V34); an 8-hex prefix of an
account ID, which its holder chooses, is no such check.

What a completed direction yields is `SharingCodeEvidence`: the bundle it authenticated, the account it was made for,
and the session. Only `SharingCodeStarter` and `SharingCodeJoiner` make one (the typing discipline of
`VerifiedContact`), and `VerifiedContacts.verify(_:)` pins it as `VerificationMethod.sharingCode` (or `.scannedCode`)
for that account alone. The session pins as soon as evidence exists (for a joiner's scan, once the person said yes to
the account named); evidence not pinned lives in the run and goes with it. A different pin already there is not replaced
(`keysDifferFromPin`), and the person's explicit "use their new keys" replaces it only to keys a shared vault's chain
lists for that account (`replacePinFromSharingCode(listedIn:)`), so a session with the wrong device cannot settle a
"keys changed" warning to keys nobody listed; with no vault named, every shared vault is loaded first and none may list
the account with other keys, and the owner of a shared vault that is unavailable here is not replaced at all (V28,
scoped to that owner by V33; while such a vault's owner cannot be named, nobody's pin is). After a session the starter invites as before (`invite`: the grant to the
pinned bundle and the record that adds them) and sends the `Invitation` as one more board object, `"WWVI"`, signed by
its account key and bound to the session, its number and the joiner (`inviteThroughSharingCode`), under a name that
carries the session (`vault-sharing/<number>/invitation/<session>`). Inviting is resumable: a retry delivers the same
signed bytes and never invites again, and a slot someone else took leaves the invitation to hand over as text
(`invitationNotDelivered`, V22). An invitation `invite` has issued is kept by vault and invitee outside the run until it
is delivered (memory only: it names only the vault and owner), so a run that ends meanwhile (Start Over, another
window, a lock) still reports it with `invitationNotDelivered`, a later session with the same invitee delivers it
without inviting again, and the fallback hands it over as text (`undeliveredInvitation`, V35). The joiner opens it
only under the bundle the session authenticated (`sharingCodeInvitation`) and accepts with every existing check. **No
vouching:** an invitation whose owner is not the starter is accepted only once the joiner has pinned the owner by a
session (or the full code) of their own. The session lives in memory in the actor (`sharingCodeRun`), runs one step
at a time (a second is `busy`), checks the lock before anything reaches the board, and `lock()` drops it. A start or a
join ends the running session first and re-checks the lock and the session's generation after every wait, so an end, a
lock or another start that lands meanwhile wins (V20). A joiner remembers each number it answered for twice a session's
lifetime, across a lock, and never answers one again (`numberAlreadyAnswered`), so a board that serves a fresh commit
buys the adversary in the middle no second try against one starter session (V23). Each status names its session
(`runID`), and every step, the invitation (`inviteThroughSharingCode(to:as:checked:)`) and an end (`run:`) are bound to
it, so one window's screen never drives another window's session (V25).

**What the screens accept as a check** (`WatchwordPresentation`, `docs/05-anti-phishing.md` §3). A vault sharing code
session, or the fallback: the full vault sharing code typed (`.safetyNumber`), behind a secondary action, for two
people who cannot be at their devices together. Its screens show none of the directory's digits for the other account,
only this device's own, for the other person to type in turn: the person types the sixty digits the other device shows,
so copying the screen can never pass (`FullCodeComparison`; `06-adversarial-review.md`, V17). The person's own "the
numbers match" is gone (ADR 0010, G3): the case
is removed and its raw value (3) reserved, so a pin that carries it is ignored and the contact is unverified again. A
fingerprint code pasted from a message only names the account to look up; `.scannedCode` comes only from the camera,
through the screens' `cameraScanned` entry points (finding 2). `VerifiedContact.method` says what the person did
(S16). The member list offers a session with any member it shows as unverified or with changed keys
(`MemberVerificationModel`); a session another account answers is ended before anything is pinned, and the screen
says "verified" only when the vault's comparison afterwards lists the member as verified: one whose listed keys are
not the ones checked is to be removed and invited again (V24).

**Evidence names the keys it is about** (review finding Z40). The key directory is untrusted and is asked more than
once between a lookup and a pin (`contactCandidate`, then `verifyContact`, `invite` or `acceptInvitation`, each with a
lookup of its own), and whoever serves it may answer differently each time. So no evidence is a bare "yes": a typed
full code and a scanned code are matched against the bundle about to be pinned, and a session's evidence names the
keys its transcript covered; any difference is `fingerprintMismatch`, and nothing is pinned, wrapped to or anchored on.
Once a contact is pinned, a later lookup that returns other keys is `keySubstituted`, as before. (The security-audit
branch bound the person's comparison by eye to the fingerprint the screen showed, `comparedByEye(shown:)`; ADR 0010
removed the comparison by eye altogether, so that case is gone here.)

**Names of shared vaults.** Any member may rename a shared vault (ADR 0011, decision 4; PRD F4.7), and every device
merges the name as it merges any write (§8.7). From 2026-11-17 until that decision only the owner and administrators
could, because a name is what a person reads before saving into a vault, and a member who can call a shared vault
"Personal" can have someone's item land where they will read it. That is still so, and the answer to it is that no
screen lets a name stand alone: every list and the item editor label a vault by ownership and role (`VaultRow.badge`:
"Your own vault", "Shared by you", "Shared with you · Can edit"), and the editor says where a new item goes, with
"everyone in this vault can see it" for a shared one (finding 4 of the account screens' review). A vault's own screen
offers a rename wherever the vault can be written to (`VaultRow.readOnlyReason`).

### 8.5 Key grants

A grant is found at `(vault, key ID, recipient)` and those come from its storage location, never from the grant
(§4). The chain then names **the one account entitled to have sent it**: the signer of the record through which the
recipient became entitled to that key, which is the record that introduced the key if the recipient was a member
then (the genesis, a rotation, a removal), or else the record that added the recipient while the key was current.
That signer was an administrator in the verified chain at that epoch by the chain's own rules, and their key comes
from the chain. Nobody else's grant is accepted (`MembershipLedger.grantSender`, `openGrant`): not a former member's
or former administrator's, not an administrator of another vault's, not one from an administrator demoted since
(a demotion does not rotate, so "an administrator when the key was introduced" alone would still let them plant a
key on a member added later). Only then does `VaultKeyGrant.open` check signature, addressing and ciphertext. A
member is entitled only to keys that were current while they were a member; a newcomer reads older records because
rotation re-seals them (§8.6), not by being given old keys. Looking for a grant, every object listed is considered,
names first; there is no bound on how many, because a bound is something junk filed in the right place can fill
(S10, S24).

### 8.6 Removal, leaving and rotation (F4.3, F4.4)

Removing a member or carrying out a departure **always rotates** (the verifier refuses a removal that keeps the
key). Before planning, the device checks that its account may remove the member (`mayRemove`), takes them off the
transport's share (F4.3a: at once, so that a store which honours its share list holds nothing more of theirs
afterwards), syncs, merges what the account has written, and takes the **write cut** (§8.7): the record that ends a member's permission to write says which of their
writes count, and the cut is signed into the record when the plan is made. `RotationPlanner.plan` then produces a
`RotationPlan`, pure data the integrator executes, in this order:

1. **Revoke transport access** for the departing account, again: a resumed plan starts here, and it is the signed
   plan that says whom.
2. **Publish the grants**: the new key wrapped to every remaining member, the planner's own account included.
3. **Publish the membership record** that removes the member, names the new key and carries the cut, after one more
   look at the store: a record that can no longer be adopted is not published, the plan is superseded, and it is
   planned again, with a cut taken again.
4. **Re-seal** every record `MembershipLedger.recordsToReseal(in:)` lists, as new versions through the ordinary
   save path, repeating until the list is empty. A re-sealed version still says whose work it carries.

The plan holds no key in the clear: the new key exists only inside the grants, and the planning device obtains it
like everyone else, by opening its own grant once the record is in its chain. So the plan can be saved and resumed
after any interruption; every step is safe to repeat; its status is read from what the device sees
(`awaitingPublication`, `resealing(remaining:)`, `complete`, `superseded`), not from a counter; and what is left to
do is asked of the ledger (`steps(in:)`), so that once the record is in the chain nothing is published again and the
share is revoked again only while the account is still not a member.

A saved plan is local state and is **signed by the planner's account**, like a pin or the saved ledger: its first
step takes an account off the transport's share, and a file altered or planted on the device must not be able to aim
that at a member of its choosing (S23). The account that leaves is not stored; it is read from the signed record.

The planner needs a `MemberKeyCheck` made on the current head (§8.4) and wraps the new key to nobody whose keys in
the chain are not the ones this device's person verified.

**Pending rotation** (F4.3) is observable on every device, `MembershipLedger.pendingRotation`: a departure
requested and not yet carried out, a removal that is owed (§8.3), a plan of this device's not yet in the chain, the
current key not yet held, and records still to be sealed again.

**Leaving.** The member's device publishes a signed `LeaveRequest`; it cannot write
the record itself, which names a key it must not hold. It does not take itself off the transport's share
(`ShareAccessControl` has only an administrator's `revokeAccess`): the administrator's device that carries the
departure out does that as the rotation's first step, and until then the leaver is a member like any other. The next unlocked device of an administrator (the owner, if
the leaver is an administrator) turns the request into a rotation whose record carries the request's signature, so
"left" in the chain always means the member said so. A request is bound to the vault and to one stint of membership
(the epoch the member was added), so replaying it after the member has been invited back, or into another vault,
does nothing. Requests are found by name (the vault, a current member's account, the object's own digest) and then
by signature, with no bound on how many objects are looked at: junk filed in the leave directory cannot hide a
request, and so cannot keep a departing member's key current unnoticed (S24).

**Per-item keys** were considered and rejected (`adr/0007-rotation-reencrypts-records.md`): rotation re-encrypts.

### 8.7 Permissions (F4.5)

As built: the write cut of a removal or departure is the rule F4.5 keeps "until then"; ADR 0011's decision 3, not yet
implemented, replaces it with forward-only revocation. Decision 4 is implemented: no role is asked about a write or a
name (§8.1).

Two questions, both answered from a verified ledger.

**May this account write now?** `MembershipLedger.writePermission(for:)` (over
`MembershipState.writePermission(for:)`): allowed for every account the accepted head lists, in a vault that has not
been deleted, unless their removal is owed (§8.3). The client asks it before its own writes, a rename among them.
(`writePermission(for:atEpoch:)` answers for an earlier epoch of the accepted chain; that is for showing history.)

**Which of this account's writes count?** `MembershipLedger.writeStanding(of:)`, asked before merging anything
another account wrote, and again about everything already merged whenever the ledger's head has changed:

| Standing | What counts |
| --- | --- |
| `mayWrite` | everything the account signed. Judged *now*, not at the time a write claims: a former member holds the keys of their time and can date a write as they please. So a write made after a removal counts once its author is a member again. |
| `ended(cut:author:refusal:)`: could write once, may not now | exactly the writes inside the **write cut** of the record that ended it (the latest such record of the accepted chain; for an owed removal, §8.3). `author` is the member as the chain listed them then, for checking signatures. |
| `nothingCounts` | nothing: the chain never listed the account, or the vault was deleted |

It is **not cryptographic**: a former member holds every key of their time, so they can produce a ciphertext that
decrypts. What stops it counting is every remaining member's client asking, and the transport, which
no longer takes their files.

**The write cut.** A record that ends a membership (a removal or a departure) carries a `WriteCut`: the signing
administrator's device, after one more sync pass, commits to what it has merged of that account's work. No other
record is proposed with one; the verifier lets a change of role carry one, unread, for records from before ADR 0011. To
this module the cut is at most 2,048 opaque bytes, signed with the rest of the record and therefore the same on every
device; what it must let the integrator do is decide, from the cut and a write alone, whether the write is inside,
with the same answer everywhere and no way for the account to add to the set afterwards (§8.8 says what that means
for sync's logs). **Open, before sharing ships:** a cut can leave out work every device had merged, which then leaves
the vault on all of them and is only held aside (`06-adversarial-review.md` Z304, Z305). ADR 0011's decision 3 does away
with the cut. Then:

- **A write inside the cut counts on every device, whenever it meets it.** A member invited later, or a device
  that was offline, accepts it directly. A removal re-seals for the key's sake (§8.6), and a re-sealed version says
  whose work it carries.
- **A write outside the cut counts on no device, including one that merged it before it had seen the record.**
  That device takes it out again and holds it aside for its person (never destroyed, never merged, never published
  again by the device on its own, alone or inside a version of its own). The person may write it again as their own;
  that is then their write.

The second rule is what a per-device rule cannot give. Judging a write only against the membership a device knows
*when it merges it*, and keeping what was merged, lets a former member with a store that still takes their writes aim
one write at a device that has not yet been shown the record: that device merges it, later seals it again under its own
name, and everyone accepts it (review finding S28). With the cut, when a device hears of the record changes nothing
about which writes count.

What is still lost, in the sense of set aside on the devices that hold it rather than merged: whatever the account
wrote that the signing device had not merged when it took the cut. That is the price of F4.5 being a rule the
clients keep (S12), and why the device syncs first and, for a removal, takes the member off the transport before
anything else. An administrator chooses the cut they sign; one who signs less than they hold sets a member's work
aside for everyone, which is within what an administrator who can remove the member can already do.

One chain from before ADR 0011 is worse off: a member made read-only with a cut and removed afterwards has an empty cut
on the removal, because there was no permission left to end. None of their writes count after it, where the demotion's
own cut once let the earlier ones stand. They are held aside, not destroyed, and nothing that could write such a chain
was released.

**Who may name the vault** (ADR 0011, decision 4): whoever may write. The vault's description (§5) is a record like any
other. The session asks `writePermission` before it seals one, in the same place as for an item; for anyone else's,
every device asks `writeStanding(of:)` about the account whose write chose the name, before merging it and again about
the one it holds whenever the head has changed (§8.10). So a member's name counts on every device; a former member's
counts inside the cut and nowhere outside it; and an account the chain never listed names nothing. Concurrent renames
resolve as the next paragraph says.

**A name is chosen, not only written.** Whoever may write can seal a version that carries a description on (the
merge of two rows at one version does, on any device), so with descriptions ordered by their *row's* version, sealing
an old description again, genuine to the byte, above the current one would bring back the old name, by a rotation's
re-seal as well as by intent (review finding S54). The description is therefore a last-writer-wins register on the
stamp of the write that chose it (§7.7), which the judge checks with the rest of its bytes; a carrier's version
decides only between carriers of the same description. A description dated above the row that carries it does not
open at all, or a member who expects to be removed could date a name above every rename to come.

### 8.8 What integration calls, and what is not solved

For each shared vault a session keeps a `MembershipLedger` (saved after every ingest that adopted, outranked or
forgot a record, and kept after the account is removed from the vault), the vault's keys, at most one `RotationPlan`,
and the records it has proposed and not yet seen adopted. `SimulatedMember` in `WatchwordTestSupport` is this loop,
written out against a hostile store. One sync pass, in this order:

1. **Membership.** List `sharing/<vaultID>/membership/`; skip names that are not a membership object's, that carry a
   hash the ledger `holds`, or whose contents were refused as `malformed` or `invalid` before (both are permanent,
   except `malformed(.unsupportedFormatVersion)` and `malformed(.unknownOperation)`: a later format, §8.9, which is
   offered again until the ledger holds it in `laterFormatRecords`);
   fetch the rest, drop any whose contents are not what the name commits to (`SharingObjectLocation.isName(of:)`),
   and `ingest` what remains. Offer `unconnected` objects again next time. Persist.
2. **Member keys.** `checkMemberKeys` against the verified contacts; report `substituted` members to the person.
3. **Proposals.** For each record this device proposed: `status(of:)`. Adopted: forget it. Awaiting publication:
   publish it again. Superseded: propose the change again on the new head, if it is still wanted and still possible.
   A record of this account's in `IngestReport.superseded` is a proposal again.
4. **Key.** Fetch the grant of the current key if it is not held (`openGrant(of:from:as:)`) and store the key
   wrapped under Ksym.
5. **Items.** Judge every account whose work the device holds or is offered with `writeStanding(of:)` (§8.7):
   merge what counts, and take out and hold aside what was merged and no longer counts (after any change of head, not
   only for new objects). `SyncKeyring.verify` is where the author's signing key plugs in, from the ledger's state
   or from the standing. The account judged is the one whose *work* it is: a member's version of an item that
   carries another account's edits is judged for both (below).
6. **Rotation.** Continue any saved plan (`RotationPlan.parse(_:account:)`, `steps(in:)`); a superseded removal or
   departure is planned again. Plan each of `owedRemovals` this account may sign. As an administrator, plan a
   rotation for each of `pendingLeaveRequests`. Every plan that removes a member needs a write cut, taken after step 5
   of the same pass. Then, as a member who may write, seal again whatever `recordsToReseal` lists, from an inventory
   that holds only what counts; a re-seal is the same item state at a higher version (`ItemMerge.written`), not an edit,
   so two devices doing it at once converge, and it keeps every value's own author, the vault's description included.
   Planning and carrying out a rotation ingest membership again, so the head may have moved since step 5 by someone
   else's record as well as this device's own: what no longer counts under the head is taken out once more before
   anything is sealed again (S59), because a version sealed under the new key is believed by a member who joins later to
   have been judged with every record up to that key in hand. Where this sync's take-out did not finish
   (`takeOutsOwed`), nothing is sealed again, by a plan or otherwise, since that take-out would have no replay after it
   in the sync: a plan revokes and publishes, and waits at `.resealing` until a sync whose take-out finishes (V71). An
   owed removal never waits for such a plan (nothing is resealed while one is owed, so the plan completes first); a
   leave request does, and becomes a departure on this device only then (V75). A person's removal or rotation
   (`removeMember`, `rotateVaultKey`) carries its plan out at once, reseal included, then syncs so what it sealed again
   goes out and what its take-out took out is replayed; where an automatic sync began meanwhile, that sync or the next
   does both, and the call reports the rotation rather than `syncInProgress`, which said it had failed although it had
   gone through (V75). So does a reseal whose take-out stopped because what it judged against had moved (§8.10): the
   plan stays at `.resealing` for the next sync, the call's own where it runs.

Accepting an invitation passes the ledger the device already holds for that vault ID, if it ever held one
(`continuing:`), and the owner it knows for it (`knownOwner:`).

**What a write cut must be for sync's logs.** `SimulatedMember` shows one that works for its model, and the
integration has to give the same three properties over `SyncEngine`'s objects and `ItemMerge`'s values:

- *Bound to objects, not to positions.* The simulation's cut is the digest of the last object of the account's
  hash-linked stream that the signing device held with every predecessor; an object is inside it if walking back
  from that digest reaches it. A count per device log would not do: a former member with a helpful store can still
  create an object at a position some device has not filled (`forkedStream`). Nor would the digest of the last
  object *seen*: it commits to predecessors the device never held, which could be brought out later
  (`preparedStream`). `SyncEngine` merges a log strictly in sequence, so "how far this device has merged each of the
  account's device logs, and a digest binding those segments" is the natural cut; 2,048 bytes is room for 32 devices.
- *Applied to work, not to envelopes.* A device that merged a late write before it knew publishes that write on in
  its own next version of the item, signed by a member in good standing. In the simulation a version sealed again
  names the account and the object its text came from, and every reader judges that too
  (`lateWriteSealedAgainByAnother`). In `ItemMerge` every value already carries the revision that wrote it
  (`GroupStamp`, device and counter): the integration maps devices to accounts (the device registry) and drops, on
  every device, values whose revision is outside their account's cut, wherever they arrive from.
- *Taken out, not only kept out.* A device recomputes what counts when its head changes. The simulation keeps
  every object it has fetched and derives its record store from them; `SyncEngine` keeps item history and
  quarantines rather than deletes (§7.5), and needs the equivalent: the item as it was without the values that no
  longer count, and those values held aside for the person.

These are conditions of wiring sharing into sync, not refinements of it. The module signs the cut, gives every
device the same one and says whose writes it governs; the reference loop shows the rest for its own item model, and
§8.10 how the integration gives the three properties over `SyncEngine` and `ItemMerge`.

Not solved here, and to be decided with integration:

- **One signing key per account** (review finding D9). A lost device of an administrator can sign membership records
  until the account key is replaced. The device registry belongs in front of this module's signature checks.
- **An isolated owner device.** A store that shows one of the owner's devices only a former administrator's branch
  can obtain an owner-signed record on it; the two paths then tie on owner-signed records and the former
  administrator, who can lengthen theirs, wins the tie. The owner's removal of them is then *owed* and is planned
  again by the first device of the owner's that sees both paths, after which their path can never win again; until
  then members who follow it seal to a key the former administrator holds. Closing the window needs the owner's
  devices to refuse to sign while they disagree, which is device-registry work. A displaced *demotion* is not owed;
  the owner's device proposes it again (step 3).
- **Forks cost work.** Whatever lost a fork is done again: removals by any device that may, everything else by its
  author's device when it next syncs, except an addition that its own branch went on to undo, which is let go and
  whose key is rotated instead (§8.3, Z43). Until then an invitee waits, a role change is not in effect, and a removed
  member is listed (with their writes counted only as far as the displaced record's cut). A displaced *demotion* is
  not owed, so until the owner's device proposes it again the account may still sign what an administrator may. What a
  device sealed under the key of a rotation that lost is passed over by the devices that never held that key and reaches
  them sealed again (§8.10, Z47); a **deletion** it published under that key does not, and stays this device's alone
  until the item is touched again.
- **A move across a vault this device may not publish to.** A move is a copy in one vault and a deletion in
  another, and deletions go out only once everything else has. A vault that is not published to (this account was
  removed from it before the device synced) or whose copy was taken out and held aside as a write after the cut holds
  an item that exists nowhere else; while any vault does, no vault's deletions are published (Z44,
  `holdsUnpublishedWork`). What releases them is the copy going out, or the person discarding the held-aside copy.
  A row the sync layer knows only by a deletion counts too while it holds an edit of this device's above what it
  published: a move's copy has an ID anyone reading the source vault can derive, and a tombstone for it found in the
  log before the copy existed made the copy look known (Z148). Not a row that waits only behind this device's own
  pending deletion of the same record (a version kept after that deletion, which the outbox sends right behind its
  tombstone): counted, the two waited for each other for good (V44). That holds where the sync publishes the vault,
  where both go out in its deferred pass; anywhere else only for a version holding nothing of this device's that the
  deletion had not seen, nor what it published of the record (Z202: the tombstone's own revision counts as seen, so
  a kept version that follows its deletion out holds nothing back), so a kept version restored and edited in a vault
  that is not published holds the others back like any unpublished edit (V46). A vault holding what a restore has
  still to carry is not published in that sync (Z204), so there only the second rule applies. The pending deletions
  read for this are this device's, through the session's signed store; one that cannot be read or checked holds (Z203).
  A listing of the vault's rows that fails holds too, as a state that cannot be read does (Z246): read as none, an
  unsent edit held nothing back.
  "Held aside" here means what this device's own take-out put aside, which it notes in a signed row of its own
  (`OwnTakenOutRow`, `WWTO`): an entry in the quarantine names the device its writer claims, and counting any entry
  that named this device let a member who can have it hold something aside (a segment signed into the stream named
  after it, Z46) stop its deletions in every vault, the Personal one included (Z54). The row is not the stream index:
  the take-out removed those versions from the store, so an index refused or rebuilt from the log cannot find them
  again, and the gate opened whenever it was (Z121). While the row has not loaded (deleted, refused), every held-aside
  entry naming this device that the sync state does not know holds the deletions back, as before Z54, until the
  quarantine holds none; a quarantine that cannot be read holds them back and forgets nothing. A shared
  vault's second replay in a sync defers deletions like every other pass, and deletions go out after the replays
  (Z55). While they are held, `AccountSyncReport.deletionsHeldBack` names the vault and the sync summary says so, as
  something this device moved, added or changed that has not reached the others (an edit made over a write that stops
  counting is held aside as this device's own as well, Z278); where the cause is a copy nobody received (an edit of a
  non-committing device ID of the account's registry, Z170), `copiesNobodyReceived` names the items, and the summary
  names each by title and vault with what releases it (Z171).
- **A departed account's log.** What is inside a cut can be checked only against the objects it names, so a
  departed account's segments must not be collected while a device may still need them to judge a cut, or the cut
  must carry what is needed to judge without them.
- **A former administrator who can still write to the store** can publish valid records on dead branches without
  limit. They change nothing and owe nothing, but a device keeps only 1,024 of them, and each one beyond that costs
  it a signature check on every sync. Taking them off the transport's share (step 1 of a removal) is what stops it.
- **Account key replacement.** A member with new account keys is removed and invited again; there is no record that
  replaces a member's bundle in place.
- **A deleted or exhausted chain.** After `deleteVault`, or at epoch 65,535, membership is frozen; items move to a new
  vault (F4.6's "move to a shared vault" is that mechanism).
- **Keys from a superseded record.** A device that followed a losing branch may have sealed records under its key;
  it keeps that key until nothing it holds is sealed under it (`recordsToReseal` lists them). A device that never
  held that key cannot read those records until one that did has sealed them again.

### 8.9 Ownership transfer (future)

The owner is fixed **in this version**: no record removes, re-roles or replaces the owner (`MembershipRules.authorise`
throws `ownerIsFixed`). The owner wants a way to hand a vault to another member (owner decision, 2026-11-16) and has
deferred it to a future version. This is how it plugs in, checked against the module as built; nothing in the record
format, the rules or the fork rule precludes it, and the one thing that was missing, how a device on this version
behaves when the vault goes on without it, is now built (below).

**The record.** A new operation, `transferOwnership(to: account)`, in a later format version of `WWMR` (version 3;
the operation byte and the version byte both leave room). Signed by the current owner, the account that is the
owner in the state before it, and carrying the new owner's own signature over the same content (an acceptance, as a
departure carries the member's leave request), so nobody becomes owner without asking to. The new owner must be a
member, and an administrator, in the state before it; the old owner stays a member as an administrator (or as the
record says), and their key bundle stays in the list. It does not change the vault key: nobody leaves.

**The rules.** `MembershipRules.authorise` gains the case: the owner alone may sign it, its target must be an
administrator, the acceptance must verify under the target's key from the state before it. Everything that today
says "the owner" means "the member whose role is owner in the state before this record", which is already how the
signer's key is found (§8.3: the signer's key comes from that state, never from the record). The genesis check alone
stays anchored on the pinned owner (`VerifiedContact`), because the genesis has no state before it; an invitation
then names the *current* owner, whose fingerprint the invitee verifies, and the invitee checks the chain back to a
genesis whose owner is reached from the current one by transfers each signed by its predecessor.

**The fork rule must then count transfers first.** Today it prefers the path with the most records signed by the
owner, computed against the pinned owner (`MembershipLedger.resolve`, `signedByOwner`); in this version the two are
the same account. With transfers, two things change:

1. *Owner-signed is judged per record*: a record counts if its signer is the owner **in the state before it**. That
   is computable for every node from its parent's state, which the ledger already holds.
2. *Transfers come before owner-signed counts.* Otherwise the former owner, who signed records as owner before the
   transfer, could fork from just before it and outsign the new owner, which is S1 again with the owner as the
   former administrator. The order becomes: the most transfers on the path, then the most records signed by the
   owner of their time, then the most records, then the lower hash. A former owner cannot add a transfer without the
   new owner's acceptance, and a transfer needs both signatures, so the path with the transfer wins on every device
   however the records are timed.

The same reasoning carries the other rules: the administrator set changes only in records signed by the owner of
their time, and the owner of every state can sign the next record, so nobody is locked out. `owedRemovals` and
`hasStanding` ask "may this signer do this on the accepted head", which a transfer answers like any role change.

**Devices on an older version must fail closed, and this one does.** A device that cannot read the transfer must not
take it for junk: it would carry on with the former owner as owner and split from every updated device. So every later
format keeps this version's prefix (magic, version, vault ID, epoch, previous hash, signer) and a trailing 64-byte
signature under `SignatureDomain.membership` over everything before it, and fits `MembershipRecord.maximumLength`.
This version reads that much of any record it cannot parse (`MembershipRecord.laterFormat`): a later format version,
or this one with an operation it does not know. If such a record extends a record the ledger holds, is in its place
(epoch next, same vault) and verifies under the key of the account that is the owner in the state it follows, the
ledger **stops there**: the accepted chain is the path to that record and nothing after it, whatever else is offered
and in whatever order (`continuesInLaterFormat`, `laterFormatRecords`, held so that serving less rolls nothing back);
the device proposes nothing and plans no rotation (`SharingError.requiresNewerVersion`) and may not write
(`WriteRefusal.requiresNewerVersion`). Other members' writes are judged on the stopped chain and merged, with the
vault read-only here, until the update; an updated device re-judges everything against the full chain (§8.7's "taken
out, not only kept out"). Anything else in a later format's clothing (unsigned, signed by an administrator, misplaced)
is junk: one signature check at most, and nothing changes. Only the owner can stop the chain, and the owner can already
delete the vault. The held records are saved with the ledger (`WWML`, after the branch records; `restore` accepts them
as the one kind of saved record this version cannot parse, and only if they still stop the chain), and §8.8's step 1
offers a later-format object again until the ledger holds it. The adversarial tests are `laterFormatStopsTheChain` and
`laterFormatImpostors`.

**What the future version still has to do:** the operation and its acceptance; the rule changes above (and
`LongRunningMembershipForkTests` extended with transfers); the invitation naming the current owner and the
genesis-to-current-owner check; the UI (offer, accept, and what each member is told); and a minimum version, so that
a transfer is offered only once the version that fails closed (this one) is what members run, which it is from the
first release with sharing.

### 8.10 As integrated (`VaultSession`, `SyncEngine`)

`VaultSession+Sharing.swift` holds the session's side and `VaultSession+SharingSync.swift` the sync pass and the
judge; `SyncEngine` asks a `WriteJudge` port (`WriteJudge.swift`) and stays free of cryptography. Everything here was
built and tested on Linux against swift-crypto; the SQLite adapter (`SQLiteSharingStore`) has a suite of
its own ("SQLite sharing store"), and no session test runs over it yet.

**What the session keeps** per shared vault: the `MembershipLedger`, at most one saved `RotationPlan`, the records it
proposed and has not seen adopted, and a **stream index** (`SharedStreamIndex`): for every segment of every device's
stream in the vault, the digest of the object (SHA-256 of its name and envelope), the account whose keys signed it,
the record versions it carried, and the digest of every value it carried that its stream had not carried before and
whose stamp names that stream's device (format 2, S36; format 3 since note-line removals, discards and history
entries are values too, S32 and S43, so an older index is refused and rebuilt by a replay); and the devices a version
is waiting on. All of it goes through the `SharingStateStore` port as blobs, each signed by the
account (`WWML`, `WWRP`, `WWSI` for the index, `WWVK` for the keys the ledger was seen to hand this account,
`WWTO` for what the take-out held aside, and `WWRC` for a restore's chain of earlier device IDs, §7.7, Z216) or
re-checked on load (proposals are records, filtered to this account's own), so a planted file can delete trust and
never add it; the owner's account ID only says which pin anchors the ledger, and a ledger whose owner's pin is
gone is not loaded. **Whether a vault is shared does not come from this state** (review finding Z41; V31): a key
opened from a grant is `arrivedByGrant`, which its wrap under the keyset authenticates
(`VaultKey.grantedSchemaVersion` in the wrap's context), and the account signs a **shared marker** beside the
vault's directory entry (`account/<id>/vault/<vault>/shared/<device>`,
`AccountObjectLocation.vaultShared`, body `"WWVS1-shared" ‖ vault ‖ owner`, both signatures of a directory object),
written when the vault is shared or a key is adopted, published, fetched and vouched for like the vault directory's
other objects, stored at enrolment, and kept as a record-store row (tag `0x03`) that only the account key's signature
makes count. A row of the sharing state marks nothing, so one planted there closes no vault, and the Personal vault is
never shared (V32). A vault the marker, a granted key or a loaded ledger names (`isMarkedShared`; every vault but the
Personal one until the markers are read) with no verified ledger loaded is **unavailable** on the device, never one of
the account's own: it has no key to seal under (never the lowest key ID), its sync only downloads and verifies nothing,
and every write, rename, deletion and share is refused (`SharedVaultError.ledgerUnavailable`). The screens list it as
shared and closed with the reason (`unavailableSharedVaults`, V33): `ownerNotChecked` when the saved ledger's checkpoint
carries this account's signature and only the owner's pin is missing (a new pin loads the saved ledgers again, V19; a
load that began before the pin settles nothing, V36), otherwise `notSetUp`, whose way back is accepting the vault's
invitation on this device (`setUpSharedVaultAgain`, from the marker's owner: `sharedVaultInvitation`), which verifies the
chain on the transport back to the owner's pin and keeps every item. The same holds for a member's (or the owner's)
second device, which never had a ledger. Accepting again rebuilds the ledger from the store, so a store that serves a
stale chain prefix to a device whose saved ledger was removed is not caught (S26 needs that ledger). Pins live behind
`VerifiedContactStore`.
In-memory implementations serve tests; `SQLiteSharingStore` (`sharing.sqlite`, both ports) is the production one.
A vault key received through a grant is stored as a `vaultKeyWrap` row under the keyset whose context says it arrived
by grant (§7.7), with a directory row when the vault is new on the device and the account's marker naming the chain's
owner; a key whose ID the device already holds for another vault is
refused (`keyIDInUse`, S38), as is one whose ID it holds for this vault with other bytes, because key IDs are public
and a shared vault's owner chooses them; the key a shared vault's records are sealed under is the one the
chain names (`currentVaultKey`, the seam §7.7 left), and a write the person makes needs `writePermission`: in
`writableVaultKey` for save, copy, rename, conflict resolution and both sides of a move (the vault an item is moved
out of is written to as well: the original is trashed, then deleted), and through `checkSharedWrite` for a permanent
deletion and the 30-day purge, which skips a vault this account may not write to (review finding Z44: those three
once asked nothing, so the device of an account that may not write deleted locally and queued signed tombstones that
went out the day the account was let write). The same check covers a removal that is owed, a chain stopped at a later
format, and a vault with no ledger here. The screens ask the same question before they offer anything
(`writeRefusal(inVault:)`, which returns what `checkSharedWrite` would throw; `VaultRow.readOnlyReason` words it), so
none offers a change that every write would be refused for. A rename is one of those writes and is asked nothing more
(§8.7); vaults that are not shared, and the Personal vault, are renamed as before. Deleting a shared vault is the
owner's and also proposes `deleteVault`; a member leaves instead.

**"Shared" is a fact a device cannot lose** (review finding Z41). Whether a vault is governed by a chain was once
answered by the ledger a device had loaded. The ledger is per-device state, so two kinds of device ran a shared vault
as one of the account's own, with no role, the lowest key ID held as the current key (after a rotation, about half the
time the key a removed member kept), no judge, snapshots and collection in a log that must stay whole, a second
"Share", and "delete vault" open to it: any other device of a member's or the owner's account, which receives the keys
through the vault directory and never held the ledger; and a device whose saved ledger, owner row or owner's pin was
deleted (A8) or lost. Two things answer the question now, neither of which goes with the ledger: a key of the vault
that **arrived by grant** and the account's **marker** for it (both §7.7). The sharing state is not a third: not every
row of it is signed, and for a while a vault it named without a ledger that loaded was held closed too, so one planted
row closed a private vault with no way out (Z50). A vault either names with no verified ledger loaded is
**unavailable** on that device
(`VaultInfo.isSharedUnavailable`, `SharedVaultError.ledgerUnavailable`): it is listed, labelled as shared and closed
with the reason (`unavailableSharedVaults`, V33: `ownerNotChecked` when the saved ledger's checkpoint carries this
account's signature and only the owner's pin is missing, so checking the owner again restores it, a load that began
before the new pin settling nothing, V36; otherwise `notSetUp`, whose way back is "Set Up on This Device",
`setUpSharedVaultAgain`, accepting the invitation `sharedVaultInvitation` gives from the marker's owner, keeping every
item), and what the device already holds of it stays readable; it has no current key, so nothing is sealed, signed
or published there and its engine only downloads (no snapshot, no collection); every write, the move of an item out of
it, its rename, a second `shareVault` and its deletion are refused. Until the markers have been read in a session,
every vault but the Personal one is treated so, and a sharing state that cannot be read loads no ledger, so the
vaults the marker or a granted key names stay closed until it can: a failed read is not an answer. The way out is the device accepting the vault's invitation itself, which works on a
second device because the owner it must name is the one the marker gives, and only that one: a device that holds a
granted key of the vault and cannot name its owner (no ledger, no marker yet) accepts no invitation for it at all
(`ownerUnknown`), since anyone the person might verify could otherwise sign a chain for the same vault ID and stand in
as its owner (Z48), and one whose account's markers name two owners accepts none either (`sharedVaultInvitation`; before, the
directory row made by the granted key counted as "this account's own vault" and the invitation was refused as an owner
conflict). The person compares the owner's fingerprint there too, since pins are per device, unless the owner is the
account itself; the key is the grant's, or, where no grant was ever made (the owner's first key on the owner's other
device), the one the account's own directory gave the device. What this leaves: a device of the **owner's** account
that holds only the first key and has not been shown the marker (the store withholds it, or the row was removed from
the file and no sync has run since) still takes the vault for its own until a sync delivers the marker or any later
key's wrap; from then on it writes and publishes nothing there. Until then it seals under the first key. That is the
right key only while the vault has not rotated: after a removal it is the key the removed member kept, so a store
that keeps both the marker and the new key's wrap from that device, with the removed member reading what it serves,
gets what the owner writes there (Z49). This is the exposure of any device a store keeps a removal from (§8.3, "what
the store can do"; D6), reached here by a device with no ledger, which also publishes unjudged and maintains a log
that should stay whole for as long as it is kept in the dark. Closing it would take sharing under a fresh key that no
member is ever given the predecessor of, by a grant from the owner's account to itself, so that no key of a shared
vault is of the account's own class; then every member is one who joined after a rotation, passes over the whole of
the vault's earlier log, and takes its earlier values on a later sealer's word (S42's vouching, with what S42 leaves
open for S36 and S46, for every member instead of for latecomers). That trade was not made here. And the ledger
itself is still not synced between an account's devices (S35): each accepts the invitation.

**A device led into another chain** (review finding Z59). A member's new device that holds nothing of a vault (the
store keeps from it every object the account's directory holds of the vault: key wraps, markers) has nothing to
compare an invitation's owner with, so it accepts one from anyone the person verifies, and joins a chain that person
signed for the same vault ID. Nothing on the device can tell, and nothing stops the join; what is stopped is its
reaching the account's real items. **A key is used for a vault with a ledger only if that ledger hands it to this
account**: one the device opened from a grant the ledger entitles the account to, or one the account's directory
brought from another device whose bytes a grant of the ledger's shows to be the same (`SharedVault.verifiedKeys`,
saved signed, `admitVaultKeys`); the account's own genesis key only where the ledger's owner is this account
(`withholdUnvouchedKeys`, at unlock, when the directory adds keys, and whenever ledgers load). A key ID shows nothing:
key IDs are public, and whoever signs a chain chooses the IDs it names. Before this the device made the real key
resident when the directory delivered it, opened the account's other devices' segments (on the other chain the
member is a writer) and sealed what they carried again under the other chain's key, publishing it. **A vault whose
owner the account's devices disagree about is held closed on all of them, ledger or not** (`isOwnerDisputed`: two of
the account's markers name different owners, or this device's ledger names an owner its account's marker does not):
no current key, so nothing sealed, sealed again or published; no proposal, plan, rotation, invitation or acceptance;
every write refused (`ownerDisputed`); not given to AutoFill; listed as closed and disputed
(`VaultInfo.isOwnerDisputed`, `SharedVaultStatus.ownerDisputed`), with words that say the person's devices were given
two owners and the items can be read and copied into a vault of their own. Both sides hold a chain verified to
someone the person compared a safety number with, so neither device can be the one to go on. **Nothing ends a
dispute in this version.** A marker is never retired: the account key signs markers, a revoked device keeps that key,
and a retirement it could sign would reopen what the dispute closes; a retirement the person chooses, signed by the
account and a device registered now, is the design that would end one, and is tracked. Last, a device answers "nobody
owns this vault" only once it has listed its account's vault directory in the session and found nothing of the vault
there (`SharingRuntime.directoryVaults`), so a device that has not synced, or whose listing names the vault while its
objects do not arrive, takes no stranger's invitation; a store that withholds the vault's whole directory still gets
that answer, and the two rules above are what hold then.

**A share that was cut short** (review finding Z50). `shareVault` writes the marker before the chain, so that every
device of the account learns the vault is shared whether or not it ever sees the chain. A lock or the end of the
process between the two left a marker naming this account, no ledger and no genesis record anywhere, and the vault
closed with no way out. So a vault whose only mark is this account's own marker naming this account, none of whose
keys came by grant, is this account's to finish sharing: `shareVault` goes on from there under the key the genesis
record names either way, and for a vault that is already shared here it saves the state and publishes the genesis
record again. That is also how the owner's other device takes up a vault the account shared elsewhere while it has
not rotated. It lists the vault's membership records first and joins a chain rooted at this account's own bundle if
one is there, signing a genesis only when none is (Z122): signed again on CryptoKit, where Ed25519 is randomised, the
record was a second root, and where both roots were bare and each device invited someone the fork rule set one
invitee's addition aside. The owner's device also puts its genesis record back at every sync while the store does not
list it: the one call that published it may have failed.

**A vault this account is no longer in** (review finding Z45). Leaving and removal change the chain and the key;
nothing takes the vault's records off the leaver's devices, and the screens no longer say that anything does. Once the
accepted chain no longer lists this account, the vault's items are not given to AutoFill (`credentialItems` leaves out
every vault for which `vaultsWithheldFromAutoFill` answers: one this account is no longer a member of, and one that is
shared with no ledger here, where membership cannot be told), the vault stays in the list while the device holds items
of it, labelled as one this account is no longer in, and the person removes what the device holds with
`removeLocalCopies(ofSharedVault:)`: the rows, their synced scan results and what was held aside, taken out of the
store directly, so nothing is recorded to publish and nobody else's copy is touched. It is refused while the account is
still a member. Not all of it need be a copy: a change made on this device that never reached the others (written and
not published, or put aside when the account's permission ended) exists nowhere else, so the call is refused
(`unsharedWork`) unless it is given the number of such changes the person was shown
(`unsharedWork(inSharedVault:)`), and the confirmation says that number and that they would be discarded for good
(review finding Z57). A change counts if the item's clock holds an edit of this device's above every version of it
the device published, and not merely because the device sealed the row: a merge it sealed in a vault it only read is
its row too, and holds nothing the others lack (Z123). The key wraps and the ledger stay (S26). One consequence for the AutoFill extension, whose adapter is
not built: its session must be given the sharing state (`configureSharing` over the App Group's `sharing.sqlite`)
like the app's, or every shared vault is one with no ledger there and none of its items is offered. What the leaver's device already copied elsewhere, and what a
removed member's device holds, cannot be taken back, which the removal dialog says (F4.3).

**Sharing a vault that already holds work** (review finding Z42). A vault can be shared after months of use from
several devices. At the genesis record its stream index is empty, and the judge attributes a value through the segment
of its writer's stream that carried it, so `shareVault` asks for the index to be built from the log before any row is
judged (`indexRebuilding`, as for an index refused on load); judged against the empty index, every item holding a
value the owner's other device wrote was taken out and held aside. That is enough while the log is whole. It is not
once the log has been **compacted**: a private vault writes snapshots and collects segments (§7.5), and a value that
survives only in a snapshot is carried by no stream's segment, so every device that replays the log, an invitee's
first of all, would hold those items aside for good. Nothing attributes such values yet, so a vault with a snapshot on
the transport, or one this device merged a stream through, is not shared: `shareVault` throws
`SharedVaultError.historyCompacted`, and the person shares a new vault and moves the items into it (a move is a write
by this device after the genesis, which everything attributes). The rule that would lift this is the owner's to
choose (`06-adversarial-review.md` Z42): values in a snapshot the owner's account signed counting as that account's
where the stamp names one of its devices, or the sharing device writing every record again in its own stream with the
owner account vouching for its other devices' values. Either widens S36's "a value is its device's work only where
that device's own stream carried it" for the owner's account, and wants the same review that rule had.

The check at `shareVault` is made before any other device of the account can have seen the marker, and one that has
not seen it still runs the vault as a private one and may compact its log afterwards (review finding Z56). Three
things bound that. The marker is put on the transport, and must be, before the chain's first record is published
and before a key is wrapped to anyone (`publishSharedMarker`). A chain that has **never listed anyone but its owner**
(`MembershipLedger.isOwnersAlone`) is not judged at all on the owner's own devices: only the owner's account can sign
what verifies in it, as in a vault that is not shared, so the judge admits every segment, version and tombstone and
nothing of the owner's is held aside, whatever became of the log. On another account's device it is judged as any
vault is (Z124): a member whose addition lost a fork to the owner's records accepts a chain that lists only the
owner, its own account's signatures verify there, and its writes, which count nowhere then, would have stayed. It is
a function of the accepted chain and of whose device this is, so the first record that lists
someone else changes the head, and everything is taken out and judged then as at any change of head. And `invite`
makes the whole-log check again before that first record exists: a vault whose log was compacted in between cannot
take its first member (`historyCompacted`) and goes on as its owner's. What is left is a compaction that lands after
the invitation's check, by a device whose sync had read the account's directory before the marker was there and is
still running, or a store that hides the snapshot from the inviting device: the outcome is Z42's, items held aside,
nothing lost.

**A deletion not yet published when permission ended** (review finding Z57). A member who may write deletes an item
for good and is removed before their device syncs. The deletion is outside the cut like any write
of that moment, and published late it would be held aside by everyone. Left queued on the device it counted as an
erasure in every merge there and went out, signed, on the day the account was let write again. The take-out at the
change of head withdraws it with the rest of what no longer counts: the pending deletion is removed. A replay puts
back what the log holds of the record once the account is a member again and has the vault's key; the removed member's
device has none until then. The person deletes it again if they still want to.

**The session's API** (what a UI calls): `configureSharing`, `publicKeyBundle` (for the directory, and the person's
own full vault sharing code), the vault sharing code session (`startSharingCodeSession`, `joinSharingCodeSession`,
`refreshSharingCodeSession`, `enterSharingCode`, `scanSharingPartnerCode`, `inviteThroughSharingCode`,
`sharingCodeInvitation`, `replacePinFromSharingCode`; §8.4), `contactCandidate` and `verifyContact` (the full code
typed, or a scanned code;
a different pinned bundle is `keySubstituted` unless the person replaces the pin), `shareVault` (the genesis
record), `invite` (needs a verified contact: wraps the current key and proposes the addition), `acceptInvitation`
(confirms the owner's fingerprint if not pinned, continues any ledger the device ever held for the vault, S26, and
passes the owner it knows for the vault ID: the loaded ledger's, else the account's marker's, else the account itself
for a vault none of whose keys arrived by grant, S6 and Z41, and none only once the session's listing of the account's
directory names nothing of the vault, Z59), `sharedVaultInvitation` (the invitation a second device
accepts to set up a vault its account already takes part in), `leaveSharedVault`,
`changeRole`, `removeMember`, `rotateVaultKey`, `sharedVaultIDs` and `sharedVaultStatus`. Each is checked by
`MembershipRules` (through the ledger's proposing functions and `RotationPlanner`) before anything is signed.

**One sync** (`syncAll`) runs §8.8's pass around the logs. Before any vault's log: membership ingested (names first,
refused names remembered), member keys compared with the pins, proposals settled, the current key fetched if the
chain entitles this account to it, and the device registry of every account the chains list or listed fetched from
`account/<id>/registry/` and evaluated from the genesis entry this device anchored for the key the chain gives that
account, forward from the password change it follows (below). A registry is evaluated once per signing key the
chains give an account, and each vault uses the one its own chain anchors (S39). Then each shared vault's log runs with the judge, publishing only if this
account may write (a former member merges and publishes nothing, `sync(publishing:)`), and with
`maintainsLog` off: a shared vault writes no snapshots and collects no segments, because a cut is judged against the
departing account's own segments (§8.8, "a departed account's log"). After the logs: a saved plan continued, owed
removals this account may sign planned, leave requests turned into rotations by an administrator, and what
`recordsToReseal` lists sealed again through `ItemMerge.written`, after what no longer counts under the head has been
taken out again (`resealSharedVault`, S59). While locked only membership is ingested and the logs download.

**Verifying** (`SyncKeyring.verify`, `sharedVerify`): an object of a shared vault must carry the dual signature of a
device in the registry of an account the chain lists, under that account's key as the chain lists it (for an account
whose permission ended, the key in the record that ended it), and that account must not be one whose chain keys differ
from this device's pin (`MemberKeyCheck.substituted`, from a comparison made on the current head: with none, nothing
verifies until one is made, and a comparison is stored only for the head it was made on; V29). A segment of an account whose standing is `nothingCounts`
verifies, and the judge passes over it in sequence and keeps nothing of it (`SegmentAdmission.passOver`, Z137): refused
here, no device ever staged it, and in another member's device stream it squatted at its number for good.
A snapshot needs the owner's account: a shared vault writes none, so an honest one is from before the vault was
shared, when the owner's devices were its only writers, and it is read for one thing, the gap in a stream whose first
segments were collected then (refusing it would stop that stream at a new member and at every replay). A member's
snapshot would have its coverage vector believed unjudged, and is refused (Z21). Devices revoked from a member's
account, as the vault's chain anchors it and as this device follows that account's registry, are not read.

**Another member's registry** (`evaluateMemberRegistry`; review finding Z6). An account's own devices know which
password change is theirs, because the person typed its password. Another member's device knows nothing of the
kind: two changes made from the same generation each carry the account key's signature, a registered device's and
the previous generation's enrolment key's, and a device that was revoked with a password change still holds all
three for the generation before its revocation. So no rule picks between two branches, and following the highest
generation followed whoever published most. Instead, what this device took once is an anchor (the genesis entry,
the credential entry first anchored, its *base*, and the one followed now; signed by this account under `WWMD` and
saved with each vault that lists the member, refused whole if it does not verify) that moves **only forward**: one
credential entry at a time, and only where exactly one change follows that replays as a chain. A change that leaves
the chain before the base is never followed, whatever its generation. One that leaves it at the base or after,
beside a change this device has followed since, competes with it (review finding Z12): a device anchored long before
a theft would otherwise follow whichever branch was published first, the forged one included, and hold the genuine
change, arriving later, as one that leaves the chain behind it. Where two or more compete, neither is taken, and a
device counts only if it is registered at the entry they leave *and in every competing branch*: each side's
revocations are honoured,
so neither the device a branch revokes nor the one it keeps signs anything that counts here, while a device nobody
contests carries on (a contested device stays listed as a revoked one is, so what it wrote before is still its
account's work). A second genesis entry neither replaces nor removes the one anchored; with none anchored, two
anchor neither. Each such sight is reported in the vault's status (`membersWithDisagreeingDevices`: "this person's
devices disagree"). **Nothing in this version settles it** (review finding Z11). A twelve-digit code once moved the
anchor to the branch the member's own device named; it was about 40 bits of an unkeyed hash of a value the holder
of the member's account key can grind (to collide with the genuine entry and deny the step, or to give a forged
change the genuine code), the weakness ADR 0010 rejects, and was removed. Re-verifying a member's devices after a
fork belongs to the vault sharing code session of ADR 0010, whose transcript can cover the member's registry tip.
Comparing safety numbers again does not do it: that verifies the member's account keys, which both branches share.
Until then the person's way out is outside this device: what the member's contested devices write is held aside
here (not lost); the member can go on writing from a device every branch keeps, if they have one; and an
administrator can remove the member, who makes a new account and is invited again under it, since a new account has
a registry the old device never signed into.

A refresh follows at most eight changes forward (review finding Z10; the pin carries the progress to the next), and
its replays run off the session's actor, dropped if a `lock()` came meanwhile: each step costs up to eight replays
of a registry its account fills, and a refresh runs before any vault's log.

What this does not stop: the holder of the member's account key can keep that member's contested devices in
question, and make the notice return, for as long as they like; a device that anchors while only the forged branch
is visible follows it; and the pins are local state, which A8 can delete or roll back (review finding Z15,
tracked): a device whose pins are gone anchors again from what the transport shows, with its base wherever it
lands now. These end with the account re-key (F10.1, not built), which gives the member a signing key the old
device never held, and the pins' digest in the Keychain.

**A stream is one account's, by identity** (review findings Z46, Z157). An object's name carries a device ID and no
account, and until Z157 any member could list another member's device ID in their own registry (S33) and sign
segments into the stream named after it; `validate` makes every entry in such a segment name that device, so to every
rule keyed by device ID they were the victim's device's versions. Z46 to Z155 inferred whose a stream was: the signer
of its lowest segment, passing over accounts whose work could not count (Z146), recording such segments only where a
cut could need them (Z155), preferring a signer who could write when its key was current and rotating after a
promotion (Z152), and counting a revocation only from the stream's account (Z150). Each inference was attacked in turn:
a plant at segment 1 took a stream; a promotion moved it; a later plant by a writer named a promoted member's stream
for the writer, on the victim's own device too (round 5's M1); a captured stream let a removed member's revocation
silence a new device everywhere (M2). Now a device's ID commits to its account under its key (§7.8), and a shared
vault counts a registry's device only if it commits to that registry's account, this account's own registry included
(`memberRegistries`, `committedOwnState`). So:

- **Every object that verifies in a device's stream is signed by that device's account** (`signingAccount`): no other
  account's registry lists the device. Another account's object there verifies nowhere, is refused at download as
  junk is, and is never staged, recorded or judged; the stream's account is the one its device ID commits to
  (`SharedStreamIndex.account(ofStream:)`, which reads it off any recorded segment), on every device, whatever arrives
  first, before a promotion or after. `SharedStreamIndex.record` refuses a second account's segment in a stream, and
  an index of an earlier format, which may hold one, is refused and rebuilt (format 7).
- **A value's stamp and a clock's entry name one account**: the device a stamp names is listed by one registry at most
  (`accountsListing`), so a claim about a device's edits is a claim about that account's.
- **A revocation is its own account's** (`revokedDevices`): the revocations of every registry the chain anchors are
  unioned, since each lists only devices of its own account; no member can retire another's device.
- **An ID two committed registries list counts in neither** (`countedRegistries`, Z165): two accounts acting together
  can find colliding committed IDs (a birthday search over 122 bits), and whichever registry arrived first named the
  stream. The ID is dropped from both, this account's own registry included, and a stream recorded before the second
  registry arrived is forgotten and the log replayed, so arrival order decides nothing; only the colluders' device
  loses.
- **This device takes part only if its own ID commits** (Z162): otherwise nothing it writes there reaches anyone, so it
  writes and publishes nothing there, and its rows there never count as published for the deletion gate. A key that
  cannot be read is not one that does not commit (Z169): it refuses as `deviceKeyUnreadable`, worded as a retry, and
  that sync publishes nothing there (`SharedVaultSyncReport.deviceKeyUnreadable`). Restored onto other hardware, such a
  device's deletions stay parked while a shared vault holds an edit of its old ID (Z167), and while any row of a shared
vault holds an edit of a non-committing ID of the account's registry, no vault's deletions go out (Z170). Such a
  copy is this account's alone, so a claim of another member's version about one of those IDs whose values this
  device's row holds (a clock entry superseding them, or a deletion's erasure summary having seen them) is judged as a
  claim about this device's own work: refused unless a segment that counts carried it (Z179), or the copy's values
  would go and its parked deletion with them. The deletion gate counts such an ID's values, never its clock entry
  (Z173, Z180).
- **Nothing an account whose work cannot count signs is recorded** (`nothingCounts`, a member never let write): no
  cut runs over it, since a cut is taken only of an account that could write, and the change of head that lets the
  account write replays the log, which records it then. Its segments are passed over in sequence in its own devices'
  streams (Z137), and it can grow no other device's index (Z146, Z155).

What this removed, and why each is no longer needed: `passedOver` and the refiling of streams at each change of head
(Z146), `skippedPassedOver` and the rule of where a passed-over segment is recorded (Z155), `naming`, each segment's key
ID and the rotation after a promotion (`promotedWithinKeyEra`, Z152), the account-of-stream test on revocations (Z150),
the own-stream guard in `judgeRecord` and `streamAdmits` (Z46, Z30), and the replay asked for when a stream's account
changed (Z51(b), Z120's trigger): every one answered "whose is this stream?", which identity now answers. What stays:
**every device records every segment**, whether or not it opens there (Z51): who signed it and which object it is need
no vault key, so a cut's chain is whole across segments the cutting device could not open (Z52); a stream's first
sequence falling asks for a replay (Z151); and a version is exempt from the question about its own writer's edits only
where its writer's own stream carried it or it is this device's own. What is left is what anyone who can create objects
in the store can do (A1, and a member with write access to the folder): an object at a device's next number, junk or
signed by any key at all, stops that device's stream there in that vault, reported (`ownStreamConflict`, and
`waiting` elsewhere), nothing marked sent and nothing lost, until it is removed.

**The write cut over sync's objects** (S28). The cut a removal or departure carries is, for each device
whose segments the departing account's keys signed, the furthest sequence through which the signing device holds every
segment of that stream and the chain `H_n = SHA-256("WW-cut-v1" ‖ H_{n-1} ‖ n ‖ digest_n)` through it
(`SyncWriteCut`: at most 36 devices in 2,018 bytes; a cut that does not parse holds nothing). It is taken after a
sync, from the stream index and the vault's merged positions. The judge then gives the three properties:

- *Bound to objects.* Before a pass judges anything, every segment it is about to merge is recorded in the index
  (`WriteJudge.record`; a device's own segments as it publishes them), the first copy of a name kept. A segment of an
  account whose permission ended is merged only if it is inside the cut: at or below the cut's sequence for its device,
  with the chain through that sequence equal to the cut's. One beyond it is held aside; one whose chain cannot be
  checked yet (the stream is not all here) makes the stream wait, as at a gap.
- *Applied to work.* Every remote version, from a segment or a snapshot and whoever sealed it, is admitted only if
  its own revision counts (the segment of its writer's stream that first carried it, for the account that signed
  that segment) and every value it holds counts: each group's values, kept and retained values, the field order,
  each note line, each removal of a line, each resolution's discard and each history entry once per write that
  recorded it (S32, S43), read through `ItemMerge.canonical`, and the vault's description, attributed to the write that
  chose it (`VaultMetadata.writtenBy`, kept by every re-seal, S37; "The vault's description", below). A removal, discard
  or entry that names no writer is the work of the row carrying it. And every edit the version's clock says it contains,
  of any device but its own writer's, must have been published in a segment of that device's stream that counts (a
  version of the record at or above that count, `knowledgeCounts`): a version built on a late write holds what that
  write had seen, and an edit made on it supersedes what its writer was shown only through it, so it is held aside like
  the write (S44); and a claim to have seen a current member's edits that their stream has not published is a claim
  about edits that do not exist yet, which would supersede them when they are made, so the version waits for that stream
  (S46; one about this device's own edits is refused). A current member's device whose stream this device cannot read
  from its first segment is not checked. Nor is a stream that will never carry the edits here (Z144): a revoked
  device's, which is never read again (and a shared vault writes no snapshot to hand its work on), and a device of the
  owner's account whose first segments were collected before the vault was shared; for an account that may write, a
  claim about either is believed and never waited for, as such a device's own versions already were. A revocation is its
  own account's (Z157): a registry counts only devices whose IDs commit to its account, so the revocations of every
  registry are unioned, and a member's revocation of another member's device ID, which once retired it everywhere
  (Z150), revokes nobody's device. "Collected" only
  where an owner's snapshot merged here covers the missing segments (`SharedStreamIndex.collected`, from
  `WriteJudge.recordSnapshot`), and only for versions of the record no higher than the stream carried of that record
  (Z151; round 5's L-M3, Z160: a version of another record said nothing about this one): a compacted vault is
  never shared (Z42), so a missing first segment had nearly always not arrived, and any writer's claim to have seen the
  owner's device's future edits was believed. What a replay settles is the *judged basis* (`judgedBasis`): the head,
  and the counted revocations of devices a judgement since the last replay waited for or asked about (`awaiting`,
  `relied`); a change of it takes out and replays like a change of head (Z153), so a revocation learnt after a version
  was held aside for that device does not leave it aside for good. Waiting, every version whose clock
  named a lost phone was held aside for good on any device that built its index after the revocation. A tombstone, from a segment or from a snapshot (Z21), is judged the same way before it is
  applied or remembered, a snapshot's with nobody exempt, since its signer chose the device its entry names, and with
  the pass's segments recorded first (Z34),
  (`WriteJudge.admitsErasure`): its erasure summary is its author's clock, and one built on a late write would erase
  what its author was shown only through it, so it is held aside and the item stays (S45; `10-sync-correctness.md`
  §9). A value is judged by its **bytes, stamp included**
  (`ItemMerge.attributedValues`), never by the revision its stamp names, which its writer chose (S36): it counts
  through a segment of the stream of the device its stamp names that carried those exact bytes, if that segment
  counts (its signer may write, or it is inside the cut). A value naming this device that none of its segments
  carried counts only if its own copy of the record holds it: a device knows what it wrote, so a value relabelled
  with its revision is refused there at once. A value carried by no segment held here waits: the version is held
  aside and the device its stamp names is remembered (`SharedStreamIndex.awaiting`), and a new segment of that
  device's stream replays the log; except where that stream will never carry it here, a revoked device's or the
  owner's collected one, where it is believed for an
  account that may write now: nothing carried it, so no cut can judge it (Z144). The one exception is a member who
  joined after a rotation, who cannot open the segments that carried older values: for them a version sealed under a key
  introduced at or after the latest record that ended anyone's permission to write vouches for such values (its sealer
  held that record and every earlier segment, and judged them), provided the device is listed by an account whose work
  can count. That holds only while no segment held here carried the value: once a removed member publishes one again
  in a late segment such a device can read, and any late edit of an item repeats the values of theirs it keeps, the
  vouching versions are held aside there (Z306, open; a vault's description is excepted, below). Segments sealed under
  a key this account was never entitled to are passed over for that reason (`WriteJudge.passesOverSegment`), and so
  are segments sealed under a key that only a record on a losing branch introduced (a rotation signed on a stale
  head): the accepted chain never names that key, no grant of it is fetched, and the stream of whoever sealed under it
  would otherwise wait there for good with everything written after (Z47). What they carried arrives sealed again
  under the vault's key; if that branch comes to win, receiving its key replays the log. A segment passed over is
  still recorded, unopened (Z51). A tombstone's segment carries what applying it writes
  (`ItemMerge.attributedSettlement`), so a version kept after a deletion is judged like any other.
- *Taken out.* When the head changes, every local version of the vault that no longer counts is held aside and taken
  out of the store, and the log is replayed with the judge (a reconciling sync), so that each record is rebuilt from
  the versions that count. The replay rebuilds the engine's erasures from the log too, so a deletion whose segment no
  longer counts erases nothing (S40). Receiving a key, a segment inside a cut that was missing, or a new segment of a
  device a version is waiting on replays it again; the need is written down by clearing the saved index's head, and the
  index is saved before anything a recorded segment lets count is merged, so a restart in between still replays (S41).
  Requests are counted, and a replaying pass settles the head it judged against only if none was made while it ran:
  what such a pass learns (a stream's account changing when an earlier segment arrives) can make a version stop
  counting that the pass's own take-out judged against the old index, and only a take-out removes it (Z120).
  An index refused on load is rebuilt by a replay before anything is taken out against it.
- *Held aside before it is removed.* A take-out removes a row from the record store only if one of two things is so
  (review finding Z299; PRD F7.6, F7.7). If a device of this account wrote the version, or no segment recorded here
  carried it, the quarantine holds it. If another account's device wrote it and its stream carried it, the quarantine
  holds it or this sync's report counts it as not kept. The first kind may be work nobody else has: this device's
  unpublished edits and copies, or what an earlier ID of this installation wrote and never published, where the state
  that named it is lost (§7.7). The quarantine's store refuses an entry whose digest names sixteen already (§7.5), and
  `quarantine` answers `false` alike for a refusal and for an entry it holds already.
  - *Why the account's own devices, whatever their streams carried.* The stream index names a version by its number, and
    a device can use a number twice: a take-out puts a record back to a lower version, and after a relaunch the next
    edits reach the published one's number again. So the index cannot say that the log holds the row. And no replay reads
    a revoked device's stream, nor does a shared vault write a snapshot to hand its work on, so what the person's own
    lost laptop published is offered again by nothing. The devices are those of this account's registry, revoked ones
    and this installation's earlier IDs among them. With the registry or the sync state unreadable the take-out decides
    nothing.
  - *Held.* Kept through `quarantineTakenOut`, which has no cap to refuse by and returns with the entry held, or
    throws. Then the row goes. For an item of this device's never published, `ownTakenOut` names the version. The
    take-out judges every row first and saves all those names at once, before the first row goes, so that a process
    that ends between two rows leaves none removed and not named. While the quarantine keeps the version, the deletions
    wait for it (Z44, Z54, Z121), `removeLocalCopies` counts it (Z57) and the held-aside list shows it. That ends when
    the person discards it.
  - *A name whose row stays*, because the take-out stopped before it, holds nothing back by itself: the gate counts a
    name only where the quarantine holds the version, and until then the row speaks for itself, and the take-out is
    owed. The gate drops a name when neither a row nor an entry of the quarantine is its version, so one whose row
    turned out to count goes once the row has moved on. It drops one more: a name whose version is the vault's row now,
    where the row is the entry the quarantine holds, byte for byte and the only one of this device's under that name,
    and where the signed sync state says that this device published exactly that stamp. The version was held aside just
    before the take-out stopped, turned out to count and went out: everyone who reads the log has it, so a take-out
    that removes the row while the gate reads loses nothing that is only here, as when it does not name a published
    version itself. A later published stamp is no such sign: a number can be used twice. Only the name goes; the entry
    stays until the person discards it. It reads the names, then the rows, then the quarantine, since a take-out (a
    removal's or a rotation's) may run while it reads and holds a version aside before it removes the row; and it takes
    names out of the set, never puts back the set it read.
  - *Not held, because a store failed.* The take-out throws before the row goes. The version is still in the vault, the
    take-out is owed, and the next sync runs it again (Z262).
  - *Not removed, because what it was judged against has moved.* The rows are judged before the first goes, and another
    call of the session (a removal, a rotation) can take in a membership record, or the person revoke a device,
    meanwhile. A member whom that record lets write again would have lost every unpublished edit from the vault: held
    aside and named, but brought back by no replay. So before each row is held aside, and again before it goes with
    nothing suspended between the check and the start of the commit, the take-out compares the judged basis: the head,
    and the revocations counting among the devices the judgements rest on (Z153; `requireJudgedStanding`). It asks
    before it withdraws a pending deletion (Z57) too. If either moved it throws, as for a store that failed: the rows
    left stay, the take-out is owed, the vault publishes nothing in that pass, and the next take-out judges every row
    again. Only another such change stops that one, so it finishes. A rotation whose take-out stopped seals nothing
    again until then (S59): its record is published and its plan kept, so it stands at `.resealing` and is not reported
    as failing (V75). A row the person has edited since it was judged stops it in the same way, before the judged
    version is held aside; the next one judges the edit. What was already under way is not called back: a commit that
    has started removes its one row, which is then held aside whatever the new head says of it, as a row removed before
    the change is. And a version held aside just before the change, whose row then stays, is in both places, and so is
    one whose item the person edits, or a sync merges into, while it is being held aside. If it is this device's
    unpublished work it holds the deletions until it has been published as it is (above), or the person discards it.
    *Not covered:* where the item has been saved again before the gate next runs, by that edit or a later one, the row
    is no longer the entry, and the deletions wait until the person discards it, although the later version, which
    contains it, may have gone out. The held-aside list says of an entry that is the vault's row that the vault still
    holds it (`QuarantineReason.heldAsideAndInVault`), and of one the row has moved on from what it says of any other.
  - *Refused.* Only another account's version that its stream carried. The row goes all the same, and the take-out
    notes it (`SharedVault.takenOutNotAdded`). As the sync reports, `SyncReport.quarantineFull` for a vault with a
    judge is the number of versions so noted or named by the engine in any pass (`SyncReport.notKept`) that are kept
    nowhere then (`versionsKeptNowhere`): not in the quarantine, not the vault's row, not an edit that row was made
    knowing about. So each counts once, however many replays offer it and whether one does or not, and one refused and
    then admitted does not count while its row is there: erased in the same sync, it does, as nothing is left to show
    it. Two versions to which a device gave one number count as one, as they have one name. What cannot be read leaves
    a version counted. Not every replay offers it: a revoked device's stream is not read, an account whose work cannot
    count is passed over, and so is a segment under a key that only a losing branch named, and the log's objects may be
    gone. The version is missing from the held-aside list here. Where a replay reads its stream, it is in the vault
    again once its author may write. The note is in memory: a process that ends before the sync reports loses the
    count, never what the first kind keeps.

  Another member's revoked device is on the refused side, though no replay offers its versions again. A member can craft
  any number of versions that share a digest, have each device merge them, revoke the device that wrote them and be
  removed; with no cap each such device compares every one with every other. The refusal is reported, as every version
  the caps leave out is.

  *Cost.* What has no cap makes a lookup under its digest read one more row. This account's rows are sealed by its own
  devices, so crafting them takes one of those, unlocked: a stolen one can, until it is revoked, and what it had
  published by then has no cap either. The rows that no recorded segment carried are not all this account's: a member's
  are among them once the index was rebuilt without a revoked device's stream (`forget(stream:)` for one listed twice
  does the same), and so are those known only from a snapshot the owner wrote before the vault was shared. A member can
  have crafted those. Rows crafted to share a digest cost the take-out the square of their number: about 1 second for
  2,500 rows, 3 for 5,000 and 11 for 10,000 (a debug build on Linux). They leave the vault with it, so no later
  take-out pays that again; but they stay in the quarantine until the person discards them, and each version offered
  under that digest later, at each replay that offers it, is compared with all of them. That is accepted, since for
  such a row nothing says that the log holds it, or, for this account's, nothing says so reliably.

  The names cost one signature and one row in the sharing store, however many they are. For that every row is judged
  before the first goes, which is what the checks above are for: they cost one read of the row, and no signature.
  Leaving a refused row in the vault instead, with the take-out owed, was rejected: by crafting such versions a removed
  member could keep late writes in every such vault, given to AutoFill, with the vault publishing nothing and the
  device's deletions held (Z268, Z270) until the person had discarded entries sixteen at a time.

**The vault's description** (§8.7, "Who may name the vault") is judged as an item is, by the three properties above; no
role is asked about it:

- *Whose work.* The description is one value, its bytes the vault, the name, the creation date and the stamp of the
  write that chose it (`VaultMetadata.descriptionStamp`: `writtenBy`, kept by every path that stores a description
  again — the merge of two rows, a rotation's re-seal, a device registered again — or else the row's own). It counts
  through a segment of the stream of the device that stamp names which carried those bytes, if that segment counts as a
  write. So a version of anyone's that carries on a name outside its author's cut is held aside with it, and a name
  labelled as another member's is not theirs.
- *Which one.* Among the descriptions that count, the one with the highest stamp is the vault's (§7.7), whatever
  version the row carrying it has reached: sealing an old name again does not bring it back (S54).
- *Taken out.* `takeOutWhatNoLongerCounts` judges the description like every other record at each change of head, and
  the replay rebuilds it from the versions that count.
- *A member who joined after a rotation* cannot open the segment that first carried an older name, and takes it on the
  word of the version that carries it on, as for an item's older values. It keeps it on that word when the name's
  author, removed since, publishes the same bytes again in a late segment, the only one that device can read (S56).
  That word is a version sealed under a key introduced at or after the latest record that ended a membership, so it
  brings in no name a former member chose late: whoever stored one before hearing of the removal sealed it under an
  older key. And it is no word about an account whose removal is owed (`mayBeVouchedFor`), since the record that says
  what of theirs counts is then on a losing branch and the key in use may be older than it. Every member's device that
  may write seals the description again after a rotation (`sharedInventory`), so that word is there as soon as one of
  them has synced. `resealSharedVault` takes out what no longer counts under the head before it seals anything again,
  the description included, and seals nothing while it cannot (S59): a device that learns of a removal while it plans
  a rotation of its own holds, for a moment, a late name it merged before and a key newer than the removal.

Since every member is trusted with the name, a current member who writes their own client can give a newcomer a name
that was never an author's, by sealing one again under the new key with another member's stamp, as they can an item's
value (S42); the other devices hold that version aside, so the two show different names (S63). The stamp may also be
dated ahead, as far as the version jump the engine allows: the newcomer then ignores everyone's later renames until
one is stamped above it, and a routine rotation changes nothing, while every other device follows them. A rename made
on the newcomer's own device ends it, being stamped above every version that device holds, unless the forged stamp is
near the limit: what the newcomer then writes, the name and every item, is a jump the other devices hold aside as
implausible. Removing the forger does not always end that (Z307, open). That member could have renamed the vault
openly, but not kept a newcomer from everyone's later renames, nor everyone from the newcomer's writes.

What is held aside is kept in the sync state's quarantine (`quarantinedVersions`, `SyncReport.heldAside`), never
merged, never published by the device and discarded only by the person; the objects it came from are judged again
on every replay of the log, so a write made outside a membership counts once its author is a member again. A version
that cannot be merged because the join would be over the payload limit is quarantined the same way (Y37).

**A chain stopped at a later format** (§8.9) makes the vault read-only on this device, whatever its role, and says so:
`SharedVaultStatus.requiresNewerVersion` for the UI (the person is told to update the app) and
`SharedVaultSyncReport.requiresNewerVersion` for each sync. The ledger already refuses proposals, plans and the
device's own writes (`writePermission` is `.refused(.requiresNewerVersion)`, so every write path and the engine's
publishing stop); the session adds what the ledger cannot see: waiting proposals are kept and not published again, a
saved rotation plan is not carried on (`resumeRotation` throws `SharingError.requiresNewerVersion`), nothing is
planned or sealed again after the logs, and no leave request is published. Membership is still ingested, the log
downloaded, and the writes of members who may write on the stopped chain judged and merged. A membership object
refused as `malformed(.unsupportedFormatVersion)` or `malformed(.unknownOperation)` is not remembered as refused until
the ledger holds it in `laterFormatRecords` (§8.8 step 1): one that arrives before the record it follows stops the
chain once that record is here. Tests: "Vault session: a shared vault in a later format", and
`laterFormatBeforeItsParent` and `laterFormatImpostorsThroughTheSession` in "shared vaults through the session".

**Limits** (also `06-adversarial-review.md` §I, S33 to S35, S42, S45 and S46, §T, S57, S58 and S63, Z306, Z307):

- A device ID is listed by one account's registry at most, as a shared vault counts them (Z157): values stamped with a
  device that reached a newcomer only through vouching count while that account's work can count (S33). Another
  account's object at a device's next number stops that device's stream there until it is removed, as junk does (above).
- Vouching is for a member who joined after a rotation, and only under a key introduced at or after the latest record
  that ended a membership, which rotates by itself. A store withholding one device's stream from another delays every
  version carrying that device's values there (S42).
- A permanent deletion's erasure summary is the deleting device's clock, and tombstones are judged by their segment
  only: a device that merged a late version and then deleted the item claims what the late writer had seen (S45). A
  late version's vectors can claim edits of a current member that do not exist yet, which a device merging it carries
  on (S46). Both tracked, neither reproduced.
- A member may write any name, and date it up to the version jump the engine allows. `modifiedAt` is not part of what
  the judge attributes, so a carrier can state another time for a name it carries; nothing reads it (S58).
- A member who joined after a rotation reads records sealed before it only once a device that holds the old key has
  sealed them again (rotation does so for every record a member who may write holds), and a version of a shared vault
  that does not open here is held aside, not merged (S34).
- Another device of a member's or the owner's account receives the vault's keys through the account's own vault
  directory but no ledger and no pins. It holds the vault closed, says so, and accepts the invitation itself (Z41,
  above); until then it neither writes there nor receives what the other members write. The ledger, pins and plans
  are per device, and syncing them between an account's devices is still open (S35).
- The transports' own sharing (`ShareAccessControl` is the port), the key directory's adapter, and the UI are open
  (`03-implementation-plan.md` milestone 4).

## 9. AutoFill and service matching (`WatchwordMatching`)

Inputs from the OS are `ASCredentialServiceIdentifier` values (domain or URL). Normalisation:
parse as URL when type is `.URL`; take `host`, lowercase, strip trailing dot, IDNA-normalise;
reject identifiers with user-info or non-host content.

Scope matching produces a **specificity** score per (item, scope): exact host match scores
`2 × labelCount + 1`; subdomain match (host ends with `"." + scope.host` and
`includeSubdomains`) scores `2 × scopeLabelCount`; `excludedHosts` veto. An item's score is the
best of its scopes. Ranking then applies **shadowing**: an item is *shadowed* if another matching
item has a strictly higher score. Shadowed items are never offered, listed, pre-selected or filled
on that host by the extension; they are reachable in the app only (F6.6; the extension's "other
accounts on this site" list was removed by owner decision, 2026-11-16).

**A vault is a trust domain (review finding Z60).** Shadowing is a statement by whoever wrote the more
specific scope: "on this host, that other account is not the one". In a vault only this account writes, the
person made it. In a shared vault any member who may write made it (adversary A4), and a member who saved
an item one label below another member's own login used to take that login out of AutoFill there and stand
as the destination of the next saved password or passkey. So the ranker is told which vaults other accounts
write (`sharedVaults`, the session's answer and never an item's claim), and an item is shadowed only by a
more specific match **in its own vault, or in a vault only this account writes**. The person's own more
specific item still shadows a shared vault's (their AWS login keeps the household's Amazon login off the
console); a shared vault's item never shadows an item of another vault. Where the two meet on a host both
are offered, which is `chooseAmong`: nothing is suggested, filled or written without the person choosing
between entries that name their vaults. `AutoFillGate.candidates(on:among:sharedVaults:)` is the one place
`decide` and `authorize` rank, and it adds the second half of the rule: where the only items scoped to a
host are in shared vaults, the host is still compared with what every *other* vault holds
(`PhishingDetector.assess(host:againstItemsIn:sharedVaults:)`), and one that resembles a site saved there,
or that cannot be verified by eye (a label mixing scripts, punycode that did not decode), is refused as
`FillRefusal.resemblesSavedSite`. A scope recognises a host for its own vault and no further; the person's
own scope for the host is what ends the refusal. The same holds when a host is about to be *added* to an item (the
editor, an import, a merge, a copy out of a shared vault: `SavedSites.Prepared.standing(…, inVault:)`), more
strictly (review finding Z76): it is recognised only by the person's own vaults or the item's own vault, and where
only shared vaults match it is compared with every saved scope that does not itself match it, the matching vault's
included, so a member's `аmazon.com` in the household beside the household's `amazon.com` is asked about when the
person adds it anywhere. A page is still judged as above: within one shared vault a member who can add a look-alike
could as well edit the item it resembles.

Scenario S1: retail item scoped `amazon.com` (subdomains on); AWS item scoped
`signin.aws.amazon.com` and `console.aws.amazon.com`. On `www.amazon.com`, only retail matches. On
`signin.aws.amazon.com`, both match but AWS scores higher and retail is shadowed. The person can add
`aws.amazon.com` to the retail item's `excludedHosts` to hide it entirely.

Normalisation is stricter than "lower-case and compare", because two Foundation behaviours
verified against the real toolchain would otherwise widen matching:

- `URLComponents.host` returns a **percent-decoded** host, so `https://x.amazon%2Ecom/` yields
  `x.amazon.com` and would match an `amazon.com` scope. The normaliser inspects
  `percentEncodedHost` and rejects ASCII escapes, while allowing the non-ASCII escapes that
  represent an IDN host.
- `trimmingCharacters(in: .whitespacesAndNewlines)` strips U+200B, so `amazon.com\u{200B}` was
  trimmed into a match. Trimming is ASCII-only.

Conversely, Foundation's IDNA compatibility mapping is *honoured*: fullwidth `ＡMAZON.com` and
Kelvin-sign `amazonK.com` arrive folded to `amazon.com`, which is what a browser resolves.
Characters IDNA keeps distinct (Cyrillic `а`) stay distinct and never match an ASCII scope. A bare
domain is mapped the same way, by parsing it as `https://<domain>/` once its own checks have passed, so one
host has one normalised form whichever kind of identifier carries it. Until the import fuzzer found it, a
domain was only lower-cased: `ＡMAZON.com` was `ａmazon.com` as a domain and `amazon.com` as a URL, so a
scope saved from one never matched the other, and a bare-host scope an import made came back from its own
export as a different host. Where Foundation finds no host, an ASCII domain keeps its checked form (malformed
punycode stays visible to the phishing checks, and matches nothing that arrives as a URL) and a non-ASCII
one is refused.

Types carry the guarantee: `ScopeMatcher` and `ItemRanker` accept only a `NormalizedHost`, whose
initializer is internal to the module, so the only way to obtain one is through the normaliser.
`AutoFillGate` is the single function through which a secret may reach the OS, and it re-checks
`isSelectable` even when the person chose the item explicitly.

**Only `https` pages (F6.9, owner decision 2026-11-16).** Before anything is matched, the gate refuses a
URL identifier whose scheme is `http` (`AutoFillGate.page`, `HostNormalizer.isPlainHTTPPage`), with
`FillRefusal.insecurePage(host)`, in `decide` and in `authorize`, so an explicit choice cannot get past it.
What it stops: a person on a network an attacker controls (adversary A2 on the path) being given a fill
into a page whose content, scripts and form the attacker can read and rewrite. A domain identifier carries
no scheme (an app's associated domain, a published identity) and is judged on its host as before. Two
halves of the owner's request cannot be enforced in the extension, and are stated plainly rather than
approximated:

- *Forms that submit to `http`.* The credential provider API gives the extension the page's service
  identifier, never the form's action, so an `https` page whose form posts to `http://` is filled like any
  other. The browser's own mixed-form warning is the only control there.
- *QuickType on an `http` page.* A tap hands back the identity Watchword published, which is a domain, and
  not the page (§9.2, "The page, or nothing"). `ServiceScope` records no scheme: a scope is a host. An
  imported item does keep an `http://` URL it came with, as a website field beside the scope, but that is
  not evidence about the page the system offers the identity on (an item saved from `https` is offered on
  that site's `http` pages too), so identities are published as before and such a fill is not refused. The
  hygiene report flags every saved `http://` address (`ItemAnalysis.insecureURLFields`, §13.5), and a
  login made on an `http` page is never saved, so nothing would offer it there again.

### 9.1 Anti-phishing

Full design in `05-anti-phishing.md`. Three additions beyond matching:

1. **Scope policy.** `ScopePolicy`/`PublicSuffix` refuse single-label and public-suffix scopes at
   creation, edit, and import. Without this, a `com` scope becomes the top-ranked match on an
   attacker's domain. A shared-hosting suffix that is also its operator's own sign-in site
   (`PublicSuffix.signInAtSuffix`: `wordpress.com`, `substack.com`, `tumblr.com` and a few others) is
   accepted as an exact-host scope and refused with subdomains, which would reach its tenants (review
   finding Z63); `ScopePolicy.newScope(forHost:)` gives such a host that reach wherever nobody chose one
   (the editor, an imported URL, a passkey's relying party).
2. **Look-alike warning.** `PhishingDetector` turns "no match" into a named warning for hosts that
   resemble a saved scope — visual skeleton, edit-distance near-miss, saved name out of position,
   per-label mixed script, punycode. Silence is what pushes a person to copy a password by hand.
3. **Ambiguity is surfaced, not resolved.** `ItemRanking.isAmbiguous` forces a choice when items
   tie, so the extension never fills the first of a tied set.

Published identities: for QuickType we publish `ASPasswordCredentialIdentity` values (item, scope
host, username, with `rank` set from specificity), one `ASPasskeyCredentialIdentity` per passkey,
and (iOS 18+) `ASOneTimeCodeCredentialIdentity` values for TOTP fields. Two facts about the system
decide *which* identities:

- A tap on a password or code suggestion hands the stored identity back
  (`provideCredentialWithoutUserInteraction(for:)`, then `prepareInterfaceToProvideCredential(for:)`).
  The extension is **not told the page**. Only `prepareCredentialList(for:)` carries the page's
  service identifiers.
- Which pages a stored identity is suggested on is the system's own matching. It is undocumented,
  and as far as other providers have observed it is by registrable domain: an `amazon.com`
  identity can be suggested on `signin.aws.amazon.com`, and an identity for one subdomain on a
  sibling.

So on the QuickType path `AutoFillGate` cannot be asked about the page, and our in-extension
ranking is **not** authoritative there: nothing of F6.6's shadowing, a scope's `excludedHosts` or
`includeSubdomains == false` would be applied to a tap. The rule that follows is that an identity
is published, and answered, only if the item is the right answer on *every* page the system might
offer it on. `CredentialIdentityPlanner` (§9.2) is the pure function from the vault's items to the
identities, and it gives an item a password or code identity for a scope host only when

1. the scope covers the whole site: its host is the site's root, subdomains are included and no
   host is excluded. The root is `PublicSuffix.broadestSite(of:)`, which errs wide on purpose: the
   last two labels, three under a country-code second-level domain, and a shared-hosting suffix is
   *not* honoured, because whether the system treats `zendesk.com` as a suffix is not ours to
   know. A tenant's login (`acme.zendesk.com`) is therefore never suggested by the keyboard;
2. no other item outside the trash holds a scope below that host, so there is no page of the site
   where another account is more specific (S1: once the AWS item exists, the retail login has no
   identity, and the AWS login never had one); and
3. no other item scoped to that same host shares the name the suggestion shows, so accounts that
   tie are told apart by what the person tapped (F11.5), and two accounts under one email are not
   suggested at all; and no item of the other trust class (§9.2: one of the two in a shared vault,
   the other in another vault) is scoped to that host at all, whatever its name, since a name can
   differ by bytes and not to the eye (`аlice@x`, `alice@x `) and the system's rows name no vault
   (review finding Z70).

Everything else is reached through the keyboard's key icon, which opens the extension's list:
that request names the page and goes through the gate. The cost is real and deliberate: a login
saved from the extension is scoped to one exact host and has no QuickType identity until the
person widens its scope in the app. A passkey identity is published exactly when the gate would
release the passkey for its relying party, which every passkey request names, and, for an item of
a shared vault, only where nothing of another vault is offered for that relying party beside it;
a stale identity of such a passkey handed back without the person gets `requiresInteraction`
(Z70). Because of rules 2 and 3 one item's identities depend on the others, so a change to one item is published as the
difference between the whole sets before and after.

Nothing is published for an item that is excluded from AutoFill (F6.8), archived or in the trash,
for an item whose ID another item shares, for a scope the scope policy refuses, for a login with
no user name, for a second code field of one item, or for a passkey its relying party reported
unknown; and one item publishes at most 64 identities. The rank is the specificity an exact match
on the host scores (`2 × labels + 1`). An identity carries a host, a user name, the passkey's
credential ID and user handle, and a record identifier made of the item's and field's random
UUIDs. Nothing else of the item leaves: no title, note, tag, field label or secret.

The first on-device question for milestone 5 is therefore what the system hands back and where it
offers an identity; if it turns out to match exact hosts only, rule 1 can be relaxed, and nothing
else in the model changes.

Passkeys: the extension signs `authenticatorData || clientDataHash` with the item's P-256 key,
increments no counter (Apple's guidance for synced passkeys), supports `prf` (HMAC-secret derived
from a per-passkey 32-byte secret stored in the field) and `largeBlob` storage in the item. A
relying party's largeBlob write replaces the field, whose earlier value stays in the item's history,
so writes are bounded: one per field per `largeBlobInterval` (a day), and none that would take the item
past `remoteWriteItemBudget` (half the payload limit, the budget of every write made for a remote
party, Z71); a write refused is reported as not written and the assertion stands (review finding Z66).
`PasskeyAuthenticator` (§9.2) is that authenticator, in software: ES256 only, attestation format
`none`, credential IDs of 32 random bytes, the signature DER-encoded. The flags say what happened
rather than what a relying party would like to hear: UP and UV come from what the extension
reports about the person in *this* request, BE is always set, and BS is set only when the vault
syncs. `prf` is evaluated as CTAP's `hmac-secret`:
`HMAC-SHA-256(prfSecret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input))`; every credential gets a secret
at creation whether or not the registration asked for the extension, and since there is one secret
where CTAP keeps a second for unverified requests, `prf` is evaluated only for a verified person.
A passkey is bound twice:
the credential stores its relying party ID and signs for no other, and the item holding it must
pass `AutoFillGate` for that relying party as a host, like any release. A relying party ID is a
`RelyingPartyID` value, which exists only after `HostNormalizer` and `ScopePolicy` have accepted
the string in its one canonical spelling, so `com`, `Google.com` and `google.com.` are never
hashed, stored or signed for. That spelling is lower-case ASCII, with A-labels for an
internationalised name, and it is what is hashed and stored; matching uses the ID as `HostNormalizer`
gives it (`RelyingPartyID.host`), which since a domain normalises as its URL does (§9.1's pipeline) can
be the Unicode form, so a new passkey item's scope is in that form too and matches its own relying
party on any platform's Foundation.

### 9.2 As built in milestone 5 (`WatchwordAutoFill`, the portable core)

The credential provider extension is an adapter. Every decision it makes and every byte it
returns comes from `WatchwordAutoFill`, which imports no Apple framework and mirrors the
AuthenticationServices request and result types with its own values, as `WatchwordMatching`
mirrors `ASCredentialServiceIdentifier`. It reaches the vault through one port:

```
protocol CredentialVault            (VaultSession conforms; FakeCredentialVault in tests)
  credentialSnapshot()              every readable item, archived and trashed included; each vault's
                                    name and whether other accounts write it; where a new item goes
  confirmUnlocked()                 throws `locked` unless unlocked now; the last call before a release
  isBackedUp()                      whether items reach the sync store (the BS flag)
  saveCredentialItem(_:replacing:confirmingHosts:)
                                    create, or compare-and-swap on the item read; a host it adds
                                    that needs a confirmation is refused unless named
```

Every method throws `CredentialVaultError`, and `locked` whenever there are no keys. The vault
keeps owning versions, timestamps, history, sync metadata and the scope policy check, and judges
every host a save adds as the editor's save is judged (F11.7, Z61): the model names a host in
`confirmingHosts` only where its sheet showed the look-alike warning and the person chose the new
item (review finding Z78; before, the session's conformance answered for every host, a public
bypass of Z61). The planner's and the publisher's entry points that take bare `[Item]`, and the
session's `credentialItems()`, which would treat every vault as the person's own, are internal,
for tests. A vault the
snapshot does not describe is taken to be shared. Item IDs
should be unique in what `credentialSnapshot()` returns, and the model does not rely on it: an ID two
items share (a member of a shared vault choosing a record ID, an item mid-move between vaults)
names neither, so both keep ranking and neither is listed, released, written or published.

`CredentialProviderModel` is the actor behind the extension. One method per request:

| Request (AuthenticationServices entry point) | Method | Answer |
| --- | --- | --- |
| Credential list (`prepareCredentialList`) | `credentialList(for:passkey:)` | passwords of the most specific matches and passkeys of the relying party (never the accounts they shadow), a suggestion only for a sole match; or `LookAlikeWarning` |
| Password, chosen in the list | `password(for:identifiers:)` | `PasswordCredential` |
| Password, QuickType (`provideCredentialWithoutUserInteraction`) | `passwordWithoutInteraction(for:)` | the credential for an identity the planner would publish now; otherwise `requiresInteraction` or a refusal |
| One-time codes (iOS 18) | `oneTimeCodeList`, `oneTimeCode`, `oneTimeCodeWithoutInteraction` | `OneTimeCode` with the seconds remaining |
| Text to insert, host named | `textInsertionList(for:)`, `textToInsert(for:identifiers:)` | the field's text, one recovery code, or a code field's current code |
| Text to insert, no host (iOS 18's `prepareInterfaceForUserChoosingTextToInsert()`) | `textInsertionListWithoutHost()`, `textToInsertWithoutHost(for:)` | a hand-picked field that is not a secret |
| Passkey assertion | `passkeyAssertion`, `passkeyAssertionWithoutInteraction` | `PasskeyAssertionResult` with `prf` and `largeBlob` output |
| Passkey registration | `passkeyRegistrationOptions`, `registerPasskey` | attestation object, and where the credential was stored |
| Conditional registration (iOS 18) | `registerPasskeyWithoutInteraction` | as above, or `noItemToUpgrade` |
| Save password | `savePasswordPlan`, `savePassword`, `savePasswordWithoutInteraction` | create (alone, or beside the accounts already there), offer an update, or already saved |
| Generate password | `generatePassword(for:)` | a password obeying the site's `passwordrules`, with its entropy; refused for a page loaded over `http` when the request names one |
| Credential-update reports | `handle(_:)` | which fields were flagged or renamed |
| Identity publishing | `publishAllIdentities()`, and after every write | through `CredentialIdentityPublisher` |

Which system version first makes each request is the adapter's concern; the model answers any of
them whenever it is asked.

What holds across all of them:

- **One gate, by construction.** A secret is read out of an item only through an `Authorization`,
  whose initialiser is private to `ReleaseGate.swift` and is called in one place, after
  `AutoFillGate.authorize` (or `authorizeOneTimeCode`) accepted that item for a host the system
  named. A choice the person made in a list is authorised again; what a list showed is not
  evidence (SEC6, F11.1).
- **No override.** There is no parameter, mode or second call that releases after a refusal
  (F11.4, F11.7). A look-alike host gets a `LookAlikeWarning` *instead of* a list (F11.3).
- **The names of a request: the page speaks for its site.** A request can name several sites, and a
  broader name given beside the page never brings back what the gate refuses for the page (the retail
  login on the AWS console, a login kept off this host). `RequestedSites` is the one reading of the
  identifiers and `VaultSnapshot.offer(on:)` the one answer to what they are offered, for lists, releases
  and warnings alike. Apple puts the more specific identifiers first
  ([`prepareCredentialList(for:)`](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/preparecredentiallist(for:)),
  "Items in the array with lower indices represent more specific identifiers").
  1. An `http` URL anywhere refuses the request, passkeys included (F6.9). So do more than 64 names,
     counted after rules 2 and 3: one cut short could lose the name that keeps an item out. Each name is judged
     against every item. In a release build on a four-core Linux VM in use for other work, a list took:

     | items | 1 name | 16 | 64 |
     | --- | --- | --- | --- |
     | 500 | 6 ms | 25 ms | 80 ms |
     | 1,500 | 25 ms | 95 ms | 0.27 s |
     | 5,000 | 90 ms | 0.25 s | 0.9 s |

     A choice that ends up refused takes up to twice that. So 64 names over 5,000 items miss N2's 300 ms by three
     times and more. How many domains real apps name has not been measured; the bound is high because a slow list in a
     rare case is better than refusing a firm's app altogether. The saved sites are prepared for the look-alike check
     once for a request (`SavedSites`).
  2. A URL is the page. The first one is the only name that counts, wherever it stands: a domain beside it,
     its parent or not, adds nothing.
  3. Among domains alone (an app's), a parent after its subdomain is dropped. One before it stays: an app may
     be associated with `example.com` and `www.example.com`, and a login for exactly `example.com` is right
     there.
  4. A name that cannot be read refuses the request if a readable one follows it, which could be its parent.
     At the end of the list it is ignored.
  5. Of the domains left, the app is on all at once. An item is offered if one of them offers it and none that
     its scopes cover refuses it, being shadowed there or excluded. The cost: in an app that names
     `example.com` and `www.example.com`, the login for `example.com` is left out if another is saved for
     `www.example.com`, as it is on that page in a browser; it is reachable in the app. A login for exactly
     `example.com` is not offered where `www.example.com` alone counts, on its page or in an app that names it
     before `example.com`. That is what the person chose, or what a login saved from a page gets; nothing is
     said about a look-alike there, since a page below a saved site is none. For the same reason a member's item
     for `www.example.com` in a shared vault is offered there, alone, beside such a login: `05-anti-phishing.md`
     (L5) says what the member gains.
  6. A domain that resembles a saved site refuses the request with its warning, whatever else is named and in
     any order. One exception: a name that only carries a saved site's name out of position, such as
     `amazon-corp.com` in the app of `amazon.com`, where every site it resembles is answered for by another name
     that the gate recognises. A name answers for its own site, above and below it as far as the next public suffix
     (a tenant is not its operator), and for the other sites of the person's own logins it offers (one login for
     `amazon.com` and `amazon.co.uk`). An item of a shared vault answers for no other site: a member could scope it
     to any two. A confusable of a saved name is never answered for, wherever it stands (`www.amaz0n.com`,
     `amaz0n-corp.com`), nor is a mixed script, punycode or a near miss, though a near miss out of position
     (`amazom-corp.com`) gives no signal. The price is in `05-anti-phishing.md` (L5).
- **Only `https` pages (F6.9).** A page loaded over plain `http` gets nothing: a list is
  `refused(.gate(.insecurePage))`, whatever else the request names; a password, code or text is
  refused even when chosen, no login is saved from it, and no password is generated for it. The gate
  decides it (§9 above), through `AutoFillGate.page`. Domain identifiers carry no scheme, and a passkey's
  relying party is judged on its own unless the list names an `http` page; a QuickType fill on an `http`
  page cannot be refused, since the tap does not name the page.
- **A vault is a trust domain (Z60).** The model reads, with the items, which vaults other accounts
  write, and treats an item of such a vault as what a member said. It never shadows an item of
  another vault (§9), so the person's own login stays listed and released beside it and the two are a
  choice (`suggested` is `nil`); the person's own entries and candidates come first. Its scope does not
  vouch for a look-alike: a host only shared vaults are scoped to that resembles a site in another
  vault gets the `LookAlikeWarning` in place of a list, releases nothing, publishes nothing and is
  never saved to silently. Nothing writes to it without UI: a conditional registration upgrades only
  a login in a vault this account alone reads, and a silent save creates only in a default vault of
  that kind. It is never the destination picked for the person
  (`PasskeyRegistrationOptions.suggested`), and a new item never takes its scope
  (`NewItemProposal.besideExisting` is built from the person's own items). Every `PasswordEntry`,
  `PasskeyEntry`, `OneTimeCodeEntry`, `InsertableItem`, `SaveCandidate`,
  `PasskeyRegistrationCandidate` and `NewItemProposal` carries an `EntryVault` (ID, name, `isShared`):
  two rows a member made alike in title, user name and host differ there, and
  `everyMemberSeesWhatIsSaved` is what a sheet states before a password or passkey is written to a
  shared vault's item. The vault's name is a member's to choose, so the adapter shows `isShared`
  wherever it shows the name. In published identities "no other item" means of any vault (§9.1),
  and an item of the other class at the same host withdraws the site's suggestions for both, so a
  member can take a keyboard suggestion away by saving something below it or beside it and can
  never direct one, not even with a user name that only looks like the person's (Z70). Not covered: a relying party's reports and a `largeBlob` write still
  reach a shared vault's item without extension UI; neither carries a secret of the person's into
  the vault.
- **Shadowed accounts are neither listed nor released.** An item that matches the host less
  specifically than another (F6.6) is not in the list (there is no "other accounts" part: listing
  what cannot be used served nothing; owner decision, 2026-11-16), and the gate refuses it even
  when chosen, as it always has; to use one on that host the person adds the host to the item, in
  the app. A new item that would outrank accounts already offered still says how many it would
  hide (`NewItemProposal.hiddenAccounts`).
- **Archived and excluded items rank but are not released; trashed items do neither.** An archived
  AWS item still keeps the retail login off the console. An item marked "exclude from AutoFill
  suggestions" is reachable only by opening the app (F6.8): the extension does not list it, does
  not release it by choice or for an identity the store still holds, and does not write to it.
- **Stored scopes are checked again.** The gate ranks among items with only the scopes
  `ScopePolicy` accepts, so a `com` scope written by another vault member or an import matches
  nothing (F11.2). The stored item is not rewritten.
- **The page, or nothing.** The gate is asked about a host only when the system named it for
  *this* request: the identifiers of a list request, the relying party of a passkey request, the
  identifier of a save. A QuickType tap names no page (§9.1, "Published identities"), so
  `passwordWithoutInteraction` and `oneTimeCodeWithoutInteraction` treat the identity's identifier
  as a lookup key and answer only an identity `CredentialIdentityPlanner` would publish for the
  vault as it is now: host, user name (or code label) and record all as planned. Anything else is
  `requiresInteraction(.ambiguousMatch)` when other items are the reason and `.staleIdentity`
  when the item itself changed, and the person chooses from the list, which is told the page. The
  gate is still asked, about the identity's own host. A passkey chosen in the system's sheet is a
  choice of one credential for a relying party the request names, and needs only the gate.
- **No host, no secret.** With no service identifier a password, a one-time code, a passkey
  assertion and host-checked text are refused. Text insertion is the one request the system makes
  without naming a site, and it is a separate pair of methods, not the gated ones with an empty
  list, so an adapter that lost the identifiers gets a refusal. Without a host the person picks an
  item by hand, as in the app, and can insert only fields that are **not secrets**: user names,
  emails, phone, account and card numbers, dates. A recovery code is a one-time code that needs no
  device and an API key is a bearer credential; a security answer and a PIN each sign someone in
  or recover an account somewhere. Typed into a look-alike they are replayed at once, and with no
  host there is no mismatch to detect, so F11.4's rule for codes holds for all of them. This
  narrows PRD F6.4 as written (S2's recovery codes, S3's answers and S4's PIN insert as text only
  where the system names the host, which iOS 18's request does not; otherwise they are copied
  from the app, where the item's scopes are in view). Which of those kinds, if any, may leave
  without a host is the owner's decision; the predicate is `ManualChoice.isInsertable`.
- **A page cannot plant, widen or hide.** A new login is scoped to the exact host it was made on,
  without subdomains, titled by that host (never by the page), and goes through `ScopePolicy`. An
  update touches the password of an item the gate would fill on that host and never its scopes.
  Without UI a login is saved only for a host nothing is saved for. Where accounts are already
  offered on the host, an item scoped to the exact host (or, for a passkey, to the relying party)
  would outrank them, and the gate would then refuse them there even when chosen: right for a
  different service under the same domain (S1), wrong for a second account on the same one, and
  the request cannot say which. So `NewItemProposal` reports `hiddenAccounts` and offers
  `besideExisting`, the scope of the person's own accounts already there (one the person gave an
  item; a shared vault's item lends none), and the person picks `newItem` or
  `newItemBesideExisting`. The passkey sheet's suggestion never hides an account.
- **A registration never adds a scope.** A passkey joins an existing item only if the gate
  already authorises that item for the relying party, and an item holds at most eight. A login
  saved for `www.shop.example` is not for the relying party `shop.example`; the sheet names it
  under `relatedLogins`, the passkey goes to an item of its own, and joining the two means adding
  `shop.example` to the login in the app (F11.7). A conditional registration only ever adds a
  passkey to the one saved password login for that relying party and user, in a vault only this
  account reads, and only to an item that holds no passkey yet: every field of that request, the
  user handle included, is the page's, so "one per account" would be no bound at all.
- **A remote party never deletes.** A report sets or clears a flag in `Field.meta`
  (`reportedUnusedAt`, `reportedUnknownAt`) or changes a passkey's account name, only on items the
  gate would release to the reporter, and at most once per field per day, because every change is
  a version in a history that is never pruned (F1.4). Nor may it take the item past
  `remoteWriteItemBudget` (half the payload limit), which every write the model makes for a remote
  party has: a report (counted in `ReportResult.overBudget`), a largeBlob write, a conditional
  upgrade (review finding Z71: a report a day, alternating a passkey's name, grew an item holding a
  large blob past its payload limit in about three weeks).
- **A field in conflict is not written** (`Item.groupsInConflict`; F7.6, review finding Z296): not by a report or a
  largeBlob write, and not by the mark of a used recovery code. Any edit of the field settles the conflict for the value
  this device shows, and puts the other where no screen shows it. The report changes nothing, the blob is reported as
  not written, the mark is refused as a stale choice is. A value written alike on two devices is no conflict. The one
  exception, a password the person saves over one in conflict, is open (docs/03, "The full item editor").
- **Locked is a state.** `vaultLocked`, or `requiresInteraction(.vaultLocked)` for a request made
  without UI. Each request reads the items once; each step of an interactive flow reads them
  again; writes are compare-and-swap. A lock that lands mid-request wins: a write fails in the
  vault, and every request that hands a secret back calls `confirmUnlocked()` as its last
  suspension, so plaintext read before the lock is not released after it.
- **The page is not trusted.** Identifiers, relying party IDs, user names, allow and exclude
  lists, `prf` inputs, blobs, password rules and reports are bounded and validated here, whatever
  the system checked first.

Also in the module: `TOTP` (RFC 6238 over an injected instant), `PasswordRules` (a strict parser
for the page's `passwordrules` and its mapping to `RandomPasswordPolicy`; the generated password
is checked against the parsed rules before it is returned), and `CredentialIdentityPublishing`.

**`VaultSession` is the `CredentialVault`** (`VaultSession+AutoFill.swift`; `WatchwordKit` depends on
`WatchwordAutoFill`, never the reverse). `credentialSnapshot()` is every vault's items as `items()`
presents them (read through their rows, canonical, what a vault's deletion left shown trashed), less
the vaults withheld from AutoFill (§8.10, Z45), with each vault described by `VaultInfo`: its name and
`isShared`, which is `isMarkedShared` (§8.10: a ledger loaded, the account's signed marker, a key that
arrived by grant, a sharing state that names the vault, or markers not read yet) and so the same fact
every other sharing rule asks. The vaults are described after the items are read, and a vault is
marked shared before another member's item can be merged into it. An extension process that was not
given the sharing state sees every vault but the Personal one as withheld or shared. And a vault other
than Personal holding an item whose clock names a device outside this account is described as shared
whatever the rows say (`vaultsWrittenOutsideTheAccount`, review finding Z77): on the owner's devices the
marker row and the sharing state are all that say so, and A8 can delete both, while the clock is inside
the ciphertext. The
store keeps one row per item ID whatever its vault and sync refuses a record naming an ID another
vault holds, so an ID occurs once; a move is a copy under a derived ID and the original trashed in
one commit, so the original is never fillable beside its copy. `saveCredentialItem` is a
compare-and-swap inside the session's own `write`: the expectation (absent, or the item read, by version
and clock, §7.6) is checked against the item the write opened, and the commit is conditional on its row, so a save or a
merge landing in between is refused with `versionConflict`; the session stamps the edit
(`ItemMerge.stamped`) and runs every scope through `ScopePolicy`, as `save` does. `isBackedUp()` is
whether the session syncs. `confirmUnlocked()` is the actor's own check that keys are resident.
The extension process builds a session in the role `autoFillExtension` over the App Group store and the
shared Keychain, both behind ports that refuse writes, and unlocks it with `quickUnlock(prompt:)` (the
Local Unlock Key the Keychain releases after biometric authentication, then the AUK, then the keyset)
or the password. It is reached through `CredentialVault` and `AutoFillUnlocking` and nothing else (§10,
"The extension's session").

Still open for milestone 5: every request but a password's (§9.3), publishing identities, saving from the
extension (its session writes nothing), the deferred index record (§5), and on-device
QA (first, what the system hands back for a QuickType tap and on which hosts it offers an identity,
§9.1; then what it passes as `prf` salts, and how it treats UP = 0 on a conditional registration).

### 9.3 The extension's screen and the life of a request

The extension fills passwords and nothing else yet: `ProvidesPasswords` is the one capability it claims, and any other
request is answered `failed`. Written and tested on Linux up to the adapter. The adapter and the views compile, and
their screen tests pass over a stand-in for the system's request (`AutoFillRequestTests`, on both platforms); the
extension has not run in a signed app on a device (`docs/manual-tests/autofill.md`).

> The extension answers one request, for the page the system named, with what `CredentialProviderModel` released, or
> with nothing. Each request opens a vault of its own, locked; the person unlocks it; it is locked again before the
> answer is given, and as soon as nothing is left to choose. Each request is answered at most once: whoever ends it
> takes the reply with them, and whatever finishes later is dropped and locks the vault it may have opened.

`AutoFillRequestModel` (`WatchwordPresentation`, portable) holds all of it, wording included. The adapter
(`Apps/AutoFill`) turns the system's types into its requests and its one reply into `completeRequest` or
`cancelRequest`; the views (`Apps/AutoFillUI`) lay its screens out.

- **Every fill needs an unlock** (owner decision, 2026-12-25): no keys and no "recently unlocked" are kept between
  requests. So a suggestion asked for without an interface is always answered `userInteractionRequired`, before
  anything is opened, and the system then asks with one.
- **The list** is `credentialList(for:)`, and a choice is authorised again by `password(for:identifiers:)`. Search
  narrows what the gate listed and reaches nothing else. Nothing is chosen for the person, a single login included.
- **A suggestion** is `passwordWithoutInteraction(for:)`, after the unlock. It names no page (§9.1), so one the planner
  would not publish now is refused with a sentence, never with a list.
- **No page, no list.** A request that names none is refused with a sentence, the logins unlisted. So is one that
  names itself only in a way this version does not know: Apple's
  [`.app` kind](https://developer.apple.com/documentation/authenticationservices/ascredentialserviceidentifier/identifiertype)
  is left out, never read as a domain. A kind unknown to this version is passed on as a name that cannot be read, so
  that a broader domain after it does not count (§9.2).
- **After a refusal** the vault is locked and the one button closes. The look-alike screen shows the address and the
  saved one as text, with no link and no way on (F11.4, F11.7; `05-anti-phishing.md` §3).
- **A second request** takes the place of the first, which gets no answer: both have the extension's one context, and an
  answer to the first could be taken for the second's.
- **Leaving** (Cancel, the view gone, on iOS the host in the background or the device locking, on macOS sleep or the
  screen locking) ends the request: the vault is locked, then the request is answered. Cancel alone answers first, and
  only while an unlock is under way, because deriving a key can take seconds. The keys being derived are not used: the
  session finds that it was locked meanwhile and drops them, and an unlock that returned all the same is followed by a
  lock of its own. While a list is up the idle timeout (F5.5) is checked every 15 seconds and before a
  choice, and runs from the unlock.
- **What could not be read.** Where some of the vault's items do not open (`CredentialSnapshot.unreadableItems`),
  "Nothing to fill" adds that a login may be missing, and names nothing.
- **What only the app can settle** is worded so: a password changed on another device (the extension refuses the new
  one too, §10), a missing Secret Key, a database from before an update. Quick unlock set up again in the app while the
  extension was about to count an attempt is a retry, not such a case (`AutoFillRefusal.quickUnlockChanged`).
- **What the extension may be made of** is checked: `yaml-audit.py` holds its sources, products, extension point and
  capabilities to a list, and a script test the import lines and names of every file those sources lead to. No session,
  store, network client, log or pasteboard is named there. The requests, replies and entries print neither a page nor an account.

Vaults that are shared are left out by the session (§8.10: it is given no sharing state, so it withholds them). No
production build has such a vault yet, so no screen mentions it; when sharing ships, "Nothing to fill" must say where a
shared login went.

In Debug builds the app shows the same view and model over a second session in the extension's role, behind buttons that
stand in for the system (`UITestAutoFill`), which is what the UI tests drive.

## 10. Unlock state machine

```
Locked ──password ok──▶ Deriving(AUK) ──▶ Unlocked(keys in SecureMemory)
  ▲   ──quick unlock ok (LUK from Keychain, policy ok)──▶ Unlocked
  │                                                        │ idle/background/sleep timer,
  └──────────────── zeroise ◀───────────────────────────────┘ lock command, policy expiry
```

Quick-unlock policy (`UnlockPolicy`) is a pure function of (now, lastPasswordUnlock,
failedAttempts, appVersion, enrolmentChanged, settings) → `.allowed | .requirePassword(reason)`,
which makes F5.4 unit-testable. The extension uses the same policy but for the comparison of the
biometric domain state, which it cannot make ("The extension's session", below).

**A device without its Secret Key** (`UnlockModel`, `WatchwordPresentation`). The key's Keychain class exists only
on a device with a passcode: its items are missing after a backup is restored to a new device, and turning the
passcode off deletes them
([Apple](https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly)). The
vault is then on the device and the password alone cannot open it.

> Such a device can always be opened from the unlock screen with the account password and the Emergency Kit's key.
> What is typed there is dropped once the vault is open, at every lock, when the screen goes, when the device's
> screen locks or the system sleeps, and once the idle timeout has passed since the last keystroke or try. The screen
> says no more about a refusal than the session did.

The session learns that the key is missing at the first password tried, before any derivation, so the screen asks for
the key then and keeps the password. It takes the key as printed or as the kit's setup code. The field is a secure one
and stays one: Show puts what was typed below it, as text that cannot be selected, under the rules of every revealed
secret (`ScreenPrivacy`, F5.7): hidden again when the app is no longer in front, when the screen is captured, and
whenever the text is dropped. On iOS a keyboard the person installed may type into any text field but a secure one, where
the system puts its own in its place
([Apple](https://developer.apple.com/library/archive/documentation/General/Conceptual/ExtensibilityPG/CustomKeyboard.html)).
So no view of the apps binds a password, a passphrase or the Secret Key to a plain text field
(`Tests/ScriptTests/test_secret_fields.py`).

Leaving the app drops nothing by itself, since that is how a person fetches the setup code; leaving it while an unlock
runs ends that unlock ("Lock wins", below), and then the texts are gone. Whether iOS tells an app
in the background that the screen locked before it suspends it is unverified; if not, the idle timeout is checked when
the app returns. The screen says to copy
something else after pasting one: Watchword does not clear a clipboard it did not fill. One model serves every window,
as one session does: the vault is locked or open for all of them, and one place holds the text for everything that
drops it.

| What happens | What the screen does |
| --- | --- |
| Not a complete key (`SecretKeyError`) | Says so; both texts stay |
| A setup code of another account (`secretKeyForAnotherAccount`) | Says so; both texts stay. A bare key names no account, so another account's is the next row |
| The two do not open the keyset (`authenticationFailed`) | Says that the password and the key do not open it together, never which was wrong. The password is dropped, the key stays |
| They do, and the Keychain cannot store the key | Stays locked, and says that the device needs a passcode |
| A lock during the unlock | The lock wins, and both texts are gone. With a key typed, the key is no longer asked for until the next try finds it missing: it may have been saved |
| The password was changed on another device (`passwordChangedOnAnotherDevice`) | Says so and offers this device's own password (§7.8). The key stays typed, and is used with it: the two open this device's own header or nothing |
| The field left empty | An unlock with this device's own key, so a key that was saved after all (the save comes before the last check for a lock) is never asked for again |

After that unlock the password alone is enough. The device registers under a new ID and pins the registry again
(§7.7); biometric unlock is off until it is turned on in Settings, as the screen says; breach checks start with an
empty ledger, since the old one was sealed with a secret that did not come along (§13.8). Until it, the AutoFill
extension refuses and says to open Watchword. A key found missing while the vault is open (the Emergency Kit asked for
after the passcode was turned off) is worded as: lock, then unlock with the key.

As built in milestone 2 (`WatchwordKit.VaultSession`):

- **No boolean anywhere.** `BiometricGate` reports only enrolment; it cannot authorise. The
  biometric check *is* the Keychain read of the LUK, and unlocking needs that LUK to open the wrapped
  AUK, and the AUK to open the keyset. A gate that says yes without the Keychain releasing the key
  unlocks nothing (adversarial suite "unlock and quick unlock").
- **Refusal destroys.** When the policy refuses, the LUK is deleted rather than merely ignored, so a
  later bug cannot revive an expired enrolment; a biometric re-enrolment also forgets the state.
  After `maximumFailedAttempts` prompts that did not end in the key — cancels included, because the
  system prompt retries internally and a run of failures usually ends in Cancel — the LUK is deleted
  and no further prompt is shown. The attempt is counted *before* the prompt is shown, written to the
  Keychain, and taken back only once the released key has opened the wrapped AUK and the keyset: a
  count made after the Keychain read returned was never made if the app was killed while the prompt
  was up (Z7). The price is that a crash, a kill or an unrelated Keychain error during the prompt
  counts as a failed attempt, and three send the person back to the password. Bytes from the Keychain
  that fail to open the wrapped AUK, or an AUK that fails to open the keyset, destroy the enrolment;
  a bad vault-key row does not. This is the app's rule; the extension only refuses (below).
- **What a changed enrolment stops** (F5.3). Two things refuse a face or finger added since the LUK was stored: the
  Keychain, whose `biometryCurrentSet` invalidates the item, and the app, which compares the domain state before it
  asks and then destroys the LUK. Apple does not say whether an invalidated item is gone or only refused
  (`errSecAuthFailed`, as [a developer reports](https://developer.apple.com/forums/thread/690546)), nor whether the
  enrolment put back as it was revives it (the tests assume not; a key that came back would go to the faces and
  fingers it was stored under). Gone or refused, the session ends at the password, and the tests run over both: an
  item that is gone is a changed enrolment, and quick unlock is off; one that is refused is a failed attempt, the
  third destroys the LUK, and the password, which opens the vault at any time, sets quick unlock up again under a new
  one. So of an enrolment changed and put back the screen may say "Not recognised" up to three times.
- **One enrolment from the comparison to the stored key** (F5.3). Quick unlock is set up again without the person's say
  only for the enrolment it was set up under; the key that is stored is bound to that same enrolment; and an enrolment
  that cannot be named is never taken for the same. The Keychain binds the LUK to whoever is enrolled when it is stored,
  which is after the app compared. So setting up (`enrolQuickUnlock`: turned on in Settings, or again after a password
  unlock, a password change or one followed) records the domain state that was compared, never one read later, and asks
  the gate again once the key is stored and *before* the state is. On any other answer, or none, it deletes both, and
  quick unlock is off; turning it on says so (`enrolmentChanged`, or `biometryUnavailable`). The order is for the
  extension, which compares nothing: only a key and a state that names it open anything, so whatever a kill leaves
  before the last write (the new key beside the old state, or alone) opens for nobody. A finger added after the second
  answer invalidates the key like any later one. One added and removed again between two answers is not seen where the
  system's hash returns to what it was: the fingers are then those quick unlock was set up under, and the key,
  invalidated on the way, is refused as in the bullet above.
- **Taken away while it is set up again, it stays off.** A setting up that starts from a recorded state only *replaces*
  it: with quick unlock turned off, or the account erased, meanwhile there is none, and the key just stored is deleted.
  So that no order of the deletes and the stores leaves anything, a key is deleted after the state too (turning off
  deletes key, state, key; an erasure the state, then the key): either the state was replaced before it went, and the
  key was stored before that last delete, or it is found gone and the setting up deletes its key. A new key that alone
  goes before its state is stored (the device took it, or a quick unlock refused meanwhile destroyed it) is not
  noticed, since looking would prompt: nothing opens, and the next use turns quick unlock off. Turning it on
  while a setting up again is at its second question or its state's write can end like that too, with the key of one
  and the state of the other.
- **Turned on, it is for the account that was there.** Turning quick unlock on adds a state, so what takes it away in
  the moments that needs is not seen by a missing one. An account erased then (F10.3) leaves nothing of it, and
  turning on fails (`noAccount`): the session counts its erasures, each before its first Keychain delete, and where
  one was counted once the state is stored, turning on deletes key and state itself; where none was, every delete is
  still to come. It asks the count and not the account, for the same account may have been enrolled here again by
  then, where nobody turned quick unlock on. (Quick unlock turned on for that one too, before the first call has ended,
  can lose its items to this, and is then off.) Turned *off* in those moments, quick unlock can end on, or with a state
  and no key, which Settings shows as on and the next use turns off. Left like that: the account is there, and it is
  two requests of the person's at once.
- **Open: an erasure stopped before its Keychain deletes** (F10.3). If the app is killed once the account's rows are
  gone and before its Keychain items are, whether or not quick unlock was being turned on, or the Keychain refuses a
  delete (which `accountCleanupIncomplete` reports), key and state can stay, and open that account for the same
  enrolment if it is enrolled here again. Nothing runs that erasure again. To be closed before a screen offers to
  delete an account: enrolling deletes the account's quick-unlock state and key before it makes the account.
- **What names an enrolment** (`BiometricEnrolment.named(by:)`, pure; the adapter only reads `LAContext`). On iOS 18 it
  is the hash of the biometrics, on macOS 15 that and the hash of the paired companions, each taken by itself. Apple
  documents a missing one as none of that kind
  ([biometrics](https://developer.apple.com/documentation/localauthentication/ladomainstatebiometry/statehash),
  [companions](https://developer.apple.com/documentation/localauthentication/ladomainstatecompanion/statehash)), so a
  Mac with only a companion is named by the companion's alone, and a first finger there is a change. Before those
  systems it is the one
  [`evaluatedPolicyDomainState`](https://developer.apple.com/documentation/localauthentication/lacontext/evaluatedpolicydomainstate),
  which Apple promises for a biometric policy and does not mention for biometrics-or-Watch, the one macOS 14 is asked.
  With nothing named, or a part that is there and empty, the gate answers `unavailable`: two such would compare as
  equal. On a Mac where that is so quick unlock cannot be turned on, and where an older build had turned it on the next
  use refuses and the next password turns it off. The bytes of an enrolment that has a name are joined as they always
  were, so nobody else has to turn it on again.
- **The limit of that on the Mac.** There the access control is `biometryCurrentSet` *or* a paired companion device
  (`companion`: an Apple Watch; Apple's
  [`LACompanionType`](https://developer.apple.com/documentation/localauthentication/lacompaniontype) also names a Mac
  and a Vision Pro), and nothing ties the companion to the enrolment. The app refuses where the domain state it
  compares first has changed. The extension compares nothing, so after a finger is added a companion's approval may
  still release the LUK to it, until the app next compares (a quick unlock or a password unlock there) and destroys
  it. What that leaves open is an approval by a companion, not by the new finger. Three things are not known: whether
  a companion paired *after* the LUK was stored can release it too; whether macOS 14 gives a domain state for the
  biometrics-or-Watch policy at all (if not, quick unlock is not available there); and what happens in practice, since
  nobody has tried it (`docs/manual-tests/quick-unlock.md`, "On a Mac, a Watch after a new finger").
- **The state written back is the enrolment's that is there.** A prompt can be up for minutes while the
  other process enrols again. The state is read with nothing awaited between it and the count written
  before the prompt, and read again after the keyset opened: the count is reset only in a state of the
  same enrolment (`unlockKeyID`), and nothing is written where there is another. Both writes go through
  `KeychainStore.replace`, which changes an item that is there and never adds one: with the state gone (quick
  unlock turned off, or the account erased, in between) the count before the prompt is refused (`notEnabled`)
  and no prompt shown, and the reset writes nothing. Only turning quick unlock on adds a state.
- **The limit is not exact between processes.** Between such a read and its write there is no compare-and-swap.
  A process held there overwrites every count made meanwhile, one that had reached the limit included, so more
  prompts than `maximumFailedAttempts` can be shown; and an enrolment that lands there leaves a key and a state
  that do not match, for which the app turns quick unlock off. What bounds the attempts then is the system: the
  Keychain's access control releases the key only for the enrolled biometrics (or a paired Watch on the Mac), and
  Apple documents that biometry
  is [locked after too many failed attempts](https://developer.apple.com/documentation/localauthentication/laerror-swift.struct/code/biometrylockout)
  until the passcode is entered. That the Keychain's own prompt meets the same lockout has not been checked here.
- **A password change learned during the prompt refuses it.** `passwordChangePending` is asked again as the last
  thing awaited before the keys are installed, of the registry's rows read again (the app's sync commits them before it
  names them in the anchor), and answered as before the prompt (`credentialsChanged`; the app deletes the key and
  keeps the state, so the new password enrols again).
- **The row is not believed about the Personal vault.** Both ways of unlocking check, before a key
  is installed, that the Personal vault the account row names is the one the header seals under the
  AUK (§6, Z5), and that no password change is pending that this device has not been given (§7.7).
- **Enrolment needs the password.** `enableQuickUnlock(password:)` re-verifies the password against
  the stored header, because enrolment starts the 14-day interval: a quick-unlocked session must not
  be able to restart it.
- **Clock.** Elapsed time is wall-clock; a clock that reads earlier than the last password unlock
  is treated as expired, not as zero. Winding the clock back *within* the window is not detected
  (no trusted time source); it still needs the enrolled biometric, so the interval is about
  re-practising the password, not about stopping a thief.
- **Lock wins.** `VaultSession` is an actor and actors are re-entrant across `await`. A lock epoch
  is checked after every suspension, so a `lock()` that lands during an unlock discards the derived
  keys (`lockedDuringUnlock`) and one that lands during a save fails it (`locked`) instead of sealing
  with a zeroised key. What an unlock does after installing its keys (re-enrolling quick unlock,
  copying the signing key to the Keychain, reconciling the account's objects) checks again before
  each read of them, since reading a zeroised key traps (W22, Z4).
- **What would lock an open vault locks one that is being opened** (Z280; `VaultSession.beginOpening`, `handle`).
  From the first line of a call that will install keys (either unlock, creating the account, enrolling) to its last,
  the auto-lock policy is asked as if the vault were open, and an event that would lock it calls `lock()`: the call
  ends in `lockedDuringUnlock`, also where the lock came after the keys were installed, or in the cancellation of a
  prompt that was up, and the screen says that Watchword locked and keeps nothing typed. A lock that came before the
  prompt shows none and counts no attempt, except in the few milliseconds in which the attempt is being written: that one
  stays counted, because a count taken back could take another attempt's with it (Z7). An unlock that another one beat,
  with no lock between, is told `alreadyUnlocked`, and shows nothing: the vault is the other's to show (§15).

  | While a vault is being opened | |
  | --- | --- |
  | The screen locks or the device sleeps | Locks, unless the setting for sleep is off |
  | The app goes to the background with no grace period (the default) | Locks |
  | It goes there with one | Remembered through the unlock: the return after the grace period locks, before or after the vault opened |
  | The app is inactive, and active again | Nothing. The system's biometric prompt does this, and must not end the unlock it belongs to |
  | Time passes | Nothing: the person is at it, and a prompt can be up for minutes. The idle time of a vault opened by quick unlock counts from after the prompt |

  An unlock's derivation runs off the actor (`AwayWork.unlockDerivation`), so the lock takes effect during it. Creating
  the account and enrolling still derive on it: no key is resident then, and the lock takes effect after it. A prompt
  that is up when the vault locks stays up: what it releases opens nothing. An account that was being created exists
  and is locked; the unlock screen says so, and the first unlock shows its Emergency Kit. A change of the account
  password derives both its keys off the actor too, with the vault open (§7.8). That iOS and macOS make an app inactive
  for this prompt, and never send it to the background, is what developers report and not what Apple's documentation
  was found to say: `docs/manual-tests/quick-unlock.md` checks it.
- **Auto-lock** (`AutoLockPolicy`, F5.5) is likewise pure: idle timeout (the default for a
  device class the composition passes, `AutoLockSettings.default(for:)`), background grace (default zero: backgrounding
  locks at once), screen lock/sleep, and a clock that moved backwards locks.
- **The app asks at least every 15 seconds** (`AutoLockDriver`, `WatchwordPresentation`), whatever is on screen and
  with every window closed, since nothing in the session runs by itself. The same driver takes every platform event
  (sleep, a locking screen, the app leaving and returning, a window appearing) to the session and, before it waits for
  that answer, to what is typed on the unlock screen; takes the person's actions to the idle timer; and reports the
  reason of a lock it made, once. It asks at a fixed interval and not at the moment the vault would be idle: a check
  missed while the device slept is made up for by the next.
- **A lock clears a secret the app copied, and the call that locked reports it** (`LockReason`). Every reason but one
  clears the clipboard (`clearsClipboard`): leaving the app does not, since on iOS that is how a person gets to where
  they paste, and the copy expires by itself (F5.6). A save, a sync or a read that ends in `locked` knows that the vault
  is locked and not why, so it says `found`, which clears nothing: the call that locked has said, or is about to.

**The extension's session** (`SessionRole.autoFillExtension` in `VaultConfiguration.role`; built and tested on
Linux; the extension builds it through `VaultSession.autoFillVault` and `AutoFillServices`, which CI builds and a signed
app has not run). The app and the extension share the database and the Keychain, a page can start the extension at will,
and two processes that both keep that state would undo each other's steps. So:

> The extension changes nothing it shares with the app but the count of failed biometric attempts, deletes
> nothing, and opens nothing the app would refuse.

| | The app | The extension |
| --- | --- | --- |
| A refused quick unlock, the third failure, a key that is gone or wrong | Destroys the enrolment | Refuses with the same error and leaves it; the app meets the same facts and destroys it |
| The biometric domain state | Compared with the one at enrolment | Not compared: it [differs between processes](https://developer.apple.com/documentation/localauthentication/lacontext/evaluatedpolicydomainstate). `biometryCurrentSet` refuses a face or finger of a changed enrolment in the Keychain; on the Mac a paired Watch may still release the key ("What a changed enrolment stops", above) |
| The anchor's intent (`trustedAnchor`) | Settled and written | Settled in memory. A step of the app's that is under way stays the app's |
| After an unlock | Renews quick unlock, the signing key's copy and the registry; purges the trash; starts hygiene | None of it. It reads which vaults are shared |
| No readable anchor | Goes on, and restores it from what the open keys can check | `deviceRegistryUnavailable`, unless the store has no account header row either (Z16) |
| A header of the generation followed that names another credential entry (a fork's, §7.8) | Refused by the reconciliation after the unlock, which locks again | Refused before a key is installed (`accountHeaderRolledBack`) |
| A password change pending | The new password follows it | Every password is answered `passwordChangedOnAnotherDevice`; followed in the app |
| Storing a Secret Key, passing over a change, turning quick unlock on or off | Yes | `notAvailableInAutoFill`, from those four calls and no other |
| Saving, changing the password, erasing the account and every other write | Yes | Not in `AutoFillUnlocking`; the ports below refuse the write (`readOnly`, `AutoFillRefusal`) |

Under the role are ports that refuse, so that a check missed above them is an error and not a write:
`ReadOnlyRecordStore` (no `commit`, no `eraseAll`), `AutoFillKeychain` (no `store`, no deletion; one
replacement, of the quick-unlock state as it stands with another count; no read of the device's signing key or
local secret) and
`RefusingDeviceKeyStore`. The session does not put itself behind them: whoever builds it does (`VaultSession.autoFillVault`), and the tests
of the role run over ports that refuse nothing. `SQLiteRecordStore(readingExisting:)` is the store
underneath: it creates and migrates nothing, takes no write lock (so it opens while the app writes), sets
`query_only`, and accepts only this build's schema, so after an update that changes it the extension refuses
until the app has been opened. SQLite still keeps its own files: opened while the app has the database closed,
it makes the write-ahead log and its index (`-wal`, `-shm`) beside it, or uses the ones left there (whether they
go when the last connection closes depends on the SQLite), and closing the last connection may copy the log into
the file, which changes no content.

A session answers one request and is then dropped: the account record it read at the start is as fresh as
the request, and no keys stay between requests (§9.3).

## 11. Secure memory

`SecureMemory` is the only module allowed to use unsafe pointers. It provides `SecureBytes`, the
`SymmetricKey` bridging for CryptoKit, `ConstantTime` comparison, and the CommonCrypto PBKDF2 call
(which needs raw pointers, and reads the password from and writes the key into protected storage).
From milestone 2 it also holds the four system bindings whose signatures are pointer-typed
(ADR 0001, milestone 2 amendment): the SQLite wrapper (over the SDK's `SQLite3`, or on Linux `CSQLite`, a module map
over the pinned library's own header; ADR 0012), `SecItemCopyMatching` (which copies
Keychain data into `SecureBytes`), `LAContext.canEvaluatePolicy` and the PDF
`CGContext` initializer. Each is one small file with a safe API.

Keychain secrets (the Secret Key, the Local Unlock Key, the device seed) are not in `SecureBytes` all the way: a read
leaves the `CFData` the Security framework allocated, released unwiped when `KeychainBridge.copyData` returns, and a
write hands `SecItemUpdate`, `SecItemAdd` or both one `NSMutableData`, made straight from `SecureBytes`
(`withMutableDataCopy`, the one helper in `SecureMemory` for it) and zeroed through the object once they are done
(`SystemKeychainStore`), so the zeros reach that buffer even if the framework kept a reference to it (review finding
Z126; a `Data` wiped with `resetBytes` copies a shared buffer first and zeroes the copy), beside whatever the
framework copies internally. The quick-unlock state is decoded from one `Data` copy that nothing else references (the
decoder returns before the wipe), zeroed after decoding. Wiping the framework's `CFData` would need a write through a
pointer to storage this code does not own; that copy is accepted and tracked (review §Z, Z98), and a post-lock memory
image of the process may still hold one of these keys until the allocator reuses the block.
`SecureBytes`:

- heap storage that is page-aligned and a whole number of pages, so `mlock` (best effort; the result
  is reported, not assumed) never shares a page between two buffers — `mlock` does not nest, so a
  shared page would be unlocked when either buffer was released;
- `zeroise()` with `memset_s`/`explicit_bzero`, which the optimiser may not elide, on lock and in
  `deinit`; reading a zeroised buffer **traps**, because an all-zero key read back by a racing
  encryption would seal records under a key everyone knows;
- excluded from core dumps on Linux (`MADV_DONTDUMP`);
- a zeroise during a read on the same thread (the lock is recursive) traps rather than wiping the
  bytes under the reader;
- redacted `description`, `debugDescription` and reflection mirror, and no `Codable`, `Hashable` or
  `Equatable`. It is a `Collection`, because CryptoKit's sealing APIs take `DataProtocol`, so
  `Array(bytes)` and the non-constant-time `elementsEqual` compile; production code uses the named
  `unprotectedCopy()` for the rare non-secret copy-out and `constantTimeEquals` to compare.

Every unsafe construct in the module is marked with an `unsafe` expression, and CI's strict build
(`build:strict`, on macOS and Linux) builds all modules with warnings as errors, so any construct the
compiler classifies as unsafe must be marked. The compiler does not classify everything: an
`@_silgen_name` declaration with integer parameters binds `memset` with no pointer type in sight.
So a separate CI tripwire (`assert-unsafe-confined.sh`) fails on `unsafe` in any form, `@unchecked`
and underscored attributes outside `SecureMemory`, on hand-bound foreign symbols anywhere, and on
symlinks or non-Swift files under `Sources/`, but for the module map and header of `Sources/CSQLite`
(`adr/0012-platform-ports-and-linux-ci.md`, D3); and `assert-no-dependencies.sh` rejects custom target
paths, non-Swift target types and compiler-relaxing settings in the manifest. These are tripwires,
not proofs; review of `Sources/SecureMemory` is the backstop (`adr/0001-memory-safe-language.md`).

## 12. Password generation (`WatchwordGenerator`)

Uniform sampling with `SystemRandomNumberGenerator` (backed by the OS CSPRNG) via
`Int.random(in:using:)`, which is unbiased. "Require each selected class" is implemented by
rejection sampling (regenerate until satisfied) so the output distribution stays uniform over the
accepted set. Entropy is reported as `length × log2(alphabetSize)` for random mode (conservatively
reduced by the rejection constraint), `words × log2(7776)` for passphrases with the EFF large list,
and `digits × log2(10)` for PINs. Site password rules from `ASGeneratePasswordsRequest` are mapped
to generator options.

The generator returns a Swift `String`, which cannot be zeroised; see PRD SEC4 for why that is
accepted and what bounds the exposure. A `SecureBytes`-returning variant is worth adding if a
future flow needs a generated password to outlive a single UI interaction.

## 13. Hygiene (`WatchwordHygiene`)

The portable core is built (milestone 6), and so is its wiring into `VaultSession` (§13.8), with results synced
through the vault (§13.9), its two adapters, the driver that runs checks in the apps and the report's screen
(§13.8); checks from a background task are not. The module depends on `WatchwordModel`,
`SecureMemory` and `Crypto` (SHA-1 for the range API, HMAC-SHA-256 for reuse and for result bindings) and on nothing else: it does
not know the session, the store or any Apple framework, takes the time as a parameter and randomness as a
generator, and reaches the network only through the `HTTPClient` port, whose one production implementation,
`TransportHTTPClient`, is here too, over a transport that is not (§13.8). Everything below runs under `swift test` on
Linux.

### 13.1 Who hygiene defends against

Hygiene is the one feature that talks to a third party, so it adds two positions to §2:

- **The service and the network path** (the Have I Been Pwned operator, its CDN, a TLS-intercepting proxy
  the device trusts). Sees every request and chooses every response. From any one request it learns five
  hexadecimal characters (twenty bits) of one password's SHA-1 and the time, and nothing else: no request
  carries more, and no other request is made. It cannot move a request to another host, exhaust the device
  with a response, or switch the scanner off. It can always lie by omission (leave a breached suffix out of
  a range), which nothing on the device can detect.

  What it learns *across* requests is more, and an earlier version of this section stopped at "nothing
  else" (review finding Z108). One device asks about all its passwords from one address on a weekly
  cadence, so the service can group the requests and then holds:
  - **A linkable set.** The weekly pass asks again for every prefix it checks (the cache is bypassed for
    a pass's own checks, so that a pass is a fresh look), in an order that repeats (failures, reason, last
    check, item ID). The set of prefixes, twenty bits for each distinct password, is a fingerprint of the
    vault that survives a change of address or a VPN: the same set next week is the same vault.
  - **Its size.** Requests per pass is the number of distinct prefixes, close to the number of distinct
    passwords (two that share a prefix cost one request).
  - **Its changes.** A changed password is one prefix leaving the set and another arriving, with the day; a
    new item is a new prefix.
  - **Grouping by item.** An item with several password fields sends its requests back to back, before the
    spacing and jitter that separate items, so the service sees which prefixes belong to one item.
  - **A match against known people.** Whoever holds breach data with identities can compare the set with
    the prefixes of a named person's leaked passwords. A prefix is twenty bits, so a set of a few hundred
    coincides with one given leaked password by chance about once in a few thousand vaults: one match with
    a named person's leaked password is suggestive, two or three are close to naming them, and each says
    that leaked password is probably still in use. These are estimates from the prefix length, not
    measurements.

  This is the upper bound, not the rule for every device: in a household another device's synced check
  stands in for this device's own for up to 28 days (`maximumSyncDeferral`, §13.9), so a device may send
  only part of its set in a given week, and the household's devices then show as several partial sets.
  It is inherent in using the range API for a whole vault from one address, and padding (`Add-Padding`)
  hides response sizes, not requests. Shuffling the weekly order with the injected generator and spreading
  one item's fields over separate steps would remove the order and the per-item grouping; neither removes
  the set, its size or its changes. Not built; for the owner to weigh against F9.2's weekly pass. What is
  promised is therefore what F9.1 says and no more: no password, no full hash, no item title and no
  account identifier leaves the device. It is not that the service learns nothing about the vault.
- **Whoever reads the device at rest** (A2, A3, A8). Finds nothing derived from a password in the clear:
  no hash, no prefix, no reuse token, no breach result (ADR 0005). What the files themselves show is their
  number (one range record per vault and distinct prefix checked, an index and a ledger) and their modification
  times (when a password was last checked); their lengths say nothing, since every range record is padded to a
  32 KiB bucket before it is sealed (review §Z, Z89).
- **A malicious household member** (A4) chooses the items a victim's device analyses, so the cost of one
  item, and the request rate whatever the items, are bounded. A4 also reads the victim device's synced scan
  times (§13.9), and a check answered from the prefix cache costs no request and so no pacing token: with one
  cache for every vault, the gaps between those times said which of A4's probe items hit a range the device had
  cached for some password in a vault A4 is not in, a confirmation oracle over that vault's passwords. The cache
  is partitioned by vault (`PwnedRangeCache` files every range under the vault whose check fetched it), so a probe
  in a shared vault is answered only by ranges fetched for that vault (review §Z, Z88). The same prefix in two
  vaults costs two requests.

### 13.2 Pwned Passwords (F9.1)

`PasswordDigest` is SHA-1 of the password's UTF-8 bytes as typed, split into `PwnedRangePrefix` (twenty
bits, held as a number, so the type cannot carry more of the hash; it prints as redacted, and `hex` is the
accessor the request path is built from) and the other 35 hexadecimal characters, packed into 18 bytes of
`SecureBytes`. It is not `Codable`, `Hashable` or printable. Item fields are Swift
`String`s (PRD SEC4), so `init(utf8Of:)` takes one; the copy fed to the hash is in `SecureBytes` and wiped,
and `init(password:)` takes `SecureBytes` for callers that have it.

SHA-1 is the API's, not a choice: the range API is defined over SHA-1 and only the five-character prefix leaves
the device, so the hash's weakness protects nothing here. CodeQL's weak-hash alert on this call is **accepted, won't
fix** (owner decision, 2026-11-16; `07-supply-chain.md` §3.4).

`PwnedPasswordsClient.check` sends at most one request per check:
`GET https://api.pwnedpasswords.com/range/<PREFIX>` with `Add-Padding: true` and
`User-Agent: Watchword/<version>`, and no other header. The host and scheme are constants (`HygieneHost` has
no public initialiser; `HTTPSURL` is built only by two factories from typed values), so no parameter, setting
or response can redirect a request, and a 3xx is an error (`unexpectedStatus`), never followed.

`PwnedRangeParser` is lenient about what a well-meaning server or proxy might do (either line ending, either
case, stray white space, blank lines, a byte-order mark; lines that are not `SUFFIX:COUNT` are skipped and
counted) and bounded about the rest: 2 MiB, 50,000 lines, counts saturating at `UInt32.max`. Zero-count
lines are padding and are dropped. Exceeding a bound, or a body with no range line at all (an error page, a
proxy's block page), is an error, not an empty range: a response that could not be read is never "not
breached". `PwnedRange.result(for:)` compares the digest with every entry, in full, and selects the count
without a branch, so neither the result nor the time taken says which other suffixes the range holds or
where a match was.

Outcomes are typed (`PwnedPasswordsError`): 429 and 5xx are retryable and carry `Retry-After` clamped to
1 s…1 h (so a server can neither make the scanner spin nor switch it off), a thrown transport error is
retryable, and everything else (other statuses, oversized or malformed bodies) is not.

**Prefix cache.** `PwnedRangeCache` is a port; the client applies the 7-day expiry against the `now` it is
given, ignores an entry dated in the future or filed under the wrong prefix, and stores only parsed 200
responses. `InMemoryPwnedRangeCache` (512 prefixes, 32 MiB, oldest out) is the default. The ranges are
public data, but *which prefixes a device holds* is not: each is twenty bits of the SHA-1 of one of the
person's passwords, enough to discard all but one in a million guesses offline. So the set does not outlive
the keys, in memory or at rest: `HygieneEngine.lock()` calls the port's `lock()`, after which no prefix may
be readable without the vault's keys. The in-memory cache empties itself. A persisting implementation must
seal what it writes under a key that is gone when the vault locks, drop its plaintext copies at `lock()`,
read and write nothing while locked, and keep it on the device; `CachedPwnedRange.encoded()` is the
plaintext to seal (ADR 0005, amendment). The client asks "still unlocked?" both before storing a range and
after, and removes the entry if the answer has changed, so a lock that lands while an entry is on its way
into the cache still wins. This replaces the earlier plan of a plaintext `hibp_cache` table.

### 13.3 Scheduling (F9.2, ADR 0005)

`ScanSchedule` is a value: given the candidates (items with a password, neither trashed nor archived), the `ScanLedger`
and the time, `decide` returns `.locked`, `.scan(item, reason)`, `.wait(until, why)` or `.idle(nextFullScanAt)`. It owns
no timer, thread or clock.

- An item with no ledger entry (`created`) or an entry for another version (`changed`) is due at once and
  first. That one rule covers creation, edit, and "changed since the last scan" after an unlock.
- A weekly pass begins when the previous one *began* at least seven days ago, whether or not that one
  finished. An item is due in a pass until it has been scanned since the pass began; the pass's checks pass
  `freshAfter` to the client, so the pass really asks again, once per prefix. A pass a lock interrupts is
  still in progress in the ledger (`fullScanCompletedAt == nil`), so the next unlock resumes it. A pass that
  cannot finish, because one item's range keeps failing, is still in progress a week later and the next one
  begins all the same; it is never called complete while an item in it is unchecked.
- With `keysResident` false the answer is `.locked` and the ledger is untouched.
- Rate: a token bucket (five requests at once, then one per two seconds; every request is paid for, so an
  item with several passwords buys a proportionate wait), plus up to three seconds of injected jitter in the
  weekly pass. Any failure backs every request off, doubling from one minute to one hour and never less than
  `Retry-After`. Checks answered from the cache cost nothing.
- The rate limit and the backoff are a value, `ScanPacing`, that **outlives a lock**: none of it is derived
  from a password, and a phone locks and unlocks many times a day, so a scanner that forgot a `Retry-After`
  or was handed a fresh burst at each unlock would hammer the API exactly when asked not to. The engine keeps
  it across `lock()` and `unlock()`; it is not persisted, so a new process starts with a full burst. A scan
  that a lock interrupts still pays into it: the requests it sent are charged, and a refusal that came back
  after the lock still backs the scanner off (`recordInterrupted`), so locking during each request buys
  neither extra requests nor a way round `Retry-After`. It names no item.
- No item blocks the rest. An item whose check failed goes to the back of the queue, behind every item that
  has not failed and those that failed longer ago, so the backoff paces requests but the next one is for a
  different item; otherwise whoever controls the path could stop the whole vault being checked by refusing
  one range. An item whose range cannot be used at all (too large, malformed, an unexpected status) is also
  set aside for a time of its own (ten minutes, doubling to a day), and a wait for such an item never sleeps
  past the start of the next pass. **Which items failed, and when, is in the ledger** (`ScanLedger.Failure`:
  item, version, count, time), not in the schedule's memory, so it lasts as long as the results do: across a
  lock, and across a restart. It has to outlast the backoff it goes with. Kept only for the unlocked period,
  it left the refused item the most urgent again at every unlock; it was asked for first, failed, and set a
  backoff longer than the unlock, so a vault unlocked for twenty seconds every ten minutes never had another
  item checked. Keeping it in the ledger also means no item ID stays in memory while the vault is locked. The
  time of its own holds for the version that failed (an edit may have changed the password); the place at
  the back of the queue holds whatever the version, so an edit cannot buy the front.
- Times ahead of the clock (a clock put back) are treated as wrong, not waited for, and that is true of the
  total wait and not only of each answer: a backoff, the weekly pass's jitter time, or an item's time of its
  own that is further ahead than this policy could have set it is *overwritten* with the furthest it could
  have set, once (an hour, five seconds and a day with the standard policy), and a failure dated after now
  is dated now, since otherwise it would sort behind every later failure and its item would never come round.
  A pass in progress whose start is ahead of the clock by any amount is taken to have begun now: left in the
  future, every scan would predate the pass and every item would be due again the moment it was scanned.

`ScanLedger` records, per item, the version scanned, when, and the result and the binding (§13.9) per password
field; per item whose last check failed, the version, when and how often in a row; the breaches other devices
reported and when this device began letting synced checks stand in for its own (§13.9); and the pass times. It is
`Codable` with explicit, bounded shapes (a ledger with no failures, reports or deferrals encodes without those keys),
and it is **derived from passwords** (a breach count all but names one; a binding is a keyed digest of one): the
session persists it only sealed, as a local record that is not synced. It holds no hash or prefix. A result counts for
the password it judged, by binding, at whatever version the item is now; an entry from before bindings were kept
counts for its version only.

A candidate may carry `coveredAt`: when every password it holds now was last checked by anything besides the entry
for this very version (the same passwords at an earlier version, or synced checks, as the engine bounds them). It
counts for a weekly pass if it is from since the pass began or from within the last interval.

### 13.4 Strength (F9.3)

`StrengthEstimator` is a zxcvbn-class estimator written here (Wheeler, USENIX Security 2016 is the
description it follows; no code is shared with any implementation). `StrengthMatcher` finds every stretch
explained by a ranked word list (plain, reversed, and with look-alike substitutions and capitalisation
variations), a keyboard walk (US QWERTY and a keypad, built from the printed rows), a repeat (its unit
analysed recursively, two levels), a sequence, a recent year or a date; `cheapestCover` is the
minimum-guesses search over those matches, with brute force between them. The result is a `StrengthScore`
(0–4 at 10^3, 10^6, 10^8 and 10^10 guesses), the estimate's order of magnitude (`guessesMagnitude`), and a
`StrengthWeakness` with one plain sentence that never quotes the password. The exact estimate stays inside
the module, and an assessment prints as its score only: for a password that is one entry of a public list
the exact figure is the entry's rank, which names it. The item's own title, usernames and hosts are passed
as personal inputs and rank ahead of every list.

Two deliberate differences from the paper, both because the reference design rated guessable passwords
strong:

- **No bonus for having parts.** A cover of `k` matches costs `k! × g1 × … × gk`. The paper adds
  `10000^(k-1)`, which alone lifts any three cheap patterns to 10^8 and any four to 10^12: `Spring2026!` (a
  word, a year, a symbol) scored strong, and the search preferred "a word and eight random characters" to
  "two words and two symbols". Guessing programs order candidates by likelihood, not by the number of parts,
  so a password is as strong as its parts multiply out to and no stronger. When a strong password's cover
  does contain patterns (a passphrase), the explanation says it is built from recognisable parts, not that
  no pattern was found.
- **Keyboard shapes, not only strokes.** A walk whose directions repeat with a short period (a zigzag such
  as `2w3e4r5t6y`) is worth the turns of one period, and walks of the same shape side by side
  (`1qaz2wsx3edc`, `rfvtgbyhn`, `!QAZ@WSX#EDC`) are one pattern: a walk, a direction to step in, and a count.
  Counted stroke by stroke, each of these came out stronger than random characters of the same length.

Three common passwords in a row (`password1qwerty1dragon1`) still score strong: that is what `3! ×` the
product of three ranks in the hundreds comes to, and the scale says so honestly.

Bounded: only the first 64 scalars are analysed (`truncated` says so). What follows can only add guesses, so
the estimate for a longer password is a lower bound, and an assessment costs the same for 64 characters or
ten thousand. One match is kept per stretch, so the search sees at most `n(n+1)/2`. The word lists are held
as one sorted table of scalar arrays (`WordTable`) and a stretch is looked up by narrowing a range of it one
scalar at a time, abandoning the stretch at the first scalar no word continues with; nothing is built or
hashed per stretch, so the cost does not depend on the script the password is in. (Looking each stretch up
as a `String` cost a password of combining marks several hundred times an ordinary one, because hashing a
non-ASCII string normalises it: 26 to 33 ms against 0.2 ms now, compiled with `-O` on Linux; not measured on
Apple hardware.) The price is that a word from the item's own title matches by exact scalars, not by
canonical equivalence.

The word lists are Swift source (one multi-line literal each; about 300 kB in all), each file carrying its
source, commit and licence (`07-supply-chain.md` §2.2):

| List | Entries | Source |
| --- | --- | --- |
| Common passwords | 10,000 | zxcvbn `data/passwords.txt` (MIT), most common first |
| English words | 5,000 | zxcvbn `data/english_wikipedia.txt` (MIT) |
| Surnames, female and male given names | 500 + 300 + 300 | zxcvbn (MIT; 1990 US census) |
| EFF large wordlist | 7,776 | EFF (CC BY 3.0 US), via a mirror, cross-checked against a second and verified against EFF's own file (2026-11-16) |

A word's cost is its rank in its list. The EFF list is not a frequency list, so every word in it costs
7,776: a generated passphrase of `n` words is estimated at about `7776^n`, the figure §12 reports.

### 13.5 Reuse and the other checks (F9.3, F11.8)

- **Reuse.** `ReuseKey` (32 bytes or more, derived by the session from `Ksym` for this purpose, zeroised on
  lock) gives `ReuseToken = HMAC-SHA-256(key, password)`; `ReuseIndex` maps tokens to item IDs. Tokens and
  the index are not `Codable`, print as redacted, and live only between unlock and lock.
- **Age.** A password has been current since the latest time the item's history shows a different value of
  that field being replaced, or since creation. Asking for the latest differing entry is independent of the
  order a merge left the history in. Older than three years (configurable, or off) is reported as
  information only; an item with no timestamps has no age.
- **Insecure addresses.** `url` fields that start `http://`, loopback excepted. (Scopes are hostnames and
  carry no scheme, so "insecure scopes" in F9.3 can only mean these.)
- **Two-step verification and passkeys.** `SiteDirectory` is the seam. The default, `NoSiteDirectory`, knows
  nothing, and then a password-only item is merely noted (`passwordOnly`, information; F11.8).
  `EmbeddedSiteDirectory` is an opt-in selection of about 240 domains of well-known services from the
  2factorauth directories, retrieved 2026-11-15; with it, an item with no one-time code on a site listed as
  supporting TOTP gets `twoFactorAvailable`, and one with no passkey on a site listed as supporting
  passkey sign-in gets `passkeyAvailable`. It is off by default because such a list ages; its answers are
  advice in the report and feed no decision about a secret.
- Security answers and PINs are not checked.

### 13.6 Breached-account lookup (F9.4)

`BreachedAccountClient.breaches(disclosing:apiKey:)` sends
`GET https://haveibeenpwned.com/api/v3/breachedaccount/<address>?truncateResponse=false` with the person's
key in `hibp-api-key`. Unlike the range API this sends an identifier, so it is opt-in per call: the only
argument that names the address is an `IdentifierDisclosure`, made by
`.confirmedByPerson(sending:)` at the UI action in which the person asks, and nothing in the module makes
one or looks an address up on a schedule. `EmailAddress` and `HIBPAPIKey` refuse anything that could add a
header or change the path (the address is one percent-encoded segment). The key, the address, the
disclosure, a URL (its path is the address, or twenty bits of a hash) and a request's headers all print as
redacted or as names only. In a search for leaks, a path comes out through `HTTPSURL.absoluteString` and `.path` and
`HTTPTransportRequest.foundationURL()`, and a header's value through `HTTPHeaders`' subscript and `.fields` (which only
tests read) and `HTTPTransportRequest.Header.value`. The response is bounded (2 MiB, 2,000 breaches, 64 data
classes each) and the bounds apply *while reading*: the array is read one entry at a time and entry 2,001
ends the read, so a body of 160,000 minimal objects is refused without decoding them. It is reduced to
plain text: control and bidirectional-formatting characters are removed, and the service's HTML description
and logo URL are not carried. Nothing is cached or stored.

### 13.7 The report and the engine

`HygieneReport.make(analyses:ledger:now:policy:)` is pure. Per item it gives findings (kind, severity, field,
a summary, a plain-language explanation, and the facts behind it for a UI that words things itself), badges
(one per kind at `low` or above), and a breach status (`notApplicable`, `notChecked`, `clear`, `breached`,
`incomplete`, with the check time); and vault-wide totals, including how many items await a check and the
oldest check, so stale results are visible (ADR 0005). Order is fixed: items worst first, then by
lower-cased title bytes, then ID; findings by severity, kind, field. A breach result counts for the password it
judged (its binding), and synced results are weighed as §13.9 says; each item's `breachSource` says whether its status
rests on this device's checks alone or on another device's too, and a breach found only elsewhere says so in its
explanation. The report holds titles, so it is as private as the vault; it holds no password, hash or token.

`clear` is a statement about every password in the item, and it is not made on less. An item with more
passwords than are analysed in one item (16) is `incomplete` once the sixteen are checked, with a finding
that says how many were not looked at. Field IDs are whatever the item says and nothing makes them distinct,
so two password fields that share an ID share one result, the worse of the two: a breached password cannot
be overwritten by the clean one that follows it.

| Finding | Severity |
| --- | --- |
| Password found in a data breach | critical |
| Password reused on another item | high |
| Weak password (score 0–1) / could be stronger (score 2) | high / medium |
| Two-step verification available, none set up (directory) | medium |
| Unencrypted web address | low |
| Passkey available, none set up (directory) | low |
| More passwords than are checked in one item | low |
| Password only | info |
| Old password | info |

`HygieneEngine` is the actor the session drives between unlock and lock: `unlock(reuseKey:ledger:items:now:)`,
`update`/`remove` as items change, `next(now:)` and `scan(_:now:)` in a loop, `report(now:)`, `ledger()` to
persist, `lock()`. It keeps an `ItemAnalysis` per item (strength, token, flags; never the password; it prints
as an ID and counts) and reads passwords only from the item handed to `scan`. Its invariants:

- Everything derived from a password lives in one optional that `lock()` clears after zeroising the reuse
  key, and `lock()` then has the prefix cache forget what it holds (§13.2). Every entry point that hashes
  checks the optional first; while locked `scan` returns `.locked`, and `update`, `report`, `ledger` and
  `items(using:)` throw. What survives a lock is `ScanPacing` and nothing else (§13.3).
- **Unlocked to locked always empties the prefix cache**, whichever call did it. An `unlock` over an engine
  that is already unlocked is a lock first, exactly as `lock()` does it (old reuse key zeroised, state
  dropped, cache emptied), before anything of the new unlock exists; so an unlock that then fails (the same
  key buffer handed in again is zeroised by then) or is cancelled leaves what a lock leaves, and a caller
  need not follow it with `lock()` for the cache's sake.
- A scan re-checks the lock epoch after every suspension, and the client asks again before storing and
  after: a lock that lands while a request, or a cache write, is in flight wins. The response is dropped,
  nothing stays cached, the ledger is untouched, and a scan from before a lock cannot write into the session
  after it. The one thing an interrupted scan does write is the pacing (§13.3): requests sent are paid for.
- **`lock()` never waits long.** An actor runs one call at a time. `unlock` is `async`: it analyses one item,
  suspends, and stops as soon as it finds the vault locked or its task cancelled (a cancelled unlock leaves
  the engine locked and the cache empty). Until it returns, `next` answers `.wait(…, .analysing)`, `scan` answers `.busy` and
  `report` throws `.analysing`, because deciding or reporting on part of a vault would call it cleaner than
  it is; `update` and `remove` work, and what they say about an item outranks unlock's older copy of it.
  Every other call does a bounded amount of work on one item.
- **Stale copies are refused.** The session fetches an item and then calls `update` or `scan`, and the actor
  is re-entrant, so a save can land in between. The engine remembers the highest version of each item it has
  been shown; an older copy, or a copy from before the item was trashed, archived or deleted, changes nothing
  (`update` returns `false`, `scan` returns `.stale`), and a scan whose item was saved while its ranges were
  being fetched records nothing. So a stale copy can neither replace a newer analysis nor mark a newer
  password as checked.
  A check that fails after its item was deleted, trashed, archived, set aside or left without a password records only
  the pacing, since forgetting the item had forgotten its failure. An item rebuilt at the same version (`replace`) may
  hold other passwords than were checked. Then the result is not recorded, and nor is a failure, whose wait would hold
  back the first check of the new ones; the wait after an earlier failure is lifted (`liftWait`), unless the item was
  rebuilt while the vault was locked, since a failure names a version and no password. Before `replace`, and for a row
  the engine refuses as stale (the item was forgotten, trashed or archived, and is back at the version it had), the
  session looks the row up again and takes it in only if the store still holds that very one. If not, the next question
  reads what the store holds by then.
- One scan at a time; a check requested by a save obeys the same rate limit and backoff as the loop.
- At most 16 passwords per item are analysed and checked, and the report says when there were more.

### 13.8 In the session and the apps, and what is still to come

**Session wiring, as built** (`VaultSession+Hygiene.swift`). `VaultConfiguration.hygiene` (`HygieneSettings`)
turns it on and carries the `HTTPClient` port, the user agent, the policies and the `DeviceLocalStore` port;
there is no host to configure. The session owns one `HygieneEngine` for its lifetime, so pacing survives a lock.

- **Keys.** At every unlock, on the actor, the session derives two keys of its own (`DeviceLocalKeys`, in
  `WatchwordCrypto`, `package` access): the reuse key, `HKDF-SHA256(Ksym, salt: accountID,
  "WW-hygiene-reuse-v1")`, handed to the engine, which zeroises it at its lock; and the device-local key,
  `HKDF-SHA256(Ksym ‖ device secret, salt: accountID ‖ deviceID, "WW-device-local-v1")` (32 bytes of key and 16
  of key ID), which seals this device's records and never leaves the actor. The **device secret** is 32 random
  bytes this device makes at its first unlock and keeps in its Keychain (`deviceLocalSecret`, §6): device-only,
  never synced, never on a transport. It is there because the keyset is not this device's alone: every device of
  the account holds it, a revoked one included (§7.8), and a device ID is on every row and stream the device
  writes, so a key derived from those two alone could be derived by any of them, which could then read this
  device's ledger and plant one of its own (docs/06 L1). With the secret, another device of the account derives a
  different key even when it claims this device's ID, and the secret alone (someone reading the Keychain without
  the password) opens nothing either. Neither key is the raw key, and a password change keeps both (the keyset and
  the secret are kept). A store restored onto other hardware arrives without the secret: its records open as
  nothing and everything is due again. The secret is read in the engine's unlock task; until it is, and if the
  Keychain refuses it, there is no local key, so nothing is read or stored and the engine starts from an empty
  ledger.
- **Unlock.** The engine's `unlock` runs in a task of its own (utility priority) with the decrypted items and
  the unsealed ledger, after any engine lock still in flight. Every query waits for it, then reconciles. If it fails
  (a row could not be read, say) the vault is open all the same: the next hygiene call begins one more attempt, which
  calls that arrive together share, and answers `hygieneUnavailable` if that fails too, so an attempt is made as often
  as someone asks and never in a loop. `locked` from a hygiene call means that the vault is locked, or a lock came
  during the call, and nothing else, because the app shows its unlock screen for it.
- **Lock.** `lock()` zeroises the keyset, then drops the engine's reuse key and everything derived from a password
  (`HygieneEngine.dropKeys()`), then zeroises the local key and cancels the unlock task, all before it returns;
  only the engine's `lock()`, which empties the prefix cache, runs in a task afterwards. The drop is synchronous
  because the engine runs on the session's own serial executor (both conform to `SecureMemory.SharesExecutor` over
  one `SerialExecutorOwner`; ADR 0001's amendment of 2026-11-16 says why that lives in `SecureMemory`), so the
  session's `lock()`, already on that executor, calls it through `assumeIsolated`. With
  the drop in that task instead, the reuse key, the reuse tokens and every analysis stayed resident for as long as
  the session was busy after `lock()`, or the process was suspended in the background (docs/06 L2). Nothing the
  engine does can keep the vault's keys resident. A scan in flight finds the engine locked and records nothing; the
  engine drops its answers.
- **Changes.** Every commit of an item (`commitItem`) updates the engine at once, so an edit is due for a check
  (reason `changed`); a sync, and every query, reconciles the engine with the store first: rows whose version (or
  whose vault's deletion) changed are decrypted and shown to it, and rows that are gone are removed. So a merge, a
  deletion or anything a later path writes is in the report the person is shown. A row that does not open is in no
  analysis: the reconcile counts it, and the report's totals say how many there are (`unreadableItems`). An item whose
  row stops opening while the vault is unlocked, found by a reconcile or when its turn to be checked comes, is set aside
  (`HygieneEngine.setAside`): it leaves the report and the schedule, where it would have held up every other check, and
  keeps what was found about its passwords, for when it opens again. Only an item that is gone is forgotten, at an
  unlock too: the engine is told which items exist and could not be read (`unlock(keeping:)`), and keeps what the ledger
  holds of them. Which those are, the store is asked, by ID, for each item the ledger names that was not read: it holds
  the row of one that does not open, and of one whose vault the directory no longer names, which no listing shows. The
  items a shared vault has taken out and not yet rebuilt count too (`HygieneRuntime.takenOut`, in memory: across a
  relaunch such an item is new), those of before the store was asked and those of after its last answer: a take-out can
  begin, or its replay put the row back and end it, while an answer is on its way. A store that cannot answer starts no
  engine, and nothing is forgotten. What is forgotten leaves the stored ledger as well: an unlock or a reconcile that
  dropped anything stores the ledger again at once, and one that dropped nothing writes nothing. A write that fails is
  tried again at the next question; a lock before it leaves it to the next unlock, which finds the row gone; an engine
  that did not start writes nothing. One ledger is written at a time, since two in flight could land in either order and
  the older one bring back what the newer forgot, or lose a breach just found: a call that finds a write of its own
  unlock in flight leaves the change to the writer, which stores again what changed meanwhile (`maximumLedgerWrites`
  times at most; the rest waits for the next question) and stops at a failure or a lock. So a check that finished during
  another call's write may not be on disk when `runHygieneStep` returns; after a lock just then, the item is due again
  at the next unlock, unless another device's check stands in for this one's (§13.9). A write sealed before a lock can
  still land after the first of the next unlock.
- **Scans.** Nothing in the session runs by itself: the apps' driver (below) and Check Now call `runHygieneStep()`,
  which asks `next(now:)` with the session's clock, checks the item it names (fetched through `item(id:)`) unless the
  auto-lock is due (below), and seals and stores `ledger()` after a check that completed **or failed** (§13.3), and
  returns when to call again. The stored ledger goes to the next `unlock`; a ledger that does not open is an empty one
  (everything is due).
- **Persisted only sealed, per device, unsynced.** (Breach results and scan times are *also* synced, as a record of
  their own in each item's vault, §13.9; the ledger and the cache themselves never are.) The ledger and the prefix
  cache are records in the
  `DeviceLocalStore` port, never in the record store the sync engine reads and never on a transport: sealed under
  the device-local key with a context binding the record's name and the account
  (`EnvelopeKind.accountHeader`, as for quick unlock's wrapped AUK), and named by
  `HMAC(local key, label ‖ message)`, so a name says nothing about the prefix it holds. The cache
  (`SealedPwnedRangeCache`) holds nothing in memory: each lookup and store goes through the session, which
  refuses while locked, so its `lock()` has nothing to drop. One record per vault and prefix, named from both
  (`CachedPwnedRange.encodedPadded()`, padded to `paddingBucket`, 32 KiB, so a record's length does not say how many
  suffixes its range holds) and a sealed index (vault, prefix, fetch time, size; format 2) bound it to 512 records and
  32 MiB by default, expired ranges first, then the oldest. The index lists at most 4,096 records and one listing
  more does not decode, so
  `HygieneSettings.cacheCapacity` is clamped to that (`maximumCacheCapacity`): above it, the index would be read as
  empty and every record it named left on disk, never evicted. A record planted from another account, or sealed by another device of this account (which has the
  keyset and this device's ID but not its secret), does not open and answers nothing. An older ledger of this
  device's own, put back by someone who can write the files (A8), does open: it is accepted as what it is, an
  authentic earlier reading, whose every check is older than the one it replaces, so nothing becomes due later than
  it was on this device's own checks (docs/06 L3). With synced results it can also drop a deferral mark or a reported
  breach taken in since; a mark dropped starts the deferral limit again, so A8 together with a member reporting
  "not found" (A4) can postpone this device's check further (docs/06 N6). Deleting the account erases the store and the secret.
- **What the UI calls:** `hygieneReport()`, `itemsUsingPassword(_:)` for the editor's reuse warning, and
  `runHygieneStep()`. All throw `locked` while locked, `hygieneNotConfigured` without settings and `hygieneUnavailable`
  while the engine cannot be started.

**In the apps, as built.** `AppEnvironment` gives `ProductionComposition` its `HygieneOptions`, and that gives
the production session `HygieneSettings` over the two adapters below;
a `--uitest` launch keeps its in-process server and reaches no network. Checks run by themselves, as PRD F9.1 and F9.2
ask, and the report's screen says so and what a check sends. A part that is missing or failing costs the report,
never the vault: a store that fails is read as holding nothing, so everything is checked again after the next unlock; a
version string no header may hold is sent as `0` (`HygieneUserAgent.app`).

The rule of the driver (`BreachCheckDriver` over the value `BreachCheckState`, in `WatchwordPresentation`): **between an
unlock and the next lock, one driver asks `runHygieneStep()` again and again, one step at a time, when the last answer's
wait is over or the vault has changed; it decides nothing about what is sent.**

- *Starts and nudges.* `AppModel.reload()` calls `vaultOpened(lockCount:)` once it has read the items: when the vault
  comes on screen after an unlock (so not before a new account's Emergency Kit is confirmed, nor if the items cannot be
  read), and after the app's own changes (a save, a trash, a sync, an import, a conflict settled). The driver then asks
  at once, whatever wait it was in; asking sends nothing sooner, because the schedule still answers with its date. A
  nudge during a step is remembered and asked about after it, so two steps never overlap, across a lock and an unlock
  too: a request sent before the lock runs to its end (the client's deadline, 30 s) before the new unlock's first check.
- *Lock.* Every lock ends the timer, through the app's `LockSignal`, and an answer that comes later starts nothing.
  `lock()` never waits for the driver. The request in flight is not cancelled: the engine drops its answer all the same,
  and a cancelled request reads as a failed one, which would back the scan off at each lock. The signal's watch can run
  after the next unlock, so each lock is numbered: `lockEvents()` yields the session's `lockCount`, and the driver
  leaves alone a lock no later than the count it was opened with. A signal the app fires itself carries no number and
  always stops it.
- *Auto-lock.* Once the idle timeout (F5.5) has passed, `runHygieneStep()` starts no check and answers `lockDue`: the
  app looks at the clock only now and then, and until it does nothing may be sent from a vault that should be locked.
  The step does not lock the vault, since the app learns of an idle lock from the call that makes it. The driver asks
  again a minute later, for as long as that is the answer: the lock ends it, and a clock that was put right before one
  came leaves the checks going.
- *Waits.* A finished or failed check is followed by the next question at once: the engine's token bucket and backoff
  (§13.3) do the pacing, and answer with a date. The driver waits until that date, held between one second and one
  hour; the hour is what notices a clock that was moved or a change nobody announced, and costs one reconcile and no
  request. A step that achieved nothing waits 2 s, doubling to ten minutes for each such step since a check last
  completed or failed, and one that threw a minute, doubling to an hour for each in a row, so nothing spins. A lock
  ends both counts.
- *Not activity.* Neither the driver nor the report it refreshes records the person's activity: the auto-lock (F5.5)
  comes when it would have.
- *What the screen says.* Never that more was checked than was. "Nothing needs your attention" needs every item read and
  checked: while one waits for its check or could not be read the headline is "Nothing found so far", and "Not read yet"
  before there is a report. How many items could not be read is said beside it and in Check Now's result. Check Now says
  that nothing is waiting only when the schedule said so; one that ends on a check that did not complete says that, and
  one that ends at its bound on steps, or because the auto-lock is due, says that there may be more. The headline counts
  the items listed. An archived item is out of use, as a trashed one is: it is in no section, count or reuse finding,
  and nothing is asked about it (F9.1), so there is nothing the report knows and does not say; what was found about it
  before is kept for when it is in use again. The screen says that archived items are left out, and the item list and
  the item's own screen mark them; the latter archives an item and brings it back (F1.5). So an item in use that shares
  its password with an archived one alone is not reported as reused. The oldest check's date is shown. The report and
  Check Now's result are stored only if no lock came since the action began (Z188), and Check Now looks before each
  step, so a lock and an unlock during one end it: the new unlock's checks are the driver's.

On macOS the app target, and it alone, has `com.apple.security.network.client`, without which the sandbox refuses the
request. What it opens and what bounds it: `07-supply-chain.md` §2.3.

**Adapters, as built** (the network's transport in `WatchwordAppleServices`, the file store in
`WatchwordCommonServices`; no run has yet asked the live service, or checked the iOS protection class on a device,
`docs/manual-tests/file-protection.md`):

- **The network** (ADR 0012, D1). *The rule: the client decides and the transport moves bytes.* What is sent, how long
  and how much is waited for, and what counts as an answer is core code, run on every platform. A transport is handed
  one complete request, does nothing the request does not say, and is held by its contract to what it alone can see.
  - **`TransportHTTPClient`** (`WatchwordHygiene`), the one production `HTTPClient`. It holds the limits (`Limits`: an
    idle and a total time, each held to 1 ms to 600 s whatever is configured) and makes its transport from them, so the
    two never have different ones; writes the request (the caller's headers in name order, `User-Agent: Watchword` if
    none is named, a fixed `Accept-Language: *` in place of the device's languages, and nothing else); ends an exchange
    at a deadline of its own, by cancelling it; and refuses a body past `maximumResponseBytes` even if the transport
    handed it over. A 3xx is an answer like any other, which both hygiene clients read as a failed check.
  - **`HTTPTransport`**, the port: `send(_:)` takes an `HTTPTransportRequest` (the method, the `HTTPSURL`, the header
    fields, the idle timeout and the most bytes to read; it has no body, because no request has one) and returns the
    status, headers and body. The two checks of a URL are the request's own functions, so no transport writes them:
    `foundationURL()`, the URL to open (`https`, the constant host, no port), and `isAnswered(from:)`, whether an answer
    came from there (`https`, that host, port, path and query, no user).
  - *The contract* (`HTTPTransportContract`, over `ScriptedHTTPTransport` and every transport, with an implementation
    broken in one way for each thing it can find): exactly the request goes out, and once whatever becomes of it, an
    error and a broken-off body included, since trying again is the scan's to decide and pay for (§13.3); the answer
    comes back as it came; a redirect is an answer and is never followed; reading stops one byte past the limit; an
    answer from anywhere but the URL asked is refused, and so is one that is not HTTP; a body that breaks off is an
    error, never a shorter answer, since a range cut before its line reads "not breached"; a cancelled exchange ends by
    throwing, and one cancelled before it began sends nothing; the next request carries nothing of the last answer;
    answers are not mixed up. What it cannot see (cookies and added headers of URLSession's own stack, logging, the
    disk) the tests of the shipped session's settings and review hold. One thing nothing here holds: URLSession may send
    a request again by itself on a connection that was lost, the same prefix to the same host, which the token bucket
    does not count.
  - **`URLSessionTransport`** (`WatchwordAppleServices`) is what ships: an ephemeral session with no cookie, credential
    or cache storage, cookies neither sent nor accepted, the system's TLS validation with TLS 1.2 at least; every
    redirect refused by the session's and the task's delegate; the decoded body counted as it arrives; the client's
    limits as its idle and resource timeouts; no headers or proxy of its own. It has no switch that turns any of this
    off. URLSession still adds `Accept` and `Accept-Encoding` (`platformAddedHeaders`, what a stub can see), and
    CFNetwork `Host`, `Connection` and the like after that.
  - **`CorelibsURLSessionTransport`** (`WatchwordLinuxServices`) runs the contract over Linux's `URLSession`, for tests
    alone. A redirect the loading system reports ends the process there before any delegate is asked, so that one
    obligation is declared unmet and run as an exit test.

  Nothing is logged, and no error of the client's or the port's carries a URL. An error of the loading system's own
  passes through and can (`URLError`'s `userInfo`): both hygiene clients drop it and report "try again later", and
  nothing may print one. A proxy the system or a device-management profile sets is used like any app's: it sees the
  host, and one the device trusts to intercept TLS also sees the five-character prefix (and, for the opt-in
  breached-account lookup, the address). The limit on the decoded body is untested against a compressed response: the
  tests' URL-loading stub bypasses URLSession's decoding.
- **`FileDeviceLocalStore`**: one file per record in `DeviceLocal/` beside the database (`AppContainer`), owner-only,
  excluded from backup (the directory and every file), `completeUntilFirstUserAuthentication` on iOS (none
  is asked for on a Mac, §6; FileVault protects it). The store is a path of `components` below a trusted ancestor,
  the App Group container, and every component is checked at every operation, so a link anywhere below the container is
  refused. Writes go to an exclusively created temporary file (`withoutOverwriting`) moved into place after whatever was
  under the name is removed, so no write follows a link; a crash in between leaves no record, which reads as none. 0700
  and the directory's backup exclusion are set again before every write. Reads fail closed against A8: only a regular
  file, never through a link, never past the size limit, checked before reading; `deleteAll` removes a link in the
  directory's place without touching its target. **Absent only when the file system says so**: a record or a directory
  the store could not look at (a path refused, an I/O error) is an error and never a record that is not there, so a
  deletion that could not look reports no success. `VaultSession.deleteAccount` then erases the rest and says that these
  records stayed (`accountCleanupIncomplete`, with any Keychain items); the account is forgotten only once the erasure
  has ended, with or without an error, so none can be created whose records it would take. **Open:** an erasure that
  never ends, and a restart (`06-adversarial-review.md` AB2); and `deleteAccount` leaves two more things on the device and
  says nothing of them: the sharing store (`sharing.sqlite`: the pinned contacts and the membership ledgers) and the
  marks of which sync stores were seen. No port can erase either whole. `FileSyncStoreMarker`, which keeps its marks in
  one of these stores, answers "seen" rather than let a store the person deleted be made again (§7.2). The class and the
  backup flag come from its `FileAttributePolicy` (§6), so the store itself is portable, and tested on Linux too.

Still to come:

- **Background glue**: `BGProcessingTask` (iOS) and `NSBackgroundActivityScheduler` (macOS) only wake the
  loop; whether anything runs is `next(now:)`'s decision, so a wake while locked does nothing.
- The report's snapshot tests, and settings: for the site directory, the API key, and turning the checks off (on by
  default; the owner's decision of 2026-12-25 is to ship without it and add it later).

### 13.9 Synced results (owner decision 10; ADR 0005, amendment of 2026-11-16)

"Store and sync them with the items, with scan times synced", with the rule that **a synced "clear" only postpones
this device's next check, and never hides a breach this device has seen.** So that a household's devices do not each
check every password every week, each completed check is written into the vault, and each device takes the others'
into account. The prefix cache is not synced; nor is the ledger.

- **The record.** `SyncedScanRecord`, sealed under the vault key as `EnvelopeKind.scanStatus` (10) with the item's
  record ID, in the item's vault, with the context every record has (record, vault, schema, kind, key, version), and
  checked against its row when opened (item, vault and version inside must equal the row's). It maps each device to
  its latest observation: the revision at which it wrote it, the vault key its bindings are under, when it checked
  (whole seconds, its clock), and per password binding the count found (zero is "not found"). At most 32 observations
  of at most 16 results; one canonical binary encoding (`"WWSR"`), decoded exactly (ascending devices and bindings, no
  observation above the record's version, nothing trailing). It is not an item version: no history entry, no
  conflict, never `ItemMerge`. Sync carries it like any record (`SyncConfiguration.schemaVersions`), merged by
  `ScanStatusMerger` through `KindRoutingMerger`.
- **The merge is a join.** Per device the observation with the higher revision (then the later encoding); beyond 32
  devices the highest (revision, device) are kept. Neither side → written by this device above both, as items are.
  A deletion (the record goes with its item, explicitly: permanent deletion, purge, a move's original, a vault's
  deletion) erases the observations at or below the tombstone and keeps later ones, so an item kept after a deletion
  keeps what was checked since.
- **Bindings.** `ScanBinding = HMAC-SHA-256(K, "WW-scan-binding-v1" ‖ 0x00 ‖ itemID ‖ password UTF-8)`. In a synced
  record `K = HKDF-SHA256(vault key, salt: vaultID ‖ keyID, "WW-hygiene-scan-binding-v1")` (`HygieneKeys`,
  `WatchwordCrypto`, `package`), under the key the observation names; a reader derives it from that key only if it
  holds it for the item's own vault, so results survive a rotation's re-seal and say nothing to anyone without the
  key. In this device's ledger `K = HMAC(reuse key, 0xFF ‖ "WW-ledger-binding-key-v1")`, which no vault rotation
  changes; the `0xFF`, a byte no UTF-8 text holds, keeps `K` from being the reuse token of any password (N3). A
  changed password has a new binding; an edit that leaves it leaves its result.
- **Writing.** After a check completes (`runHygieneStep`), and only with sync configured, where this device may write
  (`writableVaultKey`: a member, not a deleted vault), for the version checked and while unlocked, the
  session writes this device's observation under the vault's current key, conditionally on the row it read.
- **Reading.** At unlock, at every reconcile (a changed item or scan-status row) and after every save, the session
  matches each other device's observation against the item's current passwords (`SyncedScanEvidence.matching`) and
  hands the engine `SyncedScanEvidence` for that item version (`HygieneEngine.updateSynced`): in memory only, dropped
  at lock. This device's own observations are never read back from the record: its results are its sealed ledger's.
- **What it is worth** (`PasswordBreachEvidence`, the one place the report and the schedule read results from):
  - a synced time more than `clockTolerance` (five minutes) ahead is ignored; the rest count as no later than now;
  - a synced check counts as a check: an item whose passwords are all covered is not due, which postpones this
    device's own check by at most an interval from the check; and synced checks stand in for its own check of an item
    for at most `ScanPolicy.maximumSyncDeferral` (28 days) from the first time they did (`ScanLedger.deferred`; only
    this device's own check ends it), then for the pass that ends in. So a member who reports "not found" every day
    delays this device's own check by weeks, never for good;
  - a breach is a breach if this device found it, or another device reported it and this device has no newer check
    of its own that found the password clear. A reported breach is remembered in the ledger (`ScanLedger.reported`)
    when taken in, so a later synced "not found", even from the device that reported it, does not remove it: only
    this device's own later check of that password does. A synced "not found" never outweighs any breach;
  - an item that leaves the candidates but still exists (trashed, archived, or without a password) keeps its results,
    reports and deferral mark (`ScanSchedule.setAside`): they are about its passwords, which a restore or an edit can
    bring back. Only a permanent deletion forgets them, and an unlock prunes only items that no longer exist. Otherwise
    a trash and restore, or a password taken out and put back, would erase a breach this device saw and restart the
    deferral limit (N1). An item the ledger has no room to mark is not deferred at all (N2);
  - the report labels each status's source (`ItemHygiene.breachSource`).
- **Shared vaults.** The write judge attributes each observation to its device and revision
  (`attributedValues`, one value per observation), so a removed member's late observation counts nowhere (S28) and
  one forged in another device's name is held aside; a rotation re-seals the records (the observations keep their
  devices, revisions and keys); a change of head takes out what no longer counts, records included.

What this leaves (`06-adversarial-review.md` §N): a current member (A4) can make a breached password look clear on a
device that has not checked it itself, for up to the deferral limit; they can read and change the password, so this is
no new power, and they cannot hide a breach that device saw while the item holds that password. The ledger keeps one
check per item, so a breach of a password the item no longer holds is forgotten once this device checks the new one; a
member who changes the password back and reports it clear then has it shown clear for up to the limit again (N4).
Two devices checking at once both write; the join keeps both, and a check that races the item's permanent deletion
leaves a record with no item, which nothing collects (N5). A client that does not know the kind refuses every segment
and snapshot that carries it and, merging each stream strictly in sequence, merges nothing more from that device (N7).

## 14. Import and export (`WatchwordInterchange`)

Built in milestone 7 as a portable module: it imports `Foundation`, `WatchwordModel` and `WatchwordMatching`
and nothing else, so every line of it runs under `swift test` on Linux. Parsers are pure functions from bytes
to item drafts and a report; exporters are pure functions from items to bytes. Nothing in it reads a key, a
file or a clock.

**Limits (`InterchangeLimits`, SEC7, SEC9).** Checked before or while the cost is incurred, never after:
100 MB for any input file and for the one decompressed document, 50,000 archive members and 50,000 entries
(every array element walked counts, imported or not), a decompression ratio of 100:1 enforced *while*
inflating, 512 KiB for one CSV row or one item as written, 256 KiB for one cell or field value, 1,000 fields
(or members of a walked JSON object) per item, 100 columns in a CSV file, 64 levels of JSON nesting, 1,024
bytes for an archive member's name. Those bound one entry and one file, not their product: fifty thousand
entries of a thousand two-byte fields fit in 100 MB and would be fifty million `Field`s. So the import as a
whole has budgets too. **One million fields** (fields, URLs, tags and earlier passwords, counted as each
entry is about to be built; reaching it fails the file), which measured comes to about 100 MB of drafts
from CSV and 250 MB from 1PUX; CSV rows are streamed into the assembler, never held beside the drafts.
**Thirty-two URLs an entry and 100,000 a file** are considered as scopes, each distinct URL once (parsing a
URL is the most expensive thing an import does per byte, and a 1.4 MB archive of repeated URLs used to buy a
minute of it); further URLs are kept as `url` fields with a warning. And each draft is measured **as the
vault will store it** (`StoredItemSize`, at most 768 KiB against `ItemCodec`'s 1 MiB): JSON escaping writes
a control character as six bytes, every field carries a sync stamp, and every line of the notes is stored
again with two identifiers, so 512 KiB as written can be megabytes as stored; an entry over the bound is
skipped and listed, never reported as imported and then refused by the vault. The estimate is an upper
bound by construction and the adversarial suite checks it against `ItemMerge.stamped` and `ItemCodec`. The
estimates are summed too, against **512 MiB stored for the whole import** (`maximumTotalStoredBytes`, counted
in `add` and `addArchived` as each draft is kept; reaching it fails the file): a row of a title and 2,700 line
feeds of notes is under 3 KB of CSV and about 730 KiB stored, so without it a 3 MB file (or a 1PUX of a
hundredth of that, compressed) committed hundreds of megabytes of sealed rows, published to every device of the
account (review §Z, Z81). The budget is above what a million small fields store, so it binds only on shapes that
store far more than they count.

The file's dates (created, modified, when each earlier version was replaced) are kept, bounded here to the
years 1970 to 9999 only, since this module has no clock. The session bounds them by its own before a preview is
shown, off its actor (`ImportResult.boundingDates(notAfter:)`, `AwayWork.importDates`, reported as
`futureDateBounded`), a passkey's creation date inside its field included, in the item and its history (review
finding Z132): sync keeps `modifiedAt` from
going backwards, so one date in the year 9000 would otherwise stick on every device and keep the "old password"
check from firing. An archive's AutoFill field metadata (`autofill.*`: the extension's report rate limits and
flags) is not restored, and is reported (`autoFillStateNotRestored`): it describes the vault the archive came
from, and a far-future `autofill.lastReport` would silence that field's relying-party reports for good (review
§Z, Z85).
`InterchangeLimits.standard` holds these ceilings; an initialiser can tighten any of them and clamps each
argument to `1...ceiling`, so no caller can loosen one. A file that cannot be read as
what it claims to be ends in exactly one `InterchangeError`; a problem with one entry (too large, a repeated
identifier, an unknown credential type) skips or degrades that entry and is listed in the `ImportReport`.
The report's own warning list is capped at 10,000 with a count of the rest, because a refused URL of a few
bytes earns a warning.

**ZIP and DEFLATE (`ZIPArchive`, `Inflater`, `CRC32`, `ZIPWriter`).** Written here in safe Swift, because
the input is hostile and the module may not use unsafe code or an Apple framework. The reader parses the
central directory, validates *every* member, and decompresses only the one member asked for; nothing is
extracted to disk and a nested archive is never opened. It refuses, each with a typed error: a member name
that could escape a directory (absolute, drive letter, `.`/`..`/empty component, backslash, control
character; judged on the name's bytes, since by characters a slash followed by a combining mark is not a
slash) even though no name becomes a path; encryption, ZIP64 (sentinel sizes, the extra field, the
locator, a streaming writer's local header), multi-disk archives, and every compression method but stored
and deflate; members whose data overlaps another member's or the directory (the non-recursive bomb); and
any archive with two readings (an end record that is not the last thing in the file, a directory that does
not end where the end record begins, counts that disagree, a local header that disagrees with the directory,
a repeated name, a wrong CRC-32). A declared size is checked against the document and ratio caps before any
work, and bounds the inflater, so a member that lies about its size stops at the lie. The inflater follows
zlib's strictness (over-subscribed and incomplete code sets, a block with no end code, a distance before the
start of output, symbols the format reserves) and also refuses bytes after the final block. One thing zlib
accepts is refused: more than 1,024 blocks averaging under 256 bytes of output each
(`DeflateDefect.excessiveBlocks`). A block header is a fixed amount of work whatever the block emits, an
empty dynamic block is under twelve bytes, and without the rule 100 MB of them was half a minute of work
for no output, unseen by the ratio and document caps. With it the work is linear in the compressed and
decompressed sizes with a small constant. `ZIPWriter` writes stored members only, deterministically,
under the reader's own rules.

**JSON (`JSONReader`).** Not `JSONSerialization`: that behaves differently on Linux and Apple platforms,
resolves a repeated key by position and materialises the whole document. The reader is strict RFC 8259,
refuses repeated keys, lone surrogates and NUL, bounds its recursion, and walks a document member by member:
`skipValue` checks syntax without allocating and reports a value's extent, and only a value already measured
to be within one entry's size is materialised. Memory is therefore proportional to one item, not to the file.
Input must be valid UTF-8 (an optional byte-order mark is skipped); invalid UTF-8 and UTF-16 are refused, never
repaired, because a replacement character inside a password is a different password. Wherever the module
trims or searches text from a file it does so on bytes or scalars with its own code (`UTF8Text.trimmed`
removes ASCII white space only): Foundation's white-space sets and string searches differ between Linux and
Apple platforms, and a difference there is a difference in what becomes a scope.

**CSV (`CSVReader`, `CSVWriter`, `PasswordCSV`).** An RFC 4180 reader that also accepts LF line ends and
blank lines, and refuses a quote inside an unquoted cell, text after a closing quote, a bare carriage return,
NUL, and a quote that never closes (which the per-cell and per-row caps stop from swallowing the file). The
header row decides the mapping: 1Password 8 (`Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,
Notes`), 1Password 7 (`URL`) and Apple Passwords (`Title,URL,Username,Password,Notes,OTPAuth`) are detected
from it, unknown columns become concealed custom fields, and a first row naming fewer than two known columns
is refused rather than guessed at. Cells are data in both directions, formula characters included: an
import takes each cell exactly as written (an apostrophe in front of `=` is part of the value, not a mark
to remove), and the Apple Passwords CSV export writes every stored value unaltered, with RFC 4180 quoting
only (`CSVWriter`), so a file reads back byte for byte. Nothing neutralises spreadsheet formulas: the file
is for another password manager's importer, not a spreadsheet, and an apostrophe in front of a password
that begins with `-` is a different password there (owner decision, 2026-11-16; SEC7). What a spreadsheet
might do with such a file is answered by the export screen's warning instead (`InterchangeGuide`'s
`notForSpreadsheets` caveat: every password in plain text, not meant for spreadsheets).
That prefix is part of the value to whatever imports the file, and generated passwords often begin with `-`
or `+`, so `.preserve` exists for a file that goes straight into another password manager; which to offer,
and how to warn, is the UI's decision. A passkey is left out of a CSV export and reported; fields with no
column are written into the notes and reported; an item with several websites becomes one row for each.
The URL column holds the item's sign-in URLs and nothing else: a `url` field that is not one of them (a
link, a website the item is not scoped to) is a line of the notes, because whatever reads the file offers
the row's password on that column's host.

**1PUX (`OnePUX`).** Import reads `export.data` and walks `accounts[].vaults[].items[]`: `overview` (title,
URLs, tags), `details.loginFields` by designation, `details.sections[].fields[]` by value type (`concealed`,
`string`, `totp`, `url`, `email`, `phone`, `date`, `monthYear`, `creditCardNumber`, `address`, `sshKey`,
`menu`, …), `notesPlain`, `passwordHistory`, `state` (active, archived, trashed) and `categoryUuid`. Login,
Password, Secure Note, API Credential, Bank Account and Membership keep their shape through the field
identifiers 1Password's templates use (`credential`, `accountNo`, `routingNo`, `membership_no`, `pin`, …);
every other category becomes an item of custom fields. Attachments and links between items are reported,
not imported. Nothing else is passed over without a line in the report, with one stated exception: the
checkboxes, radio buttons and buttons of a saved web form (`fieldType` `C`, `R`, `B`), which are a page's
state. Every other saved-form entry is kept as text; a number or boolean where text was expected is kept as
its text; a value that is not of its type (a string under `date`) is kept as text with a warning. A `date`
may be any day of the years 1 to 9999, since a date of birth is before 1970 (timestamps keep the narrower
range), and one outside it is kept as its number with a warning. A sign-in name typed as an email address
(`fieldType` `E`) is an `email` field. Watchword items have no category, so each field's section, source
type, source identifier and the entry's category are kept in `Field.meta` (`InterchangeMeta`); the export
uses the category the fields agree on, unless the item has since become a login, and otherwise reads one
off the fields (a note with a field is a Secure Note, a membership is known by its template's field names).
Export writes `export.attributes` and `export.data` into a stored archive, with the first user name or,
failing that, the first email address as the login's username; passkeys are left out and reported.

**CXF (`CredentialExchange`).** Reads and writes Credential Exchange Format 1.0 JSON: `basic-auth`,
`passkey`, `totp`, `api-key`, `note` and `custom-fields`. Security questions, PINs, recovery codes and every
field with no credential type of its own are written as `custom-fields`. On import, a credential of any other
type is kept as concealed custom fields and reported; an item repeating an earlier identifier is skipped and
reported; a passkey outside `PasskeyCredential`'s bounds (identifier, handle, key, large blob) is refused
alone and reported, and the rest of its item is imported; an account's collections become tags on the items
they list (a path longer than a kilobyte is passed over, so nesting cannot multiply the file's size); an
`EditableField` whose value is a JSON number or boolean is kept as its text, and one with no text at all is
reported; a subtitle is kept, as a text field, when it says something the title and fields do not; Android
app scopes are reported; the version is judged once the whole document has been read, since JSON members
come in any order. The same bytes are the payload of the OS Credential
Exchange APIs (`ASCredentialExportManager`/`ASCredentialImportManager`, iOS 26 and macOS 26) and a file that
can be moved by hand. The field names follow the published 1.0 specification as recorded in
`00-research.md` §2.2; they were not re-verified against the specification text when this was written (the
host was unreachable), which the integration step must do against a real export before shipping.

**Into the vault (`ImportAssembler`).** Every format hands its entries to one assembler, so no format can
skip a rule. A draft gets its `id` from an injected `RandomNumberGenerator` (never from the file) and the
`vaultID` the caller names. A URL becomes a scope only through `ScopeDerivation`: `HostNormalizer`, then
`ScopePolicy`, and one check stricter than the policy (a host with ASCII punctuation such as `*` is refused,
so a file cannot plant a scope that reads as a wildcard); a refused URL is kept as a `url` field with a
warning (F11.2). **A `www` host also matches its apex** (owner decision, 2026-11-16): a scope derived for
`www.<apex>` gets a further scope for `<apex>` beside it, with the same subdomain setting, and keeps its own
(`ScopeDerivation.apexScope(beside:)`). Exactly one leading `www` label is removed, and an apex is never itself a
`www` host (`www.www.example.com` adds nothing): an export names every scope of an item, the added one included, and
its file is imported again as any other is, in a CSV each URL as an entry of its own, so an apex that had an apex would
gain one more host, which nobody saved, at each round. **The rule for all three roads: no import, export or merge, over
any number of rounds, gives an item a host that none of its scopes covered** (`ScopeMatcher`, exclusions and exact hosts
included), but the apex of a `www` host, once and reported, and a host the person accepts in a merge. A host a scope did
cover may come back beside it: an item for `example.com` that keeps the text `https://www.example.com/` is exported with
it, and imported again has both names. A scope that excludes its own host covers nothing, so no file names the host for
it. What a file cannot say about a scope, that it is for one host, excludes some, or was left out, is one line of the
report (`ExportWarning.scopeRestrictionOmitted`). The apex must also pass `ScopePolicy` (`www.co.uk` adds nothing) and
not be an address,
an apex the entry lists for itself is its own scope rather than an addition, and each addition is a line of
the report (`ImportWarning.apexScopeAdded`) so the preview can show it. It is on by default and opt-out
(`ImportOptions.matchApexOfWWWHosts`); it replaces the earlier opt-in `stripsLeadingWWW`, which *replaced*
the `www` scope by the apex. The added scope is a scope the file brought like any other: a merge into an
existing item adds it only through `MergeChoices` (below). A scope is a host and nothing more, so a URL that
says more than `https://host/` (another scheme, a port, the sign-in page) is *also* kept as a `url` field, and every
exporter writes that text back in place of the URL it would otherwise synthesise for the scope; which
field stands for which scope is decided on export by deriving the host again, never from a hint. **No exporter writes a
sign-in URL for a host that none of the item's scopes covers** (`ExportSupport.websites`): whatever reads the file
offers the item's secrets on every URL in that position, so a website field whose URL derives to some other host (the
person removed the scope, or excluded the host, and the field stayed, or the field arrived by a road that never checked)
is written as an ordinary field and reported (`ExportWarning.websiteNotScoped`), as is one beyond the number of URLs an
import considers for an entry. A URL stands for a scope on its own host, or on that host's apex, only where the scope
covers the URL's host (`ScopeDerivation.websiteHosts(of:among:)`; a merge asks the same): beside a scope for
`example.com` without subdomains, or one that excludes `www.example.com`, `https://www.example.com/` names a host the
item is not offered on. A URL the policy refused, from which no scope can come, is still written where it was found. A
one-time-password value is validated through `OTPParameters` and stored as a canonical
`otpauth://totp/` URI; an unusable one is kept as a concealed custom field with a warning. A passkey goes
through `PasskeyCredential`. Entries in the source's trash are skipped unless the caller asks for them, and
are then marked, not trashed: only the vault moves an item to the trash.

**Duplicates (`DuplicateDetector`).** Compares drafts with existing items (identical, or the same account:
one shared host and login name) and computes what skip, keep both or merge would save; nothing is ever
dropped or merged without the person's choice. A match is made on one host and one name, and the file
controls everything else about its entry, so merge is where a hostile file would reach an existing secret:
an entry listing the bank's URL and the attacker's, merged into the bank's item, would have AutoFill offer
the real password on the attacker's site. The rule is that **a merge never changes where an existing item
is offered or what it signs in with, in this app or in a file exported from it**. `merged` adds tags, notes
(unless every line is already there; one linear pass, not a string search) and fields other than sign-in
fields and URLs. New scopes, new user names, email addresses, passwords, one-time passwords and passkeys,
and new `url` fields are *reported* (`DuplicateMatch.newHosts`, `hasNewSignInFields` and `hasNewURLFields`,
`additions(of:to:)`) and added only when `MergeChoices` names the host or the field the person accepted;
there is no "accept all". Field values are compared as bytes.

**A new entry can reach an existing secret too** (review finding Z62). An item is ranked against every other by
its scopes, in every vault, whatever its user name: an entry scoped one label below a saved login (`login.bank.example`
beside `bank.example`) outranks it there, the extension then neither lists nor releases the saved login on that host,
and the next password the person saves there is offered to the imported item, whose other scopes the file chose. An
entry the file marks archived (or, from an archive, excluded from suggestions) hides the saved login the same way
while offering nothing. So the preview judges every entry, duplicate or not, against what the gate ranks among
(`SavedSites`, every vault, trashed items and policy-refused scopes left out) and reports an `ImportConcern` for one
that would hide a saved account on a host it is offered on (`hidden`), stand beside one (`beside`: a tie, or an item
of a shared vault next to the person's own), or name a host that resembles a saved site or cannot be verified by eye
(`lookAlikeHosts`, by `SavedSites.Prepared.standing`; an entry's own other hosts vouch for nothing, being the file's
too, and each is compared with them for resemblance only, so `amaz0n.com` beside `amazon.com` in one entry needs the
decision: at most 32 × 31 comparisons an entry, charged to the budget, review finding Z74). An entry the source had in
its trash is judged like any other (`isTrashed`): it is saved into the trash in the one write that creates it, never
live in between, and a later restore from the trash asks nothing, so the decision is made here (Z73). Hosts past
the preview's comparison budget (`VaultSession.maximumImportHostComparisons`) are `uncheckedHosts` and need the
decision as well; the overlap is charged to the same budget (the saved items it ranks, which a shared vault's
members can make many on one host; review finding Z79), and an entry past it is `overlapIsTruncated`. `commitImport` refuses without a decision for every such entry (`decisionRequired`):
`keepBoth` imports it, knowing what it does, `skip` leaves it out. The import screen lists them with the accounts
they would hide, named with their vaults, and shows every entry's hosts through `MergeHost` (ASCII, registrable
domain, reach). Duplicates are still looked for in the chosen vault only; the concern covers the other vaults. A
merge's accepted hosts are judged the same way at commit (review finding Z75): a host that would make the existing
item hide or stand beside another account, or that resembles a saved site, is refused
(`mergeNeedsConfirmation`, the preview kept) unless `MergeChoices.confirmedHosts` names it, which the screen sets
when the person accepts it a second time after a warning naming those accounts.

The duplicate screen also shows, in full, the values a merge adds with no per-field choice (other fields, tags and
the notes text; secrets behind Show), not only their labels (review finding Z67): a link or a phone number in a text
field is read as the item's own once it is there.

URLs are in that list because of what an export does with them. An entry's URL that says more than its
host is kept as a website field, and a second review found the consequence: merged by default, the
attacker's `https://evil.example/login` became a field of the bank's item, widened nothing in this app, and
was then written by every exporter among the item's sign-in URLs, beside the real password, for the next
password manager (this one included) to offer it there. So every `url` field is a choice, whether the
entry's own website or a link it carries; a link labelled "Website" inside a trusted item is a lure even
when nothing fills on it. Accepting a URL accepts a field and never a host: it stays one of the item's
websites only if its host, derived again from its text, is one of the merged item's scopes (the existing
ones and the hosts accepted by name), and is otherwise added as a plain link. The other hints by which an
imported field speaks for its whole entry (the 1PUX category, the CXF subtitle) are dropped from every
field a merge adds, so the file decides nothing about the existing item beyond the fields themselves. The
exporters' own rule above is the second barrier: an item that came to hold such a field some other way
still exports no URL for a host it is not scoped to.

**Export reports (`ExportReport`).** An export never fails over one item, and never leaves something behind
without a line: the person deletes this app's copy on the strength of the report. Beyond passkeys and moved
fields, each exporter reports a scope limited to its host or with exclusions (no
format can say so, and whatever imports the file will offer the item on subdomains), history a format
cannot hold (all of it in CXF and CSV, everything but earlier passwords in 1PUX), the archived mark (CXF,
CSV), tags (CSV), a website written as an ordinary field because the item is not scoped to its host, and
anything a field records beside its value: a security question's text and which recovery codes are used are each
named (`ExportedDetail`), since a person can type them here and would look for them in the file. Field
values that sync is keeping for the person to choose between (`Item.conflicts`, `Item.retainedValues`, §7.5)
are *written*, as concealed fields labelled "(unresolved value)" under "Unresolved values" (lines of the
notes in CSV), and reported; unresolved values of anything else (a title, the scopes, a passkey) are
counted and left out, since writing a conflicting scope as if it were the item's would be worse.

**Instructions (`InterchangeGuide`, F8.5).** Step-by-step routes for moving to and from 1Password and Apple
Passwords, as data the UI renders, with the caveats from research: passkeys do not survive CSV, Wi-Fi
passwords are left out of Credential Exchange, and an exported file is plaintext.

**Still to come (integration).** The session step (§14.1) is built. What remains is the apps' part and the
OS's: writing a file with `completeUnlessOpen` (or stronger) protection to a place the person chooses,
showing the standing warning, the screens, and the OS Credential Exchange calls. The duplicate screen must
show each of `DuplicateMatch.newHosts` and ask about it by name before it puts a host in `MergeChoices`, show
each of `MergeAdditions.urlFields` and `signInFields` with its full value before it puts a field there, and
never pre-select either; the export screen must show the `ExportReport` before the person is told the export
is complete.

### 14.1 Through the session, and the encrypted Watchword archive (as built)

`VaultSession+Interchange.swift` is where the module meets the vault's keys and write path. `WatchwordKit`
depends on `WatchwordInterchange`; the module still knows nothing of the session.

**Import is preview, then commit.** `previewImport(_:format:into:options:)` (CSV, 1PUX, CXF; the CSV variant is
read off the header) and `previewArchiveImport(_:passphrase:secretKey:into:options:)` parse the bytes, compare
the drafts with the items of the chosen vault (`DuplicateDetector.matches`) and return an `ImportPreview`: the
`ImportReport`, a summary per entry (title, kind, state, hosts, login names, and the apex hosts added beside a `www`
host, `apexScopesAdded`, from the report's `apexScopeAdded` lines: `ImportOptions.matchApexOfWWWHosts`, on unless the
person turns it off on the import screen before the file is read, applies to the other managers' formats; an
archive's scopes come back as they were), the matches and the concerns (`ImportConcern`, above); for an archive also
its identifier and creation time (`archiveID`, `archiveCreatedAt`), set only once it has opened, so they are the
values the manifest authenticated, and the restore screen shows the date: A1 can put an older archive in place of
the newest, and every archive under the same passphrase and Secret Key opens. **Nothing is written, and the
preview holds no secret**: the drafts stay inside the actor (`pendingImport`), and `lock()` drops them, as do
`discardImport()`, the next preview and the commit. Each preview and `discardImport()` advances a generation
(`importGeneration`), so a preview still awaiting the store when the person cancels, or starts another, drops its
drafts and throws `noPendingImport` instead of keeping them. The values a merge would add, with every
value in full for the duplicate screen, come from `importAdditions(preview:importedID:existingID:)` while it is
shown. `commitImport(_:decisions:)` checks every decision before writing anything: an entry that matches an
existing item, or that the preview raised a concern about, must have one (`decisionRequired`), and a merge may only go into an item it was matched with
(`unknownMatch`); an entry with no match and no decision is added. Then each entry goes through the vault's own
write path. A new item is stamped by `ItemMerge.stamped` as this device's write, its scopes checked against
`ScopePolicy`, and committed on the condition that no row has its ID (`commitItem`), keeping the history and the
creation and modification times the draft carries (which `save` would replace) and none of the file's sync
metadata (a draft has none: `ImportAssembler` builds a clean item, and `stamped` with no previous version clears
whatever a caller put there). A merge is an edit of the existing item, `DuplicateDetector.merged` computed over the
item as the write reads it, so nothing written since the preview is undone, with only the hosts and fields in
`MergeChoices`. An entry the source had in its trash (when the person asked for those) is created in the trash, in that
one write (Z73). One item fails alone (`ImportOutcome.failed`); a `lock()` during a commit stops it
(`importInterrupted(saved:)`) and the preview is gone with the lock.

**`lock()` never waits for interchange work.** Every step whose cost the file or the account's parameters set runs off
the session's actor (`awayFromSession`, each step named by `AwayWork`): a plaintext file's parse into drafts (bounded
by `InterchangeLimits`, but a 100 MB file is still seconds), an archive's parse (up to 256 MiB, with SHA-256 over it),
a plaintext export's file (every item written out, a shared vault's as its members made them), an archive's key
derivation at the iteration count in its cleartext header (up to the 25M ceiling, seconds on a phone, before anything
in the file is authenticated), its decryption and the assembly of its entries, and an export's account-password
derivation and new archive's derivation, both under this account's parameters with every key resident. On the actor
each would hold `lock()`, auto-lock and sync behind it with the vault keys resident. Each runs on inputs copied for it
and touches none of the session's state: the file's bytes, the password or passphrase, a Secret Key read for the call
(zeroised by the caller when the step returns, whatever it returns), the stored header, an export's decoded items;
what it derives or unwraps is zeroised inside it, and a plaintext file is in wiped memory before its step returns, so
one that a lock made unwanted is wiped as it is dropped. The exception is what needs the keys or the session's
generator: reading the vaults' items for an export, and sealing them into an archive. Both are on the actor, and a
lock can wait for them; their cost is linear in what the vaults hold. A parse draws its item and field IDs from a
`ForkedGenerator` (HMAC-SHA-256 in counter mode, keyed by four words drawn from the session's generator on the actor),
because the session's generator cannot cross threads and a copy of a seeded one would replay the IDs the session draws
next; an archive's salt, keys and nonces still come from the session's own generator, on the actor, with only the
derivation away (`AccountArchive.seal(…wrappingKey:salt:…)`). The lock epoch is checked when each step returns: a lock
meanwhile takes effect at once, and the call throws `locked` with nothing staged. (An unlock's derivation runs on the
actor, but under the account's own parameters and with no keys resident.)

**Plaintext export needs the account password, in the same call.** `exportPlaintext(_:vaults:password:)`
re-derives the Account Unlock Key from the password under the stored header's own KDF parameters and opens the
keyset with it, as `deleteAccount` does; there is no cached "recently verified" state. A wrong password is
`CryptoError.authenticationFailed`. It is refused while locked, a lock while it runs wins (the epoch is checked
after every suspension and once more before the bytes are returned), and the items are those of the chosen vaults
that are not deleted; records that would not open are returned beside the report (`PlaintextExport.unreadable`),
not left out silently. The standing warning is `InterchangeGuide.plaintextExportWarning`
(`VaultSession.plaintextExportWarning`). File protection is the app's: the doc comment says
`FileProtectionType.completeUnlessOpen` or stronger, a place the person chooses, never the App Group container.
The app does it so (`ExportModel`, `ExportView`). The session returns the file in zeroising memory
(`PlaintextExport.bytes` is `SecureBytes`, the exporter's array moved out of its result and wiped while it was the only
reference to its buffer; review §Z, Z83), and the model keeps that until the person saves. It is then written by the
app itself, one copy made straight from protected storage and wiped once written, into the **staging folder**
(`StagingFiles`: one fixed, backup-excluded folder, `<temporary directory>/Watchword Staging/`, with a sub-folder per
file), with the class of an `export` (§6), and handed to the system's file mover, which moves the file
where the person chooses. The staged copy is removed when the mover is done, on cancel, when the screen closes and at
every lock; and the whole folder is swept independently of any model's state at launch (before the session is built,
and at the first window's start only: a second window must not delete the file another window's mover is presenting,
review finding Z99), at every unlock, at every lock (`StagingSweeper`, on the lock signal) and at termination (macOS
`applicationWillTerminate`, iOS `willTerminateNotification`, which also fire the lock signal so every screen model
drops what it holds). A process that dies with the mover up (a crash, a force quit, a jetsam kill, power loss) leaves
the file until the next launch, with its protection class on iOS, and none asked for on macOS (§6); no later than that
(review §Z, Z80, Z90). A lock that lands while the mover is up (the idle auto-lock included: no activity is recorded
while the system's sheet is up) removes the file under it, and that save fails: the person exports again after
unlocking. The sweep also removes the `Export-<UUID>` folders earlier builds staged in, and only those: exactly that
name, a real directory holding one regular file (an unsandboxed build's temporary directory is the user's; review
finding Z129). The staging folder's own path is not trusted: anything at it but a real directory (a link, a file) is
removed and the folder made again, without intermediate directories, before anything is written (Z129). What the exporters build on the
way (the CSV or JSON text, the ZIP's parts) is ordinary memory and is not wiped, like every decoded item's `String`s
(SEC4, D5). Not `fileExporter` with `FileWrapper.fileAttributes`, which says nothing about what the exporter stages.
Where the mover copies rather than moves (another file provider), the copy's protection is the provider's. No class
is asked for on macOS (§6): the file is as safe as the folder the person picks, which is why the warning
says not to pick a synced one. The screen models also drop the export's bytes, the merge review and typed passwords on
every lock, from `VaultSession.lockEvents()` rather than from views going away (review of the account screens, findings
5 and 6).

**The rule for a staged file** (`StagingFiles`, a port of the core's, and `FileStagingFiles`; ADR 0012, D1). It exists
only as this says, on every path:

- *It is created, never opened.* The folder is a real directory of the app's own or is made again; the sub-folder is
  created without intermediates and the file exclusively, so whatever was planted at either path makes the call throw
  and nothing is written through a link (`writeExclusively`, the one write).
- *It is never less protected than its purpose says, not for a moment.* The screen model names a purpose, `export` or
  `emergencyKit`, never a class. Each directory and the file are named to the `FileAttributePolicy` before they exist
  (§6), and the sub-folder is out of backups before the file is in it. An attribute that cannot be set makes the call
  throw.
- *A failure is heard and leaves nothing.* Preparing the folder, drawing the PDF, creating or writing the file: each
  error reaches the screen, which says that nothing was saved, and the sub-folder goes with what was written of the
  file. The export's bytes stay for another try; the PDF is drawn again.
- *It goes at the first of these*: the mover is done, was cancelled, or its screen closed (`remove`, that file alone);
  a lock, an unlock, termination, or the next launch's first window (`sweep`, everything). A sweep is by the folder's
  fixed name, so it needs nothing that a dead process knew. Removal is best effort, as the next sweep is behind it.
- *Its bytes are borrowed.* The implementation reads them once and keeps no reference; whoever made them wipes them
  when done, an export at `discardFile`, the PDF as soon as `stage` has returned or thrown.

`StagingFilesContract` holds every implementation to it, and "Adversarial: staging files" runs what faces A8.

The plaintext exporters leave out only the person's own trash (`Item.isTrashedByPerson`, `trashedItemOmitted`); an
item sync left in the trash is nobody's discard and is written as a live item, with `syncTrashExported`, since the
report is what a person moving away reads before deleting this copy (review §Z, Z87; X4 for restore).

**The Emergency Kit goes the same way (PRD F5.1).** `VaultSession.emergencyKit(password:)` re-derives the account
password in the call, as an export does: the Secret Key is the one secret that still matters once the device is
back with its owner, and whoever holds the unlocked app, quick-unlocked or not, must not read it out (review §Z,
Z86). `unconfirmedEmergencyKit()` shows the kit the person has not yet confirmed saving again without asking twice,
only while the account records no confirmation and the session's keys were opened with the password (creation,
enrolment, a password unlock); otherwise `accountPasswordRequired`, and the vault opens. `EmergencyKitModel` asks for
the password from Settings, and offers the confirmation there while the account records none, so a person who only
quick-unlocks can still confirm the kit (review finding Z131); and stages the PDF as an `emergencyKit` (`complete`
on iOS, §6) for the file mover. `EmergencyKitDocument.pdf(for:)` hands the page over in `SecureBytes`, having zeroed the
buffer it was drawn into in the object itself (`SecureBytes(wiping: NSMutableData)`), and the model zeroises that; the
staged copy goes like an export's, and nothing holds the PDF in a view's state. The kit and the screen say to print it
or keep it on a device of one's own, never in a synced folder (`EmergencyKitText.storageWarning`): saved beside the
vault's ciphertext and archives, it would leave the password as the only barrier against A1 (ADR 0008). Core Graphics,
Core Text and Core Image keep copies of their own while drawing, the kit's Secret Key and setup code are `String`s, and
the system keeps what it likes of a written file: nothing here can wipe those (review §Z, Z84). A lock can land after
the session's last epoch check and reach the screen model before the call returns there; `EmergencyKitModel` and
`ExportModel` count the locks they hear and keep nothing from a call a lock overtook (the export's bytes are wiped;
review finding Z127).

**The encrypted Watchword archive (PRD F8.4; ADR 0008).** A versioned, portable, whole-account backup that only
Watchword reads, made of the vault's own envelope format (`AccountArchive` in `WatchwordCrypto`):

```
magic "WWAR"  formatVersion u8 = 1
archiveID 16  accountID 16  createdAt u64
kdfAlgorithm u8 (1 = PBKDF2-HMAC-SHA256)  iterations u32  salt (u16 length)
wrapKeyID 16  archiveKeyID 16
wrappedKey (u16 length)   the archive key under AWK           kind 9, schema 1, record = archiveKeyID, vault = archiveID
entryCount u32
── header ──
manifest (u16 length)     SHA-256(header) ‖ SHA-256(entries)   kind 9, schema 2, record = archiveID, vault = accountID,
                                                              version = entryCount
entries                   entryCount × (entryID 16, envelope (u32 length))
                                                              kind 9, schema 3, record = entryID, vault = archiveID,
                                                              version = position (from 1)
```

The archive key is fresh for each archive and wrapped under a key derived from a passphrase the person chooses for
the archive (at least ten characters) **and the account's Secret Key**, as 2SKD combines the account password with
it, under its own info strings and salted by the archive ID:

```
salt' = HKDF-SHA256(ikm: salt, salt: archiveID, info: "WW-archive-salt-v1")
Kp    = PBKDF2-HMAC-SHA256(NFKD(passphrase), salt', iterations)
Ks    = HKDF-SHA256(ikm: SK, salt: accountID, info: "WW-archive-2SKD-v1")
AWK   = HKDF-SHA256(ikm: Kp ‖ Ks, salt: archiveID ‖ accountID, info: "WW-archive-key-v1")
```

**The file.** A backup is saved as `Watchword Backup <date>.watchwordbackup`. Both apps declare the type
(`com.benchside.watchword.backup`, conforming to `public.data`; `UTExportedTypeDeclarations` in `Apps/project.yml`,
the identifier and extension being `ExportKind`'s constants, which a test holds to the spec), so the system names
the file a "Watchword Backup" and the restore screen's picker offers backups only. The type is exported and never
handled: the apps register no document type (`CFBundleDocumentTypes`), so opening a backup from Files, Finder or a
message does not start Watchword, and the only way a file reaches `AccountArchive.parse` is the person choosing it
on the restore screen (owner decision, 2026-11-17: the convenience was not worth an entry point any app, page or
sender could use). A backup whose extension was changed is not offered until it is renamed.

Why the Secret Key and not the passphrase alone (ADR 0008): the likeliest place for a backup file is the cloud drive
the vault syncs through, adversary A1's. The account's ciphertext there resists offline guessing because of the
Secret Key; an archive protected by the passphrase alone would be the one object beside it that A1 could guess at.
The price is that restoring an archive needs the Emergency Kit, which restoring an account needs anyway. The
iterations are the session's (`KDFStrategy`: calibrated, at least the floor).

Each entry's plaintext is a type byte and its content: `1` a vault (its ID and name, so an import can say which vault
an item came from; the name's UTF-8 cut to 1,024 bytes at a scalar boundary, so it always decodes, and an entry
that does not parse is listed as skipped), `2` an item exactly as `ItemCodec` stores it, history, trash, archived mark and unresolved
values included. `exportArchive(vaults:passphrase:password:)` requires the account password like a plaintext export
(someone holding an unlocked device must not be able to take the vault away under a passphrase of their own). An
archive this app wrote must restore, so a restore is not held to the limits of another app's file
(`InterchangeLimits.standard`) but to `InterchangeLimits.archive`, sized to what the vault and the format accept: the
format's 200,000 entries, the vault's 1 MiB item payload, 16,384 parts in one item, one field for every 64 bytes of
the largest archive (no field `ItemCodec` writes is shorter), and 1 GiB stored over the whole archive. Whatever a
restore would still not bring back is found when the archive is made: `exportArchive` runs the items through the
restore's own assembler off the actor (`ArchivedItems.restoreCheck`, `AwayWork.archiveRestoreCheck`) and returns it
(`ArchiveExport.restoreCheck`), and the export screen lists it before the person relies on the file (review §Z,
Z82). The restore screen offers the archive's trash, which is otherwise left out and reported. Those limits are for
an archive opened with this device's own Secret Key. One opened with a Secret Key typed from a Kit (a restore into a
new account) may be one A7 sealed under an account of its own and handed over with its Kit, which the code cannot
tell from the person's own: it keeps the format's item count and the per-item bounds, and has the import-wide
budgets of another app's file (`InterchangeLimits.archiveOfAnotherAccount`: 512 MiB stored, a million fields,
100,000 scope derivations, 32 URLs an item; review finding Z128). The restore check says when this account's archive
would not restore into a new account under those budgets (`limitReachedInAnotherAccount`).

**Reading one checks everything before decrypting anything.** `AccountArchive.parse` bounds the file (256 MiB),
the entry count (200,000, and against the bytes that could hold it, before anything is allocated), every length,
the creation time, and the KDF parameters on both sides (the floor against a downgrade, the ceiling against an
archive that turns a restore into a hang, `KDFParameters.validate`), and checks every envelope's kind, key and
authenticated data against its place: an entry moved to another position, relabelled with another entry's ID or
taken from another archive, and a header relabelled with another account, all fail here, before any key is
derived. Then `open` derives AWK, opens the archive key (a wrong passphrase, a wrong Secret Key, and a header
altered in any field the key depends on, all fail as one `CryptoError.authenticationFailed`), opens the manifest and
compares its digests with every byte of the header and the entries, and only then decrypts the entries, in order,
handing each plaintext to the caller and zeroising it as soon as it is decoded. Sealing likewise asks for one
entry's plaintext at a time. Every `SecureBytes` is page-rounded (16 KiB on arm64 Darwin), so holding them all
would cost the entry count times a page, about 3 GiB at the format's 200,000-entry limit; held one at a time, a
restore's memory grows with the items it decodes. A truncated, extended, reordered or spliced archive that got that
far fails at the manifest, as the same error.

An archive names its account in the clear. `previewArchiveImport` with no `secretKey` uses this account's Secret Key
and refuses an archive of another account by name (`archiveFromAnotherAccount`), so the person can be asked for that
account's Emergency Kit; given one (a restore into a new account after the old one is gone), it uses it. Either way
the items are hostile input (A7: whoever hands over an archive and its Kit chose every byte) and go through
`ArchivedItems.importEntries`, the archive's road through `ImportAssembler`: fresh item and field IDs from the
injected generator (an earlier version's field keeps the new ID of the current one), the caller's vault, every
scope checked again (`ScopeDerivation.validated`: the normaliser must give back the same host, then the plain-name
rule and `ScopePolicy`; subdomains stay included only where the derived scope includes them, exclusions are kept,
and a refused scope is kept as a website field and reported), one-time passwords through `OTPParameters`,
passkeys through `PasskeyCredential`, the import's budgets (history fields count) and the stored-size bound, and no
sync metadata. Values sync was holding for the person to choose between come back as fields labelled
"(unresolved value)" and are reported (`unresolvedValuesKept`): a field's other text, another title, another set of
scopes' hosts (as `url` fields without `InterchangeMeta.websiteType`, so text and never a scope or an exported
website) and other tags; only flags (archived, trash, exclusion, field order), which settle to the value shown, and
passkeys are counted as omitted (`unresolvedValuesOmitted`). Only the person's own trash is trash on restore
(`Item.isTrashedByPerson`): an item sync left in the trash (kept after a deletion that had not seen it, trashed
without seeing every edit, or over a concurrent restore) comes back live, with `restoredFromSyncTrash`, because
restoring it as trash would make it the person's and the 30-day purge would remove it, and skipped as
`trashedAtSource` the report would call it the person's (PRD F1.5, F7.7). An entry that is neither a vault nor an
item that decodes is listed as skipped. Everything else a Watchword item holds is kept: every field's kind, label and
metadata, the whole history, the times, the archived mark and the exclusion from suggestions. What an archive does
not restore is the vaults themselves: the items of every archived vault go into the one vault the person chooses,
each listing the vault it came from (`ImportEntryReference.container`).

Known-answer vectors for the derivation (one of a passphrase that NFKD changes, a precomposed "é" and the U+FB01
ligature, so a missing or different normalisation fails), and a whole archive written by an independent Python
implementation of this section (fixed keys and nonces), are in `AccountArchiveTests`; the archive is also the seed of the `archive`
fuzz target. The adversarial areas are "encrypted Watchword archive" and "interchange through the session".

## 15. Module and target layout

```
Package.swift (SwiftPM, tools 6.2, Swift 6 language mode)
  Sources/WatchwordModel        pure data types, Codable/CBOR, scopes, fields
  Sources/WatchwordMatching     host normalisation, scope scoring, shadowing
  Sources/WatchwordGenerator    password / passphrase / PIN generation, entropy
  Sources/WatchwordEnvelope     envelope format, AAD context, KDF parameter validation
  Sources/WatchwordCrypto       2SKD, keyset, vault keys, HPKE wrap  (CryptoKit)   [milestone 1, done]
                                encrypted Watchword archive (§14.1)                [milestone 7]
  Sources/SecureMemory          SecureBytes (only unsafe code)                      [milestone 1, done]
  Sources/CSQLite               module map over sqlite3.h, for Linux builds only    [ADR 0012; no code]
  Sources/WatchwordStore        record-store port, in-memory store                 [milestone 2, done]
                                the band engine's rows beside it (§6.1)            [ADR 0011, change 2; not wired in]
  Sources/WatchwordSync         change log, merge, SyncTransport protocol          [milestone 3; its services below]
  Sources/WatchwordAutoFill     credential provider request model, TOTP, passkey
                                authenticator, identity planner (§9.2)             [milestone 5]
  Sources/WatchwordSharing      membership chain, verified contacts, invitations,
                                vault sharing codes (board port), key grants,
                                rotation plans                                     [milestone 4; protocol core
                                                                                    and session wiring done;
                                                                                    transports, UI open]
  Sources/WatchwordHygiene      HIBP clients, scan schedule, strength estimator,
                                reuse, report, HygieneEngine                       [milestone 6; adapters, UI open]
  Sources/WatchwordInterchange  CSV, 1PUX and CXF import/export, ZIP reader,
                                DEFLATE inflater, import mapping, instructions      [milestone 7; session wiring
                                                                                    done (§14.1), apps open]
  Sources/WatchwordKit          VaultSession façade, UnlockPolicy, AutoLockPolicy,
                                ports (KeychainStore, BiometricGate, WallClock)     [milestone 2, done]
                                AutoSyncDriver                                      [milestone 3; not in the app]
  Sources/WatchwordPresentation the apps' screen models over VaultSession: vaults,
                                sharing, devices, trash, quarantine, security
                                report, import, export, unlock, the item editor,
                                an item's history, wording; BreachCheckDriver;
                                the AutoFill extension's screen (§9.3) (portable)   [milestones 3-7]
  Sources/WatchwordCommonServices
                                the services every platform has: SQLiteRecordStore  [milestone 2, done]
                                SQLiteSyncStateStore, FileSyncTransport,
                                FileSyncStoreMarker                                 [milestone 3]
                                SQLiteSharingStore                                  [milestone 4]
                                FileDeviceLocalStore                                [milestone 6]
                                FileStagingFiles (§14.1)                            [milestone 7]
                                the FileAttributePolicy port (§6)                   [ADR 0012]
  Sources/WatchwordAppleServices
                                Apple adapters: SystemKeychainStore,
                                LocalAuthenticationGate, Emergency Kit PDF          [milestone 2, done]
                                CloudKitTransport, CoordinatedFileSyncTransport     [milestone 3; not in the app]
                                URLSessionTransport (§13.8)                         [milestone 6]
                                AppleFileAttributePolicy, ProductionComposition     [ADR 0012]
  Sources/WatchwordLinuxServices
                                for tests alone: NoFileAttributePolicy,
                                CorelibsURLSessionTransport, EmulatedKeychain       [ADR 0012]
  Sources/WatchwordTestSupport  seeded/broken generators (milestone 1); fakes for every port and
                                scenario builders as the ports arrive
  Sources/WatchwordCommonServicesTestSupport
                                the file-attribute contract and recorder
  Sources/WatchwordAppleServicesTestSupport
                                the fake CloudKit database
Apps/ (Xcode project generated with XcodeGen from project.yml)
  Watchword (iOS/iPadOS), Watchword (macOS), AutoFillExtension (iOS), AutoFillExtension (macOS)
  AutoFill                      the extension's adapter; AutoFillUI its views, compiled into the apps too
Fuzz/ (a package of its own, depending on this one by path; nothing in it reaches an app)
  Sources/WatchwordFuzz         libFuzzer targets for the parsers that read hostile bytes   [milestone 7]
  Corpus/<target>               committed seed inputs
```

The layout above is the tree as built, in the layers of ADR 0012 (`adr/0012-platform-ports-and-linux-ci.md`): the core,
from `WatchwordModel` to `WatchwordPresentation`, which depends on no service (the few effects it still performs without
a port are the ADR guide's "Gaps in the tree today"); the service modules over it, `WatchwordAppleServices` over
`WatchwordCommonServices`, and beside it, for tests alone, `WatchwordLinuxServices`; and `Apps/`. `SecureMemory` is
under all of them, and the test support is in no product. `assert-no-dependencies.sh` holds the manifest to it and
`assert-portable-core.sh` the sources (`07-supply-chain.md` §2). The two transport ports, the network, file-attribute
and staging ports, every port of the stores (records, sync state, sharing state, verified contacts, device-local
records, the marker of stores seen) and the Keychain, biometric and device-key ports have a shared contract that every
implementation is tested against, or is listed with the reason it is not (`mise-tasks/test/contract-runs.txt`). The real
Keychain's runs only signed, on a developer's Mac (`mise run app:test-keychain`), and what takes a person or a state of
the device is a manual case. The apps get their production services from one factory, `ProductionComposition`, and make
none themselves.

Ports (protocols) injected into the core: milestone 2 has `RecordStore`, `KeychainStore`, `BiometricGate` and
`WallClock`; randomness is an injected `RandomNumberGenerator`. The device registry adds
`DeviceKeyStore` (this device's signing key:
`KeychainDeviceKeyStore` in software, `FakeDeviceKeyStore` in tests, a Secure Enclave adapter to come). Milestone 3 adds `SyncTransport`, `SyncKeyring`, `RecordMerger` and `SyncStateStore`,
with `InMemorySyncTransport` and `InMemorySyncStateStore` in the module and the fakes
(`FakeSyncKeyring`, `FakeItemMerger`, `SyncTestClient`, `SimulatedServer`) in `WatchwordTestSupport`; the
production keyring is `VaultSession` (an `ItemSealer` for the shared `ItemRecordMerger`) and the production state
store `SQLiteSyncStateStore`. Production adapters live in the package (`WatchwordCommonServices`,
`WatchwordAppleServices`) rather than `Apps/`, so the strict build, the unsafe tripwire,
lint and `swift test` cover them; `Apps/` holds only UI and OS glue. The screens' logic lives in the package too:
`WatchwordPresentation` holds a main-actor, `@Observable` model per account screen, over `VaultSession` and portable
modules only, so `swift test` runs it on Linux against real sessions; the SwiftUI views in `Apps/Shared` lay a model
out and pass taps on. A model decides nothing about security: every refusal is the session's, and the model words it
(`ErrorWording`, `SyncSummary`).

**A pushed screen's value is equal from one redraw to the next.** The screen that pushes another writes it in its own
body (`NavigationLink`, `navigationDestination`), so each redraw of the one makes the other's value again. That value
holds only what is itself the same each time: identifiers, models that already exist, and the app's one `ScreenContext`
(`AppModel` makes it once, since it holds closures). It makes no model and takes no closure or modifier where it is
pushed; its model is made by `MadeOnce` (`Apps/Shared/SharedComponents.swift`) when the screen is first drawn. When the
invitation screen made its model in its initialiser, it and the vault screen could redraw each other a hundred times a
second and more, and answer nothing, for 8 to 161 seconds (`04-test-plan.md` §5). That a new value redraws the pushed
screen is what the logs show; that it also redraws the screen that pushed it, which closes the loop, is inferred: the
navigation stack is the likely cause. Sheets still make their models in their initialisers: they too are made again at a
redraw, but no sheet has been seen to redraw what is behind it. `test:scripts` checks the pushed screens.

Some of them hold a rule of their own:

- **The Trash screen** (`TrashModel`, PRD F1.5) lists every trashed item this device can read, with no field's value.
  It gives a date only to an item the purge will take (`Item.isTrashedByPerson`, in a vault that may be changed from
  here, `writeRefusal(inVault:)`) and says why any other stays: kept after a deletion, changed elsewhere, its vault
  deleted (it can then be deleted and not restored), or a vault nothing may be changed in. An item leaves by Restore or
  a confirmed Delete Permanently, each of the version shown (§7.6): one that changed since is listed again. Items that
  could not be read are counted, and the trash is then not called empty.
- **The item editor** (`ItemEditorForm`, `ItemEditorModel`; PRD F1.2).

  > It writes what the person changed, to the place it was read from, over the item they were shown, and nothing else.

  *One way out.* A form is rows, each holding the place its field was read from, so what was edited is said without
  asking whether a field ID is unique (a vault reads no item with one twice, `ItemMerge.canonical`). What the person
  changed is `ItemEdits`, by field ID and kind, and the item saved is that applied to the item opened. Nothing unchanged
  is trimmed, sorted or encoded again; with nothing changed, nothing is written. The websites are read back only when
  their text was edited, because the text says less than the scopes do; a host still named then keeps every scope the
  item had for it. A `url` field never becomes a website.

  *A field's life.* Its kind is chosen when it is added and never after. It leaves by one act that names it; emptying
  its value leaves it. The person is asked first, by its name (`ItemEditorModel.remove`), but for a new row left empty.
  A row added and left alone adds nothing, and one that has a name or a question and no value is refused, beside the
  row, not dropped. A new item starts with an empty user name and password; so does one with no field at all. With
  several passwords the first says that AutoFill uses it, and a first one that is empty that AutoFill fills none
  (`ReleaseGate`); neither is said of an item AutoFill never offers.

  *A part in conflict* (F7.6) is shown and not changed: the title, the websites, the tags, the AutoFill switch, a field.
  An edit of it would settle the conflict for the value on screen and move the other to `Item.retainedValues`, which no
  screen shows. The row says so, and the choice is on the item's screen, where a list of recovery codes
  in conflict is not marked either before it is made (`ItemDecisionModel.mayMarkCodes`; the session refuses it too).

  *What a kind asks for.* A one-time code is typed as a setup link or a key and stored as the link
  (`OTPParameters.canonicalURI(from:)`, which an import uses too); what is refused is said in fixed sentences, since the
  text can be the key. One stored that makes no code is kept until it is changed. A security answer has its question
  (`Field.questionKey`). In a list of recovery codes the marks follow their codes, compared by bytes
  (`Field.replaceRecoveryCodes(with:)`): a code taken out takes its mark with it, and a new one is unused. A changed
  password loses a site's report that the old one was no longer used, and keeps when that site last reported (§9.2).
  A tag is trimmed as an import trims one, and added once whatever its capitals (`EnteredText.tag`).

  *White space.* What a person types or pastes is trimmed by the core's own lists, never by Foundation's, which are each
  platform's own. A website typed for an item loses spaces of any width at its ends (`EnteredText.trimmedOfSpaces`): the
  space bar of a Japanese input method types U+3000. What shows as nothing is not trimmed (`05-anti-phishing.md` L4):
  a website with a U+200B is refused, and the message says that it has a character that cannot be seen. What a host may
  hold and shows as nothing (U+FE0F, which is part of an emoji's name) is asked about, by its ASCII form, before it is
  added, unless what remains without it is a site already saved: then it is added unasked. Such a scope matches
  nothing, asked about or not, since the page's own host is read without the character. A website with a space inside it
  is refused as that. A host from a file loses ASCII white space alone (`EnteredText.trimmed`). A vault's name, a Secret
  Key and a sharing code, which are read or compared exactly afterwards, and text that is only shown or warned about,
  lose white space of any kind (`EnteredText.trimmedOfAnySpace`).

  *Bounds* are on what is typed here: 16 KiB a value, 1 KiB a name, a question or a tag, 100 fields and 100 tags. What
  was longer already is kept, or shortened, and never cut. An item that is full, history included, says so.

  *Secrets.* A secret is typed in a secure field unless it is revealed (`RevealedSecrets`), and one with a line break is
  in a control of several lines and there only while revealed, since no secure control has more than one line. Copy
  beside it goes through the app's clipboard (F5.6). **Residual:** while a secret is revealed its text can be selected,
  and the system's own Copy puts it on the clipboard with no expiry and for the person's other devices too; we know of
  no SwiftUI setting that takes that Copy away from a field that can be typed in. Writing Tools are off for everything
  typed here on iOS 18 and macOS 15 and later; the setting does not exist before them.

  *Typed exactly* (`EditorRow.isTypedExactly`). What a machine compares, and every secret, is stored as it was typed,
  character for character: user names, emails, passwords, setup keys, recovery codes, security answers, PINs, API keys,
  phone and account numbers, web addresses, hidden text and the item's websites. Autocorrection is off for all that is
  typed but the title; smart punctuation is another setting, which makes `--` a dash and straight quotes curly ones,
  and a site then refuses the password. SwiftUI has no control for it.
  - On iOS these fields ask for the keyboard for an email address: Apple documents that smart dashes and quotes, where
    an app sets nothing, are "disabled for email address and password keyboards", and that the smart insertion and
    deletion of spaces is off for the same two
    ([dashes](https://developer.apple.com/documentation/uikit/uitextsmartdashestype/default),
    [quotes](https://developer.apple.com/documentation/uikit/uitextsmartquotestype/default),
    [spaces](https://developer.apple.com/documentation/uikit/uitextsmartinsertdeletetype/default)). Nothing of the kind
    is documented of the keyboards for ASCII or for a web address, which we therefore do not rely on. A keyboard type is
    no filter: a letter this keyboard does not offer can be pasted. Whether an iPhone lets the person switch from it to
    a keyboard for another script is not documented where we looked, and is tried by hand
    (`manual-tests/item-editor.md`).
  - On macOS a box of several lines is AppKit's own text view with each substitution off (`SeveralLinesField`). A field
    of one line has no setting in SwiftUI, and we know of no document that says whether it substitutes:
    `ItemEditorTests` types two hyphens and both kinds of quote into a shown password and into recovery codes, on both
    platforms, and reads them back.
  - Notes, names, tags, questions, dates and plain text are for people to read, and keep what their keyboard does.

  *Saying why nothing was saved.* One line under the form, always in view, names the first row to put right, or says that
  the item changed or is gone (`ItemEditorModel.notice`); it is computed from the form, so it goes once the row is right.
  What to do stands beside the row, or at the top. It is announced each time a save was refused: to someone who does not
  see it, Save would seem to have done nothing. A box is named, for someone who hears it alone, by its row's kind and
  number (`ItemEditorForm.spokenName`). Where two rows have one name, the second has a number after it
  (`ItemEditorForm.rowNames`), in its caption, its buttons, the question before it is taken out and this line.

  *Where the person types next.* A box that appears because the person asked for it takes the focus: the name on
  Rename, and on Add Field the value, or the question of a security question. So does the Secret Key's on the unlock
  screen, which appears beside a password that stays typed. The box asks for it itself, in a view update after the one
  that made it (`TakesFocus`, by `onAppear`). In the same update SwiftUI can drop the request without a word, and what
  is typed next goes where the focus stayed: 20 of 228 renames on macOS did that, and 7 of 60 asked for once the box
  had been laid out. Asked for as it is now, none of 325 renames and additions on macOS did, 65 of them of a name
  whose box was open already, and none of 80 in the iOS simulator. This rests on those counts, since SwiftUI documents
  no order for it. The Secret Key's box was never seen to miss, on macOS before (115) or since (119), or in the iOS
  simulator since (53); there the key would be typed after the password, unseen.

  *A yes outlives its question.* A dialog closes once its button's action has run, and the view may tell its model so
  before a task that action started has begun; SwiftUI promises no order. So the answer about a look-alike host is taken
  in the button, before anything is awaited (`acceptHosts`: the draft asked about and the hosts named), and the closing
  question takes back no yes. It is good for one save, and a lock or another save drops it (Z294).

  *Closing.* Cancel closes at once when nothing was changed, or once the editor can save nothing more and has said so;
  otherwise it asks (`mayClose`). A swipe down does not close the editor while something was changed: SwiftUI lets a
  sheet refuse the swipe and does not say that one was tried, so it cannot be what asks. From Save on neither closes it
  until the save was refused (`mayCancel`): what they closed would be saved all the same. Nor does the form take a
  change meanwhile (`mayEdit`, asked by `ItemEditorModel.form` itself, so by no control on its own): the save has its
  draft, the screen closes on it, and what was typed since would be gone without a word.

  *When the item changed elsewhere* the save is refused (§7.6), and the editor reads the item and goes on from it
  (`ItemEditorForm.reopened(on:opening:)`).

  > A change made over an item that has changed since reaches it only where nobody else touched that part, or where the
  > person says so having been shown what it replaces. Of what they made of one part, the newest is what they mean: an
  > earlier change never goes in by itself over a newer one. What they said to leave out is not saved by that press of
  > Save, whatever path the save takes. What is saved is a draft made from the item as it is now.

  - *Nothing a person could see is different* (a merge, a vault sealed again, a flag of AutoFill's own): what the form
    says is put on that version and saved, once for each Save. What is listed beside the form is not judged again there,
    although it may fit by now: the person has said to leave it out. If that save is refused too, the editor opens
    again.
  - *Otherwise it opens again on the item as it is now*, says so at its top, and saves nothing until the person presses
    Save. A change that fits is in the form as if typed there. It fits where the part is as the person saw it: the
    title, the notes, the websites with their reach and exclusions, or all that is shown of a field, which is found by
    its ID and kind. A tag, the AutoFill switch and an added field always fit, the added ones in the order the person
    gave them, and an order of the item's fields does where those are the same ones in the same order. What the item
    holds already is done, and not mentioned. It is kept, though: a later version of the item may be without it.
  - *What does not fit is listed at the top* (`UnappliedChange`, `UnappliedDisplay`): what the part would be with the
    person's change, what the item has now, both as anything of the item is shown, and a button for each thing they
    typed that gives it back whole and is named for what it gives: Copy Mine for a value, Copy My Key for a one-time
    code, which is shown as its code, Copy My Question and Copy My Name. A passkey gives its name only. A field has the
    name and number its row has below. **Use Mine** puts in the parts they changed and no others; for a field that is
    gone it adds a new one, with a new ID. **Remove It** takes out a field that changed since they removed it. **Add
    Mine Below** adds to the notes the lines they added or changed. Each says that it was done, since what it changed is
    further down. None is offered once they changed that part again, in this form or an earlier one (the entry is then
    what they made before, to copy; moving only the fields they added is a change of the order too), for a part in
    conflict, for a passkey that is gone, for an order of fields that are not the same ones any more, for a field that
    is gone and had no value, or where there is no room; the entry says why. In a conflict the item's screen offers the
    person's own value only where another device wrote the same, so the entry says to copy it first.
  - *It stays listed* until it is used, is made true by hand, or the editor closes. If the item changes again, every
    change is judged against what the person saw when they made it, the newest of each part first, those the item held
    included. So an item that changes twice ends as had it changed once, and none is lost or listed twice. Save asks
    before it leaves any out, and Cancel counts them as changes. The yes is taken in the button, and the save starts
    once that question is no longer asked (`mayLeaveOut`): it can have one of its own, about a look-alike website, and
    SwiftUI does not say what becomes of a question asked while another is.
  - *A form opened again is another form* (`opening`). Its number is in the ID of every row and entry, because the same
    place can now hold another field: a secret shown before shows no other one after, and a question asked about a row
    is about that row or none. The parts that are no row, such as the notes, are written under the same number
    (`ItemEditorModel.change`): a box of the form before can still hand over its text.
  - The work is linear in the fields, the tags and the lines, but for the lines two notes have in common, which has the
    bound a merge has (`NoteText`): past it, all between the start and the end they share is taken as added.

  *When it can save nothing more* (`ItemEditorModel.Ending`): the item is gone, is in the trash, or changed and cannot
  be read. It says which, that nothing was saved and what to do, and gives back everything typed, secrets hidden until
  asked for, and never a passkey. A lock drops the draft, and what a save found is not kept if a lock came between
  (Z188). Every change of the form is activity for auto-lock (§5). On iOS leaving the app locks it, so the one-time
  code's row says to copy the key first.
- **An item's earlier versions** (`ItemHistoryList`, `EarlierVersion`, `EarlierField`; PRD F1.4), in a sheet opened from
  the item's screen.

  > It shows what the item's history holds and says what it does not. Put Back is the edit the person would make by
  > typing one old field again: one field, over the item they are shown, saved as any edit is.

  *One field at a time.* A whole old version would take back every change made since, those the person had forgotten
  too. So nothing else of the item changes, no website is ever added (a version records none), and no sync metadata is
  written but what `ItemMerge.stamped` makes of the edit. The session decides as for any save: an item that changed since
  it was shown (`versionConflict`, §7.6), a vault this device may not write in, a full item.

  *What it takes with it.* A field that is still in the item takes the old name, value and question, by the function the
  editor applies an edit with (`ItemEdits.apply`); a site's report of the password there now goes, and when that site
  last reported stays (§9.2). One that was taken out comes back whole, under its own ID, where the item's order still has
  it. A past password that a file gave (alone in its entry, version 0) is an earlier value of the item's one password;
  with several it is added, since nothing says which it was of.

  *Which recovery codes are used*, on the screen and once put back:

  > A mark anywhere in the item counts: in the item as it is, in any version, older ones than the one shown included, in
  > a conflicting or a retained value. Codes are told by their bytes, equal ones of a list in order. The one mark that
  > does not count is one taken back in place: the item's list of the same ID holds the code now, unmarked, and every
  > version since the mark held it too, both those with a later date and those with a higher number.

  Two neighbours in a merged history need not follow from each other: a device that had not heard of the mark adds an
  entry without it, later than the one that has it. So a version that lacks a mark shows nothing by itself, and a code
  that is no longer in the item keeps its mark. Date and number are both asked because a device's clock can be wrong and
  a move to another vault starts the numbers again. What cannot be told goes to "used", since trying a code that is good
  costs nothing and relying on one that is spent can lock a person out. The costs: a mark set by mistake and taken back
  counts again once the code leaves its list, or where a version between lacks the code; and another member can make a
  code look used, as they could by marking it. So the item can show a code unused that a version shows used and
  "Different now", and Put Back marks it: a code typed in again, one whose list was away for a while, or one that a
  retained value marks although the list that replaced it does not. The list of versions, which compares two versions as
  they are stored, may then name no change. The screen says that the mark is from elsewhere in the item.

  What remains: a mark the person did not keep when they chose the other of two conflicting lists, even where an earlier
  version still has it, since nothing here tells that choice from a mark taken back in place; and a code spent, taken
  out and typed into the same list again after a move, on a device whose clock was behind, where date and number both
  mislead.

  *What is not put back*, and why, stands beside the field, and `putBack` asks again: what is the same now or was empty
  then; a field in conflict, which an edit would settle unasked, as in the editor; a passkey that is in the item, whose
  difference is its site's and nothing here could show; another passkey, or a field of another kind, under the ID it
  had (a passkey is the one it was by its credential ID, site, user handle and key); one too many (100 fields, 8
  passkeys); anything of an item in the Trash.

  *What is not claimed.* Conflicting and retained values were not replaced by anybody and are not listed. No device is
  named: `ItemHistoryEntry.writtenBy` says who recorded the entry, which after a move, an import or a restore is not who
  made the change. PRD F4.5's "attributed in history" is not built and lands with ADR 0011: it needs an entry to say who
  made the change, and until it does the screen names nobody. The time is that device's word, or the file's for an
  imported password, and one no calendar shows is called unknown. A version cannot be deleted, and the screen says that
  they are kept as long as the item is. It also says that an earlier title, website, tag or note is not kept: a gap
  against F1.4.

  *Bounds.* Another member can have written the history. Versions are listed 50 at a time, each compared with the one
  after it alone, with at most three names; a version is read once for its screen, and with recovery codes in it the
  item's lists are read twice, once by date and once by number, whatever the others hold. A history can hold any number
  of fields of one ID, so a comparison costs what the older field holds, and what has to be read out of the field that
  has that ID now is read once (`FieldText`). The list grows by what is put back, so the row
  whose screen is open stays in it. What is revealed is kept under the field itself (`EarlierField.RevealID`), so what
  takes its place is never shown for it.
- **What a screen shows of a field** is one function of its kind (`FieldDisplay`), which the item's screen, the editor
  and the choice between conflicting values (`ConflictDisplay`) all ask, and the import's merge screen for a passkey. A
  passkey is its site, its user name and its date, and its stored value, the private key, is never shown or copied. A
  one-time code is its code, hidden until asked for, computed from the date the view passes by the same `TOTP` that
  AutoFill uses, and copied as it is at the tap; its key is behind a control of its own. Names are shown on one line and
  without the marks that turn the direction of text, and so is a question. Two choices that differ in something beside
  their value (a name, a question, which codes are used, how far a website reaches, wherever in the list it stands) say
  what. Where a screen has no words for the difference, or nobody can see it, they say that there is one: marks that are
  not drawn, white space at the end of a line, and one kind of space for another, a character that only looks empty (a
  Hangul filler, the Braille pattern without dots) counting as a space (`FieldWording.asRead`). Two one-time codes are
  told apart by the codes they make, not by whom the key names.

  *Cost.* An item can come from another member, with any of its lists as long as 1 MiB allows, and a screen reads it at
  every drawing. What a drawing, a save, a site's report or an export does with a list is in proportion to its length:
  no row, tag, mark or value looks through the list it is in, and what is in conflict is worked out once for an item
  (`Item.groupsInConflict`; Z295, `ListMeter` counts it in the tests). That is the work on a list, not the size of what
  is written: Apple's CSV has a row for each website and repeats the notes in every one (open, docs/03).
- **The app's screens** (`AppScreenModel`): which one is shown, and what the app keeps of the vault to show it (the
  Emergency Kit still to be saved, the items, the vaults, which one is Personal). All of it is read together and stored in
  one place, and only if no lock came since the call that opened or read the vault began (Z188), whatever the caller does
  with an error; otherwise the app is at the unlock screen and holds none of it. Whether a lock came and whether the
  vault is open are one question to the session (`lockStanding`), so no lock falls between two. The app's model reads
  nothing of the vault by another way, so no way in can leave out what another brings. The list alone is `VaultListing`.
- **A new account's password is typed twice**, and no account is made while the two differ (`AppScreenModel`): nobody
  could open one whose password was mistyped.
- **A sharing screen that waits for the other person's device** looks every two seconds (`refreshWhileWaiting`), and
  never once more after its step moved on or the screen closed: a late look took a finished step back to waiting. An
  invitation is put on the screen, however it came, only if the person is still where the step that looks its owner up
  began: "Not Them: Start Over", tapped meanwhile, stands.
- **The file of an import or a restore** (`ImportFile`; A7) is read in pieces, at most the largest archive's 256 MiB and
  one byte more, and refused if that byte comes. Its provider's word for the size only refuses a file sooner: one that
  says it is larger is not read, and one that says less, or nothing, is bounded all the same.
- **What the last sync did** (`SyncNowModel`, for Settings; Z171, Z176, Z183, Z188). The summary names items and vaults,
  so it is stored only if no lock came since before its sync began, by the session's own count and by the signal's
  fires, with no suspension between that answer and the store; every lock clears it, and so does the next sync's start.
  After a sync, failed or not, the items are read again (§7.6, Z282). A notice's action syncs only once it was done: a
  refusal stays on the screen.
- **Changing the account password** (`ChangePasswordModel`): the one account screen whose model the app keeps, because
  the change and its answer outlast the sheet (§7.8, "Changing the password from Settings").
- **The unlock screen stands over a locked vault only** (Z281), once no call of the app's that may show the vault is
  under way; and nothing typed or touched there is taken as right unless the session checked it. An open session looks
  at nothing it is given: `alreadyUnlocked` can be its first answer. Two layers, each enough alone:
  - *State.* `AppScreenModel` counts its calls that may bring the vault onto the screen: a window's start, creating the
    account, an unlock with its reads. The last one to end locks a vault that is open with nothing of it shown
    (`settle`). One that fails while another still reads takes nothing from it; the other shows the vault or is the
    last.
  - *Meaning.* From the unlock screen, only a call the session told that it opened the vault shows it (`open`). One told
    `alreadyUnlocked` shows nothing: while another call still reads the vault it says so, and if none does, the vault is
    locked and the screen asks for the unlock again. A new window reads an open vault only where nothing was decided yet
    or the vault is shown already; from the unlock screen it leaves it alone, and one whose start fails there leaves the
    unlock screen on.

  | What ends at the unlock screen | The vault then |
  | --- | --- |
  | A window starts on a locked vault | Locked |
  | A window starts at the unlock screen over an open vault | Left to the call that opened it; locked if there is none |
  | An unlock is refused, or a lock overtakes it | Locked |
  | An unlock, a window's start or a new account's kit is read, and the read fails, or counts for nothing because of a lock | Locked by the last call to end |
  | The same read finds the vault locked by now | Locked; where it was opened again since, it is left to the call that opened it |
  | A reload finds the vault locked, or any call of the app's ends in `locked` | Locked. Where it was opened again since, the call says nothing about it, and what is shown stays (`ScreenContext.foundLocked`) |
  | An auto-lock or the Lock button | Locked; see below for the one case in which it was opened again since |

  *One lock costs one unlock, or two at the very most.* The app hears of a lock in three ways. The answer of the call
  that locked (`handle`, `lock`) drops what is shown and settles. It comes once per lock, and it finds the vault open
  again only if a whole unlock, derivation included, fits between the session's answer and the main actor taking it
  up; that vault is then locked, and the person unlocks once more. An old call that ends in `locked` asks first
  whether the vault is locked now. And the session's announcement (`LockSignal`) counts by the lock's own number, so
  one heard of late discards nothing read since it. So the lock that `settle` makes is heard of by nothing that would
  lock again, and it cannot repeat.

  *A call that never ends*, because the store or the Keychain never answers one read while it answers others, keeps the
  last call from ending. The vault then stays open behind the unlock screen until auto-lock or the end of the process.
  Nothing of it is shown, by a new window or for anything typed; the right password is answered with a sentence that
  names the way out, quitting Watchword and opening it again. Auto-lock is the idle timeout, sleep, or leaving the app
  for longer than the grace period. The idle time runs from the last try at the unlock screen, so each try, whoever
  makes it, postpones that lock; and it bounds this only because the app has no "Never" (5 minutes on iOS, 10 on a
  Mac): a setting that adds one must first bound this in another way. After that lock the next unlock shows the vault,
  and the old read, should it be answered, is discarded; but while a password's unlock itself never ends, no other
  password is looked at (the Unlock button is off, and Return is answered with that sentence), and then only quitting
  helps, or biometrics. The state layer stays off until the process ends, since the count never comes back to nothing;
  the other layer does not depend on it.

  A start that fails never stays on the loading screen, which says nothing and has no way out. Where the session cannot
  say whether there is an account, the app says that the vault is unavailable: it may offer neither a new account nor
  an unlock. Any later failure is of reading a vault that exists, and ends at the unlock screen with the message.

Fakes live in
`WatchwordTestSupport` (`FakeKeychain` and `FakeBiometricGate`, controls over the one `EmulatedDevice` of
`WatchwordLinuxServices`; `FakeClock`, `TestVault`). Milestone 5 adds
`CredentialVault`, `CredentialIdentityPublisher` and `AutoFillClock` in `WatchwordAutoFill`, with `FakeCredentialVault`
and `FakeCredentialIdentityPublisher` beside them.

Milestone 6 adds `HTTPClient` (with `TransportHTTPClient`, over the `HTTPTransport` port), `PwnedRangeCache` (with
`InMemoryPwnedRangeCache` in the module) and `SiteDirectory` (§13); their fakes are `FakeHTTPClient`, which records
every request, `RecordingPwnedRangeCache` and `SimulatedPwnedPasswords`. Hygiene takes the time as a parameter and
randomness as a generator, so it needs no clock port of its own. The session adds `DeviceLocalStore` (§13.8), with
`InMemoryDeviceLocalStore` in `WatchwordKit` and `HygieneSessionFixture` in `WatchwordTestSupport`.

The Apple adapters of those ports are in `WatchwordAppleServices`: `URLSessionTransport` (`HTTPTransport`),
`CoordinatedFileSyncTransport` and `CloudKitTransport` (`SyncTransport`; the latter over its own `CloudKitDatabase`
seam, faked in the tests). The portable ones are in `WatchwordCommonServices`: `FileDeviceLocalStore`
(`DeviceLocalStore`), `FileSyncTransport` (`SyncTransport`) and `FileSyncStoreMarker` (`SyncStoreMarker`). The transport
contract is `SyncTransportContract` in `WatchwordTestSupport`, run against every transport but two test doubles, as
`BandTransportContract` is for the band transports. The services have a port of their own, `FileAttributePolicy` (§6),
declared in `WatchwordCommonServices`: `AppleFileAttributePolicy`, and for tests `NoFileAttributePolicy` in
`WatchwordLinuxServices`, with `FileAttributePolicyContract` in `WatchwordCommonServicesTestSupport`. The screens' port
is `StagingFiles` (§14.1) in `WatchwordPresentation`, with `FileStagingFiles` in `WatchwordCommonServices` and
`StagingFilesContract` in `WatchwordTestSupport`. `HTTPTransport`'s contract is there too, with `ScriptedHTTPTransport`
and `StubURLProtocol`, which play one script (`HTTPScriptServer`). The stores' contracts are there too:
`RecordStoreContract`, `SyncStateStoreContract`, `SharingStateStoreContract`, `VerifiedContactStoreContract`,
`DeviceLocalStoreContract` and `SyncStoreMarkerContract`. `test` fails if a run stops happening or an implementation is
not listed (`mise-tasks/test/contract-runs.txt`).

Milestone 4 adds `KeyBundleDirectory` and `VerifiedContactStore` (§8.4), each with an in-memory implementation in
`WatchwordSharing`, and in `WatchwordTestSupport` the hostile store and simulated members of the sharing tests
(`HostileSharingStore`, `SimulatedMember`, `SharingHousehold`, `ForgedRecord`). Its integration (§8.10) adds
`SharingStateStore` and `ShareAccessControl` in `WatchwordKit` (with `InMemorySharingStateStore`, and
`SQLiteSharingStore` in `WatchwordCommonServices`) and `WriteJudge` in `WatchwordSync`; the fixtures are
`SharingAccount`, `SharedVaultHousehold`, `WithholdingTransport` and `RecordingShareAccess`.

## 16. Open questions tracked as ADR candidates

- Whether to offer iCloud Keychain storage of the Secret Key as an opt-in convenience (`adr/0004`).
- Argon2id adoption path (`adr/0003`).
- Per-item keys (wrapped by VK) to make rotation O(members) instead of O(items): **decided in milestone 4, against**
  (`adr/0007-rotation-reencrypts-records.md`, closing review finding D10). Rotation re-encrypts; a per-blob content
  key is the thing to add if attachments arrive.
- The device registry (review finding D9) is built (§7.8): a revoked device can no longer write. What it left
  open is an **account re-key** — a new keyset and Secret Key, every vault key rotated — which is the only thing
  that ends a revoked device's *reading* if it held the keyset, and the remedy for a stolen local header. It
  shares its machinery with vault-key rotation on membership removal (milestone 4, F4.3) and should be decided
  with it. Also open: the Secure Enclave P-256 `DeviceKeyStore` adapter (verification is in place), and
  collecting a deleted vault's objects from the transport.
- OS QuickType behaviour with overlapping domain identities. Planned for milestone 2 but not yet
  verified: it needs a physical device with the AutoFill extension publishing identities, which
  arrives with milestone 5. Carried to milestone 5's on-device QA. Until then the portable core
  assumes the widest matching (the registrable domain) and publishes only whole-site identities
  (§9.1).
