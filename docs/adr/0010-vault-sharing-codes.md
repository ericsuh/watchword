# ADR 0010: People verify each other with one-time vault sharing codes

Status: accepted, 2026-11-17. Built, but with no production transport yet. Protocol, analysis and exact rules:
[detailed guide](0010-vault-sharing-codes-guide.md).

## Bottom line

**Before a vault is shared, the two people read short one-time codes to each other, or scan them, and their devices do
the checking. Someone who controls the network has a one-in-a-million chance per attempt, and a failed attempt is
visible to both people.**

## Problems and solutions

| Problem | Solution |
| --- | --- |
| Public keys come from a directory that an attacker may control, so sharing could encrypt a vault for the wrong person. | The two people check each other over a channel the attacker does not control: a call, or being in the same room. |
| Comparing a 60-digit number by eye is slow, and people skip it. | Type a short code from the other person's screen. The device compares; there is no "yes, they match" button. |
| A short code derived from fixed keys can be searched for in advance. | Codes are fresh for each attempt, and both devices commit to their random values before either can see the outcome. |
| Someone may overhear the codes. | They are worth nothing to anyone else. The conversation must be genuine, not secret. |

## How it works

1. The person inviting reads out eight digits, and the other person types them.
2. That person reads six digits back, and the first types them.
3. The first reads six more, and the other types them.

Each device then remembers the other person's keys, and the invitation goes through the same session. A camera scan can
replace the typing in either direction, and is stronger. If the two cannot be at their devices together, typing the full
60-digit code still works.

- **A session lives in memory only.** Locking, restarting or ten idle minutes ends it, and so do three wrong codes.
- **Nobody vouches for anyone else.** An invited person must verify the vault's owner directly.
- **A session never replaces keys already remembered.** Only an explicit choice does, and never with keys that differ
  from those a shared vault lists for that person. When no shared vault lists the person, as after setting Watchword up
  again, the choice is honoured today; whether it should be is still the owner's to decide.

## Costs and risks

- Both people must be at their devices at the same time.
- Imitating a voice, or talking someone into typing digits from a message, defeats this, as it does every such check.
- The storage provider can see that two accounts paired, and can block a session.
- The board that carries sessions has no production version yet, and nor does the key directory. Sessions run only in
  tests and UI-test builds.

## Alternatives rejected

- **A shorter fixed fingerprint:** it can be searched for offline.
- **One code typed once, with a password-authenticated key exchange:** the best experience, but CryptoKit has none, and
  we would have to write elliptic-curve arithmetic ourselves. The message format leaves room for it.
- **One code typed once, checked by a slow hash:** a large attacker could guess it within the session.
- **A QR code carrying a secret:** a bystander who sees the screen could be invited instead.
