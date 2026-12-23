# ADR 0001: All app code is Swift, and unsafe code lives in one module

Status: accepted, 2026-10-13. Amended since; this is what holds now. Exact rules and the reason for each exception:
[detailed guide](0001-memory-safe-language-guide.md).

## Bottom line

**All app code is Swift 6 with strict concurrency. Unsafe constructs are allowed only in the `SecureMemory`
module, and CI fails if one appears anywhere else. Every cryptographic primitive that ships is Apple's.**

## Problems and solutions

| Problem | Solution |
| --- | --- |
| Memory-safety bugs are the main source of exploitable flaws in C and C++, and a password manager's core holds the most sensitive data a person has. | Write everything in a memory-safe language: Swift, in Swift 6 mode. |
| Some work still needs pointers: wiping and page-locking keys, and a few system calls (SQLite, Keychain, biometrics, PDF). | Put all of it in `SecureMemory`, in small files that expose a safe interface. There is one directory to audit. |
| A rule nobody checks drifts. | CI builds with strict memory safety and warnings as errors. Unsafe code must be marked, inside `SecureMemory` too, and a script catches what the compiler misses. |
| Writing our own cryptography, or adding someone else's, is riskier than using the platform's. | Use CryptoKit, Security and CommonCrypto. The code reaches CryptoKit through Apple's swift-crypto package ([ADR 0006](0006-swift-crypto-on-linux.md)). |

## Costs and risks

- The compiler's idea of "unsafe" is incomplete, so changes to `SecureMemory` still need careful review.
- Apple ships no Argon2id, so key derivation uses PBKDF2 ([ADR 0003](0003-kdf.md)).

## Alternatives rejected

- **A Rust core:** the boundary between Swift and Rust is itself unsafe, it doubles the toolchain, and there is no
  Android or Windows client to justify it. It stays the plan if there ever is one.
- **A second module for unsafe code, such as one for SQLite:** "one module" becomes a list, and lists grow.
- **Unsafe adapters in the apps:** that would be a second place to audit.
