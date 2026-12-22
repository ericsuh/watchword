# ADR 0006: One set of cryptographic code on every platform, through swift-crypto

Status: accepted, 2026-10-26. Amended since; this is what holds now. Pinning rules and options in full:
[detailed guide](0006-swift-crypto-on-linux-guide.md).

## Bottom line

**The code imports Apple's swift-crypto package instead of CryptoKit. On Apple platforms that package is CryptoKit
itself; on Linux it is the same interface over BoringSSL. It and the one package it pulls in, swift-asn1, are our
only third-party dependencies, pinned to exact commits.**

## Problems and solutions

| Problem | Solution |
| --- | --- |
| CryptoKit does not exist on Linux, so the unlock, key and vault code dropped out of the Linux build, with its tests. | Import swift-crypto's `Crypto`. The same source builds and is tested on both. |
| Platform conditionals let the code that ships drift from the code that is tested. | One remains, in the PBKDF2 file: CommonCrypto on Apple platforms, swift-crypto's `CryptoExtras` on Linux only. |
| A dependency can be tampered with. | An exact version, with both packages' commits named in a script that fails CI on anything else. |
| Xcode ignores the package's lock file when it builds the apps. | The app tasks compare the sources Xcode checked out with the pinned commits, and refuse to build on a difference. |

## Costs and risks

- **Third-party code ships in the apps.** Apple builds contain no BoringSSL, but a malicious swift-crypto release could
  run inside the app. Reviewing each version bump is the control that is left.
- **A Linux pass proves the logic, not the cryptography that ships.** macOS stays the gate.
- **Linux builds are for tests only.** Their PBKDF2 leaves key bytes in memory that are not wiped.

## Alternatives rejected

- **swift-crypto on Linux only:** nothing third-party would ship, but every crypto file would keep a conditional. This
  is the fallback if the shipping risk is ever judged too high.
- **A fake on Linux:** the tests would exercise the flow and not the cryptography.
- **Our own primitives, or a Rust core:** see [ADR 0001](0001-memory-safe-language.md).
- **Copying the source in:** hundreds of thousands of lines of C that nobody would review.
