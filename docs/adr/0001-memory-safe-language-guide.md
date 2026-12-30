# ADR 0001, detailed guide: memory-safe implementation language

For whoever changes or reviews this code, usually a model. **Read the [ADR](0001-memory-safe-language.md) first**: it
holds the decision and why; this holds the exact rules for unsafe code, and the reasons for each exception. Where the
two disagree, the ADR wins and this is a bug to fix.

## Context
A password manager's core handles the most sensitive data a person has. Memory-safety bugs (buffer overflows,
use-after-free) are the dominant class of exploitable vulnerabilities in C/C++ code. The product requirement (PRD P1) is
that all first-party code be written in a memory-safe language. Candidates: Swift, Rust (as 1Password uses for its
core), or a mix.

## Decision
- All first-party code is Swift in Swift 6 language mode with strict concurrency.
- Unsafe constructs (`Unsafe*Pointer`, `unsafeBitCast`, `@unsafe` declarations) are allowed only in the `SecureMemory`
  module, which exists to zeroise and page-lock key material.
- CI builds every other module with `-strict-memory-safety` (SE-0458) and `-warnings-as-errors` (`mise run
  build:strict`). SwiftPM's `strictMemorySafety()` setting is not used (*Toolchain*, below).
- Cryptography comes only from Apple frameworks (CryptoKit, Security, CommonCrypto) in every build that ships; the
  source imports it through swift-crypto (below). Those are not Swift, but they are the platform's audited
  implementations and the alternative (third-party or self-written crypto) is riskier.
- Rust is not used in v1. Reasons: the Swift↔Rust FFI boundary is itself `unsafe`, it doubles the toolchain and CI
  surface, and there is no cross-platform requirement yet. If Android or Windows clients become a goal, a Rust core
  behind a generated (UniFFI-style) binding is the planned path, and the module boundaries in `02-architecture.md` §15
  are drawn to make that swap possible.

## Marking rather than exempting (amendment of 2026-10-14, milestone 1)

`SecureMemory` is not exempted from the strict-memory-safety build. Each unsafe construct in it is marked with an
`unsafe` expression, so that build fails on any construct the compiler classifies as unsafe and has not been marked, and
a separate tripwire (`.github/scripts/assert-unsafe-confined.sh`) fails if markers, `@unchecked`, underscored attributes
or hand-bound foreign symbols appear outside the module. The compiler's classification is not complete (an
`@_silgen_name` binding of `memset` with integer parameters is unflagged), so these checks back up review of
`Sources/SecureMemory` rather than replacing it. A per-target exemption was rejected because it would hide unmarked uses
inside the module. The marker is written `unsafe (expression)`, with the space. Without the space it parses as a call to
a function named `unsafe`, which does not exist, so the build fails ("cannot find 'unsafe' in scope") rather than
marking anything.

## System bindings with pointer signatures (amendment of 2026-10-14, milestone 2)

The app needs four system calls whose Swift signatures contain unsafe types even when no pointer is used: every SQLite C
function (`OpaquePointer`, raw buffers), `SecItemCopyMatching` (an `UnsafeMutablePointer<CFTypeRef?>` out-parameter),
`LAContext.canEvaluatePolicy(_:error:)` (an `AutoreleasingUnsafeMutablePointer` even when `nil` is passed) and
`CGContext(consumer:mediaBox:_:)` (an `UnsafePointer<CGRect>`). Strict memory safety flags each call.

Decision: these calls live in `SecureMemory` too, each in one small file (`SQLiteConnection.swift`,
`KeychainBridge.swift`, `LocalAuthenticationBridge.swift`, `CoreGraphicsBridge.swift`) that exposes a safe API and
contains nothing else. Everything that *uses* them — the store schema, Keychain queries and access-control flags,
biometric policy, the Emergency Kit layout — is ordinary safe code in `WatchwordCommonServices` and
`WatchwordAppleServices`. PRD P1
("unsafe only in `SecureMemory`") therefore holds literally, and there is still exactly one directory to audit for
pointer code.

Alternatives rejected:
- *A second unsafe-permitted module* (e.g. `WatchwordSQLite`). Equivalent in code, but it weakens P1 and the tripwire
  from "one module" to "a list", which is how such lists grow.
- *Avoiding the calls.* SwiftData/Core Data would replace SQLite with an ORM (§6 says no ORM), and the PDF and biometric
  alternatives are platform-specific and no safer.
- *Putting the adapters in `Apps/`.* That would be a second place to audit. The strict build covers only the
  package; the app targets have the same setting (`Apps/project.yml`, required by `yaml-audit.py`), and
  `assert-unsafe-confined.sh` scans `Apps/` as well. The adapters live in the package (`WatchwordAppleServices`).

`SecureMemory` is therefore "the module where pointer-typed system calls are allowed", not only "the module that holds
key material". Its review standard is unchanged; a new binding needs the same justification as any other unsafe
construct.

## swift-crypto (amendment of 2026-10-26)

"Cryptography comes only from Apple frameworks" applies to every primitive a shipped build runs. The code imports
CryptoKit's API through apple/swift-crypto's `Crypto` module, which re-exports CryptoKit on Apple platforms and
supplies the same API over BoringSSL on Linux, where builds exist only to run the tests. ADR 0006 records why, and
what it costs: swift-crypto's module ships in the apps, pinned by commit.

## Actors that share a serial executor (amendment of 2026-11-16)

`VaultSession.lock()` is synchronous, and must drop its hygiene engine's reuse key and everything the engine derived
from a password before it returns (architecture §13.8; review finding L2 in `06-adversarial-review.md`). The engine
is an actor of its own, and an actor's state can be changed synchronously only from its own executor; a lock left to a
task kept that state resident for as long as the session stayed busy or the process stayed suspended. The fix is for
the two actors to run on one serial executor, so that the session's `lock()` reaches the engine through
`assumeIsolated`. Naming another actor's executor reads its `unownedExecutor`, an `UnownedSerialExecutor`, which holds
the executor without owning it, so strict memory safety flags it.

Decision: that one expression lives in `SecureMemory` (`SharedExecutor.swift`), behind a `package` protocol,
`SharesExecutor`, whose extension supplies `unownedExecutor` from a stored `SerialExecutorOwner`. It is sound because
every conforming actor stores the owner as a `let`: a job holds its actor, the actor holds the owner, so the executor
outlives every job enqueued on it. The protocol documents that conformers must not compute it. The alternatives were
a lock-protected box for the engine's state (an `@unchecked Sendable` class outside `SecureMemory`, or
`Synchronization.Mutex`, which needs macOS 15 and iOS 18 against the package's macOS 14 and iOS 17) and leaving the
window documented; the first moves more code under the unsafe rules than this does, the second leaves password-derived
state in memory after a lock.

## Toolchain (amendment of 2026-12-10)

The project supports Xcode 27 and its Swift (6.4) only. The package's tools version is 6.2, not 6.4, because CodeQL's
default setup builds it with Xcode 26.x. SwiftPM's `strictMemorySafety()` setting is not adopted: it would turn the same
diagnostics into warnings in every ordinary `swift build`, and the dependency tripwire's allowlist of target settings
would have to admit it. CI's strict build (`build:strict`: `-strict-memory-safety` and `-warnings-as-errors`), beside
the confinement tripwire, is the gate.

## Consequences
- Developers must justify any new `unsafe` use in review and place it in `SecureMemory`.
- Argon2id is unavailable without third-party code; see ADR 0003.

## SQLite's module map, and `LockedValue` (amendment of 2026-12-10, ADR 0012)

Two additions, the first built and the second not yet:

- **`CSQLite`**, a system-library target that `SecureMemory` links on Linux only. Its module map and shim header are the
  only non-Swift files allowed under `Sources/`. C functions still come only from the library's own header, and
  `SQLiteConnection.swift` stays the one file that calls SQLite, and `assert-unsafe-confined.sh` checks all three:
  the two files byte for byte, and that no other code names `CSQLite` or `SQLite3`.
- **`LockedValue`** in `SecureMemory`: a value behind a lock, `@unchecked Sendable`, as `NonceLedger` already is. The
  amendment of 2026-11-16 rejected such a class outside `SecureMemory`; inside it, the claim is made once, for a type
  whose signature lets only `Sendable` values in or out.
