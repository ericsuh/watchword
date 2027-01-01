# ADR 0012: A portable core, with platform services behind shared tests

Status: accepted, 2026-12-10. Steps 1 to 3 of the rollout are built, and of step 4 the modules, the record of contract
runs, the file attributes with the factory, the staging files, the network, the stores' decisions and the check of the
core's sources; of step 5, all but the Keychain and the app's assembly. Amends ADR 0001 and ADR 0006. Building or
reviewing a slice? The exact rules are in the [detailed guide](0012-platform-ports-and-linux-ci-guide.md) (sections D1
to D8).

## Bottom line

**Split the package into a core with no platform code and small service modules for each platform. Run the same tests
against every version of a service. Add Linux jobs to CI, and run its Mac jobs only where they can say something new.**

Nothing changes for people using the apps, and the macOS jobs stay the gate, because only they test what ships. The
work lands in five steps.

## Problems and solutions

| Problem | Solution |
| --- | --- |
| Core modules contain platform code: the SQLite stores, `#if` blocks, direct clock and file calls. | The core has no platform conditionals. Every effect reaches it through a small interface (a *port*), passed in as a parameter. |
| On Linux, Apple-only code dropped out of the build unnoticed: 96 of about 2,590 tests never compiled, and 17 labelled "sqlite" tested the in-memory store instead. | Real SQLite on Linux. A required suite that goes missing fails the run. |
| Nearly every test of the vault session trusts a fake Keychain that is never compared with the real one. | One shared test suite (a *contract*) for each port a platform implements, run against every implementation of it. |
| No test builds the services the way the shipped app does. | One factory assembles them for the app, and a test runs it. |
| CI ran no package tests on Linux, and jobs that need no Mac waited for one. | Two Linux jobs: package tests, and script tests with the audits. The Mac jobs are two: the package, and the apps. |
| Mac runners are scarce, and are spent on changes they cannot say anything new about. | A first job leaves the Mac jobs out for a draft, a change to documents only, and a merge whose exact tree was already tested. When it cannot prove one of these, they run. |

## The design

**Modules.** Dependencies point only towards the core, and CI checks it.

| Layer | Holds | Used by |
| --- | --- | --- |
| Core (the 13 existing portable modules) | Every decision: vault reads and writes, sync, sharing, auto-lock, password health | everything |
| `WatchwordCommonServices` | Real services that run everywhere: SQLite stores, file sync, local files | apps, tests |
| `WatchwordAppleServices` (was `WatchwordPlatform`) | Keychain, Face ID and Touch ID, CloudKit, iCloud Drive, networking, the Emergency Kit PDF | apps |
| `WatchwordLinuxServices` | Stand-ins for Linux tests: a file-attribute policy that sets nothing and a test network transport; an emulated Keychain to come | tests only |

**Rules for the core.**

1. No platform conditionals.
2. Effects only through ports, injected by parameter or constructor. No injection framework.
3. Business logic lives in the core; services perform and translate, and decide nothing.
4. Ports are as thin as possible.
5. Code is written as if it will be formally verified: total functions, types that rule out invalid states, named
   invariants, and laws tested as properties.

**Tools.** On Linux, SQLite (`conda:libsqlite`) and CI's Swift both come from mise, pinned by checksum. Linux uses the
same Swift version as the Xcode in CI, and the two are bumped together.

**The rule for leaving a Mac job out.** Only where the run can show that it could report nothing new, or where the run
cannot let anything merge. The one check that `main` requires never passes for a tree whose Mac jobs have neither passed
nor been shown unnecessary.

## Judgement calls

- **"Apple", not "macOS", services.** The module also ships in the iOS app and the AutoFill extensions.
- **The Linux module is for tests only.** Real services that run on Linux live in the common module.
- **mise's SQLite is for Linux only.** Apple builds keep the system SQLite, which is what ships.
- **The nightly randomised run stays on macOS where it uses the cryptography and SQLite that ship**, though it needs no
  Mac: that is its value. The sync module's long suites use neither, and run on Linux; built by Apple's
  compiler, over Apple's Foundation, that module is tested at a pull request's depth only.
- **The common services are not core.** They read and write files and databases; the core stays pure logic that could
  be ported to Lean or verified Rust.
- **Secure memory, cryptography and Foundation's value types are used directly, not injected.** Putting key buffers or
  constant-time comparison behind an interface would weaken what they guarantee. They are a closed list, tested to one
  specification on every platform. The system's clock, random source and new identifiers may be default arguments, where
  a caller can replace them.

## Costs and risks

- **The real Keychain is still not tested in CI**, which cannot sign apps. Its contract runs only on a developer's Mac
  (`mise run app:test-keychain`), and biometric prompts stay manual, so a Keychain regression can reach `main` green.
- **conda-forge is a new supplier**, for a library used only in tests. In a cloud session it loads in a process that
  can push to the repository.
- **Linux tests a different network transport, SQLite build and crypto library from those that ship.** A green Linux
  run is evidence about logic only.
- **iOS file protection becomes something the app passes in**, not something compiled in. Leaving it out would ship
  unprotected files, so it has no default and the factory's test checks it. The effect on a device is a manual check.
- **The check that `main` requires now rests on a decision, not only on results.** The decision is a script in the
  workflow file, tested line by line, and every doubt in it runs the Mac jobs. A pull request that edits that file is
  judged by its own copy, as before, so such a change needs a careful read.
- **Most of rule 5 is enforced by review**, not by a script.

## Rollout

Each step is its own pull request, built on the one before, except step 4, which is four.

1. This ADR and the guide (done).
2. Linux CI jobs, and fewer Mac ones, with the code as it is (done).
3. SQLite on Linux (done).
4. The restructure, in four parts: move the modules (done); add the ports (itself four pull requests: the record of
   contract runs, done; file attributes and the factory, done; staging, done; the network, done); move store decisions
   into the core (done); add the check that enforces the core's rules.
5. In three parts: the stores' contracts and the tests of the primitives (done); the emulated Keychain and the
   Keychain's contracts; the test of the app's assembly.

## Alternatives rejected

- **Move the package tests off macOS:** only macOS tests the cryptography and SQLite that ship.
- **Keep small platform conditionals in shared code:** each is a line tested on one platform only.
- **A file-backed or system secret store on Linux:** a weaker store beside the vault, for no Linux product.
- **SQLite from the system package manager, or its source copied in:** the first is unpinned; the second is a quarter
  of a million lines of C that no check reads.

The guide gives the reasoning for these and the smaller alternatives.
