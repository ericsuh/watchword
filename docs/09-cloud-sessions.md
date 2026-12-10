# Watchword — Claude Code cloud sessions

Runbook for running Claude Code *cloud sessions* (claude.ai/code, the mobile and desktop apps,
`claude --cloud`, routines) against this repository with a working Swift toolchain. Verified against
the Claude Code docs on 2026-10-13; the scripts referenced here were exercised against this package
on macOS with Swift 6.4.

The short version: a cloud session gives you `swift build`, `swift test`, the adversarial suite, the
strict-memory-safety gate and `swift format` — four of the five `ci.yml` test jobs. It will never give
you Xcode. §1 is what that costs; §2–§4 is the setup.

## 1. What a cloud VM is, and what it can never be

Every Anthropic-hosted cloud session runs on a fresh VM: **Ubuntu 24.04, x86\_64, root, 4 vCPU,
16 GB RAM, 30 GB disk**, with the repository already cloned. Replacing that base image is not
supported; you add to it with a setup script. There is no macOS option, and self-hosted environments
(Team/Enterprise beta) run a Linux runner image you build, not a Mac.

So the boundary is not a configuration choice, it is the platform:

| Needs | Cloud session | Where it has to run instead |
| --- | --- | --- |
| `swift build`, `swift test`, both test frameworks | Yes, after §2 | — |
| `swift format lint`, `-strict-memory-safety` | Yes, after §2 | — |
| CryptoKit, Security.framework, CommonCrypto | **No** — Apple SDKs only | macOS: local session, CI, or a Mac run (§5) |
| LocalAuthentication, Keychain adapters | **No** | macOS: local session, CI, or a Mac run (§5) |
| `xcodebuild`, simulators, XCUITest, AutoFill extension tests | **No** | macOS: local session, CI, or a Mac run (§5) |
| The Xcode MCP server (`BuildProject`, `RunSomeTests`, …) | **No** — needs an Xcode GUI | Local macOS session |

Two consequences for how this repository is organised, both of which already pointed this way:

- The four milestone-0 modules import nothing but `Foundation`, `Testing` and `XCTest`, which is exactly
  why they build on Linux. Milestone 2 keeps the ports and policies portable too (`RecordStore`,
  `InMemoryRecordStore`, `UnlockPolicy`, `AutoLockPolicy`, `ItemCodec`); `SQLiteRecordStore` and `WatchwordPlatform`
  compile out, so their suites are absent rather than red on Linux. `WatchwordCrypto` and `VaultSession` build there
  against swift-crypto (ADR 0006). Milestone 3's
  `WatchwordSync` is portable in full — keys reach it through ports with fakes — so the sync engine, its N-device
  simulation and the adversarial suite "sync log" run in a cloud session. Its production keyring (`VaultSession`) and the
  suites "Vault session: sync between devices" and "sync with real keys" run there too, against swift-crypto (ADR
  0006); `SQLiteSyncStateStore` compiles out, and its transports and `SyncConflictTests` need a Mac. That portability is a property worth keeping, not an accident — it is the
  same discipline that keeps `WatchwordMatching` from importing AuthenticationServices.
- Code that *does* touch Apple frameworks — the Keychain and LocalAuthentication adapters, the SQLite store, the PDF
  (`02-architecture.md` §15) — is not reviewable in a cloud session. A cloud session can draft it; it cannot compile
  or test it. `WatchwordCrypto` and `SecureMemory`'s crypto build and test there against swift-crypto (ADR 0006), but
  that is BoringSSL, not CryptoKit, so a Mac run still decides. Any PR touching
  crypto, envelope, sharing or `SecureMemory` still owes an adversarial test
  (`03-implementation-plan.md`, working agreements), and that test has to be run somewhere real: from a
  cloud session, that is a Mac run (§5) on the branch before the pull request.

**If you want Xcode driving an agent, use Remote Control, not a cloud session.** `claude
--remote-control` (or `/remote-control` in a running session) keeps Claude Code on your own Mac with
the full toolchain and the Xcode MCP server, and lets you steer it from claude.ai or the phone. It is
the only arrangement in which an agent works *interactively* with `xcodebuild` and a simulator. Cloud sessions and
Remote Control are different features that solve different halves of this; §5 is the batch middle ground.

## 2. Create the environment

Once, at claude.ai/code → the cloud icon → environment settings.

**Network access: `Custom`**, with **"Also include default list of common package managers"**
checked, plus:

```text
download.swift.org
*.swift.org
mise.jdx.dev
mise-versions.jdx.dev
```

Why each host is there, and which ones the default list already covers:

| Host | Used for | On the default list? |
| --- | --- | --- |
| `download.swift.org` | Every Swift toolchain tarball and signature (and the swiftly installer, only on the opt-in of §3) | **No** — must be added |
| `*.swift.org` (`www.swift.org`) | The Swift signing-key bundle | `swift.org` and `www.swift.org` are; the wildcard keeps future subdomains working |
| `mise.jdx.dev` | The pinned mise binary (first source tried) | **No** — must be added |
| `mise-versions.jdx.dev` | mise's version index; with exact pins it is rarely consulted, but without it mise falls back to the GitHub API, which the GitHub proxy can refuse (below) | **No** — must be added |
| `github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` | The mise fallback download and the release assets of the tools pinned in `mise.toml` | Yes |
| `archive.ubuntu.com`, `security.ubuntu.com`, `*.ubuntu.com` | apt dependencies | Yes |

The default **Trusted** allowlist contains `swift.org` and `www.swift.org` but *not*
`download.swift.org`, and that host is where every toolchain tarball lives.
On Trusted alone, setup fails with network errors that look like a broken script.

GitHub traffic is different: it goes through a separate GitHub proxy whatever the allowlist says, and
that proxy serves API requests and source archives only for the repositories attached to the session
(it answers others with a 403 saying access "is not enabled for this session"). The Claude Code docs
do not say whether release downloads from *other* repositories (jdx/mise, cli/cli) are refused the same
way, so the setup script fetches mise from `mise.jdx.dev` first and treats GitHub as the fallback. If
`mise install` fails to fetch a tool, `/var/log/watchword-cloud-setup.log` says so; nothing in the
Swift build depends on it, and `gh` is pre-installed on the VM regardless.

**Setup script:** paste the contents of [`.github/scripts/cloud-setup.sh`](../.github/scripts/cloud-setup.sh).

The field is a free-text box in the web dialog, so the pasted copy is the one that runs. Keeping the
canonical copy in the repository is the point: this is shell that runs as **root on a VM holding this
checkout**, and it gets reviewed like `select-xcode.sh` rather than living only in a textarea
(`07-supply-chain.md` §3). Re-paste it whenever the script changes — nothing syncs it for you.

**Environment variables:**

| Variable | Value | Why |
| --- | --- | --- |
| `BASH_DEFAULT_TIMEOUT_MS` | `600000` | A cold `swift build` or a full `swift test` run exceeds the 2-minute default, and Claude then has to shepherd a backgrounded command. |
| `BASH_MAX_TIMEOUT_MS` | `1800000` | Headroom for `WATCHWORD_LONG_TESTS=1` runs. |
| `WATCHWORD_TEST_SEED` | *(optional)* | Pin the SplitMix64 `SeededGenerator` when reproducing a nightly failure. |
| `MISE_DISABLE_TOOLS` | `xcodegen` (from ADR 0012's slice 2: `xcodegen,swift`) | XcodeGen publishes macOS builds only, so a `mise install` run inside a session would otherwise fail on it. The setup script sets this for its own run; this makes sessions match. From slice 2 `mise.toml` also names a Linux `swift` for CI, which a session must never install (it keeps the setup script's key-pinned toolchain), so the value gains `swift`; this variable replaces mise's own `disable_tools` setting, so it must list both, and `cloud-verify.sh` warns and refuses to run a mise task when it lacks `swift`. |

These variables are for the session. A setup script is not given them, so the one switch the setup script has,
`WATCHWORD_ALLOW_UNVERIFIED_SWIFTLY` (§3), cannot be set in this table: it is a line above the pasted script.

Do not put secrets here: anyone who can use the environment can read the variables and the setup
script. Nothing in this repository needs a secret in a session — there are no dependencies to
authenticate to, and the GitHub proxy handles git.

## 3. What the setup script does

[`.github/scripts/cloud-setup.sh`](../.github/scripts/cloud-setup.sh), in order:

1. Locates the checkout by looking for a `Package.swift` naming `Watchword`, and reads the version
   pin from [`.swift-version`](../.swift-version) (`6.4.1`).
2. Installs the apt dependencies swift.org publishes for Ubuntu 24.04, concurrently with the mise
   install of step 5 — the five-minute budget below is the reason for the `&`/`wait`.
3. Installs the toolchain, judging the result by whether a `swift` binary actually appears:
   - **The release tarball**, verified with GPG against the pinned Swift signing key
     `52BB7E3D…B47A981F` before anything is extracted. A toolchain is compile-time code execution on
     every later build, so it is verified rather than trusted (`07-supply-chain.md`, T3). The
     signature says who made the archive, not which release it is, and that key has signed every
     release; so once extracted the toolchain must also report the version that was asked for
     (`swift --version`), or it is removed and treated as one that did not verify.
   - **A tarball that does not verify ends the attempt.** A signature by any other key, a signature
     or key bundle that cannot be fetched: the download is discarded, nothing else is tried, and the
     session starts without a toolchain and is told that the download did not verify. The script
     used to answer this by running the second method below, which meant the one check it makes
     could be failed on purpose to reach the path that makes none (review finding Z106).
   - **[swiftly](https://www.swift.org/install/linux/), only when asked for.** It resolves release
     URLs itself, so it is the second opinion if the URL layout has moved. But the script downloads
     it from an unversioned URL and has no checksum or signer pinned for it, and then runs it as
     root; no published checksum was available to pin when this was written. So it is fetched and
     run only when the tarball could not be downloaded at all **and** the script finds
     `WATCHWORD_ALLOW_UNVERIFIED_SWIFTLY=1` in its own environment. A setup script is not given the
     variables saved on the cloud environment (§2), so the way to say so is a line of its own above
     the pasted script, in the same field:

     ```sh
     export WATCHWORD_ALLOW_UNVERIFIED_SWIFTLY=1
     ```

     or, to use it once without changing the environment,
     `WATCHWORD_ALLOW_UNVERIFIED_SWIFTLY=1 .github/scripts/cloud-setup.sh` inside a session. Without
     that, a missing tarball also means a session without a toolchain, and a note that says what
     would change it. Both subcommands pass `--assume-yes`: a setup script has no TTY, and
     `swiftly install` prompts.
4. Symlinks `swift`, `swiftc`, `swift-format` and `sourcekit-lsp` into `/usr/local/bin` and writes
   `/etc/profile.d/swift.sh`. The Bash tool does not run a login shell, so the symlinks are what
   actually make the toolchain reachable; only the drivers are linked, because symlinking the whole
   toolchain would shadow the system `clang` for everything else on the VM.
5. In parallel with steps 2–4, installs **mise** `2026.9.11` to `/usr/local/bin/mise` — downloaded from
   `mise.jdx.dev` (GitHub as fallback) and checked against GitHub's published SHA-256 before it is
   unpacked — then runs `mise trust && mise install` in the checkout, with `xcodegen` disabled
   (macOS-only). The tool versions themselves are pinned in [`mise.toml`](../mise.toml). The Bash tool
   does not run a login shell, so mise's shims are not on `PATH`: run pinned tools as
   `mise exec -- <tool>`. A failure here is logged as a warning and never blocks the Swift setup.

   *Planned (ADR 0012).* Slice 2 adds `swift` to the repository's `mise.toml`, for the Linux CI leg only. The session
   keeps the toolchain of step 3, verified against the pinned key: the script's own install disables it
   (`MISE_LINUX_DISABLED_TOOLS="xcodegen,swift"`), `cloud-verify.sh` defaults to the same, and the session environment's
   `MISE_DISABLE_TOOLS` (§2) must say the same, because the variable replaces mise's `disable_tools` setting rather than
   adding to it; a script test keeps the three equal. Slice 3 adds `conda:libsqlite`, which the script does install, as
   root: from then on every Linux build path, this script's warm-up included, sources the helper that points
   `PKG_CONFIG_PATH` and the run path at a directory holding only mise's `libsqlite3`, and `cloud-verify.sh`'s
   plain-`swift` fallback, for a session where mise failed, stops with the instruction to run
   `mise install conda:libsqlite` rather than build against the system's SQLite. Two failure modes outside it: this
   image already carries Ubuntu's `libsqlite3-dev` 3.45.1, so a bare `swift build` compiles against that and the
   unconditional Linux SQLite version test fails (the fix is to build through the tasks, after `mise install` if it
   failed); with no `sqlite3.h` at all the build stops at `Sources/CSQLite/shim.h`. Installing conda's library here
   widens what it can reach: it is loaded by every test run, in a session with push access (`07-supply-chain.md` §3.3).
6. Warms `.build` with `swift build --build-tests`, bounded by `timeout 150`.
7. Verifies, and **announces its own failure**: everything is logged to
   `/var/log/watchword-cloud-setup.log`, and if no toolchain is present at the end the script appends
   a note to root's `CLAUDE.md`, which the session loads as user instructions. A setup script cannot
   fail a session start, so the alternative is an agent discovering `swift: command not found` much
   later with no idea why — which is precisely what the first version of this script produced. The
   note says which of the three it was: a download that did not verify (possible tampering, and no
   other source to be tried unasked), a tarball that could not be had with the swiftly fallback not
   opted into, or anything else.

`mise run test:scripts` runs the script itself against stand-ins for `curl`, `gpg`, `apt-get` and
`mise`, with every path it writes moved under a scratch directory (`WATCHWORD_SETUP_TEST_ROOT`, which
nothing else sets): each of the cases above is a test in `Tests/ScriptTests/test_cloud_setup.py`.

Two hosting constraints it is written around, and which any edit must preserve:

- **Exit 0 or the session does not start.** Every non-essential step is guarded and the script ends
  with an unconditional `exit 0`. A failed install surfaces as a warning in the startup log and a
  session without `swift`, which is recoverable; a non-zero exit is not.
- **Finish in roughly five minutes or lose the cache.** On success Anthropic snapshots the filesystem
  and later sessions skip setup entirely, starting with the toolchain and `.build` already on disk.
  Overrun that window and every session re-runs the whole thing. The snapshot keeps *files*, not
  processes, and is rebuilt when you edit the script, change the allowlist, or after about seven days.

A setup script is the right home for all of this rather than a `SessionStart` hook: a hook would have
to live in a committed `.claude/settings.json`, and `07-supply-chain.md` §5 keeps agent configuration
out of the repository on purpose — a committed agent config is an instruction channel into every
contributor's tooling. The setup script sits in the environment, not the clone, and costs the
repository nothing. It is also cached, where a hook would re-run on every session. This package has no
dependencies to install per-session, so there is nothing a hook would buy.

## 4. Verify a session

Ask Claude to run:

```sh
.github/scripts/cloud-verify.sh          # build, both test frameworks, adversarial, memory safety, audits, lint
.github/scripts/cloud-verify.sh --quick  # build and test only
```

That script is the honest subset of `ci.yml`: the four jobs that need no Xcode. Each gate is the same
`mise run <task>` the matching `ci.yml` step calls — `build`, `test`, `test:adversarial`, then (without
`--quick`) `build:strict`, `audit:unsafe`, `audit:dependencies`, `audit:actions`, `audit:mise-pins`, `test:scripts` and `lint` — so it
cannot drift from CI, and it inherits the tasks' own checks that both test frameworks and every
adversarial suite actually ran. It prints a pass/FAIL line per gate and a summary naming which runner
it used and the Xcode-only gates it did not run, so a green result is never mistaken for a green CI.

Three gates are skipped, with a warning and a `skipped:` line in the summary, rather than failed:
`lint` when the toolchain has no `swift format`, `audit:dependencies` when `python3` is not on
`PATH` (it parses `swift package dump-package` output with it; Ubuntu 24.04 ships it), and `test:scripts`
(the tests of the workflow and task scripts, `Tests/ScriptTests`) when `python3` or `jq` is missing. `build:strict`
runs: the session's Swift 6.4 supports `-strict-memory-safety`.

mise is installed best-effort (§3, step 5), so when `mise` is not on `PATH`, or `mise tasks info build`
fails (a mise older than `mise.toml`'s `min_version`, or a config it cannot parse), the script warns and
falls back to the plain `swift build` / `swift test` / `swift format lint` commands. That fallback
covers build, both test suites, the strict build and lint, but not the audits or the tasks'
did-it-actually-run checks; the summary header says `(swift)` instead of `(mise)` when it was used.
Fix mise (below) rather than settling for it.

If `swift` is missing, read the log first — it names the failure:

```sh
cat /var/log/watchword-cloud-setup.log
```

A successful run ends with `SUCCESS: swift is on PATH at …`. Note that a setup script that *fails*
still reports success to the session-start UI, because it is required to exit 0; "initialised without
error" is therefore not evidence that anything installed. Causes, in likelihood order:

1. **Network access is `Trusted`, not `Custom`.** The most common cause; `download.swift.org` is
   unreachable and both install methods fail. The log shows the probe failing.
2. **The setup script field is empty**, or holds a stale copy from before an edit. Nothing syncs the
   pasted copy to this file.
3. **A cached snapshot predates your change.** The setup script does not re-run when an idle VM is
   restored, so edits reach only new sessions. Recover in place by running the script from the
   checkout: `.github/scripts/cloud-setup.sh` (it is idempotent and safe to re-run as root).
4. **Setup overran five minutes**, so nothing was cached and every session repeats the whole install.

`mise` problems show up in the same log as `mise could not be installed` (both sources failed or the
checksum did not match), or `mise trust/install FAILED` followed by the tail of
`/tmp/watchword-cloud-setup/mise.log`. The usual cause is `mise.jdx.dev` or `mise-versions.jdx.dev`
missing from the allowlist (§2).

GPG contacts no keyserver: the script fetches Swift's key bundle over HTTPS from `www.swift.org` and pins
the signer by fingerprint, because a keyserver lookup is not something the session's egress proxy
carries. A verification failure is therefore never a keyserver problem; §3 says what the script does
about one.

Mind the platform gap: a cloud session builds with Swift 6.4.1 on Linux, and `ci.yml` builds with Xcode 27.0's Swift
6.4.0 on macOS 27, the only toolchain the project supports since Xcode 16 was dropped (2026-12-10). The language
version is the same, so the old worry (code that compiles on 6.4 and fails an older compiler's type checker) is
gone, but the compiler builds, the SDKs and CryptoKit still differ. Cloud-session green is a signal, not the gate —
`ci.yml` is the gate.

## 5. Mac-only gates from a cloud session (`mac-run.yml`)

`.github/workflows/mac-run.yml` runs one gate on one branch on a GitHub macOS runner, and does nothing else. A cloud
session pushes its work to a branch, dispatches the workflow on that branch, and reads the job log, so CryptoKit code,
the Keychain adapters and the app's UI tests are compiled and run before anything reaches a pull request. It never
gates a merge; `ci.yml` does.

| Input | Values | Meaning |
| --- | --- | --- |
| `gate` | `test`, `test:adversarial`, `build`, `build:strict`, `lint`, `app:test`, `app:release`, `app:screenshots`, `fuzz`, `check` | The steps of the matching `ci.yml` job (below); `app:screenshots` is `screenshots.yml`'s capture, `fuzz` `security-nightly.yml`'s fuzz job |
| `filter` | empty, or one line not starting with `-` | `test`: a `swift test --filter` regex. `app:test` with `ios` or `macos`: an `-only-testing` identifier such as `WatchwordMacUITests/OnboardingAndUnlockTests`. Must match at least one test |
| `platform` | `macos`, `ios`, `all` | `app:test`, `app:release` and `app:screenshots` only; `all` runs both schemes in one job (120-minute limit) and takes no filter |
| `appearance` | `light`, `dark` | `app:screenshots` only: `dark` captures the dark set |
| `device` | `iphone`, `ipad` | `app:screenshots` with `ios` or `all` only: `ipad` captures on an iPad simulator |
| `repeat` | empty, or 2 to 100 | `app:test` only: run the selected tests that many times, stopping at and failing on the first failure, with no retry (`app:test --repeat`). Empty runs them once, with the one retry `ci.yml` makes |
| `xcode` | `27.0` | `xcode-27` (macOS 27), every gate: the one Xcode `ci.yml` runs. The input stays so that a dispatch names its toolchain, and a later Xcode is one more choice |

Each gate runs what its `ci.yml` job runs: `test` is the package-tests job (`audit:dependencies`, `build -v`,
`test --coverage`), `build:strict` is the strict-memory-safety job (`build:strict`, then `audit:unsafe`),
`lint` is the lint job (`lint`, then `test:scripts`, `audit:actions`, `audit:mise-pins` and
`audit:known-flakes`), `app:release` is the release-build job (the Release configuration built and read for
Debug-only facilities), and `build`, `test:adversarial` and `app:test` are their own job's step. The exceptions: a filtered `test`
runs only the matching tests, without coverage or the audit and build steps; `app:test` omits the iOS leg's
best-effort AutoFill step; `fuzz` is the nightly's `fuzz --max-total-time 1800` (findings in the artifact's
`artifacts/`, and in the fallback a slow or hung input named, with its replay command, in the failure summary, as is a
corpus path that names no input; the summary's `::error::` lines sort the targets into findings, with the files each
wrote, refusals and crashes), in the nightly job's 90 minutes rather than 60, since its worst case under libFuzzer is
about 83 (`docs/04-test-plan.md` §6.8); and `check` has no `ci.yml` job, being `mise.toml`'s local aggregate. A request
that cannot mean what it says is refused before anything builds: a filter that starts with `-` or is given to a gate
other than `test` and `app:test`, `app:test all` with a filter, `appearance` or `device` on any gate but
`app:screenshots` (and `ipad` with `macos`), and `repeat` on any gate but `app:test` or outside 2 to 100. A filtered run that
executed no test fails too, where `swift test` and `xcodebuild` would report it as passing.

The step is `mise run ci:gate <gate> --platform=<platform> --appearance=<appearance> --device=<device>
--xcode=<xcode> --filter=<filter> --repeat=<repeat>`, which reproduces locally on a Mac. Each value is written `--flag=value`, because mise reads a separate argument that starts with `-` as
an option: `--filter --help` would print the task's help and pass. A failed run ends its log with a failure summary
(the compiler errors, failing tests and xcodebuild's "Failing tests" list), because a tool reading the log may only
fetch its tail; the full logs, `coverage.txt`, any `.xcresult` bundles and `Screenshots/` are the run's
`mac-run-<run id>` artifact.
Runs are named after their gate, platform (for `app:test` and `app:screenshots`), a screenshot set that is not the
default (`dark`, `ipad`), filter, repeat count, branch and Xcode, and repeats of one request share a concurrency group: one runs, at most one waits, and a newer dispatch replaces the waiting one. Different requests
never cancel one another.

Starting a run:

- From a session with the GitHub tools: dispatch `mac-run.yml` with `ref` set to the branch and the inputs above,
  then fetch the run's job log once it completes.
- From a terminal: `gh workflow run mac-run.yml --ref <branch> -f gate=app:test -f platform=macos -f
  filter=WatchwordMacUITests/OnboardingAndUnlockTests`, then `gh run watch` and `gh run view --log-failed`.
- To check a fix for a flaky app test (one `app:test` reported under "Flaky tests (passed only on retry)"), dispatch
  `app:test` with the test as the filter and `repeat` set, say `-f repeat=30`: the run has no retry, and fails at the
  first failure, so a pass is thirty passes in a row. Before the fix, the same request is how the flake is shown to
  fail. A repeat runs within the job's 60-minute limit, so repeat one class or test, not a whole scheme.

### 5.1 Screenshots from a cloud session

The `app:screenshots` gate runs the screenshot tour (`04-test-plan.md` §5.1) on the branch and uploads what it
wrote. It is how a session without a Mac checks a screen it added to the tour, and the same capture
`screenshots.yml` runs for a pull request.

1. Add the screen to the tour: drive the app to it in `ScreenshotTourTests` and add one
   `Screens.capture("name", in: app, showing: "…")` line. Push the branch.
2. Dispatch `mac-run.yml` on the branch with `gate=app:screenshots` and `platform=macos` or `ios`, one run each
   (two runs in parallel finish sooner than `all`, which tours one after the other in one job). From a terminal:
   `gh workflow run mac-run.yml --ref <branch> -f gate=app:screenshots -f platform=ios`.
3. Read the end of the job log. A passing run lists every screen with its pixel size, file size and average
   brightness (`07-item-detail  1206x2622  412 KB, brightness 0.93`), then a coarse text rendering of each picture
   (the gate passes `--previews`): enough to see that a sheet, a dialog or the keyboard is where it should be, and
   that a dark set is dark, without the image. The contact sheet's size and its own rendering come last
   (`contact sheet  2556x3084  487 KB`), which shows every tile is there over its name. A failing run ends with
   the failure summary; the tour's own failure is an `XCTAssert` line naming the element that never appeared, and
   `app:diagnose` output precedes it. A tour that
   stopped part way leaves no set: the screens it captured before that, and XCUITest's own screenshots of the
   failure, are in `Screenshots/<set>-incomplete/` in the artifact, and the log has a text rendering of the last
   screen it reached and of each failure screenshot, which is usually enough to see what was on screen instead of
   the element the tour was waiting for.
4. Fetch the pictures. They are in the run's `mac-run-<run id>` artifact, under `Screenshots/<set>/` with
   `index.html`, beside `Screenshots/watchword-screens-<set>.png`, every screen of the set in one picture:
   `gh run download <run id> --name mac-run-<run id>`, or the artifact's download URL from the GitHub tools
   (`actions_list` with `list_workflow_run_artifacts`, then `actions_get` with `download_workflow_run_artifact`),
   then unzip and open `index.html` or the sheet, or read the PNGs with an image-capable tool.

   The download URL points at GitHub's artifact storage (`*.blob.core.windows.net`), which a cloud environment's
   network policy has to allow; the default allowlists do not, and the session's proxy then answers `403`. Without
   it, a cloud session can verify a capture only from the log (step 3), and should say so: the pictures themselves
   are then checked by whoever opens the artifact or the pull request's screenshot comment in a browser.

`screenshots.yml` can be dispatched the same way, and then also rewrites the pull request's screenshot comment:
`gh workflow run screenshots.yml --ref <branch> -f pull_request=<number>`, with `-f appearance=dark` or
`-f device=ipad` for the other sets. The pull request's head must be the dispatched commit. (GitHub accepted that
dispatch before the file was on `main`, because the workflow had already run once for the pull request.)

A capture is mostly the build and, on iOS, the simulator's first boot on a fresh runner. Measured on `xcode-27`
over the runs so far: three to five minutes for the macOS job, and nine to seventeen for the iOS simulator job
(one took 17 min 15 s, of which the capture step was 16 min 21 s). The tour itself runs for about a minute and a
half on macOS and up to three on the simulator (162 s in that run). Budget twenty minutes before deciding an iOS
capture is stuck, and do not dispatch the same request again while one is queued or running.

What it is not:

- **Interactive.** Each run is a fresh runner: minutes per round trip, no debugger, no simulator on screen, no Xcode
  MCP server. For pairing with Xcode, use Remote Control on a Mac (§1).
- **Free on a private repository.** macOS runner minutes count ten times against the plan's included minutes.
- **Available before it is on `main`.** GitHub dispatches only workflows on the default branch, though it runs them
  against any branch, using the workflow file as it is on that branch: a branch cut before `mac-run.yml` merged has
  none, and needs a rebase onto `main` before it can be dispatched.
- **A security boundary.** A dispatch runs `mac-run.yml` and `ci:gate` as they are on the dispatched branch, and
  anyone who can dispatch can push an edited copy of either. The controls are the repository's: only an account with
  write access can dispatch, the workflow holds no secrets, and its token is read-only (`contents: read`, and read is
  the repository default, `08-repository-hardening.md` §1). What the workflow and `ci:gate` add is narrower: inputs
  reach the shell only through `env:`, and `ci:gate`'s refusals stop a mistyped or prompt-influenced request from
  running something other than what was meant, or from passing without testing anything (`07-supply-chain.md` §3.2).
  The same write access reaches further than this workflow: a session that can push a branch can open a pull request
  whose workflow files name the `staging` environment, where the repository's one secret lives. What refuses that is
  the environment's required reviewer (`08-repository-hardening.md` §1.2), not anything in the tree, so a pending
  deployment to `staging` that a session caused is approved only after reading what it will run.

## 6. Related

- [`mise.toml`](../mise.toml) and [`mise-tasks/`](../mise-tasks) — the gates `cloud-verify.sh` runs,
  shared with `ci.yml`; edit a gate there, not in the script.
- `07-supply-chain.md` §3 (operational shell lives in the repository, not in third-party actions),
  §5 (why `.claude/` is not committed).
- `02-architecture.md` §15 — which future modules are Apple-framework-bound, and therefore outside
  what a cloud session can verify.
- `04-test-plan.md` — the requirement-to-test map a cloud session can only partly exercise.
- `03-implementation-plan.md`, "Where each milestone is built" — this boundary applied milestone by
  milestone: which remaining work a remote session can finish and verify, and which needs a Mac.
