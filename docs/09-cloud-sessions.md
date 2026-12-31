# Watchword — Claude Code cloud sessions

Runbook for running Claude Code *cloud sessions* (claude.ai/code, the mobile and desktop apps,
`claude --cloud`, routines) against this repository with a working Swift toolchain. Verified against
the Claude Code docs on 2026-10-13; the scripts referenced here were exercised against this package
on macOS with Swift 6.4.

The short version: a cloud session gives you `swift build`, `swift test`, the adversarial suite and the
strict-memory-safety gate — what `ci.yml` runs on Linux — and `swift format`, which `ci.yml` runs in its
Mac package job only. It will never give you Xcode. §1 is what that costs; §2–§4 is the setup.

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
| The SQLite stores and their suites | Yes, after §2, over the SQLite `mise.lock` names, which is not the build that ships | — |
| LocalAuthentication, Keychain adapters | **No** | macOS: local session, CI, or a Mac run (§5) |
| `xcodebuild`, simulators, XCUITest, AutoFill extension tests | **No** | macOS: local session, CI, or a Mac run (§5) |
| The Xcode MCP server (`BuildProject`, `RunSomeTests`, …) | **No** — needs an Xcode GUI | Local macOS session |

Two consequences for how this repository is organised, both of which already pointed this way:

- The four milestone-0 modules import nothing but `Foundation`, `Testing` and `XCTest`, which is exactly
  why they build on Linux. Milestone 2 keeps the ports and policies portable too (`RecordStore`,
  `InMemoryRecordStore`, `UnlockPolicy`, `AutoLockPolicy`, `ItemCodec`), and the SQLite stores build there against a
  pinned library (ADR 0012). `WatchwordAppleServices`' adapters compile out, so their suites are absent rather than
  red on Linux: the lists in `mise-tasks/test/` name them and require them on macOS. `WatchwordCrypto` and
  `VaultSession` build there against swift-crypto (ADR 0006). Milestone 3's `WatchwordSync` is portable in full — keys
  reach it through ports with fakes — so the sync engine, its N-device simulation and the adversarial suite "sync log"
  run in a cloud session. Its production keyring (`VaultSession`) and the suites "Vault session: sync between devices"
  and "sync with real keys" run there too, against swift-crypto (ADR 0006); its CloudKit and iCloud Drive transports and
  `SyncConflictTests` need a Mac. That portability is a property worth keeping, not an accident — it is the same
  discipline that keeps `WatchwordMatching` from importing AuthenticationServices.
- Code that *does* touch Apple frameworks — the Keychain and LocalAuthentication adapters, the PDF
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
| `download.swift.org` | The Swift toolchain archive and its signature | **No** — must be added |
| `*.swift.org` | Nothing today; keeps the setup working if swift.org moves its downloads to another subdomain | `swift.org` and `www.swift.org` are |
| `mise.jdx.dev` | The pinned mise binary (first source tried) | **No** — must be added |
| `mise-versions.jdx.dev` | mise's version index; with exact pins it is rarely consulted, but without it mise falls back to the GitHub API, which the GitHub proxy can refuse (below) | **No** — must be added |
| `github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` | The mise fallback download and the release assets of the tools pinned in `mise.toml` | Yes |
| `conda.anaconda.org` | The SQLite the package is built with on Linux | Yes |
| `archive.ubuntu.com`, `security.ubuntu.com`, `*.ubuntu.com` | apt dependencies | Yes |

The default **Trusted** allowlist contains `swift.org` and `www.swift.org` but *not*
`download.swift.org`, and that host is where every toolchain tarball lives.
On Trusted alone, setup fails with network errors that look like a broken script.

GitHub traffic is different: it goes through a separate GitHub proxy whatever the allowlist says, and
that proxy serves API requests and source archives only for the repositories attached to the session
(it answers others with a 403 saying access "is not enabled for this session"). The Claude Code docs
do not say whether release downloads from *other* repositories (jdx/mise, cli/cli) are refused the same
way, so the setup script fetches mise from `mise.jdx.dev` first and treats GitHub as the fallback. Swift comes
from `download.swift.org` and SQLite from `conda.anaconda.org`, and the package does not build without them; if another
tool cannot be fetched, `/var/log/watchword-cloud-setup.log` says so and nothing in the Swift build depends on it.

**Setup script:** this line, and nothing else:

```sh
bash watchword/.github/scripts/cloud-setup.sh || true
```

The field runs in the folder that holds the checkout, once the repository is cloned, so the line runs the
checkout's own [`cloud-setup.sh`](../.github/scripts/cloud-setup.sh). That is shell that runs as **root on a VM
holding this checkout**, so it is reviewed like `select-xcode.sh` (`07-supply-chain.md` §3), and nobody has to paste
it again when it changes. `|| true` is for a session whose checkout has no such script: a setup field that fails
keeps the session from starting. Where the checkout has another name (a fork's), change it in the line: nothing else
says that no script ran. The result is cached (§3), so a change to the script, or a bump of Swift, reaches a
session with an older snapshot when it runs the script by hand (§4).

**Environment variables:**

| Variable | Value | Why |
| --- | --- | --- |
| `BASH_DEFAULT_TIMEOUT_MS` | `600000` | A cold `swift build` or a full `swift test` run exceeds the 2-minute default, and Claude then has to shepherd a backgrounded command. |
| `BASH_MAX_TIMEOUT_MS` | `1800000` | Headroom for `WATCHWORD_LONG_TESTS=1` runs. |
| `WATCHWORD_TEST_SEED` | *(optional)* | Pin the SplitMix64 `SeededGenerator` when reproducing a nightly failure, on that night's commit. |

Set no `MISE_DISABLE_TOOLS`, and remove one from an earlier setup: `mise.toml` says which platform each tool is for,
and one that names `swift` makes `ci:swift-version` fail and `mise install swift` ignore the lock. The setup script ignores it.

Do not put secrets here: anyone who can use the environment can read the variables and the setup
script. Nothing in this repository needs a secret in a session — there are no dependencies to
authenticate to, and the GitHub proxy handles git.

## 3. What the setup script does

[`.github/scripts/cloud-setup.sh`](../.github/scripts/cloud-setup.sh), in order:

1. Installs the apt dependencies swift.org publishes for Ubuntu 24.04, while it fetches **mise** `2026.9.11` to
   `/usr/local/bin/mise`: from `mise.jdx.dev` (GitHub as fallback), checked against GitHub's published SHA-256 before
   it is unpacked. It pins the release `install-mise.sh` pins for CI (`mise run audit:mise-pins`).
2. Runs `mise trust` and `mise install swift` in the checkout with `MISE_LOCKED=1`, then `mise install
   conda:libsqlite`, then `mise install` for the rest. So a session builds with **the same Swift archive as CI's `linux`
   job**: the one `mise.lock` names by digest (`07-supply-chain.md` §3.3). A toolchain is code execution in every later
   build, so an archive that is not that one is refused, nothing else is tried, and the session starts without a
   toolchain and is told so. The same goes for the SQLite (0.6 seconds, 11 MB): without it the script warms nothing and
   tells the session that builds will stop.
3. Symlinks `swift`, `swiftc`, `swift-format` and `sourcekit-lsp` into `/usr/local/bin`. The Bash tool does not run a
   login shell, so the symlinks are what make the toolchain reachable; only the drivers are linked, because the whole
   toolchain would shadow the system `clang` for everything else on the VM. What an earlier run put on `PATH` goes
   first (an older version of the script had a profile script too), so a failed run leaves no old Swift there. For any other pinned tool, use `mise exec -- <tool>`.
4. Warms `.build` with `mise-tasks/swift.sh build --build-tests`, bounded by `timeout 150`: the script every task builds
   through, since a build with other flags would be thrown away by the first task.
5. **Announces its own failure**: everything is logged to `/var/log/watchword-cloud-setup.log`, and if the
   toolchain or the SQLite is missing at the end the script appends a note to root's `CLAUDE.md`, which the session
   loads as user instructions. A setup script cannot fail a session start, so the alternative is an agent discovering
   `swift: command not found` much later with no idea why. The note says to treat a checksum mismatch as possible
   tampering, and to install a toolchain from no other source unless the person asks.

`mise run test:scripts` runs the script itself against stand-ins for `curl`, `apt-get` and
`mise`, with every path it writes moved under a scratch directory (`WATCHWORD_SETUP_TEST_ROOT`, which
nothing else sets): each of the cases above is a test in `Tests/ScriptTests/test_cloud_setup.py`.

Two hosting constraints it is written around, and which any edit must preserve:

- **Exit 0 or the session does not start.** Every non-essential step is guarded and the script ends
  with an unconditional `exit 0`. A failed install surfaces as a warning in the startup log and a
  session without `swift`, which is recoverable; a non-zero exit is not.
- **Finish in roughly five minutes or lose the cache.** On success Anthropic snapshots the filesystem
  and later sessions skip setup entirely, starting with the toolchain and `.build` already on disk.
  Overrun that window and every session re-runs the whole thing. The snapshot keeps *files*, not
  processes, and is rebuilt when you edit the setup field, change the allowlist, or after about seven days:
  a bump of Swift reaches every session at once only if you edit the field too (a comment will do).

A setup script is the right home for all of this rather than a `SessionStart` hook: a hook would have
to live in a committed `.claude/settings.json`, and `07-supply-chain.md` §5 keeps agent configuration
out of the repository on purpose — a committed agent config is an instruction channel into every
contributor's tooling. The line that runs the script sits in the environment, not the clone, so nobody else's session
runs it unasked. Its result is also cached, where a hook would re-run on every session. This package has no
dependencies to install per-session, so there is nothing a hook would buy.

## 4. Verify a session

Ask Claude to run:

```sh
.github/scripts/cloud-verify.sh          # build, both test frameworks, adversarial, memory safety, audits, lint
.github/scripts/cloud-verify.sh --quick  # build and test only
```

That script is the honest subset of `ci.yml`: what needs no Xcode. Each gate is the same
`mise run <task>` the matching `ci.yml` step calls, after a check that the session's `swift` is the one `mise.lock` names — `ci:swift-version`, `build`, `test`, `test:adversarial`, then (without
`--quick`) `build:strict`, `audit:unsafe`, `audit:dependencies`, `audit:portable-core`, `audit:actions`, `audit:mise-pins`,
`audit:mise-lock`, `audit:known-flakes`, `test:scripts` and `lint` — so it cannot drift from CI, and it inherits the
tasks' own checks that both test frameworks and every adversarial suite actually ran. It prints a pass/FAIL line per
gate and a summary naming the Xcode-only gates it did not run, so a green result is never
mistaken for a green CI.

Three gates are skipped, with a warning and a `skipped:` line in the summary, rather than failed:
`lint` when the toolchain has no `swift format`, `audit:dependencies` when `python3` is not on
`PATH` (it parses `swift package dump-package` output with it; Ubuntu 24.04 ships it; the other audits that read
files with it are skipped too), and `test:scripts`
(the tests of the workflow and task scripts, `Tests/ScriptTests`) when `python3` or `jq` is missing. `build:strict`
runs: the session's Swift 6.4 supports `-strict-memory-safety`.

When `mise` is not on `PATH`, or `mise tasks info build` fails (a mise older than `mise.toml`'s `min_version`, an
untrusted checkout, or a config it cannot parse), the script stops and says what to run. There is no fallback to plain
`swift`: the package is built with the SQLite mise installs.

**Build through the tasks** (`mise run build`, `mise run test`), or `bash mise-tasks/swift.sh build|test <arguments>`,
which is what they call: it runs the Swift `mise.lock` names, whatever is on `PATH` (only mise's own overrides, such as
`MISE_SWIFT_VERSION`, change that: set none), and shows the compiler, the linker and the loader the one SQLite named
there (ADR 0012, D3). A plain `swift build` or an editor's build does not, and then
one of two things happens, both on purpose:

- **No `sqlite3.h` on the machine:** the build fails at `Sources/CSQLite/shim.h` with a missing header.
- **A system SQLite on the machine**, as the cloud image has (Ubuntu's 3.45.1): the build passes against that library,
  and the suite "SQLite version" fails. Do not change the version it names to make it pass.

For both, and when a task stops with "The SQLite that mise.lock names is not installed here", run
`mise install conda:libsqlite` and use the tasks (`mise install swift` where it says that of Swift). No task installs it
for you, and no install changes `mise.lock`: `mise.toml` sets both for every machine (`07-supply-chain.md` §3.3). The
tasks also refuse a checkout whose path holds white space, a quote, a backslash, `$`, `#` or `:`, which pkg-config would
split, expand or cut short.

If `swift` is missing, read the log first — it names the failure:

```sh
cat /var/log/watchword-cloud-setup.log
```

A successful run ends with `SUCCESS: swift is on PATH at …`. Note that a setup script that *fails*
still reports success to the session-start UI, because it is required to exit 0; "initialised without
error" is therefore not evidence that anything installed. Causes, in likelihood order:

1. **Network access is `Trusted`, not `Custom`.** The most common cause; `mise.jdx.dev` and `download.swift.org` are
   unreachable, and the log shows the refused download.
2. **The setup script field is empty**, or holds a copy of an old version of the script instead of the line in §2.
3. **A cached snapshot predates your change.** The setup script does not re-run when an idle VM is restored, so edits
   and a Swift bump reach only new snapshots; `cloud-verify.sh` then fails at "session's Swift". Recover in place by
   running the script from the checkout: `.github/scripts/cloud-setup.sh` (it is idempotent and safe to re-run as root).
4. **Setup overran five minutes**, so nothing was cached and every session repeats the whole install.

A SQLite that could not be installed shows as `FAILURE: no SQLite to build the package with`; its host,
`conda.anaconda.org`, is on the default list (§2).

`mise` problems show up in the same log as `mise could not be installed` (both sources failed or the checksum did not
match), or `mise install swift` FAILED followed by the tail of `/tmp/watchword-cloud-setup/mise.log`. The usual cause is
a host missing from the allowlist (§2); a checksum mismatch is not a network problem (§3).

Mind the platform gap: a cloud session builds with swift.org's Swift 6.4.0, as `ci.yml`'s `linux` job does, and
`ci.yml`'s Mac jobs with Xcode 27.0's Swift 6.4.0 on macOS 27. The release is the same, but the compiler builds, the
SDKs and CryptoKit differ. Cloud-session green is a signal, not the gate — `ci.yml` is the gate.

## 5. Mac-only gates from a cloud session (`mac-run.yml`)

`.github/workflows/mac-run.yml` runs one gate on one branch on a GitHub macOS runner, and does nothing else. A cloud
session pushes its work to a branch, dispatches the workflow on that branch, and reads the job log, so CryptoKit code,
the Keychain adapters and the app's UI tests are compiled and run before anything reaches a pull request. It never
gates a merge; `ci.yml` does.

| Input | Values | Meaning |
| --- | --- | --- |
| `gate` | `test`, `test:adversarial`, `build`, `build:strict`, `lint`, `app:test`, `app:release`, `app:archive`, `app:screenshots`, `fuzz`, `check` | The matching steps of `ci.yml` (below); `app:archive` is what `release.yml`'s build jobs run, `app:screenshots` is `screenshots.yml`'s capture, `fuzz` `security-nightly.yml`'s fuzz job |
| `filter` | empty, or one line not starting with `-` | `test`: a `swift test --filter` regex. `app:test` with `ios` or `macos`: an `-only-testing` identifier such as `WatchwordMacUITests/OnboardingAndUnlockTests`. Must match at least one test |
| `platform` | `macos`, `ios`, `all` | `app:test`, `app:release`, `app:archive` and `app:screenshots` only; `all` runs both schemes in one job (120-minute limit) and takes no filter; `app:archive` takes no `all` |
| `appearance` | `light`, `dark` | `app:screenshots` only: `dark` captures the dark set |
| `device` | `iphone`, `ipad` | `app:screenshots` with `ios` or `all` only: `ipad` captures on an iPad simulator |
| `repeat` | empty, or 2 to 100 | `app:test` only: run the selected tests that many times, stopping at and failing on the first failure, with no retry (`app:test --repeat`). Empty runs them once, with the one retry `ci.yml` makes |
| `xcode` | `27.0` | `xcode-27` (macOS 27), every gate: the one Xcode `ci.yml` runs. The input stays so that a dispatch names its toolchain, and a later Xcode is one more choice |

Each gate runs what `ci.yml` runs. Three of them together are its Mac package job: `test` (`ci:swift-version`,
`audit:dependencies`, `build -v`, `test --coverage`), `build:strict` (`build:strict`, then `audit:unsafe`) and the first
step of `lint`. The rest of `lint` is what `ci.yml` runs on Linux, here on a Mac's bash and Python (`test:scripts`,
`audit:actions`, `audit:mise-pins`, `audit:mise-lock`, `audit:unsafe` and `audit:known-flakes`). `app:release` is the
step of two `app-tests` legs (the Release configuration built and read for Debug-only facilities), and `build`,
`test:adversarial` and `app:test` are single steps. The exceptions: a filtered `test` runs only the matching tests,
without coverage or the audit and build steps; `app:test` omits the iOS leg's best-effort AutoFill step; `fuzz` is the
nightly's `fuzz --max-total-time 1800` (findings in the artifact's `artifacts/`, and in the fallback a slow or hung
input named, with its replay command, in the failure summary, as is a corpus path that names no input; the summary's
`::error::` lines sort the targets into findings, with the files each wrote, refusals and crashes), in the nightly job's
90 minutes rather than 60, since its worst case under libFuzzer is about 83 (`docs/04-test-plan.md` §6.8); `app:archive`
is a dry run of a release up to where the keys begin (ADR 0013), with a version and team ID of no release, and for iOS
it prints `altool`'s help and fails if that does not define, for an upload, an option the upload is given; and `check`
has no `ci.yml` job, being `mise.toml`'s local aggregate. A request that cannot mean what it says is refused before
anything builds: a filter that starts with `-` or is given to a gate other than `test` and `app:test`, `app:test all`
with a filter, `app:archive all`, `appearance` or `device` on any gate but `app:screenshots` (and `ipad` with `macos`),
and `repeat` on any gate but `app:test` or outside 2 to 100. A filtered run that executed no test fails too, where
`swift test` and `xcodebuild` would report it as passing.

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

The tour is eleven parts, each with a launch and an account of its own (`04-test-plan.md` §5.1), and most of a capture.
Measured on `xcode-27` when it had nine (runs 48203381479 and 48203377883): on the iOS simulator the parts took 1138 s
together (59 to 215 s each), and the capture step 27 minutes, about two of them the build and six the simulator's
boot and the app's install; on macOS the parts took about 400 s together (31 to 61 s each), and an `app:test macos`
gate step, every UI test and the tour, 17 minutes. Budget forty minutes from the job's start before deciding an iOS
capture is stuck, and twenty for macOS; the job's own limit is 60 minutes. A run can also wait an hour or more for a
runner before it starts (48203381479 waited 71 minutes): that is the queue, not the capture, and the job's start time
says which. Do not dispatch the same request again while one is queued or running.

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
