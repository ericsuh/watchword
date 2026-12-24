# ADR 0013: Releases are signed in CI, from a tag

Status: accepted, 2026-12-24. No release has been made with it yet: both apps' unsigned builds have passed on a Mac,
and what follows needs the owner's certificates, so it is tested against stand-ins only. The rule
it implements is [07-supply-chain.md §4.1](../07-supply-chain.md); the owner's steps are
[08-repository-hardening.md §10](../08-repository-hardening.md).

## Bottom line

**Pushing a tag `v1.2.3` builds both apps, and after the owner approves the run it puts a signed, notarised Mac app in a
GitHub release and the iOS app in TestFlight.** The jobs that compile anything never see a key, the jobs that see a key
compile nothing, and the job that can write the release sees neither a key nor the repository's code.

## Problems and solutions

| Problem | Solution |
| --- | --- |
| A leaked Developer ID key lets somebody else ship a build as the owner, and revoking the certificate stops every installed copy from starting. | The keys are secrets of one GitHub environment, `release`. GitHub hands them to a job only after the owner approves it, and only for a tag `v*`. |
| A build runs a lot of code (dependencies, build tools), and any of it could read a key on the same machine. | Building and signing are different jobs on different machines. The build job hands over one zip and its SHA-256. |
| Whoever can push a tag could start a release. | GitHub lets the owner alone create a tag `v*`, and nobody move or delete one. |
| A tag can be put on any commit. | The first job refuses a commit that is not on `main` or whose `Required checks` did not pass in `ci.yml`'s own run on `main`. |
| A tag runs its own commit's workflow, first job included, and a stolen write token can merge to `main`. | Only the environment holds against that. Before approving, the owner reads every change since the last release they approved (§10.6 of the runbook). |
| A stolen write token can also make releases, branches and tags that misdirect that reading. | A script kept outside the repository compares with the newest release that has the owner's approval in GitHub's record of the run. Nobody else can make one. |
| A stolen write token can delete that record, GitHub deletes it after 90 days, and an older release to compare with can hide a change that was undone and made again. | The script names every newer tag without an approval, and stops until the owner says, from a list of their own, which release they approved last. |
| Apple's tools can report success when they failed. | Nothing is believed on an exit status alone: the notary must say `Accepted`, Gatekeeper `Notarized Developer ID`, and App Store Connect must list the build as processed. |
| An extra entitlement or library could slip into a signed app. | The app must hold exactly two executables, and each signature is read back and compared with a fixed table. |
| A published file could be swapped later by anyone who can write to the repository. | Releases are immutable: GitHub refuses a change to the files or the tag, though not to the title or the notes. |
| Someone who downloads the Mac app cannot tell where it was built. | A GitHub attestation says that a run of `release.yml` at that tag and commit stated the file's SHA-256. `README.md` gives the command that asks for all of that, because a release's notes can be edited. It does not say that anyone approved the run: the Developer ID signature does. |
| An old version with a known fault could be shipped again as new. | A version must be above every published one. |

## The design

`check` → `build-macos` → `sign-macos` → `attest` → `publish`

`check` → `build-ios` → `upload-ios`

The two lines are independent, so a failure in TestFlight does not cost the Mac release, or the reverse.

- **The version** is the tag's three numbers. **The build number** is the workflow's run number and attempt (`41.1`): it
  only rises, and it is the same for both apps.
- **`mise run app:archive`** makes the unsigned app. It is also a gate of `mac-run.yml`, so everything up to the signing
  can be tried on a Mac runner with no certificate.
- **`mise-tasks/app/distribute.py`** signs, notarises and uploads. It is one file that starts Apple's tools, `openssl`
  and `curl`, and nothing else.

## Judgement calls

- **`codesign` directly, not Xcode's export step.** Export carries over the entitlements in the archive's signature,
  and an archive built without a key has none ([Apple DTS](https://developer.apple.com/forums/thread/720887)). Signing by
  hand is [documented by Apple](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac)
  for the Mac. For iOS it means an `.ipa` made by hand, which App Store Connect has not yet been seen to accept. If it
  refuses, the fallback is to sign in the build job, which gives up the separation in the second row above.
- **Exported certificates, not Apple's cloud signing.** An API key cannot sign for Developer ID in the cloud
  ([Apple DTS](https://developer.apple.com/forums/thread/776036)).
- **No beta tags.** An App Store version is three numbers, so `v1.2.3-beta` is refused. Every build goes to TestFlight,
  which is where one is tried.
- **No waiting for CI.** If `Required checks` is still running, the first job fails and says to re-run it. Waiting would
  hold a runner for as long as the Mac tests take, to save one click.
- **GitHub's runners sign.** They are trusted for the length of one job with a key. A Mac of the owner's would shrink
  that trust, and would be one more machine to secure.
- **Crash symbols are not uploaded.** An `.ipa` made by hand has none, so App Store crash reports show addresses until
  somebody adds that step.
