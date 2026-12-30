# Watchword — Repository hardening runbook

The controls `07-supply-chain.md` §4 lists as `[planned]` need repository-admin access rather than
code. This is the procedure, as `gh` commands, in an order that does not lock you out.

Context these commands assume, verified 2026-10-13: `ericsuh/watchword` is **public** and
**user-owned**, default branch `main`. Public repos get branch protection, rulesets, and secret
scanning on every plan, so none of this needs a paid plan. A user-owned repo has no teams, which
changes the review settings in step 4.

> These are composed from the GitHub REST API contracts, not executed here — `gh` is not
> authenticated in the environment the rest of this work was validated in. Run them yourself and
> check step 9's verification output.

## Read this first: two ways to lock yourself out

**1. Required signatures with no signing set up.** As of this writing `git log --format='%G?'`
reports `N` (unsigned) for every commit on this branch, and `commit.gpgsign` is unset. Turning on
required signatures before step 2 means your next push is rejected.

**2. Required signatures while PR #1 is open.** Protection requiring signatures rejects a merge
whose commits are unsigned. PR #1's commits are unsigned. So either merge PR #1 first and enable
signatures after (simplest), or re-sign its commits:

```sh
# Only on a branch nobody else has checked out.
git rebase --exec 'git commit --amend --no-edit -S' main
git push --force-with-lease
```

Steps 1–7 are safe to run with PR #1 open. Step 8 (signatures) is the one to defer.

## 1. Make the default token read-only and allow only GitHub-owned actions

The highest-value pair, and it pairs directly with the SHA pinning in `07-supply-chain.md` §3.1. With `setup-xcode`
removed, the actions in use are `actions/checkout`, `actions/upload-artifact`, `actions/download-artifact` and
`actions/attest`, all GitHub-owned, plus one exception: `anthropics/claude-code-action` in `claude-pr.yml`
(`07-supply-chain.md` §3.2), a composite action that itself runs `oven-sh/setup-bun`. Both are allowed by name at the
SHAs the workflow and the action pin; nothing else third-party may run, and a workflow naming anything else fails to
start.

```sh
# Default GITHUB_TOKEN is read-only; workflows cannot approve PRs.
gh api -X PUT repos/ericsuh/watchword/actions/permissions/workflow \
  -f default_workflow_permissions=read \
  -F can_approve_pull_request_reviews=false

# Actions are enabled, but only a selected set may run.
gh api -X PUT repos/ericsuh/watchword/actions/permissions \
  -F enabled=true -f allowed_actions=selected

# That selected set is: GitHub-owned, plus claude-code-action and the setup-bun it pins, each at one SHA.
# No other third-party action, not even "verified creator".
gh api -X PUT repos/ericsuh/watchword/actions/permissions/selected-actions \
  --input - <<'JSON'
{
  "github_owned_allowed": true,
  "verified_allowed": false,
  "patterns_allowed": [
    "anthropics/claude-code-action@8041f1d17e0e7d2f2cfe35002962e9f26237c0bb",
    "oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6"
  ]
}
JSON
```

If another third-party action is ever genuinely needed, add it to `patterns_allowed` **pinned to a
SHA** (`owner/repo@<40-hex>`), which `mise run audit:actions` also requires, on every pull request. Bumping
`claude-code-action` means updating both entries: its own SHA, and the `setup-bun` SHA in that
release's `action.yml`.

### 1.1 The `screenshots` label

`screenshots.yml` (`07-supply-chain.md` §3.2) captures a pull request's screens when the pull request carries the
`screenshots` label. It uses GitHub-owned actions only, so the allowed-actions list above needs no entry for it, and
the read-only default token is right for it: its one comment job asks for `pull-requests: write` in the file.
The label exists: it was created, plain grey and without a description, the first time it was applied through the
API. Give it a description, or recreate it in a repository that lacks it, with:

```sh
gh label create screenshots --repo ericsuh/watchword --color 5319E7 --force \
  --description "Capture the app's screens for this pull request and attach them (screenshots.yml)"
```

Applying a label needs triage access, which is who may start a capture this way. (The other way, a line that is
exactly `[screenshots]` in a head commit's message, works only on a branch of this repository, where pushing needs
write access.) GitHub treats label names that differ only in case as one label, and so does the workflow, so a
label created as `Screenshots` works too. The comment job asks for `actions: read` beside `pull-requests: write`, to
list the run's own artifacts; neither needs a repository setting changed. Do not add any `Screenshots` job
to the required checks in step 5: the workflow skips most pull requests, and a required check that is skipped counts
as passing while one that never reports blocks the merge.

### 1.2 The `staging` environment

`claude-pr.yml` holds the one secret a pull request's workflow can ask for (`07-supply-chain.md` §3.2), and its
`authorize` job cannot be what protects it: on three of its four triggers GitHub runs the pull request's own copy of the
workflow, and any workflow on a branch of this repository may name `environment: staging`. What decides who reads the
secret is the environment. Nothing in the tree creates it or shows how it is set, so it is created here and printed in
step 9.

```sh
# The secret lives in the environment and nowhere else. A repository secret of either name would be readable by
# every workflow, whatever the environment's rules; this should print nothing.
gh secret list --repo ericsuh/watchword

# One required reviewer (the owner), and only selected refs may deploy. `prevent_self_review` stays false: on a
# single-owner repository the person who asks for a review is the only one who can approve it.
owner_id=$(gh api users/ericsuh --jq .id)
gh api -X PUT repos/ericsuh/watchword/environments/staging --input - <<JSON
{
  "wait_timer": 0,
  "prevent_self_review": false,
  "reviewers": [{ "type": "User", "id": $owner_id }],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true }
}
JSON

# The refs the workflow runs from: the default branch (`issue_comment`) and pull-request merge refs (the other
# three triggers). Nothing else.
gh api -X POST repos/ericsuh/watchword/environments/staging/deployment-branch-policies \
  -f name=main -f type=branch
gh api -X POST repos/ericsuh/watchword/environments/staging/deployment-branch-policies \
  -f name='refs/pull/*/merge' -f type=branch

# One of the two, as an environment secret (the command prompts for the value; it is never on a command line).
gh secret set CLAUDE_CODE_OAUTH_TOKEN --repo ericsuh/watchword --env staging
```

Whether GitHub matches `refs/pull/*/merge` as written is not something these commands can show: after running them,
open a pull request and confirm that a `Review` run reaches the approval prompt rather than being refused for its
ref, and adjust the pattern if it is refused.

With the reviewer set, every Claude run waits for an approval, the owner's own included. That approval is the
control, so it is worth ten seconds each time:

- **Which workflow is asking.** The pending deployment names its workflow and job. It should be `Claude PR`, job
  `Review` or `Respond`. A deployment to `staging` from any other workflow is a workflow someone added to reach the
  secret: reject it.
- **Whether the pull request touches `.github/`.** On `pull_request`, `pull_request_review` and
  `pull_request_review_comment`, what runs with the secret is the pull request's copy of the workflow files. If the
  pull request changes anything under `.github/`, read that change before approving, or reject and ask for the
  review with an `@claude` comment instead: `issue_comment` runs the default branch's copy.
- **Whose pull request it is.** An approval on a stranger's pull request is the case `07-supply-chain.md` §3.2
  records as open: the review reads text its author wrote, with the secret in reach.

If the pull-request triggers are ever dropped from `claude-pr.yml`, remove the `refs/pull/*/merge` policy in the same
change: the environment can then admit the default branch alone, and a pushed branch can no longer ask at all.

## 2. Set up commit signing locally (prerequisite for step 8)

SSH signing is the least friction on macOS if you already have an SSH key.

```sh
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
git config --global tag.gpgsign true

# Register the SAME key again, as a signing key. An authentication key does not
# make commits show as Verified; this is a separate key type on GitHub.
gh ssh-key add ~/.ssh/id_ed25519.pub --type signing --title "watchword commit signing"

# Confirm: the new commit should report "G".
git commit --allow-empty -m "signing check" && git log --format='%h %G?' -1
git reset --hard HEAD~1
```

## 3. Enable secret scanning and push protection

Free on public repos. Push protection is the one that matters — it blocks a credential at
`git push` instead of telling you about it afterwards.

```sh
gh api -X PATCH repos/ericsuh/watchword --input - <<'JSON'
{
  "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" },
    "secret_scanning_validity_checks": { "status": "enabled" }
  }
}
JSON

gh api -X PUT repos/ericsuh/watchword/vulnerability-alerts
```

`automated-security-fixes` is deliberately **not** enabled: it opens auto-merging dependency PRs,
and `07-supply-chain.md` requires a human to read the diff between two pins.

### 3.1 Code scanning (CodeQL default setup)

Already enabled, and the only CI that runs without a workflow file in the tree. It surfaces on
pull requests as the `Analyze (swift)` check. Confirm the configuration rather than assuming it:

```sh
gh api repos/ericsuh/watchword/code-scanning/default-setup
# Expect: state "configured", languages ["swift"], query_suite "default",
#         threat_model "remote", schedule "weekly".
```

To change the query suite — `security-extended` trades more findings for more false positives,
which is usually the right trade on a password manager:

```sh
gh api -X PATCH repos/ericsuh/watchword/code-scanning/default-setup --input - <<'JSON'
{ "state": "configured", "query_suite": "extended" }
JSON
```

Read findings from the CLI so a review does not depend on the web UI:

```sh
gh api repos/ericsuh/watchword/code-scanning/alerts \
  --jq '.[] | {rule: .rule.id, severity: .rule.security_severity_level, state,
               path: .most_recent_instance.location.path}'
```

**`Analyze (swift)` is not in the step 5 required-check list, and that is a live choice rather than
a settled one.** Arguments both ways, since this is exactly the sort of thing that gets decided by
accident:

- *For requiring it:* it does real work, not a check that passes by doing nothing. A memory-safety or injection finding landing on `main` is the kind of
  regression this project cares about most.
- *Against:* the queries are versioned by GitHub, so a query-pack update can turn a green `main`
  red without any change here — a different failure mode from the rest of the list, where a red
  check always means a commit broke something. It also blocks merges on an analysis that has no
  pinned version (`07-supply-chain.md` §3.4).

Recommendation: leave it advisory until the first month of alerts shows the false-positive rate,
then require it. It cannot join `Required checks` (that job only sees `ci.yml`'s own jobs), so if you
do require it, add `"Analyze (swift)"` to `contexts` in step 5 **and** to the expected-count sentence
in step 9 — and re-check both after ever enabling a second language,
because the context name is derived from the language set.

## 4. Merge hygiene

```sh
gh api -X PATCH repos/ericsuh/watchword --input - <<'JSON'
{
  "allow_squash_merge": true,
  "allow_rebase_merge": true,
  "allow_merge_commit": false,
  "delete_branch_on_merge": true,
  "allow_auto_merge": false,
  "web_commit_signoff_required": true
}
JSON
```

`allow_auto_merge: false` is deliberate: auto-merge lands a PR the moment checks go green, which
removes the human read of the diff that is the actual control.

## 5. Branch protection on `main`

Require one check, `Required checks`: the last job in `ci.yml`, which needs every other job there
and fails unless each succeeded — on Linux the plan, the package's tests with the security suite and
the strict build, and the script tests and audits; on the `xcode-27` (macOS 27) runner the package's
tests, strict build and swift-format, and the macOS and iOS-simulator app tests with the two Release
builds. The Mac jobs may be left out of a run, by the rule below and no other way.

### When a run leaves the Mac jobs out

> A Mac job may be left out of a run only where the run can show that it could report nothing new, or where the run
> cannot let anything merge. Whatever cannot be shown (an API error, a truncated list, an unknown event) runs
> everything. `Required checks` never reports success for a tree whose Mac jobs have neither run green nor been shown
> unnecessary.

`ci.yml`'s `plan` job decides, on Linux, in a few seconds, and says why in its log and the run's summary. It has three
answers, and one case in which it gives none and fails.

**A failure of `main` lasts until something newer passes.** So a `none` never rests on one commit alone: it rests on a
chain of tested commits, and on the last run that tested all of `main` whoever merged what. A commit C of `main` is
**shown tested** if

- a run of C itself passed: the newest run of this workflow on C, for a push, a dispatch or the weekly schedule, that
  passed or failed is one that passed. Each of the three runs everything or rests on this rule, so each is as good; or
- no run of C has passed or failed, the five facts below hold for C, and a run of C's parent, by the first point,
  passed. That is one step back and no more: a parent whose runs failed, were stopped, are still going or do not exist
  shows nothing.

And **`main` stands** if, of the scheduled and dispatched runs on `main` created in the last 60 days, whatever commits
they were on, the newest that passed or failed is one that passed. Those run every Mac job, and nothing else would
remember a weekly run that fails after another commit has been merged over the one it tested. None that passed is not
taken for none that failed: a failure 61 days old is no longer listed, and a schedule can have stopped (below).

A run passed or failed by what its newest attempt says, a re-run that has said nothing yet leaving the one before it
(its jobs are listed in pages of 30, every attempt's: asked for the 100 jobs of ten attempts at once, GitHub answers 502):

- **passed**: its job `Required checks` succeeded;
- **nothing yet**: that job is not listed; or it did not succeed, and all that was wrong is jobs that never started (no
  runner came, or the run was cancelled while they queued, by a person or by a newer run);
- **failed**: anything else. A job stopped *after* it started counts here, whoever or whatever stopped it, because the
  API does not tell a job that somebody stopped from one that ran out of its time: both are `cancelled`, in a run that
  is `cancelled` (the nightly's scheduled runs 49009956804, 50026340287 and 50269371516, each with one job stopped by
  its limit of 120 minutes). A test that hangs must not pass for a run nobody finished.

The jobs API lists `Required checks` only once every job it needs is done, so a newer run or re-run under way is not
seen, and an older pass on the same commit stays the last word meanwhile. That is sound: the same tree did pass.

**What it costs.** A merge made before its parent's push run has finished runs every Mac job, and so does each merge
after it until one of those runs finishes: leave a push run of `main` its hour before merging the next pull request.
Where `main` does not stand every run but a draft's is whole, and `plan` says which run failed or that none has passed.
**Fix it, then dispatch `ci.yml` on `main`** (`gh workflow run ci.yml --ref main`), and merge nothing until that has
finished: a push to `main` cancels it, and a dispatch stopped part-way counts as failed. A re-run of the failed run that
passes, if nothing needed fixing, and the next Sunday's run do as well. The first run of all needs such a dispatch, or a
Sunday, too.

**`none`, for a push to `main`** of a commit M that is shown tested, where `main` stands. The usual case is the second
point: M's own run is the one asking, and M's tree is one its pull request's own run tested. The five facts are each
asked of the API about M:

- (a) M has one parent P, as a squash or a rebase of one commit gives;
- (b) of the pull requests listed for M (one page, fewer than 100), exactly one is merged with M as its merge commit,
  and it is into `main` of this repository; H is its head;
- (c) M's tree is H's tree;
- (d) P is an ancestor of H: the comparison of P with H gives P as the merge base and H as behind by 0;
- (e) the newest run of this workflow for a `pull_request` event on H that passed or failed, as above, is one that
  passed.

A pull request's run tests the merge of H into `main` as `main` stood then. By (d), H contained everything `main` had
when the merge happened, so that merge was H's own tree, and by (c) the tree now on `main`. A direct push, a revert
pushed by hand, a merge commit, and an administrator's merge past a red check, of a branch that was behind or before
the pull request's first run has finished each fail one of the five and run everything.

What (e) knows is the head commit and the job's name. It does not know which pull request that run was for, or which
base it merged H into: the API does not say so reliably of a past run. The name is the evidence for the base, since only
a run whose own copy of `ci.yml` calls its gate `Required checks` has it, and that copy gives the name only to a pull
request into `main`. A copy that says otherwise is the case under "Whose word the check is", below.

**`none`, for a ready pull request into `main` that changes documents only**, over a commit B that is shown tested,
where `main` stands. The run's commit is a merge of B, a commit of `main`, and the pull request's head (below). Every
file in the comparison of B with that commit (more than none, fewer than the 300 one comparison lists) must be
`CLAUDE.md`, `README.md` or a `.md` file under `docs/`, both names of a rename included; a kind of change the script
does not know counts as something else. Nothing a Mac job builds or runs reads those files: `test_ci_workflow.py` fails
if a Swift file, a manifest or `Apps/project.yml` names one in a string. (Some script tests do read them, and run on
every pull request, on Linux.)

Without what is asked of B, documents over a `main` that had broken would merge as green and become the evidence for the
next push.

**`draft`, for a draft pull request**, which GitHub does not merge. The gate of a draft's run is named `Draft checks`,
never `Required checks`: a check's name is all branch protection sees, and a check stays on its commit after the pull
request is marked ready. `ready_for_review` is among the workflow's triggers, so marking it ready starts the run that
decides; until that run's gate reports, the merge box waits. Re-running a draft's run later gives the same event, and so
`Draft checks` again. It also joins the pull request's concurrency group, so doing that after marking it ready can
cancel the run that counts, which is then red, never green: re-run that one.

**`full`** is the answer to everything else: a dispatch, the weekly run (below) and any event the script does not know
included. A pull request into a branch other than `main` runs everything too, and its gate is named `Branch checks`:
nothing shows that other branch was tested, and a green `Required checks` there would stand on the head commit if the
pull request were then pointed at `main`. "`main`" is exact. GitHub's expressions ignore case, so a base called `Main`
gets the gate the name `Required checks`; the gate's own script compares again and fails there.

**No answer, and a red run, where a ready pull request's run is not testing its merge into `main`.** The commit such a
run tests is one GitHub made, when it saw fit. Where the API shows that it is not a merge of two parents, that its
second parent is not the pull request's head, or that its first is not a commit of `main`, `plan` fails and the gate
with it: running every job would test the wrong tree under the right name. Where the API cannot be asked, the Mac jobs
run.

After changing a pull request's base to `main`, **push a commit to it** to get the check. Do not close and reopen it:
that starts a run too, but nothing makes GitHub merge again first, and the run could test the merge into the old base.
`plan` refuses such a run where it can see it, with a line that says the same.

`required` does not take the plan's word alone. It accepts `none` or `draft` only if the listing it reads shows the
`Plan` job once, completed and successful, `draft` only under the name `Draft checks`, and then only if every Mac job is
listed as skipped, with no runner: one that ran, was cancelled or is missing fails it. The Mac jobs' `if:` asks for
`full` in so many words, so a plan that fails, is cancelled or never gets a runner leaves them skipped, and the gate
fails. GitHub lists a skipped matrix as one job, under a name it does not document; the gate knows three forms of it and
fails on any other, so a wrong guess turns the check red and not green.

### Whose word the check is

A check belongs to a head commit, not to a pull request. A pull request's run uses the `ci.yml` in the merge of its head
and its base, `plan` and `required` included, so whoever can write either one decides what the run's check says. For a
fork that is the pull request's own diff alone, since a fork cannot create a branch here (it can still name any that
exists as the base), and the control is the read of that diff under `.github/` (§6). An account that can push here can
do more: put a changed `ci.yml` on some other branch, open a pull request into it from the same head commit, and so put
a green `Required checks` on that commit, with nothing under `.github/` in the diff that is read before the merge into
`main`. No condition in the tree can prevent that. Against such an account the control is **who has write access**, and
nothing in this section is more (`07-supply-chain.md` §3.2).

### The weekly run on `main`

`ci.yml` runs on a schedule too, on `main` as it stands, Sundays at 06:43 UTC, and always whole: six Mac jobs a week. It
finds what a check on a head commit let through, whether by mistake or by the case above, and a runner image that has
changed under a tree that has not.

- It has a concurrency group of its own, so it neither cancels a push's run on `main` nor is cancelled by one, and the
  gate's search for a newer run (below) counts scheduled runs only against each other. A push and a dispatch on `main`
  share a group.
- Its gate is named `Required checks`, on the commit at the tip of `main`. Branch protection reads a pull request's head
  commit, and a squash or a rebase merge makes a new commit of it, so this check neither lets a pull request merge nor
  blocks one.
- It counts for the commit it was on, as a push's run or a dispatch does, and for `main` as a whole ("`main` stands",
  above): until one that fails is answered, no run but a draft's leaves its Mac jobs out.
- **Who sees a failure.** GitHub notifies one person, whoever last changed the `cron` line, and only if their
  notification settings include failed workflows. Otherwise it is a red run in the Actions tab, a red check on the tip
  of `main`, and the reason `plan` gives for every whole run after it; it stops no merge. So look at the last scheduled
  run before a release (`gh api "repos/ericsuh/watchword/actions/workflows/ci.yml/runs?event=schedule&per_page=1" --jq
  '.workflow_runs[] | {created_at, conclusion, html_url}'`), and check that there is a recent one: GitHub drops
  scheduled runs under load, and disables the schedule of a public repository after 60 days without activity.

### How the gate judges the jobs

"Each succeeded" is judged leg by leg, from the API, not from `needs.*.result`. A matrix job's result is not its
legs' together: in run 44175108735 the `Package tests (Xcode 16.4 / macOS 15)` leg (dropped with Xcode 16 on
2026-12-10; `package-tests` is one job now, but `app-tests` is still a matrix) waited 33 minutes for a runner
and was cancelled by the platform without running a step, `needs.package-tests.result` was still `success`, and this
check passed (`06-adversarial-review.md` Z119). So the job lists every job of its own run attempt
(`gh api …/actions/runs/$RUN_ID/attempts/$RUN_ATTEMPT/jobs`, every page) and fails unless each one but itself is
`completed` with conclusion `success` (or left out by the rule above), and unless the names are exactly the lists it
expects (`EXPECTED` and, for the Mac jobs, `MAC_JOBS` in the step, which a script test holds equal to the jobs and
matrix legs in the file): a leg still queued fails it rather than
being waited for, and so does a leg that was never created. A failed request or an empty listing fails it too. That
is why this job has `actions: read` (`07-supply-chain.md` §3.2). A re-run is judged by the new
attempt's listing, which in that run's attempt 2 listed every job, the ones carried over included; GitHub's REST
description does not say so, and if a later attempt ever listed less, the gate would fail, not pass.

A job cancelled with no runner and no step tested nothing, so it fails the gate like any other, but the gate names it
apart: a job listed as `completed`, `cancelled`, with no `runner_name` and no steps "never ran". A job that had a runner
or ran a step is never put there. Three causes list such a job exactly alike: GitHub never gave it a runner (the job's
page says "The job was not acquired by Runner of type hosted even after multiple attempts"), a newer push cancelled the
run while the job queued (`ci.yml`'s `concurrency` group with `cancel-in-progress`: "Canceling since a higher priority
waiting request for CI-refs/pull/N/merge exists"; a re-run of an older run of the branch joins the group too, and
cancels this run the same way), or a person cancelled it. The first wants the failed jobs re-run; the second, when the
canceller is a newer run, must not be re-run, since that spends up to six macOS jobs on a commit nobody wants and,
rejoining the same group, is likely to cancel the newer run. Only the annotations tell the three apart, and reading them
needs `checks: read`, which the job does not have and was not given for words alone.

The gate often starts before the jobs API has caught up with a cancel: GitHub counts `needs:` done once the run is
cancelled and starts `Required checks` (`always()`) at once, while the listing still shows some of the cancelled jobs
`queued` for a few seconds. The gates of runs 48088235848 and 48065231941 saw eight jobs queued and four cancelled, as
did 48232841801's (job 148071589333; the API lists all twelve of each cancelled since). Since every job is in `needs:`,
a job listed unfinished with no runner and no step is one the run was cancelling: it "had not started when this check
ran", tested nothing, and is named so in a line of its own among the jobs that never ran, not as a failure ahead of
them. A job unfinished on a runner is a failure line like any other.

So when a job of the run was cancelled or is not `completed`, the gate asks two more questions it can answer with
`actions: read`: this attempt (`actions/runs/{id}/attempts/{n}`: its workflow and its head repository and branch), then
the workflow's runs of that branch (`actions/workflows/{id}/runs?branch=...`), for another run of the same head
repository, branch and kind (pull request; push and dispatch; schedule) that is newer than this one. A superseded run
always has one, and with one listed the gate names it (the greatest such ID listed). For a push, a dispatch or the
weekly run it says that this run is superseded, there is nothing to re-run and that one counts, whatever cancelled the
jobs. For a pull request's run it says so on a condition the listing cannot settle: that the newer run is of the same
pull request, and not of a draft. A run of another pull request from the same head branch does not count for this one
(into another branch its gate is not even named `Required checks`), and the gate then says to re-run this run; nor does
a draft's, and marking the pull request ready starts the run that does. A superseded run always has a job cancelled or
unfinished in the gate's listing (the newer run cancels whatever had not completed); a run whose every job completed,
none cancelled, was cut short by nothing, so its failures are its own and the gate asks nothing more. "Newer" is by run
ID, which a run keeps through every re-run, and never by a time: GitHub's REST description says of `run_started_at` "The
start time of the latest run. Resets on re-run.", and the attempt endpoint's `created_at` is the attempt's (run
43819230576: 06:47:44 for attempt 1, 07:56:57 for attempt 2, while the run's own is 06:47:44). Ordered by either,
re-running an obsolete run reverses the answer: the current run, cancelled by the old one's re-run joining the
concurrency group, would be told it was superseded by the old one, and a re-run of an obsolete run made after a newer
run started would be told no newer run exists and to re-run. GitHub does not document that IDs grow with creation; in
the window below, no run with a higher ID was created before one with a lower ID (452 runs, every workflow), and 129
pairs of runs adjacent by ID share a creation second, which a time order would leave tied. Matching kind, head
repository and branch name is not the same as the concurrency group, which is keyed on the ref (`CI-refs/pull/N/merge`
for a pull request): it is wider in one way, since a newer run of another pull request from the same head branch matches
too, which is why what the gate says of a pull request's newer run has that condition, and narrower in another (a
renamed head branch, below). A run whose head repository or branch the API does not give (a deleted fork) matches
nothing. GitHub does not document the order of that listing either (newest first today), so no verdict rests on it. A
newer run on the page is newer in any order. The gate reads one page of 100 and says no newer run is listed, or names
the one that counts, only when that page is the whole listing: it holds at least the answer's `total_count` different
runs (a run listed twice counts once), this run among them. Otherwise a branch with more runs than a page could, listed
oldest first, show this run and 99 older ones and keep every newer run on the next page. With a newer run on a page that
is not the whole listing, the gate says the branch's newest run of the same head repository and kind counts, that one or
one created after it. No branch has come near a page: on 2026-12-09 the busiest branches had 73, 45 and 25 `ci.yml` runs
and `main` 20 (`actions/workflows/{id}/runs?branch=...&per_page=1`, `total_count`), so reading every page would add
requests and a bound of its own for a case that has not arisen, where saying it cannot tell advises nothing wrong.

Three more things stand between "no newer run is listed" and "there is no newer run", and GitHub promises none of them,
so the gate says only the first. The `branch` filter must match pull request runs at all: GitHub's REST description
documents it only as "the name of the branch of the `push`", and the gate uses it to list `pull_request` runs too. If it
stopped matching them, this run would be missing from the page, and the gate would say it cannot tell, which advises
nothing wrong. The listing must be current when the gate reads it: the REST description counts `branch` among the
parameters of a search (those with the 1,000-result cap), and the gate reads it about 3 s after a superseding run is
created. If that listing lags, the page is whole by its own `total_count`, this run is on it, and the newer run is not.
And the newer run must carry this run's branch name: the concurrency group is keyed on the pull request's ref, the match
on the stored `head_branch`, so if a pull request's head branch is renamed while this run queues, the next push's run
has the new name and `branch=<old name>` never lists it. Either of those last two gives a superseded run the verdict
below and its advice to re-run, which spends up to six macOS jobs and, rejoining the concurrency group, cancels the
newer run. So the verdict says a newer run is not listed, never that there is none, and its advice to re-run asks the
reader to look at the pull request or branch for a newer run first. So far the listing has kept up: three of three
superseded gates on this pull request's branch (check runs 148080969618, 148090769755 and 148102025480) named the run
created about 3 s before; no rename has been tried against a live run. A possible later refinement, for a `pull_request`
run: also call the run superseded when this attempt's `pull_requests[]` holds an entry whose `head.sha` differs from the
run's `head_sha`, which does not depend on the listing. GitHub's REST description says those entries "do not necessarily
indicate pull requests that triggered the run", so it could only add a "superseded", never take one away.

With no newer run listed, and only jobs that never ran or had not started failing (every other job passed and every job
is listed), the first error says that no newer run of the workflow is listed for the branch, so no newer push the gate
can see cancelled them, names runner capacity, a re-run of an older run of the branch and a person's cancel, with the
words on the job's page, and, no newer run being listed, says to re-run the failed jobs unless someone cancelled the run
on purpose or the pull request or branch shows a newer run; it says "every other job succeeded" only when one did, and
"no job of this run ran" when none did. If either request fails, this attempt's head repository or branch is missing,
the listing gives no `total_count`, the page is not the whole listing, or it lacks this run, it names all three causes
(runner capacity, another run of the branch, a person), each with its page's words or its remedy, says which of those
six things kept it from looking, in words true of that case alone, and says it cannot tell. That run-level line comes
first, before any job's, and the step prints ten errors at most: GitHub makes annotations, which the check and the run's
summary show, of a step's first ten error lines only
(https://github.com/actions/toolkit/blob/main/docs/problem-matchers.md, "10 error annotations ... per step"), and the
rest stay in the log. Run 48228476556, superseded, printed two lines for each of its eleven jobs that never ran before
saying so, and its check showed ten lines about five jobs and not the one that mattered. With no diagnosis, the
run-level line is "Not every job of this run succeeded". After it comes one line a job (a job that ran and failed, or a
job missing or unknown, ahead of one that never ran or had not started), nine at most, or eight and one saying how many
more there are; every job's line is in the step's log once, and the run-level line and every job's line are in the job
summary. The words change nothing about what passes: the questions are asked only once the step has failed, and it exits
1 after them whatever they return.

The figures behind this, from the REST API (`gh api`), for runs created 2026-11-06 to 2026-12-07 inclusive, UTC
(`actions/runs?created=2026-11-06..2026-12-07`, 452 runs of every workflow), each run's `jobs?filter=all`, and the
check-run annotations of every job listed `completed`, `cancelled`, with no runner and no steps (113): 23 were "not
acquired" (17 in `ci.yml`, 10 of those the `macos-15` floor leg; 2 in `security-nightly.yml`; 4 CodeQL), after 15 to 70
minutes in the queue; 87 were cancelled by a newer push; 3 by a person or a bot. The window had 20 re-runs (the sum of
`run_attempt - 1`), 9 of them of a `ci.yml` run whose attempt 1 had a not-acquired job. Of the 39 `ci.yml` attempts with
such a job, all 25 with a newer-push cancel had a newer run (by ID) of the same head repository and branch, created
before `Required checks` started; the 10 with only not-acquired jobs and no later push had none; in 4 more (3 not
acquired, 1 a person's cancel) a newer push came before the gate ran, so there "superseded" is the remedy, not the
cause. Read by `run_started_at` as the API gives it now, 6 of those 25 have no newer run started before the gate,
because their superseding runs were re-run later (43818944783's, 43819230576, was created at 06:47:44 and now reads
07:56:56, attempt 2): the reversal that ordering by ID avoids. Nothing in the repository can give a job a runner: the
words are there so that a run is re-run at once when it should be, never when the gate has seen it superseded, and so
that nobody looks for a flaky test in either.

### What branch protection requires

The
individual jobs still show as their own checks on a pull request; they are not listed here because
their names carry the runner and Xcode (`Package tests (Xcode 27 / macOS 27)`), and a required
check that no longer reports blocks every merge until someone edits this setting. That is what
moving from macOS 26 to macOS 27 would otherwise have done.

If `main` already requires the old per-job list (`Package tests (Xcode 26 / macOS 26)` and the
rest), apply this before merging the change that renamed them, or that pull request cannot merge.

```sh
gh api -X PUT repos/ericsuh/watchword/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "Required checks"
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 0,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false,
    "require_last_push_approval": false
  },
  "restrictions": null,
  "required_linear_history": false,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "block_creations": false,
  "required_conversation_resolution": true,
  "lock_branch": false,
  "allow_fork_syncing": true
}
JSON
```

Three choices worth understanding rather than copying:

- **`required_approving_review_count: 0`.** GitHub does not let you approve your own pull request.
  On a solo repo any value ≥ 1 means you can never merge your own work without a second account.
  Zero still forces every change through a PR with passing checks; it only drops the approval
  click. Raise it to 1 and set `require_code_owner_reviews: true` the day a second person joins —
  that is also when `.github/CODEOWNERS` (step 6) gains teeth.
- **`enforce_admins: true`.** The rules apply to you too, which is the point, but it means an
  emergency fix needs protection temporarily lifted:
  `gh api -X DELETE repos/ericsuh/watchword/branches/main/protection/enforce_admins`, then
  `-X POST` the same path to restore it. Prefer a PR.
- **`strict: true`** requires a branch to be up to date with `main` before merging. It is the
  setting that stops two independently-green PRs from combining into a red `main`, and what makes the
  usual push to `main` one whose tree was already tested, so that it runs no Mac job (once its
  parent's run has finished: "What it costs", above).

`required_linear_history` is left `false` so that resolving a conflict by merging `main` into a
feature branch stays possible. Set it to `true` if you would rather always rebase.

## 6. CODEOWNERS

A workflow edit is code execution in CI, so `.github/` deserves a named owner. Commit this:

```sh
mkdir -p .github && cat > .github/CODEOWNERS <<'EOF'
# A change under .github/ is code execution in CI, and Package.swift can execute code at
# build time (Swift macros, plugins). Both get a named reviewer.
/.github/        @ericsuh
/Package.swift   @ericsuh
/docs/0*-*.md    @ericsuh
EOF
```

On a solo repo this is documentation and routing, not enforcement — see the note in step 5.

## 7. Protect release tags

Two rulesets on the tags `v*`, because a bypass counts for a whole ruleset:

| Ruleset | Rules | Bypass |
| --- | --- | --- |
| Who may create one | `creation` | the owner alone |
| What stays as it is | `update`, `deletion`, `non_fast_forward` | nobody |

`creation` is what keeps an account that can only write from starting a release. `update` refuses moving a tag, also
forward to a descendant of its commit, which `non_fast_forward` alone lets through
([GitHub](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)).

Look first. This prints every ruleset on tags, whatever its name:

```sh
tag_rulesets() {
  for id in $(gh api repos/ericsuh/watchword/rulesets --jq '.[] | select(.target == "tag") | .id'); do
    gh api "repos/ericsuh/watchword/rulesets/$id" --jq '{id, name, enforcement, tags: .conditions.ref_name,
      rules: [.rules[].type], bypass_actors, you: .current_user_can_bypass}'
  done
}
tag_rulesets
```

On 2026-12-24 there was one, for `refs/tags/v*`, with all four rules. From there, **in this order**, so that creating a
tag is restricted throughout:

1. Add the second ruleset. Nobody can pass it by.

   ```sh
   gh api -X POST repos/ericsuh/watchword/rulesets --input - <<'JSON'
   {
     "name": "v* tags stay as they are", "target": "tag", "enforcement": "active",
     "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
     "rules": [{ "type": "update" }, { "type": "deletion" }, { "type": "non_fast_forward" }],
     "bypass_actors": []
   }
   JSON
   ```

2. Make the ruleset that was there about creation alone, with you as its one bypass. Put in its `id` from the list. (If
   the list was empty, use `-X POST repos/ericsuh/watchword/rulesets` instead.)

   ```sh
   owner_id=$(gh api users/ericsuh --jq .id)
   gh api -X PUT repos/ericsuh/watchword/rulesets/ID --input - <<JSON
   {
     "name": "v* tags are the owner's to create", "target": "tag", "enforcement": "active",
     "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
     "rules": [{ "type": "creation" }],
     "bypass_actors": [{ "actor_id": $owner_id, "actor_type": "User", "bypass_mode": "always" }]
   }
   JSON
   ```

   If GitHub refuses a bypass of type `User` (not tried here), nothing has changed. Do it on the ruleset's page: leave
   only **Restrict creations** ticked and add **Repository admin** to the bypass list, which here is you alone.
3. Check, signed in as yourself: `tag_rulesets` again. `you` must be `always` for the ruleset with `creation`, or your
   first tag will be refused, and `never` for the other.

## 8. Require signed commits — last, and only after steps 2 and the PR #1 note

```sh
gh api -X POST repos/ericsuh/watchword/branches/main/protection/required_signatures
```

To undo if it bites: `gh api -X DELETE .../required_signatures`.

## 9. Verify

```sh
echo "— branch protection —"
gh api repos/ericsuh/watchword/branches/main/protection \
  --jq '{checks: .required_status_checks.contexts,
         strict: .required_status_checks.strict,
         admins: .enforce_admins.enabled,
         reviews: .required_pull_request_reviews.required_approving_review_count,
         force_push: .allow_force_pushes.enabled,
         deletions: .allow_deletions.enabled,
         signatures: .required_signatures.enabled,
         conversations: .required_conversation_resolution.enabled}'

echo "— actions policy —"
gh api repos/ericsuh/watchword/actions/permissions --jq '{enabled, allowed_actions}'
gh api repos/ericsuh/watchword/actions/permissions/selected-actions
gh api repos/ericsuh/watchword/actions/permissions/workflow

echo "— staging environment (step 1.2) —"
gh api repos/ericsuh/watchword/environments/staging \
  --jq '{reviewers: [.protection_rules[] | select(.type == "required_reviewers") | .reviewers[].reviewer.login],
         self_review_prevented: [.protection_rules[] | select(.type == "required_reviewers") | .prevent_self_review],
         branch_policy: .deployment_branch_policy}'
gh api repos/ericsuh/watchword/environments/staging/deployment-branch-policies \
  --jq '[.branch_policies[] | {name, type}]'
gh api repos/ericsuh/watchword/environments/staging/secrets --jq '[.secrets[].name]'
gh api repos/ericsuh/watchword/actions/secrets --jq '[.secrets[].name]'

echo "— release environment (step 10) —"
gh api repos/ericsuh/watchword/environments/release \
  --jq '{reviewers: [.protection_rules[] | select(.type == "required_reviewers") | .reviewers[].reviewer.login],
         branch_policy: .deployment_branch_policy, can_admins_bypass}'
gh api repos/ericsuh/watchword/environments/release/deployment-branch-policies \
  --jq '[.branch_policies[] | {name, type}]'
gh api repos/ericsuh/watchword/environments/release/secrets --jq '[.secrets[].name]'
gh api repos/ericsuh/watchword/environments/release/variables --jq '[.variables[].name]'
gh api repos/ericsuh/watchword/actions/variables --jq '[.variables[].name]'
gh api repos/ericsuh/watchword/immutable-releases --jq .enabled

echo "— security features —"
gh api repos/ericsuh/watchword --jq '.security_and_analysis'

echo "— code scanning (no workflow file; settings only) —"
gh api repos/ericsuh/watchword/code-scanning/default-setup \
  --jq '{state, languages, query_suite, schedule}'

echo "— rulesets —"
gh api repos/ericsuh/watchword/rulesets --jq '.[] | {name, target, enforcement}'
tag_rulesets   # the function of step 7
```

Expected: one context, `Required checks`, with `strict: true`, `admins: true`, no force-push, no deletions,
`allowed_actions: "selected"` with `github_owned_allowed: true` and `patterns_allowed` holding exactly the two
SHA-pinned entries above,
`default_workflow_permissions: "read"`, secret scanning and push protection `enabled`, code
scanning `configured` for `["swift"]`, and the two active tag rulesets of step 7.

For `staging`: `reviewers: ["ericsuh"]` (an empty list means anyone who can push a branch can run a job that reads
the secret), `branch_policy` with `custom_branch_policies: true` and `protected_branches: false`, exactly the two
policies `main` and `refs/pull/*/merge`, one environment secret (`CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`),
and an empty list of repository secrets. A 404 on the first command means the environment was never created with
rules: GitHub makes an unprotected one the first time a workflow names it.

For `release`: `reviewers: ["ericsuh"]`, the one policy `v*` of type `tag`, the nine secrets and two
variables of step 10.5, the repository variable `APPLE_TEAM_ID`, and `true` for immutable releases (a 404 means they
are off). `can_admins_bypass` must not be `true`. It is not in GitHub's published schema, so `null` means only that
GitHub did not say: look at the page. Of the tag rulesets, the one with `creation` has you as its only `bypass_actors` and says `"you": "always"`; the
one with `update`, `deletion` and `non_fast_forward` has none and says `never`. GitHub shows `bypass_actors` only to an
account that can change the ruleset.

One context is correct only while `Analyze (swift)` stays advisory (step 3.1). If that decision
is revisited, this sentence is the second place to update.

## 10. Releases: certificates, the `release` environment, and how to release

`release.yml` signs and ships a version when a tag `v1.2.3` is pushed (`07-supply-chain.md` §4.1, ADR 0013). Steps 10.1
to 10.5 are done once, in this order, and need the Apple Developer Program's Account Holder. No key ever belongs in a
chat, a commit or a command's arguments: the commands below read each from a file or ask for it.

> Not run here: there was no Apple account to try them with. Where a page of Apple's or GitHub's says it, it is linked;
> the rest is marked.

### 10.1 Apple's developer website: identifiers

In [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources), under Identifiers:

1. An App Group `group.com.benchside.Watchword`. (The Mac app's group begins with the team ID and is not registered.)
2. An App ID `com.benchside.Watchword` and an App ID `com.benchside.Watchword.AutoFill`, explicit, both with **App
   Groups** (the group above) and **AutoFill Credential Provider**.

Apple lists all of these for Developer ID as well as for the App Store
([capabilities on macOS](https://developer.apple.com/help/account/reference/supported-capabilities-macos/)).

### 10.2 Two certificates

Each on a Mac, from a certificate signing request made in Keychain Access:

1. **Developer ID Application**, for the Mac app. Only the Account Holder can make one
   ([steps](https://developer.apple.com/help/account/certificates/create-developer-id-certificates)).
2. **Apple Distribution**, for TestFlight.

Then in Keychain Access, under My Certificates, export each alone, with its private key, as a `.p12` with a long random
password of its own. Keep both files and passwords somewhere safe and offline, or delete them once 10.5 is done and make
new certificates when they are next needed. Anyone who has the first can ship software as you, and revoking it stops
every installed copy of the app from starting ([Apple](https://developer.apple.com/support/developer-id/)).

### 10.3 Four profiles

Under Profiles, all under Distribution, each naming the certificate from 10.2:

| Secret | Kind | App ID |
| --- | --- | --- |
| `IOS_APP_PROFILE` | App Store Connect ([steps](https://developer.apple.com/help/account/provisioning-profiles/create-an-app-store-provisioning-profile)) | `com.benchside.Watchword` |
| `IOS_AUTOFILL_PROFILE` | App Store Connect | `com.benchside.Watchword.AutoFill` |
| `MAC_APP_PROFILE` | Developer ID | `com.benchside.Watchword` |
| `MAC_AUTOFILL_PROFILE` | Developer ID | `com.benchside.Watchword.AutoFill` |

A new certificate, or a capability changed on an App ID, needs new profiles.

### 10.4 App Store Connect, and the environment

1. In App Store Connect, [add the
   app](https://developer.apple.com/help/app-store-connect/create-an-app-record/add-a-new-app) with the bundle ID
   `com.benchside.Watchword`, for iOS.
2. Under Users and Access, Integrations, App Store Connect API, make a **team** key: an individual key cannot be used to
   notarise
   ([Apple](https://developer.apple.com/documentation/appstoreconnectapi/creating-api-keys-for-app-store-connect-api)).
   Give it the role Developer, the least one that [may upload
   builds](https://developer.apple.com/help/app-store-connect/manage-builds/upload-builds). If something is refused with
   it, try App Manager. Its `.p8` file can be downloaded once.
3. Create the environment, with the owner as its reviewer and the tags `v*` alone:

```sh
owner_id=$(gh api users/ericsuh --jq .id)
gh api -X PUT repos/ericsuh/watchword/environments/release --input - <<JSON
{
  "wait_timer": 0,
  "prevent_self_review": false,
  "reviewers": [{ "type": "User", "id": $owner_id }],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true }
}
JSON
gh api -X POST repos/ericsuh/watchword/environments/release/deployment-branch-policies -f name='v*' -f type=tag
```

4. **In the browser**, Settings, Environments, `release`: clear **Allow administrators to bypass configured protection
   rules** and save. It is on by default
   ([GitHub](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)). Look at
   the box again whenever the command above has been run: whether it changes the box is not documented.
5. Turn on [immutable
   releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases), **before the
   first release**: they protect only releases published afterwards. Without them, anyone with write access can replace
   the files of a published release. Its title, its notes and which one is "latest" can be changed all the same.

   ```sh
   gh api -X PUT repos/ericsuh/watchword/immutable-releases
   gh api repos/ericsuh/watchword/immutable-releases --jq .enabled   # true
   ```

6. Set up both tag rulesets (step 7), if that is not done yet.

### 10.5 The secrets

Secrets of the environment, never of the repository. Use your own file names:

```sh
in_release() { gh secret set "$1" --repo ericsuh/watchword --env release; }   # reads the value from standard input
base64 < DeveloperID.p12     | in_release DEVELOPER_ID_P12
base64 < Distribution.p12    | in_release DISTRIBUTION_P12
base64 < IosApp.mobileprovision        | in_release IOS_APP_PROFILE
base64 < IosAutoFill.mobileprovision   | in_release IOS_AUTOFILL_PROFILE
base64 < MacApp.provisionprofile       | in_release MAC_APP_PROFILE
base64 < MacAutoFill.provisionprofile  | in_release MAC_AUTOFILL_PROFILE
in_release ASC_KEY_P8 < AuthKey_XXXXXXXXXX.p8     # the file as it is, not base64

# These two ask for the value.
for name in DEVELOPER_ID_P12_PASSWORD DISTRIBUTION_P12_PASSWORD; do
  gh secret set "$name" --repo ericsuh/watchword --env release
done

# Not secrets: variables of the environment.
gh variable set ASC_KEY_ID --repo ericsuh/watchword --env release --body XXXXXXXXXX
gh variable set ASC_ISSUER_ID --repo ericsuh/watchword --env release --body XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX

# Not a secret either, and a variable of the repository, not of the environment: the jobs that check and build need the
# ten-character team ID too, and they run outside the environment, before the approval.
gh variable set APPLE_TEAM_ID --repo ericsuh/watchword --body XXXXXXXXXX
```

Before the first release, try everything that needs no key: dispatch `mac-run.yml` with the gate `app:archive`, once for
`macos` and once for `ios` (`09-cloud-sessions.md` §5). For iOS it also prints `altool`'s help and fails if that does
not define, for an upload, an option the upload is given.

Two questions had to be answered first, and the answers are in the repository:

- **Export compliance.** The owner's answer (2026-12-25) is that the shipped apps use built-in encryption only. The
  algorithms are CryptoKit's, CommonCrypto's, Security.framework's and `URLSession`'s, so both apps' Info.plists say
  `ITSAppUsesNonExemptEncryption` is false, App Store Connect does not ask at each upload, and `distribute.py` refuses
  to sign an app that does not say it. Apple's table asks for [no
  documentation](https://developer.apple.com/help/app-store-connect/reference/export-compliance-documentation-for-encryption)
  in App Store Connect from an app limited to the operating system's encryption. `assert-no-dependencies.sh` keeps
  swift-crypto's own algorithms out of the Apple builds; shipping encryption that is not the system's means answering
  again. Three things stay with the owner, and nothing here settles them:
  - the classification itself, which [Apple leaves to the
    developer](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance).
    The algorithms are the system's; how Watchword combines them (two-secret key derivation, the record format, vault
    sharing) is its own design, published in this repository;
  - a yearly self-classification report to the U.S. government, which [Apple says such an app might
    owe](https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations);
  - France, which controls encryption apps distributed there, secure storage among them. Apple's page on
    classification, linked above, says so and names the agency to ask, ANSSI.
- **The icon** is a watchtower whose door is a keyhole, drawn at the owner's request by `mise-tasks/app/app-icon.py`. To
  use another, change the drawing and run the script, or put your pictures in `Apps/Shared/Assets.xcassets`, in the
  `AppIcon` set, **under the same names** (`icon-16.png` to `icon-1024.png`, square, 8-bit RGB with no transparency),
  and delete the script and the one test that runs it, `DrawnIconTests` in `Tests/ScriptTests/test_app_icon.py`. The
  other test there checks any icon: keep it. The pictures are full squares, for the system to round. That macOS 14 and
  15, which the app supports, do so is unconfirmed: look at the Dock there before a release.

This project has no privacy manifest of its own: a search of its sources finds none of the interfaces for which Apple
[requires a reason](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api).
swift-crypto brings one, which declares nothing. If Apple disagrees, it says so in an e-mail about the upload.

### 10.6 How to release

Once, on your own computer, make a clone that you use for nothing else, and beside it a copy of the script that shows
you what you are about to sign. Take the script by a commit's hash, never by the name of a branch. The first time that
is the commit that added `release.yml`: copy its hash from its page on GitHub.

```sh
gh auth status                  # has to name ericsuh, not the account that writes the code
mkdir ~/watchword-release && cd ~/watchword-release
gh repo clone ericsuh/watchword clone -- --no-checkout && cd clone
git show <hash>:.github/scripts/review-release.sh > ../review
cat -v ../review                # read this copy: it is what you will trust
chmod +x ../review
```

When a release holds a newer version, the script says so at its end, with the command that takes it.

1. Choose a commit of `main` whose `Required checks` are green, and tag it. The three numbers become the version, and
   each release needs a higher one than every release before it. For the newest commit, in `~/watchword-release/clone`:

   ```sh
   git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main
   git push origin refs/remotes/origin/main:refs/tags/v0.2.0
   ```

   The long names matter: a plain `origin/main` can be a tag somebody else made, and git takes that first.
2. Wait for the two build jobs. GitHub then asks for an approval for `release`, once for the Mac app and once for the
   iOS app if they are not ready together.
3. **Before approving, read what will be signed.** Anything merged to `main` since the last release goes out under your
   name, merged by you or by whoever held a token that can write. Nothing after you looks. In the same clone:

   ```sh
   ../review v0.2.0 | less -+S
   ```

   - **Find the word.** The first line gives a word that is new each time. Only lines that begin with `===` and that
     word are the script's own. Read on to the one that says `The end`; without it you have not seen everything.
   - **Look through the list of changed files.** `Bin` marks one that git does not take for text, with its size: icons,
     and samples under `Fuzz/`. Reject the run if there is one you do not expect, source code above all.
   - **Read all of the rest**, whoever a change says it is from. Read what is outside `docs/` and `Tests/` line by line:
     it is the app, or it runs while the app is built. Text that is not plain ASCII is shown as `M-` codes, so that
     nothing can hide in it.
   - **If it ends in `REJECT`, reject the run**: it changes nothing, is not on `main`, lacks a release you approved, or
     has no run at the commit you tagged.
   - **If it ends in `STOPPED`**, nothing is known yet. Usually GitHub shows no approval of yours for a tag, and it says
     why. `NO RUN` is normal for a tag pushed more than 90 days ago, because GitHub deletes runs then. For a younger one
     it is a warning sign: find out who deleted the run before you go on. Then answer with `--since` and the last tag in
     `../approved`, the list described below. A wrong answer hides changes, such as a fault that was mended and brought
     back. If the script names a newer tag that came out and is not in your list, if the list is lost, or if you are not
     sure, this is always right, and shows every file:

     ```sh
     ../review v0.2.0 --since nothing | less -+S
     ```
   - Approve on the page it names at the end, and on no other. **As soon as you have approved one of the apps, write it
     down**: GitHub forgets it after 90 days, and nobody else can write this file. Delete a line you wrote by mistake.

     ```sh
     date '+%F v0.2.0' >> ../approved
     ```

   **The first release** shows every file: about 119,000 lines outside `docs/` and `Tests/`. Read at least these whole,
   in this order:

   1. what builds it, 8,500 lines: `.github/`, `mise.toml`, `mise.lock`, `mise-tasks/app/`,
      `mise-tasks/system-sqlite.sh`, `Package.swift`, `Package.resolved`, `Sources/CSQLite` and `Apps/project.yml`;
   2. what reaches the network, the Keychain, the disk or other apps, 20,000:
      `HTTPClient.swift`, which names the hosts the app may ask, `HTTPTransport.swift` and
      `TransportHTTPClient.swift` in `Sources/WatchwordHygiene`,
      `Sources/WatchwordAppleServices`, `WatchwordCommonServices`, `WatchwordAutoFill` and `Apps/`;
   3. what holds the keys and unlocks, 18,900: `Sources/SecureMemory`, `WatchwordCrypto`, and in `WatchwordKit` the
      files `VaultSession*.swift`.

   **Once you approve, none of it is shown again**, so nobody will have looked at what you left out. Keep a list of it,
   and read it later. That holds from the first approval: if you approve the Mac app and then reject the iOS app, the
   next comparison still starts at this release.

   If something is not right, reject the run. Nothing has been signed.
4. The Mac app appears under Releases with its checksum. `README.md` has the command that checks where it was built. The
   iOS build appears in TestFlight, where it needs the export answer above and a group of testers.

### 10.7 When a job fails

A failed job's last lines say why. Nothing is published by halves: a release appears only with both its files.

| What failed | What to do |
| --- | --- |
| `Check the commit`: checks not finished | Re-run the failed job when they have. |
| `Check the commit`: a release whose tag is not a version | Somebody who can write made it. Find out who, delete that release, then re-run the failed job. |
| `Check the commit`: anything else | Do what it says. A tag on the wrong commit cannot be moved (step 7): use the next number. |
| A build job | Re-run it if a runner or the network failed. Otherwise fix it on `main` and tag the next number. |
| `Sign and notarise`: a secret, variable, certificate or profile | Correct what it names (10.5), then re-run the failed jobs. |
| `Sign and notarise`: not accepted | The notary's own log is printed above the error. A fix to the app needs a new tag. |
| `Upload the iOS app`: not listed, or still processing | Re-run that job. It uploads nothing App Store Connect already has. |
| `Upload the iOS app`: `INVALID` or `FAILED` | Apple's reason comes by e-mail. Fix what it names and tag the next number, also if only a new build number is needed: a published version is not built twice. |
| `Publish`: not immutable | The release is out, but its files can be replaced. Turn the setting on (10.4) and ship the next number. |
| `Publish`: the release was not created | If the tag has no release, delete any draft it left and re-run the job. |

A re-run uses the tag's commit and its copy of the workflow. Unsigned and signed zips are kept for seven days; after
that, re-run all jobs, or tag the next number if the Mac app is already out.

**If a key may have leaked**: revoke the App Store Connect key first (Users and Access, Integrations), since that costs
nothing but a new key. Revoke the certificate next, knowing what 10.2 says about installed copies. Then replace the
secrets, and with a new key also the variable `ASC_KEY_ID`: a new key has a new ID.

## Optional: Dependabot for action pins

Keeps the SHA pins from going stale. Opens PRs; **do not** pair it with auto-merge, because the
control is a human reading the diff between the old and new SHA.

```sh
mkdir -p .github && cat > .github/dependabot.yml <<'EOF'
version: 2
updates:
  - package-ecosystem: github-actions
    directory: "/"
    schedule:
      interval: monthly
    # Keep SHA pins: Dependabot rewrites the pin and updates the trailing version comment.
    open-pull-requests-limit: 3
EOF
```

There is deliberately no `swift` ecosystem entry: the package has no dependencies, and
`07-supply-chain.md` §2 enforces that in CI.
