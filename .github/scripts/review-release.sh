#!/usr/bin/env bash
# What the owner reads before approving a release (docs/08-repository-hardening.md §10.6), on their own computer, in a
# clone used for nothing else, from a copy of this file kept outside it:
#
#   ../review v0.3.0 | less -+S                      every change since the newest release the owner approved
#   ../review v0.3.0 --since v0.2.0 | less -+S       when GitHub has no run of v0.2.0 left, and they approved it last
#   ../review v0.3.0 --since nothing | less -+S      when they approved none, or are not sure: every file, always
#
# The rule (docs/07-supply-chain.md §4.1): the comparison is with the newest commit the owner approved, established by
# what only the owner can write. That is a tag `v*`, and GitHub's own record of who approved a run. A stolen write token
# can make neither, but it can delete a run, and GitHub deletes each after 90 days. So a newer tag without an approval
# stops this until the owner answers for it: an older baseline can show less, because it hides a change that was made,
# undone and made again. Their word stands in for a record that is gone, never against one that is there.
#
# Tags are taken as GitHub lists them and commits by their hash. No ref of the clone is read: git takes a tag called
# `origin/main` for the branch, and a Mac's disk may take `V0.1.0` for `v0.1.0`.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1

readonly repository=ericsuh/watchword owner=ericsuh

reject() { # The release is wrong.
  printf '\nREJECT: %s\n' "$1"
  exit 1
}
stop() { # This cannot tell: nothing is known of the release yet.
  printf '\nSTOPPED: %s\n' "$1"
  exit 1
}

tag=${1:-} since=${3:-}
version='^v[0-9]+\.[0-9]+\.[0-9]+$'
[[ "$tag" =~ $version ]] || stop "ask for a tag, like v0.3.0"
[[ $# -eq 1 || $# -eq 3 && "$2" == --since && ("$since" =~ $version || "$since" == nothing) ]] \
  || stop "after the tag there can be --since and an older tag, or --since nothing"

clone=$(git rev-parse --path-format=absolute --git-common-dir) || stop "run this inside your clone"
beside=$(git -C "$(dirname "$0")" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)
[ ! -L "$0" ] && [ "$beside" != "$clone" ] \
  || stop "this is the repository's own copy, which the commit may have changed: run the one you keep outside it"

# "<commit> <name>" for main and each version. An annotated tag is listed twice: its commit as `<name>^{}`, which this
# order puts first, and then the tag itself.
listed=$(git ls-remote --sort=-version:refname origin refs/heads/main 'refs/tags/v*' | awk '
  { name = $2; sub(/\^.*/, "", name) }
  name ~ /^refs\/(heads\/main|tags\/v[0-9]+\.[0-9]+\.[0-9]+)$/ && !seen[name]++ {
    sub(/.*\//, "", name)
    print $1, name
  }') || stop "GitHub could not be asked for main and the tags"
commit_of() {
  awk -v name="$1" '$2 == name { print $1 }' <<< "$listed"
}
git fetch --quiet origin refs/heads/main || stop "main could not be fetched"
main=$(commit_of main)
commit=$(commit_of "$tag")
[ -n "$commit" ] || stop "GitHub has no tag $tag"
git merge-base --is-ancestor "$commit" "$main" || reject "$commit, which $tag names, is not on main"
case "$(commit_of "$since")" in
  "") [[ -z "$since" || "$since" == nothing ]] || stop "GitHub has no tag $since" ;;
  "$commit") stop "$since names the very commit you ask about. Name the release you approved before it" ;;
esac

# The runs of release.yml for the push of a tag at a commit.
runs_of() {
  gh api "repos/$repository/actions/workflows/release.yml/runs?event=push&head_sha=$2" --jq \
    ".workflow_runs[] | select(.event == \"push\" and .head_branch == \"$1\" and .head_sha == \"$2\") | .id"
}
# Sets `shown` to what GitHub shows of the owner's answer to a release: `approved`, or why it is in question.
look_up() {
  local runs run answer
  runs=$(runs_of "$1" "$2") || stop "GitHub could not be asked for the run of $1"
  shown="NO RUN. Is it younger than 90 days? Then somebody deleted it, a warning sign. GitHub deletes older ones"
  for run in $runs; do
    answer=$(gh api "repos/$repository/actions/runs/$run/approvals" --jq "[.[] | select(.user.login == \"$owner\"
      and any(.environments[]; .name == \"release\")) | .state]
      | if any(. == \"approved\") then \"approved\" elif any(. == \"rejected\") then \"rejected\" else \"\" end") \
      || stop "GitHub could not be asked who approved $1"
    case "$answer" in
      approved) shown=approved && return ;;
      rejected) shown="you rejected it" ;;
      *) [ "$shown" = "you rejected it" ] || shown="its run has no answer from you" ;;
    esac
  done
}
run=$(runs_of "$tag" "$commit") || stop "GitHub could not be asked for the run of $tag"
[[ "$run" =~ ^[0-9]+$ ]] || reject "GitHub does not have exactly one run of release.yml for $tag at $commit"

# The other versions, the furthest along main first, whatever its number. One on a commit that is not on main comes
# before them, to be refused if it was approved, and is otherwise no release: `check` and this refuse such a commit.
off_main=$((1 << 40))
others=$(while read -r hash other; do
  [ "$other" != main ] || continue
  place=$off_main
  ! git merge-base --is-ancestor "$hash" "$main" 2>/dev/null || place=$(git rev-list --count "$hash")
  echo "$place $hash $other"
done <<< "$listed" | sort -s -k1,1nr)

# The baseline: the first of them the owner approved. The same commit under another number is a second try, no baseline.
baseline=$(git hash-object -t tree /dev/null)
against="nothing, so every file is shown"
unsure= question= stray= older=
while read -r place hash other; do
  [ "$hash" != "$commit" ] || continue
  look_up "$other" "$hash"
  if [ "$shown" = approved ] || [ "$other" = "$since" ]; then
    basis="which you approved"
    case "$shown" in
      approved) ;;
      NO\ RUN*) basis="which you named with --since" ;;
      *) stop "you named $other, but GitHub shows: $shown. Name the release you approved last. If your list says that
it is $other all the same, only --since nothing is right" ;;
    esac
    git merge-base --is-ancestor "$hash" "$commit" || reject "$tag does not contain $other, $basis"
    older="
GitHub does show your approval of $other. That is the answer only if you approved none of these."
    [ "$since" != nothing ] || break
    baseline=$hash
    against="$other ($hash), the newest release you approved, as GitHub shows"
    [ "$shown" = approved ] && [ -z "$unsure" ] \
      || against="$other ($hash), on your word alone"
    break
  fi
  if [ "$place" = "$off_main" ]; then
    stray="$stray $other"
  else
    unsure="$unsure $other"
    question="$question
  $other: $shown"
  fi
done <<< "$others"
[ -z "$unsure" ] || [ -n "$since" ] || stop "which release did you approve last? GitHub shows no approval of yours for:
$question
$older
Ask again with --since and the tag of the release you approved last, from the list you keep. A WRONG ANSWER HIDES
CHANGES FROM YOU. If you are not sure, --since nothing is right: it shows every file and hides none."
[ "$(git rev-parse "$baseline^{tree}")" != "$(git rev-parse "$commit^{tree}")" ] \
  || reject "$tag changes nothing. It was compared with $against"

# diff-tree, unlike diff, follows none of the settings that shorten what is shown: a moved file is shown whole. The
# options undo what the commit's own .gitattributes and .gitmodules could hide. `cat -v` writes every byte that is not
# plain ASCII as a code (`M-` and more), so nothing can move the cursor or pass for another letter.
changes() {
  git diff-tree --no-ext-diff --text --ignore-submodules=none "$baseline" "$commit" "$@" \
    | LC_ALL=C cat -v || {
    say "STOPPED: the comparison broke off"
    exit 1
  }
}

# A long line of a file can wrap so that its end looks like a line of this script. It cannot know the word.
word=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
say() {
  printf '\n=== %s: %s\n' "$word" "$1"
}
echo "What this script says itself begins with === $word, the last line too. Anything else is a line of some file."
say "$tag is commit $commit. It is compared with $against."
[ -z "$unsure" ] || [ "$since" = nothing ] || say "On your word, you did not approve:$unsure."
[ -z "$stray" ] || say "Taken as no release, because its commit is not on main:$stray."
say "What changed: each file, with its number of changed lines, or its size (Bin) if it is not text."
changes --stat=9999,9000 --stat-graph-width=1
say "1 of 2: everything outside docs/ and Tests/. It is the app, or what builds it: read every line."
changes -p -- ':(top,exclude)docs/' ':(top,exclude)Tests/'
say "2 of 2: docs/ and Tests/. Not in the app, but these are your instructions and your gates."
changes -p -- ':(top)docs/' ':(top)Tests/'
file=.github/scripts/review-release.sh
if git cat-file -e "$commit:$file" 2>/dev/null && ! git show "$commit:$file" | cmp -s - "$0"; then
  say "The release holds another version of this script. Once you have read and approved it, the next line takes it:"
  echo "git show $commit:$file > $(printf %q "$0")"
fi
say "The end. Approve, or reject, on this page and no other: https://github.com/$repository/actions/runs/$run"
