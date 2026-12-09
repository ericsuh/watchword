#!/usr/bin/env bash
# Installs the pinned mise release on a CI runner and configures it for every later step, so each job can run the same
# `mise run <task>` a developer runs.
#
# mise is pinned like an action (docs/07-supply-chain.md §3.3): one release tarball per runner platform, fetched over
# HTTPS only and checked against the SHA-256 below before it runs. Bumping mise means updating the version and both
# digests from the release's published asset digests (`gh api repos/jdx/mise/releases/tags/v<version> --jq
# '.assets[]|{name,digest}'`) and an independent download, and reading the release diff — the same review as an action
# pin. cloud-setup.sh pins the same release for cloud sessions; `mise run audit:mise-pins` fails if the two disagree.
#
# The settings written to $GITHUB_ENV apply to every later step in the job:
#   MISE_LOCKED=1                  refuse a tool with no mise.lock entry; check each download against its checksum
#   MISE_TASK_RUN_AUTO_INSTALL=0   `mise run` installs nothing, so a job downloads only tools it names (`mise install`)
#   MISE_USE_VERSIONS_HOST=0       no version listing via mise-versions.jdx.dev; mise.lock already names each URL
#   MISE_DISABLE_TOOLS=xcodegen    Linux only: XcodeGen publishes macOS builds only
#   MISE_TRUSTED_CONFIG_PATHS      trust this checkout's mise.toml without a prompt
# Nothing here runs `mise --version`: it checks mise.jdx.dev for a newer release, a fetch the job does not need.
#
# The download is retried, boundedly, when it fails in a way that says nothing about the release, and only then
# (docs/07-supply-chain.md §3.3): curl finished with no answer (code 000) or an answer of 408, 429 or 5xx; or curl
# stopped on a transport error (exit 5, 6, 7, 16, 18, 28, 35, 52, 55, 56 or 92: proxy or host not resolved, no
# connection, HTTP/2 framing, a partial file, a stall, TLS connect, an empty reply, send or receive failed) with no
# answer or one that is not a refusal. Any other answer (a 404, a 403) and any other curl exit (1, a redirect off HTTPS;
# 23, a write error; 60, a certificate that does not verify) fail at once: the same command would fail the same way
# again. So does a checksum mismatch, a wrong pin or a tampered asset, never retried. Only the pinned URL is fetched,
# and every archive is checked before it is unpacked. No --fail, so the HTTP status decides, not an exit status that
# depends on the platform: a 504 is exit 22 from Linux curl under --fail and exit 56 from macOS curl over HTTP/2
# (nightly 42471666123 had both), and curl's own `--retry` retries only the first. A retry is reported (`::warning::`
# and a job-summary line), so a green job that needed one still says so.
#
# Usage: .github/scripts/install-mise.sh   (puts mise on PATH for later steps through $GITHUB_PATH)
set -euo pipefail

readonly MISE_VERSION="2026.9.11"
readonly MISE_SHA256_MACOS_ARM64="34e8296f932c1d6f3b84d924bbb9f2841336d7bee1c373005d479e13664cb6c0"
readonly MISE_SHA256_LINUX_X64="02a19e4a5eda23cda916503ad09dbc608a249fe7a7d5686c5a74ff3a7ce3b7e0"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) platform=macos-arm64 sha256="$MISE_SHA256_MACOS_ARM64" ;;
  Linux-x86_64) platform=linux-x64 sha256="$MISE_SHA256_LINUX_X64" ;;
  *)
    echo "::error::No pinned mise build for $(uname -s)-$(uname -m)"
    exit 1
    ;;
esac

dest="${RUNNER_TEMP:?install-mise.sh is for CI runners}"
archive="$dest/mise.tar.gz"
url="https://github.com/jdx/mise/releases/download/v${MISE_VERSION}/mise-v${MISE_VERSION}-${platform}.tar.gz"

# At most four attempts, 5, 10 and 20 s apart. An attempt ends when it stops making progress, not when it is slow: 15 s
# to connect, then under 10 KB/s for 30 s is a stall (curl exit 28, retried). The pinned archives are about 34 MB
# (macOS) and 42 MB (Linux), so a cap on the whole transfer would fail a slow download that was working, and a retry
# only starts it again from nothing; a slow one runs on, bounded by the job's timeout-minutes. curl starts both limits
# again on each hop of a redirect, and the pinned URL takes one (github.com to GitHub's release-asset host), so
# `--max-redirs 1` follows that one and no more: a second redirect is curl exit 47, not retried. So an attempt stalls
# for at most 2 × (15 + 30) = 90 s, and stalls and refusals fail the step within 4 × 2 × (15 + 30) + 35 = 395 s;
# every job that runs this script allows at least that (test_install_mise.py checks both).
readonly ATTEMPTS=4
delays=(5 10 20)
attempt=1
while :; do
  rm -f "$archive"
  status=0
  # No --fail: the status code below decides, the same way on every platform. `--proto '=https'` also binds redirects.
  code=$(curl --silent --show-error --location --max-redirs 1 --proto '=https' --tlsv1.2 --connect-timeout 15 \
    --speed-limit 10240 --speed-time 30 --write-out '%{http_code}' --output "$archive" "$url") || status=$?
  if [ "$status" -eq 0 ] && [ "$code" = 200 ]; then
    break
  fi
  transient=0
  case "$status" in
    0)
      case "$code" in 000 | 408 | 429 | 5[0-9][0-9]) transient=1 ;; esac
      ;;
    5 | 6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92)
      # A transport error: retried unless the server had already refused (a 404 cut off is still a 404).
      case "$code" in 000 | 2[0-9][0-9] | 3[0-9][0-9] | 408 | 429 | 5[0-9][0-9]) transient=1 ;; esac
      ;;
  esac
  if [ "$transient" -ne 1 ]; then
    echo "::error::mise ${MISE_VERSION} download answered HTTP ${code} (curl exit ${status}) from ${url}; not retried"
    exit 1
  fi
  if [ "$attempt" -ge "$ATTEMPTS" ]; then
    echo "::error::mise ${MISE_VERSION} download failed ${attempt} times (last: HTTP ${code}, curl exit ${status})"
    exit 1
  fi
  delay=${delays[$((attempt - 1))]}
  echo "::warning::mise download attempt ${attempt} of ${ATTEMPTS} failed (HTTP ${code}, curl exit ${status});" \
    "retrying in ${delay} s"
  sleep "$delay"
  attempt=$((attempt + 1))
done
echo "${sha256}  ${archive}" | shasum -a 256 --check --strict
if [ "$attempt" -gt 1 ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  echo "- The mise download needed ${attempt} attempts (see this job's warnings); the archive it got matched its pin." \
    >> "$GITHUB_STEP_SUMMARY"
fi
tar -xzf "$archive" -C "$dest" mise/bin/mise
echo "Installed mise ${MISE_VERSION} (${platform}) at $dest/mise/bin"

echo "$dest/mise/bin" >> "$GITHUB_PATH"
{
  echo "MISE_LOCKED=1"
  echo "MISE_YES=1"
  echo "MISE_USE_VERSIONS_HOST=0"
  echo "MISE_TASK_RUN_AUTO_INSTALL=0"
  echo "MISE_TRUSTED_CONFIG_PATHS=${GITHUB_WORKSPACE:?}"
  if [ "$platform" = linux-x64 ]; then echo "MISE_DISABLE_TOOLS=xcodegen"; fi
} >> "$GITHUB_ENV"
