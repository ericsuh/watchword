#!/usr/bin/env bash
# Provisions a Claude Code cloud-session VM with the repository's tools, Swift and SQLite among them, all installed by
# mise.
#
# The "Setup script" field of the cloud environment runs this file from the checkout with one line
# (docs/09-cloud-sessions.md §2), so what runs as root on a VM holding this checkout is reviewed like any other
# operational script. It is also safe to run by hand inside a session, which is the way to recover when the
# environment's cached snapshot is older than a change here or a bump in mise.toml.
#
# Target: Ubuntu 24.04 on x86_64, running as root, before Claude Code launches. There is no Xcode on that VM and there
# cannot be one; docs/09-cloud-sessions.md §1 records what that costs.
#
# The rule (docs/07-supply-chain.md §3.3): Linux has one Swift, the archive mise.lock names by digest, here as in CI. A
# toolchain is code execution in every later build, so when that archive cannot be had, or is not the one the lock
# names, the session gets no Swift and is told so. Never add a second way to install one. The same goes for the SQLite the
# package is built with (ADR 0012, D3): the system's is never used in its place.
#
# Two constraints the hosting imposes shape the script:
#   - It must exit 0. A non-zero exit means the session never starts, so every step is guarded, the script ends with an
#     unconditional `exit 0`, and a failure announces itself instead: everything is logged to $LOG, and a session left
#     without a toolchain is told so through root's CLAUDE.md (section 6).
#   - It must finish in roughly five minutes, or the filesystem snapshot is not cached and every later session pays the
#     full cost again. So mise is fetched while apt runs, and the warm-up build is bounded.
set -uo pipefail

# Empty except under Tests/ScriptTests, which runs this script against stand-in tools with every path outside the
# checkout moved below a scratch directory. Nothing else sets it.
readonly ROOT="${WATCHWORD_SETUP_TEST_ROOT:-}"
readonly WORK="$ROOT/tmp/watchword-cloud-setup"
readonly LOG="$ROOT/var/log/watchword-cloud-setup.log"
readonly BIN="$ROOT/usr/local/bin"
# What an earlier version of this script wrote to put its own toolchain first on a login shell's PATH.
readonly OLD_PROFILE="$ROOT/etc/profile.d/swift.sh"

# mise, pinned: the same version and linux-x64 checksum as CI's (install-mise.sh); `mise run audit:mise-pins` fails if
# they disagree. The checksum is GitHub's published SHA-256 for that release asset; mise.jdx.dev serves the identical
# file, so one checksum covers both sources.
readonly MISE_VERSION="2026.9.11"
readonly MISE_ARCHIVE="mise-v${MISE_VERSION}-linux-x64.tar.gz"
readonly MISE_SHA256="02a19e4a5eda23cda916503ad09dbc608a249fe7a7d5686c5a74ff3a7ce3b7e0"
# mise.jdx.dev first: it is a plain CDN on the session's network allowlist. A github.com release URL is tried second,
# because GitHub traffic from a session goes through the GitHub proxy, which refuses some requests for repositories
# not attached to the session (docs/09-cloud-sessions.md §2).
readonly MISE_URLS="https://mise.jdx.dev/v${MISE_VERSION}/${MISE_ARCHIVE} https://github.com/jdx/mise/releases/download/v${MISE_VERSION}/${MISE_ARCHIVE}"

# How mise installs here, as in CI (install-mise.sh). MISE_LOCKED makes it check each download against mise.lock and
# refuse a tool that is not there. A MISE_DISABLE_TOOLS left in the environment could name swift, so it does not count.
export MISE_LOCKED=1 MISE_YES=1 MISE_USE_VERSIONS_HOST=0
unset MISE_DISABLE_TOOLS

mkdir -p "$WORK"
# /tmp is not a safe place to leave evidence: it can be cleared when a VM boots from the snapshot.
# Everything is teed to /var/log so the log outlives setup and a session can read it.
exec > >(tee -a "$LOG") 2>&1

log() { printf '[cloud-setup %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || log "no checkout around ${BASH_SOURCE[0]}"
log "starting in $PWD; logging to $LOG"

# ----------------------------------------------------------------------------- 1. system dependencies
# The dependency list is the one swift.org publishes for Ubuntu 24.04. It is spelled out rather
# than left to an installer so that a change upstream cannot quietly change what gets installed as
# root on this VM.
(
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq \
        && apt-get install -y -qq --no-install-recommends \
            binutils git gnupg2 libc6-dev libcurl4-openssl-dev libedit2 libgcc-13-dev \
            libncurses-dev libpython3-dev libsqlite3-0 libstdc++-13-dev libxml2-dev libz3-dev \
            pkg-config tzdata zip unzip zlib1g-dev
) > "$WORK/apt.log" 2>&1 &
apt_pid=$!

# ---------------------------------------------------------------------------------------- 2. mise
mise=mise # what runs below: the mise found at the pinned version, or the one installed here, whatever is first on PATH
install_mise() {
    local current="" url
    command -v mise > /dev/null 2>&1 && current="$(mise --version 2>/dev/null | awk '{print $1}')"
    if [ "$current" = "$MISE_VERSION" ]; then
        log "mise $MISE_VERSION already installed"
        return 0
    fi
    for url in $MISE_URLS; do
        if ! curl -fsSL --retry 3 --retry-delay 2 -o "$WORK/$MISE_ARCHIVE" "$url"; then
            log "mise download failed from $url"
        elif ! echo "$MISE_SHA256  $WORK/$MISE_ARCHIVE" | sha256sum --check --quiet - > /dev/null 2>&1; then
            log "mise CHECKSUM MISMATCH from $url; not using the download"
        elif tar -xzf "$WORK/$MISE_ARCHIVE" -C "$WORK" mise/bin/mise \
            && install -m 0755 "$WORK/mise/bin/mise" "$BIN/mise"; then
            log "mise $MISE_VERSION verified (SHA-256) and installed from $url"
            mise="$BIN/mise"
            return 0
        else
            log "mise archive did not install"
        fi
    done
    return 1
}
have_mise=0
if install_mise; then have_mise=1; else log "mise could not be installed, so neither can the tools it pins"; fi

wait "$apt_pid" || { log "apt dependencies FAILED; see $WORK/apt.log"; tail -20 "$WORK/apt.log"; }

# --------------------------------------------------------------------------- 3. the tools in mise.toml
# Trusting the checkout's mise.toml lets mise act on it as root. That is no new trust: this script comes from the same
# checkout, and so does the Package.swift the warm-up build evaluates.
#
# Swift first and alone, so that no other tool's failure can cost it. Its bound is for a download that hangs, not for a
# slow one: a session without a toolchain is worse than a snapshot that is not cached.
install_tools() { # install_tools <seconds> [tool]
    timeout "$1" "$mise" install ${2:+"$2"} > "$WORK/mise.log" 2>&1 && return 0
    log "\`mise install${2:+ $2}\` FAILED; the end of its output:"
    tail -20 "$WORK/mise.log"
    return 1
}
toolchain_bin=""
have_sqlite=0
if [ "$have_mise" -eq 1 ]; then
    "$mise" trust || log "mise trust FAILED"
    # The rest only after Swift and SQLite: a plain `mise install` would download one that was just refused once more.
    if install_tools 600 swift && swift_path="$("$mise" which swift)"; then
        toolchain_bin="$(dirname "$swift_path")"
        if install_tools 120 conda:libsqlite; then
            have_sqlite=1
            install_tools 120 || log "WARNING: some of the tools in mise.toml are missing"
        fi
    fi
fi

# ----------------------------------------------------------------------------- 4. expose on $PATH
# Claude Code's Bash tool does not run a login shell, so neither mise's activation nor a profile script reaches the
# commands the agent runs; /usr/local/bin does. Only the driver binaries are linked: `swift` finds build, test, format
# and friends relative to its own resolved path, and linking the whole toolchain would shadow the system clang for every
# other build on the VM. What an earlier run put on PATH goes first, so what is there is this run's toolchain, or none.
readonly DRIVERS="swift swiftc swift-format sourcekit-lsp"
unlink_drivers() {
    local tool
    for tool in $DRIVERS; do rm -f "${BIN:?}/${tool:?}"; done
}
unlink_drivers
rm -f "${OLD_PROFILE:?}"

ok=0
if [ -n "$toolchain_bin" ]; then
    for tool in $DRIVERS; do
        [ -e "$toolchain_bin/$tool" ] && ln -s "$toolchain_bin/$tool" "$BIN/$tool"
    done
    if "$BIN/swift" --version; then
        ok=1
        log "linked the drivers of $toolchain_bin into $BIN"
        "$BIN/swift" format --version > /dev/null 2>&1 \
            || log "WARNING: swift format is unavailable; the lint gate cannot run in this session"
    else
        log "the toolchain in $toolchain_bin does not run"
        unlink_drivers
    fi
fi

# ----------------------------------------------------------------------------- 5. warm the caches
# The environment snapshot keeps files, so a build done here is a build no later session repeats.
# Bounded and optional: busting the five-minute cache window would cost more than it saves. Through swift.sh, like every
# task's build: with other flags or another directory for SQLite, the tasks would build it all again.
if [ "$ok" -eq 1 ] && [ "$have_sqlite" -eq 1 ]; then
    log "warming the build cache"
    PATH="$BIN:$PATH" timeout 150 bash mise-tasks/swift.sh build --build-tests > "$WORK/build.log" 2>&1 \
        || { log "warm-up build did not complete; see $WORK/build.log"; tail -20 "$WORK/build.log"; }
fi

# --------------------------------------------------------- 6. tell the session when setup failed
# A setup script cannot fail a session start, so a silent failure reaches the agent as a confusing
# "swift: command not found" much later. Root's CLAUDE.md is loaded as user instructions in the
# session, which makes it the one channel that reports this at the top rather than on first use.
# The note is fenced by begin/end markers, so the next run can remove it.
note="$ROOT/root/.claude/CLAUDE.md"
mkdir -p "$(dirname "$note")"
sed -i -e '/<!-- watchword-cloud-setup:begin -->/,/<!-- watchword-cloud-setup:end -->/d' "$note" 2>/dev/null || true

if [ "$ok" -eq 1 ] && [ "$have_sqlite" -eq 1 ]; then
    log "SUCCESS: swift is on PATH at $BIN/swift, and mise's SQLite is installed"
elif [ "$ok" -eq 1 ]; then
    log "FAILURE: no SQLite to build the package with. Session will be told via $note"
    cat >> "$note" <<EOF
<!-- watchword-cloud-setup:begin -->
The cloud environment's setup script installed Swift but not the SQLite that mise.toml and mise.lock pin, so
\`mise run build\` and \`mise run test\` stop in this session. Read $LOG before trying to build
anything, and tell the user what it says.
- If it reports a checksum mismatch, treat that as possible tampering with the download, not as a flaky network, and
  tell the user exactly that.
- If a download was refused, the environment's network access may not allow \`conda.anaconda.org\`
  (docs/09-cloud-sessions.md §2).
Do not build against the system's SQLite or install one any other way. To retry, run
\`mise install conda:libsqlite\` in the checkout.
<!-- watchword-cloud-setup:end -->
EOF
else
    log "FAILURE: no working Swift toolchain. Session will be told via $note"
    cat >> "$note" <<EOF
<!-- watchword-cloud-setup:begin -->
The cloud environment's setup script could not install the Swift toolchain that mise.toml and mise.lock pin, so
\`swift build\`, \`swift test\` and \`swift format\` are unavailable in this session. Read $LOG
before trying to build anything, and tell the user what it says.
- If it reports a checksum mismatch, treat that as possible tampering with the download, not as a flaky network, and
  tell the user exactly that.
- If a download was refused, the environment's network access may not allow \`download.swift.org\` or \`mise.jdx.dev\`
  (docs/09-cloud-sessions.md §2).
Do not install a toolchain from any other source unless the user asks. To retry, run
\`.github/scripts/cloud-setup.sh\` in the checkout.
<!-- watchword-cloud-setup:end -->
EOF
fi

log "done"
exit 0
