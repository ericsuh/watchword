#!/usr/bin/env bash
# Fails if a core source names a platform or an effect, or a source imports what its target does not declare (ADR 0012,
# D1 and D8). portable-core.py beside this has the rules and which directory has which class; what it admits, line by
# line and each with its reason, is in portable-core-allowlist.txt. It reads the package's manifest from SwiftPM, so
# this needs the toolchain but builds nothing.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! manifest="$(swift package dump-package)"; then
  echo "::error file=Package.swift::\`swift package dump-package\` failed, so no source was checked."
  exit 1
fi
python3 -I -B "$here/portable-core.py" --allowlist "$here/portable-core-allowlist.txt" <<<"$manifest"
