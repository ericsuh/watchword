# What a Release build is read for before it counts (sourced by `app:release` and `app:archive`; not a task: mise runs
# only executable files).
#
# The UI-test facilities are compiled only `#if DEBUG` (`app:release` says which and why that is checked). What is read
# for is text they cannot be built without. Each marker must still be in the sources, or the list has gone stale and the
# search proves nothing. A marker is searched for as bytes anywhere in the app bundle, the embedded AutoFill extension
# included. One limit: the optimiser can build a string of 15 bytes or fewer in registers, so a short literal need not
# appear as bytes in an arm64 binary. `--uitest` is that short; the other markers are not, and `--uitest-appearance=`,
# which holds it, is long enough. The long markers are the evidence.
#
# The app is also read for which SQLite it loads: the system's, never another the machine has (system-sqlite.sh).
# shellcheck shell=bash
# shellcheck source=../system-sqlite.sh
source "$(dirname "${BASH_SOURCE[0]}")/../system-sqlite.sh"

markers=(
  "--uitest"
  "WATCHWORD_UITEST_PASSWORD"
  "UI test: another device"
  "Lock now (UI test)"
  "Fill a password (UI test)"
  "Forget this device's Keychain"
)
# The positive control: text the app always compiles in, which the same search must find in the same binary. Without
# it, "none of the markers" is also what a search reports of an executable it cannot read (compressed, encrypted, or
# with its literals somewhere this does not look), and of a build that produced the wrong thing. It is the message
# AppEnvironment gives when the App Group container is missing: a plain string literal on the path every launch
# takes, long enough to be stored as bytes, and not in the Info.plist or the extension. It is looked for in the app
# outside its embedded extension, which has no such literal of its own to show.
control="Watchword cannot reach its shared storage"

check_markers_are_current() { # exits unless every marker and the control are still in the sources
  local marker
  for marker in "${markers[@]}" "$control"; do
    if ! grep -rqF -e "$marker" --include='*.swift' Apps/Shared; then
      echo "::error::\"$marker\" is no longer in Apps/Shared, so what a Release build shows of it proves nothing: update the markers and the control in mise-tasks/app/release-inspection.sh with the code they stand for"
      exit 1
    fi
  done
}

inspect_release_app() { # inspect_release_app <platform's name> <Watchword.app>: 0 if the app holds no marker and
  # loads the system's SQLite
  local name="$1" app="$2" main marker found status=0
  if [ -z "$(find "$app" -type d -name '*.appex')" ]; then
    echo "::error::$app holds no app extension: the AutoFill extension was not built into it, so it was not inspected"
    return 1
  fi
  found=$(LC_ALL=C grep -rlaF -e "$control" "$app" | grep -v '\.appex/' || true)
  if [ -z "$found" ]; then
    echo "::error::The Release build of $name does not contain \"$control\", which every build of the app does: this search cannot read $app, so finding no marker in it would prove nothing"
    return 1
  fi
  for marker in "${markers[@]}"; do
    found=$(LC_ALL=C grep -rlaF -e "$marker" "$app" || true)
    if [ -n "$found" ]; then
      echo "::error::The Release build of $name contains \"$marker\", which only Debug builds may (the UI-test switch):"
      sed 's/^/  | /; s/##\[/## [/g' <<< "$found" # a file's name is not to be read as a workflow command
      status=1
    fi
  done
  [ "$status" -ne 0 ] || echo "Release build of $name: none of the ${#markers[@]} Debug-only markers in $app (the control was found)"
  main="$app/Watchword" # and a Mac's app keeps it further in
  [ ! -d "$app/Contents" ] || main="$app/Contents/MacOS/Watchword"
  check_system_sqlite "Release build of $name" "$main" "$app" || status=1
  return "$status"
}
