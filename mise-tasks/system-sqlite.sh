# Sourced by `test` and `app:release` (not a task: mise runs only executable files). On a Mac, which SQLite was linked.
#
# Apple builds use the SDK's SQLite, which is what ships (ADR 0012, D3). The package also has a system-library target
# for Linux, CSQLite, and SwiftPM reads a system library's pkg-config file on every platform, whatever platforms the
# target is for; on a Mac that file may be Homebrew's. None of its flags may reach an Apple link line, and what a
# binary says it loads is the evidence that none did.
# shellcheck shell=bash
check_system_sqlite() { # check_system_sqlite <what, for the message> <file or directory...>: 0 if some binary in them
  # loads SQLite and each that does loads the system's
  local what="$1" file library linked=0 other=0
  shift
  while IFS= read -r -d '' file; do
    while IFS= read -r library; do
      linked=$((linked + 1))
      [ "$library" != /usr/lib/libsqlite3.dylib ] || continue
      echo "::error::$what: $file loads $library, not the system's SQLite"
      other=1
    # The libraries are the indented lines; the others name the file, whose own path may say sqlite.
    done < <(otool -L "$file" 2> /dev/null | sed -n 's/^[[:space:]][[:space:]]*\(.*[Ss][Qq][Ll][Ii][Tt][Ee].*\) (compatibility.*$/\1/p')
  done < <(find "$@" -type f -print0)
  if [ "$linked" -eq 0 ]; then
    echo "::error::$what: no binary was found to load SQLite, so which one it uses was not shown"
    return 1
  fi
  [ "$other" -eq 0 ] || return 1
  echo "$what: SQLite is the system's (/usr/lib/libsqlite3.dylib)"
}
