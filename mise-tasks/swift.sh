# `bash mise-tasks/swift.sh build|test <arguments>`: `swift build` or `swift test` with the one SQLite this platform's
# build may use (ADR 0012, D3). Not a task: mise runs only executable files. Every script here that builds or tests the
# package, Fuzz/ included, calls this and never `swift build` or `swift test` itself (Tests/ScriptTests holds them to it).
#
# Linux: the library mise.lock names by SHA-256 (`conda:libsqlite`). Its package also carries GCC's runtime, zlib and
# others, so the compiler, the linker and the loader are shown a directory of its own that holds libsqlite3, sqlite3.h
# and a sqlite3.pc naming only those two. The directory's name is a digest of what it holds, so it is written once and
# never changed, tasks may run side by side, and its path (part of every compile command) changes only with the library.
# Each run compares it with the library, file for file. The compiler is the one mise.lock names too. Without either
# this stops: the machine's own SQLite, or another Swift on PATH, is never a substitute.
#
# The packages are the ones Package.resolved names, or the build stops. Without that flag SwiftPM believes the file only
# while its originHash is Package.swift's, which any edit of the manifest ends. From then on, wherever the build
# directory holds no versions yet, it settles them itself: it asks GitHub even when a cached copy has the pinned
# commits, so an outage there fails a build that needs nothing from it, and it can write Package.resolved anew. How a
# version is changed: ADR 0006's guide, "Version".
#
# macOS: the SDK's SQLite, as in the apps. SwiftPM still looks sqlite3.pc up for `CSQLite`, a target no Apple platform
# depends on, and Homebrew's might answer. The one it is shown here names a library that does not exist, so a build in
# which that target's flags reached the linker fails.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
case "${1:-}" in
  build | test) ;;
  *) echo "usage: bash mise-tasks/swift.sh build|test <arguments>" >&2; exit 2 ;;
esac
command=("$1" --only-use-versions-from-resolved-file)
shift

pc_file() { # pc_file <directory> <library>
  printf 'Name: sqlite3\nDescription: %s\nVersion: 3\nLibs: -L%s/lib -l%s\nCflags: -I%s/include\n' \
    "written by mise-tasks/swift.sh" "$1" "$2" "$1"
}

fail() { echo "::error::$1" >&2; exit 1; }

# Where mise has the tool that mise.lock names. mise's own words go to the person; only its answer is a path.
where_is() { # where_is <mise's name for it> <ours>
  if ! (cd "$root" && mise where "$1"); then
    case "$(cd "$root" && mise where "$1" 2>&1)" in
      *"$1@"*" not installed"*) fail "The $2 that mise.lock names is not installed here. Run: mise install $1" ;;
      *) fail "mise cannot say where the $2 that mise.lock names is; its error is above" ;;
    esac
  fi
}

# Whether the directory still holds what was put there, and nothing else but what a task that came second put inside it
# for a moment (below), where no flag points. By every name the library has: the linker reads one, the loader another.
is_whole() { # is_whole <the installed library's directory> <the directory made from it>
  local library
  pc_file "$2" sqlite3 | cmp - "$2/sqlite3.pc" && cmp "$1/include/sqlite3.h" "$2/include/sqlite3.h" || return 1
  for library in "$1"/lib/libsqlite3.so*; do
    cmp "$library" "$2/lib/${library##*/}" || return 1
  done
  diff <(cd "$1" && printf './%s\n' sqlite3.pc include/sqlite3.h lib/libsqlite3.so* | LC_ALL=C sort) \
    <(cd "$2" && find . -path './sqlite-new.*' -prune -o ! -type d -print | LC_ALL=C sort)
}

case "$(uname -s)" in
  Linux)
    # In sqlite3.pc white space ends a flag and these characters quote, expand or begin a comment; `:` ends a directory
    # in PKG_CONFIG_PATH.
    case "$root" in
      *[[:space:]\"\'\\\$\#:]*) fail "SQLite's directory cannot be named to the compiler from $root: move the checkout to a path without white space, quotes, backslashes, \$, # or :" ;;
    esac
    swift="$(where_is swift Swift)/usr/bin/swift"
    [ -x "$swift" ] || fail "There is no $swift. Run: mise install --force swift"
    installed="$(where_is conda:libsqlite SQLite)"
    for file in include/sqlite3.h lib/libsqlite3.so; do
      [ -f "$installed/$file" ] || fail "$installed has no $file. Run: mise install --force conda:libsqlite"
    done
    digest="$({ cat "$installed/include/sqlite3.h" "$installed/lib/libsqlite3.so"; pc_file "" sqlite3; } \
      | git hash-object --stdin)"
    sqlite="$root/.build/sqlite-$digest"
    if [ ! -d "$sqlite" ]; then
      mkdir -p "$root/.build"
      new="$(mktemp -d "$root/.build/sqlite-new.XXXXXX")"
      mkdir "$new/include" "$new/lib"
      cp "$installed/include/sqlite3.h" "$new/include/"
      cp -P "$installed"/lib/libsqlite3.so* "$new/lib/"
      pc_file "$sqlite" sqlite3 > "$new/sqlite3.pc"
      # A rename, so nobody sees half a directory. Where another task got there first with the same one, mv puts this
      # one inside it, and it goes.
      mv "$new" "$sqlite"
      rm -rf "${sqlite:?}/${new##*/}"
    fi
    is_whole "$installed" "$sqlite" >&2 || fail "$sqlite is not the installed library. Run: mise run clean"
    export PKG_CONFIG_PATH="$sqlite"
    exec "$swift" "${command[@]}" "$@" -Xlinker "-rpath=$sqlite/lib"
    ;;
  Darwin)
    mkdir -p "$root/.build/no-csqlite"
    # Renamed into place: a task that starts beside this one never reads half of it.
    new="$(mktemp "$root/.build/no-csqlite/new.XXXXXX")"
    pc_file /watchword-csqlite-is-for-linux watchword-csqlite-is-for-linux > "$new"
    mv -f "$new" "$root/.build/no-csqlite/sqlite3.pc"
    export PKG_CONFIG_PATH="$root/.build/no-csqlite"
    exec swift "${command[@]}" "$@"
    ;;
  *)
    fail "No SQLite is chosen for $(uname -s) (mise-tasks/swift.sh)"
    ;;
esac
