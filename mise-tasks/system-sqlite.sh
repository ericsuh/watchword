# Sourced by `test`, `app:release` and `app:archive` (not a task: mise runs only executable files). On a Mac, which
# SQLite was linked.
#
# Apple builds use the SDK's SQLite, which is what ships (ADR 0012, D3). The package also has a system-library target
# for Linux, CSQLite, and SwiftPM reads a system library's pkg-config file on every platform, whatever platforms the
# target is for; on a Mac that file may be Homebrew's. None of its flags may reach an Apple link line, and what a
# binary says it loads is the evidence that none did.
#
# The check passes only if the libraries of every architecture of every binary were read, and no tool's word stands for
# that. The Mac app that ships holds two architectures and `otool -L` shows one alone. `-arch all` does not help: LLVM's
# otool accepts it and shows one all the same (18 to 22: `parseOtoolOptions` in llvm-objdump.cpp keeps it for
# disassembly). So each architecture is taken out into a file of its own, in which there is no other to leave out. The
# file's own header says how many there are, and lipo has to name as many.
#
# A binary is a file that begins as one, which is all that dyld loads. The first bytes are read here, because lipo exits
# with the same status for a picture as for a damaged binary.
# shellcheck shell=bash
sqlite_by_architecture() { # sqlite_by_architecture <file> <private directory>: a line for each architecture, its name
  # and each SQLite it loads; nothing for a file that is no binary. Another status than 0: not all of it was read
  local file="$1" slice="$1" head names arch text line found loaded count=1
  local -a archs
  local library='^[[:space:]]+(.+) \(compatibility version '
  head=$(od -An -tx1 -N8 < "$file") || return 1
  head="${head//[[:space:]]/}"
  case "$head" in
    feedface* | feedfacf* | cefaedfe* | cffaedfe*) ;;
    cafebabe????????)
      count=$((16#${head:8}))
      slice="$2/slice"
      ;;
    cafebab[ef]*) return 1 ;; # cut short, or of a kind only a binary of 4 GB needs
    *) return 0 ;;
  esac
  names=$(lipo -archs "$file") || return 1
  read -r -a archs <<< "$names"
  [ "$count" -gt 0 ] && [ "${#archs[@]}" -eq "$count" ] || return 1
  [ -z "$(printf '%s\n' "${archs[@]}" | sort | uniq -d)" ] || return 1
  for arch in "${archs[@]}"; do
    if [ "$slice" != "$file" ]; then
      lipo "$file" -thin "$arch" -output "$slice" || return 1
      names=$(lipo -archs "$slice") || return 1
      [ "${names% }" = "$arch" ] || return 1
    fi
    text=$(otool -L "$slice") || return 1
    found="" loaded=""
    while IFS= read -r line; do
      [[ "$line" == [[:space:]]* ]] || continue # the file's name
      [[ "$line" =~ $library ]] || return 1
      found=yes
      [[ "${BASH_REMATCH[1]}" != *[Ss][Qq][Ll][Ii][Tt][Ee]* ]] || loaded="$loaded$arch ${BASH_REMATCH[1]}"$'\n'
    done <<< "$text"
    [ -n "$found" ] || return 1 # every binary loads something
    [ -n "$loaded" ] || loaded="$arch"$'\n'
    printf '%s' "$loaded"
  done
}

check_system_sqlite() ( # check_system_sqlite <what, for the message> <the binary that has to load SQLite, or "" for
  # any> <file or directory...>: 0 if that binary loads SQLite, and each binary in them loads the system's in all its
  # architectures or none in any
  what="$1" required="$2" linked="" wrong=0
  shift 2
  scratch=$(mktemp -d) || return 1
  trap 'rm -f "$scratch/slice" "$scratch/files"; rmdir "$scratch"' EXIT
  if ! find "$@" -type f -print0 > "$scratch/files"; then
    echo "::error::$what: not every file could be listed, so which SQLite each loads was not shown"
    return 1
  fi
  while IFS= read -r -d '' file; do
    printf -v name '%q' "$file" # a file's name is not to be read as a workflow command
    if ! text=$(sqlite_by_architecture "$file" "$scratch"); then
      echo "::error::$what: the libraries of $name could not be read for every architecture in it"
      wrong=1
      continue
    fi
    with="" without=""
    while read -r arch library; do
      case "$arch:$library" in
        :) ;; # no binary
        *:) without="$without $arch" ;;
        *:/usr/lib/libsqlite3.dylib)
          with="$with $arch"
          echo "$what: $name (architecture $arch) loads $library"
          ;;
        *)
          with="$with $arch" wrong=1
          echo "::error::$what: $name (architecture $arch) loads $library, not the system's SQLite"
          ;;
      esac
    done <<< "$text"
    if [ -n "$with" ] && [ -n "$without" ]; then
      echo "::error::$what: $name loads SQLite for$with and not for$without, so where the other's comes from was not shown"
      wrong=1
    elif [ -n "$without" ]; then
      echo "$what: $name loads no SQLite (architecture$without)"
    elif [ -n "$with" ] && [ "${required:-$file}" = "$file" ]; then
      linked=yes
    fi
  done < "$scratch/files"
  if [ -z "$linked" ]; then
    name="no binary was"
    [ -z "$required" ] || printf -v name '%q was not' "$required"
    echo "::error::$what: $name found to load SQLite, so which one it uses was not shown"
    return 1
  fi
  [ "$wrong" -eq 0 ] || return 1
  echo "$what: SQLite is the system's (/usr/lib/libsqlite3.dylib)"
)
