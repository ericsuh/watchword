#!/usr/bin/env bash
# Enforces that unsafe code exists only in Sources/SecureMemory (ADR 0001).
#
# The strict build (`mise run build:strict`) proves every construct the compiler classifies as unsafe is *marked* with
# `unsafe`; it cannot prove the marker appears only in SecureMemory, because a marked construct compiles anywhere. Nor
# does the compiler classify everything memory-unsafe: an `@_silgen_name` declaration with integer parameters binds a C
# function such as `memset` without any pointer type in sight (review finding R1). This check covers both:
#
# 1. No symlinks under Sources/ or Tests/: grep does not follow them, but SwiftPM compiles them. And none tracked
#    anywhere, nor a submodule: a link lets a file that builds the app change under docs/, where the approver of a
#    release expects none (docs/07-supply-chain.md §4.1). Nor two tracked paths that differ in capitals alone.
# 2. Only .swift files under Sources/: a C, C++ or assembly file would be a target nobody scans. One directory is
#    allowed, Sources/CSQLite, the module map and header through which the package sees SQLite on Linux (ADR 0012, D3),
#    with exactly the bytes below and nothing beside them. Tests/ holds .swift files too, and Python in
#    Tests/ScriptTests; Fuzz/ its manifest, Swift and corpus data; and no file git tracks or would add, wherever it is,
#    has a name a C compiler, an assembler, the module system or the linker takes (a file git ignores is not seen).
#    A pointer-typed C API is as unsafe through `CSQLite` as through Apple's `SQLite3`, so neither module is named in
#    code in Sources/, Tests/, Apps/ or Fuzz/ but on the three lines of Sources/SecureMemory/SQLiteConnection.swift that
#    import it: no other form of import there, `@_exported` above all, which would hand the C API to every importer.
# 3. Outside SecureMemory, no code line mentions `unsafe` in any form (the `unsafe` expression, `Unsafe*Pointer`,
#    `withUnsafe*`, `unsafeBitCast`, `nonisolated(unsafe)`, `unowned(unsafe)`), `@unchecked`, any underscored
#    attribute (`@_silgen_name`, `@_cdecl`, `@_extern`, `@_section`, `@_used`, ...), `@extern`, `@section`, `@used`
#    or `@exclusivity`.
# 4. Nowhere, SecureMemory included, binds a foreign symbol by hand (`@_silgen_name`, `@_cdecl`, `@_extern`,
#    `@extern`): C functions come only from imported system modules.
#
# 5. Fuzz/ (the libFuzzer harness, a package of its own that no app links): only .swift files under Fuzz/Sources, and
#    the same constructs confined to one file, Fuzz/Sources/WatchwordFuzz/LibFuzzerEntry.swift. libFuzzer calls a C
#    function with a pointer and a length, so that file must name a pointer type and export the symbol; its one
#    permitted attribute is `@_cdecl("LLVMFuzzerTestOneInput")`, and nothing in Fuzz/ may bind a foreign symbol.
#
# 6. Test hooks stay in tests (review of round 7, Z168; round 8, Z172): `package` members that exist so a test can play
#    an adversary or leave a check out are visible to every target of the package, WatchwordAppleServices and
#    WatchwordPresentation included, so the compiler would let a shipped target call one. Each may be named in code
#    only on the lines below that define or apply it, matched whole (leading white space aside) and counted (a line
#    listed once may appear once in its file, so a copy of an allowed line elsewhere in that file is refused; one
#    that must appear twice is listed twice, review of round 9, Z178), and anywhere under
#    Sources/WatchwordTestSupport (Tests/ is not scanned): `playModifiedClient` and the state it sets,
#    `playsModifiedClient` (a session that writes and publishes in a shared vault whatever its device ID, Z162),
#    `assigningDeviceID` (enrolment under a named device ID that commits to nothing, Z157), `MemberKeyCheck.unchecked`
#    (a member key check that compared nothing, so keys are wrapped to unpinned bundles) and `MemberKeyCheck`'s
#    initialiser (the same, built by hand). `awayWorkHook` and `setAwayWorkHook` are internal to WatchwordKit and listed
#    for it alone: the hook is awaited inside every long step of the session, and one set in production could hold a
#    step for good. `derivedKeyProbe` and `setDerivedKeyProbe` are listed for it too: they tell a test whether a key a
#    password change derived has been wiped, and keep the key alive for that.
#    Names are matched as words with or without backticks, a member reference
#    whether applied or not and on a line of its own (`.unchecked`, one line of a chain), and a bare `unchecked(` (a
#    call from an extension of the type). A bare unapplied `unchecked` inside such an extension, or `.init(` with the
#    type inferred, is not found: a tripwire, not a proof. A new line that names a hook gets an entry in `hook_lines`
#    in the same change; a new hook, an entry in `test_hooks`. `dropKeys` and the other `package` members are
#    production code shared between modules, not hooks.
#    Two are the reverse, a step of production that a test has to call by itself: `writeExclusively` (the one write of a
#    staged file, FileStagingFiles) and `observingBuffer` (the Emergency Kit's page handed out before it is wiped).
#    Since the tests call them directly, no test would miss them where production stopped calling them, so those calls
#    are in `required_lines` too: each has to be there as many times as that list has it, not at most that.
#    The other lines of that list name no hook. They are where a file is created with what the file-attribute policy
#    answered, its data-protection class above all (docs/02-architecture.md §6). No test on Linux or a CI runner's Mac
#    can tell a file created without it, so that the class is asked for and handed to the write is held by the text.
#
# 7. No test cancels itself, by `Test.cancel` or by cancelling its own task (`withUnsafeCurrentTask`): the xUnit files
#    call such a test passed, and they are how `test` knows that a required suite ran. An alias of `Test`, or another way
#    of writing the call (`(Test).cancel()`), is not found; a code line that ends in the word `Test` is refused whatever
#    it says. `XCTSkip` is another matter: the files call that test skipped.
#
# Comment lines are ignored, except those that code may follow a comment on (`code_only`). This is a tripwire, not a
# proof: review (and CODEOWNERS on Sources/SecureMemory) remains the backstop. Tests are out of scope but for rules 1, 2
# and 7: they are not shipped and not built by the strict job.
set -euo pipefail

# Without `-a` a file with a NUL byte is binary to grep, which then prints none of its lines.
grep() { command grep -a "$@"; }

fail=0
report() {
  echo "::error::$1"
  echo "$2"
  fail=1
}

roots=(Sources Tests Apps)
[ -d Fuzz ] && roots+=(Fuzz)
links=$(find "${roots[@]}" -type l -not -path 'Fuzz/.build/*')
[ -z "$links" ] || report "Symlinks under Sources/, Tests/, Apps/ or Fuzz/ are not permitted (grep would not scan them):" "$links"

# `grep -n` prints `<name>:<line>:<text>`, so a name with a colon in it could pass for a file that is allowed more.
odd=$(find "${roots[@]}" -name $'*[:\n]*' -not -path 'Fuzz/.build/*')
[ -z "$odd" ] || report "A colon or a newline in a name under Sources/, Tests/, Apps/ or Fuzz/ is not permitted:" "$odd"

foreign=$(find Sources -type f ! -name '*.swift' ! -path 'Sources/CSQLite/*')
[ -z "$foreign" ] || report "Only .swift files may live under Sources/:" "$foreign"
foreign=$(find Tests -type f ! -name '*.swift' ! -path 'Tests/ScriptTests/*.py' ! -path 'Tests/ScriptTests/__pycache__/*.pyc')
[ -z "$foreign" ] || report "Tests/ holds Swift files, and Python in Tests/ScriptTests, and nothing else:" "$foreign"
# Every file git tracks or would add. `core.quotePath` off, or a name with a byte that is not ASCII is quoted; one
# with a quote or a control character still is.
listed=$(git -c core.quotePath=false ls-files --cached --others --exclude-standard)
foreign=$(printf '%s\n' "$listed" | grep -iE '\.(c|cc|cp|cpp|cxx|c\+\+|m|mm|i|ii|h|hh|hp|hpp|hxx|h\+\+|ipp|inc|inl|tcc|s|asm|modulemap|apinotes|o|a|so|so\.[0-9.]+|dylib|tbd|bc|ll|swiftmodule|swiftinterface)"?$|(^|/)module\.map"?$' \
  | grep -vxE 'Sources/CSQLite/(module\.modulemap|shim\.h)' || true)
[ -z "$foreign" ] || report "C, assembly, module maps and binaries have no place but Sources/CSQLite:" "$foreign"
if [ -e Sources/CSQLite ]; then
  held=$(find Sources/CSQLite -mindepth 1 | LC_ALL=C sort)
  [ "$held" = "$(printf 'Sources/CSQLite/module.modulemap\nSources/CSQLite/shim.h')" ] \
    || report "Sources/CSQLite holds module.modulemap and shim.h and nothing else:" "$held"
  printf 'module CSQLite [system] {\n    header "shim.h"\n    link "sqlite3"\n    export *\n}\n' \
    | cmp -s - Sources/CSQLite/module.modulemap \
    || report "Sources/CSQLite/module.modulemap is not the one this script allows:" "$(cat Sources/CSQLite/module.modulemap 2>&1)"
  printf '#include <sqlite3.h>\n' | cmp -s - Sources/CSQLite/shim.h \
    || report "Sources/CSQLite/shim.h is not the one this script allows:" "$(cat Sources/CSQLite/shim.h 2>&1)"
fi

# Apps/: XcodeGen compiles every file under a target's source path, so a .c, .m or .h file there would be built with
# nothing scanning it. Tracked files only: the generated project, Info.plists and entitlements are gitignored. Each has
# to be a plain file (mode 100644): `*.swift` can also name a symbolic link or a submodule, which nothing here would
# read. The one exception to .swift and the spec is data: the app icon's pictures and the two Contents.json that
# describe them, each named here, and a picture has to begin as a PNG does.
data='^Apps/Shared/Assets\.xcassets/(Contents\.json|AppIcon\.appiconset/Contents\.json)$'
picture='^Apps/Shared/Assets\.xcassets/AppIcon\.appiconset/icon-(16|32|64|128|256|512|1024)\.png$'
apps_foreign=$(git ls-files --stage Apps | while IFS=$'\t' read -r entry path; do
  read -r mode blob _ <<< "$entry"
  if [ "$mode" != 100644 ]; then
    echo "$path (mode $mode, not a plain file)"
  elif [[ "$path" =~ $picture ]]; then # what is committed; the disk of a Mac may hold `icon-16.PNG` there
    [ "$(git cat-file blob "$blob" | head -c 8 | od -An -tx1 | tr -d ' \n')" = 89504e470d0a1a0a ] \
      || echo "$path (not a PNG)"
  elif ! [[ "$path" =~ \.swift$ || "$path" == Apps/project.yml || "$path" =~ $data ]]; then
    echo "$path"
  fi
done)
[ -z "$apps_foreign" ] \
  || report "Only .swift files, project.yml and the app icon's pictures may be committed under Apps/:" "$apps_foreign"

tracked=$(git ls-files --stage)
special=$(grep -v '^100' <<< "$tracked" || true)
[ -z "$tracked" ] || [ -z "$special" ] || report "Symbolic links and submodules may not be committed:" "$special"

# Checked on Linux, `apps/Shared/x.swift` is not under Apps/, so nothing below scans it; a Mac's disk puts it there and
# it is built. (Letters beyond ASCII, which it folds as well, are in no tracked name: audit:mise-pins refuses them.)
twins=$(git ls-files | LC_ALL=C awk -F/ '{
  path = ""
  for (i = 1; i <= NF; i++) {
    path = path "/" $i
    folded = tolower(path)
    if (folded in seen && seen[folded] != path) { print $0 " (beside " substr(seen[folded], 2) ")"; next }
    seen[folded] = path
  }
}')
[ -z "$twins" ] || report "These paths are one with another on a Mac's disk, which ignores capitals:" "$twins"

# Apps/ is scanned too: the app and extension targets are built by xcodebuild, not by the package's strict build, so
# this script is the only gate that keeps unsafe code out of them.
code_only() { # the lines of `grep -rn` output that are no comment, or that code may follow one on: past the end of a
  # string or a block comment, in an interpolation, or after a bare CR, which ends a line for Swift and not for grep
  awk '{ text = $0; sub(/^[^:]*:[0-9]+:/, "", text) } text !~ /^[ \t]*\/\// || text ~ /"""|\\#*\(|\*\/|\r./'
}
code_lines() {
  local pattern="$1"
  shift
  { grep -rnE "$pattern" "$@" Sources Apps --include='*.swift' || true; } | code_only
}

outside=$(code_lines '[Uu]nsafe|@unchecked|@_[A-Za-z]|@(extern|section|used|exclusivity)([^A-Za-z0-9_]|$)' | grep -v '^Sources/SecureMemory/' || true)
[ -z "$outside" ] || report "Unsafe constructs outside Sources/SecureMemory (ADR 0001):" "$outside"

sqlite_names='(^|[^A-Za-z0-9_])(CSQLite|SQLite3)([^A-Za-z0-9_]|$)'
connection=Sources/SecureMemory/SQLiteConnection.swift
sqlite=$(code_lines "$sqlite_names" Tests | grep -v "^$connection:" || true)
[ -z "$sqlite" ] || report "SQLite's C API may be named only in $connection (ADR 0012, D3):" "$sqlite"
if [ -e "$connection" ]; then
  named=$({ grep -nE "$sqlite_names" "$connection" || true; } | sed 's/^/:/' | code_only | sed -E 's/^:[0-9]+:[[:space:]]*//')
  [ "$named" = "$(printf '#if canImport(SQLite3)\nimport SQLite3\nimport CSQLite')" ] \
    || report "$connection names SQLite's C API on these lines, and may on \`#if canImport(SQLite3)\`, \`import SQLite3\` and \`import CSQLite\` alone, once each:" "$named"
fi

bindings=$(code_lines '@(_silgen_name|_cdecl|_extern|extern)([^A-Za-z0-9_]|$)')
[ -z "$bindings" ] || report "Hand-written foreign symbol bindings are not permitted anywhere:" "$bindings"

# The last alternative is a call that goes on in the next line.
cancelled=$(code_lines '(^|[^@A-Za-z0-9_])`?Test`?[[:space:]]*(\.[[:space:]]*`?cancel([^A-Za-z0-9_]|$)|\.?[[:space:]]*$)|withUnsafeCurrentTask' Tests)
[ -z "$cancelled" ] || report "A test may not cancel itself (Test.cancel, or its own task's cancel): the xUnit files call it passed, so a suite that did not run would count as run (required-suites.txt):" "$cancelled"

# A name, then the pattern that finds it in a code line.
test_hooks=(
  'playModifiedClient|(^|[^A-Za-z0-9_])playModifiedClient([^A-Za-z0-9_]|$)'
  'playsModifiedClient|(^|[^A-Za-z0-9_])playsModifiedClient([^A-Za-z0-9_]|$)'
  'assigningDeviceID|(^|[^A-Za-z0-9_])assigningDeviceID([^A-Za-z0-9_]|$)'
  'MemberKeyCheck.unchecked|\.[[:space:]]*`?unchecked`?([^A-Za-z0-9_]|$)'
  'MemberKeyCheck.unchecked|(^|[^@A-Za-z0-9_.`])`?unchecked`?[[:space:]]*\('
  'awayWorkHook|(^|[^A-Za-z0-9_])(awayWorkHook|setAwayWorkHook)([^A-Za-z0-9_]|$)'
  'derivedKeyProbe|(^|[^A-Za-z0-9_])(derivedKeyProbe|setDerivedKeyProbe)([^A-Za-z0-9_]|$)'
  'MemberKeyCheck.init|(^|[^A-Za-z0-9_])MemberKeyCheck[[:space:]]*(\(|\.[[:space:]]*`?init([^A-Za-z0-9_]|$))'
  'writeExclusively|(^|[^A-Za-z0-9_])writeExclusively([^A-Za-z0-9_]|$)'
  'observingBuffer|(^|[^A-Za-z0-9_])observingBuffer([^A-Za-z0-9_]|$)'
)
# A file, then a line of it (leading white space removed) that may name a hook: where each is defined or applied, as
# many times as it may appear there.
hook_lines=(
  'Sources/WatchwordKit/VaultSession.swift|var playsModifiedClient = false'
  'Sources/WatchwordKit/VaultSession.swift|var awayWorkHook: AwayWorkHook?'
  'Sources/WatchwordKit/VaultSession+Interchange.swift|let outcome = await runAwayFromSession(step, hook: awayWorkHook) { Result { try work() } }'
  'Sources/WatchwordKit/VaultSession+Interchange.swift|func setAwayWorkHook(_ hook: AwayWorkHook?) {'
  'Sources/WatchwordKit/VaultSession+Interchange.swift|awayWorkHook = hook'
  'Sources/WatchwordKit/VaultSession.swift|var derivedKeyProbe: (@Sendable (AwayWork, @escaping @Sendable () -> Bool) -> Void)?'
  'Sources/WatchwordKit/VaultSession.swift|derivedKeyProbe?(step) { made.key.isZeroised }'
  'Sources/WatchwordKit/VaultSession+Interchange.swift|func setDerivedKeyProbe(_ probe: (@Sendable (AwayWork, @escaping @Sendable () -> Bool) -> Void)?) {'
  'Sources/WatchwordKit/VaultSession+Interchange.swift|derivedKeyProbe = probe'
  'Sources/WatchwordKit/VaultSession+SharingSync.swift|let value = await runAwayFromSession(step, hook: awayWorkHook, work)'
  'Sources/WatchwordKit/VaultSession+Sharing.swift|if playsModifiedClient { return true }'
  'Sources/WatchwordKit/VaultSession+Sharing.swift|package func playModifiedClient(_ playing: Bool = true) {'
  'Sources/WatchwordKit/VaultSession+Sharing.swift|playsModifiedClient = playing'
  'Sources/WatchwordKit/VaultSession+Sync.swift|if sharing.vaults[location.vaultID] != nil, !playsModifiedClient,'
  'Sources/WatchwordKit/VaultSession+Account.swift|password: password, secretKey: secretKey, accountID: accountID, assigningDeviceID: identity?.id)'
  'Sources/WatchwordKit/VaultSession+Account.swift|package func enrol(password: String, secretKey text: String, accountID: UUID?, assigningDeviceID: UUID?)'
  'Sources/WatchwordKit/VaultSession+Account.swift|if let assigningDeviceID {'
  'Sources/WatchwordKit/VaultSession+Account.swift|deviceID = assigningDeviceID'
  'Sources/WatchwordSharing/MemberKeyCheck.swift|package static func unchecked(in ledger: MembershipLedger) -> MemberKeyCheck {'
  'Sources/WatchwordSharing/MemberKeyCheck.swift|MemberKeyCheck(vaultID: ledger.vaultID, head: ledger.state.hash, substituted: [], unverified: [])'
  'Sources/WatchwordSharing/MemberKeyCheck.swift|return MemberKeyCheck('
  'Sources/WatchwordCommonServices/FileStagingFiles.swift|try writeExclusively(contents, to: file, purpose: purpose)'
  'Sources/WatchwordCommonServices/FileStagingFiles.swift|package func writeExclusively(_ contents: SecureBytes, to url: URL, purpose: StagingPurpose) throws {'
  'Sources/WatchwordAppleServices/EmergencyKitDocument.swift|try pdf(for: kit, observingBuffer: { _ in })'
  'Sources/WatchwordAppleServices/EmergencyKitDocument.swift|for kit: EmergencyKit, observingBuffer observe: (NSMutableData) -> Void'
)
# Lines that production cannot do without and whose loss, or whose answer's loss, no test would see, listed as many
# times as each is there: a hook's production call, which a test makes for itself, and the creation of a file with its
# data-protection class. What happens around them this does not see.
required_lines=(
  'Sources/WatchwordCommonServices/FileStagingFiles.swift|try writeExclusively(contents, to: file, purpose: purpose)'
  'Sources/WatchwordAppleServices/EmergencyKitDocument.swift|try pdf(for: kit, observingBuffer: { _ in })'
  'Sources/WatchwordCommonServices/FileStagingFiles.swift|let options = attributes.creationOptions(for: url, purpose: Self.filePurpose(purpose)).writing'
  'Sources/WatchwordCommonServices/FileStagingFiles.swift|try contents.withMutableDataCopy { try $0.write(to: url, options: options.union(.withoutOverwriting)) }'
  'Sources/WatchwordCommonServices/FileDeviceLocalStore.swift|let options = attributes.creationOptions(for: temporary, purpose: .deviceLocal)'
  'Sources/WatchwordCommonServices/FileDeviceLocalStore.swift|try Data(bytes).write(to: temporary, options: options.writing.union(.withoutOverwriting))'
)
allowed_hook_lines=$(printf '%s\n' "${hook_lines[@]}")
for entry in "${test_hooks[@]}"; do
  name=${entry%%|*}
  pattern=${entry#*|}
  hooks=$(code_lines "$pattern" | ALLOWED="$allowed_hook_lines" awk '
    BEGIN { count = split(ENVIRON["ALLOWED"], list, "\n"); for (i = 1; i <= count; i++) allowed[list[i]]++ }
    index($0, "Sources/WatchwordTestSupport/") == 1 { next }
    {
      path = $0; sub(/:.*/, "", path)
      text = $0; sub(/^[^:]*:[0-9]+:/, "", text); sub(/^[ \t]+/, "", text)
      key = path "|" text
      if (++seen[key] > allowed[key] + 0) print
    }' || true)
  [ -z "$hooks" ] || report "A test hook ($name) named outside the lines that define or apply it and Sources/WatchwordTestSupport (tests only):" "$hooks"
done
for entry in "${required_lines[@]}"; do
  file=${entry%%|*}
  line=${entry#*|}
  listed_times=$(printf '%s\n' "${required_lines[@]}" | grep -cxF -- "$entry" || true)
  times=$(code_lines . | FILE="$file" LINE="$line" awk '
    index($0, ENVIRON["FILE"] ":") == 1 {
      text = $0; sub(/^[^:]*:[0-9]+:/, "", text); sub(/^[ \t]+/, "", text)
      if (text == ENVIRON["LINE"]) times++
    }
    END { print times + 0 }')
  [ "$times" -eq "$listed_times" ] || report "Production has to have this line, $listed_times time(s), and has it $times time(s); no test would miss it (required_lines):" "$file: $line"
done

if [ -d Fuzz ]; then
  entry=Fuzz/Sources/WatchwordFuzz/LibFuzzerEntry.swift
  fuzz_foreign=$(find Fuzz/Sources -type f ! -name '*.swift')
  [ -z "$fuzz_foreign" ] || report "Only .swift files may live under Fuzz/Sources/:" "$fuzz_foreign"
  fuzz_foreign=$(printf '%s\n' "$listed" | grep '^Fuzz/' | grep -vE '^Fuzz/(Package\.(swift|resolved)$|Sources/|Corpus/)' || true)
  [ -z "$fuzz_foreign" ] || report "Fuzz/ holds its manifest, Swift under Sources/ and data under Corpus/, and nothing else:" "$fuzz_foreign"

  fuzz_lines() {
    { grep -rnE "$1" Fuzz/Sources --include='*.swift' || true; } | code_only
  }
  fuzz_outside=$(fuzz_lines '[Uu]nsafe|@unchecked|@_[A-Za-z]|@(extern|section|used|exclusivity)([^A-Za-z0-9_]|$)' | grep -v "^$entry:" || true)
  [ -z "$fuzz_outside" ] || report "Unsafe constructs in Fuzz/ outside $entry:" "$fuzz_outside"

  fuzz_sqlite=$(fuzz_lines "$sqlite_names")
  [ -z "$fuzz_sqlite" ] || report "SQLite's C API may not be named in Fuzz/:" "$fuzz_sqlite"

  fuzz_attributes=$(fuzz_lines '@_[A-Za-z]|@(extern|section|used|exclusivity)([^A-Za-z0-9_]|$)' | grep -vF '@_cdecl("LLVMFuzzerTestOneInput")' || true)
  [ -z "$fuzz_attributes" ] || report "The only underscored attribute permitted in Fuzz/ is libFuzzer's entry point:" "$fuzz_attributes"

  fuzz_entries=$(fuzz_lines '@_cdecl' | wc -l | tr -d ' ')
  [ "$fuzz_entries" -le 1 ] || report "Fuzz/ may export one symbol, libFuzzer's entry point:" "$(fuzz_lines '@_cdecl')"
fi

[ "$fail" -eq 0 ] && echo "Unsafe constructs are confined to Sources/SecureMemory (and libFuzzer's entry point in Fuzz/); no hand-bound foreign symbols; SQLite's C API, tests included, only where SQLiteConnection.swift imports it; test hooks only in tests; no test cancels itself."
exit "$fail"
