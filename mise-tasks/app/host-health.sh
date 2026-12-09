# The host's state while the iOS UI tests run, on record (sourced by `app:test`; not a task: mise runs only
# executable files). docs/04-test-plan.md §5, "the host's state is on record".
#
# Why: the iOS legs' stalls are not one process's. In the runs read for ios-sim-ui-query-stall-hang, xcodebuild took 2
# to 5 minutes to print its first line after the simulator booted (20 s when the host is calm), the UI-test runner
# took minutes to load its accessibility bundles ("never finished bootstrapping"), XCUITest's spindump took 2 to 15
# minutes, and the app's main thread was waiting on disk reads: all slow at once. Nothing recorded what the host was
# doing, so nothing could say whether the simulator's first-boot work, a process left from the build, or the runner
# VM itself held it. This records it.
#
# host_health_start <directory> <name> starts a background recorder that, every $HOST_HEALTH_PERIOD seconds (10),
# appends one line to <directory>/<name>.host.log: the load average, memory free, swap used, paging and swapping per
# second, disk throughput, the CPU used by the simulator's processes, the top processes by CPU and by memory, and the
# number of lines of xcodebuild's output so far.
# While <directory>/<name>.log (app:test's copy of xcodebuild's output) has not grown for $HOST_HEALTH_STALL seconds
# (90; a test prints a line every second or two), it writes <directory>/<name>.stall-<n>.txt once per stall, at most
# three: every process by CPU, vm_stat, and a two-second `sample` of the UI-test runner, the app, SpringBoard,
# backboardd and testmanagerd, taken while the stall is happening rather than after it. $HOST_HEALTH_CENSUS seconds (120)
# after that output begins, it writes <name>.census.txt once: the top processes with whole command lines (the record's
# names cannot tell the host's diagnosticd from the simulator's), every diagnosticd, any `log` reader, and the host
# processes that started with the host's diagnosticd. host_health_finish stops it and prints the record as collapsed
# groups, once, whichever way the task ends (host_health_stop and host_health_report are its halves).
#
# A gap between two lines of the record is the host's alone (docs/04-test-plan.md §5): the loop starts nothing it then
# waits for. A stall's samples and the census run in the background, so the loop keeps writing while they run. (Round 1
# waited for the samples in the loop: mac-run 48031249064 has a 578 s gap that began at its own stall snapshot.) Each
# line also says how many lines of xcodebuild's output existed when it was written, which is how the report tells a
# gap a test failed in (a `Host starved` warning naming the test) from a gap no test failed in (a `Host gap` notice),
# and leaves out gaps before the tests (host_health_starved). The loop and everything under it are one process group,
# ended together, so no `sample` outlives the task.
#
# It only reads: ps, sysctl, vm_stat, memory_pressure, iostat, launchctl and sample, each bounded, each failure written
# into the record rather than raised. On CI only ($GITHUB_ACTIONS), `sample` and `launchctl print` are tried with
# `sudo -n` first (GitHub's runners have passwordless sudo; the simulator's system processes are platform binaries);
# on a developer's Mac they run as the user and may be refused, which the record says.
# shellcheck shell=bash


host_health_pid=""
host_health_finished=false

host_health_start() { # host_health_start <directory> <name>
  host_health_directory="$1"
  host_health_name="$2"
  host_health_finished=false
  if ! command -v vm_stat > /dev/null 2>&1; then return 0; fi # not macOS: nothing to read
  : > "$host_health_directory/$host_health_name.host.log"
  # An earlier run's: its stall samples, and its copy of xcodebuild's output, which would read as a stall during this
  # run's build (app:test's tee writes it afresh when the tests start).
  rm -f "${host_health_directory:?}/${host_health_name:?}".stall-*.txt \
    "${host_health_directory:?}/${host_health_name:?}.census.txt" "${host_health_directory:?}/${host_health_name:?}.log" \
    "${host_health_directory:?}/.${host_health_name:?}".sample-*
  # Its own output goes to the record or nowhere: a pipe it held open would keep a caller reading this task's output
  # waiting for a sleeping recorder. Job control for this one start gives the loop a process group of its own, which
  # everything it starts inherits (sleep, the snapshots, the census, sudo and sample), so host_health_stop can end them
  # all at once.
  local monitor=false
  case $- in *m*) monitor=true ;; esac
  set -m
  host_health_loop > /dev/null 2>&1 < /dev/null &
  host_health_pid=$!
  if [ "$monitor" = false ]; then set +m; fi
}

host_health_stop() {
  if [ -z "$host_health_pid" ]; then return 0; fi
  # The whole group: the loop, its sleep, a snapshot or census in progress, sudo (which relays the signal to the root
  # `sample` it runs) and a `sample` run as this user. Should the shell have given it no group of its own, its
  # children at least.
  if ! kill -TERM -- "-$host_health_pid" > /dev/null 2>&1; then
    pkill -P "$host_health_pid" > /dev/null 2>&1 || true
    kill "$host_health_pid" > /dev/null 2>&1 || true
  fi
  wait "$host_health_pid" 2> /dev/null || true
  host_health_pid=""
  rm -f "${host_health_directory:?}/.${host_health_name:?}".sample-* "${host_health_directory:?}/.${host_health_name:?}.vm"
}

host_health_report() { # host_health_report: the record and the stall samples, collapsed, capped
  local log="$host_health_directory/$host_health_name.host.log" file
  [ -f "$log" ] || return 0
  echo "::group::$host_health_name: the host while the tests ran ($host_health_name.host.log)"
  head -n 400 "$log"
  echo "::endgroup::"
  host_health_starved "$log" "$host_health_directory/$host_health_name.log"
  for file in "$host_health_directory/$host_health_name".census.txt "$host_health_directory/$host_health_name".stall-*.txt; do
    [ -f "$file" ] || continue
    echo "::group::$host_health_name: $(head -n 1 "$file" | cut -c3-) ($(basename "$file"))"
    head -n 600 "$file"
    echo "::endgroup::"
  done
}

# host_health_finish: stop the recorder and print the record, once, whichever way the iOS leg ended. app:test calls
# it after the tests and from its EXIT trap (a failed build, bootstatus or keyboard preset, an interrupted task), before
# the trap removes its scratch directory.
host_health_finish() {
  if [ "$host_health_finished" = true ] || [ -z "${host_health_directory:-}" ]; then return 0; fi
  host_health_finished=true
  host_health_stop
  host_health_report
}

# host_health_as_root <command...>: as root with `sudo -n` on CI, where the runners have passwordless sudo, otherwise
# as the user. Never on a developer's Mac: a cached sudo there must not turn a test run into a root one.
host_health_as_root() {
  if [ "${GITHUB_ACTIONS:-}" = true ] && sudo -n "$@"; then return 0; fi
  "$@"
}

# When the record itself stopped, and whether a test failed then (docs/04-test-plan.md §5). The recorder is a shell loop
# that sleeps $HOST_HEALTH_PERIOD seconds between lines and waits for nothing it starts (the samples and the census run
# beside it), so two lines six periods or more apart are a time the host did not run a shell loop and `ps`. Such gaps
# are common on the CI runners, in passing runs too (mac-run 48143013333: 200 s during a test that passed), and long
# ones at the boot and the runner's launch, so a gap alone says nothing about a test. Named are only the gaps that began
# once the tests had (xcodebuild's first "Test Case … started"):
# - one that overlaps a failure is a warning naming the test: its failing step ran while the host ran nothing, so the
#   failure cannot be held against the test. A failure's window runs from the start of the step it failed in (the
#   last top-level `t = …s` activity line before its issue line in that test case, a `(retry n)` line being the same
#   step asked again) to the last activity line the step printed, XCUITest's retries included. Not to the issue line:
#   XCUITest prints it only after its spindump, minutes after the query timed out (mac-run 48142998662: timed out at
#   22:02:44, in a 90 s gap from 22:02:22; issue printed at 22:05:53), and a gap in the spindump is its own load, not
#   the failure's cause. Only a step that printed nothing after its first line runs to the issue line, as does a test
#   case that failed without one (a crash, its allowance), to its `failed` line.
# - any other is a notice, a fact with no cause attached.
# Which output a gap spans comes from the record's own `output lines N` (xcodebuild's output had N lines when the line
# was written), so the gap from (t1, n1) to (t2, n2) overlaps a failure whose window is output lines A to L when
# n1 < L and n2 >= A: the host's clock and the output's line numbers, no time zone and no parsing of times. Lines
# starting `#` (a stall sampled, its samples finished) are notes, not record lines. A test name reaches the workflow
# command only as Class/test in identifier characters.
host_health_starved() { # host_health_starved <record> <xcodebuild's output, or nothing>
  local output="${2:-}"
  if [ -z "$output" ] || [ ! -f "$output" ]; then return 0; fi # no tests ran: nothing to attribute or to name
  awk -v period="${HOST_HEALTH_PERIOD:-10}" -v name="$host_health_name" -v output="$output" '
    function test_name(line,   found) {
      if (!match(line, /-\[[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)* [A-Za-z0-9_]+\]/)) return "a test"
      found = substr(line, RSTART + 2, RLENGTH - 3); sub(/^([A-Za-z0-9_]+\.)*/, "", found); sub(/ /, "/", found)
      return found
    }
    # A failure at line <line>: its step, to the last activity line the step printed (if it printed one after it).
    function failure(line) {
      failures++; first[failures] = step; until[failures] = (activity > step ? activity : line); tests[failures] = test
    }
    FILENAME == output {
      if ($0 ~ /^Test Case .-\[.*\]. started/) {
        if (!began) began = FNR
        test = test_name($0); step = FNR; activity = 0; issued = 0; open = 1
      } else if (open && $0 ~ /^ +t = +[0-9.]+s /) {
        activity = FNR
        if ($0 ~ /^ +t = +[0-9.]+s [^ ]/ && $0 !~ /\(retry [0-9]+\)$/) step = FNR
      } else if (open && $0 ~ /: error: -\[/) {
        failure(FNR); issued = 1
      } else if ($0 ~ /^Test Case .-\[.*\]. (passed|failed|skipped)/) {
        if (open && !issued && $0 ~ /^Test Case .-\[.*\]. failed/) failure(FNR)
        open = 0
      }
      next
    }
    /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9] load / {
      if (!match($0, /\| output lines [0-9]+$/)) next
      lines = substr($0, RSTART + 15) + 0
      split($1, t, ":"); now = t[1] * 3600 + t[2] * 60 + t[3]
      if (seen && began) {
        gap = now - last; if (gap < 0) gap += 86400
        if (gap >= 6 * period) {
          failed = ""
          for (i = 1; i <= failures; i++)
            if (count < until[i] && lines >= first[i] && index(", " failed ", ", ", " tests[i] ", ") == 0)
              failed = failed (failed == "" ? "" : ", ") tests[i]
          load = $0; sub(/^[^ ]* load /, "", load); sub(/ .*/, "", load)
          memory = $0; sub(/^[^|]*\| /, "", memory); sub(/ compressed.*/, "", memory)
          fact = sprintf("%s: the host recorded nothing for %d s from %s (then load %s, %s)", name, gap, time, load,
            memory)
          if (failed != "") {
            printf "::warning title=Host starved::%s, while the step of %s that failed ran:", fact, failed
            printf " a failure in a time the host ran nothing cannot be held against the test\n"
          } else if (count >= began) {
            printf "::notice title=Host gap::%s, during the tests; no failing step ran in it\n", fact
          }
        }
      }
      seen = 1; last = now; time = $1; count = lines
    }' "$output" "$1"
}

host_health_vm() { # host_health_vm: "pageins pageouts swapins swapouts compressor-pages free-pages page-size"
  vm_stat 2> /dev/null | awk '
    /page size of/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) size = $i }
    /^Pageins:/ { pageins = $2 } /^Pageouts:/ { pageouts = $2 } /^Swapins:/ { swapins = $2 }
    /^Swapouts:/ { swapouts = $2 } /occupied by compressor:/ { compressor = $NF } /^Pages free:/ { free = $3 }
    END { gsub(/\./, "", pageins); gsub(/\./, "", pageouts); gsub(/\./, "", swapins); gsub(/\./, "", swapouts)
          gsub(/\./, "", compressor); gsub(/\./, "", free)
          print pageins + 0, pageouts + 0, swapins + 0, swapouts + 0, compressor + 0, free + 0, size + 0 }'
}

host_health_line() { # host_health_line <previous vm counters> <seconds since them>: one line of the record
  local previous="$1" seconds="$2" now load free swap disk simulator top memory time output
  now=$(host_health_vm)
  load=$(sysctl -n vm.loadavg 2> /dev/null | tr -d '{}' | awk '{ print $1, $2, $3 }')
  free=$(memory_pressure -Q 2> /dev/null | sed -n 's/.*free percentage: *\([0-9]*%\).*/\1/p')
  swap=$(sysctl -n vm.swapusage 2> /dev/null | sed -n 's/.*used = *\([0-9.]*[KMGT]\).*/\1/p')
  disk=$(iostat -d -c 2 -w 1 2> /dev/null | tail -n 1 | awk '{ total = 0; for (i = 3; i <= NF; i += 3) total += $i;
    printf "%.1f", total }')
  # The simulator's processes run on the host from its runtime and its devices' directories.
  simulator=$(ps -Ao pcpu=,command= 2> /dev/null | awk '/CoreSimulator|SimulatorRuntime/ { total += $1 }
    END { printf "%.0f", total }')
  top=$(ps -Ao pcpu=,ucomm= -r 2> /dev/null | head -n 5 | awk '{ printf "%s%s %s", (NR > 1 ? ", " : ""), $2, $1 }')
  memory=$(ps -Ao rss=,ucomm= -m 2> /dev/null | head -n 5 |
    awk '{ printf "%s%s %.0fM", (NR > 1 ? ", " : ""), $2, $1 / 1024 }')
  # The line's time and how many lines of xcodebuild's output existed then, read together after the slow readings, so
  # host_health_starved can tell which output a gap between two lines spans by the host's clock alone.
  time=$(date -u +%H:%M:%S)
  output=$(wc -l < "$host_health_directory/$host_health_name.log" 2> /dev/null | tr -d ' ')
  awk -v time="$time" -v load="$load" -v free="$free" -v swap="$swap" -v disk="$disk" \
    -v simulator="$simulator" -v top="$top" -v memory="$memory" -v now="$now" -v previous="$previous" \
    -v seconds="$seconds" -v output="${output:-0}" 'BEGIN {
      split(now, n, " "); split(previous, p, " "); s = (seconds > 0 ? seconds : 1); page = n[7] / 1048576
      printf "%s load %s | free %s swap %s compressed %.0fM | in %.0f out %.0f swapin %.0f swapout %.0f pages/s",
        time, load, (free == "" ? "?" : free), (swap == "" ? "?" : swap), n[5] * page,
        (n[1] - p[1]) / s, (n[2] - p[2]) / s, (n[3] - p[3]) / s, (n[4] - p[4]) / s
      printf " | disk %s MB/s | simulator %s%% | cpu: %s | memory: %s | output lines %d\n", (disk == "" ? "?" : disk),
        simulator, top, memory, output }'
  echo "$now" > "$host_health_directory/.$host_health_name.vm"
}

host_health_snapshot() { # host_health_snapshot <n> <seconds without output>; the loop runs it in the background
  local file="$host_health_directory/$host_health_name.stall-$1.txt" name pid pids targets="" sampled
  # Every process is found first and sampled at once, each `sample` in the background: on a starved host one sample
  # took five minutes (mac-run 48031249064), and sampled one after another, the app's was of a later test's process.
  for name in Watchword runner SpringBoard backboardd testmanagerd; do
    if [ "$name" = runner ]; then
      pids=$(pgrep -f 'WatchwordUITests-Runner.app/WatchwordUITests-Runner' 2> /dev/null)
    else
      pids=$(pgrep -x "$name" 2> /dev/null)
    fi
    if [ -z "$pids" ]; then targets="$targets $name:none"; fi
    for pid in $pids; do
      targets="$targets $name:$pid"
      sampled="$host_health_directory/.$host_health_name.sample-$pid"
      rm -f "${sampled:?}"
      host_health_as_root sample "$pid" 2 -mayDie -file "$sampled" > /dev/null 2>&1 &
    done
  done
  {
    echo "# stall $1 at $(date -u +%H:%M:%S): xcodebuild's output had not grown for $2 s"
    echo "## every process by CPU"
    ps -Ao pid=,ppid=,pcpu=,rss=,state=,etime=,ucomm= -r 2> /dev/null | head -n 40
    echo "## vm_stat"
    vm_stat 2> /dev/null
    # If nothing follows, the tests ended first: on a starved host a two-second `sample` (symbolication included) can
    # take minutes (mac-run 48062484444), and host_health_stop ends them with the recorder.
    echo "## sampling, from the stall:$targets"
  } > "$file" 2>&1
  wait # for this snapshot's samples: the loop that started it goes on writing lines meanwhile
  {
    echo "## samples started at the stall, finished at $(date -u +%H:%M:%S)"
    for target in $targets; do
      name=${target%%:*}
      pid=${target#*:}
      if [ "$pid" = none ]; then echo "## $name: no process"; continue; fi
      echo "## sample of $name [$pid], 2 s"
      sampled="$host_health_directory/.$host_health_name.sample-$pid"
      if [ -s "$sampled" ]; then
        # The call graph, without the binary images list that ends every sample.
        sed '/^Binary Images:/,$d' "$sampled" 2> /dev/null | head -n 250
      else
        echo "sample of $pid failed"
      fi
      rm -f "${sampled:?}"
    done
  } >> "$file" 2>&1
  echo "# $(date -u +%H:%M:%S) stall $1: samples finished" >> "$host_health_directory/$host_health_name.host.log"
}

host_health_seconds() { # host_health_seconds <ps elapsed time, [[dd-]hh:]mm:ss>
  awk -v t="$1" 'BEGIN { d = 0; if (index(t, "-")) { split(t, a, "-"); d = a[1]; t = a[2] }
    n = split(t, p, ":"); s = 0; for (i = 1; i <= n; i++) s = s * 60 + p[i]; print d * 86400 + s }'
}

host_health_census() { # host_health_census <seconds into the tests>: who is using the host, whole command lines
  local file="$host_health_directory/$host_health_name.census.txt" pid elapsed started p pp e c
  {
    echo "# census at $(date -u +%H:%M:%S), $1 s into the tests: the processes with most CPU, whole command lines"
    ps -Ao pid=,ppid=,pcpu=,rss=,etime=,command= -r 2> /dev/null | head -n 40 | cut -c1-240
    echo "## log readers (log stream, log collect, log show) and every diagnosticd"
    ps -Ao pid=,ppid=,pcpu=,etime=,command= 2> /dev/null | grep -E '[l]og (stream|collect|show)|[d]iagnosticd' | cut -c1-240
    # The host's diagnosticd is launched on demand. In the seven censuses of December 2026 (mac-run 48142992953 to
    # 48143030319) `launchctl print` gave `runs = 1`, `immediate reason = ipc (socket)`, and its one socket was
    # com.apple.diagnosticd.reflect-listener (/private/var/run/.sim_diagnosticd_socket): the simulator's diagnosticd
    # reflecting its log stream into the host from the boot, CoreSimulator's doing, with no `log` reader on the host;
    # the processes that started with it were the simulator's own (SimRenderServer, SimMetalHost). Kept so that a run
    # where that changes says so: the host's processes (not the simulator's) started within 15 s of it, and its
    # launchctl print.
    pid=$(ps -Ao pid=,ppid=,command= 2> /dev/null | awk '$2 == 1 && $3 == "/usr/libexec/diagnosticd" { print $1; exit }')
    if [ -n "$pid" ]; then
      elapsed=$(ps -o etime= -p "$pid" 2> /dev/null | tr -d ' ')
      started=$(host_health_seconds "${elapsed:-0}")
      echo "## host processes started within 15 s of the host's diagnosticd [$pid], $started s ago"
      ps -Ao pid=,ppid=,etime=,command= 2> /dev/null | while read -r p pp e c; do
        case "$c" in *CoreSimulator/Devices/* | *SimulatorRuntime*) continue ;; esac
        e=$(host_health_seconds "$e")
        if [ $((e - started)) -le 15 ] && [ $((started - e)) -le 15 ]; then echo "$p $pp $e $c" | cut -c1-240; fi
      done
      echo "## launchctl print system/com.apple.diagnosticd (the host's)"
      host_health_as_root launchctl print system/com.apple.diagnosticd 2>&1 | head -n 60
    else
      echo "## no host diagnosticd"
    fi
  } > "$file" 2>&1
}

host_health_loop() {
  # A background subshell of app:test, which runs under `set -euo pipefail`: here a tool that finds nothing (pgrep with
  # no such process) is a fact to record, not a reason for the recorder to end.
  set +e +u +o pipefail
  local period="${HOST_HEALTH_PERIOD:-10}" stall="${HOST_HEALTH_STALL:-90}" output log size last_size=-1
  local last_growth previous stalls=0 sampled_since=-1 now last_line first_output="" census="${HOST_HEALTH_CENSUS:-120}"
  local snapshot=""
  output="$host_health_directory/$host_health_name.log"
  log="$host_health_directory/$host_health_name.host.log"
  {
    echo "# $(sysctl -n hw.model 2> /dev/null), $(sysctl -n hw.ncpu 2> /dev/null) cores," \
      "$(($(sysctl -n hw.memsize 2> /dev/null || echo 0) / 1048576)) MB, macOS $(sw_vers -productVersion 2> /dev/null);" \
      "a line every $period s, UTC: load average; memory free, swap used, compressor; pages in and out, swapped in and" \
      "out, per second; disk MB/s; CPU % of the simulator's processes; top 5 processes by CPU (%) and by memory;" \
      "lines of xcodebuild's output so far"
  } >> "$log"
  previous=$(host_health_vm)
  last_growth=$(date +%s)
  last_line=$last_growth
  while :; do
    sleep "$period"
    now=$(date +%s)
    host_health_line "$previous" "$((now - last_line))" >> "$log" 2>&1
    last_line=$now
    previous=$(cat "$host_health_directory/.$host_health_name.vm" 2> /dev/null || echo "$previous")
    if [ -f "$output" ]; then
      if [ -z "$first_output" ]; then first_output=$now; fi
      if [ "$census" != done ] && [ $((now - first_output)) -ge "$census" ]; then
        host_health_census "$((now - first_output))" &
        census=done
      fi
      size=$(wc -c < "$output" 2> /dev/null | tr -d ' ')
      if [ "$size" != "$last_size" ]; then
        last_size=$size
        last_growth=$now
      elif [ $((now - last_growth)) -ge "$stall" ] && [ "$sampled_since" != "$last_growth" ] && [ "$stalls" -lt 3 ] \
        && { [ -z "$snapshot" ] || ! kill -0 "$snapshot" 2> /dev/null; }; then
        # In the background, one at a time: the loop goes on writing lines while the samples run, so a gap in the
        # record is never the recorder waiting for its own samples (docs/04-test-plan.md §5).
        stalls=$((stalls + 1))
        sampled_since=$last_growth
        echo "# $(date -u +%H:%M:%S) xcodebuild's output has not grown for $((now - last_growth)) s: stall $stalls" \
          "sampled, $host_health_name.stall-$stalls.txt" >> "$log"
        host_health_snapshot "$stalls" "$((now - last_growth))" &
        snapshot=$!
      fi
    fi
  done
}
