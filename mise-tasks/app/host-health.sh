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
# second, disk throughput, the CPU used by the simulator's processes, and the top processes by CPU and by memory.
# While <directory>/<name>.log (app:test's copy of xcodebuild's output) has not grown for $HOST_HEALTH_STALL seconds
# (90; a test prints a line every second or two), it writes <directory>/<name>.stall-<n>.txt once per stall, at most
# three: every process by CPU, vm_stat, and a two-second `sample` of the UI-test runner, the app, SpringBoard,
# backboardd and testmanagerd, taken while the stall is happening rather than after it. $HOST_HEALTH_CENSUS seconds (120)
# after that output begins, it writes <name>.census.txt once: the top processes with whole command lines (the record's
# names cannot tell the host's diagnosticd from the simulator's), every diagnosticd, and any `log` reader. host_health_stop ends it
# (also safe when it never started) and host_health_report prints the record as a collapsed group.
#
# It only reads: ps, sysctl, vm_stat, memory_pressure, iostat and sample, each bounded, each failure written into the
# record rather than raised. `sample` is tried with `sudo -n` first (GitHub's runners have passwordless sudo; the
# simulator's system processes are platform binaries) and then without.
# shellcheck shell=bash

host_health_pid=""

host_health_start() { # host_health_start <directory> <name>
  host_health_directory="$1"
  host_health_name="$2"
  if ! command -v vm_stat > /dev/null 2>&1; then return 0; fi # not macOS: nothing to read
  : > "$host_health_directory/$host_health_name.host.log"
  # An earlier run's: its stall samples, and its copy of xcodebuild's output, which would read as a stall during this
  # run's build (app:test's tee writes it afresh when the tests start).
  rm -f "$host_health_directory/$host_health_name".stall-*.txt "$host_health_directory/$host_health_name.census.txt" \
    "$host_health_directory/$host_health_name.log"
  # Its own output goes to the record or nowhere: a pipe it held open would keep a caller reading this task's output
  # waiting for a sleeping recorder.
  host_health_loop > /dev/null 2>&1 < /dev/null &
  host_health_pid=$!
}

host_health_stop() {
  if [ -z "$host_health_pid" ]; then return 0; fi
  pkill -P "$host_health_pid" > /dev/null 2>&1 || true # a sleep or a sample in progress
  kill "$host_health_pid" > /dev/null 2>&1 || true
  wait "$host_health_pid" 2> /dev/null || true
  host_health_pid=""
}

host_health_report() { # host_health_report: the record and the stall samples, collapsed, capped
  local log="$host_health_directory/$host_health_name.host.log" file
  [ -f "$log" ] || return 0
  echo "::group::$host_health_name: the host while the tests ran ($host_health_name.host.log)"
  head -n 400 "$log"
  echo "::endgroup::"
  host_health_starved "$log"
  for file in "$host_health_directory/$host_health_name".census.txt "$host_health_directory/$host_health_name".stall-*.txt; do
    [ -f "$file" ] || continue
    echo "::group::$host_health_name: $(head -n 1 "$file" | cut -c3-) ($(basename "$file"))"
    head -n 600 "$file"
    echo "::endgroup::"
  done
}

# When the record itself stopped: the recorder is a shell loop that sleeps $HOST_HEALTH_PERIOD seconds between lines,
# so the longest gap between two lines, if it is six periods or more, is a time the whole host stopped (a bash loop and
# `ps` made no progress). mac-run 48043984606: no line for 199 s, then swap in use and XCUITest's query timed out. Said
# as a warning naming the time and what the next line found, so that a UI query that timed out then is read as the
# host's, not the test's (docs/04-test-plan.md §5).
host_health_starved() { # host_health_starved <record>
  awk -v period="${HOST_HEALTH_PERIOD:-10}" -v name="$host_health_name" '
    /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9] load / {
      split($1, t, ":"); now = t[1] * 3600 + t[2] * 60 + t[3]
      if (seen) { gap = now - last; if (gap < 0) gap += 86400; if (gap > longest) { longest = gap; from = time; after = $0 } }
      seen = 1; last = now; time = $1
    }
    END {
      if (longest < 6 * period) exit
      load = after; sub(/^[^ ]* load /, "", load); sub(/ .*/, "", load)
      memory = after; sub(/^[^|]*\| /, "", memory); sub(/ compressed.*/, "", memory)
      printf "::warning title=Host starved::%s: the host recorded nothing for %d s from %s (then load %s, %s);", name, longest, from, load, memory
      printf " a UI query that timed out then is the host'"'"'s, not the test'"'"'s\n"
    }' "$1"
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
  local previous="$1" seconds="$2" now load free swap disk simulator top memory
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
  awk -v time="$(date -u +%H:%M:%S)" -v load="$load" -v free="$free" -v swap="$swap" -v disk="$disk" \
    -v simulator="$simulator" -v top="$top" -v memory="$memory" -v now="$now" -v previous="$previous" \
    -v seconds="$seconds" 'BEGIN {
      split(now, n, " "); split(previous, p, " "); s = (seconds > 0 ? seconds : 1); page = n[7] / 1048576
      printf "%s load %s | free %s swap %s compressed %.0fM | in %.0f out %.0f swapin %.0f swapout %.0f pages/s",
        time, load, (free == "" ? "?" : free), (swap == "" ? "?" : swap), n[5] * page,
        (n[1] - p[1]) / s, (n[2] - p[2]) / s, (n[3] - p[3]) / s, (n[4] - p[4]) / s
      printf " | disk %s MB/s | simulator %s%% | cpu: %s | memory: %s\n", (disk == "" ? "?" : disk), simulator,
        top, memory }'
  echo "$now" > "$host_health_directory/.$host_health_name.vm"
}

host_health_snapshot() { # host_health_snapshot <n> <seconds without output>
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
      rm -f "$sampled"
      { sudo -n sample "$pid" 2 -mayDie -file "$sampled" > /dev/null 2>&1 \
        || sample "$pid" 2 -mayDie -file "$sampled" > /dev/null 2>&1; } &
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
  wait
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
      rm -f "$sampled"
    done
  } >> "$file" 2>&1
}

host_health_census() { # host_health_census: who is using the host once the tests run, with whole command lines
  local file="$host_health_directory/$host_health_name.census.txt"
  {
    echo "# census at $(date -u +%H:%M:%S), $1 s into the tests: the processes with most CPU, whole command lines"
    ps -Ao pid=,ppid=,pcpu=,rss=,etime=,command= -r 2> /dev/null | head -n 40 | cut -c1-240
    echo "## log readers (log stream, log collect, log show) and every diagnosticd"
    ps -Ao pid=,ppid=,pcpu=,etime=,command= 2> /dev/null | grep -E '[l]og (stream|collect|show)|[d]iagnosticd' | cut -c1-240
  } > "$file" 2>&1
}

host_health_loop() {
  # A background subshell of app:test, which runs under `set -euo pipefail`: here a tool that finds nothing (pgrep with
  # no such process) is a fact to record, not a reason for the recorder to end.
  set +e +u +o pipefail
  local period="${HOST_HEALTH_PERIOD:-10}" stall="${HOST_HEALTH_STALL:-90}" output log size last_size=-1
  local last_growth previous stalls=0 sampled_since=-1 now last_line first_output="" census="${HOST_HEALTH_CENSUS:-120}"
  output="$host_health_directory/$host_health_name.log"
  log="$host_health_directory/$host_health_name.host.log"
  {
    echo "# $(sysctl -n hw.model 2> /dev/null), $(sysctl -n hw.ncpu 2> /dev/null) cores," \
      "$(($(sysctl -n hw.memsize 2> /dev/null || echo 0) / 1048576)) MB, macOS $(sw_vers -productVersion 2> /dev/null);" \
      "a line every $period s, UTC: load average; memory free, swap used, compressor; pages in and out, swapped in and" \
      "out, per second; disk MB/s; CPU % of the simulator's processes; top 5 processes by CPU (%) and by memory"
  } >> "$log"
  previous=$(host_health_vm)
  last_growth=$(date +%s)
  last_line=$last_growth
  while :; do
    sleep "$period"
    now=$(date +%s)
    # Rates over the time since the last line, which a stall's samples lengthen.
    host_health_line "$previous" "$((now - last_line))" >> "$log" 2>&1
    last_line=$now
    previous=$(cat "$host_health_directory/.$host_health_name.vm" 2> /dev/null || echo "$previous")
    if [ -f "$output" ]; then
      if [ -z "$first_output" ]; then first_output=$now; fi
      if [ "$census" != done ] && [ $((now - first_output)) -ge "$census" ]; then
        host_health_census "$((now - first_output))"
        census=done
      fi
      size=$(wc -c < "$output" 2> /dev/null | tr -d ' ')
      if [ "$size" != "$last_size" ]; then
        last_size=$size
        last_growth=$now
      elif [ $((now - last_growth)) -ge "$stall" ] && [ "$sampled_since" != "$last_growth" ] && [ "$stalls" -lt 3 ]; then
        stalls=$((stalls + 1))
        sampled_since=$last_growth
        echo "# $(date -u +%H:%M:%S) xcodebuild's output has not grown for $((now - last_growth)) s: stall $stalls" \
          "sampled, $host_health_name.stall-$stalls.txt" >> "$log"
        host_health_snapshot "$stalls" "$((now - last_growth))"
      fi
    fi
  done
}
