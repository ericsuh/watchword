#!/usr/bin/env bash
# stall-sampler.sh <xcodebuild's log> <output folder>: a probe, not for main. Every five seconds, one line of what the
# Mac is busy with; when the log has not grown for 20 seconds while the app runs, the app's stacks (at most eight times);
# once a minute, the processor time each program has used, and how many threads want a processor.
set -uo pipefail
log="$1" out="$2" quiet=0 last=-1 taken=0 turn=0
mkdir -p "$out"
while sleep 5; do
  size=$(stat -f %z "$log" 2>/dev/null || echo 0)
  if [ "$size" = "$last" ]; then quiet=$((quiet + 5)); else quiet=0; fi
  last=$size
  pid=$(pgrep -x Watchword | tail -1)
  app=none
  [ -z "$pid" ] || app=$(ps -o state=,time=,pcpu= -p "$pid" | tr -s ' ' ',')
  busy=$(ps -Acro pcpu=,comm= | head -5 | awk '{p = $1; $1 = ""; printf "%s=%s;", $0, p}')
  echo "$(date -u +%H:%M:%S) quiet=$quiet load=$(sysctl -n vm.loadavg | awk '{print $2}') app=$app$busy" >> "$out/load.txt"
  if [ "$quiet" -ge 20 ] && [ -n "$pid" ] && [ "$taken" -lt 8 ]; then
    taken=$((taken + 1))
    file="$out/sample-$taken-$(date -u +%H%M%S).txt"
    sudo -n sample "$pid" 3 -mayDie -file "$file" > /dev/null 2>&1 || echo "sample failed" > "$file"
  fi
  turn=$((turn + 1))
  if [ $((turn % 12)) -eq 0 ]; then
    {
      date -u +%H:%M:%S
      top -l 1 -n 0 | head -8 | grep -E "^(Processes|CPU usage|PhysMem)"
      ps -Aco time=,comm= | awk '{split($1, t, ":"); s = t[1] * 60 + t[2]; $1 = ""; used[$0] += s; n[$0]++}
        END {for (k in used) printf "%8.1f s %3d x%s\n", used[k], n[k], k}' | sort -rn | head -45
    } > "$out/totals.new" 2>&1 && mv "$out/totals.new" "$out/totals.txt"
    echo "  $(sed -n 2,4p "$out/totals.txt" | tr '\n' ' ')" >> "$out/load.txt"
  fi
done
