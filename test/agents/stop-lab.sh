#!/usr/bin/env bash
# Stop every lab process started by start-lab.sh (by PID).
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
for f in "$RUN"/pids/*; do
  [ -f "$f" ] || continue
  p=$(cat "$f"); { kill "$p" 2>/dev/null || sudo -n kill "$p" 2>/dev/null; } && echo "stopped $(basename "$f") $p"; rm -f "$f"
done
