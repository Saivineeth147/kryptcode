#!/usr/bin/env bash
# Stop kryptcode (SIGTERM by pid; Ctrl-C typed into its terminal on Windows) and wait for the driver
# to record its exit. If it does not stop in 15 s, kill it and note that in $RUN/kc-stop-failures.txt,
# so one stuck stop does not leave the port taken for every later check.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
p=$(cat "$RUN/kc.pid" 2>/dev/null)
if [ "$LAB_OS" = windows ]; then echo ctrl-c > "$RUN/kc-ctl"  # no SIGTERM on Windows
else [ -n "$p" ] && kill -TERM "$p" 2>/dev/null; fi
for i in $(seq 150); do [ -f "$RUN/kc-exit" ] && break; sleep 0.1; done
if [ ! -f "$RUN/kc-exit" ] && [ -n "$p" ]; then
  echo "$(date -u +%H:%M:%S) kryptcode pid $p did not stop in 15 s; killed" >> "$RUN/kc-stop-failures.txt"
  if [ "$LAB_OS" = windows ]; then taskkill //F //T //PID "$p" >/dev/null 2>&1; else kill -KILL "$p" 2>/dev/null; fi
  for i in $(seq 50); do [ -f "$RUN/kc-exit" ] && break; sleep 0.1; done
fi
echo "kryptcode exit: $(cat "$RUN/kc-exit" 2>/dev/null || echo '?')"
rm -f "$RUN/pids/kcdriver"
