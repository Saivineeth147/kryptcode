#!/usr/bin/env bash
# Stop kryptcode (SIGTERM by pid) and wait for the driver to record its exit.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
if [ "$LAB_OS" = windows ]; then echo ctrl-c > "$RUN/kc-ctl"  # no SIGTERM on Windows
else p=$(cat "$RUN/kc.pid" 2>/dev/null) && kill -TERM "$p" 2>/dev/null; fi
for i in $(seq 100); do [ -f "$RUN/kc-exit" ] && break; sleep 0.1; done
echo "kryptcode exit: $(cat "$RUN/kc-exit" 2>/dev/null || echo '?')"
rm -f "$RUN/pids/kcdriver"
