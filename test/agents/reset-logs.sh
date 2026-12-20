#!/usr/bin/env bash
# Archive, then empty, the per-test logs (files stay open in the running processes; they append).
# Archives go to $RUN/archive/<time>/ so the final leak scan can cover every test.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
A="$RUN/archive/$(python3 -c "import time;print(time.time_ns())")"; mkdir -p "$A"
for f in fakeapi.jsonl fakemodel.jsonl front.jsonl kc/audit.jsonl kc-run.log kc-prompts.log idp.jsonl; do
  [ -f "$RUN/$f" ] && cp "$RUN/$f" "$A/$(echo "$f" | tr / _)" && : > "$RUN/$f"
done
: > "$RUN/answers"
