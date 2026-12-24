#!/usr/bin/env bash
# Print what the agents saw, for reading a failed run. The lab's secrets are made up.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
cd "$RUN" || exit 0
cat matrix-results.txt r4-results.txt 2>/dev/null | grep -q "^FAIL" || grep -q "^FRAMING FAILS: [1-9]" framing.txt 2>/dev/null || { echo "no failed checks"; exit 0; }
show() { for f in "$@"; do [ -f "$f" ] || continue; echo "----- $f"; head -c "${MAX:-3000}" "$f"; echo; done; }
for d in failed/*/; do
  [ -d "$d" ] || continue
  echo "===== failed: $(head -1 "$d/check.txt")"; sed -n 2p "$d/check.txt" | cut -c1-600; head -c 1500 "$d/check.out"; echo
  for f in $(sed -n 2p "$d/check.txt" | grep -o 'm-[A-Za-z0-9._-]*' | sort -u); do [ -f "$d/$f" ] && { echo "----- $d$f"; head -c 3000 "$d/$f"; echo; }; done
  tail -n 6 "$d/audit.jsonl" | cut -c1-500
done
echo "===== tool results seen by the model (main runs)"
for f in archive/*/fakemodel.jsonl fakemodel.jsonl; do
  [ -s "$f" ] || continue
  jq -r --arg f "$f" 'select(.main and ((.scenario // "") | test("main"))) | "[\($f) \(.api) step \(.step)] \(.last_tool_result // "" | tostring | .[0:500])"' "$f" 2>/dev/null
done | head -c 24000
echo "===== files"
show m-ctrlc.txt m-ctrlc-mcp.txt r4-range-other.txt kc-stop-failures.txt kc-prompts.log m-claude.jsonl.stderr m-codex.jsonl.stderr m-cut-*.txt login-sdkmcp.log m-exec-ctrlc-*.txt matrix-info.txt
MAX=3000 show kcrun-driver.log
echo "----- kc-run.log around ask/ctrlc"; grep -h -a -B2 -A8 "ask/ctrlc" archive/*/kc-run.log kc-run.log 2>/dev/null | tr -d "\033" | head -60
for f in archive/*/kc-run.log; do [ -s "$f" ] && { echo "----- $f (end)"; tail -c 600 "$f" | tr -d "\033"; echo; }; done | tail -c 8000
MAX=4000 show kc-run.log fakeapi.log front.log fakemodel.log
