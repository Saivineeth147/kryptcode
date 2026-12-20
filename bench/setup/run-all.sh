#!/usr/bin/env bash
# Run the whole leak test: certs, hosts, mock, then each gateway in turn.
# Usage: LAB=/path/to/lab ONECLI_DIR=/path/to/onecli bench/setup/run-all.sh
set -euo pipefail
: "${LAB:?}"
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$LAB/results"
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy
[ -f "$LAB/certs/ca.pem" ] || leakbench certs -dir "$LAB/certs"
grep -q 'api.lab.test' /etc/hosts || leakbench hosts >> /etc/hosts
# A fresh random "real" key per run. It has /, + and = so that its
# percent-encoded and plain forms differ, like many real keys.
r() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
export LEAKBENCH_SECRET="lb_$(r 12)/$(r 6)+$(r 6)="
pkill -f 'leakbench mock' 2>/dev/null || true; sleep 0.3
: > "$LAB/mock.jsonl"
leakbench mock -certs "$LAB/certs" -log "$LAB/mock.jsonl" > "$LAB/mock.out" 2>&1 &
mock=$!
sleep 0.5
"$here/kryptcode.sh"
OPEN_EGRESS=1 "$here/kryptcode.sh"
"$here/agentvault.sh"
if [ -n "${ONECLI_DIR:-}" ]; then "$here/onecli.sh"; fi
kill $mock
leakbench table "$LAB"/results/kryptcode.json "$LAB"/results/onecli.json "$LAB"/results/agentvault.json "$LAB"/results/kryptcode-open.json > "$LAB/results/table.md" 2>/dev/null || true
cat "$LAB/results/table.md"
