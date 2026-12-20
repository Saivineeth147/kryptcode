#!/bin/sh
# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Records the README demo against a local test API, with a made-up key.
# Linux only; needs root (it adds api.demo.test and paste.demo.test to
# /etc/hosts and serves the test API on port 443), plus go, openssl, python3,
# curl, jq, tmux and asciinema. Writes kryptcode-demo.cast in the current
# directory. FAST=1 runs it without pauses, to check it.

set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out="$(pwd)/kryptcode-demo.cast"
w=$(mktemp -d)
api=""
trap 'tmux kill-session -t demo 2>/dev/null; [ -n "$api" ] && kill "$api" 2>/dev/null; rm -rf "$w"' EXIT

grep -q 'api.demo.test' /etc/hosts || echo '127.0.0.1 api.demo.test paste.demo.test' >>/etc/hosts

# A throwaway CA and a certificate for the test API.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=demo test CA" \
	-keyout "$w/ca.key" -out "$w/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=api.demo.test" \
	-keyout "$w/api.key" -out "$w/api.csr" 2>/dev/null
printf 'subjectAltName=DNS:api.demo.test\n' >"$w/ext"
openssl x509 -req -in "$w/api.csr" -CA "$w/ca.pem" -CAkey "$w/ca.key" -CAcreateserial -days 2 \
	-extfile "$w/ext" -out "$w/api.pem" 2>/dev/null
cat /etc/ssl/certs/ca-certificates.crt "$w/ca.pem" >"$w/trust.pem"

mkdir -p "$w/bin"
(cd "$repo" && go build -ldflags "-X main.version=demo" -o "$w/bin/kryptcode" ./cmd/kryptcode)
cp "$here/demo.yaml" "$w/kryptcode.yaml"
HOME="$w" "$w/bin/kryptcode" init --config "$w/kryptcode.yaml" >/dev/null

python3 "$here/demo-api.py" "$w/api.pem" "$w/api.key" 127.0.0.1 443 >"$w/api.log" 2>&1 &
api=$!
sleep 0.5

gateway="tmux wait-for demo-layout; cd $w && clear && HOME=$w PATH=$w/bin:\$PATH SSL_CERT_FILE=$w/trust.pem DEMO_API_KEY=sk-demo-NOT-A-REAL-KEY-0000 kryptcode run --config ./kryptcode.yaml"
apiview="tail -n +1 -f $w/api.log"
agent="tmux wait-for demo-start; cd $w && HOME=$w PATH=$w/bin:\$PATH FAST=${FAST:-0} KRYPTCODE_AUDIT=audit.jsonl kryptcode exec --config ./kryptcode.yaml --agent claude-code -- sh $here/scene.sh; tmux kill-session -t demo"

tmux kill-session -t demo 2>/dev/null || true
tmux new-session -d -s demo -x 134 -y 40 "$gateway"
gw=$(tmux display-message -p -t demo '#{pane_id}')
ag=$(tmux split-window -v -l 25 -t "$gw" -P -F '#{pane_id}' "DEMO_GATEWAY_PANE=$gw; export DEMO_GATEWAY_PANE; $agent")
ap=$(tmux split-window -h -l 60 -t "$gw" -P -F '#{pane_id}' "$apiview")
tmux set -t demo status off
tmux set -t demo pane-border-status top
tmux set -t demo pane-border-format ' #{pane_title} '
tmux select-pane -t "$gw" -T 'KryptCode (kryptcode run)'
tmux select-pane -t "$ap" -T 'api.demo.test (local test API) receives'
tmux select-pane -t "$ag" -T 'agent (kryptcode exec --agent claude-code)'
tmux select-pane -t "$ag"
tmux wait-for -S demo-layout
sleep 0.5

(sleep 1.5; tmux wait-for -S demo-start) &
asciinema rec --overwrite -q --cols 134 --rows 40 -c 'tmux attach -t demo' "$out"
# Drop the frames where tmux clears the screen as the session ends, and hold
# the last real frame for a few seconds.
python3 - "$out" <<'PY'
import json, re, sys
p = sys.argv[1]
lines = open(p).read().splitlines()
head, events = lines[0], [json.loads(l) for l in lines[1:]]
esc = re.compile(r"\x1b(\[[0-9;?]*[A-Za-z]|[()][0-9A-Za-z]|.)")
def ending(d):
    return "exited" in d or "\x1b[J" in d or not esc.sub("", d).strip()
while events and ending(events[-1][2]):
    events.pop()
events.append([events[-1][0] + 4.0, "o", ""])
open(p, "w").write("\n".join([head] + [json.dumps(e) for e in events]) + "\n")
PY
echo "wrote $out"
