#!/usr/bin/env bash
# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Checks a finished KryptCode image: check.sh IMAGE VERSION real|mock
# It follows the container steps of docs/HARDENING.md with that image.
#   real: api.github.com itself; REAL_TOKEN is a read-only token.
#   mock: a stand-in for api.github.com on this machine (needs port 443).
set -uo pipefail
image=$1 version=$2 mode=$3
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=$(mktemp -d); bad=0
ok() { echo "PASS $*"; }
no() { echo "FAIL $*"; bad=1; }
is() { if [ "$2" = "$3" ]; then ok "$1: $2"; else no "$1: got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) no "$1: no '$3' in: $2" ;; esac; }
hasnt() { case "$2" in *"$3"*) no "$1" ;; *) ok "$1" ;; esac; }

case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
echo "== the image on $arch"
is "architecture" "$(docker image inspect -f '{{.Architecture}}' "$image")" "$arch"
is "version" "$(docker run --rm "$image" version)" "kryptcode $version"
is "user in the image" "$(docker image inspect -f '{{.Config.User}}' "$image")" "nonroot:nonroot"
docker run --rm --network none "$image" >"$work/plain" 2>&1; echo "start with no setup, exit $?: $(head -c 300 "$work/plain")"

echo "== the container example"
cp -r "$repo/examples/docker" "$work/ex"; cd "$work/ex" || exit 1
export COMPOSE_PROJECT_NAME=kcimg
unset GITHUB_TOKEN KRYPTCODE_AGENT_TOKEN
if [ "$mode" = real ]; then real=${REAL_TOKEN:?}; else real=ghp_made_up_$(openssl rand -hex 16); fi
agent=$(openssl rand -hex 24)
cp .env.example .env; chmod 600 .env
printf 'GITHUB_TOKEN=%s\nKRYPTCODE_AGENT_TOKEN=%s\n' "$real" "$agent" > .env
chmod 644 kryptcode.yaml
# The image by its public name, with no build: what a user would have.
sed -i "s#^    image: kryptcode:latest.*#    image: $image#; /^    build: /d" compose.yaml
grep -n -A1 '^  kryptcode:$' compose.yaml
files=(-f compose.yaml)
if [ "$mode" = mock ]; then
  python3 "$here/mock.py" "$work/mock" & mock=$!
  for _ in $(seq 50); do [ -s "$work/mock/ready" ] && break; sleep .2; done
  cat > mock.yaml <<YAML
services:
  kryptcode:
    extra_hosts: ["api.github.com:host-gateway"]
    environment: {SSL_CERT_FILE: /mock/ca.pem}
    volumes: ["$work/mock/ca.pem:/mock/ca.pem:ro"]
YAML
  chmod 755 "$work" "$work/mock"; chmod 644 "$work/mock/ca.pem"
  files+=(-f mock.yaml)
fi
dc() { docker compose "${files[@]}" "$@"; }
cleanup() { dc down -v >/dev/null 2>&1; [ -z "${mock:-}" ] || kill "$mock" 2>/dev/null; }
trap cleanup EXIT

dc run --rm -T kryptcode init </dev/null || no "init"
dc up -d kryptcode || no "up"
sleep 3
dc cp kryptcode:/home/nonroot/.kryptcode/ca.pem ./kryptcode-ca.pem || no "cp ca.pem"
chmod 644 kryptcode-ca.pem
dc exec -T kryptcode kryptcode doctor --agent agent && ok "doctor" || no "doctor"
id=$(dc ps -q kryptcode)
is "running image" "$(docker inspect -f '{{.Config.Image}}' "$id")" "$image"
pid=$(docker inspect -f '{{.State.Pid}}' "$id")
is "user id of the running program" "$(awk '/^Uid:/{print $2}' "/proc/$pid/status")" 65532
is "its Linux capabilities" "$(awk '/^CapEff:/{print $2}' "/proc/$pid/status")" 0000000000000000
is "read-only root" "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")" true

sh_agent() { dc run --rm -T agent -c "$1" </dev/null 2>&1; }
# Compose writes its own lines to stderr; what the agent's program says is on stdout.
limit() { dc run --rm -T agent -c "curl -sS -m 20 $1 https://api.github.com/rate_limit" </dev/null >"$work/limit" 2>"$work/limit.err" || cat "$work/limit.err" >&2; jq -r .resources.core.limit "$work/limit"; }
env_out=$(sh_agent 'echo "TOKEN=$GITHUB_TOKEN"; env; cat /proc/1/environ | tr "\0" "\n"; ls -a / /etc/kryptcode')
has "the agent has the placeholder" "$env_out" "TOKEN=kcp_github"
hasnt "the real value is nowhere in the agent's environment" "$env_out" "$real"

is "GitHub without a key, through KryptCode" "$(limit '')" 60
n=$(limit '-H "Authorization: Bearer $GITHUB_TOKEN"')
if [ "$n" -gt 60 ] 2>/dev/null; then ok "GitHub accepts the call with the placeholder: limit $n, not 60"; else no "GitHub with the placeholder: limit '$n'"; fi
if [ "$mode" = mock ]; then
  out=$(sh_agent 'curl -s -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/echo')
  has "the agent gets the placeholder back" "$out" "Bearer kcp_github"
  hasnt "the real value does not come back" "$out" "$real"
  has "the server got the real value" "$(cat "$work/mock/log")" "Bearer $real"
fi

echo "== no other way out"
code() { sh_agent "$1; echo \"rc=\$?\""; }
has "a host with no rule is refused" "$(code 'curl -sS -m 15 https://example.com')" "response 403"
has "straight to a name" "$(code "curl -sS -m 8 --noproxy '*' https://example.com")" "rc=6"
out=$(code "curl -sS -m 8 --noproxy '*' https://1.1.1.1"); case "$out" in *rc=7*|*rc=28*) ok "straight to an address: $(echo "$out" | tail -1)" ;; *) no "straight to an address: $out" ;; esac
python3 -m http.server 8099 --bind 0.0.0.0 -d "$here" >/dev/null 2>&1 & web=$!
sleep 1
is "(the host's test server answers the host)" "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:8099/)" 200
ips=$(hostname -I | tr ' ' '\n' | grep -F .); [ -n "$ips" ] || no "the host has no address to try"
for ip in $ips; do
  out=$(code "curl -sS -m 4 --noproxy '*' http://$ip:8099/"); case "$out" in *rc=7*|*rc=28*) ok "the host at $ip" ;; *) no "the host at $ip: $out" ;; esac
done
kill $web 2>/dev/null
has "no agent token, no way through" "$(code "curl -sS -m 8 -x http://kryptcode:8787 https://api.github.com/")" "407"

echo "== what is written down"
dc cp kryptcode:/home/nonroot/.kryptcode/audit.jsonl "$work/audit" >/dev/null 2>&1
logs=$(dc logs kryptcode 2>&1); audit=$(cat "$work/audit")
is "calls to GitHub in the audit log, allowed" "$(jq -c 'select(.host=="api.github.com" and .decision=="allow" and .status==200)' "$work/audit" | grep -c .)" "$([ "$mode" = real ] && echo 2 || echo 3)"
has "the audit log names the secret, not its value" "$audit" '"github"'
hasnt "no real value in the audit log" "$audit" "$real"
hasnt "no agent token in the audit log" "$audit" "$agent"
hasnt "no real value in the output" "$logs" "$real"

echo "== restart keeps the setup"
before=$(sha256sum < kryptcode-ca.pem)
dc up -d --force-recreate kryptcode >/dev/null 2>&1; sleep 3
dc cp kryptcode:/home/nonroot/.kryptcode/ca.pem ./after.pem >/dev/null 2>&1
is "same CA after a new container" "$(sha256sum < after.pem)" "$before"
dc exec -T kryptcode kryptcode doctor --agent agent >/dev/null && ok "doctor again" || no "doctor again"
[ $bad = 0 ] && echo "ALL PASS on $arch" || { echo "SOMETHING FAILED on $arch"; dc logs kryptcode | tail -30; }
exit $bad
