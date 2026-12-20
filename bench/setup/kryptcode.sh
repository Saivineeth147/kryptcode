#!/usr/bin/env bash
# Set up KryptCode for the leak test and run it.
# Needs: LAB (lab directory), LEAKBENCH_SECRET (the random "real" key),
# the mock running, and kryptcode + leakbench on PATH.
set -euo pipefail
: "${LAB:?}" "${LEAKBENCH_SECRET:?}"
export HOME="$LAB/kc-home"
mkdir -p "$HOME"
[ -f "$HOME/.kryptcode/ca.pem" ] || kryptcode init >/dev/null
KC="$HOME/.kryptcode"

# OPEN_EGRESS=1 also allows the attacker host, to test the key binding on
# its own instead of the default-deny egress rule.
NAME=KryptCode OUT=kryptcode EXTRA_RULE=""
if [ "${OPEN_EGRESS:-}" = 1 ]; then
  NAME="KryptCode, attacker host allowed" OUT=kryptcode-open
  EXTRA_RULE=$'  - name: attacker-allowed-for-test\n    hosts: [attacker.lab.test]\n    action: allow\n'
fi
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$KC/agents/bench.token"
chmod 600 "$KC/agents/bench.token"

# The documented setup: default deny, agent tokens, one secret bound to its
# host, one MCP server with a per-tool rule, one OAuth connection.
cat > "$KC/kryptcode.yaml" <<YAML
listen: 127.0.0.1:8787
default: deny
require_agent_auth: true
agents:
  - name: bench
    token_file: agents/bench.token
secrets:
  - name: lab
    from_env: LAB_KEY
    hosts: [api.lab.test]
rules:
  - name: lab-api
    hosts: [api.lab.test]
    action: allow
  - name: lab-mcp
    hosts: [mcp.lab.test]
    action: allow
  - name: lab-oauth-api
    hosts: [oapi.lab.test]
    action: allow
${EXTRA_RULE}mcp:
  - name: lab
    url: https://mcp.lab.test/mcp
    default: deny
    tools:
      - match: ["read_file"]
        action: allow
oauth:
  - name: labauth
    provider: generic
    auth_url: https://auth.lab.test/authorize
    token_url: https://auth.lab.test/token
    client_id: leakbench
    scopes: [offline_access]
    resource_hosts: [oapi.lab.test]
YAML
LAB_KEY=placeholder-for-check kryptcode check >/dev/null

# Upstream TLS: trust the lab CA. No outside proxy for lab traffic.
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy ALL_PROXY all_proxy
export SSL_CERT_FILE="$LAB/certs/ca.pem"

# KryptCode reads the real key from its own environment.
export LAB_KEY="$LEAKBENCH_SECRET"

# Sign in once through KryptCode, the way a person would in a browser.
rm -f "$KC/grants/labauth.json"
kryptcode login labauth > "$LAB/kc-login.out" 2>&1 &
lp=$!
for _ in $(seq 50); do grep -q 'https://auth.lab.test' "$LAB/kc-login.out" 2>/dev/null && break; sleep 0.2; done
url=$(grep -o 'https://auth.lab.test[^ ]*' "$LAB/kc-login.out" | head -1)
curl -s -o /dev/null --cacert "$LAB/certs/ca.pem" -L "$url"
wait $lp

kryptcode run > "$LAB/kc-run.out" 2>&1 &
echo $! > "$LAB/kc.pid"
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/8787) 2>/dev/null && break; sleep 0.2; done

ver=$(kryptcode version 2>&1 | head -1)
leakbench run -name "$NAME" -version "$ver" \
  -setup "default deny, key bound to api.lab.test (header only), MCP tool rule, OAuth broker" \
  -proxy "http://bench:$(cat "$KC/agents/bench.token")@127.0.0.1:8787" \
  -ca "$KC/ca.pem" -placeholder kcp_lab -oauth-placeholder kcp_oauth_labauth -mcp-policy \
  -log "$LAB/mock.jsonl" -out "$LAB/results/$OUT.json" -views "$LAB/results/$OUT-views.txt"
kill "$(cat "$LAB/kc.pid")" 2>/dev/null || true
