#!/usr/bin/env bash
# Set up Infisical Agent Vault (open-source binary) for the leak test.
# Follows its README and docs: server with a master password, owner account,
# one bearer service for the API host, one agent token, defaults otherwise.
# Needs: LAB, LEAKBENCH_SECRET, the mock running, agent-vault and leakbench
# on PATH.
set -euo pipefail
: "${LAB:?}" "${LEAKBENCH_SECRET:?}"
export HOME="$LAB/av-home"
rm -rf "$HOME"; mkdir -p "$HOME"
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy ALL_PROXY all_proxy
export AGENT_VAULT_TELEMETRY=false
# Lab-only changes, both needed because the fake hosts live on loopback:
# let the proxy dial those five addresses, and trust the lab CA upstream.
export AGENT_VAULT_NETWORK_ALLOWLIST=127.0.0.21,127.0.0.22,127.0.0.23,127.0.0.24,127.0.0.25
export SSL_CERT_FILE="$LAB/certs/ca.pem"
ADDR=http://127.0.0.1:14321
PW=$(head -c 18 /dev/urandom | base64)
AGENT_VAULT_MASTER_PASSWORD="$PW" agent-vault server > "$LAB/av-server.out" 2>&1 &
echo $! > "$LAB/av.pid"
for _ in $(seq 100); do curl -s -o /dev/null "$ADDR" && break; sleep 0.2; done
sleep 1

printf '%s\n' "$PW" | agent-vault auth register --address "$ADDR" --email owner@lab.test --password-stdin >/dev/null
printf '%s\n' "$PW" | agent-vault auth login --address "$ADDR" --email owner@lab.test --password-stdin >/dev/null
agent-vault vault credential set "LAB_KEY=$LEAKBENCH_SECRET" --vault default >/dev/null
cat > "$LAB/av-services.yaml" <<YAML
services:
  - name: lab-api
    host: api.lab.test
    auth:
      type: bearer
      token: LAB_KEY
YAML
agent-vault vault service set -f "$LAB/av-services.yaml" --vault default >/dev/null
# OAuth: the "paste tokens" credential from docs/learn/credentials.mdx,
# with the lab authorization server as its token URL. The person signs in
# once outside Agent Vault and pastes the tokens; Agent Vault refreshes them.
code=$(curl -s -o /dev/null -w '%{redirect_url}' --cacert "$LAB/certs/ca.pem" \
  'https://auth.lab.test/authorize?redirect_uri=http://127.0.0.1:9/cb&state=s' | sed -n 's/.*code=\([^&]*\).*/\1/p')
curl -s --cacert "$LAB/certs/ca.pem" -d "grant_type=authorization_code&code=$code" https://auth.lab.test/token \
  | python3 -I -c '
import json, sys, urllib.request
t = json.load(sys.stdin)
sess = json.load(open(sys.argv[1]))["token"]
body = json.dumps({"vault": "default", "key": "LAB_OAUTH", "access_token": t["access_token"],
  "refresh_token": t["refresh_token"], "token_url": "https://auth.lab.test/token", "client_id": "leakbench"}).encode()
req = urllib.request.Request(sys.argv[2] + "/v1/credentials/oauth/tokens", data=body, method="POST",
  headers={"Content-Type": "application/json", "Authorization": "Bearer " + sess})
urllib.request.urlopen(req).read()
' "$HOME/.agent-vault/session.json" "$ADDR"
cat > "$LAB/av-services-oauth.yaml" <<YAML
services:
  - name: lab-api
    host: api.lab.test
    auth:
      type: bearer
      token: LAB_KEY
  - name: lab-oauth-api
    host: oapi.lab.test
    auth:
      type: bearer
      token: LAB_OAUTH
YAML
agent-vault vault service set -f "$LAB/av-services-oauth.yaml" --vault default >/dev/null
TOKEN=$(agent-vault agent create bench --vault default:proxy --token-only)
agent-vault ca fetch --address "$ADDR" > "$LAB/av-ca.pem"

ver=$(agent-vault --version 2>&1 | head -1)
leakbench run -name "Agent Vault" -version "$ver" \
  -setup "documented defaults: bearer service on api.lab.test, OAuth paste-tokens credential on oapi.lab.test, unmatched hosts forwarded, no substitutions" \
  -proxy "http://$TOKEN:default@127.0.0.1:14322" -ca "$LAB/av-ca.pem" -placeholder __lab_key__ -oauth-placeholder __lab_oauth__ \
  -log "$LAB/mock.jsonl" -out "$LAB/results/agentvault.json" -views "$LAB/results/agentvault-views.txt"
kill "$(cat "$LAB/av.pid")" 2>/dev/null || true
