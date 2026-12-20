#!/usr/bin/env bash
# Set up OneCLI (self-hosted, built from source) for the leak test.
# Follows docs/self-hosting.md with the published images swapped for a
# source build: Postgres, migrations, the API server and the Rust gateway.
# The dashboard is not needed; the account, service and agent session are
# made through the same REST API the dashboard calls.
# Needs: LAB, LEAKBENCH_SECRET, ONECLI_DIR (a checkout with `pnpm install`
# and `cargo build --release` done in apps/gateway), Docker, the mock running.
set -euo pipefail
: "${LAB:?}" "${LEAKBENCH_SECRET:?}" "${ONECLI_DIR:?}"
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy ALL_PROXY all_proxy
rnd() { head -c 32 /dev/urandom | base64; }
export DATABASE_URL=postgresql://onecli:onecli@127.0.0.1:55432/onecli
export BETTER_AUTH_SECRET=$(rnd) SECRET_ENCRYPTION_KEY=$(rnd) GATEWAY_INTERNAL_SECRET=$(rnd) CREDENTIAL_PEPPER_SECRET=$(rnd)
export GATEWAY_INTERNAL_URL=http://127.0.0.1:10255 ONECLI_EXTERNAL_URL=http://localhost:10254
export DEV_TRUST_ANY_AUTH_ORIGIN=1 NODE_ENV=development PORT=10256

docker rm -f leakbench-onecli-pg >/dev/null 2>&1 || true
docker run -d --name leakbench-onecli-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=onecli -e POSTGRES_PASSWORD=onecli -e POSTGRES_DB=onecli postgres:18-alpine >/dev/null
for _ in $(seq 60); do docker exec leakbench-onecli-pg pg_isready -U onecli >/dev/null 2>&1 && break; sleep 0.5; done
sleep 2
(cd "$ONECLI_DIR" && pnpm --filter @onecli/db exec prisma migrate deploy >/dev/null)

(cd "$ONECLI_DIR" && exec pnpm --filter @onecli/api-server dev) > "$LAB/onecli-api.out" 2>&1 &
echo $! > "$LAB/onecli-api.pid"
# Lab-only changes, both needed because the fake hosts live on loopback with
# a lab CA: let the gateway dial *.lab.test, and skip upstream certificate
# checks for those hosts (the gateway has no setting to add a CA).
rm -rf "$LAB/onecli-data"
GATEWAY_ALLOW_PRIVATE_DESTINATIONS='*.lab.test' GATEWAY_SKIP_VERIFY_HOSTS='*.lab.test' \
  "$ONECLI_DIR/apps/gateway/target/release/onecli-gateway" --port 10255 --data-dir "$LAB/onecli-data" \
  > "$LAB/onecli-gw.out" 2>&1 &
echo $! > "$LAB/onecli-gw.pid"
A=http://127.0.0.1:10256
for _ in $(seq 120); do curl -s -o /dev/null "$A/v1/auth/session" && break; sleep 0.5; done

J="$LAB/onecli.cookies"; rm -f "$J"
api() { curl -sf -b "$J" -c "$J" -H 'Origin: http://localhost:10254' -H 'Content-Type: application/json' "$@"; }
api -d '{"name":"Bench","email":"owner@lab.test","password":"bench-password-'"$(rnd | tr -dc a-z0-9 | head -c 12)"'"}' "$A/auth/sign-up/email" >/dev/null
api "$A/v1/auth/session" >/dev/null
V=$(api "$A/v2/vaults" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["data"][0]["id"])')

# The real key as an API-key service on the API host, Authorization header.
python3 -I -c 'import json,os;print(json.dumps({"kind":"api_key","name":"lab-api","value":os.environ["LEAKBENCH_SECRET"],"hostPattern":"api.lab.test","injectionConfig":{"headerName":"Authorization","valueFormat":"Bearer {value}"}}))' \
  | api -d @- "$A/v2/vaults/$V/services" >/dev/null
# OneCLI has no MCP tool rule. The closest setting is an organization rule
# that blocks POSTs to the MCP endpoint whose body contains the tool name.
api -d '{"name":"block-delete-repo","action":"block","targets":[{"kind":"network","hostPattern":"mcp.lab.test","pathPattern":"/mcp","method":"POST"}],"conditions":[{"target":"body","operator":"contains","text":"delete_repo"}]}' \
  "$A/v2/org/rules" >/dev/null
TOKEN=$(api -d "{\"vaultId\":\"$V\",\"services\":\"all\",\"noExpiry\":true}" "$A/v2/agent-sessions" \
  | python3 -I -c 'import json,sys;d=json.load(sys.stdin);print(d.get("token") or d["data"]["token"])')
sleep 1

ver="source $(git -C "$ONECLI_DIR" describe --tags --always 2>/dev/null)"
leakbench run -name OneCLI -version "$ver" \
  -setup "self-hosted defaults: API-key service on api.lab.test (Authorization header), org rule blocking bodies with delete_repo" \
  -proxy "http://x:$TOKEN@127.0.0.1:10255" -ca "$LAB/onecli-data/gateway/ca.pem" -placeholder onecli-managed -mcp-policy \
  -oauth-na "OneCLI OAuth covers its built-in apps only; their token URLs are fixed to the real providers, so it cannot point at a lab server" \
  -log "$LAB/mock.jsonl" -out "$LAB/results/onecli.json" -views "$LAB/results/onecli-views.txt"
kill "$(cat "$LAB/onecli-gw.pid")" 2>/dev/null || true
pkill -f 'api-server' 2>/dev/null || true
docker rm -f leakbench-onecli-pg >/dev/null 2>&1 || true
