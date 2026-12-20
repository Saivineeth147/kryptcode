#!/usr/bin/env bash
# Start the KryptCode lab after a machine reset. Run as root: bash start-lab.sh
# Needs: Go, Python 3, Node 22, openssl, and the lab's Node packages in $NM (see README.md).
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
mkdir -p "$RUN" "$RUN/pids"
cd "$RUN"  # services must not depend on the caller's cwd (a stale cwd once broke node start-up)
CLEAN=("${ENV0[@]}" PATH="$LAB_PATH" HOME="$LAB_HOME" RUN="$RUN")

bash "$LAB/gen-certs.sh"

# hosts: every lab name to 127.0.0.1; down.lab.test to 127.0.0.2 (nothing listens there)
if ! grep -q "lab.test" "$HOSTS_FILE"; then
  lines="127.0.0.1 model.lab.test api.lab.test evil.lab.test mcp.lab.test oauthmcp.lab.test oauthas.lab.test idp.lab.test rs.lab.test
127.0.0.2 down.lab.test"
  if [ -w "$HOSTS_FILE" ]; then printf '%s\n' "$lines" >> "$HOSTS_FILE"; else printf '%s\n' "$lines" | sudo tee -a "$HOSTS_FILE" >/dev/null; fi
fi

start() { # name, logfile, command...
  local name=$1 logf=$2; shift 2
  if [ -f "$RUN/pids/$name" ] && kill -0 "$(cat "$RUN/pids/$name")" 2>/dev/null; then echo "$name already running"; return; fi
  nohup "$@" >"$logf" 2>&1 &
  echo $! > "$RUN/pids/$name"
  echo "started $name pid $!"
}

[ -x "$RUN/front$EXE" ] || (cd "$LAB/front" && GOFLAGS=-mod=mod go build -o "$RUN/front$EXE" .)
# macOS lets an ordinary user bind ports under 1024 only on the any-address, not 127.0.0.1
AS_ROOT=(); [ "$LAB_OS" = macos ] && [ "$(id -u)" != 0 ] && AS_ROOT=(sudo -n)
: >> "$RUN/front.jsonl"  # ours, so the checks can read it and reset-logs can empty it
start front "$RUN/front.log" ${AS_ROOT[@]+"${AS_ROOT[@]}"} "$RUN/front$EXE" -cert "$RUN/pki/leaf.pem" -key "$RUN/pki/leaf-key.pem" -addr 127.0.0.1:443 -log "$RUN/front.jsonl"
[ -f "$RUN/scenarios.json" ] || cp "$LAB/scenarios.json" "$RUN/scenarios.json"
start fakeapi "$RUN/fakeapi.log" "${CLEAN[@]}" python3 -I "$LAB/fakeapi.py"
start fakemodel "$RUN/fakemodel.log" "${CLEAN[@]}" python3 -I "$LAB/fakemodel.py"
start everything "$RUN/everything.log" "${CLEAN[@]}" PORT=9103 node "$NM/node_modules/@modelcontextprotocol/server-everything/dist/index.js" streamableHttp

# SDK example OAuth MCP server, patched to public https URLs and allowed hosts
EX="$NM/node_modules/@modelcontextprotocol/sdk/dist/esm/examples/server"
sed -e 's#const auth_port = authServerUrl.port;#const auth_port = process.env.MCP_AUTH_PORT || authServerUrl.port;#' \
  "$EX/demoInMemoryOAuthProvider.js" > "$EX/labDemoOAuthProvider.js"
sed -e 's#new URL(`http://localhost:${MCP_PORT}/mcp`)#new URL(process.env.MCP_PUBLIC_URL)#' \
    -e 's#new URL(`http://localhost:${AUTH_PORT}`)#new URL(process.env.AUTH_PUBLIC_URL)#' \
    -e "s#createMcpExpressApp()#createMcpExpressApp({ allowedHosts: ['oauthmcp.lab.test', 'localhost', '127.0.0.1'] })#" \
    -e "s#./demoInMemoryOAuthProvider.js#./labDemoOAuthProvider.js#" \
    -e 's#throw new Error(`Invalid or expired token: ${text}`);#throw new InvalidTokenError(`Invalid or expired token: ${text}`);#' \
    -e "1i import { InvalidTokenError } from '../../server/auth/errors.js';" \
  "$EX/simpleStreamableHttp.js" > "$EX/labSimpleStreamableHttp.js"
grep -q MCP_PUBLIC_URL "$EX/labSimpleStreamableHttp.js" && grep -q allowedHosts "$EX/labSimpleStreamableHttp.js" || { echo "SDK example patch failed"; exit 1; }
start sdkoauth "$RUN/sdkoauth.log" "${CLEAN[@]}" MCP_PORT=9104 MCP_AUTH_PORT=9105 \
  MCP_PUBLIC_URL=https://oauthmcp.lab.test/mcp AUTH_PUBLIC_URL=https://oauthas.lab.test \
  NODE_EXTRA_CA_CERTS="$RUN/pki/ca.pem" node "$EX/labSimpleStreamableHttp.js" --oauth ${SDK_STRICT:+--oauth-strict}

cp "$LAB/idp.mjs" "$NM/idp.mjs"
start idp "$RUN/idp.log" "${CLEAN[@]}" ${FORGET_CLIENT:+FORGET_CLIENT=$FORGET_CLIENT} ${DPOP_NONCE:+DPOP_NONCE=$DPOP_NONCE} node "$NM/idp.mjs"

probe() { # url [curl args...]: print the HTTP code
  local u=$1; shift
  curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --cacert "$RUN/pki/ca.pem" "$@" "$u" || true
}
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}'
check_all() {
  ok=1
  for u in https://model.lab.test/v1/models https://api.lab.test/health https://idp.lab.test/.well-known/openid-configuration \
           https://oauthas.lab.test/.well-known/oauth-authorization-server https://oauthmcp.lab.test/.well-known/oauth-protected-resource/mcp; do
    c=$(probe "$u"); [ "${1:-}" = show ] && echo "$c $u"; [ "$c" = 200 ] || ok=0
  done
  c=$(probe https://mcp.lab.test/mcp -X POST -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$INIT")
  [ "${1:-}" = show ] && echo "$c https://mcp.lab.test/mcp (initialize)"; [ "$c" = 200 ] || ok=0
  [ $ok = 1 ]
}
# fresh runners can take a while to start node and python; wait up to 90 s
for i in $(seq 45); do check_all && break; sleep 2; done
if check_all show; then echo "LAB UP"; else
  echo "LAB NOT FULLY UP"
  curl -sv -o /dev/null --noproxy '*' --cacert "$RUN/pki/ca.pem" https://api.lab.test/health 2>&1 | tail -15 || true
  for f in "$RUN"/*.log; do echo "--- $f"; tail -15 "$f" || true; done
  exit 1
fi
