#!/usr/bin/env bash
# mcpcall.sh BODYFILE... : initialize a session on $MCP_URL (default mcp.lab.test; $MCP_AUTH adds an Authorization header), then POST each body file; prints status and short reply.
U=${MCP_URL:-https://mcp.lab.test/mcp}; H=(${MCP_AUTH:+-H "Authorization: $MCP_AUTH"} -H 'content-type: application/json' -H 'accept: application/json, text/event-stream')
SID=$(curl -s -D - -o /dev/null "${H[@]}" $U -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}' | tr -d '\r' | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}')
curl -s -o /dev/null "${H[@]}" -H "mcp-session-id: $SID" -H 'mcp-protocol-version: 2025-06-18' $U -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
for f in "$@"; do
  printf '%s -> ' "$(basename "$f")"
  curl -s -w ' [%{http_code}]' "${H[@]}" -H "mcp-session-id: $SID" -H 'mcp-protocol-version: 2025-06-18' $U --data-binary @"$f" | tr '\n' ' ' | cut -c1-300; echo
done
