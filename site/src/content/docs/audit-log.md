---
title: "Audit log"
description: "One JSON line per request: which agent called what, what was refused and why, and which secrets were used."
---
KryptCode writes one JSON line for every request, allowed or refused, to `~/.kryptcode/audit.jsonl` (change it with `audit_log` in the config). The line is written when the request has ended, so a download, stream or WebSocket that is still open is not in the log yet. A tunnel (the `CONNECT` to a host) gets a line only when it is refused. Secrets never appear in it: the tests check after every run that no form of any secret or token reached the audit log or the error log.

```sh
tail -f ~/.kryptcode/audit.jsonl
```

```json
{"time":"2026-12-20T01:36:29.49292055Z","id":"17e31845a5ff1aac","agent":"claude-code","kind":"request","method":"DELETE","scheme":"https","host":"api.github.com","port":443,"path":"/repos/a/b","decision":"deny","reason":"policy","rule":"github-no-delete","status":403,"duration_ms":0}
```

## Fields

| Field | Meaning |
|---|---|
| `time` | When the request arrived, UTC |
| `id` | Request id. A refusal returns it to the agent too, so you can find the line (not for a wrong agent token or a refused MCP tool call) |
| `agent` | The agent's name, `?` when its name or token was not accepted, or `unknown` when it gave no name and `require_agent_auth` is off |
| `kind` | `request` (an HTTP request), `tunnel` (a refused `CONNECT`) or `doctor` (a check by `kryptcode doctor`, `kryptcode status` or an agent plugin; its `rule` is `doctor` too) |
| `method`, `scheme`, `host`, `port`, `path` | What was asked for |
| `decision` | `allow` or `deny` |
| `reason` | Why it was refused, or what went wrong with an allowed request, such as `upstream_error`. See [refusal codes](/docs/refusals) |
| `rule` | The rule that decided, or `default` |
| `secrets_used` | Names of the secrets swapped into the request (names only) |
| `unbound_placeholders` | Names of the secrets and OAuth connections whose placeholders the request carried where they may not be swapped |
| `status` | The HTTP status the agent got |
| `response_redactions` | How many echoed secrets were turned back into placeholders |
| `bytes_to_agent` | Response size sent to the agent |
| `duration_ms` | Time taken |
| `mcp_server`, `mcp_tools` | For MCP requests: the server and the tools called |
| `notes` | Extra facts, see [below](#notes) |
| `error` | What went wrong, with secrets removed |

Empty fields are left out.

## Notes

| Note | Meaning |
|---|---|
| `request_body_not_scanned:ENC` | The request body was passed on unread: it uses the encoding `ENC`, which KryptCode does not read, or it is a compressed body that is damaged or over `max_buffered_body_mb` |
| `request_body_streamed` | The request body was over `max_buffered_body_mb`. If it is not compressed, placeholders in it were handled as it streamed |
| `response_not_scanned:ENC` | The response uses an encoding KryptCode does not read. The request carried no secret, so it was passed on |
| `response_cut_off` | The response broke off before its end |
| `range_removed` | `Range` was removed from a request that carried a secret, so the server sends the whole response |
| `encoded_slash_in_path` | The path has an encoded slash, on a host where nothing looks at the path |
| `method_override:METHOD` | The request names another method, which had to pass the rules too |
| `upgrade_frames_not_scanned` | The connection switched to a protocol other than WebSocket, which KryptCode does not read |
| `mcp_tools_hidden:N` | `N` tools were removed from a tool list |
| `graphql_query`, `graphql_mutation:FIELDS` | On a `graphql` endpoint: the operation, and the root fields of a mutation |
| `cut_off_at_shutdown` | KryptCode stopped before the request was done |

## Useful queries

```sh
# everything that was refused
jq -c 'select(.decision=="deny") | {agent, host, path, reason, rule}' ~/.kryptcode/audit.jsonl

# which secrets each agent used, and where
jq -r 'select(.secrets_used) | [.agent, .host, (.secrets_used|join(","))] | @tsv' ~/.kryptcode/audit.jsonl

# responses where a server echoed a secret back
jq -c 'select(.response_redactions > 0) | {agent, host, path, response_redactions}' ~/.kryptcode/audit.jsonl
```

The file only grows. Rotate it with your usual tool (for example `logrotate` with `copytruncate`).
