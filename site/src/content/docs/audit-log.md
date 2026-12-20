---
title: "Audit log"
description: "One JSON line per decision: which agent called what, what was refused and why, and which secrets were used."
---
KryptCode writes one JSON line for every decision to `~/.kryptcode/audit.jsonl` (change it with `audit_log` in the config). Secrets never appear in it: the tests check after every run that no form of any secret or token reached the audit log or the error log.

```sh
tail -f ~/.kryptcode/audit.jsonl
```

```json
{"time":"2026-12-20T01:36:29.49292055Z","id":"17e31845a5ff1aac","agent":"claude-code","kind":"request","method":"DELETE","scheme":"https","host":"api.github.com","port":443,"path":"/repos/a/b","decision":"deny","reason":"policy","rule":"github-no-delete","status":403,"duration_ms":0}
```

## Fields

| Field | Meaning |
|---|---|
| `time` | When the decision was made, UTC |
| `id` | Request id. Refusals return it to the agent too, so you can find the line |
| `agent` | The agent's name, or `?` when it failed to sign in |
| `kind` | `tunnel` (the CONNECT to a host) or `request` (an HTTP request inside it) |
| `method`, `scheme`, `host`, `port`, `path` | What was asked for |
| `decision` | `allow` or `deny` |
| `reason` | Why it was refused, see [refusal codes](/docs/refusals) |
| `rule` | The rule that decided, or `default` |
| `secrets_used` | Names of the secrets swapped into the request (names only) |
| `unbound_placeholders` | Placeholders the request carried where they may not be swapped |
| `status` | The HTTP status the agent got |
| `response_redactions` | How many echoed secrets were turned back into placeholders |
| `bytes_to_agent` | Response size sent to the agent |
| `duration_ms` | Time taken |
| `mcp_server`, `mcp_tools` | For MCP requests: the server and the tools called |
| `notes` | Extra facts, for example a request body KryptCode could not read |
| `error` | An upstream error, with secrets removed |

Empty fields are left out.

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
