---
title: "Refusal codes"
description: "What each reason in a KryptCode refusal and audit line means, and what to do about it."
---
When KryptCode refuses a request, the agent gets a JSON body it can read, and the same `reason` goes to the [audit log](/docs/audit-log):

```json
{"error":"blocked by kryptcode","id":"17e31845a5ff1aac","reason":"policy","rule":"github-no-delete"}
```

For some reasons, `detail` says more. Two answers look different: a wrong agent name or token gets `407` with plain text, and a refused MCP tool call gets a [tool error](#mcp) that the model can read.

A refused tunnel gets the same JSON body, but most tools do not show it. They report something like `CONNECT tunnel failed, response 403`. Look up the line in the audit log.

"Tool error" below means that a single MCP tool call gets HTTP status 200 with a tool result marked as an error. In a batch, or without an id, it gets the other status in the column.

## Rules and hosts

| Reason | Status | Meaning |
|---|---|---|
| `host_not_allowed` | 403 (tunnel) | No rule could allow any request to this host. Add an `allow` rule if the agent should reach it |
| `policy` | 403 | A `deny` rule matched, or the default is deny. `rule` names which |
| `needs_approval` | 403 or tool error | An `ask` rule matched, but `kryptcode run` has no terminal to ask in |
| `not_approved` | 403 or tool error | An `ask` rule matched and you answered no, or did not answer in time |
| `arguments_too_long_to_show` | tool error or 403 | An MCP tool call under an `ask` rule has more than 16 KB of arguments, too much to show for approval |
| `shutting_down` | 503, 403 or tool error | KryptCode was stopping when the request arrived (503), or while it waited for an answer |
| `agent_auth_failed` | 407 | The agent's name is not in the config, or its token is wrong. With `require_agent_auth: true`, also a request without a name and token. Git asks once without them before it sends them, so a line from agent `?` for a host that Git uses is normal |
| `graphql_mutation_not_allowed` | 403 | A GraphQL request calls a mutation its `graphql` entry does not list; the audit log names the field |
| `graphql_subscription` | 403 | A GraphQL subscription, which `graphql` entries always refuse |

## Requests KryptCode will not guess about

| Reason | Status | Meaning |
|---|---|---|
| `ambiguous_path` | 400 | The path has `..`, `//`, a dot or empty segment with `;` parameters (`..;`), or encoded slashes or dots, which servers read in different ways |
| `bad_method` | 400 | The method is not in upper case (`delete`), which some servers accept as `DELETE` |
| `graphql_unreadable` | 400 or 415 | A request to a `graphql` endpoint that KryptCode cannot read for certain, such as a persisted query, a repeated key or an unknown body format |
| `graphql_body_too_large` | 413 | A request to a `graphql` endpoint larger than `max_buffered_body_mb` |
| `host_header_mismatch` | 421 | The `Host` header differs from the host of the tunnel |
| `tls_handshake_failed` | none, only in the audit log | The agent's TLS connection to KryptCode failed: the agent does not trust the KryptCode CA, or it asked for another TLS name than the host of the tunnel |
| `bad_host`, `unsupported_scheme` | 400 | The target host or scheme could not be read |
| `loop_to_kryptcode` | 403 | The request points back at KryptCode itself |
| `response_encoding_unscannable` | 502 | A response to a request that carried a secret used a compression KryptCode cannot read, so it fails closed |
| `body_read_error` | 400 | The request body broke off before its end |

## Placeholders

For the placeholder of a secret, these only happen with `unbound_placeholder: deny`. By default such requests go on with the placeholder unchanged.

For an OAuth placeholder, two are always refused at the connection's resource hosts: other text next to it in `Authorization` (`placeholder_not_allowed_here`), and plain HTTP (`secret_over_plain_http`).

| Reason | Status | Meaning |
|---|---|---|
| `placeholder_for_other_host` | 403 | A placeholder was sent to a host its secret is not bound to, by an agent that is not in the secret's `agents`, or to a path that is not in its `paths` |
| `placeholder_not_allowed_here` | 403 | A placeholder was in a part of the request (query, path, body, another header) its secret is not allowed in, or an OAuth placeholder was not the whole credential in `Authorization` |
| `secret_over_plain_http` | 403 | A placeholder was sent over plain HTTP |

## OAuth

| Reason | Status | Meaning |
|---|---|---|
| `oauth_login_needed` | 502 | No saved sign-in, or the provider no longer accepts it. Run `kryptcode login NAME` |
| `oauth_agent_not_allowed` | 403 | This agent is not in the connection's `agents` list |
| `oauth_refresh_failed` | 502 | The provider could not be reached or refused the refresh. `detail` has its answer |
| `oauth_dpop_required` | 502 | `dpop: required`, but the provider returned a Bearer token |
| `oauth_dpop_mismatch` | 502 | `dpop: off`, but the provider returned a DPoP token |
| `oauth_grant_unreadable`, `oauth_grant_save_failed` | 502 | The grant file in `~/.kryptcode/grants` could not be read or written |

## MCP

| Reason | Status | Meaning |
|---|---|---|
| `mcp_tool_denied` | tool error or 403 | The tool rules deny this tool for this agent. With a tool error, the session goes on |
| `mcp_bad_message` | 400 | The body is not a JSON-RPC message KryptCode can read without doubt (duplicate or case-variant keys, trailing data, invalid JSON) |
| `mcp_body_unscannable` | 415 | The body uses an encoding other than gzip or deflate, is damaged, or unpacks to more than `max_buffered_body_mb` |
| `mcp_body_too_large` | 413 | The body is larger than `max_buffered_body_mb` |

See [MCP tool rules](/docs/mcp) for details.

## Not a refusal

| Reason | Status | Meaning |
|---|---|---|
| `upstream_error` | 502 | The request was allowed, but the server or the network failed. The audit line has `"decision":"allow"`, and `error` says what happened |
| `cut_off_at_shutdown` | none, only in the audit log | KryptCode stopped before the server answered |
| `body_encode_error`, `injector_failed` | 500, 502 | An error inside KryptCode, which stopped the request. Please [open an issue](https://github.com/Saivineeth147/kryptcode/issues) |
