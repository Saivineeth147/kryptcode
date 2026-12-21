---
title: "Refusal codes"
description: "What each reason in a KryptCode refusal and audit line means, and what to do about it."
---
When KryptCode refuses a request inside a tunnel, the agent gets a JSON body it can read, and the same `reason` goes to the [audit log](/docs/audit-log):

```json
{"error":"blocked by kryptcode","id":"17e31845a5ff1aac","reason":"policy","rule":"github-no-delete"}
```

A refused tunnel has no body: the agent's tool reports something like `CONNECT tunnel failed, response 403`. Look up the line in the audit log.

## Rules and hosts

| Reason | Status | Meaning |
|---|---|---|
| `host_not_allowed` | 403 (tunnel) | No rule could allow any request to this host. Add an `allow` rule if the agent should reach it |
| `policy` | 403 | A `deny` rule matched, or the default is deny. `rule` names which |
| `needs_approval` | 403 | An `ask` rule matched, but `kryptcode run` has no terminal to ask in |
| `not_approved` | 403 | An `ask` rule matched and you answered no, or did not answer in time |
| `arguments_too_long_to_show` | 200 (MCP tool error) or 403 | An MCP tool call under an `ask` rule has more than 16 KB of arguments, too much to show for approval |
| `shutting_down` | 503 or 403 | KryptCode was stopping when the request arrived, or while it waited for an answer |
| `agent_auth_failed` | 407 | No agent token, or a wrong one, with `require_agent_auth: true` |
| `graphql_mutation_not_allowed` | 403 | A GraphQL request calls a mutation its `graphql` entry does not list; the audit log names the field |
| `graphql_subscription` | 403 | A GraphQL subscription, which `graphql` entries always refuse |

## Requests KryptCode will not guess about

| Reason | Status | Meaning |
|---|---|---|
| `ambiguous_path` | 400 | The path has `..`, `//`, a dot or empty segment with `;` parameters (`..;`), or encoded slashes or dots, which servers read in different ways |
| `bad_method` | 400 | The method is not in upper case (`delete`), which some servers accept as `DELETE` |
| `graphql_unreadable` | 400 or 415 | A request to a `graphql` endpoint that KryptCode cannot read for certain, such as a persisted query, a repeated key or an unknown body format |
| `graphql_body_too_large` | 413 | A request to a `graphql` endpoint larger than `max_buffered_body_mb` |
| `host_header_mismatch` | 421 | The `Host` header or TLS name differs from the host of the tunnel |
| `bad_host`, `unsupported_scheme` | 400 | The target host or scheme could not be read |
| `loop_to_kryptcode` | 403 | The request points back at KryptCode itself |
| `response_encoding_unscannable` | 502 | A response to a request that carried a secret used a compression KryptCode cannot read, so it fails closed |

## Placeholders

These only happen with `unbound_placeholder: deny`. By default such requests go on with the placeholder unchanged.

| Reason | Status | Meaning |
|---|---|---|
| `placeholder_for_other_host` | 403 | A placeholder was sent to a host its secret is not bound to |
| `placeholder_not_allowed_here` | 403 | A placeholder was in a part of the request (query, path, body, another header) its secret is not allowed in |
| `secret_over_plain_http` | 403 | A placeholder was sent over plain HTTP |

## OAuth

| Reason | Meaning |
|---|---|
| `oauth_login_needed` | No saved sign-in, or the provider revoked it. Run `kryptcode login NAME` |
| `oauth_agent_not_allowed` | This agent is not in the connection's `agents` list |
| `oauth_refresh_failed` | The provider refused the refresh |
| `oauth_dpop_required` | `dpop: required`, but the provider returned a Bearer token |
| `oauth_grant_unreadable`, `oauth_grant_save_failed` | The grant file in `~/.kryptcode/grants` could not be read or written |

## MCP

| Reason | Status | Meaning |
|---|---|---|
| `mcp_tool_denied` | tool error, or 403 | The tool rules deny this tool for this agent. A single call gets a normal tool result marked as an error, so the session goes on |
| `mcp_bad_message` | 400 | The body is not a JSON-RPC message KryptCode can read without doubt (duplicate or case-variant keys, trailing data, invalid JSON) |
| `mcp_body_unscannable` | 415 | The body uses an encoding other than gzip or deflate |
| `mcp_body_too_large` | 413 | The body is larger than `max_buffered_body_mb` |

See [MCP tool rules](/docs/mcp) for details.
