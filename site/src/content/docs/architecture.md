---
title: "Architecture"
description: "How a request flows through KryptCode, from the agent to the upstream host."
source: "docs/ARCHITECTURE.md"
---
KryptCode is one Go binary with no services to run beside it.

```
cmd/kryptcode       the command line: every command, and what exec sets up for an agent
internal/config     reads and checks kryptcode.yaml
internal/policy     host and path matching, first-match rules, path cleaning
internal/mcp        reads JSON-RPC messages strictly, tool rules, tool lists
internal/graphql    reads GraphQL documents, mutation rules
internal/oauth      OAuth broker: sign-in, refresh, DPoP, discovery for MCP servers
internal/approve    asks in the terminal for ask rules
internal/secrets    secret store and a streaming multi-string replacer
internal/keystore   reads keys from the macOS keychain, through its own tool (1Password is written but refused by the config)
internal/ca         local CA (key 0600) and 24-hour leaf certificates
internal/audit      JSON-lines audit log, redacted line by line
internal/lock       exec --lock: namespaces and a system call filter on Linux, the sandbox on macOS
internal/scan       the rules of kryptcode scan
internal/fsutil     private files
internal/proxy      the gateway
```

## One request

1. **Identify the agent.** `Proxy-Authorization: Basic name:token` on the `CONNECT` (or on a plain-HTTP proxy request). Tokens are compared in constant time. The header never goes upstream.
2. **Tunnel check.** If no rule could allow this host for this agent, the `CONNECT` gets `403` and no TLS is set up. Connections back to KryptCode's own port are refused.
3. **TLS.** KryptCode answers the TLS handshake with a certificate for the tunnel's host. A TLS name (SNI) for any other host is refused.
4. **Request checks.** The `Host` header must name the tunnel's host. The path must be unambiguous (no `..`, `//`, `%2e`, `%5c`; `%2f` alone passes only where nothing for this host looks at the path). Then the rules decide: allow, deny or ask.
5. **MCP tool check.** On a configured MCP server, the body is read as JSON-RPC, strictly, and each `tools/call` is allowed, asked or denied by the tool rules ([MCP.md](/docs/mcp)). This runs on the body as the agent sent it.
6. **GraphQL check.** On an endpoint under `graphql:`, the body is read as a GraphQL request, and each mutation must be allowed ([CONFIG.md](/docs/configuration#graphql)). This too runs before the swap.
7. **Placeholder swap.** For each header, the query, the path and the body, KryptCode builds the set of secrets that are bound to this host, allowed for this agent and allowed in that part of the request. Placeholders in that set are swapped. A placeholder anywhere else is passed on unchanged and noted in the audit log (agents carry placeholders in their conversation, which goes to the model API in request bodies); `unbound_placeholder: deny` refuses such requests instead. Query and path values are URL-escaped; Basic auth is decoded, swapped and re-encoded. Bodies up to `max_buffered_body_mb` are read whole (gzip and deflate are decoded and re-encoded); larger bodies are swapped as they stream and cut off the moment a forbidden placeholder appears.
8. **Forward.** KryptCode asks for gzip and decodes it itself so it can read every response. It never follows redirects.
9. **Response.** Denied MCP tools are removed from `tools/list` replies. Every real secret, raw, URL- or JSON-escaped, hex or base64, is turned back into its placeholder in headers, body, trailers and WebSocket messages from the server. The body is streamed, holding back only the few bytes that could start a secret, so server-sent events stay live. A response in an encoding KryptCode cannot read fails closed when the request carried a secret.
10. **Audit.** One JSON line per request, written when the request ends, and one per refused tunnel: agent, host, port, method, path as the agent sent it, rule, decision, reason, secrets used, refused placeholders, status, bytes, time.

`kryptcode why` gives a made-up request to the same handler (`Explain` in `internal/proxy/explain.go`), with a transport that sends nothing and an approver that only notes that it was asked. So its answer comes from the code above, not from a copy of the rules.

## Extension points

`internal/proxy/pipeline.go` defines two hooks:

| Hook | Called | Use |
|---|---|---|
| `Injector` | after the placeholder swap | OAuth broker: attach a short-lived, per-agent access token (DPoP-bound where supported) |
| `Approver` | when a host rule or an MCP tool rule says `ask` | `kryptcode run` asks in its terminal (`internal/approve`); without a terminal, `ask` means deny |

## Choices

- **Default deny** for hosts, and **auth headers only** for secrets. An agent cannot write a real secret into a gist, an issue or a file on a host the secret is allowed to reach, because the body is not an allowed place unless you say so.
- **Fail closed** on things KryptCode cannot read when a secret is involved. Fail open (and note it in the audit log) only where no secret can leak, such as an unknown request-body encoding: an unswapped placeholder is worthless to anyone.
- **No dependencies** beyond the Go standard library and `gopkg.in/yaml.v3`.
