---
title: "MCP tool policy"
description: "Allow, ask or deny each tool on remote MCP servers, per agent, and sign in to MCP servers that use OAuth."
source: "docs/MCP.md"
---
Remote MCP servers expose tools over HTTP (JSON-RPC, the Streamable HTTP transport). KryptCode reads those messages and lets you allow, ask or deny each tool, per agent, so an agent cannot call a tool you did not mean to give it, even when a prompt injection tells it to.

## Config

```yaml
rules:
  - name: notion-mcp
    hosts: [mcp.notion.com]
    action: allow            # the host must be reachable first

mcp:
  - name: notion
    url: https://mcp.notion.com/mcp
    default: deny            # tools no rule matches; deny if left out
    hide_denied: true        # drop denied tools from tools/list (default true)
    tools:
      - name: reads
        match: ["notion-search", "notion-fetch"]
        action: allow
      - name: writes
        match: ["notion-create-*", "notion-update-*"]
        action: ask
      - name: deletes-for-codex
        match: ["notion-delete-*"]
        agents: [codex]
        action: allow
```

- `match` takes tool names or globs: `*` matches any run of characters, `?` one character. Names are case sensitive, as MCP tool names are. The first matching rule wins.
- `agents` limits a rule to some agents. Left out, it applies to all.
- `ask` holds the call until you answer in the terminal running `kryptcode run`, which shows the agent, the tool and all of its arguments. A call with more than 16 KB of arguments is refused (`arguments_too_long_to_show`) rather than approved on a part of it. `a` allows that tool for that agent until KryptCode stops. No answer within `-approval-timeout` (default one minute), or no terminal, means deny.
- `kryptcode check` prints the tool rules.

## What KryptCode does

- **Tool calls.** Every `tools/call` is checked against the rules before anything is sent upstream. A denied call never reaches the server. The agent gets a normal tool result marked as an error, with a short explanation the model can read, so the session goes on instead of failing. A denied call without an id (a notification) or inside a batch is refused with HTTP 403.
- **Tool lists.** With `hide_denied`, tools the agent may not call are removed from `tools/list` replies, in plain JSON and in event streams, so the model does not plan around them. Tools set to `ask` stay listed. A few lists are passed on as they are: a JSON reply over `max_buffered_body_mb`, an event over 2 MB, and a reply that the server sends again on a `GET` stream. Hiding is a convenience; the call check is what blocks.
- **Audit.** Each request records the MCP server and the tools called (`mcp_server`, `mcp_tools`), and how many tools were hidden.
- **Secrets.** The tool check runs on the body exactly as the agent sent it, before placeholders are swapped. All the usual placeholder rules still apply afterwards.

## Signing in to an MCP server

Remote MCP servers that use OAuth publish where to sign in. Add the server as an OAuth connection with `provider: mcp`:

```yaml
oauth:
  - name: notion
    provider: mcp
    resource: https://mcp.notion.com/mcp
```

```sh
kryptcode login notion
claude mcp add --transport http notion https://mcp.notion.com/mcp --header "Authorization: Bearer kcp_oauth_notion"
```

`kryptcode login` reads the server's protected resource metadata (RFC 9728; from the server's 401 reply, or the well-known path), then the authorization server's metadata (RFC 8414 or OpenID), registers KryptCode as a client (RFC 7591) unless you set `client_id`, and signs you in with PKCE. Every token request names the server as its resource (RFC 8707), so tokens are only good for that server. The refresh token and the registered client stay in KryptCode; the agent only ever sends the placeholder, and KryptCode puts a short-lived access token in its place on the way to that host.

Discovery refuses metadata that names a different resource or issuer than the one it was fetched for, endpoints that are not https, and an authorization server that does not list S256 among its PKCE methods, or lists none.

## Strict reading

A policy check is only as good as its agreement with the server about what a message says. So on an MCP server's host and port, every request with a body must be a JSON-RPC message that KryptCode reads without doubt. Otherwise it is refused with `mcp_bad_message`:

- invalid JSON, invalid UTF-8, or anything after the message
- a duplicate key in the message itself (`"method"` twice; servers differ on which one wins)
- in a `tools/call`, two keys anywhere in `params` (the arguments included, at any depth) that are equal or differ only in case, so the arguments you approve are the ones the server runs
- a key that differs from `method`, `params`, `name`, `arguments`, `id`, `jsonrpc`, `result` or `error` only in case (some servers, including those using Go's `encoding/json`, match keys without regard to case, and treat `ſ` as `s` and `K` as `k`)
- a `tools/call` without a string tool name

Compressed bodies (gzip, deflate) are decoded before the check; other encodings are refused (`mcp_body_unscannable`), as are bodies over `max_buffered_body_mb` (`mcp_body_too_large`).

Every path on the server's host and port is checked, not only the path in `url`. One MCP server per host and port.

## Not covered yet

- MCP servers on `localhost`. `kryptcode exec` and `kryptcode env` tell agents to go to `localhost` directly (`NO_PROXY`), so the tool rules do not hold there, although the config takes such a `url`. `kryptcode check` and `kryptcode run` warn about it.
- Local MCP servers that run as a subprocess over stdin and stdout. KryptCode only sees network traffic.
- Methods other than `tools/call` (resources, prompts) are not governed by tool rules, and a duplicate key inside their `params` is not refused; use host and path rules.
- Requests the server sends to the client (sampling, elicitation) pass through.
