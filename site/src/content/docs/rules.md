---
title: "Rules: allow, ask or deny"
description: "Decide which hosts, paths and methods each agent may reach. First match wins, everything else is refused."
---
Every request an agent makes is checked against `rules`, top to bottom. The first rule that matches decides. If none matches, `default` decides, and the default is `deny`.

```yaml
default: deny

rules:
  - name: github-no-delete
    hosts: [api.github.com]
    methods: [DELETE]
    action: deny
  - name: github-issues-ask
    hosts: [api.github.com]
    paths: ["/repos/*/*/issues/**"]
    methods: [POST, PATCH]
    action: ask
  - name: github
    hosts: [api.github.com, github.com]
    action: allow
  - name: models
    hosts: [api.anthropic.com, api.openai.com]
    action: allow
```

Put narrow rules (a method, a path) above broad ones, because the first match wins.

## What a rule matches

A rule matches a request when every field it sets matches. A field left out matches everything.

| Field | Matches | Patterns |
|---|---|---|
| `hosts` | The host the agent connects to | `example.com`, `*.example.com` (subdomains only), `*`, IP addresses, any of these with `:port` |
| `paths` | The request path, after KryptCode checks it is unambiguous | Must start with `/`. `*` matches within one segment, `**` (a whole segment) matches any number of segments |
| `methods` | The HTTP method | `GET`, `POST`, and so on |
| `agents` | The agent that sent the request | Agent names from `agents:` |
| `action` | | `allow`, `ask` or `deny` (required) |

A rule without `hosts` matches every host. `kryptcode check` warns about it.

Paths with `..`, `//`, `..;` or `;` segments, or encoded (also double-encoded) slashes and dots are refused before any rule runs, with `400` and reason `ambiguous_path`. That stops a path from matching one rule here and meaning something else at the server. An encoded slash alone (npm asks for `/@scope%2fname`) is let through on hosts where no rule looks at the path. A method that is not all upper case (`delete`) is refused with `400` and reason `bad_method`.

Many servers treat other spellings of a path as the same resource (GitHub ignores case in owner and repository names). So `deny` and `ask` rules match paths without regard to case, with or without a trailing slash, and with `;parameters` in a segment ignored: `deny DELETE /repos/acme/prod` also catches `/repos/acme/Prod/`. `allow` rules match exactly as written, so this can only make a decision stricter. A method named in `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` or `?_method=` must pass the rules too.

Method rules only see HTTP methods. GraphQL APIs do everything with `POST` to one path (GitHub's `/graphql` can delete branches, issues and projects), so cover that path with its own rule, for example `ask` on `/graphql`.

## Hosts no rule allows

When an agent opens a tunnel to a host, KryptCode first asks whether any rule could allow or ask for a request to it. If none could, the tunnel is refused with `403` before any TLS is set up, and the agent's tool sees `CONNECT tunnel failed, response 403`. Hosts with only some paths or methods allowed get a tunnel, and each request is then checked on its own.

## Ask

An `ask` rule holds the request and asks in the terminal running `kryptcode run`:

```
kryptcode: claude-code wants POST https://api.github.com/repos/acme/app/issues
  y = allow once, a = always allow claude-code sending POST to api.github.com until KryptCode stops, n = refuse (no answer in 1m0s means no):
```

- `y` allows this request once.
- `a` allows that agent to send that method to that host from then on, whatever the path and also where another `ask` rule matches, until KryptCode stops.
- `n`, Enter, or no answer before the timeout refuses it (`403`, reason `not_approved`).

Change the timeout with `kryptcode run --approval-timeout 2m`. If `kryptcode run` has no terminal (for example under a service manager), every request an `ask` rule matches is refused with reason `needs_approval`, and KryptCode says so when it starts.

## Rules per agent

```yaml
rules:
  - name: codex-read-only-github
    agents: [codex]
    hosts: [api.github.com]
    methods: [GET, HEAD]
    action: allow
  - name: github
    agents: [claude-code]
    hosts: [api.github.com]
    action: allow
```

Agents prove who they are with the token in their proxy URL. Set `require_agent_auth: true` (the starter config does) so a request without a valid token is refused with `407`.

## Redirects

KryptCode never follows redirects itself. A `302` to another site goes back to the agent, and the next request is checked like any other.

## MCP tools

Rules decide whether an agent can reach an MCP server at all. To allow, ask or deny individual tools on it, see [MCP tool rules](/docs/mcp).
