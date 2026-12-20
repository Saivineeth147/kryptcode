---
title: "Configuration reference"
description: "Every field in kryptcode.yaml, with its default."
---
KryptCode reads one YAML file: `~/.kryptcode/kryptcode.yaml`, or the path in `$KRYPTCODE_CONFIG`, or `--config PATH`. Relative paths in it are relative to the file's folder, and `~` means your home folder. Run `kryptcode check` after every change: it lists every problem at once and refuses to start with any of them.

A fuller starter config is in [examples/kryptcode.yaml](https://github.com/Saivineeth147/kryptcode/blob/main/examples/kryptcode.yaml).

## Top level

| Field | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8787` | Address the gateway listens on |
| `allow_non_loopback_listen` | `false` | Must be `true` to listen on anything other than a loopback address, because anyone who can reach it could use your secrets |
| `home` | `~/.kryptcode` | Folder for the CA, tokens, grants and audit log |
| `audit_log` | `HOME/audit.jsonl` | Where the [audit log](/docs/audit-log) goes |
| `default` | `deny` | What happens when no rule matches: `allow`, `ask` or `deny` |
| `require_agent_auth` | `false` (the starter config sets `true`) | Refuse requests without a valid agent token, with `407` |
| `unbound_placeholder` | `pass` | `deny` refuses requests that carry a placeholder where it may not be swapped. See [secrets](/docs/secrets#a-placeholder-in-the-wrong-place) |
| `secrets_over_plain_http` | `false` | Allow swapping secrets into plain HTTP requests |
| `max_buffered_body_mb` | `16` | Largest body KryptCode reads into memory to swap or scan |
| `upstream_proxy` | none | An `http://` or `https://` proxy to send upstream traffic through |
| `agents` | none | See below |
| `secrets` | none | See below |
| `rules` | none | See below |
| `oauth` | none | See [OAuth broker](/docs/oauth) |
| `mcp` | none | See [MCP tool rules](/docs/mcp) |

## agents

```yaml
agents:
  - name: claude-code
    token_file: agents/claude-code.token
```

| Field | Meaning |
|---|---|
| `name` | Lower case letters, digits, `-` and `_`, up to 63 characters |
| `token_file` | File holding the agent's token, readable only by your user |
| `token_env` | Or: environment variable holding the token |

Use one of `token_file` or `token_env`. With `require_agent_auth: true`, every agent needs one.

## secrets

```yaml
secrets:
  - name: github
    from_env: GITHUB_TOKEN
    hosts: [api.github.com]
    export_as: [GITHUB_TOKEN]
```

| Field | Default | Meaning |
|---|---|---|
| `name` | | Lower case letters, digits, `-` and `_` |
| `from_env`, `from_file`, `value` | | Exactly one: where the real value comes from |
| `hosts` | | Required. Where the real value may go. `*` is refused |
| `agents` | all | Agents that may use it |
| `export_as` | none | Environment variable names the agent gets the placeholder under |
| `placeholder` | `kcp_NAME` | 5 to 128 letters, digits, `_`, `.` or `-` |
| `in` | `[header]` | Any of `header`, `query`, `path`, `body` |
| `headers` | common auth headers | Which headers; `["*"]` for any |

Details: [Secrets and placeholders](/docs/secrets).

## rules

```yaml
rules:
  - name: github-no-delete
    hosts: [api.github.com]
    methods: [DELETE]
    action: deny
```

| Field | Meaning |
|---|---|
| `name` | Shown in the audit log and in refusals. Defaults to `rule-N` |
| `hosts` | Host patterns. Left out, the rule matches every host |
| `paths` | Path globs starting with `/`; `*` within a segment, `**` any number of segments |
| `methods` | HTTP methods |
| `agents` | Agent names |
| `action` | Required: `allow`, `ask` or `deny` |

The first matching rule wins. Details: [Rules](/docs/rules).

## oauth

| Field | Default | Meaning |
|---|---|---|
| `name` | | Connection name, used by `kryptcode login NAME` |
| `provider` | `generic` | `github`, `google`, `mcp` or `generic` |
| `resource` | | For `provider: mcp`: the MCP server's https URL |
| `client_id`, `client_id_env` | | Your OAuth app's client id (one of them). Not needed for `mcp` servers that allow client registration |
| `client_secret_env` | none | Without it, KryptCode is a public PKCE client |
| `auth_url`, `token_url`, `revoke_url` | preset | Required for `generic`. https only (http only for localhost) |
| `client_auth` | `post` (`basic` for generic) | How the client authenticates at the token endpoint: `post` or `basic` |
| `scopes` | | Scopes to ask for at sign-in |
| `resource_hosts` | preset | Hosts the access tokens may be sent to. Preset for `github` (`api.github.com`, `uploads.github.com`) and `google` (`*.googleapis.com`), the server's host for `mcp`, required for `generic`. `*` is refused |
| `token_ttl` | `15m` | Longest an access token is used, between `1m` and `24h` |
| `dpop` | `auto` | `off`, `auto` or `required` |
| `placeholder` | `kcp_oauth_NAME` | The placeholder agents send |
| `export_as` | none | Environment variable names for the placeholder |
| `auth_params` | none | Extra parameters for the sign-in URL |
| `redirect_port` | any free port | Fixed loopback port for the sign-in redirect |
| `scope_on_refresh` | per provider | Whether to ask for narrower scopes on refresh (off for `github`, on for `google` and `generic`) |
| `agents` | all | `- name: codex` with optional `scopes:`, a subset of `scopes` |

Details: [OAuth broker](/docs/oauth).

## mcp

| Field | Default | Meaning |
|---|---|---|
| `name` | | Server name, shown in the audit log and approvals |
| `url` | | The server's https URL. One MCP server per host and port |
| `default` | `deny` | For tools no rule matches |
| `hide_denied` | `true` | Drop denied tools from `tools/list` replies |
| `tools` | | Rules with `name`, `match` (tool names or globs), `agents` and `action` |

Details: [MCP tool rules](/docs/mcp).
