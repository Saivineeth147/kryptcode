---
title: "Config reference"
description: "Every key in kryptcode.yaml: agents, secrets, rules, OAuth connections and MCP servers."
source: "docs/CONFIG.md"
---
Every key in `kryptcode.yaml`. For the commands, see [CLI.md](/docs/cli). For a full starter file, see [examples/kryptcode.yaml](https://github.com/Saivineeth147/kryptcode/blob/v0.5.1/examples/kryptcode.yaml), or run `kryptcode init`.

The config file is `$KRYPTCODE_CONFIG`, or `~/.kryptcode/kryptcode.yaml`, unless a command gets `--config`. `kryptcode check` reads it and lists every problem at once. Unknown keys and values of the wrong type come first, on their own; the other problems show once those are fixed.

## General rules

- **Unknown keys are errors.** A misspelled key is reported, not ignored.
- **Names** (of agents, secrets, OAuth connections and MCP servers) are 1 to 63 characters: lower case letters, digits, `-` and `_`, starting with a letter or digit.
- **Actions** are `allow`, `deny` or `ask` (case does not matter). `ask` waits for an answer in the terminal running `kryptcode run`; see [`run`](/docs/cli#run).
- **Paths** in `home`, `audit_log`, `token_file` and `from_file`: `~` or `~/...` (on Windows also `~\...`) starts at your home folder (`$HOME`). A relative path is relative to the folder of the config file.
- **Files** named by `token_file` and `from_file` must not be readable by other users (`chmod 600`; on Windows, the message has the command that takes their rights away). Line breaks at the end are removed, and the file must not be empty. Files saved by Notepad or PowerShell work too, also as UTF-16.
- **Where files live.** The CA (`ca.pem`, `ca-key.pem`, `ca-bundle.pem`) is always in the config file's folder. `kryptcode init` also puts the agent token files there, in `agents/`. OAuth sign-ins and the default audit log go in `home`.

## Top-level keys

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8787` | Address the gateway listens on, as `host:port`. It must be a loopback address (`127.x.x.x`, `::1` or `localhost`) unless `allow_non_loopback_listen` is true. |
| `allow_non_loopback_listen` | `false` | Allow any `listen` address. Anyone who can reach that address could use your secrets. With an empty or unspecified host (`:8787`, `0.0.0.0:8787`), `env`, `exec` and `doctor` connect over loopback. |
| `default` | `deny` | Action for a request that no rule matches. |
| `require_agent_auth` | `false` | When true, every request must name an agent from `agents` and carry its token, and every agent must have `token_env` or `token_file`. When true, `agents` must not be empty. When false, a request with no agent name counts as agent `unknown`. Either way, a request that names a listed agent must carry that agent's token, if it has one. `kryptcode init` writes a config with this set to `true`. |
| `home` | `~/.kryptcode` | Folder for OAuth sign-ins (`grants/`) and the default audit log. |
| `audit_log` | `HOME/audit.jsonl` | Audit log file, one JSON object per line. HOME is the `home` key. |
| `max_buffered_body_mb` | `16` | Request bodies up to this size (in MB) are read whole before the placeholder swap, and decompressed if gzip or deflate. Larger plain bodies are swapped as they stream; larger compressed bodies, and bodies of any size in an encoding other than gzip or deflate (such as `br` or `zstd`), are passed on without being scanned or swapped, also with `unbound_placeholder: deny`. The audit log notes it. On an MCP server's host, larger bodies are refused. `0` means 16. Must not be negative. |
| `unbound_placeholder` | `pass` | What to do with a placeholder where it may not be swapped (another host, another part of the request, another agent, plain HTTP). `pass` sends it on unchanged and notes it in the audit log. `deny` refuses the request with 403. See [Placeholders that are not swapped](#placeholders-that-are-not-swapped). |
| `secrets_over_plain_http` | `false` | Swap placeholders in plain `http://` requests too. Off, secrets are only sent over HTTPS. Not for OAuth connections: their tokens are only ever sent over HTTPS. |
| `upstream_proxy` | none | An `http://` or `https://` proxy URL for the requests KryptCode forwards for agents. Without it, they go out directly; `HTTPS_PROXY` in KryptCode's environment is not used for them. OAuth sign-in and token requests do not use this key; they follow the usual `HTTPS_PROXY` variables. |
| `agents` | none | Agent identities. See [agents](#agents). |
| `secrets` | none | Real secrets and their placeholders. See [secrets](#secrets). |
| `rules` | none | Host rules, in order. See [rules](#rules). |
| `oauth` | none | OAuth connections. See [oauth](#oauth) and [OAUTH.md](/docs/oauth). |
| `mcp` | none | Tool rules for remote MCP servers. See [mcp](#mcp) and [MCP.md](/docs/mcp). |
| `graphql` | none | Which GraphQL mutations may run on an endpoint. See [graphql](#graphql). |

## agents

Each agent gets its own name and token, so rules and secrets can differ per agent. The agent sends its name and token as proxy credentials; `kryptcode env` and `kryptcode exec` put them in the proxy URL.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | The agent's name. Must be unique. |
| `token_env` | none | Environment variable that holds the token. |
| `token_file` | none | File that holds the token. |

Use `token_env` or `token_file`, not both. With neither, the agent needs no token, which is only allowed when `require_agent_auth` is false.

With no `agents` at all and `require_agent_auth` false, any name in the proxy URL is accepted as the agent's name (up to 64 characters), and a request without one counts as `unknown`.

```yaml
require_agent_auth: true
agents:
  - name: claude-code
    token_file: agents/claude-code.token
  - name: codex
    token_env: KRYPTCODE_CODEX_TOKEN
```

## secrets

Each secret has a real value, which stays in KryptCode, and a placeholder, which is what agents see. On the way out, KryptCode swaps the placeholder for the real value, but only for the listed hosts and agents, and only in the allowed parts of the request. On the way back, the real value (also URL-escaped, JSON-escaped, hex and base64 forms) is turned back into the placeholder in responses and logs.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Unique among secrets and OAuth connections. |
| `placeholder` | `kcp_NAME` | What agents use instead of the value. 5 to 128 letters, digits, `_`, `.` or `-`. Each placeholder must be unique, and none may contain another. |
| `from_env` | none | Read the value from this environment variable of `kryptcode run`. |
| `from_file` | none | Read the value from this file. |
| `from_keychain` | none | Read the value from the macOS keychain: `{service: NAME, account: NAME}`. See [below](#keys-from-the-macos-keychain). |
| `value` | none | The value, written in the config. Works, but gives a warning; prefer any of the others. |
| `hosts` | required | [Host patterns](#host-patterns) the value may be sent to. `*` and names that anyone can register, such as `*.com`, are not allowed. |
| `agents` | every agent | Agents that may use the secret. |
| `export_as` | none | Environment variable names that get the placeholder in `kryptcode env` and `kryptcode exec`. Two secrets or connections cannot export the same name. |
| `in` | `[header]` | Parts of the request where the swap may happen: `header`, `query`, `path`, `body`. |
| `headers` | see below | Header names the swap may happen in (case does not matter). `["*"]` means any header. Only valid when `in` includes `header`. |
| `paths` | every path | [Path globs](#path-globs) the value may be sent to, on any of its `hosts`. Matched exactly as sent, as allow rules are, so another spelling of a listed path gets the placeholder. A host with a path-limited secret refuses encoded slashes in paths. |

Set exactly one of `from_env`, `from_file`, `from_keychain` or `value`. The value must be at least 8 characters, have no line breaks, and not contain any placeholder.

The default `headers` are `Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `Private-Token`, `X-Goog-Api-Key` and `Ocp-Apim-Subscription-Key`. Keeping the swap to auth headers stops an agent from writing the real secret into stored content (an issue, a gist, a file) on a host the secret may reach. A placeholder inside `Authorization: Basic ...` is decoded, swapped and encoded again.

```yaml
secrets:
  - name: github
    from_env: GITHUB_TOKEN
    hosts: [api.github.com, uploads.github.com]
    export_as: [GITHUB_TOKEN, GH_TOKEN]
  - name: maps
    from_file: ~/.secrets/maps-key
    placeholder: kcp-maps-key
    hosts: [maps.googleapis.com]
    in: [query]
    agents: [codex]
```

### Keys from the macOS keychain

With `from_keychain`, the key is in no file and in no environment variable. `kryptcode run` reads it once when it starts, keeps it in memory and never writes it anywhere. If a key changes, restart `kryptcode run`.

```yaml
secrets:
  - name: github
    from_keychain: {service: kryptcode, account: github}
    hosts: [api.github.com]
    export_as: [GITHUB_TOKEN]
```

`service` and `account` are both required and must match the item exactly. Only generic password items in your own keychains are found, not website passwords or items in the Passwords app. KryptCode reads them with `/usr/bin/security`, which is part of macOS. On other systems a `from_keychain` secret stops `run` and `check` with an error.

Two ways to add a key:

- In the Keychain Access app: File > New Password Item. The item name is the `service`. Use this for keys longer than 128 characters.
- In a terminal. It asks for the key, so the key does not end up in your shell history:

  ```sh
  security add-generic-password -s kryptcode -a github -T "" -w
  ```

  At that prompt macOS silently cuts a key after 128 characters, and some API keys are longer. `run` warns when a value is exactly 128 long.

`-T ""` means that no program may read the item without asking you. When macOS asks, choose **Allow**, not **Always Allow**: see the limits below.

**Limits.** An agent runs as you, and can start `security` itself. The keychain does not change that. [`exec --lock`](/docs/cli#the-lock) does: inside it, `security` cannot reach the keychain. Without the lock:

- **Items that do not ask:** an item added without `-T ""`, or one for which you once chose Always Allow, can be read by any program you run, the agent included, without a prompt. That is no safer than a file.
- **Prompts:** if macOS asks for approval when you have not just started KryptCode, refuse. The agent may be asking.
- **Copies:** `exec` finds copies of `from_env` and `from_file` keys under other names in your environment and removes them. It cannot do that for these keys, because it does not read them. With `exec --lock` on macOS, KryptCode looks for them too: the agent is not started while its environment, or another program's, shows one.

1Password is not available yet: a config with `from_1password` or `op_path` is refused. If you use 1Password's own tool, `op`, do not approve it in a window where you start agents: 1Password then lets everything in that window use it for a while. `kryptcode env` and `kryptcode exec` never pass `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN` or `OP_SESSION_*` to an agent.

To really keep an agent away from your keys, run it where it cannot reach them: see [HARDENING.md](/docs/hardening).

### Placeholders that are not swapped

A placeholder is left as it is when its secret is not bound to the host, not allowed for the agent, not allowed in that part of the request, or the request is plain HTTP (unless `secrets_over_plain_http` is true). With `unbound_placeholder: pass` (the default) the request goes on and the audit log notes it; a placeholder is worthless on its own. With `deny`, the request is refused with 403. Two cases are always refused with 403, also with `pass`, at a connection's resource host: an OAuth placeholder in `Authorization` with other text next to it, and one sent over plain HTTP. Agents often carry placeholders in their conversation, which goes to the model API, so `deny` can break agent sessions.

## rules

Rules decide which requests may leave. **Rules are checked in order and the first match wins.** A rule matches when every field it sets matches; a field left out matches everything; a list matches if any entry matches. If no rule matches, `default` applies (`deny` unless set).

| Key | Default | Meaning |
|---|---|---|
| `name` | `rule-N` (N is the rule's position, from 1) | Shown in `check`, the audit log and refusals. |
| `hosts` | every host | [Host patterns](#host-patterns). A rule without hosts gives a warning. |
| `paths` | every path | [Path globs](#path-globs). |
| `methods` | every method | HTTP methods, such as `GET` or `DELETE`. Written in any case here; requests must use upper case (see below). |
| `agents` | every agent | Agent names from `agents`. |
| `action` | required | `allow`, `deny` or `ask`. |

```yaml
default: deny
rules:
  - name: github-no-delete
    hosts: [api.github.com]
    methods: [DELETE]
    action: deny
  - name: github
    hosts: [api.github.com, github.com]
    action: allow
  - name: issues-for-codex
    hosts: [api.example.com]
    paths: ["/v1/issues/**"]
    methods: [GET, POST]
    agents: [codex]
    action: ask
```

For HTTPS, KryptCode refuses the connection to a host straight away when no rule could allow or ask for it. Paths and methods are checked on each request inside.

Many servers treat other spellings of a path as the same resource (GitHub ignores case in owner and repository names, for example). So `deny` and `ask` rules match paths loosely: without regard to case, with or without a trailing slash, and with any `;parameters` in a segment ignored. `deny DELETE /repos/acme/prod` also catches `/repos/acme/Prod/` and `/repos/acme/prod;x`. `allow` rules match the path exactly as written, so loose matching can only make a decision stricter. A request whose method is not all upper case (`delete`) is refused with `bad_method`, since some servers accept it as `DELETE`. A request that names another method in `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` or a `_method` query parameter (Google APIs and many web frameworks run that method instead) must pass the rules as that method too; the stricter result wins. A `_method` field in a form body (read by Rails and Laravel) is not checked; deny those paths for `POST` as well if that matters for an API.

Method rules only see HTTP methods. APIs that do everything through one endpoint, such as GraphQL (GitHub's `POST /graphql` can delete branches, issues and projects), need a path rule for that endpoint, for example `ask` on `/graphql`.

### Host patterns

| Pattern | Matches |
|---|---|
| `example.com` | That host only. |
| `*.example.com` | Any subdomain, such as `api.example.com` or `a.b.example.com`. Not `example.com` itself. |
| `*` | Any host. |
| `192.0.2.10`, `::1` | That IP address. |
| any of the above with `:port` | Only that port, such as `example.com:8443` or `[::1]:8443`. Without a port, any port matches. |

In `secrets[].hosts` and `oauth[].resource_hosts`, `*` is refused, and so is a wildcard over names that anyone can register, such as `*.com` or `*.co.uk` (names for private networks, such as `*.internal`, are fine). A wildcard over a service where anyone can get a server, such as `*.vercel.app` or `*.amazonaws.com`, gives a warning: name your own hosts. KryptCode knows them from the [Public Suffix List](https://publicsuffix.org) of December 2026.

Host names are compared in lower case, without a trailing dot. `*` is only allowed alone or as a leading `*.`. Write non-ASCII names in punycode.

### Path globs

A path glob starts with `/` and is matched one segment at a time:

- `*` matches any text within one segment, `?` one character, and `[abc]` one of the listed characters.
- `**`, as a whole segment, matches any number of segments, including none. `/repos/**` matches `/repos`, `/repos/a` and `/repos/a/b/c`.
- The query string is not part of the path.

Before any rule is checked, KryptCode refuses (with `ambiguous_path`) a path that a server could read differently: dot segments (`/a/../b`, also with path parameters such as `/a/..;/b`, which Java servers read as `..`), segments that are only parameters (`/a/;x/b`), doubled slashes, encoded slashes, backslashes or dots (`%2f`, `%5c`, `%2e`, also double encoded), and NUL bytes. One exception: an encoded slash alone, as npm sends for scoped packages (`/@scope%2fname`), is passed on a host where no rule that applies to the agent has `paths` and no MCP server, `graphql` entry or path-limited secret is set, because there the path cannot change the decision.

## oauth

An OAuth connection lets agents call an OAuth-protected API without holding a refresh token or a long-lived access token. You sign in once with `kryptcode login NAME`; agents send the placeholder as a Bearer token, and KryptCode puts a short-lived access token in its place. See [OAUTH.md](/docs/oauth) for how it works and [MCP.md](/docs/mcp) for MCP servers.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Unique among secrets and OAuth connections. |
| `provider` | `generic` | `github`, `google`, `mcp` or `generic`. Sets the defaults in the table below. |
| `resource` | none | `provider: mcp` only, and required there: the MCP server's URL. |
| `client_id` | required, except for `mcp` | The OAuth client ID of an app you own. For `mcp`, leave it out and `kryptcode login` registers a client. |
| `client_id_env` | none | Read the client ID from this environment variable instead. Not with `client_id`. |
| `client_secret_env` | none | Environment variable with the client secret. Without it, KryptCode is a public client (PKCE only). |
| `auth_url` | from provider | Authorization endpoint. Required for `generic`. |
| `token_url` | from provider | Token endpoint. Required for `generic`. |
| `revoke_url` | from provider | Revocation endpoint, used by `kryptcode logout`. |
| `client_auth` | from provider | How the client secret is sent: `post` (in the form body) or `basic` (HTTP Basic). |
| `scope_on_refresh` | from provider | Whether the provider accepts a narrower scope on refresh. Per-agent `scopes` only take effect when true. |
| `scopes` | none | Scopes to ask for at sign-in. For `mcp`, none means the scopes the server publishes. |
| `resource_hosts` | from provider | [Host patterns](#host-patterns) the access token may be sent to. `*` is not allowed. Required for `generic`. |
| `token_ttl` | `15m` | Longest life of an access token KryptCode hands out, between `1m` and `24h`. Never longer than the provider's own expiry. It does not apply where an MCP server gives no refresh token: see [OAUTH.md](/docs/oauth#how-it-works). |
| `dpop` | `auto` | `off`, `auto` (use DPoP if the server returns DPoP tokens) or `required` (refuse Bearer tokens). |
| `placeholder` | `kcp_oauth_NAME` | What agents send instead of a token. Same format and uniqueness rules as a secret's placeholder. |
| `export_as` | none | Environment variable names that get the placeholder in `kryptcode env` and `kryptcode exec`. Two secrets or connections cannot export the same name. |
| `auth_params` | from provider | Extra parameters for the sign-in link, as a map. Yours are added to the provider's and win on the same key. |
| `redirect_port` | `0` (any free port) | Port on `127.0.0.1` for the sign-in redirect, `http://127.0.0.1:PORT/callback`. Set it if your app only accepts a fixed redirect URL. |
| `agents` | every agent | A list of `{name, scopes}`. When set, only these agents may use the connection. An agent's `scopes` must be a subset of the connection's `scopes`. |

`auth_url`, `token_url` and `revoke_url` must be `https`, or `http` on `localhost`, `127.0.0.1` or `::1`. `resource` has to be `https` to be of use: `http` on this machine is accepted, but tokens are only sent over HTTPS, and `kryptcode exec` and `kryptcode env` tell agents to go to `localhost` directly. `check` and `run` warn about it.

The placeholder is swapped only as `Authorization: Bearer PLACEHOLDER`, and only on the resource hosts. Inside `Authorization: Basic ...` it is passed on unchanged, and the audit log notes it under `unbound_placeholders`.

Provider defaults:

| | `github` | `google` | `mcp` | `generic` |
|---|---|---|---|---|
| `auth_url` | `https://github.com/login/oauth/authorize` | `https://accounts.google.com/o/oauth2/v2/auth` | found at login | required |
| `token_url` | `https://github.com/login/oauth/access_token` | `https://oauth2.googleapis.com/token` | found at login | required |
| `revoke_url` | none | `https://oauth2.googleapis.com/revoke` | found at login | none |
| `client_auth` | `post` | `post` | `post` | `basic` |
| `scope_on_refresh` | `false` | `true` | `false` | `true` |
| `resource_hosts` | `api.github.com`, `uploads.github.com` | `*.googleapis.com` | host (and port) of `resource` | required |
| `auth_params` | none | `access_type: offline`, `prompt: consent` | none | none |

If an agent has `scopes` but `scope_on_refresh` is false, `check` warns that the agent gets the full token; narrow it with rules instead.

```yaml
oauth:
  - name: github-app
    provider: github
    client_id: Iv23li...
    client_secret_env: GH_APP_SECRET
    export_as: [GITHUB_TOKEN, GH_TOKEN]
  - name: drive
    provider: google
    client_id_env: GOOGLE_CLIENT_ID
    client_secret_env: GOOGLE_CLIENT_SECRET
    scopes: [https://www.googleapis.com/auth/drive.readonly]
    token_ttl: 10m
    agents:
      - name: codex
  - name: notion
    provider: mcp
    resource: https://mcp.notion.com/mcp
```

## mcp

Tool rules for remote MCP servers (JSON-RPC over HTTP). Every request with a body to the server's host and port is read as JSON-RPC, and each `tools/call` is checked against the tool rules. The host must also be allowed under `rules`; `check` warns when no rule lets any agent reach it. See [MCP.md](/docs/mcp).

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Unique among MCP servers. |
| `url` | required | The server's URL: `https`, or `http` on `localhost`, `127.0.0.1` or `::1`. Agents started with `kryptcode exec` or `kryptcode env` go to a server on `localhost` directly, so the tool rules do not hold there; `check` and `run` warn about it. Every path on its host and port is checked, not only this path. One MCP server per host and port. |
| `default` | `deny` | Action for a tool that no tool rule matches. |
| `hide_denied` | `true` | Remove tools the agent may not call from `tools/list` replies. Tools set to `ask` stay listed. |
| `tools` | none | Tool rules, in order. First match wins. |

Each entry in `tools`:

| Key | Default | Meaning |
|---|---|---|
| `name` | `SERVER-tool-N` (N is the rule's position, from 1) | Shown in `check`, the audit log and refusals. |
| `match` | required | Tool names or globs: `*` matches any run of characters, `?` one character. Case sensitive. |
| `agents` | every agent | Agents the rule applies to. |
| `action` | required | `allow`, `deny` or `ask`. |

```yaml
rules:
  - name: notion-mcp
    hosts: [mcp.notion.com]
    action: allow

mcp:
  - name: notion
    url: https://mcp.notion.com/mcp
    default: deny
    tools:
      - name: reads
        match: ["notion-search", "notion-fetch"]
        action: allow
      - name: writes
        match: ["notion-create-*", "notion-update-*"]
        action: ask
```

## graphql

Mutation rules for GraphQL endpoints. Every request to a listed host and path is read as a GraphQL request before any placeholder is swapped. Queries pass. Subscriptions are refused. A mutation passes only if every root field it calls is allowed. The endpoint must also be allowed under `rules`.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Lower-case letters, digits, `-` or `_`. Shown in the audit log and refusals. |
| `hosts` | required | [Host patterns](#host-patterns). |
| `paths` | required | [Path globs](#path-globs) of the endpoint, such as `/graphql`. Matched in every spelling (letter case, a trailing slash, `;parameters`), so other spellings are read too. |
| `mutations` | none | Root mutation fields that may run, such as `addComment`. `*` allows every mutation not in `deny_mutations`. None means no mutation runs. |
| `deny_mutations` | none | Root mutation fields that never run. Only useful with `mutations: ["*"]`. |

KryptCode checks every operation in the document, not only the one `operationName` names, follows fragments and resolves aliases. It refuses, with 400 and `graphql_unreadable`, anything it cannot read for certain: a body that is not JSON or `application/graphql`, form and multipart bodies, repeated or unknown keys (including `extensions`, which carries persisted queries), GraphQL parameters in the URL of a `POST`, `GET` without exactly one `query` parameter, any `;` in the URL parameters, comments with characters other than printable ASCII, and documents that do not parse. A batch (a JSON array) passes only if every entry does. Bodies over `max_buffered_body_mb` are refused.

```yaml
rules:
  - name: github-graphql
    hosts: [api.github.com]
    paths: [/graphql]
    methods: [POST]
    action: allow

graphql:
  - name: github
    hosts: [api.github.com]
    paths: [/graphql]
    mutations: [addComment, addPullRequestReview]
```
