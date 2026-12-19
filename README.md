# Tollgate

One local gateway for everything your AI agents do on the network.

Coding agents like Claude Code, Codex, OpenCode and OpenClaw run with your API keys in their environment and can reach any site. One prompt injection in a README, an issue or a web page, and a key can leave with the next request.

Tollgate sits between your agents and the internet. Agents only ever hold placeholders such as `tgp_github`. Tollgate swaps in the real secret on the way out, but only for the hosts you list and only in the places you allow (an `Authorization` header by default). Every request is checked against your rules and written to an audit log.

- **One binary, one env var.** Agents set `HTTPS_PROXY` and trust a local CA. No code changes, no SDK.
- **Secrets stay out of the agent.** Not in its environment, not in its context, not in responses: if a server echoes a key back, Tollgate turns it back into the placeholder before the agent sees it.
- **Allow or deny per host, path, method and agent.** Default deny.
- **OAuth without handing over refresh tokens.** `tollgate login github` keeps the refresh token in Tollgate. Agents get short-lived access tokens per agent, with narrower scopes where the provider allows, and DPoP-bound where it supports it.
- **Allow, ask or deny per MCP tool.** Calls to tools you did not allow never reach the MCP server, and are hidden from the agent's tool list. See [docs/MCP.md](docs/MCP.md).
- **One audit log.** Which agent called what, which secrets were used, what was refused and why. JSON lines.

```
 agent ──HTTPS_PROXY──▶ tollgate ──▶ api.github.com
   holds tgp_github       │  checks rules        gets the real token,
                          │  swaps placeholder   only here, only in
                          │  removes echoes      Authorization
                          └─ audit.jsonl
```

## Quick start

```sh
go install github.com/Saivineeth147/tollgate/cmd/tollgate@latest

tollgate init                      # local CA, agent tokens, starter config in ~/.tollgate
GITHUB_TOKEN=ghp_... tollgate run  # the real secret lives only in Tollgate's environment

# in another terminal
tollgate exec --agent claude-code -- claude
```

`tollgate exec` starts the agent with the proxy, the CA and the placeholders set, and removes the real secrets from the agent's environment. To set things up by hand instead, `tollgate env --agent NAME` prints the exports.

For OAuth services, add a connection to the config (see [docs/OAUTH.md](docs/OAUTH.md)) and sign in once:

```sh
tollgate login github   # opens your browser; the refresh token stays in ~/.tollgate
```

Check what your config allows at any time:

```sh
tollgate check
```

## Config

```yaml
listen: 127.0.0.1:8787
default: deny
require_agent_auth: true

agents:
  - name: claude-code
    token_file: agents/claude-code.token

secrets:
  - name: github
    from_env: GITHUB_TOKEN          # read from Tollgate's own environment
    hosts: [api.github.com]         # the only place the real value may go
    export_as: [GITHUB_TOKEN]       # the agent gets tgp_github under this name
    # in: [header]                  # default; add query, path or body if an API needs it
    # headers: [Authorization]      # default is the common auth headers

rules:                               # first match wins
  - name: github-no-delete
    hosts: [api.github.com]
    methods: [DELETE]
    action: deny
  - name: github
    hosts: [api.github.com]
    action: allow
  - name: models
    hosts: [api.anthropic.com, api.openai.com]
    action: allow
```

Host patterns: `example.com`, `*.example.com` (subdomains only), `*`, IP addresses, any of them with `:port`. Path patterns: `*` matches one segment, `**` any number. See [examples/tollgate.yaml](examples/tollgate.yaml) for a fuller starter config.

## What Tollgate refuses

| Request | Result |
|---|---|
| Host with no allow rule | Tunnel refused before any TLS |
| Path or method a rule denies | `403`, reason `policy` |
| Placeholder sent to a host its secret is not bound to | `403`, reason `placeholder_for_other_host` |
| Placeholder in a body, query, path or header the secret is not allowed in | `403`, reason `placeholder_not_allowed_here` |
| Placeholder over plain HTTP | `403`, reason `secret_over_plain_http` |
| Paths with `..`, `//`, or encoded (or double-encoded) slashes and dots | `400`, reason `ambiguous_path` |
| `Host` header or TLS name that differs from the tunnel's host | refused |
| A response Tollgate cannot read (unknown compression) on a request that carried a secret | `502`, fails closed |

Tollgate never follows redirects itself, so a `302` to another site goes back to the agent and the next request is checked like any other.

## Agent setup

- [Claude Code](docs/agents/claude-code.md)
- [Codex](docs/agents/codex.md)
- [OpenCode](docs/agents/opencode.md)
- [OpenClaw](docs/agents/openclaw.md)

## Know the limits

Tollgate keeps secrets out of what the agent reads and sends through its normal tools. It is not a sandbox. An agent with an unrestricted shell running as your user can ignore `HTTPS_PROXY`, and can read Tollgate's files and process environment. For hard isolation, run Tollgate as a different OS user or in a container, and run the agent in a sandbox whose only way out is Tollgate. Details in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Roadmap

- **MCP sign-in:** remote MCP servers that use OAuth discovery and dynamic client registration.
- **Approvals:** `action: ask` holds a request until you approve it in the terminal.
- **Leak test suite:** a public set of exfiltration tests (prompt injection, echoed secrets, redirects, refresh-token leaks) that any credential gateway can run.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how requests flow.

## Build and test

Go 1.22 or newer.

```sh
make build
make tools && make check   # format, vet, strict lint, staticcheck, dead code, vulnerabilities, race tests, fuzzing
```

The tests run a real client through the proxy to local fake servers, including a strict fake OAuth server, and check after every test that no form of any secret or token reached the audit log or the error log. See [docs/TESTING.md](docs/TESTING.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) (every commit is signed off under the DCO) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
