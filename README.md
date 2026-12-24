<p align="center">
  <a href="https://kryptcode.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="site/public/brand/mark-dark.svg">
      <img src="site/public/brand/mark-light.svg" alt="KryptCode logo" width="88" height="88">
    </picture>
  </a>
</p>

# KryptCode

The secrets and permissions gateway for AI coding agents: one local gateway for everything your agents do on the network.

Coding agents like Claude Code, Codex, OpenCode and OpenClaw run with your API keys in their environment and can reach any site. One prompt injection in a README, an issue or a web page, and a key can leave with the next request.

KryptCode sits between your agents and the internet. Agents only ever hold placeholders such as `kcp_github`. KryptCode swaps in the real secret on the way out, but only for the hosts you list and only in the places you allow (an `Authorization` header by default). Every request is checked against your rules and written to an audit log.

<p align="center"><img src="docs/demo/kryptcode-demo.svg" alt="Terminal demo: the agent holds only a placeholder, the API receives the real key, an exfiltration attempt is refused, a delete waits for a yes, and the audit log records it all" width="900"></p>

<sub>Recorded against a local test API with a made-up key. How it was made: [docs/demo](docs/demo/).</sub>

- **One binary, one env var.** Agents set `HTTPS_PROXY` and trust a local CA. No code changes, no SDK.
- **Secrets stay out of the agent.** Not in its environment, not in its context, not in responses: if a server echoes a key back, KryptCode turns it back into the placeholder before the agent sees it.
- **Allow, ask or deny per host, path, method and agent.** Default deny. `ask` holds the request until you answer in the terminal running KryptCode.
- **OAuth without handing over refresh tokens.** `kryptcode login github` keeps the refresh token in KryptCode. Agents get short-lived access tokens per agent, with narrower scopes where the provider allows, and DPoP-bound where it supports it.
- **Allow, ask or deny per MCP tool.** Calls to tools you did not allow never reach the MCP server, and are hidden from the agent's tool list. See [docs/MCP.md](docs/MCP.md).
- **One audit log.** Which agent called what, which secrets were used, what was refused and why. JSON lines.

```
 agent ──HTTPS_PROXY──▶ kryptcode ──▶ api.github.com
   holds kcp_github       │  checks rules        gets the real token,
                          │  swaps placeholder   only here, only in
                          │  removes echoes      Authorization
                          └─ audit.jsonl
```

## Quick start

About five minutes. You need a GitHub token to try it with.

macOS and Linux:

```sh
curl -fsSL https://kryptcode.com/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://kryptcode.com/install.ps1 | iex
```

The installer checks the download, then offers to run `kryptcode init`. KryptCode runs on macOS (13 or newer), Windows (10 or Server 2016, or newer) and Linux (kernel 3.2 or newer), on amd64 and arm64. Other ways to install, such as `go install` and Docker, are on the [install page](https://kryptcode.com/docs/install).

```sh
kryptcode init                      # local CA, agent tokens, starter config in ~/.kryptcode
GITHUB_TOKEN=ghp_... kryptcode run  # the real secret lives only in KryptCode's environment
```

In PowerShell, that second line is `$env:GITHUB_TOKEN = 'ghp_...'; kryptcode run`.

In another terminal, check the setup, then see the swap happen:

```sh
kryptcode doctor                    # gateway up, tokens accepted, CA works, secrets loaded

kryptcode exec --agent claude-code -- sh -c 'echo $GITHUB_TOKEN; curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
# kcp_github    the agent only ever sees the placeholder
# 200           GitHub got the real token

tail -n 1 ~/.kryptcode/audit.jsonl  # one line per request; secrets are never written
```

Now start your agent the same way:

```sh
kryptcode exec --agent claude-code -- claude
```

`kryptcode exec` starts the agent with the proxy, the CA and the placeholders set, and removes the real secrets from the agent's environment. To set things up by hand instead, `kryptcode env --agent NAME` prints the exports.

For OAuth services, add a connection to the config (see [docs/OAUTH.md](docs/OAUTH.md)) and sign in once:

```sh
kryptcode login github   # opens your browser; the refresh token stays in ~/.kryptcode
```

`kryptcode check` shows what your config allows. If something does not work, see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). To remove KryptCode, see [docs/UNINSTALL.md](docs/UNINSTALL.md).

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
    from_env: GITHUB_TOKEN          # read from KryptCode's own environment
    hosts: [api.github.com]         # the only place the real value may go
    export_as: [GITHUB_TOKEN]       # the agent gets kcp_github under this name
    # in: [header]                  # default; add query, path or body if an API needs it
    # headers: [Authorization]      # default is the common auth headers

rules:                               # first match wins
  - name: github-no-delete
    hosts: [api.github.com]
    methods: [DELETE]
    action: deny
  - name: github-graphql               # deletes in GraphQL are POSTs to /graphql,
    hosts: [api.github.com]            # which method rules do not see
    paths: ["/graphql"]
    action: ask
  - name: github
    hosts: [api.github.com]
    action: allow
  - name: models
    hosts: [api.anthropic.com, api.openai.com]
    action: allow
```

Host patterns: `example.com`, `*.example.com` (subdomains only), `*`, IP addresses, any of them with `:port`. Path patterns: `*` matches one segment, `**` any number. See [examples/kryptcode.yaml](examples/kryptcode.yaml) for a fuller starter config.

## What KryptCode refuses

| Request | Result |
|---|---|
| Host with no allow rule | Tunnel refused before any TLS |
| Path or method a rule denies (deny and ask rules also catch other letter case, a trailing slash or `;parameters` in the path) | `403`, reason `policy` |
| Method not in upper case (`delete`) | `400`, reason `bad_method` |
| Placeholder sent to a host its secret is not bound to, in a part of the request the secret is not allowed in, or over plain HTTP | never swapped: passed on unchanged (a placeholder is worthless) and noted in the audit log. With `unbound_placeholder: deny`, `403` with reason `placeholder_for_other_host`, `placeholder_not_allowed_here` or `secret_over_plain_http`. An OAuth placeholder with other text next to it, or over plain HTTP, is always refused |
| MCP tool call that the tool rules deny | never reaches the server; the agent gets a tool error it can read |
| Paths with `..`, `//`, `..;` or `;` segments, or encoded (or double-encoded) slashes and dots | `400`, reason `ambiguous_path`. An encoded slash alone (npm asks for `/@scope%2fname`) is passed on hosts where no rule looks at the path |
| `Host` header or TLS name that differs from the tunnel's host | refused |
| A response KryptCode cannot read (unknown compression) on a request that carried a secret | `502`, fails closed |

KryptCode never follows redirects itself, so a `302` to another site goes back to the agent and the next request is checked like any other.

## Check your CI workflows

AI agents in GitHub Actions read issues and comments that anyone can write. `kryptcode scan` finds workflows where an outsider can start or steer an agent that holds secrets, and says how to fix each one:

```sh
kryptcode scan                                  # the repository in this folder
kryptcode scan --format sarif > kryptcode.sarif # for GitHub code scanning
```

It reads local files only. Every rule is in [docs/SCAN.md](docs/SCAN.md).

## Agent setup

- [Claude Code](docs/agents/claude-code.md)
- [Codex](docs/agents/codex.md)
- [OpenCode](docs/agents/opencode.md)
- [OpenClaw](docs/agents/openclaw.md)
- [Grok Build](docs/agents/grok-build.md)
- [Muse Code](docs/agents/muse-code.md)
- [GitHub Copilot CLI](docs/agents/copilot-cli.md)

There is also a [plugin](docs/agents/plugins.md) for all of these except OpenCode and OpenClaw. It checks whether a session really runs behind KryptCode, and warns by name about real keys left in the environment. In Claude Code:

```
/plugin marketplace add Saivineeth147/kryptcode
/plugin install kryptcode@kryptcode
```

From code, the [Python and TypeScript libraries](sdk/) plug KryptCode into the OpenAI, Anthropic and Claude Agent SDKs, the OpenAI Agents SDK, LangChain and LangGraph, the Vercel AI SDK, Pydantic AI, Google ADK, CrewAI, LiteLLM and MCP, with a separate KryptCode agent per framework agent if you want one.

## Know the limits

KryptCode keeps secrets out of what the agent reads and sends through its normal tools. By itself it is not a sandbox. An agent with an unrestricted shell running as your user can ignore `HTTPS_PROXY`, and can read KryptCode's files and process environment. On Linux (5.12 or later) and macOS, start the agent with `kryptcode exec --lock` to close both: it can then reach the network only through KryptCode, and cannot read KryptCode's files or keys. On Windows, or where the lock does not work, for hard isolation, run KryptCode as a different OS user or in a container, and run the agent in a sandbox whose only way out is KryptCode; [docs/HARDENING.md](docs/HARDENING.md) has a ready Docker setup. Echoed keys are caught as plain text, escaped, hex or base64, but not when a server splits one across fields or hashes it, or when its answer ends partway through one: do not bind a key to a host that quotes requests back cut short. Traffic to `localhost` does not go through KryptCode, so local services and local (stdin and stdout) MCP servers are not covered. Details in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Roadmap

- **Leak test suite:** a public set of exfiltration tests (prompt injection, echoed secrets, redirects, refresh-token leaks) that any credential gateway can run.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how requests flow.

## Build and test

Go 1.27.5 or newer (older go commands from 1.21 on fetch it themselves). Earlier Go releases have known flaws in the HTTP, TLS and certificate code KryptCode relies on.

```sh
make build
make tools && make check   # format, vet, strict lint, staticcheck, dead code, vulnerabilities, race tests, fuzzing
```

The tests run a real client through the proxy to local fake servers, including a strict fake OAuth server, and check after every test that no form of any secret or token reached the audit log or the error log. See [docs/TESTING.md](docs/TESTING.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) (every commit is signed off under the DCO) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
