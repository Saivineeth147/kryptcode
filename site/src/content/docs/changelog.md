---
title: "Changelog"
description: "Every notable change to KryptCode."
source: "CHANGELOG.md"
---
All notable changes to KryptCode are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Renamed from Tollgate, its working name, to KryptCode.

### Fixed

- `kryptcode exec` now also removes agent tokens (`token_env`) and OAuth client secrets (`client_secret_env`) from the agent's environment, not only `from_env` secrets.
- `env`, `exec` and `doctor` connect over loopback when `listen` has an empty or unspecified host.
- `--help` on a command prints its usage and an example and exits 0; a bad flag exits 2 without repeating the error.

- OAuth access tokens that live under a minute were refreshed on every request; tokens are now renewed at three quarters of their life when that comes before the usual minute of margin.
- A server that no longer knows the registered client (`invalid_client`) now asks for `kryptcode login` instead of failing on every request, and a sign-in made while KryptCode runs is used straight away.
- An access token the API refuses with 401 is dropped, so the next request gets a fresh one.

### Added

- `kryptcode doctor`: checks the config, the CA, that the gateway runs, and, through the running gateway, that each agent's token and the CA work and each secret is loaded or signed in. Exits 1 on a failed check; `--json` for scripts.
- `kryptcode check --json`, and `kryptcode completion bash|zsh|fish`.
- `kryptcode help COMMAND`, and a suggestion when a command name is mistyped.
- Config errors for two secrets exporting the same variable and for `require_agent_auth` with no agents; a warning when `require_agent_auth` is off.
- Docs: CLI and config reference, troubleshooting, upgrade and uninstall, hardening.
- `scripts/install.sh`: installs a release binary on Linux and macOS after checking its SHA-256 (and the Sigstore signature when `cosign` is installed).
- `Dockerfile` (distroless, non-root) and `examples/docker/`, where KryptCode is an agent container's only way out.
- More example configs: model API keys, a remote MCP server, Google OAuth, a strict setup.
- `kryptcode init` names the agents it finds on PATH and the model API keys set in the shell, and suggests the next command for the agent it found.
- A recorded terminal demo in the README (`docs/demo/`), made against a local test API with a made-up key, and `docs/demo/record.sh` to record it again.

- Local HTTPS gateway: agents set `HTTPS_PROXY` and trust a local CA; one binary, no services.
- Placeholder secrets: agents hold placeholders; real values are swapped in only for bound hosts, agents and request locations (auth headers by default).
- Echoed secrets are scrubbed from response headers, bodies (including gzip and streamed responses) and trailers.
- Allow, deny and ask rules per host, path, method and agent, first match wins, default deny.
- JSON audit log of every decision, with secrets redacted.
- OAuth broker: `kryptcode login` (PKCE, loopback redirect) keeps refresh tokens in KryptCode; agents get short-lived, per-agent access tokens, narrowed scopes where the provider allows, DPoP-bound where supported.
- MCP tool policy: allow, ask or deny per tool and agent on remote MCP servers; denied tools never reach the server and are hidden from tool lists; JSON-RPC is read strictly so a server cannot read a message differently.
- MCP sign-in: `provider: mcp` connections find the server's authorization server, register a client and sign in with PKCE; tokens are bound to the server (resource indicators) and refresh tokens stay in KryptCode.
- Echoed secrets are also scrubbed when returned as hex or base64, and from WebSocket messages sent by the server.
- Terminal approvals: `ask` rules hold a request until you answer in the terminal running `kryptcode run` (allow once, always for this run, or refuse; no answer means no).
- CLI: `init`, `run`, `check`, `env`, `exec`, `login`, `logout`, `ca`, `version`.
