# Changelog

All notable changes to Tollgate are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Local HTTPS gateway: agents set `HTTPS_PROXY` and trust a local CA; one binary, no services.
- Placeholder secrets: agents hold placeholders; real values are swapped in only for bound hosts, agents and request locations (auth headers by default).
- Echoed secrets are scrubbed from response headers, bodies (including gzip and streamed responses) and trailers.
- Allow, deny and ask rules per host, path, method and agent, first match wins, default deny.
- JSON audit log of every decision, with secrets redacted.
- OAuth broker: `tollgate login` (PKCE, loopback redirect) keeps refresh tokens in Tollgate; agents get short-lived, per-agent access tokens, narrowed scopes where the provider allows, DPoP-bound where supported.
- MCP tool policy: allow, ask or deny per tool and agent on remote MCP servers; denied tools never reach the server and are hidden from tool lists; JSON-RPC is read strictly so a server cannot read a message differently.
- MCP sign-in: `provider: mcp` connections find the server's authorization server, register a client and sign in with PKCE; tokens are bound to the server (resource indicators) and refresh tokens stay in Tollgate.
- Terminal approvals: `ask` rules hold a request until you answer in the terminal running `tollgate run` (allow once, always for this run, or refuse; no answer means no).
- CLI: `init`, `run`, `check`, `env`, `exec`, `login`, `logout`, `ca`, `version`.
