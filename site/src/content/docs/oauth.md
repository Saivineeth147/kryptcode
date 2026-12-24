---
title: "OAuth broker"
description: "Sign in once with kryptcode login. Refresh tokens stay in KryptCode, agents get short-lived, per-agent access tokens."
source: "docs/OAUTH.md"
---
Goal: an agent can call OAuth-protected APIs (GitHub, Google, Slack, any OAuth 2.0 provider) without ever holding a refresh token, and without holding a long-lived access token.

## How it works

1. **You sign in once, through KryptCode.** `kryptcode login github` runs the authorization code flow with PKCE (S256) in your browser and a loopback redirect. KryptCode keeps the refresh token in `~/.kryptcode/grants/github.json` (mode 0600). The agent is not involved.
2. **The agent holds a placeholder.** It gets `kcp_oauth_github` (for example as `GITHUB_TOKEN`) and sends `Authorization: Bearer kcp_oauth_github` to the API host. Only this form is swapped: inside `Authorization: Basic ...` the placeholder is passed on unchanged.
3. **KryptCode attaches a short-lived access token on the way out.** Per agent and connection it keeps an access token no older than `token_ttl` (default 15 minutes, never longer than the provider's own expiry). When it needs a new one it uses the refresh token, asking for only the scopes that agent is allowed (`agents[].scopes`), where the provider supports narrowing scopes on refresh. An MCP server that gives no refresh token is different: the access token from the sign-in is then used until the provider lets it expire, whatever `token_ttl` says, all agents share it, and per-agent `scopes` do not apply. After that, sign in again.
4. **Refreshes are serialized per connection**, because providers like GitHub rotate the refresh token on every use; two refreshes at once would invalidate each other. The new refresh token is written to disk before the new access token is used.
5. **Every access and refresh token KryptCode has seen is scrubbed** from responses and logs, like a static secret.
6. **DPoP (RFC 9449)** where the provider supports it: KryptCode holds an ES256 key per connection, sends a DPoP proof to the token endpoint, and on each API call sends `Authorization: DPoP <token>` with a fresh proof (`htm`, `htu`, `iat`, `jti`, `ath`, and `nonce` when the server asks). A `use_dpop_nonce` challenge is retried once, at the token endpoint (400) and at the API (401). With `dpop: required`, a token that comes back as `Bearer` is refused.

## Config

```yaml
oauth:
  - name: github
    provider: github                  # preset URLs; or provider: generic with auth_url, token_url, revoke_url; or provider: mcp with resource (see MCP.md)
    client_id: Iv23li...              # an OAuth or GitHub App you own
    client_secret_env: GH_APP_SECRET  # optional; without it KryptCode is a public PKCE client
    scopes: [offline_access]
    resource_hosts: [api.github.com]
    token_ttl: 15m
    dpop: auto                        # off, auto (use if the server returns DPoP tokens), required
    agents:
      - name: codex
        scopes: [...]                 # must be a subset of scopes above
```

## Provider notes

| Provider | Refresh | Rotation | Scope narrowing on refresh | DPoP |
|---|---|---|---|---|
| GitHub App user tokens | yes, 8-hour access tokens, 6-month refresh tokens | yes | no (GitHub Apps use app permissions, not scopes) | no |
| Google | yes | no | yes (RFC 6749 section 6) | refresh-token binding at the token endpoint |
| Slack (token rotation on) | yes, 12-hour access tokens | yes | no | no (no preset yet; `provider: generic` may work, untested) |
| Other standards-based servers | usually | varies | usually | varies; check the server's documentation |

Where a provider cannot narrow scopes, KryptCode's own rules (hosts, paths, methods per agent) are the down-scoping, and `kryptcode check` says so.

## Commands

```sh
kryptcode login github    # browser sign-in (PKCE S256, loopback redirect, state checked)
kryptcode check           # shows each connection and whether it is signed in
kryptcode logout github   # revokes the refresh token at the provider (where it can) and deletes the saved grant; a running gateway notices
```

## What the tests cover

Against a strict fake authorization server and API (`internal/oauth/oauthtest`): the refresh token never reaches any response, log or agent; access tokens echoed by the API are scrubbed; 40 concurrent requests from two agents cause exactly one refresh per agent and the saved grant is the live rotated refresh token; per-agent scope narrowing; refresh near expiry with clock skew; a revoked grant stops with `oauth_login_needed` after one token call and recovers after a new login without a restart; DPoP proofs checked for signature, `htm`, `htu`, `ath`, `jti` replay and key binding, with nonce challenges at the token endpoint and the API answered once; `dpop: required` refuses a Bearer token without calling the API; with `unbound_placeholder: deny`, placeholders sent to another host or in a body are refused before any token is fetched, and so, always, are placeholders with extra text; a streamed body that cannot be replayed returns the API's 401; login rejects a forged state and requires a refresh token; grant files are written 0600 and refused when readable by others.

## Limits

- Tokens are held in memory and the grant file in plain JSON (mode 0600). An agent running as the same OS user can read the file; see the threat model for how to isolate KryptCode.
- `kryptcode logout` revokes the refresh token where the provider has a revocation endpoint (Google does; GitHub Apps do not, so remove the app's access in GitHub settings).
- A running `kryptcode run` reads the grant file before each refresh. After a `logout` it forgets the sign-in and answers `oauth_login_needed`; after a new `login` it uses the new sign-in. An access token that it already holds in memory can still be used until then, normally for no longer than `token_ttl`. Restart `kryptcode run` to drop it at once.
