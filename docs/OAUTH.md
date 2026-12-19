# OAuth broker (design, in progress)

Goal: an agent can call OAuth-protected APIs (GitHub, Google, Slack, any OAuth 2.0 provider) without ever holding a refresh token, and without holding a long-lived access token.

## How it works

1. **You sign in once, through Tollgate.** `tollgate login github` runs the authorization code flow with PKCE (S256) in your browser and a loopback redirect. Tollgate keeps the refresh token in `~/.tollgate/grants/github.json` (mode 0600). The agent is not involved.
2. **The agent holds a placeholder.** It gets `tgp_oauth_github` (for example as `GITHUB_TOKEN`) and sends `Authorization: Bearer tgp_oauth_github` to the API host.
3. **Tollgate attaches a short-lived access token on the way out.** Per agent and connection it keeps an access token no older than `token_ttl` (default 15 minutes, never longer than the provider's own expiry). When it needs a new one it uses the refresh token, asking for only the scopes that agent is allowed (`agents[].scopes`), where the provider supports narrowing scopes on refresh.
4. **Refreshes are serialized per connection**, because providers like GitHub rotate the refresh token on every use; two refreshes at once would invalidate each other. The new refresh token is written to disk before the new access token is used.
5. **Every access and refresh token Tollgate has seen is scrubbed** from responses and logs, like a static secret.
6. **DPoP (RFC 9449)** where the provider supports it: Tollgate holds an ES256 key per connection, sends a DPoP proof to the token endpoint, and on each API call sends `Authorization: DPoP <token>` with a fresh proof (`htm`, `htu`, `iat`, `jti`, `ath`, and `nonce` when the server asks). A `use_dpop_nonce` challenge is retried once, at the token endpoint (400) and at the API (401). With `dpop: required`, a token that comes back as `Bearer` is refused.

## Config

```yaml
oauth:
  - name: github
    provider: github                  # preset URLs; or provider: generic with auth_url, token_url, revoke_url
    client_id: Iv23li...              # an OAuth or GitHub App you own
    client_secret_env: GH_APP_SECRET  # optional; without it Tollgate is a public PKCE client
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
| Slack (token rotation on) | yes, 12-hour access tokens | yes | no | no |
| Keycloak, Okta, Auth0, Ory, atproto | yes | varies | yes | yes |

Where a provider cannot narrow scopes, Tollgate's own rules (hosts, paths, methods per agent) are the down-scoping, and `tollgate check` says so.

## Edge cases the tests must cover

Refresh token never in any response, log or agent environment; access tokens echoed by a server are scrubbed; concurrent requests from several agents cause one refresh per agent and never break rotation; `invalid_grant` stops with a clear `oauth_login_needed` refusal and no retry loop; expiry with clock skew; DPoP nonce at the token endpoint and the API, retried once only; a DPoP-required connection that gets a Bearer token is refused; OAuth placeholder sent to another host or in a body is refused; grant file permissions; a streamed body that cannot be replayed for a nonce retry returns the server's 401 to the agent.
