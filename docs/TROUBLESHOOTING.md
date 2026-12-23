# Troubleshooting

Start with:

```sh
kryptcode doctor
```

It checks the config, the CA, that the gateway is running, that each agent's token is accepted, that TLS through the KryptCode CA works, and that every secret is loaded or signed in. Each failed check prints the fix.

When KryptCode refuses a request, the agent gets a JSON body with `"error": "blocked by kryptcode"`, a `reason` and a request `id`, and the response carries `X-KryptCode-Reason`. KryptCode removes any `X-KryptCode-*` header or trailer a server sends, so these headers always come from KryptCode. The same `id` is in the audit log:

```sh
grep '"id":"REQUEST_ID"' ~/.kryptcode/audit.jsonl
tail -n 20 ~/.kryptcode/audit.jsonl   # recent decisions
```

## The agent can't connect

| What you see | Why | Fix |
|---|---|---|
| `connection refused` to `127.0.0.1:8787` | The gateway is not running, or listens on another port. | Start `kryptcode run` in another terminal. Check `listen` in the config. |
| `kryptcode run` says the address is in use | Another program, or another `kryptcode run`, has the port. | Stop it, or set another `listen` port. `env` and `exec` pick the new port up from the config. |
| `407 Proxy Authentication Required`, or `unknown agent or wrong token` | The agent's name or token does not match the running gateway's config. | Start agents with `kryptcode exec --agent NAME` or `kryptcode env`. After changing agents or tokens, restart `kryptcode run`. |
| The agent's requests never show up in the audit log | The agent ignores `HTTPS_PROXY`, or was started outside `kryptcode exec`. | Use `kryptcode exec`. Some tools need their own proxy setting; see the pages in [agents/](agents/). |
| Requests to `localhost` bypass KryptCode | `NO_PROXY` keeps local traffic local, on purpose. | Nothing to fix. KryptCode only handles traffic to other hosts. |

## The lock

| What you see | Why | Fix |
|---|---|---|
| `cannot put the lock in place: ... Add one for kryptcode` | Ubuntu 23.10 and later limits user namespaces. | Add the AppArmor profile from [HARDENING.md](HARDENING.md#ubuntu). |
| `is private to KryptCode, but the lock can only hide it in a folder of its own` | A `from_file` secret, a token file or the audit log is outside KryptCode's folder. | Move it there and change the path in the config. |
| `has ... in its environment, which macOS shows to every program of yours` | Another program was started with one of KryptCode's keys, for example from a terminal where it is exported. | End that program, and set the variable only in the terminal that runs `kryptcode run`. |
| The agent cannot reach a local database or server, or cannot listen on a port (macOS) | The lock keeps `localhost` from it. | `--lock-allow-port PORT` for each port it needs. |
| `sandbox_apply: Operation not permitted` (macOS) | The agent's own sandbox cannot run inside the lock. | Switch that sandbox off for this session. The lock still holds the agent. |
| `Read-only file system` or `Operation not permitted` for `.bashrc`, `.gitconfig` or similar | The lock protects files that run by themselves later. | Make that change yourself, outside. |
| A program is not found, or a file in `/tmp` is missing | On Linux, the lock replaces `/tmp` and `/run`. | Install the program in your home folder, and keep files for the agent in the project. |

## TLS errors

| What you see | Why | Fix |
|---|---|---|
| `certificate signed by unknown authority`, `self-signed certificate in certificate chain`, `unable to get local issuer certificate` | The agent does not trust the KryptCode CA. | `kryptcode exec` sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO`. A tool that reads none of these needs the CA file from `kryptcode ca` in its own setting. |
| `kryptcode run` logs `TLS handshake failed (does the agent trust the KryptCode CA?)` | Same as above, seen from the gateway. | Same as above. |
| Windows curl: `SEC_E_UNTRUSTED_ROOT`, or `revocation status is unknown` | Windows curl (Windows' own and the one in Git Bash) uses Schannel. It ignores `CURL_CA_BUNDLE` and `SSL_CERT_FILE`, and refuses a certificate whose revocation it cannot check; the KryptCode CA publishes no revocation list. | Start the agent with `kryptcode exec` or `kryptcode env`, which set `CURL_HOME` to a curl config for this. For a curl started some other way, pass `--cacert DIR/ca-bundle.pem --ssl-revoke-best-effort`. |
| A tool pins certificates | Some clients accept only the real server's certificate and will not work through any intercepting proxy. | Leave that host out of the rules, or run that tool outside KryptCode. |

## Requests are refused

| `reason` | Why | Fix |
|---|---|---|
| `host_not_allowed` (on connect) or `policy` | No rule allows this host, path or method for this agent (default deny), or a deny rule matched. | `kryptcode check` shows the rules. Add an allow rule. |
| `needs_approval`, `not_approved` | An `ask` rule matched and nobody answered `y` in the terminal running `kryptcode run`, or the wait ran out. | Answer in that terminal, or raise `--approval-timeout`. |
| `mcp_tool_denied` | The MCP tool policy does not allow this tool for this agent. | See [MCP.md](MCP.md). |
| `placeholder_not_allowed_here` | An OAuth placeholder was sent somewhere other than the whole `Authorization` credential. | Send it as `Authorization: Bearer kcp_oauth_NAME`. |
| `secret_over_plain_http` | A secret or OAuth token would go over plain `http://`. | Use HTTPS. Only if you must, set `secrets_over_plain_http: true`. |
| `host_header_mismatch`, `ambiguous_path`, `bad_host`, `bad_method` | The request looks crafted to make KryptCode and the server read it differently (`bad_method`: a method not in upper case, such as `delete`). | Fix the client. These are refused on purpose. |
| `arguments_too_long_to_show` | An MCP tool call under an `ask` rule has more than 16 KB of arguments, too much to show in the approval prompt. | Allow or deny that tool instead of asking, or have the agent send smaller calls. |
| `shutting_down` | KryptCode was stopping when the request arrived, or while it waited for an answer. | Start `kryptcode run` again; the agent can retry. |
| `loop_to_kryptcode` | The agent sent a request to KryptCode's own address through KryptCode. | Check the agent's proxy and base URL settings. |

## The API gets the placeholder, not the secret

The server answers 401 and the audit line has `unbound_placeholders` instead of `secrets_used`. KryptCode only swaps a placeholder for the hosts, agents and request parts the secret is bound to:

- The host must be in the secret's `hosts`.
- The agent must be in the secret's `agents`, if that is set.
- The placeholder must be in an allowed part of the request (`in`, by default the auth headers) and, if set, one of its `headers`.

`kryptcode check` shows each secret's bindings. `kryptcode doctor` shows which hosts get the real value. If the gateway has no value for a secret, set its `from_env` variable in the shell that runs `kryptcode run` and restart.

## OAuth

| `reason` | Why | Fix |
|---|---|---|
| `oauth_login_needed` | Not signed in, or the provider no longer accepts the sign-in (revoked, expired, or the server forgot the registered client). | `kryptcode login NAME`. The running gateway picks the new sign-in up without a restart. |
| `oauth_refresh_failed` | The token endpoint could not be reached or gave an error. | The `detail` field has the provider's answer. Retry; check your network. |
| `oauth_agent_not_allowed` | This agent is not in the connection's `agents`. | Add it, or use another connection. |
| `oauth_dpop_required` | `dpop: required` but the provider returned a Bearer token. | Set `dpop: auto`, or use a provider that supports DPoP. |
| The browser shows an error during `kryptcode login` | The OAuth app's redirect URI does not allow `http://127.0.0.1:PORT/callback`. | Allow loopback redirects in the app, or set `redirect_port` to a port the app allows. |

## Still stuck

Open an issue with the output of `kryptcode version` and `kryptcode doctor`, and the audit lines for the failing request. Both are safe to share: KryptCode never writes secret values to them. Report security problems privately, as [SECURITY.md](../SECURITY.md) says.
