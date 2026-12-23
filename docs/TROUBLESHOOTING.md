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

## TLS errors

| What you see | Why | Fix |
|---|---|---|
| `certificate signed by unknown authority`, `self-signed certificate in certificate chain`, `unable to get local issuer certificate` | The agent does not trust the KryptCode CA. | `kryptcode exec` sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO`. A tool that reads none of these needs the CA file from `kryptcode ca` in its own setting. |
| `kryptcode run` logs `TLS handshake failed (does the agent trust the KryptCode CA?)` | Same as above, seen from the gateway. | Same as above. |
| Windows curl: `SEC_E_UNTRUSTED_ROOT`, or `revocation status is unknown` | Windows curl (Windows' own and the one in Git Bash) uses Schannel. It ignores `CURL_CA_BUNDLE` and `SSL_CERT_FILE`, and refuses a certificate whose revocation it cannot check; the KryptCode CA publishes no revocation list. | Start the agent with `kryptcode exec` or `kryptcode env`, which set `CURL_HOME` to a curl config for this. For a curl started some other way, pass `--cacert DIR/ca-bundle.pem --ssl-revoke-best-effort`. |
| A tool pins certificates | Some clients accept only the real server's certificate and will not work through any intercepting proxy. | Leave that host out of the rules, or run that tool outside KryptCode. |

## Requests are refused

To see which rule decided, ask about the same request. Nothing is sent:

```sh
kryptcode why --agent codex --method DELETE https://api.github.com/repos/me/app
```

| `reason` | Why | Fix |
|---|---|---|
| `host_not_allowed` (on connect) or `policy` | No rule allows this host, path or method for this agent (default deny), or a deny rule matched. | `kryptcode why` names the rule, and `kryptcode check` shows them all. Add an allow rule. |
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

## Keys from the keychain or 1Password

`kryptcode run` reads these, and so does `kryptcode check --read-keys`. Run both in a window where you start no agents. When a key cannot be read, they say why and stop. After a store fails in a way that would repeat (locked, signed out, no answer), its other secrets are not tried.

| What you see | Why | Fix |
|---|---|---|
| `the keychain has no such item` | No generic password item has exactly this service and account. | Compare with `security find-generic-password -s SERVICE -a ACCOUNT` (without `-g` or `-w` it does not print the key). A job that the system starts (a LaunchDaemon) does not see your keychains at all: start KryptCode from your own session. |
| `macOS cannot ask you here` | Over SSH, macOS shows no prompts. The keychain is locked there, even if it is open on the Mac's screen, or the item was added with `-T ""`. | `security unlock-keychain` in that SSH session is enough for items without `-T ""`. For the others, start KryptCode from a terminal on the Mac's own screen. |
| `security did not answer within 5m0s` | A prompt was waiting for someone. | If the prompt is still on the screen, press Deny there first, also after you stopped KryptCode with Ctrl-C. Then start it again. Asking again while a prompt is open can leave macOS unable to show any more keychain prompts, so every start ends like this. Restart the Mac then. |
| `op did not answer within 1m0s` | A prompt was waiting for someone. | Start it again and answer the prompt. |
| `the keychain exists only on macOS` | `from_keychain` on Linux or Windows. | Use `from_1password`, `from_env` or `from_file` there. |
| `op, is not in ... or ...` | `op` is not installed, or is in another place. KryptCode does not search `PATH`. | Install it, or set `op_path`. |
| `every user of this machine can change ...` | The tool, or a folder it is in, is writable by everyone. | Fix the permissions (`chmod o-w`), or install `op` elsewhere. |
| `1Password's op says: ...` | What `op` reported. | If it is about signing in: unlock the 1Password app and turn on its command line integration, or run `op signin`. If it names an item or field, copy the secret reference from the 1Password app. |
| `the value there has more than one line` | The item holds a note or a private key, not a single key. | Put the key alone in its own field. |
| The API says the key is wrong, and `run` warns about 128 characters | macOS cut the key when it was typed at `security`'s prompt. | Add it again in the Keychain Access app. |
| The API says the key is wrong after you changed it in the store | Keys are read once, at start. | Restart `kryptcode run`. |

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
