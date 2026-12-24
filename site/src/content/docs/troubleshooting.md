---
title: "Troubleshooting"
description: "Fixes for connection, TLS, refusal and OAuth problems, starting with kryptcode doctor."
source: "docs/TROUBLESHOOTING.md"
---
Start with:

```sh
kryptcode doctor
```

It checks the config, the CA, that the gateway is running, that each agent's token is accepted, that TLS through the KryptCode CA works, and that every secret is loaded or signed in. A failed check prints the fix, where there is one.

When KryptCode refuses a request, the agent gets a JSON body with `"error": "blocked by kryptcode"`, a `reason` and a request `id`, and the response carries `X-KryptCode-Reason`. There are two exceptions: a wrong agent name or token gets `407` with plain text, and a refused MCP tool call gets a tool error that the model can read. KryptCode removes any `X-KryptCode-*` header or trailer a server sends, so these headers always come from KryptCode. The same `id` is in the audit log:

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
| The agent's requests never show up in the audit log | The agent ignores `HTTPS_PROXY`, or was started outside `kryptcode exec`. | Use `kryptcode exec`. Some tools need their own proxy setting; see the pages in [agents/](https://github.com/Saivineeth147/kryptcode/tree/main/docs/agents/). |
| Requests to `localhost` bypass KryptCode | `NO_PROXY` keeps local traffic local, on purpose. | Nothing to fix. KryptCode only handles traffic to other hosts. |

## The agent does not start

| What you see | Why | Fix |
|---|---|---|
| `kryptcode exec` refuses `claude --bg`, `claude agents`, `claude --tmux`, `codex --remote`, `opencode attach`, `opencode --server` or `grok --leader` | The session would run in another process, which may have been started without KryptCode. | The page of that agent in [agents/](https://github.com/Saivineeth147/kryptcode/tree/main/docs/agents/) names the way that works. |
| `is a batch file, and Windows cannot pass it ...` or `cannot safely pass it ...` | The agent is started by a batch file that npm did not write, and Windows would change the text or run a part of it. | Give the text to the agent on its standard input or in a file, or name the program itself, for example its `.exe`, after `--`. |

## The lock

| What you see | Why | Fix |
|---|---|---|
| `cannot put the lock in place: ... Add one for kryptcode` | Ubuntu 23.10 and later limits user namespaces. | Add the AppArmor profile from [HARDENING.md](/docs/hardening#ubuntu). |
| `any program of yours could take its place` | The AppArmor profile is for a `kryptcode` in a folder that you can write to. | Install it in `/usr/local/bin`, and change the profile: [HARDENING.md](/docs/hardening#ubuntu). |
| `another program already answers for the system calls made here` | The lock was started inside another lock, or in a container that watches system calls. | Start it outside. |
| `Protocol not supported` for a Unix socket (Linux) | The lock allows no Unix datagram sockets. | Nothing for most programs: they go on without. If one stops, run it outside the lock. |
| `is private to KryptCode, but the lock can only hide it in a folder of its own` | A `from_file` secret, a token file or the audit log is outside KryptCode's folder. | Move it there and change the path in the config. |
| `has ... in its environment` or `in its command line`, `which macOS shows to every program of yours` | Another program was started with one of KryptCode's keys, for example from a terminal where it is exported. | End that program, and set the variable only in the terminal that runs `kryptcode run`. |
| `the gateway at ... did not answer`, `is an older version that cannot check` (macOS) | Before a start with `--lock`, `exec` asks the gateway whether another program shows a key. | Start `kryptcode run` first. After an update, or a change of the config, restart it. |
| The agent cannot reach a local database or server, or cannot listen on a port (macOS) | The lock keeps `localhost` from it. | `--lock-allow-port PORT` for each port it needs. |
| `sandbox_apply: Operation not permitted` (macOS) | The agent's own sandbox cannot run inside the lock. | Switch that sandbox off for this session. The lock still holds the agent. |
| `holds programs and settings that Windows runs by itself later` (WSL2) | The start folder, or WSL's home folder, is a whole Windows drive, a Windows user folder or the like. | Start the agent in your project's folder. |
| `Read-only file system` or `Operation not permitted` for `.bashrc`, `.gitconfig` or similar | The lock protects files that run by themselves later. | Make that change yourself, outside. |
| A program is not found, or a file in `/tmp` is missing | On Linux, the lock replaces `/tmp` and `/run`. | Install the program in your home folder, and keep files for the agent in the project. |

## TLS errors

| What you see | Why | Fix |
|---|---|---|
| `certificate signed by unknown authority`, `self-signed certificate in certificate chain`, `unable to get local issuer certificate` | The agent does not trust the KryptCode CA. | `kryptcode exec` sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO`. A tool that reads none of these needs the CA file from `kryptcode ca` in its own setting. |
| `certificate has expired`, or `kryptcode run` does not start because the CA has expired | The KryptCode CA is valid for 2 years. | `kryptcode init` makes a new one. Then restart `kryptcode run` and the agents. If you added the old CA somewhere yourself, replace it there. |
| `ca.pem` or `ca-key.pem` is missing | One of the two files was deleted or not copied. | The same: `kryptcode init`, then restart `kryptcode run` and the agents. |
| `kryptcode run` logs `TLS handshake failed (does the agent trust the KryptCode CA?)` | Same as above, seen from the gateway. | Same as above. |
| Every request answers 502 with `x509: certificate signed by unknown authority` in the refusal | KryptCode itself does not trust the server: this system has no list of CAs, or your company's network uses a CA of its own. | Install your system's `ca-certificates` package, or add the company's CA to the system. Then restart `kryptcode run`. |
| `wget` fails in `exec` | GNU wget on Debian and Ubuntu ignores `SSL_CERT_FILE`, and BusyBox wget cannot use an HTTPS proxy. | GNU wget: `wget --ca-certificate="$SSL_CERT_FILE" URL`. BusyBox: use `curl`. |
| Windows curl: `SEC_E_UNTRUSTED_ROOT`, or `revocation status is unknown` | Windows curl (Windows' own and the one in Git Bash) uses Schannel. It ignores `CURL_CA_BUNDLE` and `SSL_CERT_FILE`, and refuses a certificate whose revocation it cannot check; the KryptCode CA publishes no revocation list. | Start the agent with `kryptcode exec` or `kryptcode env`, which set `CURL_HOME` to a curl config for this. For a curl started some other way, pass `--cacert DIR/ca-bundle.pem --ssl-revoke-best-effort`. |
| Windows Git: `SEC_E_UNTRUSTED_ROOT` | Git was set up to use Schannel, and ignores `GIT_SSL_CAINFO`. | `kryptcode exec` and `kryptcode env` set this up since 0.5.1. Before that, run `git config --global http.schannelUseSSLCAInfo true` and `git config --global http.schannelCheckRevoke false`, or `git config --global http.sslBackend openssl`. |
| Windows curl or Python: the CA is not trusted, and your user name has letters outside ASCII | They cannot open the path to the CA file. KryptCode gives them the short name of the folder, but a drive can have those switched off. | Keep the config in a folder with plain letters: `kryptcode init --config C:\kryptcode\kryptcode.yaml`, and set `KRYPTCODE_CONFIG` to that path. Since 0.5.1 only your account can open a folder that KryptCode makes. |
| A tool pins certificates | Some clients accept only the real server's certificate and will not work through any intercepting proxy. | Leave that host out of the rules, or run that tool outside KryptCode. |

## File rights

KryptCode's folder holds the key of its CA, agent tokens and sign-ins. Others who use the same computer must not read or change them.

| What you see | Why | Fix |
|---|---|---|
| `... is readable by other users (mode ...)` (macOS, Linux) | Other accounts can read a key file. | Run the `chmod` command that it prints. |
| `... is open to other users of this PC (...)` (Windows) | A new folder outside your user folder, such as `C:\keys`, lets every account of the PC in. | Run the `icacls` command that it prints, or keep the file in your user folder. |
| `others on this PC (...) could open KryptCode's files in ... Now only you can.` (Windows) | An older version, or you, made the folder outside your user folder. KryptCode 0.5.1 took the rights of the others away. | If others can sign in to this PC, see [below](#others-could-open-the-folder). |
| `others on this PC (...) can change the folder ...` (Windows) | The config is in a folder with other files. KryptCode closed its own files, but leaves the folder and the other files alone. | If the others need nothing in that folder, run the `icacls` command that it prints. Or give KryptCode a folder of its own, best in your user folder. |
| `... can be opened by others on this PC (...), and its rights cannot be changed from this account` (Windows) | The folder belongs to another account. | Use a new folder in your user folder. |
| `... is on a drive that keeps no file rights`, or `is on a network share` (Windows) | FAT32 and exFAT drives have no file rights, and on a share the server decides. `init` makes nothing new on a FAT32 or exFAT drive; a set-up that is already there goes on working. | Move KryptCode's folder to an NTFS drive of this PC. |

### Others could open the folder

If others can sign in to the PC, they may have read or changed what was in the folder. Then:

1. Stop `kryptcode run`.
2. Delete `ca.pem`, `ca-key.pem` and the `agents` folder there, and run `kryptcode init` for a new CA and new agent tokens. If the config names token files of your own, make new ones.
3. If you added the old CA to Windows' trusted certificates, remove it there: see [Undo any trust you added](/docs/uninstall#uninstall).
4. Check the config for changes that you did not make.
5. For each sign-in, run `kryptcode logout NAME`, then `kryptcode login NAME`. If `logout` says that the provider cannot revoke it, remove the app's access in the provider's settings.
6. Replace the keys that were in files there.
7. Start `kryptcode run` and your agents again.

This command lets only you into the folder and the files KryptCode made, also with 0.5.0 and earlier. Files that have rights of their own keep them. In PowerShell, with your folder's path: `icacls C:\kryptcode /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F"`

## Requests are refused

To see which rule decided, ask about the same request. Nothing is sent:

```sh
kryptcode why --agent codex --method DELETE https://api.github.com/repos/me/app
```

| `reason` | Why | Fix |
|---|---|---|
| `host_not_allowed` (on connect) or `policy` | No rule allows this host, path or method for this agent (default deny), or a deny rule matched. | `kryptcode why` names the rule, and `kryptcode check` shows them all. Add an allow rule. |
| `needs_approval`, `not_approved` | An `ask` rule matched and nobody answered `y` in the terminal running `kryptcode run`, or the wait ran out. `needs_approval` means that `kryptcode run` has no terminal to ask in. | Run `kryptcode run` in a terminal and answer there, or raise `--approval-timeout`. |
| `mcp_tool_denied` | The MCP tool policy does not allow this tool for this agent. | See [MCP.md](/docs/mcp). |
| `placeholder_not_allowed_here` | An OAuth placeholder has other text next to it in `Authorization`. With `unbound_placeholder: deny`, also any placeholder in a part of the request where it may not be swapped. | Send an OAuth placeholder as `Authorization: Bearer kcp_oauth_NAME`. For a secret, see `in` and `headers` in [CONFIG.md](/docs/configuration#secrets). |
| `secret_over_plain_http` | An OAuth placeholder was sent over plain `http://`. With `unbound_placeholder: deny`, also a secret's placeholder. | Use HTTPS. For a secret, and only if you must, set `secrets_over_plain_http: true`. OAuth tokens are only ever sent over HTTPS. |
| `host_header_mismatch`, `ambiguous_path`, `bad_host`, `bad_method` | The request looks crafted to make KryptCode and the server read it differently (`bad_method`: a method not in upper case, such as `delete`). | Fix the client. These are refused on purpose. |
| `arguments_too_long_to_show` | An MCP tool call under an `ask` rule has more than 16 KB of arguments, too much to show in the approval prompt. | Allow or deny that tool instead of asking, or have the agent send smaller calls. |
| `shutting_down` | KryptCode was stopping when the request arrived, or while it waited for an answer. | Start `kryptcode run` again; the agent can retry. |
| `loop_to_kryptcode` | The agent sent a request to KryptCode's own address through KryptCode. | Check the agent's proxy and base URL settings. |

## The API gets the placeholder, not the secret

The server answers 401 and the audit line has `unbound_placeholders` instead of `secrets_used`. KryptCode only swaps a placeholder for the hosts, agents and request parts the secret is bound to:

- The host must be in the secret's `hosts`.
- The agent must be in the secret's `agents`, if that is set.
- The placeholder must be in an allowed part of the request (`in`, by default the auth headers) and, if set, one of its `headers`.
- An OAuth placeholder is swapped only as `Authorization: Bearer kcp_oauth_NAME`, not inside `Basic`.

`kryptcode check` shows each secret's bindings. `kryptcode doctor` shows which hosts get the real value. If the gateway has no value for a secret, set its `from_env` variable in the shell that runs `kryptcode run` and restart.

## Keys from the macOS keychain

`kryptcode run` reads these, and so does `kryptcode check --read-keys`. When a key cannot be read, they say why and stop. After a store fails in a way that would repeat (locked, refused, no answer), its other secrets are not tried.

| What you see | Why | Fix |
|---|---|---|
| `the keychain has no such item` | No generic password item has exactly this service and account. | Compare with `security find-generic-password -s SERVICE -a ACCOUNT` (without `-g` or `-w` it does not print the key). A job that the system starts (a LaunchDaemon) does not see your keychains at all: start KryptCode from your own session. |
| `macOS cannot ask you here` | Over SSH, macOS shows no prompts. The keychain is locked there, even if it is open on the Mac's screen, or the item was added with `-T ""`. | `security unlock-keychain` in that SSH session is enough for items without `-T ""`. For the others, start KryptCode from a terminal on the Mac's own screen. |
| `security did not answer within 5m0s` | A prompt was waiting for someone. | If the prompt is still on the screen, press Deny there first, also after you stopped KryptCode with Ctrl-C. Then start it again. Asking again while a prompt is open can leave macOS unable to show any more keychain prompts, so every start ends like this. Restart the Mac then. |
| `the keychain exists only on macOS` | `from_keychain` on Linux or Windows. | Use `from_env` or `from_file` there. |
| `from_1password is not available yet`, `op_path is not available yet` | KryptCode does not read from 1Password yet. | Use `from_keychain`, `from_env` or `from_file`. |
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

Open an issue with the output of `kryptcode version` and `kryptcode doctor`, and the audit lines for the failing request. Both are safe to share: KryptCode never writes secret values to them. Report security problems privately, as [SECURITY.md](https://github.com/Saivineeth147/kryptcode/blob/main/SECURITY.md) says.
