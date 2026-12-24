---
title: "Command reference"
description: "Every kryptcode command and flag, exit codes, and the environment variables it reads and sets."
source: "docs/CLI.md"
---
Every `kryptcode` command and flag. For the config file, see [CONFIG.md](/docs/configuration). If something does not work, see [TROUBLESHOOTING.md](/docs/troubleshooting).

```
kryptcode COMMAND [FLAGS] [ARGS]
```

| Command | Purpose |
|---|---|
| [`init`](#init) | Create the local CA, agent tokens and a starter config |
| [`run`](#run) | Start the gateway |
| [`check`](#check) | Check the config and show what it allows |
| [`doctor`](#doctor) | Check that the gateway is running and swaps secrets as configured |
| [`env`](#env) | Print shell exports for an agent |
| [`exec`](#exec) | Run an agent with KryptCode set up |
| [`status`](#status) | Say whether this session runs behind KryptCode |
| [`why`](#why) | Say which rule allows, asks about or blocks a request |
| [`refusals`](#refusals) | List recently refused requests from the audit log |
| [`login`](#login) | Sign in to an OAuth connection in your browser |
| [`logout`](#logout) | Forget an OAuth sign-in |
| [`scan`](#scan) | Check CI workflows for AI agents that outsiders can steer |
| [`ca`](#ca) | Show the CA file and fingerprint |
| [`completion`](#completion) | Print a shell completion script |
| [`hook`](#hook) | Answer a hook of the agent plugins |
| [`version`](#version) | Print the version |
| [`help`](#help) | Show help |

## Flags in general

- Every command except `scan`, `version` and `help` takes `--config PATH`. The default is `$KRYPTCODE_CONFIG` if set, otherwise `~/.kryptcode/kryptcode.yaml`.
- `-flag` and `--flag` are the same. A value can follow a space or `=` (`--agent codex` or `--agent=codex`).
- Flags go before other arguments. In `kryptcode login github --config x.yaml`, `--config` is read as an argument, and the command fails.
- `kryptcode COMMAND --help` (or `-h`) prints the command's usage, flags and an example, and exits 0.
- Durations use Go syntax: `30s`, `2m`, `1h30m`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. Also for `--help`, and for `run` stopped with Ctrl-C or SIGTERM. |
| 1 | Error: config not found or invalid, missing `--agent`, wrong number of arguments, a failed `doctor` check, a sign-in that failed. The message is printed on stderr, starting with `kryptcode:`. |
| 2 | Bad usage: no command, unknown command, or a flag the command does not know. |
| other | `exec` returns the agent's own exit code. |

`scan` uses 1 for findings at or above `--fail-on`, and 2 for bad usage or when no workflow file could be read.

A missing `--agent` and a wrong number of arguments return 1, not 2.

## Which commands need the real secrets

`run` and `check` read the whole config, so every `from_env` and `from_file` secret, every agent token and every OAuth client setting (`client_id_env`, `client_secret_env`) must be available. Run them in the shell that holds the real secrets.

`login NAME` and `logout NAME` need only the variables of that one connection (`client_id_env`, `client_secret_env`), if it has any. The other secrets do not need to be set.

Only `run` and `check --read-keys` read keys from the macOS keychain (`from_keychain`), so only they can make macOS ask you to approve. They say on stderr which secret they are about to read, and wait up to 5 minutes for you.

`env`, `exec`, `doctor` and `why` run where the agent runs. They read placeholders and agent tokens, but not secret values or OAuth client credentials, so those variables do not need to be set there. Secrets written as `value:` in the config are still read.

`init` and `ca` only use the config's folder. `scan` uses no config.

---

## init

Create the local CA, agent tokens and a starter config.

```
kryptcode init [--config PATH]
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file to create. Everything else goes in the same folder. |

In the config file's folder (created with mode 0700), `init`:

- creates the CA (`ca.pem`, and `ca-key.pem` with mode 0600) if there is none, if it has expired or if one of the two files is missing, and says so; it writes `ca-bundle.pem` (system roots plus the KryptCode CA) every time;
- writes the starter config (mode 0600) if the file does not exist, and leaves an existing one as it is;
- writes a random token to `agents/claude-code.token`, `agents/codex.token`, `agents/copilot.token`, `agents/grok.token`, `agents/muse.token`, `agents/opencode.token` and `agents/openclaw.token` (mode 0600), keeping any that exist.

It is safe to run again. The CA is valid for 2 years, and `run` and `doctor` warn from 30 days before it ends. Once it has expired, run `kryptcode init` again. After a new CA, restart `kryptcode run` and the agents.

```sh
kryptcode init
kryptcode init --config ~/work/kryptcode/kryptcode.yaml
```

### File rights on Windows

KryptCode's folder and files are for your account, the system and the administrators only, as they are for your user alone on macOS and Linux. Everybody can read `ca.pem`, `ca-bundle.pem` and `curl`, which hold no secret, and nobody else can change them.

A new folder outside your user folder lets every account of the PC read and change it. So `init` and `run` take the rights of others away from KryptCode's own files, and from its folder if nothing else is in it, and say so. The other commands do the same for files that belong to you. A folder with other files in it keeps its rights, with a warning. FAT32 and exFAT drives have no file rights: `init` makes nothing new there. On a network share the server decides, and KryptCode changes nothing. The messages are explained in [Troubleshooting](/docs/troubleshooting#file-rights).

## run

Start the gateway.

```
kryptcode run [--config PATH] [--approval-timeout DURATION]
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |
| `--approval-timeout` | `1m` | How long an `ask` rule waits for an answer before refusing. |

`run` loads the config (warnings are printed on stderr), creates the CA if there is none, opens the audit log and listens on `listen`. With an expired CA it does not start, and says to run [`kryptcode init`](#init). It prints the address, the CA fingerprint, the audit log path and the secret names on stderr.

When a request matches an `ask` rule (a host rule or an MCP tool rule), `run` asks in its own terminal: `y` allows once, `n` or Enter refuses. `a` allows it until KryptCode stops: that agent may then send the same method to that host, whatever the path and also where another `ask` rule matches, or call that MCP tool. No answer within `--approval-timeout` means refused. If stdin is not a terminal, every `ask` is refused, and `run` says so when it starts.

Ctrl-C or SIGTERM stops it. New requests are refused (`shutting_down`), an `ask` still waiting is refused, and open requests, also those inside HTTPS tunnels, get up to 5 seconds to finish. Requests still open after that are cut off and written to the audit log with the note `cut_off_at_shutdown`. The exit code is 0. A second Ctrl-C quits at once, and the exit code is then not 0.

```sh
GITHUB_TOKEN=ghp_... kryptcode run
kryptcode run --approval-timeout 2m
```

## check

Check the config and show what it allows.

```
kryptcode check [--config PATH] [--json] [--read-keys]
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |
| `--json` | off | Print the summary as JSON on stdout, with warnings in a `warnings` list instead of on stderr. |
| `--read-keys` | off | Also read the keys in the keychain, as `run` does. |

Without `--read-keys`, a key in the keychain is not read, and macOS asks you nothing. `check` then tests the names, and that this system has a keychain, and says `not read` for the secret (`state` in the JSON).

`check` lists every problem in the config at once and exits 1 (unknown keys and values of the wrong type come first, on their own), or prints a summary and exits 0: listen address, default action, audit log path, agents, secrets with their placeholders and hosts, OAuth connections (and whether each is signed in), MCP servers with their tool rules, and host rules in the order they are applied. Warnings are printed on stderr with a `warning:` prefix and do not fail the check.

```sh
GITHUB_TOKEN=ghp_... kryptcode check
GITHUB_TOKEN=ghp_... kryptcode check --json | jq '.rules'
```

## doctor

Check that the gateway is running and swaps secrets as configured. Run it while `kryptcode run` is running.

```
kryptcode doctor [--config PATH] [--agent NAME] [--json] [--timeout DURATION]
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |
| `--agent` | every agent in the config | Check only this agent. With no agents in the config, the check runs as `unknown`. |
| `--json` | `false` | Print the results as a JSON array of `{"name", "status", "detail", "fix"}`. |
| `--timeout` | `5s` | How long to wait for the gateway, per request. |

Checks, in order:

1. `config`: the config loads. Each config warning is a `warn` line.
2. `ca`: the CA file exists, is a PEM certificate and has not expired. In its last 30 days this is a `warn`. `ca key` fails if the CA key is readable by other users (on Windows, KryptCode takes their rights away itself: see [File rights on Windows](#file-rights-on-windows)).
3. `gateway`: something answers at `listen` with the KryptCode health reply.
4. `agent NAME`: a request sent through the gateway as that agent, with its token, over TLS from the KryptCode CA. The gateway answers this request itself; nothing leaves your machine.
5. `secret NAME`: for each secret the agent may use, the running gateway has a value for it, or, for an OAuth connection, a saved sign-in exists.

Each line is `ok`, `warn` or `FAIL`, with a `fix:` line where there is one. If the config does not load or the gateway does not answer, later checks are skipped; if the CA check fails, agent and secret checks are skipped. The exit code is 1 if any check fails; warnings do not change it.

```sh
kryptcode doctor
kryptcode doctor --agent claude-code --json
```

## env

Print shell exports for an agent.

```
kryptcode env --agent NAME [--config PATH]
```

| Flag | Default | Meaning |
|---|---|---|
| `--agent` | none (required) | Agent name from the config. If the config has no agents, any name is accepted and used as the agent's name. |
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |

Prints one `export NAME='value'` line per variable in [Agent environment](#agent-environment), sorted by name. Before those, it prints `unset NAME` for each variable in the current environment that `exec` would remove (see [exec](#exec)), and names the unexpected ones on stderr, so the shell you `eval` it in is left like the agent's. Fails if the agent is not in the config or there is no CA yet (run `kryptcode init`). The output holds the agent's token, so do not paste it into shared places.

```sh
eval "$(kryptcode env --agent codex)"
```

## exec

Run an agent with KryptCode set up.

```
kryptcode exec --agent NAME [--config PATH] [--lock [--lock-allow-port PORT]...] -- COMMAND [ARGS...]
```

| Flag | Default | Meaning |
|---|---|---|
| `--agent` | none (required) | Agent name from the config, as for `env`. |
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |
| `--lock` | off | Linux and macOS. The operating system keeps the agent behind KryptCode: see [The lock](#the-lock). |
| `--lock-allow-port` | none | With `--lock`, a port on this machine's `localhost` that the agent may also reach, for example a local database. On macOS the agent may also listen on it. Can be repeated. |

Runs COMMAND with the current environment plus the variables in [Agent environment](#agent-environment). Before that it removes KryptCode's own credentials: every variable named by a secret's `from_env`, an agent's `token_env` or an OAuth connection's `client_secret_env`, and every other variable whose value contains a real secret, as `run` would read it (from `from_env` variables, `from_file` files and `value:`), an OAuth client secret, or another agent's token. So a second copy such as `GH_TOKEN` next to `GITHUB_TOKEN` does not reach the agent. It also removes proxy settings some tools read instead of `HTTPS_PROXY` (`npm_config_proxy`, `npm_config_https_proxy`, `npm_config_http_proxy`, `npm_config_noproxy`, `YARN_PROXY`, `YARN_HTTPS_PROXY`, `YARN_HTTP_PROXY`, `GLOBAL_AGENT_*_PROXY`, `SOCKS_PROXY`, `SOCKS5_PROXY`, `PIP_PROXY`, `CARGO_HTTP_PROXY`, `BUNDLE_HTTP_PROXY`, `BUNDLE_HTTPS_PROXY`, `GIT_PROXY_COMMAND`, any case). It also removes `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN` and `OP_SESSION_*`, which open 1Password. It names on stderr each one that you may not expect (copies, proxy settings and `OP_*`), never its value. It does not name the variables that the config itself names. Stdin, stdout and stderr are the terminal's. Ctrl-C goes to the agent, not to `exec`; SIGTERM and SIGHUP sent to `exec` are passed on to the agent.

An agent that is meant to use 1Password itself, with a token of its own, has to be started without `exec`: there is no option to let such a token through. Set up the proxy with [`env`](#env), then set the token in that terminal. The agent then holds a real credential, which KryptCode cannot limit.

Some agents can hand a session to a background process shared by all their sessions, which keeps the environment it was first started with. `exec` keeps them out of it: it adds `--no-daemon` to an interactive `codex`, `--no-leader` to `grok` and `--standalone` to OpenCode 2, and says so on stderr. It refuses to start `codex --remote`, `codex app-server proxy`, `grok --leader`, `opencode --server`, `opencode attach`, `claude --bg`, `claude agents`, `claude attach`, `claude respawn`, `claude --tmux`, `claude --desktop`, and a Codex before 0.156 while a background server is running (on Windows, always). Behind another program, such as `npx @openai/codex` or `sh -c grok`, it adds nothing and refuses until the option is there. It cannot look into scripts and aliases. It also asks for a choice about Muse Code's network sandbox. See [Claude Code](/docs/agents/claude-code), [Codex](/docs/agents/codex), [OpenCode](/docs/agents/opencode), [Grok Build](/docs/agents/grok-build) and [Muse Code](/docs/agents/muse-code).

On Windows, npm installs agents behind batch files, such as `codex.cmd`. `exec` starts the program behind a batch file of npm's directly, so its arguments arrive unchanged, whatever characters they hold. Other batch files are started through `cmd.exe` with every argument quoted, and text that `cmd.exe` would still change is refused: a line break, a double quote together with one of `& | < > ^ ( )`, and more than about 8,000 characters. A batch file that removes those quotes itself, for example with `%~1`, can still run a part of the text. The same goes for a program that starts the agent in its own way, such as `yarn run` of Yarn 1. There, give the agent text from others on standard input or in a file.

Windows takes names of variables that differ only in upper and lower case for one variable, and so does `exec` there: a `github_token` of yours does not get in the way of the placeholder in `GITHUB_TOKEN`.

The exit code is the agent's. If COMMAND cannot be started, `exec` exits 1. If the agent is killed by a signal, the exit code is 255 on Linux and macOS.

```sh
kryptcode exec --agent claude-code -- claude
kryptcode exec --agent codex -- codex
kryptcode exec --agent claude-code --lock -- claude
```

### The lock

Without `--lock`, a program that ignores the proxy settings goes around KryptCode. With it, the agent and everything it starts, shells included:

- have no network but KryptCode. There is no route for TCP, UDP or DNS, and nothing else on this machine's `localhost` is reachable except a port named with `--lock-allow-port`;
- see an empty folder in place of KryptCode's files. Only `ca.pem` and `ca-bundle.pem` are left in it, read-only;
- cannot signal or trace processes outside, `kryptcode run` among them, or read their memory;
- cannot ask programs outside, such as Docker, tmux or the desktop, to act for them.

If any part of the lock cannot be put in place, `exec` says why, exits 1, and does not start the agent. It never falls back to running without the lock. When it is on, `exec` says so on stderr, `kryptcode status` inside reports it, and `KRYPTCODE_LOCK=1` is set.

On Windows, `exec --lock` refuses. In WSL2 it works: install KryptCode and your agent inside WSL, as on Linux.

#### On Linux

The agent gets an empty `/run` and its own `/tmp`, `/var/tmp` and `/dev`, and does not see processes outside at all. It can use the Unix sockets of its own programs, wherever they are, and none of a program outside, whether that was there before or comes later. When the agent ends, everything it started ends, also what it left in the background.

It needs Linux 5.12 or later on amd64 or arm64, an ordinary user (not root), and user namespaces. Ubuntu 23.10 and later allows those only to programs with an AppArmor profile: see [Hardening](/docs/hardening#ubuntu). Most containers do not allow them at all.

What works differently inside:

- `localhost` is the agent's own. Servers it starts there can be used by the agent, not by your browser, and an editor extension that talks to the agent over `localhost` does not connect. Sign in to the agent once without the lock, or with a device code, because the browser cannot reach its sign-in page's local address.
- Start it from your project's folder. If that is below `/tmp`, that project stays; other files in `/tmp` are not visible, and what the agent writes to `/tmp` is deleted at the end.
- `sudo`, other setuid programs, snap apps and 32-bit programs do not work.
- Unix datagram sockets do not work (`EPROTONOSUPPORT`). Few programs use them, mostly to write to the system log. Stream and seqpacket sockets do.
- `connect` is made by the lock's own process 1. A program inside that asks a Unix socket who is at the other end (`SO_PEERCRED`) gets the right user, but process number 1. If a program limits its own connections with Landlock, that limit does not hold in the lock.
- Something that answers system calls itself (a seccomp listener), such as a second lock, cannot run inside, and the lock cannot start inside such a program.
- In WSL2, the drives of Windows (`/mnt/c`) are read-only, except for the folder you start the agent in. It has to be a project's folder: a whole drive, a Windows user folder, its `Documents` or `AppData`, `Program Files` and the like are refused, because Windows starts programs from there by itself. The same goes for a WSL home folder that is your Windows user folder. The `.kryptcode` folders of Windows users look empty. Windows programs, such as `code` or `powershell.exe`, do not start.
- These files are read-only if they exist: the `kryptcode` program, and files that run by themselves later (`.bashrc`, `.profile`, `.zshrc` and their relatives, `.gitconfig`, and `.ssh`, `fish`, `git`, `systemd`, `autostart` and `environment.d` settings). To let an agent work on one of them, start it in that folder itself, or in the repository that your dotfiles link to.
- The agent's own sandbox keeps working inside: checked with bubblewrap, as Claude Code's uses it, and with Codex.

#### On macOS

It uses the sandbox that is part of macOS, through `/usr/bin/sandbox-exec`. Checked on macOS 15 and 26. Before the agent starts, `exec` tries from inside the sandbox whether it holds, and refuses if it does not. The gateway must listen on `127.0.0.1`, `::1` or `localhost`, and the user must not be root.

macOS shows the environment and the command line of every program to all other programs of the same user, and no sandbox rule stops that. So KryptCode wipes the real keys from its own, and `exec --lock` refuses to start while another program shows one, and names that program. It asks the running gateway to look, because only `kryptcode run` has every key, those from the keychain included. So `kryptcode run` must be running, in the same version, before an agent starts in the lock. Set the variables with your keys only in the terminal window that runs `kryptcode run`, not in `.zshrc`.

What works differently inside:

- The agent cannot listen on a port, or reach one on `localhost`, unless you name it with `--lock-allow-port`.
- Unix sockets do not work, so neither do the ssh agent, Docker and tools that talk to a background process of their own that way.
- The keychain, `open`, AppleScript, the clipboard, Spotlight, `launchctl`, `ps`, `sudo` and other setuid programs do not work. An agent that keeps its sign-in in the keychain, as Claude Code does, needs a key through KryptCode instead.
- The agent's own sandbox does not work, because macOS does not allow one inside another. In Codex, set `sandbox_mode = "danger-full-access"` for such sessions: the lock is then what holds it.
- Programs that leave certificate checks to macOS cannot make HTTPS connections. Those built with Go before 1.27 are among them. Newer ones read `SSL_CERT_FILE`, and `gh` was checked to work.
- These are read-only: the `kryptcode` program, the shell and git files named above, and in `~/Library` the `LaunchAgents`, `Services` and similar folders and the settings (`Preferences/*.plist`).
- What the agent leaves in the background goes on after it ends, but stays in the lock.

#### Private files

Files that KryptCode must keep private have to be in the config's folder or in `home`: secrets read with `from_file`, token files and the audit log. If one is elsewhere, is reached through a symbolic link that the agent could change, or has a second hard link, `exec --lock` refuses and says which. What the lock does not cover is in the [threat model](/docs/threat-model#the-lock).

## status

Say whether this session runs behind KryptCode. Run it inside the agent, or in any shell.

```
kryptcode status [--config PATH] [--json] [--timeout DURATION]
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Only the CA certificate in this file's folder is used. The config itself is not read. |
| `--json` | `false` | Print `state`, `detail`, `fix`, `agent`, `gateway`, `locked`, `secrets`, `real_looking_vars` and `warnings` as JSON. |
| `--timeout` | `5s` | How long to wait for the gateway. |

It sends one request through the proxy that its own environment names, and accepts only an answer over TLS from the KryptCode CA. The gateway answers it itself; nothing leaves your machine. A proxy on another host is not contacted unless `KRYPTCODE_AGENT` is set.

| State | Meaning |
|---|---|
| `on` | KryptCode answered through this session's proxy and accepted its token. |
| `off` | No proxy is set, `NO_PROXY` is `*`, or the proxy is another one. |
| `down` | The session points at a gateway that does not answer, so its requests fail. |
| `unverified` | The proxy could not be confirmed: refused token, another CA, or no network in the agent's sandbox. |

It also warns about variables that look like real credentials, by name and never by value, and about settings that let some traffic around the gateway (`NO_PROXY` hosts, a different `ALL_PROXY`, tool proxy settings). The credential check goes by common key formats and names, so it can miss one or name one that is harmless.

`on` means that programs using the proxy settings go through KryptCode. It does not make KryptCode a sandbox: see the [threat model](/docs/threat-model). If the agent was started with `exec --lock`, `status` says that the lock is on. The exit code is 0 for `on` with no warnings, otherwise 1.

## why

Say which rule allows, asks about or blocks a request, before an agent sends it or after one was refused.

```
kryptcode why --agent NAME [--method METHOD] [--tool NAME | --graphql TEXT] [--json] [--config PATH] URL
```

| Flag | Default | Meaning |
|---|---|---|
| `--agent` | `$KRYPTCODE_AGENT` | The agent that sends the request. Required when `require_agent_auth` is on. |
| `--method` | `GET`, or `POST` with `--tool` or `--graphql` | HTTP method, in upper case as the gateway wants it. |
| `--tool` | none | An MCP tool to call. URL is then the MCP server's URL, or its `name` in the config. |
| `--graphql` | none | A GraphQL document to send to an endpoint under `graphql:`. |
| `--json` | `false` | Print the answer as JSON. |
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |

URL without `https://` in front is taken as https. Flags may also come after it.

The answer starts with `ALLOWED`, `ASKS FIRST` or `REFUSED`, with the `reason` an agent would get. Then come the rule that decided, with its position in the config, earlier rules for the same host that did not match and what was different (agent, method or path), and, unless the request is refused, where each secret's placeholder would be swapped or why it would not be.

```
$ kryptcode why --agent codex --method DELETE https://api.github.com/repos/me/app
REFUSED: DELETE https://api.github.com as agent codex (policy)
  Rule 3 "github-no-delete": deny DELETE to api.github.com.

This answer comes from /home/me/.kryptcode/kryptcode.yaml. A gateway that is already running uses the config it started with; restart it after a change.
```

- The request goes through the same code as in the gateway, with the network cut off. Nothing is sent, nobody is asked for approval, and nothing is written to the audit log.
- It reads the config file. A gateway that is already running uses the config it started with, and an approval answered with `a` (always) holds only in that gateway.
- It looks at the agent, method, URL, and the tool or GraphQL document you give. Headers and other bodies can still get a request refused, for example a `X-HTTP-Method-Override` header or, with `unbound_placeholder: deny`, a placeholder in the wrong place.
- For OAuth connections it says where the token would go, not whether you are signed in. `kryptcode doctor` checks that.
- It never prints a key. It does not repeat the path or query you typed, and it refuses a request that holds the real value of a secret it can see (`from_env` in this shell, `from_file`, `value`). It does not read the keychain.

The exit code is 0 for any answer, and 1 if the question could not be answered. For scripts, use `decision` in the JSON.

```sh
kryptcode why --agent codex https://api.github.com/user
kryptcode why --agent claude-code --tool notion-create-pages notion
kryptcode why --agent codex --json https://example.com | jq -r .decision
```

## refusals

List recently refused requests from the audit log, newest first, with repeats counted.

```
kryptcode refusals [--config PATH] [--agent NAME] [--limit N] [--json]
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Only `home` and `audit_log` are used from it. |
| `--agent` | every agent | Only this agent. |
| `--limit` | `20` | How many to show. |
| `--json` | `false` | Print the list as JSON. |

It reads the last 4 MB of the log. It leaves out paths and arguments, which can hold private data; those are in the log itself. Text that is not a plain name is shown as `(not a plain name)`, because hosts and tool names are chosen by whoever steers the agent.

## hook

Answer a hook of the [agent plugins](/docs/agents/plugins). The plugins run it; you do not need to.

```
kryptcode hook [--config PATH] session-start
```

It makes the same check as `status` with a 2 second limit and prints the result in the form the agent expects.

## login

Sign in to an OAuth connection in your browser.

```
kryptcode login [--config PATH] NAME
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |

NAME is an entry under `oauth:` in the config. `login` prints a link and tries to open it in your browser, then waits up to 5 minutes for the redirect to `http://127.0.0.1:PORT/callback` (PORT is `redirect_port`, or a free port). For `provider: mcp` it first finds the server's authorization server and registers a client, unless `client_id` is set. On success it saves the sign-in to `HOME/grants/NAME.json` (HOME is the config's `home`, default `~/.kryptcode`). A running `kryptcode run` picks it up without a restart. Ctrl-C cancels. See [OAUTH.md](/docs/oauth) and [MCP.md](/docs/mcp).

```sh
kryptcode login github
kryptcode login notion
```

## logout

Forget an OAuth sign-in.

```
kryptcode logout [--config PATH] NAME
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | Config file. |

`logout` asks the provider to revoke the refresh token (or the access token, if there is no refresh token) at `revoke_url`, or at the revocation endpoint found when signing in to an MCP server. Then it deletes `HOME/grants/NAME.json` (an empty `NAME.lock` next to it stays). If there is no revocation endpoint, it deletes the file and tells you to remove the app's access in the provider's settings. If revocation fails, it keeps the file so you can try again, and exits 1. A running `kryptcode run` stops using the sign-in at the next request and answers `oauth_login_needed`; no restart is needed. If NAME is not signed in, `logout` says so and exits 0.

```sh
kryptcode logout github
```

## scan

Check GitHub Actions workflows for AI agents that outsiders can steer while they hold secrets. See [SCAN.md](/docs/scan) for every rule.

```
kryptcode scan [--format text|json|sarif] [--fail-on SEVERITY|none] [--min-severity SEVERITY] [--ignore RULE,...] [--fail-on-incomplete] [--list-rules] [PATH ...]
```

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `text` | `text`, `json` or `sarif` |
| `--fail-on` | `medium` | Exit 1 if any shown finding is at least this severity; `none` never fails. |
| `--min-severity` | `low` | Hide findings below this severity. |
| `--ignore` | | Comma-separated rule ids to skip. |
| `--fail-on-incomplete` | off | Exit 2 if a file could not be read and nothing reached `--fail-on`. |
| `--list-rules` | | Print the rules and exit. |

`PATH` is a repository checkout (default `.`) or workflow files. Unlike other commands, flags may also come after paths. The scan reads local files only.

```sh
kryptcode scan --format sarif --fail-on none > kryptcode.sarif
```

## ca

Show the CA file and fingerprint.

```
kryptcode ca [--config PATH]
```

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `$KRYPTCODE_CONFIG` or `~/.kryptcode/kryptcode.yaml` | The CA is read from this file's folder. |

Prints the CA certificate path, the CA bundle path (system roots plus the KryptCode CA), the certificate's SHA-256 fingerprint and its expiry date. Fails if there is no CA (run `kryptcode init`).

```sh
kryptcode ca
```

## completion

Print a shell completion script for commands and flags.

```
kryptcode completion bash|zsh|fish
```

```sh
eval "$(kryptcode completion bash)"                          # in ~/.bashrc
eval "$(kryptcode completion zsh)"                           # in ~/.zshrc, after compinit
kryptcode completion fish > ~/.config/fish/completions/kryptcode.fish
```

## version

Print the version.

```
kryptcode version
kryptcode --version
kryptcode -v
```

Prints `kryptcode VERSION`. Other arguments are ignored.

## help

Show help.

```
kryptcode help [COMMAND]
kryptcode --help
kryptcode -h
```

With no COMMAND, prints the list of commands on stdout and exits 0. `kryptcode help COMMAND` is the same as `kryptcode COMMAND --help`. Running `kryptcode` with no command prints the list on stderr and exits 2.

---

## Environment variables

Read by the CLI:

| Variable | Used for |
|---|---|
| `KRYPTCODE_CONFIG` | Config file path when `--config` is not given. |
| `HOME` | The home folder, for `~` in the default config path and in paths in the config. On Windows the default config path uses the user profile folder. |

Read because the config names them (see [CONFIG.md](/docs/configuration)):

| Config key | Read by |
|---|---|
| `secrets[].from_env` | `run`, `check`. If it is set, `env`, `exec` and `why` look at it too, to keep the value from the agent. |
| `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_SESSION_*` | nothing. They open 1Password, so `env` and `exec` keep them from the agent. |
| `agents[].token_env` | `run`, `check`, `env`, `exec`, `doctor`, `why` |
| `oauth[].client_id_env`, `oauth[].client_secret_env` | `run`, `check`, `login`, `logout` |

## Agent environment

`env` prints these and `exec` sets them for the agent. `LISTEN` is the config's `listen`; `DIR` is the config file's folder, always as an absolute path.

| Variable | Value |
|---|---|
| `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy`, `ALL_PROXY`, `all_proxy` | `http://AGENT:TOKEN@LISTEN`, or `http://AGENT@LISTEN` for an agent without a token |
| `NO_PROXY`, `no_proxy` | `localhost,127.0.0.1,::1` |
| `NODE_EXTRA_CA_CERTS` | `DIR/ca.pem` |
| `NODE_USE_ENV_PROXY` | `1` |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CODEX_CA_CERTIFICATE` | `DIR/ca-bundle.pem`. On Windows, these paths use the short names of folders whose names have letters outside ASCII, since curl and Python cannot open the long ones. |
| `KRYPTCODE_CONFIG` | The config file, only when it is not `~/.kryptcode/kryptcode.yaml`, so that `kryptcode status` finds the right CA |
| `CURL_HOME` | Windows only: `DIR/curl`, a curl config that names `DIR/ca-bundle.pem` and checks revocation only where it can. Windows curl ignores `CURL_CA_BUNDLE` and `SSL_CERT_FILE`. Inside `exec`, curl reads this config instead of your own `.curlrc`. |
| `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`, `GIT_CONFIG_VALUE_n` | Windows only: `http.schannelUseSSLCAInfo=true` and `http.schannelCheckRevoke=false`, after any that are already set. A Git set up to use Windows' own certificate check ignores `GIT_SSL_CAINFO` without them. They switch off its check for revoked certificates, also for hosts that the agent's Git reaches without KryptCode (`NO_PROXY`, or a proxy in the Git config). |
| `KRYPTCODE_AGENT` | the agent name |
| `KRYPTCODE_LOCK` | `1`, only with `exec --lock`. On Linux, the proxy address is then `127.0.0.1` with the port of `LISTEN`. |
| each name in a secret's or OAuth connection's `export_as` | that secret's placeholder |
