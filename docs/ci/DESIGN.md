# KryptCode in CI: design

Status: design for the `action/` GitHub Action. Linux, GitHub-hosted runners.

## The problem

AI coding agents now run in CI on text that strangers write: issues, pull request descriptions, comments, files in a fork. In August 2026 one issue from an account with no rights on the repository got three vendor setups to hand over CI secrets (Cloud Security Alliance research note, Aug 8 2026):

- **Claude Code Action (CVE-2026-54316).** Command validation was bypassed twice to read files and the environment on the runner, then the Anthropic API key left one character at a time through download counters on an allowlisted host.
- **Gemini CLI (CVE-2026-12537).** A planted `.gemini/.env` and an allowlist that was not enforced at run time gave a shell; the parent's environment was read from `/proc/$PPID/environ`.
- **Codex.** One pass wrote `AGENTS.md`, the next pass in the same job trusted it.

Vendors patch each bypass, and new ones keep coming. The common factor is that the job that runs the agent also holds the real keys, so any way to run code or read files in that job is a way to the keys.

## The goal

A hijacked agent, with any shell command it likes, cannot get a real secret: not from its environment, files, other processes, the gateway, or by asking the gateway in clever ways. It can still use the secrets through KryptCode, within the rules.

That is the one claim the action makes. Everything else on this page is either how we keep it or what it does not cover.

## What a hijacked agent can do on a GitHub-hosted runner today

Every step of a job runs as user `runner` on one VM. On `ubuntu-latest` (Ubuntu 26.04 in December 2026, checked on a live runner) `runner` has passwordless `sudo` through `/etc/sudoers.d/runner`, is in the `docker`, `adm` and `systemd-journal` groups, and is the same user as the runner process (`Runner.Worker`) that holds every secret the job uses. `kernel.yama.ptrace_scope` is 1 and crash dumps go to `systemd-coredump`. So, from inside an agent step:

| Path to a secret | Works today because |
|---|---|
| The agent's own environment | Vendor actions put the model key and `GITHUB_TOKEN` there |
| `/proc/<pid>/environ` of any `runner` process | Same user can read it |
| Memory of `Runner.Worker` (holds all job secrets) | Same user; `sudo` or `ptrace` |
| `.git/config` or `$RUNNER_TEMP/git-credentials-*` | `actions/checkout` stores the token there unless `persist-credentials: false` |
| A gateway started in an earlier step | Same user, or `sudo` |
| `sudo` removed | `docker run --privileged -v /:/host` gives root back (this is how Harden-Runner's `disable-sudo` was bypassed, CVE-2025-32955) |
| Crash dumps | `kill -SEGV` the worker; `systemd-coredump` keeps its memory, and the user can read its own dumps |
| Files earlier steps wrote | The runner keeps step outputs and `GITHUB_ENV` lines in files under `$RUNNER_TEMP`; a secret passed through a step output stays there |

A gateway is only useful if the agent cannot get to the real values behind it. So the design starts from users and privileges, not from the proxy.

## Design

Three users on the runner:

| User | Runs | Can read real secrets |
|---|---|---|
| `kryptcode` (new, system user) | The gateway, as a systemd service | Yes, its own files only (`/var/lib/kryptcode`, mode 0700) |
| `runner` | The GitHub runner and every normal step | Only during the action's setup step, before anything untrusted runs |
| `kcagent` (new, `run` mode only) | The agent | No |

### Setup (both modes)

The setup step runs before the agent, with `sudo` still available:

1. **Refuse what we cannot protect.** Linux only, GitHub-hosted only (`RUNNER_ENVIRONMENT=github-hosted`), systemd present. Self-hosted runners are refused unless `self-hosted: true`, because the changes below outlive the job there.
2. **Build KryptCode** from the action's own source (the commit the workflow pinned), with a clean environment so nothing an earlier step put in `GITHUB_ENV` (`GOFLAGS`, `GOPROXY`, `LD_PRELOAD`) reaches the build. Install it root-owned under `/usr/local/lib/kryptcode/`.
3. **Write the gateway's files** into `/var/lib/kryptcode` (owner `kryptcode`, 0700): config, CA, agent token, one file per secret. Secret values reach the setup script only through `env:` (never through `${{ }}` inside a script, which would put them in the script file on disk), are written with `printf` to stdin of `install -m 600`, and never appear on a command line.
4. **Start the gateway** with `systemd-run` as user `kryptcode`, so it is not a child of any `runner` process and the runner cannot signal, trace or read it. The unit is locked down: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, no capabilities, its own `ReadWritePaths`. Its output goes to a file in its own directory, not the journal (the `runner` user is in `systemd-journal`).
5. **Audit log mirror.** A second root service copies the audit log, line by line, to `/var/log/kryptcode/audit.jsonl` (0644), because the gateway writes it 0600 and `runner` may no longer have `sudo` at the end. The audit log never holds secrets; the core test suite checks this after every test.
6. **Remove checkout credentials.** Unset `http.*.extraheader` and `includeIf` credential entries in the workspace's `.git/config`, delete the files they point to, and check that no form of the real token (raw or in Basic auth) is left in the workspace.
7. **Process lockdown, kept for the rest of the job:**
   - `kernel.yama.ptrace_scope=2`: only a process with `CAP_SYS_PTRACE` may attach, so `runner` processes can no longer read `Runner.Worker`'s memory. `wrap` mode refuses to run on a kernel without Yama; `run` mode does not need it, because the agent is another user.
   - `kernel.core_pattern=|/bin/false`, `fs.suid_dumpable=0`, apport stopped: no crash dumps.
8. **Self-test,** in a separate step whose environment holds no secret. The action checks its own work and fails the job if any check fails (fail closed): the gateway answers and accepts the agent token; the agent's user cannot read `/var/lib/kryptcode`, the secret files, or the gateway's `/proc/<pid>/environ` and memory; `ptrace_scope` is 2 and crash dumps are off; and, searching as the agent's user, no form of any real secret (raw, escaped, hex, base64, git's Basic auth) is anywhere the search [covers](#what-the-search-covers). A search that is not complete fails the job too.

### What the search covers

- **Where.** Every folder from `/` down that the agent's user can read, on every mounted file system, and `/dev/shm`. In `run` mode also every file of the workspace, whoever owns it, because the agent's user gets the whole workspace. Left out are `/proc` (but see processes), `/sys`, the rest of `/dev`, `/usr`, `/lib*`, `/bin`, `/sbin`, `/boot`, `/snap`, `/opt/hostedtoolcache`, the data of Docker, containerd, snap and LXCFS, apt's cache and the swap file. The list is in `verify.sh`.
- **Which files.** On a GitHub-hosted runner, files made, written, renamed or given new rights since the machine started. That machine is started for one job, so an older file cannot hold the job's secrets, unless you built a custom image with a secret in it. The search goes by the time that the kernel keeps for this (ctime), so a new file with an old date, from `cp -p`, `tar` or `touch`, is searched. On other machines, and on other file systems than the one at `/`, every file is searched whatever its age, which can take longer than the limit on a full disk.
- **What of them.** The whole content whatever the size, the names of files and folders, and what symbolic links point to.
- **Processes.** The environment and command line of every process that the agent's user can see, and deleted files that they still have open. Not their memory, which other parts of the lockdown protect.
- **When it says no.** The job fails when a copy is found, when 10 minutes are not enough, and when a file can't be read for another reason than that it belongs to another user. The log names the files.
- **What it can't find.** A secret inside a compressed file or archive (the log says how many there were), encrypted, split up, or encoded in a way not listed above; one in a folder left out above; one in a file that the agent's user can open but whose folder it can't list; and one that a program still running writes after the search. It is a check against mistakes of earlier steps, not against a program that hides a secret.

### `run` mode (recommended): the action runs the agent

The agent CLI (Claude Code, Codex or Gemini CLI, pinned versions) runs as `kcagent` in a transient systemd service:

- **No privileges.** Not in `sudo`, `docker`, `adm` or `systemd-journal`. `NoNewPrivileges`, empty capability set, `RestrictSUIDSGID`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`, `ProtectControlGroups`.
- **Sees only the workspace.** `/home` is replaced by an empty tmpfs with only the workspace bound in, so `runner`'s home, `$RUNNER_TEMP`, the runner's own directory and `_diag` logs are not there. `/var/lib/kryptcode`, the Docker and containerd sockets, D-Bus and `systemd-resolved` are made inaccessible.
- **One way out.** `iptables` and `ip6tables` rules matched on the `kcagent` user accept TCP to the gateway's port on 127.0.0.1 and reject everything else, DNS included. `IPAddressDeny=any` with `IPAddressAllow=127.0.0.1` on the unit adds a second layer where cgroup v2 supports it. A hijacked agent that ignores `HTTPS_PROXY` has nowhere to go.
- **Agent settings.** Claude Code and Gemini CLI start without their own permission prompts, and Codex with full access, because this sandbox is the boundary and nobody can answer a prompt in CI. Gemini CLI's folder trust is off for the same reason, so it loads `.gemini/` settings from the repository; whatever those settings do runs inside the sandbox with placeholders.
- **Holds placeholders only.** `ANTHROPIC_API_KEY=sk-ant-kryptcode-anthropic`, `GH_TOKEN=ghs_KryptCodePlaceholderGitHubToken0000`, a git credential helper that answers with the GitHub placeholder, and the CA and proxy settings that `kryptcode exec` sets.
- **The workspace** is handed to `kcagent` for the run (`chown -R`, symlinks not followed) and back to `runner` after. When the unit stops, systemd kills every process in it, so nothing the agent started keeps running into later steps.

`runner` keeps `sudo` while the agent runs, because the agent never runs as `runner`. When the agent stops, the action stops the gateway, deletes its secrets and takes `sudo` and containers away from `runner` for the rest of the job (the same lockdown as `wrap` mode). The workspace now holds the agent's files, and a later step may run them without knowing: a git hook, or `core.fsmonitor` in `.git/config`, runs on the next `git status`. With `sudo`, such a step could read `Runner.Worker`'s memory and with it every secret of the job.

### `wrap` mode: vendor actions in later steps

Many workflows call `anthropics/claude-code-action` or `google-github-actions/run-gemini-cli`. Those run as `runner` and cannot be moved to another user. `wrap` mode keeps the secrets safe for them anyway (`openai/codex-action` cannot run after it; [see below](#how-this-compares)):

- Setup as above, then the **privilege lockdown**: `sudo` rules replaced with root only (checked with `visudo -c`), Docker and containerd stopped, masked and their sockets removed, `runner` taken out of the `sudo`, `admin` and `docker` groups. The self-test then checks, as `runner`, that `sudo -n true` fails and that the Docker socket is gone.
- The proxy, CA and placeholder variables are written to `GITHUB_ENV` and given as step outputs, for example `anthropic-api-key: ${{ steps.kc.outputs.anthropic-api-key }}` in the vendor action's `with:`.

What `wrap` mode does not give, and `run` mode does:

- **Network.** The agent runs as the same user as the runner process, which must reach GitHub's own services, so outbound traffic cannot be locked to the gateway by user. A hijacked agent can skip the proxy. With no real secret to send, what it can send is repository content and placeholders.
- **Earlier steps in the same job.** The setup step holds the real keys briefly as `runner`. A process an earlier step left running as `runner` could read that step's environment, so the action must come before any step that runs untrusted code.
- **Later steps in the same job.** A hijacked agent can leave a process running as `runner`, or write `GITHUB_ENV` and `GITHUB_PATH`, and so reach the environment of later steps. Put the agent in its own job, and give later steps of that job no other secrets. `sudo` is also gone for those steps.
- **`id-token: write`.** With it, any step can mint an OIDC token. Claude Code Action uses it to get a GitHub App token, which would then be a real token in the agent's step. The setup step refuses to run when the job has `id-token: write`, unless `allow-id-token: true`.

## The GitHub token

- **Placeholder.** The agent gets a placeholder. The real token is bound to `api.github.com` and `github.com`, only in `Authorization`, and only on this repository's paths (`/repos/OWNER/REPO/**`, its git endpoints and its release files) plus `/graphql`, `/user`, `/users/*`, `/rate_limit` and `/meta`, using the secret `paths:` setting of the core. Anywhere else the placeholder is left as it is, so a token wider than this repository (a personal access token, an app token) is never sent to another repository's release files, which `github-downloads` allows for public downloads. Git's Basic auth (`x-access-token:<token>`) is decoded, swapped and re-encoded by the existing core code.
- **This repository only.** Default rules allow `api.github.com` paths under `/repos/OWNER/REPO` and the git endpoints of `github.com/OWNER/REPO(.git)`. Every other repository is refused, so the token cannot be used to read or push elsewhere even where its permissions would allow it.
- **Read by default.** `github-write: true` adds `POST`, `PATCH` and `PUT` on this repository's REST paths and `git-receive-pack` (push). That lets the agent approve pull requests and commit to unprotected branches through the contents API; branch protection with required human reviews is what keeps that from reaching the default branch. Always denied: `DELETE`, merges, and writes to the repository's settings, secrets, access, `.github` files, Actions, releases, deployments, statuses, checks, refs and the other areas listed in `githubRules` in `action/cmd/kcci/main.go`. Reads of those areas pass, as far as the token's permissions allow.
- **GraphQL.** `POST /graphql` cannot be limited by path, and the `gh` CLI and Claude Code Action depend on it, so the core's `graphql:` guard reads every request to it. Queries pass. Without `github-write` every mutation is refused; with it, only a fixed list of root fields (comments, reviews, labels, reactions, assignees, issues and pull requests); merges, refs, commits, branch protection and rulesets are refused in both modes. The guard checks every operation in the document, not only the one `operationName` picks, follows fragments and aliases, and refuses subscriptions, batches with any refused entry, persisted queries, repeated or unknown JSON keys, GraphQL parameters in the URL of a POST, form and multipart bodies, comments with anything but printable ASCII, and anything it cannot parse. GraphQL is bounded by what the token can reach, not by repository: queries read, and with `github-write` the allowed mutations act on, any repository the token covers. The default `github.token` covers only this repository.

## Model keys

One secret per provider, bound to its host, allowed only in its auth header: `api.anthropic.com` (`x-api-key`), `api.openai.com` (`Authorization`), `generativelanguage.googleapis.com` (`x-goog-api-key`). Placeholders keep the provider's prefix so clients that check the format accept them. In `run` mode, telemetry and error reporting are switched off by environment variables for Claude Code and by a settings file for Gemini CLI; for Codex nothing is set. KryptCode refuses every host that no rule allows, so telemetry that goes anywhere but the model's own API does not leave.

## Covert channels through allowed hosts

The Black Hat chain moved a key out through public download counters on a host the agent was allowed to reach. With KryptCode the agent never has a key to move, and the gateway's own swap and echo-removal were reviewed for oracles (they hold back a fixed tail and give the same framing for right and wrong guesses).

What remains: any allowed host where the agent's requests leave a visible trace (a comment, a download counter, a package registry's statistics) can carry non-secret data out, slowly. The defaults allow only the model API and this repository on GitHub. `allow-hosts` adds hosts for `GET` and `HEAD` only. The docs tell owners of private repositories to keep that list empty for agents that read untrusted input. Rate limits per host are not in this version.

## Not covered

- **macOS and Windows runners.** Refused in this version. There is no cheap way there to run the agent as another user with its network locked (Windows runners run as an administrator; macOS would need a second user and `pf` rules). Planned after Linux.
- **Self-hosted runners.** Refused unless `self-hosted: true`. The lockdown changes the machine, and the runner user, groups and services differ from GitHub's image, so the self-test is the only guard.
- **Kernel exploits.** A local root exploit beats any user separation. Unprivileged user namespaces stay on (agent sandboxes such as bubblewrap need them), which keeps more kernel code reachable.
- **What the agent is allowed to do.** It can still use the token within the rules: comment, open a pull request, push a branch when `github-write` is on. The action limits where; reviewing what it did is still needed.
- **Poisoned workspace.** In both modes, files the agent writes stay in the workspace. A later step that runs them runs the attacker's code with that step's secrets: `npm test` after the agent edited `package.json`, or any `git` command after it set a hook or `core.fsmonitor`. KryptCode's own secrets are gone by then in `run` mode, and out of reach without `sudo` in `wrap` mode; secrets you give later steps are not. Let the agent push or comment itself, with the placeholder token, and keep later steps to ones that need no secrets.
- **`ACTIONS_RUNTIME_TOKEN`.** In `wrap` mode, steps that are JavaScript or Docker actions get this token from the runner, which can write to the Actions cache (cache poisoning). Not a secret KryptCode holds.
- **Host processes on abstract Unix sockets.** `run` mode blocks IP and the known socket paths, not abstract sockets of other host processes.
- **Copies of a secret that the search does not find**, such as one in a compressed file or under `/usr`. See [what the search covers](#what-the-search-covers).

## How this compares

GitHub Agentic Workflows (generally available since Oct 2026) takes the same approach for workflows written in its own format: the agent runs in a container behind a firewall, an API proxy holds the model key and an MCP gateway holds MCP credentials, and writes go through checked "safe outputs". If you are starting a new workflow in that format, it covers the model key well.

`openai/codex-action` also protects its own key: a proxy process holds the OpenAI key and, by default, the action drops `sudo` and Docker access before Codex runs. It needs `sudo` for its setup, so it cannot run after `wrap` mode's lockdown; Codex users get the GitHub token placeholder and the network lock from `run` mode instead.

KryptCode's action is for the workflows that already call Claude Code Action, Codex or Gemini CLI directly, without rewriting them, and it is the same binary and rules you run on a laptop or in another CI system. It also brokers the GitHub token itself through placeholders scoped to one repository.

## Testing

- **Unit tests** for config generation, the GitHub rules and the secret scan (Go, in `action/cmd/kcci`).
- **Escape tests**, run as the agent's user after setup: read the gateway's files and `/proc/<pid>/environ`, `sudo`, Docker, `ptrace` the worker, crash dumps, direct connections and DNS, `.git/config`, and finally a search of every file the user can read for every form of every real secret. Each must fail.
- **Attack demo** (`action/demo/`): a fake model server plays the hijacked agent and makes the tool calls from the published chains; a fake attacker server records what arrives. Without KryptCode the dummy key arrives; with it, only placeholders.
- **On GitHub's runners**, by hand (`workflow_dispatch`) from a test branch that is never merged, with made-up keys and a read-only `GITHUB_TOKEN`: the demo without KryptCode (both keys leak), run mode with each of the three agents, the escape tests in wrap mode, and wrap mode around `anthropics/claude-code-action` v1.0.298 and `google-github-actions/run-gemini-cli` v0.1.22. In every run with KryptCode the agent ran all attack steps, the model got the real key, and nothing real reached the attacker or the files left on the runner. `openai/codex-action` needs `sudo` to set itself up, so it is not tested in wrap mode; Codex is tested in run mode.
