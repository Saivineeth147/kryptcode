---
title: "Changelog"
description: "Every notable change to KryptCode."
source: "CHANGELOG.md"
---
All notable changes to KryptCode are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.1] - 2026-12-24

### Security

- Windows: `kryptcode exec` did not protect the arguments of an agent that is installed as a batch file, which is how npm installs Codex, Claude Code, Grok and Copilot. `&`, `|`, `<`, `>`, `^` and `%NAME%` in them changed the text, and a part of it could run as a command of yours, outside the agent and its questions. This matters when the text comes from someone else, such as an issue that a script passes to `codex exec`. What you type inside the agent was never affected. `exec` now starts the program behind npm's batch files directly, so arguments arrive unchanged. Other batch files are started through `cmd.exe` with every argument quoted, and text that `cmd.exe` would still change is refused. A batch file that removes those quotes itself, for example with `%~1`, can still run a part of the text, so give text from others on standard input or in a file there. Versions 0.5.0 and earlier are affected, on Windows only.
- `kryptcode exec` did not keep two agents out of a background process of theirs that all sessions share. When that process had been started without KryptCode, the session used your real key and none of the rules: OpenCode 2 in every session, and Claude Code with `claude --bg`, `claude agents`, `claude attach` and `claude respawn`. The same happened with `claude --worktree --tmux` when a tmux server was already running. `exec` now starts OpenCode 2 with `--standalone`, and refuses the others. Not affected: OpenCode 1, and `exec --lock`.
- `kryptcode logout` did not last while `kryptcode run` was running, for a provider that gives a new refresh token each time and has no revocation endpoint, such as a GitHub App: the next refresh wrote the sign-in back. A new `login` could be overwritten the same way. A running `kryptcode run` now follows both at the next request.
- A secret whose `hosts`, or an OAuth connection whose `resource_hosts`, said `*:443` (or another port), `*.com` or `*.co.uk` could go to servers that anyone can set up. Only the plain `*` was refused. Now all of these are, and KryptCode warns about a wildcard over a hosting service, such as `*.vercel.app` or `*.amazonaws.com`.
- Windows: a KryptCode folder outside your user folder, such as `C:\kryptcode`, could be read and changed by every account of the PC, the CA key and agent tokens included. KryptCode now makes its files and folders for your account only, closes the ones that older versions left open, and refuses a key file that all accounts can read. See [File rights on Windows](/docs/cli#file-rights-on-windows).
- Python library, with LiteLLM's secret manager: a key that KryptCode does not know, or any key while KryptCode could not be reached, was read from the environment by LiteLLM itself and used. It now gets an invalid value instead.
- Windows: a real key in a variable whose name differs only in upper and lower case from one that KryptCode sets (`openai_api_key` next to the placeholder in `OPENAI_API_KEY`) reached the agent in its place. `env`, `exec` and the client libraries now compare names as Windows does. Keys that KryptCode itself manages were found by their value before too, except by the Python library, which passed them on to child processes when the name was not in upper case.
- Python library, with Google ADK before 2.8.0: in an app that was not started with `kryptcode exec`, `gemini` did not use KryptCode. Those versions drop the client they are given and make their own, which takes a real key from the environment if there is one. They are now refused.
- The strict example `hardened.yaml` let an agent `git push` to any repository on github.com, with whatever credentials it found. Now it can only clone and fetch there.
- `kryptcode exec --lock` left files such as `.bashrc` and `.gitconfig`, which run by themselves later, open to an agent that was started in a folder above them (`/`, `/home`, `~/.config`). They are read-only there too now.
- GitHub Action: the search for copies of the secrets left out files written more than a minute before the action's own step, files with an old date (`cp -p`, `tar`) and files over 256 MB, and still said it was complete. It now reads everything that changed since the runner started, whatever the size, and also file names, links, `/dev/shm` and, in `run` mode, files in the workspace that only another user could read. The job fails when a part could not be searched. See [what it covers](https://github.com/Saivineeth147/kryptcode/blob/main/docs/ci/DESIGN.md#what-the-search-covers).
- The container example let the agent reach services on the Docker host. Take the new `examples/docker/compose.yaml`, or add the `driver_opts` lines of its `agents` network to yours.

### Changed

- `kryptcode init` makes a new CA when the old one has expired or one of its two files is missing. `run` does not start with such a CA, and warns 30 days before it ends.
- `kryptcode exec --lock` in WSL2: the drives of Windows are read-only for the agent, except for the folder it starts in, and `.kryptcode` folders on them are hidden. A start in a folder from which Windows runs programs by itself, such as a whole drive or your Windows user folder, is refused.
- `kryptcode exec` refuses `opencode --server`, `opencode attach`, `claude --bg`, `claude agents`, `claude attach`, `claude respawn`, `claude --tmux` and `claude --desktop`, which work with the keys of another process.
- Signing in to an MCP server needs an authorization server that says it supports PKCE with S256, as the MCP rules demand. One that says nothing was accepted before.
- Windows: `init` makes nothing new on a FAT32 or exFAT drive, which keeps no file rights. A set-up that is already there goes on working, with a warning.
- `kryptcode login` and `logout` need only the variables of their own connection.
- `check` and `run` warn about an MCP server or OAuth resource on `localhost`: agents reach it without KryptCode, so its rules do not apply. `check` shows the names of MCP tool rules.
- Every refusal says `"error": "blocked by kryptcode"`, with the cause under `detail`. Two kinds had another text.
- An OAuth placeholder inside `Authorization: Basic` is listed under `unbound_placeholders` in the audit log. It was never swapped, but was listed as used.
- GitHub Action: with `github-write`, more repository settings are refused (topics, interaction limits, security settings, imports, security advisories and others).
- `kryptcode scan` reports, as low, model calls without tools (such as `actions/ai-inference` and PR-Agent) that anyone can start or whose prompt holds outsiders' text. It also finds `allow-bots: true` on issues, Aider's `--yes`, OpenCode's `--auto`, Cursor's `--force`, and Gemini CLI settings that allow every shell command.
- `kryptcode scan` finds options that turn off an agent's limits however they are written: in quotes, in lists, after a `${{ }}` or a prompt of several lines, or through a variable. It names every local action, script or called workflow that it could not read, and then does not say "No problems found".
- `kryptcode scan --format sarif` lists what could not be read as notifications of the run, and with `json` or `sarif` a warning on stderr gives the number. Workflows that use the scan today need no change: findings, alerts and the exit status stay the same. The new `--fail-on-incomplete` exits 2 when something could not be read.
- Python library: `chat_anthropic` needs langchain-anthropic 1.7.13 (Python 3.11) and says so.
- Both libraries no longer accept versions of other packages with known security flaws that affect them. TypeScript: undici from 6.29.1 or 7.30.1, `@modelcontextprotocol/sdk` from 1.32, `@anthropic-ai/claude-agent-sdk` from 0.3.251. Python extras: `litellm` from 1.101.3, `mcp` from 1.30, `claude-agent-sdk` from 0.2.148, `google-adk` from 2.8, `pydantic-ai-slim` from 1.107.7, `langchain-openai` from 1.1.14.

### Fixed

- With `kryptcode run` started by a service manager (standard input is `/dev/null`), `ask` rules printed a question nobody could answer. They are now refused at once with `needs_approval`, and `run` says so when it starts.
- With a relative `--config` or `KRYPTCODE_CONFIG`, agents lost trust in the CA when they changed folder.
- `kryptcode help --help` crashed.
- `doctor` took any web server on KryptCode's port for KryptCode. `run` and `doctor` say when the system has no list of CAs.
- `init --config` and `check` print commands that name the config, and `status` takes `localhost.` for this machine.
- Windows: agents started at the same moment for the first time, or while a virus scanner held a file, could fail with `Access is denied`.
- Key and token files saved by Notepad or Windows PowerShell work: a byte order mark at the start was taken for a part of the key, and UTF-16, which PowerShell's `>` writes, was refused.
- Windows: Git did not trust the KryptCode CA when it was set up to use Windows' own certificate check (Schannel).
- Windows: curl, and in some languages Python, did not trust the KryptCode CA when the path to KryptCode's folder has letters outside ASCII, such as in the user's name.
- Python library on Windows: it did not find the CA when the path to KryptCode's folder has letters outside ASCII, such as in the user's name.
- Windows: `~\` at the start of a path in the config means the home folder, as `~/` does.
- Windows: text with line breaks, or longer than about 8,000 characters, reaches an agent that npm installed. It was cut off at the first line break.
- TypeScript library: it loads on every Node version from 20.19 (undici 8 is no longer installed), and `denial(err)` gives the rule and the audit id for errors of the AI SDK, OpenAI, LangChain.js and the OpenAI Agents SDK.
- Python library: `gemini` and `genai_client` no longer fail when the package `httpx2` is not installed, and `client_factory` (MCP) and `http_client` (Pydantic AI) use the HTTP package that the installed version of the SDK works with.
- Both libraries: no warning about variables that are set to nothing, such as `npm_config_noproxy` under `npm run`.
- Repo checker: a local action behind a symbolic link or in a submodule, or a workflow called from another repository, is listed as not checked, and the result is not shown as complete.
- Repo checker: it follows local actions in the main folder (`uses: ./`) and in every way of writing them, like the command.
- Container example: programs that use Node's own `fetch` have a network.
- `install.sh` says when `awk` is missing, and what to do about `PATH` in other shells.
- Docs: how to give Codex an OpenAI key through KryptCode, how to run OpenClaw as a service, what each agent's background sessions do, every refusal code and audit note, and the oldest supported systems.

## [0.5.0] - 2026-12-24

### Security

- A server that echoed a secret and paused for more than 50 ms in the middle of it, or broke off there, showed the agent the start of the secret, which could be all but its last character. This needs a host that the secret is bound to and that echoes it. Nothing of it goes out during a pause now, or when an answer breaks off, unless the answer has no length and so looks complete: see [the threat model](/docs/threat-model#what-kryptcode-does-not-do-yet), also for hosts that cut their echo short. Events in a stream arrive without the 50 ms wait.
- `kryptcode login` started the browser with your real keys in its environment, where they stayed for as long as the browser ran. It now leaves them out.

### Added

- `kryptcode exec --lock` (Linux and macOS): the operating system keeps the agent behind KryptCode, even one with a full shell. Its only network is KryptCode, and it cannot read KryptCode's files, or the memory of any process outside. If the lock cannot be put in place, the agent is not started. `--lock-allow-port` lets it reach a port on this machine too. Off by default; without it, `exec` works as before. See [docs/HARDENING.md](/docs/hardening).
- On macOS, KryptCode wipes its real keys from the environment that the system shows to other programs, and `exec --lock` starts no agent while another program shows one. It asks `kryptcode run`, which must be running.
- `kryptcode status` says when the lock is on (`locked` in JSON).
- `from_keychain` on a secret: `kryptcode run` reads the key from the macOS keychain when it starts, so it is in no file and no environment variable. See [docs/CONFIG.md](/docs/configuration#keys-from-the-macos-keychain), also for what this does not protect against.
- `kryptcode why URL`: says which rule allows, asks about or blocks a request, for an agent, method, MCP tool or GraphQL document, and which secrets it would carry. It uses the gateway's own checks and sends nothing.
- A one-line installer for Windows: `irm https://kryptcode.com/install.ps1 | iex`.
- Installs with Scoop: `scoop install https://kryptcode.com/scoop/kryptcode.json`.
- `install.sh` offers to run `kryptcode init` after a first install, says how to fix `PATH` in your own shell, warns when another copy comes first on `PATH`, and installs the Arm program from a Rosetta shell.

### Changed

- `kryptcode env` and `kryptcode exec` no longer pass `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN` and `OP_SESSION_*` to the agent: they open 1Password. They say so on stderr. To give an agent such a token on purpose, start it without `exec`: see [docs/CLI.md](/docs/cli#exec).

### Fixed

- `kryptcode scan` named a different variable from run to run when several held the same secret. The same files now give the same report every time.
- `install.sh` shows cosign's own message, tells a signature it could not check from a bad one, and takes `--no-cosign` for networks that cannot reach Sigstore. A relative `--dir` works with `CDPATH` set.
- `kryptcode init` on Windows shows the start command for PowerShell.

## [0.4.1] - 2026-12-22

### Added

- `kryptcode scan` marks findings that depend on settings the files don't show (environment reviewers, repository variables, an unknown repository name, an unreadable gate script) as unclear: `"certainty": "unclear"` in JSON, a note in SARIF, a section of their own in text. They never change the exit status.
- `scan.Options` with the repository's name, and `RepoWith`, `FilesWith` and `MemoryWith` to pass it. `Repo` reads it from the `origin` remote.

- A directory edition of the plugin (`plugins/kryptcode-directory`), for plugin directories that take no hooks: the status, refusals and scan skills, without the check at the start of a session. Installing from this repository still gives the full plugin.

### Fixed

- `kryptcode scan` reported many agents as open to anyone when they were not: it now follows GitHub Agentic Workflows role checks through `needs:` (also for jobs that use `always()` with a result test), reads `roles:` under `on:`, skips compiled lock files whose first comment line is long, judges `workflow_run` by the workflows it follows, and counts user-id allowlists, merged pull requests, `github.repository` tests and permission lookups in gate scripts as checks.
- `kryptcode scan` no longer counts keys held by a proxy the agent can't read (codex-action's default strategy, a gh-aw firewall's `--exclude-env`, model calls with no tools) or `copilot-requests: write` as reachable. Where proof of a gate or a proxy is missing, the finding is unclear rather than dropped: agents run as another user, agents started by a dispatch from a job outsiders can start, gate scripts that don't call a permission lookup.
- `kryptcode scan` follows dispatches from jobs outsiders can start to the workflows they start, in every common form (`gh workflow run`, the REST endpoints through `gh api` or `curl`, `actions/github-script` or a repository script, dispatch actions), and reports them as unclear. A dispatch it sees but can't read leads to every workflow that listens.
- `kryptcode scan` no longer takes a test on the issue's or pull request's author as a check on comment and review events, where someone else is acting.
- `kryptcode scan` follows a needed job's permission check into a job that runs on `!failure()`, and no longer takes a gate that only skips the needed job as a check there. It reads `gh` flags before `workflow run` (`gh --repo "$GITHUB_REPOSITORY" workflow run`), and treats `peter-evans/slash-command-dispatch` with a permission set at run time as a dispatch that may let anyone in.
- `kryptcode scan` no longer counts a permission check that doesn't stop its job when it fails: one marked `continue-on-error`, followed by `|| true` or `exit 0`, a `grep -q` after `set +e`, or one in front of an agent step that runs with `always()`. A check in a job marked `continue-on-error`, one whose `continue-on-error` is set at run time, and a gate script that catches the lookup's error are reported as unclear.
- `kryptcode scan` counts a permission lookup as a check only where the stop is tied to the permission value: a non-zero `exit` in the branch that runs for outsiders (including `[ "$p" != admin ] && exit 1` and `case` arms), a failing `grep -q` or test under `bash -e`, `setFailed` or a `throw` in that branch, or an output written as `true` only when the check passes and tested with `== 'true'`. An exit when the lookup call itself fails, a stop in the wrong branch, an output that starts as `true`, and tests such as `!= 'false'` are reported as unclear instead of counted.
- `kryptcode scan` follows same-repository references written with `$/` (reusable workflows and local actions) like `./`.
- `kryptcode scan` no longer reads agent names inside quoted text, HTML entities, assignments, `command -v` lookups or case patterns as agent runs.

## [0.4.0] - 2026-12-22

### Added

- A plugin for Claude Code, Codex, Grok Build, Muse Code and GitHub Copilot CLI (`plugins/kryptcode`, installed from this repository) that says whether a session really runs behind KryptCode, with skills for status, refusals, scan and how to start. See [docs/agents/plugins.md](/docs/agents/plugins).
- `kryptcode status`: says whether the session it runs in goes through KryptCode, checked with the gateway itself, and names variables that look like real credentials.
- `kryptcode refusals`: lists recently refused requests from the audit log.
- `kryptcode hook session-start`, which the plugin runs.
- `grok`, `muse` and `copilot` agents in the starter config and in `kryptcode init`.

### Changed

- `exec` refuses `codex --remote`, `codex app-server proxy`, `grok --leader`, and Muse Code without a choice about its network sandbox. It also refuses Codex and Grok behind another program (`npx codex`, `sh -c codex`) unless the option it would have added is there. Each message says what to do.
- `exec` and `env` set `KRYPTCODE_CONFIG` for the agent when the config is not in the default place, so that `kryptcode status` checks against the right CA.

### Security

- `kryptcode exec --agent codex -- codex` did not protect a session when a Codex background server started without KryptCode was already running: the Codex interface joined that server and ran with its environment, real keys included, and none of the rules. This was the documented way to start Codex. `exec` now adds `--no-daemon`, and refuses a start that it cannot make safe. With 0.3.0 or older, start `codex --no-daemon`. `codex exec` is not affected.
- `kryptcode exec` keeps Grok Build out of leader mode the same way.

## [0.3.0] - 2026-12-21

### Added

- `kryptcode scan`: checks GitHub Actions workflows for AI agents (Claude Code, Codex, Gemini CLI and others) that outsiders can start or steer while they hold secrets, follows local composite actions and reusable workflows, and prints text, JSON or SARIF. See [docs/SCAN.md](/docs/scan).
- `graphql:` reads requests to a GraphQL endpoint and lets queries through but only the mutations you list. Anything it cannot read for certain is refused.
- `paths:` on a secret limits it to some paths of its hosts; elsewhere the placeholder is left as it is.
- GitHub Action `Saivineeth147/kryptcode/action` for running Claude Code, Codex or Gemini CLI in GitHub Actions with placeholders instead of real API keys and GitHub tokens. Run mode starts the agent itself as a separate user whose only way out is KryptCode; wrap mode hands placeholders to a vendor action such as `anthropics/claude-code-action`. Runs on Linux runners hosted by GitHub; macOS and Windows runners are not supported yet. See [action/README.md](https://github.com/Saivineeth147/kryptcode/blob/main/action/README.md).
- Client libraries for Python and TypeScript that set up agent frameworks (OpenAI, Anthropic, LangChain, the Claude Agent SDK, MCP and others) to use placeholders from `kryptcode env`. Not on PyPI or npm yet: the Python library installs from this repository at a release tag, the TypeScript library from the package file attached to a GitHub release. See [sdk/README.md](https://github.com/Saivineeth147/kryptcode/blob/main/sdk/README.md).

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

### Changed

- Renamed from Tollgate, its working name, to KryptCode.

### Fixed

- Path segments such as `..;x`, `.;` and `;x` are refused as `ambiguous_path`: Java servers read `..;` as `..`, so such a path could pass a path rule or a path-limited secret and name another resource there.
- npm scoped packages (`/@scope%2fname`) were refused as `ambiguous_path` on every host; an encoded slash alone now passes on hosts where no rule, MCP server, GraphQL guard or path-limited secret looks at the path. Dot segments, double encoding and other encoded separators are still refused everywhere.
- `kryptcode exec` now also removes agent tokens (`token_env`) and OAuth client secrets (`client_secret_env`) from the agent's environment, not only `from_env` secrets.
- `env`, `exec` and `doctor` connect over loopback when `listen` has an empty or unspecified host.
- `--help` on a command prints its usage and an example and exits 0; a bad flag exits 2 without repeating the error.

- OAuth access tokens that live under a minute were refreshed on every request; tokens are now renewed at three quarters of their life when that comes before the usual minute of margin.
- A server that no longer knows the registered client (`invalid_client`) now asks for `kryptcode login` instead of failing on every request, and a sign-in made while KryptCode runs is used straight away.
- An access token the API refuses with 401 is dropped, so the next request gets a fresh one.
- Deny and ask rules also match other spellings of a path (letter case, a trailing slash, `;parameters`), and requests whose method is not upper case are refused (`bad_method`).
- `exec` and `env` also remove variables that hold a copy of a real secret under another name (such as `GH_TOKEN` next to `GITHUB_TOKEN`, or a copy of a `from_file` key), and proxy settings that could route around KryptCode; each one is named on stderr. `env` prints `unset` lines for them.
- MCP: repeated or case-variant keys anywhere in a tool call's arguments are refused, and an `ask` prompt shows all of the arguments (calls with more than 16 KB are refused).
- Echoed secrets are also caught with lower-case `%xx` escapes, `/` written as `\/`, and JSON `\u00XX` escapes.
- Informational (1xx) responses from upstream are no longer passed on, since they skipped redaction.
- A sign-in to an MCP server that issues no refresh token is picked up without a restart once the server refuses the old token.
- On Ctrl-C or SIGTERM, open requests (also inside HTTPS tunnels) get up to 5 seconds to finish and are audited; an `ask` still waiting is refused and audited.

- MCP tool calls with nested objects followed by more keys (as Claude Code and Codex send) were refused by the duplicate-key check added above; fixed.
- `exec` passes Ctrl-C handling to the agent unchanged (an ignored SIGINT was inherited by shell and Python agents) and passes SIGTERM and SIGHUP on to it.
- Requests that name another method in `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` or `?_method=` are checked against the rules as that method too.
- Windows: curl run by an agent did not trust the KryptCode CA, since Windows curl (Schannel) ignores `CURL_CA_BUNDLE` and `SSL_CERT_FILE` and cannot check revocation for its certificates. `env` and `exec` now set `CURL_HOME` to a curl config that names the CA bundle.
- Windows: `run` did not stop on Ctrl-C, and an agent under `exec` did not get it, when the program that started them had turned Ctrl-C off (children inherit that). Both now turn it back on, as Go does for SIGINT on Unix.
- Windows: Ctrl-C while an `ask` waited was refused as "no terminal input" instead of "KryptCode is stopping", since Ctrl-C also ends the console read. Both refuse; the audit reason is now `shutting_down` as on other systems.
- At shutdown, the last answers inside HTTPS tunnels (such as the refusal of an `ask` still waiting) could be cut off when `run` exited right after the last request ended. Shutdown now waits until those answers are written.
- A server that sent trailers could have them written while KryptCode was still reading their names (a data race since the streaming scrubber started reading ahead); with bad timing this could stop the gateway. The scrubber now starts reading on the first read, and closing it waits for its reader.
- A server could answer with KryptCode's own `X-KryptCode-*` headers (or trailers) and make its response look like a KryptCode refusal. These are now removed from upstream responses, in any letter case.
- A response cut off midway (by the server, the agent, or shutdown) is now written to the audit log, noted `response_cut_off`; at the end of the shutdown grace time open tunnels are closed and the requests in them audited.
- `kryptcode login` no longer crashes on a malformed `WWW-Authenticate` header from an MCP server, and reads its parameters per RFC 9110.
- Echoed secrets with punctuation are also caught as HTML entities and in fully percent-encoded forms, including `encodeURIComponent`.
- `Range` is removed from requests that carry a secret, so an echoing server cannot hand a secret out a few bytes at a time.
- Scrubbed responses no longer go out in pieces whose size or timing shows whether their last bytes could start a secret: a fixed-size tail is always held back and goes out with more input, at the end, or after a 50 ms pause; a fragmented WebSocket message from the server goes out as one frame.
- `examples/docker`: the agent container now gets `CURL_CA_BUNDLE` and `GIT_SSL_CAINFO`, so curl and git in it trust the KryptCode CA.
- An empty method override is ignored instead of refused; a request cut off before any reply at shutdown is audited as `cut_off_at_shutdown`.

### Security

- Minimum Go raised to 1.27.5 (older go commands fetch it), since earlier releases have known flaws in the HTTP, TLS and certificate code KryptCode uses; the Docker image builds on Go 1.27.5 and both base images are pinned by digest.

[Unreleased]: https://github.com/Saivineeth147/kryptcode/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/Saivineeth147/kryptcode/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Saivineeth147/kryptcode/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Saivineeth147/kryptcode/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Saivineeth147/kryptcode/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Saivineeth147/kryptcode/releases/tag/v0.3.0
