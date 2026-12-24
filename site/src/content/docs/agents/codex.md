---
title: "Codex"
description: "Run Codex through KryptCode."
source: "docs/agents/codex.md"
---
```sh
kryptcode exec --agent codex -- codex
```

`kryptcode exec` adds `--no-daemon` to an interactive start and says so. Without it, the Codex interface hands its work to a background server that it leaves running. If that server was first started without KryptCode, the session gets the server's environment, real keys included, and none of your rules.

- Codex 0.155 and older has no such option, and joins a server that is already running. `exec` then refuses to start; quit every Codex session or update Codex. On Windows, where `exec` cannot tell whether a server is running, it always refuses these versions: use 0.156 or later.
- `exec` refuses `codex --remote` and `codex app-server proxy`: that session works on the server, not here. Start the server through KryptCode instead: `kryptcode exec --agent codex -- codex app-server --listen ...`, then connect with plain `codex --remote`.
- Behind another program (`npx codex`, `rlwrap codex`, `docker run IMAGE codex`, `sh -c codex`), `exec` adds nothing, because it cannot know what that program passes on. It refuses until the option is there: `npx codex --no-daemon`.
- `exec` cannot look into scripts, aliases or a shell that it starts, and a terminal multiplexer that is already running keeps its own environment. Put `codex --no-daemon` in your script, and run `exec` inside tmux, not around it.
- With `eval "$(kryptcode env --agent codex)"`, start `codex --no-daemon` yourself.
- `codex exec` does not use the server.

KryptCode 0.3.0 and older does none of this: update, or start `codex --no-daemon`.

Codex takes a CA bundle from `CODEX_CA_CERTIFICATE` (or `SSL_CERT_FILE`) ([Codex environment variables](https://developers.openai.com/codex/environment-variables)). KryptCode points both at `~/.kryptcode/ca-bundle.pem`, which holds your system roots plus the KryptCode CA, so normal sites keep working.

Notes:

- Hosts Codex needs: `api.openai.com` for API keys, `chatgpt.com` and `auth.openai.com` for ChatGPT sign-in. The starter config allows them.
- To keep your OpenAI key out of Codex, uncomment the `openai` secret in the starter config.
- Commands Codex runs in its sandbox inherit the environment, so `git`, `curl` and Python inside it also go through KryptCode (`GIT_SSL_CAINFO`, `CURL_CA_BUNDLE` and `REQUESTS_CA_BUNDLE` are set too).
- On Linux, `kryptcode exec --agent codex --lock -- codex` keeps Codex and the commands it runs behind KryptCode even if they ignore the proxy settings. Sign in without `--lock` first, or with a device code. See [the lock](/docs/cli#the-lock).
- Not yet checked end to end: whether every Codex network path (WebSocket transport, MCP servers) honors `HTTPS_PROXY`. KryptCode passes WebSocket upgrades through but does not read the frames.
