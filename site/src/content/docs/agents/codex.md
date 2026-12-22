---
title: "Codex"
description: "Run Codex through KryptCode."
source: "docs/agents/codex.md"
---
```sh
kryptcode exec --agent codex -- codex --no-daemon
```

**Keep `--no-daemon`.** Without it, the Codex interface hands its work to a background server that it leaves running. If that server was first started without KryptCode, a later `kryptcode exec -- codex` joins it, and the session runs with the server's environment, real keys included. `kryptcode exec` warns when the flag is missing. `codex exec` does not use the server. If your Codex does not know the flag, leave it out.

Codex takes a CA bundle from `CODEX_CA_CERTIFICATE` (or `SSL_CERT_FILE`) ([Codex environment variables](https://developers.openai.com/codex/environment-variables)). KryptCode points both at `~/.kryptcode/ca-bundle.pem`, which holds your system roots plus the KryptCode CA, so normal sites keep working.

Notes:

- Hosts Codex needs: `api.openai.com` for API keys, `chatgpt.com` and `auth.openai.com` for ChatGPT sign-in. The starter config allows them.
- To keep your OpenAI key out of Codex, uncomment the `openai` secret in the starter config.
- Commands Codex runs in its sandbox inherit the environment, so `git`, `curl` and Python inside it also go through KryptCode (`GIT_SSL_CAINFO`, `CURL_CA_BUNDLE` and `REQUESTS_CA_BUNDLE` are set too).
- Not yet checked end to end: whether every Codex network path (WebSocket transport, MCP servers) honors `HTTPS_PROXY`. KryptCode passes WebSocket upgrades through but does not read the frames.
