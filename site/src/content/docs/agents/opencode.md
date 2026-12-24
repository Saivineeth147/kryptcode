---
title: "OpenCode"
description: "Run OpenCode through KryptCode."
source: "docs/agents/opencode.md"
---
```sh
kryptcode exec --agent opencode -- opencode
```

OpenCode reads `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` and `NODE_EXTRA_CA_CERTS` ([OpenCode network docs](https://opencode.ai/docs/network)).

OpenCode 2 (`@opencode/cli`) joins one background server that all your sessions share, and which keeps the environment it was first started with, KryptCode or not. So `kryptcode exec` adds `--standalone` and says so, and refuses `--server` and `opencode attach`, because such a session works on a server that is already running. OpenCode 1 (`opencode-ai`) has no such server.

Notes:

- With `eval "$(kryptcode env --agent opencode)"`, start `opencode --standalone` yourself (OpenCode 2).
- To run the background server of OpenCode 2 itself through KryptCode, set each variable from `kryptcode env --agent opencode` with `opencode service set env NAME VALUE`, then restart the service. That covers the server alone: commands in a session that you start with plain `opencode` still get your own environment, so start the interface with `kryptcode exec` too. OpenCode 1 has no `service` command.
- Percent-encode special characters in the proxy user name and token. KryptCode's generated tokens are hex, so they need none.
- Add your model provider's API host to the rules (the starter config has Anthropic, OpenAI, OpenRouter and opencode.ai).
- Checked with OpenCode 1.19.6 and 2.6.7 on Linux, with made-up keys and a test server.
