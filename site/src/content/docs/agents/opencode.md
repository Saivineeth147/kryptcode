---
title: "OpenCode"
description: "Run OpenCode through KryptCode."
source: "docs/agents/opencode.md"
---
```sh
kryptcode exec --agent opencode -- opencode
```

OpenCode reads `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` and `NODE_EXTRA_CA_CERTS` ([OpenCode network docs](https://opencode.ai/docs/network)).

Notes:

- If you run OpenCode as a background service, shell exports do not reach it. Set each variable from `kryptcode env --agent opencode` with `opencode service set env NAME VALUE`, then restart the service.
- Percent-encode special characters in the proxy user name and token. KryptCode's generated tokens are hex, so they need none.
- Add your model provider's API host to the rules (the starter config has Anthropic, OpenAI, OpenRouter and opencode.ai).
