---
title: "Grok Build"
description: "Run Grok Build through KryptCode."
source: "docs/agents/grok-build.md"
---
```sh
kryptcode exec --agent grok -- grok
```

Grok Build reads `HTTPS_PROXY` and trusts the CA bundle in `SSL_CERT_FILE`, which `kryptcode exec` points at your system roots plus the KryptCode CA. The [KryptCode plugin](/docs/agents/plugins) warns at the start of a session when this did not work.

If your config is from before KryptCode 0.4.0, add the agent: run `kryptcode init` again, which writes `agents/grok.token` and leaves your config as it is, then add this under `agents:` and restart `kryptcode run`:

```yaml
  - name: grok
    token_file: agents/grok.token
```

Notes:

- Hosts Grok needs: `api.x.ai` for API keys; `cli-chat-proxy.grok.com` and `auth.x.ai` if you sign in with an account. The starter config allows them.
- To keep your xAI key out of Grok, give KryptCode a secret with `from_env: XAI_API_KEY`, `hosts: [api.x.ai]` and `export_as: [XAI_API_KEY]`.
- Do not use leader mode (`--leader`, or `use_leader = true` in Grok's config; off by default). A leader that was started without KryptCode keeps its own environment.
- Checked with Grok Build 1.0.116 and a custom model endpoint. Signing in with an account through KryptCode has not been checked.
