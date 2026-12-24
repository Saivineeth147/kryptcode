---
title: "Grok Build"
description: "Run Grok Build through KryptCode."
source: "docs/agents/grok-build.md"
---
```sh
kryptcode exec --agent grok -- grok
```

Grok Build reads `HTTPS_PROXY` and trusts the CA bundle in `SSL_CERT_FILE`, which `kryptcode exec` points at your system roots plus the KryptCode CA. The [KryptCode plugin](/docs/agents/plugins) warns at the start of a session when this did not work.

If your config is from before KryptCode 0.4.0, add the agent: run `kryptcode init` again, which writes `agents/grok.token` and leaves your config as it is, then add this under `agents:`, allow `api.x.ai`, `cli-chat-proxy.grok.com` and `auth.x.ai` under `rules:` and restart `kryptcode run`:

```yaml
  - name: grok
    token_file: agents/grok.token
```

Notes:

- Hosts Grok needs: `api.x.ai` for API keys; `cli-chat-proxy.grok.com` and `auth.x.ai` if you sign in with an account. The starter config allows them. It refuses `x.ai`, which Grok also asks for when it starts, and Grok works without it. To allow it, add it to the `hosts` of an `allow` rule and restart `kryptcode run`.
- To keep your xAI key out of Grok, give KryptCode a secret with `from_env: XAI_API_KEY`, `hosts: [api.x.ai]` and `export_as: [XAI_API_KEY]`.
- `kryptcode exec` adds `--no-leader` and refuses `--leader`: in leader mode Grok works in a shared process that may have been started without KryptCode. In Grok Build 1.0.116 the option also overrides `use_leader` in your Grok config. In Grok 2.0.25, with an API key, only `--leader` made Grok join such a process; whether `shared_daemon` does with a signed-in account, and whether `--no-leader` then prevents it, has not been checked, so ask for `/kryptcode:status` there. Behind another program (`npx @xai-official/grok`), add `--no-leader` yourself; `exec` refuses to start without it.
- Checked with Grok Build 1.0.116 and 2.0.25 and a custom model endpoint. Signing in with an account through KryptCode has not been checked.
