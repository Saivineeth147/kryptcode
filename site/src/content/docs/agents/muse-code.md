---
title: "Muse Code"
description: "Run Muse Code through KryptCode."
source: "docs/agents/muse-code.md"
---
```sh
kryptcode exec --agent muse -- muse --sandbox-network enabled
```

By default Muse's sandbox gives the commands it runs a proxy of its own, which goes straight to the internet. Muse's own requests then still go through KryptCode, but your rules and the audit log miss everything the commands send. The commands only have placeholders, so no real key leaves that way. `--sandbox-network enabled` sends commands through KryptCode; Muse then stops asking you about each new destination, and the rest of its sandbox stays on. `kryptcode exec` refuses to start Muse without a choice. To keep Muse's own check instead, pass `--sandbox-network proxy-only`, and to give commands no network at all, `--sandbox-network restricted`.

Muse Code reads `HTTPS_PROXY` and trusts the CA bundle in `SSL_CERT_FILE`, which `kryptcode exec` points at your system roots plus the KryptCode CA. Ask the [KryptCode plugin](/docs/agents/plugins) for its status skill to see that it worked.

If your config is from before KryptCode 0.4.0, add the agent: run `kryptcode init` again, which writes `agents/muse.token` and leaves your config as it is, then add this under `agents:`, allow `api.meta.ai` under `rules:` and restart `kryptcode run`:

```yaml
  - name: muse
    token_file: agents/muse.token
```

Notes:

- Muse needs `api.meta.ai`, also when your model comes from somewhere else. The starter config allows it.
- To keep your Meta key out of Muse, give KryptCode a secret with `from_env: META_API_KEY`, `hosts: [api.meta.ai]` and `export_as: [META_API_KEY]`. Muse prefers that variable over a browser sign-in.
- Checked with Muse Code 1.5.1 on Linux and macOS, with a made-up key and a custom model endpoint. A Meta account or key through KryptCode has not been checked. On Windows it is not fully tested yet.
