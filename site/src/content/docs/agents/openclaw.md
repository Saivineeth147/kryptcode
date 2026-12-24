---
title: "OpenClaw"
description: "Run OpenClaw through KryptCode."
source: "docs/agents/openclaw.md"
---
OpenClaw has a proxy setting of its own, which covers more of its connections than `HTTPS_PROXY` does ([OpenClaw network proxy docs](https://docs.openclaw.ai/security/network-proxy)). Set both:

```sh
eval "$(kryptcode env --agent openclaw)"
export OPENCLAW_PROXY_URL="$HTTPS_PROXY"
openclaw gateway run
```

## As an installed service

`openclaw gateway install` passes only a few variables of your shell on to the service, and neither the placeholders nor the CA for `curl`, `git` and Python are among them. So give them to it in a file:

1. Print the variables in the form that file needs:

   ```sh
   kryptcode env --agent openclaw | sed -n 's/^export //p' | tr -d "'"
   ```

2. Put these lines in `~/.openclaw/.env`, in place of your real keys, and add `OPENCLAW_PROXY_URL=` with the same address as `HTTPS_PROXY`. (Or set `proxy.proxyUrl` in the OpenClaw config to it.) The file then holds the agent's token: `chmod 600 ~/.openclaw/.env`.

3. Install the service again:

   ```sh
   export NODE_EXTRA_CA_CERTS="$HOME/.kryptcode/ca.pem"
   openclaw gateway install --force
   ```

## Notes

- `NODE_EXTRA_CA_CERTS` must point at `~/.kryptcode/ca.pem` before Node starts, because OpenClaw's `proxy.tls.caFile` only covers the hop to the proxy, not the sites behind it.
- OpenClaw's default `loopbackMode` sends loopback traffic direct. Keep local services on `127.0.0.1` or `localhost`; child processes may send `[::1]` through the proxy, which KryptCode refuses unless a rule allows it.
- The Telegram channel uses its own client, which reads the standard proxy variables separately.
- The starter config refuses `catalog.openclaw.ai`, `clawhub.ai` and `telemetry.openclaw.ai`, which OpenClaw asks for when it starts. OpenClaw works without them. To allow one, add it to the `hosts` of an `allow` rule and restart `kryptcode run`.
- Checked with OpenClaw 2026.12.19 on Linux, with made-up keys and a test server. The service was checked with the variables that the installer passes on, not with a real installed service.
