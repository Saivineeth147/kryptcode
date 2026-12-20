---
title: "OpenClaw"
description: "Run OpenClaw through KryptCode."
source: "docs/agents/openclaw.md"
---
OpenClaw uses its own proxy setting rather than `HTTPS_PROXY` ([OpenClaw network proxy docs](https://docs.openclaw.ai/security/network-proxy)).

```sh
eval "$(kryptcode env --agent openclaw)"
export OPENCLAW_PROXY_URL="$HTTPS_PROXY"
openclaw gateway run
```

For an installed gateway service, put `proxy.proxyUrl` in the OpenClaw config (or `OPENCLAW_PROXY_URL` in `$OPENCLAW_STATE_DIR/.env`) and reinstall the service.

Notes:

- `NODE_EXTRA_CA_CERTS` must point at `~/.kryptcode/ca.pem` before Node starts, because OpenClaw's `proxy.tls.caFile` only covers the hop to the proxy, not the sites behind it.
- OpenClaw's default `loopbackMode` sends loopback traffic direct. Keep local services on `127.0.0.1` or `localhost`; child processes may send `[::1]` through the proxy, which KryptCode refuses unless a rule allows it.
- The Telegram channel uses its own client, which reads the standard proxy variables separately.
