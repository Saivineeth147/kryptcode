---
title: "Example configs"
description: "Complete example configs: model keys, remote MCP, Google OAuth, a strict setup and Docker."
source: "examples/README.md"
---
Each file is a complete config. Try one with `kryptcode check --config FILE`, then `kryptcode run --config FILE`. Agent token files come from `kryptcode init` (copy the config next to them, or adjust `token_file`).

| File | Shows |
|---|---|
| [kryptcode.yaml](https://github.com/Saivineeth147/kryptcode/blob/v0.5.1/examples/kryptcode.yaml) | The starter config that `kryptcode init` writes: a GitHub token for seven agents, model APIs and package downloads allowed. |
| [model-keys.yaml](https://github.com/Saivineeth147/kryptcode/blob/v0.5.1/examples/model-keys.yaml) | Model API keys kept out of the agents, each key usable by one agent only. |
| [remote-mcp.yaml](https://github.com/Saivineeth147/kryptcode/blob/v0.5.1/examples/remote-mcp.yaml) | A remote MCP server with sign-in through KryptCode and allow, ask and deny per tool. |
| [google-oauth.yaml](https://github.com/Saivineeth147/kryptcode/blob/v0.5.1/examples/google-oauth.yaml) | Google APIs through the OAuth broker, with fewer scopes for one agent. |
| [hardened.yaml](https://github.com/Saivineeth147/kryptcode/blob/v0.5.1/examples/hardened.yaml) | Strict rules: read-only by default, pull requests and comments need your yes, `git push` and other writes refused, misplaced placeholders refused. |
| [docker/](https://github.com/Saivineeth147/kryptcode/tree/v0.5.1/examples/docker/) | KryptCode and an agent in containers, where KryptCode is the agent's only way out. See [docs/HARDENING.md](/docs/hardening). |

Every reference for the keys used here is in [docs/CONFIG.md](/docs/configuration).
