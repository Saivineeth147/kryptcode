---
title: "Claude Code"
description: "Run Claude Code through KryptCode."
source: "docs/agents/claude-code.md"
---
```sh
kryptcode exec --agent claude-code -- claude
```

What that sets: `HTTPS_PROXY` and `HTTP_PROXY` (with the agent's name and token), `NODE_EXTRA_CA_CERTS` (the KryptCode CA), `NO_PROXY=localhost,127.0.0.1,::1`, and each secret's placeholder under its `export_as` names.

Claude Code reads the standard proxy variables, accepts a user name and password in the proxy URL, and trusts extra CAs from `NODE_EXTRA_CA_CERTS` ([Claude Code network docs](https://code.claude.com/docs/en/network-config)).

The [KryptCode plugin](/docs/agents/plugins) shows at the start of each session whether this worked.

Notes:

- Hosts Claude Code needs: `api.anthropic.com`, plus `claude.ai`, `claude.com` and `platform.claude.com` if you sign in with a Claude account. The starter config allows them.
- To keep your Anthropic API key out of Claude Code too, uncomment the `anthropic` secret in the starter config. Claude Code then holds `sk-ant-kryptcode-anthropic` and KryptCode sends the real key in `x-api-key`.
- Background agents run under a shared supervisor process that may not inherit your shell. Put the variables from `kryptcode env --agent claude-code` in the `env` block of `~/.claude/settings.json` instead.
- WebSocket connections to localhost never go through the proxy.
- On Linux, `kryptcode exec --agent claude-code --lock -- claude` keeps Claude Code and the commands it runs behind KryptCode even if they ignore the proxy settings. Sign in once without `--lock` first. The editor extensions connect over `localhost`, so they do not find a locked session. See [the lock](/docs/cli#the-lock).
