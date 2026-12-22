---
name: start
description: Explain how to start this coding agent behind the KryptCode gateway, so it holds placeholders instead of real API keys. Use when the user asks how to turn KryptCode on or start a protected session.
---

A session that is already running cannot be moved behind KryptCode: it was started with its environment, real keys included. The user has to quit it and start a new one. Tell them the steps; do not run them.

1. Once per machine: `kryptcode init`, then edit `~/.kryptcode/kryptcode.yaml` to say which secrets go to which hosts.
2. In a terminal of their own, start the gateway with the real secrets in its environment: `kryptcode run`
3. In another terminal, start the agent through it. Give the line for the agent you are:
   - Claude Code: `kryptcode exec --agent claude-code -- claude`
   - Codex: `kryptcode exec --agent codex -- codex`
   - Grok Build: `kryptcode exec --agent grok -- grok`
   - Muse Code: `kryptcode exec --agent muse -- muse --sandbox-network enabled`
   - Copilot CLI: `kryptcode exec --agent copilot -- copilot`
   - Another agent: `kryptcode exec --agent NAME -- COMMAND`, with a name from `agents:` in the config
4. In the new session, ask for the KryptCode status.

Never ask the user to paste a key into this conversation, and do not run `kryptcode run`, `exec`, `env`, `init` or `login` for them. For the details of one agent: https://kryptcode.com/docs/agents/plugins

If KryptCode is not installed yet, that comes first: https://kryptcode.com/docs/install. The user installs it, not you.
