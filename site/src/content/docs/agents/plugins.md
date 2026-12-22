---
title: "Agent plugins"
description: "A plugin that shows inside your coding agent whether the session runs behind KryptCode."
source: "docs/agents/plugins.md"
---
The KryptCode plugin tells you inside your coding agent whether the session really runs behind KryptCode. It is free, open source (Apache-2.0) and needs KryptCode 0.4.0 or later on your `PATH`.

## Claude Code

```
/plugin marketplace add Saivineeth147/kryptcode
/plugin install kryptcode@kryptcode
```

Or in a shell: `claude plugin marketplace add Saivineeth147/kryptcode`, then `claude plugin install kryptcode@kryptcode`. Then start Claude Code through KryptCode:

```sh
kryptcode exec --agent claude-code -- claude
```

Update with `claude plugin marketplace update kryptcode` and `claude plugin update kryptcode@kryptcode`. Remove with `claude plugin uninstall kryptcode@kryptcode` and `claude plugin marketplace remove kryptcode`. Claude Code keeps the removed copy in its plugin cache for a while and deletes it itself.

## Codex

```sh
codex plugin marketplace add Saivineeth147/kryptcode
codex plugin add kryptcode@kryptcode
kryptcode exec --agent codex -- codex --no-daemon
```

The first time, Codex says that a hook needs review: look at it and trust it, or the start message stays off. The message comes with your first prompt. Keep `--no-daemon`: see [Codex](/docs/agents/codex).

Codex runs shell commands in a sandbox without network unless you allow it. In there, the status skill answers `NOT CONFIRMED`; the start message is not affected.

Update with `codex plugin marketplace upgrade kryptcode` and `codex plugin add kryptcode@kryptcode`. Remove with `codex plugin remove kryptcode@kryptcode` and `codex plugin marketplace remove kryptcode`. Codex keeps its record that you trusted the hook in `config.toml`.

## Grok Build

```sh
grok plugin marketplace add Saivineeth147/kryptcode
grok plugin install kryptcode --trust
kryptcode exec --agent grok -- grok
```

`--trust` lets the plugin run its hook. Grok shows a start hook only when it fails, so here silence means on, and a line that starts with `session_start hook ... failed, ignored` tells you what is wrong. To see it said, ask for `/kryptcode:status`.

Update with `grok plugin marketplace update` and `grok plugin update kryptcode`. Remove with `grok plugin uninstall kryptcode` and `grok plugin marketplace remove kryptcode`. Grok keeps the name under `[plugins]` in `config.toml` and a copy in its marketplace cache; neither is loaded.

## What it does

When a session starts, it shows one line (in Grok, only when something is wrong): on, not protecting this session, not answering, or could not be confirmed. If a variable looks like it still holds a real key, the line names the variable, never the value.

| Skill | What it runs |
|---|---|
| `/kryptcode:status` | [`kryptcode status`](/docs/cli#status): is this session behind KryptCode, and are real keys left in its environment? |
| `/kryptcode:refusals` | [`kryptcode refusals`](/docs/cli#refusals): what was refused lately, and by which rule? |
| `/kryptcode:scan` | [`kryptcode scan`](/docs/cli#scan): can outsiders steer the AI agents in this repository's CI workflows? |
| `/kryptcode:start` | Nothing. It explains how to start the agent through KryptCode. |

## What it does not do

- **It does not protect a session by itself.** A plugin runs inside an agent that has already started, with whatever keys it was started with. Only starting the agent with `kryptcode exec` keeps the keys out. The plugin tells you whether that happened.
- It cannot see everything. `on` means that KryptCode answered through the session's proxy settings. A program that ignores those settings still goes around it: see the [threat model](/docs/threat-model).
- It never prints a secret, approves a waiting request, or changes your rules. It looks at environment values only on your machine, to spot real-looking keys, and never prints, stores or sends them.
- It has no telemetry and downloads nothing. The check goes to your own gateway, which writes a `doctor` line to your audit log.

## If the start message is not what you expect

| You see | Do this |
|---|---|
| `kryptcode: not found`, or `hook exited with code 127` | Install KryptCode, or put it on the `PATH` that the agent sees. |
| `unknown command "hook"`, or `hook exited with code 2` | Your KryptCode is older than 0.4.0. Update it, and restart `kryptcode run`. |
| `not protecting this session` | Quit the agent and start it with `kryptcode exec`. For Codex, add `--no-daemon`. |
| `not answering` | Start the gateway: `kryptcode run`. |
| `could not be confirmed` | Run `kryptcode status` for the reason. If you use a config in another place, start the agent with `kryptcode exec --config PATH`. |
