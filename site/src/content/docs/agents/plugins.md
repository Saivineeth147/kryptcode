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

## What it does

When a session starts, it shows one line: on, not protecting this session, not answering, or could not be confirmed. If a variable looks like it still holds a real key, the line names the variable, never the value.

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
| `kryptcode: not found`, or a failed hook | Install KryptCode, or put it on the `PATH` that the agent sees. |
| `unknown command "hook"` | Your KryptCode is older than 0.4.0. Update it, and restart `kryptcode run`. |
| `not protecting this session` | Quit the agent and start it with `kryptcode exec`. |
| `not answering` | Start the gateway: `kryptcode run`. |
| `could not be confirmed` | Run `kryptcode status` for the reason. If you use a config in another place, start the agent with `kryptcode exec --config PATH`. |
