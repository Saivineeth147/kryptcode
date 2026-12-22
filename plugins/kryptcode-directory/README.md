# KryptCode plugin, directory edition

Lets you ask, inside your coding agent, whether this session really runs behind [KryptCode](https://github.com/Saivineeth147/kryptcode), an open-source local gateway that gives the agent placeholders instead of real API keys.

**It checks only when you ask.** This edition has no automatic check at the start of a session. The [full plugin](https://kryptcode.com/docs/agents/plugins) has one, and installs from the project's own repository.

**It does not protect a session by itself.** A plugin runs inside an agent that has already started, with whatever keys it was started with. Start the agent through KryptCode to keep them out:

```sh
kryptcode exec --agent claude-code -- claude
```

## Before you start

Install the free `kryptcode` program, 0.4.0 or later, on the computer where your agent runs: https://kryptcode.com/docs/install. The plugin does not install or update it. It works in Claude Code on that computer. In a web chat, or in a sandbox without KryptCode, it can only explain.

## Examples

- "Is this session protected by KryptCode?" or `/kryptcode:status`: says on, off, not answering or not confirmed, and names variables that look like they still hold a real key. Never a value.
- "Why was that request blocked?" or `/kryptcode:refusals`: what KryptCode refused lately, and by which rule.
- "Can outsiders steer the AI agents in our CI?" or `/kryptcode:scan`: checks this repository's GitHub Actions workflows.
- "How do I start a protected session?" or `/kryptcode:start`: the steps. It runs nothing.

Each of the first three runs one command: `kryptcode status`, `kryptcode refusals` or `kryptcode scan`. The plugin allows none of them in advance, so your agent's own permission settings decide whether it asks you first.

## What it runs, reads and sends

- There are only instructions in this folder: no hooks, scripts, servers or downloads, and no telemetry.
- `kryptcode status` looks at environment values on your machine to spot real-looking keys. It never prints, stores or sends them. It sends one check to your own KryptCode gateway, which writes a line to your local audit log.
- `kryptcode refusals` reads that audit log, and `kryptcode scan` reads the workflow files in the repository. Neither sends anything.
- What a command prints becomes part of your conversation with the agent: variable, agent, host and tool names, rules, file names and lines from workflow files.

## If you also have the full plugin

Both are named `kryptcode`. Claude Code in a terminal loads the full one and leaves this one out, so you keep the start check. You don't need both.

Help and troubleshooting: https://kryptcode.com/docs/agents/plugins. Questions: https://github.com/Saivineeth147/kryptcode/issues. Privacy: https://kryptcode.com/privacy

Apache-2.0
