# KryptCode plugin

For people who already use [KryptCode](https://github.com/Saivineeth147/kryptcode), an open-source gateway on your own computer that gives a coding agent placeholders instead of real API keys. This plugin lets you ask the agent whether KryptCode is on for this session, and what it refused.

**It checks only when you ask.** Nothing runs when a session starts.

**It does not protect a session by itself.** It reports what the `kryptcode` program says. Protection comes from starting the agent through KryptCode.

## What you need

The `kryptcode` program, 0.4.0 or later, on the computer where Claude Code runs. It is free, by the same author, and you install it yourself: https://kryptcode.com/docs/install. The plugin never installs, updates or sets it up. Without it, the plugin can only tell you that it is missing.

## Examples

- "Is KryptCode on for this session?" or `/kryptcode:status`: says on, off, not answering or not confirmed, and names variables that look like they still hold a real key. Never a value.
- "What did KryptCode block, and why?" or `/kryptcode:refusals`: what KryptCode refused lately, and by which rule.
- "Scan our CI workflows with KryptCode" or `/kryptcode:scan`: checks this repository's GitHub Actions workflows for AI agents that outsiders could steer.

Each one runs one command: `kryptcode status`, `kryptcode refusals` or `kryptcode scan`. The plugin allows none of them in advance, so your agent's own permission settings decide whether it asks you first.

## What it runs, reads and sends

- There are only instructions in this folder: no hooks, scripts, servers or downloads, and no telemetry.
- `kryptcode status` looks at environment values on your computer to spot real-looking keys. It never prints, stores or sends them. It sends one check to your own KryptCode gateway, which writes a line to your local audit log.
- `kryptcode refusals` reads that audit log, and `kryptcode scan` reads the workflow files in the repository. Neither sends anything.
- None of the three changes your settings, your files or KryptCode's rules.
- What a command prints becomes part of your conversation with the agent: variable, agent, host and tool names, rules, file names and lines from workflow files.

Questions: https://github.com/Saivineeth147/kryptcode/issues. Privacy: https://kryptcode.com/privacy

Apache-2.0
