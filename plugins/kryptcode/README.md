# KryptCode plugin

Tells you, inside your coding agent, whether this session really runs behind the [KryptCode](https://github.com/Saivineeth147/kryptcode) gateway, so that the agent holds placeholders instead of real API keys.

**It does not protect a session by itself.** A plugin runs inside an agent that has already started, with whatever keys it was started with. Start the agent through KryptCode to keep them out:

```sh
kryptcode exec --agent claude-code -- claude
```

It needs the `kryptcode` program, 0.4.0 or later, on your `PATH`.

- When a session starts: one line that says on, not protecting, not answering or could not be confirmed, and names variables that look like they still hold a real key. Never a value.
- `/kryptcode:status`: the same check, with details.
- `/kryptcode:refusals`: what KryptCode refused lately, and why.
- `/kryptcode:scan`: whether outsiders can steer the AI agents in this repository's CI workflows.
- `/kryptcode:start`: how to start the agent through KryptCode.

There are no scripts in this folder: the hook and the skills run `kryptcode`. The plugin has no telemetry, downloads nothing, and does not print secrets, approve requests or change your rules. It looks at environment values only on your machine, to spot real-looking keys, and never prints, stores or sends them.

Install in Claude Code: `/plugin marketplace add Saivineeth147/kryptcode`, then `/plugin install kryptcode@kryptcode`.

Update, remove and troubleshoot: https://kryptcode.com/docs/agents/plugins

Apache-2.0
