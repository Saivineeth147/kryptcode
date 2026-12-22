---
name: status
description: Check whether this session really runs behind the KryptCode gateway, and whether real API keys are still in its environment. Use when the user asks if they are protected, if KryptCode is on, or why a request was not checked.
---

Run this exact command and nothing else:

```sh
kryptcode status
```

Then tell the user what it says:

- `ON` is the only answer that means this session goes through KryptCode. Pass on every warning line, too.
- `OFF`, `NOT ANSWERING` or `NOT CONFIRMED`: say that this session is not confirmed as protected, and give the fix from the output. The user runs the fix, not you.
- Exit status 1 means there is something to look at, not that the command broke.

It prints variable names, never values. Do not print, read or look for the values yourself, and never say that the session is protected unless the output says `ON`.

If your shell runs in a sandbox without network, the command says it could not check. Ask the user to run `kryptcode status` in your shell with network allowed, or to start the agent with `kryptcode exec`.

If `kryptcode` is not found, tell the user that the KryptCode program is not installed and that https://kryptcode.com/docs has the install steps. If it says `unknown command`, it is older than 0.4.0 and needs an update. Do not install or update it yourself.

It works only in a coding agent, such as Claude Code, on a machine that has KryptCode. In a web chat, do not run it: say so, and that https://kryptcode.com/docs/install has the install steps.

This edition of the plugin has no automatic check when a session starts, so nothing was checked before the user asked. If the user wants one, the full plugin has it: https://kryptcode.com/docs/agents/plugins
