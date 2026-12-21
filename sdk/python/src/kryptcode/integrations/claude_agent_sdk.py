"""Claude Agent SDK.

The SDK runs the Claude Code CLI as a child process. `options` starts it
the way `kryptcode exec` would: through the gateway, trusting the KryptCode
CA, with placeholders instead of keys, and with real secrets and proxy
bypass settings blanked out of the inherited environment.

    from kryptcode.integrations.claude_agent_sdk import options
    async for msg in query(prompt="...", options=options("claude-code", max_turns=3)):
        ...
"""

from __future__ import annotations

import os
from typing import Any, Mapping, Optional

from ._util import gateway_or_connect


def env(gw: Any = None, extra: Optional[Mapping[str, str]] = None) -> dict:
    """The `env` for ClaudeAgentOptions.

    The SDK merges this over its own environment, so a variable cannot be
    removed, only overridden: everything `kryptcode env` would unset is set
    to an empty string, then the gateway settings and placeholders are set.
    `extra` is applied first and cannot override the gateway settings.
    """
    gw = gateway_or_connect(gw)
    out: dict = dict(extra or {})
    for k in gw._unsets:
        out[k] = ""
    for k in os.environ:
        if k.lower() in ("https_proxy", "http_proxy", "all_proxy", "no_proxy") and k not in gw._exports:
            out[k] = ""
    out.update(gw._exports)
    return out


def options(gw: Any = None, **kwargs):
    """ClaudeAgentOptions that run Claude Code through KryptCode. Other arguments go to ClaudeAgentOptions."""
    from claude_agent_sdk import ClaudeAgentOptions

    gw = gateway_or_connect(gw)
    return ClaudeAgentOptions(env=env(gw, kwargs.pop("env", None)), **kwargs)
