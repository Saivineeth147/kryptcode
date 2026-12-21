"""Anthropic Python SDK.

    from kryptcode.integrations.anthropic import client
    claude = client("my-agent")
    claude.messages.create(model="claude-sonnet-4-5", max_tokens=512, messages=[...])

The client holds the placeholder exported as ANTHROPIC_API_KEY; KryptCode
puts the real key in the x-api-key header on the way out.
"""

from __future__ import annotations

from typing import Any

from ._util import gateway_or_connect, http_module_of


def http_client(gw: Any, *, is_async: bool = False, **kwargs):
    """An http_client for anthropic.Anthropic / AsyncAnthropic (keeps the SDK's own defaults)."""
    import anthropic

    gw = gateway_or_connect(gw)
    cls = anthropic.DefaultAsyncHttpxClient if is_async else anthropic.DefaultHttpxClient
    return gw.client(http_module_of(cls), is_async=is_async, cls=cls, **kwargs)


def client(gw: Any = None, *, api_key_env: str = "ANTHROPIC_API_KEY", **kwargs):
    """anthropic.Anthropic that goes through KryptCode. Other arguments go to anthropic.Anthropic."""
    import anthropic

    gw = gateway_or_connect(gw)
    if "api_key" not in kwargs:
        kwargs["api_key"] = gw.placeholder(api_key_env)
    return anthropic.Anthropic(http_client=http_client(gw), **kwargs)


def async_client(gw: Any = None, *, api_key_env: str = "ANTHROPIC_API_KEY", **kwargs):
    """anthropic.AsyncAnthropic that goes through KryptCode."""
    import anthropic

    gw = gateway_or_connect(gw)
    if "api_key" not in kwargs:
        kwargs["api_key"] = gw.placeholder(api_key_env)
    return anthropic.AsyncAnthropic(http_client=http_client(gw, is_async=True), **kwargs)
