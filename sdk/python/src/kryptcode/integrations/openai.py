"""OpenAI Python SDK.

    from kryptcode.integrations.openai import client
    oai = client("my-agent")            # or client(gateway)
    oai.chat.completions.create(model="gpt-5", messages=[...])

The client holds the placeholder exported as OPENAI_API_KEY and sends every
request through KryptCode, which puts the real key in on the way out.
"""

from __future__ import annotations

from typing import Any

from ._util import gateway_or_connect, http_module_of


def http_client(gw: Any, *, is_async: bool = False, **kwargs):
    """An http_client for openai.OpenAI / AsyncOpenAI (keeps the SDK's own defaults)."""
    import openai

    gw = gateway_or_connect(gw)
    cls = openai.DefaultAsyncHttpxClient if is_async else openai.DefaultHttpxClient
    return gw.client(http_module_of(cls), is_async=is_async, cls=cls, **kwargs)


def _key(gw, kwargs: dict, env: str) -> None:
    if "api_key" not in kwargs:
        kwargs["api_key"] = gw.placeholder(env)


def client(gw: Any = None, *, api_key_env: str = "OPENAI_API_KEY", **kwargs):
    """openai.OpenAI that goes through KryptCode. Other arguments go to openai.OpenAI."""
    import openai

    gw = gateway_or_connect(gw)
    _key(gw, kwargs, api_key_env)
    return openai.OpenAI(http_client=http_client(gw), **kwargs)


def async_client(gw: Any = None, *, api_key_env: str = "OPENAI_API_KEY", **kwargs):
    """openai.AsyncOpenAI that goes through KryptCode."""
    import openai

    gw = gateway_or_connect(gw)
    _key(gw, kwargs, api_key_env)
    return openai.AsyncOpenAI(http_client=http_client(gw, is_async=True), **kwargs)
