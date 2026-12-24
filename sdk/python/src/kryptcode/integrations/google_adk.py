"""Google ADK and google-genai.

    from kryptcode.integrations.google_adk import gemini
    agent = LlmAgent(name="helper", model=gemini("my-agent", "gemini-2.5-flash"), ...)

The client holds the placeholder exported as GEMINI_API_KEY (or the name
you pass); KryptCode swaps it in the x-goog-api-key header on the way out.
gemini needs google-adk 2.8.0 or newer.
"""

from __future__ import annotations

from typing import Any

from ._util import gateway_or_connect, http_module_in


def genai_client(gw: Any = None, *, api_key_env: str = "GEMINI_API_KEY", base_url: str | None = None, **kwargs):
    """google.genai.Client through KryptCode, sync and async."""
    from google import genai
    from google.genai import types

    gw = gateway_or_connect(gw)
    http = http_module_in("google.genai._api_client")
    if "api_key" not in kwargs:
        kwargs["api_key"] = gw.placeholder(api_key_env)
    opts: dict = {"httpx_client": gw.client(http), "httpx_async_client": gw.client(http, is_async=True)}
    if base_url:
        opts["base_url"] = base_url
    return genai.Client(http_options=types.HttpOptions(**opts), **kwargs)


def gemini(gw: Any, model: str, *, api_key_env: str = "GEMINI_API_KEY", base_url: str | None = None, **kwargs):
    """An ADK Gemini model whose calls go through KryptCode."""
    from google.adk.models.google_llm import Gemini

    # Before 2.8.0 ADK drops our client without a word and makes its own, with a key from the environment.
    if "client" not in Gemini.model_fields:
        raise ImportError("gemini needs google-adk 2.8.0 or newer; "
                          "older ones would call Gemini without KryptCode")
    return Gemini(model=model, client=genai_client(gw, api_key_env=api_key_env, base_url=base_url), **kwargs)
