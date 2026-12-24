"""Pydantic AI.

    from kryptcode.integrations.pydantic_ai import openai_provider
    agent = Agent(OpenAIChatModel("gpt-5", provider=openai_provider("my-agent")))

Any other provider that takes an `http_client` can use `http_client(gw)`.
"""

from __future__ import annotations

from typing import Any

from ._util import gateway_or_connect, http_module_in


def http_client(gw: Any = None):
    """An async client for any Pydantic AI provider that takes http_client."""
    from pydantic_ai.models import cached_async_http_client  # noqa: F401  (fails early if pydantic_ai is missing)

    return gateway_or_connect(gw).client(http_module_in("pydantic_ai.models"), is_async=True)


def openai_provider(gw: Any = None, *, api_key_env: str = "OPENAI_API_KEY", **kwargs):
    """OpenAIProvider through KryptCode. Pass base_url for OpenAI-compatible APIs."""
    from pydantic_ai.providers.openai import OpenAIProvider

    from .openai import async_client

    return OpenAIProvider(openai_client=async_client(gateway_or_connect(gw), api_key_env=api_key_env, **kwargs))


def anthropic_provider(gw: Any = None, *, api_key_env: str = "ANTHROPIC_API_KEY", **kwargs):
    """AnthropicProvider through KryptCode."""
    from pydantic_ai.providers.anthropic import AnthropicProvider

    from .anthropic import async_client

    return AnthropicProvider(anthropic_client=async_client(gateway_or_connect(gw), api_key_env=api_key_env, **kwargs))
