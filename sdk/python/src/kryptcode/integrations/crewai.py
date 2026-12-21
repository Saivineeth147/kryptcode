"""CrewAI.

    from kryptcode.integrations.crewai import llm
    researcher = Agent(role="Researcher", goal="...", backstory="...", llm=llm("researcher", "openai/gpt-5"))

Each crew member can use its own KryptCode agent, so each gets its own
rules and audit trail. OpenAI and Anthropic models use CrewAI's native
clients; for other providers CrewAI goes through LiteLLM, so run that crew
in its own process with `kryptcode.integrations.litellm.configure`.
"""

from __future__ import annotations

from typing import Any

from ._util import gateway_or_connect

_KEYS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}


def llm(gw: Any, model: str, *, api_key_env: str | None = None, **kwargs):
    """crewai.LLM for an "openai/..." or "anthropic/..." model, going through KryptCode."""
    from crewai import LLM

    provider, sep, name = model.partition("/")
    if not sep or provider not in _KEYS:
        raise ValueError("use an 'openai/...' or 'anthropic/...' model; for other providers use "
                         "kryptcode.integrations.litellm.configure in the crew's process")
    gw = gateway_or_connect(gw)
    if provider == "openai":
        from .openai import http_client
    else:
        from .anthropic import http_client
    if "api_key" not in kwargs:
        kwargs["api_key"] = gw.placeholder(api_key_env or _KEYS[provider])
    if _takes_http_clients(provider):
        # Newer CrewAI: separate sync and async clients.
        return LLM(model=name, provider=provider, http_client=http_client(gw),
                   async_http_client=http_client(gw, is_async=True), **kwargs)
    params = dict(kwargs.pop("client_params", None) or {})
    params["http_client"] = http_client(gw)
    if provider == "anthropic":
        return _anthropic_class()(model=name, client_params=params, **kwargs)
    # An explicit provider keeps CrewAI on its native client (which takes http_client) instead of LiteLLM.
    return LLM(model=name, provider=provider, client_params=params, **kwargs)


def _takes_http_clients(provider: str) -> bool:
    if provider == "openai":
        from crewai.llms.providers.openai.completion import OpenAICompletion as cls
    else:
        from crewai.llms.providers.anthropic.completion import AnthropicCompletion as cls
    fields = getattr(cls, "model_fields", None) or {}
    return "http_client" in fields and "async_http_client" in fields


def _anthropic_class():
    from crewai.llms.providers.anthropic.completion import AnthropicCompletion

    class KryptCodeAnthropicCompletion(AnthropicCompletion):
        # CrewAI's AnthropicCompletion drops its api_key argument and only reads
        # ANTHROPIC_API_KEY from the environment. Keep the placeholder instead.
        def __init__(self, *args: Any, api_key: str | None = None, **kwargs: Any):
            object.__setattr__(self, "_kryptcode_api_key", api_key)
            super().__init__(*args, api_key=api_key, **kwargs)

        def _get_client_params(self) -> dict:
            if getattr(self, "api_key", None) is None:
                self.api_key = self._kryptcode_api_key
            return super()._get_client_params()

    return KryptCodeAnthropicCompletion
