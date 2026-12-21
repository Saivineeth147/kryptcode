"""OpenAI Agents SDK.

One gateway for the whole app:

    from kryptcode.integrations.openai_agents import use_kryptcode
    use_kryptcode("my-app")

Or one KryptCode agent per SDK agent, so each gets its own rules and audit
trail:

    from kryptcode.integrations.openai_agents import model
    researcher = Agent(name="researcher", model=model(kryptcode.connect("researcher"), "gpt-5"))

Remote MCP servers:

    MCPServerStreamableHttp(params={"url": url, **mcp_params(gw)})

Tracing: the SDK uploads traces with its own HTTP client, outside KryptCode.
`use_kryptcode` does not hand it the placeholder key; set a separate tracing
key with `agents.set_tracing_export_api_key`, or turn tracing off.
"""

from __future__ import annotations

from typing import Any, Literal

from ._util import gateway_or_connect
from .openai import async_client


def use_kryptcode(gw: Any = None, **openai_kwargs) -> Any:
    """Make KryptCode the default OpenAI client for every agent. Returns the gateway."""
    from agents import set_default_openai_client

    gw = gateway_or_connect(gw)
    set_default_openai_client(async_client(gw, **openai_kwargs), use_for_tracing=False)
    return gw


def model(gw: Any, name: str, *, api: Literal["responses", "chat_completions"] = "responses", **openai_kwargs):
    """A model for one Agent, going through KryptCode as the given KryptCode agent."""
    from agents import OpenAIChatCompletionsModel, OpenAIResponsesModel

    gw = gateway_or_connect(gw)
    oai = async_client(gw, **openai_kwargs)
    if api == "chat_completions":
        return OpenAIChatCompletionsModel(model=name, openai_client=oai)
    if api == "responses":
        return OpenAIResponsesModel(model=name, openai_client=oai)
    raise ValueError("api must be 'responses' or 'chat_completions'")


def mcp_params(gw: Any = None) -> dict:
    """Extra params for MCPServerStreamableHttp / MCPServerSse so MCP traffic goes through KryptCode."""
    from .mcp import client_factory

    return {"httpx_client_factory": client_factory(gateway_or_connect(gw))}
