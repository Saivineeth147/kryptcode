"""LangChain and LangGraph chat models.

    from kryptcode.integrations.langchain import chat_openai, chat_anthropic
    llm = chat_openai("my-agent", model="gpt-5")
    graph = create_react_agent(llm, tools)

Both sync and async calls go through KryptCode.
"""

from __future__ import annotations

from typing import Any

from ._util import gateway_or_connect


def chat_openai(gw: Any = None, *, api_key_env: str = "OPENAI_API_KEY", **kwargs):
    """langchain_openai.ChatOpenAI through KryptCode. Other arguments go to ChatOpenAI."""
    from langchain_openai import ChatOpenAI

    from .openai import http_client

    gw = gateway_or_connect(gw)
    if "api_key" not in kwargs:
        kwargs["api_key"] = gw.placeholder(api_key_env)
    return ChatOpenAI(http_client=http_client(gw), http_async_client=http_client(gw, is_async=True), **kwargs)


def chat_anthropic(gw: Any = None, *, api_key_env: str = "ANTHROPIC_API_KEY", **kwargs):
    """langchain_anthropic.ChatAnthropic through KryptCode. Other arguments go to ChatAnthropic."""
    from langchain_anthropic import ChatAnthropic

    from .anthropic import http_client

    gw = gateway_or_connect(gw)
    if "api_key" not in kwargs:
        kwargs["api_key"] = gw.placeholder(api_key_env)
    return ChatAnthropic(http_client=http_client(gw), http_async_client=http_client(gw, is_async=True), **kwargs)
