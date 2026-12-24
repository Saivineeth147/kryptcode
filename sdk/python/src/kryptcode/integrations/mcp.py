"""Remote MCP servers (streamable HTTP and SSE) through KryptCode.

KryptCode checks every `tools/call` against its MCP tool rules, hides denied
tools from `tools/list`, and keeps OAuth refresh tokens for the server out
of your process. This gives the MCP SDK (and frameworks built on it) a
client factory that sends MCP traffic through the gateway:

    from kryptcode.integrations.mcp import client_factory
    async with streamablehttp_client(url, httpx_client_factory=client_factory(gw)) as ...
"""

from __future__ import annotations

from typing import Any

from ._util import gateway_or_connect, http_module_in

# MCP SDK defaults: 30 s for connect, write and pool; 300 s to read, since a server may hold a stream open.
_TIMEOUT = 30.0
_READ_TIMEOUT = 300.0


def client_factory(gw: Any = None, module: str | None = None):
    """An `httpx_client_factory` for the MCP SDK. module, "httpx" or "httpx2", is for others built on one of them."""
    import importlib

    gw = gateway_or_connect(gw)
    mod = importlib.import_module(module) if module else http_module_in("mcp.shared._httpx_utils")

    def factory(headers=None, timeout=None, auth=None):
        kwargs: dict = {"timeout": timeout or mod.Timeout(_TIMEOUT, read=_READ_TIMEOUT)}
        if headers is not None:
            kwargs["headers"] = headers
        if auth is not None:
            kwargs["auth"] = auth
        return gw.client(mod, is_async=True, **kwargs)

    return factory
