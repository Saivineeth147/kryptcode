from __future__ import annotations

import importlib
from typing import Any


def http_module_of(client_cls: Any):
    """The httpx-style module (httpx or httpx2) a client class is built on."""
    for base in getattr(client_cls, "__mro__", ()):
        root = (getattr(base, "__module__", "") or "").split(".")[0]
        if root in ("httpx", "httpx2"):
            return importlib.import_module(root)
    raise TypeError(f"{client_cls!r} is not an httpx or httpx2 client class")


def gateway_or_connect(gw: Any):
    """Accept a Gateway, or an agent name to connect with."""
    from .._gateway import Gateway, connect

    if isinstance(gw, Gateway):
        return gw
    if isinstance(gw, str) or gw is None:
        return connect(gw)
    raise TypeError("pass a kryptcode.Gateway or an agent name")
