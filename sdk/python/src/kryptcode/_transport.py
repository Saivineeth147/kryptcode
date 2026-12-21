"""HTTP transports that send everything through the gateway.

Built for httpx and for httpx2 (the OpenAI and Anthropic SDKs and several
frameworks use httpx2; LiteLLM and others use httpx). The two share one API,
so the classes are made per module.

What the transport adds over `proxy=`:

* it never falls back to a direct connection and ignores proxy environment
  variables (trust_env is off);
* a refused tunnel (host not allowed, wrong agent token) comes back as a
  final 403 or 407 response with KryptCode's headers, instead of a
  connection error that SDKs would retry;
* a gateway that is not running raises GatewayUnavailable, and a TLS
  failure inside the tunnel raises UntrustedCertificate. Both subclass the
  module's ConnectError, so SDKs treat them as connection errors.
"""

from __future__ import annotations

import json
import ssl
import threading
from typing import Any, Dict, Tuple

from . import _errors

_cache: Dict[Tuple[str, bool], Any] = {}
_lock = threading.Lock()


def _status_of(exc: BaseException) -> int:
    head = str(exc).strip().split(" ", 1)[0]
    return int(head) if head.isdigit() else 0


def _is_tls_failure(exc: BaseException) -> bool:
    for e in _errors._chain(exc):
        if isinstance(e, ssl.SSLCertVerificationError):
            return True
    return False


def _refusal_response(mod: Any, gw: Any, request: Any, exc: BaseException):
    """A refused CONNECT, as the response KryptCode would give inside a tunnel. None if not a refusal."""
    status = _status_of(exc)
    reason = _errors.TUNNEL_REASONS.get(status)
    if reason is None:
        return None
    host = request.url.host
    port = request.url.port or (443 if request.url.scheme == "https" else 80)
    if status == 403 and gw._is_self(host, port):
        reason = "loop_to_kryptcode"
    message = "kryptcode: unknown agent or wrong token" if status == 407 else "blocked by kryptcode"
    body = {"error": message, "reason": reason, "host": f"{host}:{port}"}
    return mod.Response(
        status,
        headers={"Content-Type": "application/json", "X-KryptCode-Decision": "deny", "X-KryptCode-Reason": reason},
        content=json.dumps(body).encode(),
        request=request,
    )


def transport_classes(mod: Any, is_async: bool):
    key = (mod.__name__, is_async)
    with _lock:
        if key in _cache:
            return _cache[key]

        class GatewayUnavailable(mod.ConnectError, _errors.GatewayUnavailable):
            pass

        class UntrustedCertificate(mod.ConnectError, _errors.UntrustedCertificate):
            pass

        def _translate(gw, request, e):
            if isinstance(e, mod.ProxyError):
                return _refusal_response(mod, gw, request, e), None
            if isinstance(e, mod.ConnectError):
                if _is_tls_failure(e):
                    return None, UntrustedCertificate(
                        f"TLS to {request.url.host} through KryptCode failed certificate checks. "
                        f"Is the KryptCode CA in {gw.ca_bundle}? ({e})", request=request)
                return None, GatewayUnavailable(
                    f"KryptCode is not answering at {gw.address}. Start it with: kryptcode run ({e})",
                    request=request)
            return None, None

        if is_async:
            class Transport(mod.AsyncBaseTransport):
                def __init__(self, gw, **kw):
                    self._gw = gw
                    self._inner = mod.AsyncHTTPTransport(
                        proxy=mod.Proxy(gw._proxy_url), verify=gw.ssl_context(), trust_env=False, **kw)

                async def handle_async_request(self, request):
                    try:
                        return await self._inner.handle_async_request(request)
                    except (mod.ProxyError, mod.ConnectError) as e:
                        resp, err = _translate(self._gw, request, e)
                        if resp is not None:
                            return resp
                        if err is not None:
                            raise err from e
                        raise

                async def aclose(self):
                    await self._inner.aclose()
        else:
            class Transport(mod.BaseTransport):
                def __init__(self, gw, **kw):
                    self._gw = gw
                    self._inner = mod.HTTPTransport(
                        proxy=mod.Proxy(gw._proxy_url), verify=gw.ssl_context(), trust_env=False, **kw)

                def handle_request(self, request):
                    try:
                        return self._inner.handle_request(request)
                    except (mod.ProxyError, mod.ConnectError) as e:
                        resp, err = _translate(self._gw, request, e)
                        if resp is not None:
                            return resp
                        if err is not None:
                            raise err from e
                        raise

                def close(self):
                    self._inner.close()

        Transport.__name__ = Transport.__qualname__ = "KryptCodeAsyncTransport" if is_async else "KryptCodeTransport"
        _cache[key] = (Transport, GatewayUnavailable, UntrustedCertificate)
        return _cache[key]
