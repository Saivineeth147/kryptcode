"""Errors and refusals.

KryptCode refuses a request in one of two ways, and both end up as a
`Denial` here:

* inside a tunnel (path, method, agent or MCP tool rules): a 403 response
  with `X-KryptCode-Decision: deny`, `X-KryptCode-Reason` and a JSON body
  holding the audit id and rule;
* at the tunnel itself (a host no rule allows, a wrong agent token): the
  proxy answers CONNECT with 403 or 407. HTTP libraries turn that into an
  exception; the KryptCode transport turns it back into a response with
  the same headers, so SDKs see a final 403 or 407 and do not retry it.

A server behind KryptCode could send these headers itself. The audit id in
a denial can be checked against KryptCode's audit log.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Optional


class KryptCodeError(Exception):
    """Base class for every error this library raises."""


class KryptCodeWarning(UserWarning):
    """Something in this process can still go around KryptCode."""


class GatewayNotFound(KryptCodeError):
    """The kryptcode binary or its config could not be used to set up the gateway."""


class GatewayUnavailable(KryptCodeError):
    """Nothing answered at the gateway's address. Requests are never sent around it."""


class UntrustedCertificate(KryptCodeError):
    """TLS through the gateway failed certificate checks: the KryptCode CA is not trusted."""


class Denied(KryptCodeError):
    """Raised by `raise_for_denial` when KryptCode refused a request."""

    def __init__(self, denial: "Denial"):
        super().__init__(str(denial))
        self.denial = denial


@dataclass(frozen=True)
class Denial:
    """One refusal by KryptCode."""

    status: int
    reason: str
    rule: Optional[str] = None
    audit_id: Optional[str] = None
    host: Optional[str] = None
    message: Optional[str] = None

    def __str__(self) -> str:
        parts = [f"reason: {self.reason}"]
        if self.rule:
            parts.append(f"rule: {self.rule}")
        if self.host:
            parts.append(f"host: {self.host}")
        if self.audit_id:
            parts.append(f"audit id: {self.audit_id}")
        return f"KryptCode refused the request ({', '.join(parts)})"


# Reasons the gateway gives when it refuses a CONNECT, by status.
TUNNEL_REASONS = {407: "agent_auth_failed", 403: "host_not_allowed", 400: "bad_host"}


def _headers_get(headers: Any, name: str) -> Optional[str]:
    if headers is None:
        return None
    try:
        v = headers.get(name)
    except Exception:
        return None
    if v is None:
        # Plain dicts are case-sensitive.
        try:
            for k, val in headers.items():
                if k.lower() == name.lower():
                    return val
        except Exception:
            return None
    return v


def denial_from_response(resp: Any) -> Optional[Denial]:
    """Read a Denial from an httpx, httpx2 or requests response, if it is one."""
    headers = getattr(resp, "headers", None)
    if (_headers_get(headers, "X-KryptCode-Decision") or "").lower() != "deny":
        return None
    reason = _headers_get(headers, "X-KryptCode-Reason") or "unknown"
    status = int(getattr(resp, "status_code", 0) or getattr(resp, "status", 0) or 0)
    body: dict = {}
    try:
        content = resp.content  # already read for non-streamed responses
        if isinstance(content, (bytes, bytearray)) and content[:1] == b"{":
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                body = parsed
    except Exception:
        body = {}
    return Denial(
        status=status,
        reason=str(body.get("reason") or reason),
        rule=body.get("rule") if isinstance(body.get("rule"), str) else None,
        audit_id=body.get("id") if isinstance(body.get("id"), str) else None,
        host=body.get("host") if isinstance(body.get("host"), str) else None,
        message=body.get("error") if isinstance(body.get("error"), str) else None,
    )


def _chain(exc: BaseException):
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or exc.__context__


def denial(obj: Any) -> Optional[Denial]:
    """Return the Denial behind a response or an exception, or None.

    Works with httpx and httpx2 responses, `HTTPStatusError`, and the status
    errors of SDKs that keep the response on `.response` (OpenAI, Anthropic
    and the frameworks built on them). Follows `__cause__` chains.
    """
    if obj is None:
        return None
    if isinstance(obj, BaseException):
        for e in _chain(obj):
            if isinstance(e, Denied):
                return e.denial
            r = getattr(e, "response", None)
            if r is not None:
                d = denial_from_response(r)
                if d:
                    return d
        return None
    return denial_from_response(obj)


def kryptcode_error(exc: BaseException) -> Optional[KryptCodeError]:
    """Return the KryptCodeError behind an exception (for example inside an SDK's connection error), or None."""
    for e in _chain(exc):
        if isinstance(e, KryptCodeError):
            return e
    return None


def raise_for_denial(resp: Any) -> Any:
    """Raise Denied if KryptCode refused this response; return it otherwise."""
    d = denial_from_response(resp)
    if d:
        raise Denied(d)
    return resp
