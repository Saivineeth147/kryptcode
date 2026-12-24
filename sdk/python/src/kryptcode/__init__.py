"""Python client for KryptCode, the secrets and permissions gateway for AI agents.

    import kryptcode
    gw = kryptcode.connect("researcher")           # agent name from the KryptCode config
    client = gw.httpx_client()                       # every request goes through KryptCode
    client.get("https://api.github.com/user",
               headers={"Authorization": f"Bearer {gw.placeholder('GITHUB_TOKEN')}"})

Your code holds placeholders such as `kcp_github`; KryptCode swaps in the
real secret on the way out, only for the hosts the config allows.
Integrations for agent frameworks are in `kryptcode.integrations`.
"""

from ._errors import (
    Denial,
    Denied,
    GatewayNotFound,
    GatewayUnavailable,
    KryptCodeError,
    KryptCodeWarning,
    UntrustedCertificate,
    denial,
    kryptcode_error,
    raise_for_denial,
)
from ._gateway import Gateway, connect

__all__ = [
    "Denial",
    "Denied",
    "Gateway",
    "GatewayNotFound",
    "GatewayUnavailable",
    "KryptCodeError",
    "KryptCodeWarning",
    "UntrustedCertificate",
    "connect",
    "denial",
    "kryptcode_error",
    "raise_for_denial",
]

__version__ = "0.5.1"
