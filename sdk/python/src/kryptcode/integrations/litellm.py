"""LiteLLM, as an SDK and as a proxy server.

LiteLLM makes its outbound calls with many clients (httpx, aiohttp, the
provider SDKs), and all of them follow the process's proxy settings. So
the LiteLLM integration works at the process level:

SDK, in a process of its own:

    from kryptcode.integrations import litellm as kc
    kc.configure("my-agent")
    litellm.completion(model="openai/gpt-5", messages=[...])   # uses the placeholder

Proxy server: LiteLLM holds only placeholders, so a leaked LiteLLM config,
database or process memory gives away nothing that works. In the folder of
your config.yaml, add kryptcode_litellm.py:

    from kryptcode.integrations.litellm import KryptCodeSecretManager

and in config.yaml:

    general_settings:
      key_management_system: custom
      key_management_settings:
        custom_secret_manager: kryptcode_litellm.KryptCodeSecretManager

    model_list:
      - model_name: gpt-5
        litellm_params: {model: openai/gpt-5, api_key: os.environ/OPENAI_API_KEY}

then start the proxy with `kryptcode exec --agent litellm -- litellm --config config.yaml`.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
from typing import Any, MutableMapping, Optional

from ._util import gateway_or_connect

_log = logging.getLogger("kryptcode")

# LiteLLM asks its secret manager for its own settings too, not only for keys.
# These still come from the environment: a made-up value would break LiteLLM
# (a base URL) or open it (its master key). LITELLM_PROXY_API_KEY is a key for
# another LiteLLM proxy, so it is not one of them.
_LITELLM_OWN = re.compile(
    r"(?!LITELLM_PROXY_API_KEY$)LITELLM_.*|REDIS_.*|DATABASE_URL|DIRECT_URL|CONFIG_FILE_PATH|WORKER_CONFIG"
    r"|(.*_)?(BASE|URL|ENDPOINT|HOST|PORT|REGION|REGION_NAME|LOCATION|PROJECT|ORGANIZATION|VERSION|TYPE"
    r"|(ACCOUNT|PROJECT|SPACE|TENANT|WORKSPACE)_ID)")
_SWITCH = ("true", "false", "0", "1")


def _looks_like_placeholder(value: str) -> bool:
    return value.startswith("kcp_") or "kryptcode" in value.lower()


def configure(gw: Any = None, environ: Optional[MutableMapping[str, str]] = None) -> Any:
    """Send all of LiteLLM's traffic in this process through KryptCode. Returns the gateway.

    Changes the process environment (proxy, CA and placeholder variables;
    real secrets named by `kryptcode env` are removed) and LiteLLM's own
    client settings. Use it in a process that runs LiteLLM, not in an app
    that also talks to other services directly.
    """
    import litellm

    gw = gateway_or_connect(gw)
    target = os.environ if environ is None else environ
    for k in gw._unsets:
        target.pop(k, None)
    for k in list(target):
        if k.lower() in ("https_proxy", "http_proxy", "all_proxy", "no_proxy"):
            del target[k]
    target.update(gw._exports)
    litellm.ssl_verify = gw.ca_bundle
    litellm.client_session = gw.client("httpx")
    litellm.aclient_session = gw.client("httpx", is_async=True)
    return gw


def _secret_manager_base():
    from litellm.integrations.custom_secret_manager import CustomSecretManager

    return CustomSecretManager


def __getattr__(name: str):
    # Defined lazily so importing this module does not import LiteLLM.
    if name != "KryptCodeSecretManager":
        raise AttributeError(name)

    class KryptCodeSecretManager(_secret_manager_base()):
        """A LiteLLM secret manager that answers with KryptCode placeholders.

        `os.environ/OPENAI_API_KEY` in the LiteLLM config resolves to the
        placeholder KryptCode exports as OPENAI_API_KEY for the agent
        (KRYPTCODE_AGENT, default "litellm").

        When a secret manager has no answer or fails, LiteLLM reads the
        environment itself. So a name that KryptCode does not export but the
        environment has resolves to `kryptcode-has-no-value-for-NAME-...`,
        which no provider accepts, also when KryptCode cannot be reached.
        LiteLLM's own settings, such as LITELLM_MASTER_KEY and OPENAI_API_BASE,
        still come from the environment.
        """

        def __init__(self, agent: Optional[str] = None, gateway: Any = None, **kwargs: Any):
            super().__init__(secret_manager_name="kryptcode", **kwargs)
            self._agent = agent or os.environ.get("KRYPTCODE_AGENT") or "litellm"
            self._gw = gateway
            self._nonce = secrets.token_hex(16)

        def _gateway(self):
            if self._gw is None:
                from .._gateway import connect

                self._gw = connect(self._agent)
            return self._gw

        def sync_read_secret(self, secret_name: str, optional_params=None, timeout=None) -> Optional[str]:
            name = secret_name.split("os.environ/", 1)[-1]
            try:
                gw = self._gateway()
                value = gw.placeholder(name)
                # Without the kryptcode binary the gateway reads the environment, which can also hold real keys.
                if not gw._from_environ or _looks_like_placeholder(value):
                    return value
            except KeyError:
                pass
            except Exception as e:  # LiteLLM would answer any error with the environment's value
                _log.warning("no placeholder for %s: %s", name, e)
            return self._unknown(name)

        def _unknown(self, name: str) -> Optional[str]:
            value = os.environ.get(name)
            if not value:
                return None  # LiteLLM finds nothing in the environment either
            if _looks_like_placeholder(value):
                return value  # what `kryptcode exec` put there; KryptCode cannot be asked right now
            if _LITELLM_OWN.fullmatch(name) or value.lower() in _SWITCH:
                return None
            # The random end keeps it from being a password anyone can guess, should LiteLLM use it as one.
            return f"kryptcode-has-no-value-for-{name}-{self._nonce}"

        async def async_read_secret(self, secret_name: str, optional_params=None, timeout=None) -> Optional[str]:
            return self.sync_read_secret(secret_name, optional_params, timeout)

    KryptCodeSecretManager.__module__ = __name__
    globals()["KryptCodeSecretManager"] = KryptCodeSecretManager
    return KryptCodeSecretManager
