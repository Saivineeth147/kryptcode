from __future__ import annotations

import importlib
import ipaddress
import os
import ssl
import urllib.parse
import urllib.request
import warnings
from typing import Any, Dict, Iterable, List, Mapping, Optional

from . import _discover, _transport
from ._errors import GatewayNotFound, GatewayUnavailable, KryptCodeWarning

# Client settings that would route around the gateway or weaken TLS.
_FORBIDDEN_CLIENT_ARGS = ("proxy", "proxies", "mounts", "transport", "verify", "trust_env", "app", "uds")


class Gateway:
    """The KryptCode gateway as one agent sees it.

    Make one with `kryptcode.connect(agent)`. It hands out HTTP clients,
    placeholders and a subprocess environment for that agent. Several
    Gateway objects for different agents can live in one process: each
    agent's traffic carries its own token, so KryptCode applies that
    agent's rules and logs it under that agent's name.
    """

    def __init__(self, exports: Mapping[str, str], unsets: Iterable[str] = (), *, from_environ: bool = False):
        self._exports: Dict[str, str] = dict(exports)
        self._unsets: List[str] = list(unsets)
        self._from_environ = from_environ
        self._proxy_url = self._exports["HTTPS_PROXY"]
        u = urllib.parse.urlsplit(self._proxy_url)
        if u.scheme != "http" or not u.hostname or not u.port:
            raise GatewayNotFound("HTTPS_PROXY is not an http://host:port address")
        self.agent: str = self._exports.get("KRYPTCODE_AGENT") or urllib.parse.unquote(u.username or "")
        self.address: str = f"[{u.hostname}]:{u.port}" if ":" in u.hostname else f"{u.hostname}:{u.port}"
        self._host, self._port = u.hostname, u.port
        self.ca_bundle: str = self._exports.get("SSL_CERT_FILE") or self._exports.get("REQUESTS_CA_BUNDLE") or ""
        self.ca_cert: str = self._exports.get("NODE_EXTRA_CA_CERTS") or self.ca_bundle
        if not self.ca_bundle or not os.path.isfile(self.ca_bundle):
            raise GatewayNotFound(f"KryptCode CA bundle not found ({self.ca_bundle or 'not set'}); run: kryptcode init")
        self._ssl: Optional[ssl.SSLContext] = None

    def __repr__(self) -> str:  # never shows the agent token
        return f"<kryptcode.Gateway agent={self.agent!r} address={self.address!r}>"

    # ----- placeholders -----

    @property
    def placeholders(self) -> Dict[str, str]:
        """Environment variable name -> placeholder, for every secret exported to this agent."""
        if self._from_environ:
            return {}
        return {k: v for k, v in self._exports.items() if not _discover.is_gateway_var(k)}

    def placeholder(self, name: str) -> str:
        """The placeholder exported under `name` (for example "OPENAI_API_KEY")."""
        p = self.placeholders
        if name in p:
            return p[name]
        if self._from_environ and os.environ.get(name):
            # Started by `kryptcode exec`: placeholders are in the environment.
            return os.environ[name]
        have = ", ".join(sorted(p)) or "none"
        raise KeyError(f"no KryptCode placeholder is exported as {name} for agent {self.agent!r} "
                       f"(exported: {have}). Add it to a secret's export_as in the KryptCode config.")

    # ----- TLS -----

    def ssl_context(self) -> ssl.SSLContext:
        """Verifies servers against the KryptCode CA bundle (your system roots plus the KryptCode CA)."""
        if self._ssl is None:
            self._ssl = ssl.create_default_context(cafile=self.ca_bundle)
        return self._ssl

    def _is_self(self, host: str, port: int) -> bool:
        if port != self._port:
            return False
        if host == self._host or host == "localhost":
            return True
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
            return ip.is_loopback and ipaddress.ip_address(self._host).is_loopback
        except ValueError:
            return False

    # ----- HTTP clients -----

    def transport(self, module: Any = "httpx", *, is_async: bool = False, **kwargs):
        """A transport for `module` ("httpx", "httpx2" or the module itself) that only talks to the gateway."""
        mod = importlib.import_module(module) if isinstance(module, str) else module
        cls, _, _ = _transport.transport_classes(mod, is_async)
        return cls(self, **kwargs)

    def client(self, module: Any = "httpx", *, is_async: bool = False, cls: Any = None, **kwargs):
        """An httpx or httpx2 client whose every request goes through the gateway.

        `cls` lets an SDK pass its own client class (such as
        `openai.DefaultHttpxClient`) to keep its defaults.
        """
        bad = [k for k in _FORBIDDEN_CLIENT_ARGS if k in kwargs]
        if bad:
            raise TypeError(f"{', '.join(bad)} would route around or weaken KryptCode; the gateway sets these")
        mod = importlib.import_module(module) if isinstance(module, str) else module
        if cls is None:
            cls = mod.AsyncClient if is_async else mod.Client
        return cls(transport=self.transport(mod, is_async=is_async), trust_env=False, **kwargs)

    def httpx_client(self, **kwargs):
        return self.client("httpx", **kwargs)

    def async_httpx_client(self, **kwargs):
        return self.client("httpx", is_async=True, **kwargs)

    def httpx2_client(self, **kwargs):
        return self.client("httpx2", **kwargs)

    def async_httpx2_client(self, **kwargs):
        return self.client("httpx2", is_async=True, **kwargs)

    def requests_session(self):
        """A requests.Session that goes through the gateway and ignores proxy environment variables."""
        import requests

        s = requests.Session()
        s.trust_env = False
        s.proxies = {"http": self._proxy_url, "https": self._proxy_url}
        s.verify = self.ca_bundle
        return s

    # ----- subprocesses -----

    def env(self, base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        """Environment for a child process (an agent CLI, an MCP server): what `kryptcode exec` would set.

        Starts from `base` (default: this process's environment), removes what
        `kryptcode env` says to remove (real secrets, proxy settings that
        bypass KryptCode) and adds the gateway settings and placeholders.
        """
        out = dict(os.environ if base is None else base)
        # Windows does not tell case apart, and os.environ has every name in upper case there.
        same = str.upper if os.name == "nt" else str
        drop = {same(k) for k in self._unsets}
        if os.name == "nt":
            drop.update(same(k) for k in self._exports)
        for k in list(out):
            if same(k) in drop or k.lower() in ("https_proxy", "http_proxy", "all_proxy", "no_proxy"):
                out.pop(k)
        out.update(self._exports)
        return out

    # ----- health -----

    def check(self, timeout: float = 3.0) -> None:
        """Raise GatewayUnavailable unless KryptCode answers at its address."""
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"http://{self.address}/__kryptcode/health", timeout=timeout) as r:
                if r.status == 200:
                    return
        except OSError as e:
            raise GatewayUnavailable(f"KryptCode is not answering at {self.address}. Start it with: kryptcode run ({e})") from None
        raise GatewayUnavailable(f"KryptCode at {self.address} did not report healthy")


def connect(agent: Optional[str] = None, *, config: Optional[str] = None, binary: Optional[str] = None,
            check: bool = True, timeout: float = 10.0) -> Gateway:
    """Set up the gateway for one agent.

    Runs `kryptcode env --agent AGENT` (the binary is the only thing that
    reads the config and token files). Inside `kryptcode exec`, with no
    binary on PATH, the settings come from the environment instead.

    agent:   agent name from the KryptCode config; default $KRYPTCODE_AGENT.
    config:  config file; default $KRYPTCODE_CONFIG or ~/.kryptcode/kryptcode.yaml.
    binary:  path to kryptcode; default $KRYPTCODE_BIN or `kryptcode` on PATH.
    check:   fail now if the gateway is not running.
    """
    agent = agent or os.environ.get("KRYPTCODE_AGENT")
    if not agent:
        raise GatewayNotFound("name the agent: kryptcode.connect('my-agent') (or set KRYPTCODE_AGENT)")
    gw: Optional[Gateway] = None
    if config is None and _discover.find_binary(binary) is None:
        got = _discover.from_environ(os.environ)
        if got and got[0].get("KRYPTCODE_AGENT") == agent:
            gw = Gateway(got[0], got[1], from_environ=True)
    if gw is None:
        try:
            exports, unsets = _discover.run_env(agent, config=config, binary=binary, timeout=timeout)
            gw = Gateway(exports, unsets)
        except GatewayNotFound:
            # Inside `kryptcode exec` the agent's token variable may have been removed,
            # so `kryptcode env` cannot run; the environment already has the settings.
            got = _discover.from_environ(os.environ) if config is None else None
            if not (got and got[0].get("KRYPTCODE_AGENT") == agent):
                raise
            gw = Gateway(got[0], got[1], from_environ=True)
    still = [name for name in gw._unsets if os.environ.get(name)]  # an empty variable holds no secret and no proxy
    if still:
        warnings.warn(unset_warning(still), KryptCodeWarning, stacklevel=2)
    if check:
        gw.check()
    return gw


def unset_warning(names) -> str:
    return (f"still set in this process: {', '.join(sorted(set(names)))}. They hold secrets KryptCode manages or "
            "proxy settings that bypass it, and code that does not use the KryptCode client can use them. "
            "Remove them, or start the app with `kryptcode exec`.")
