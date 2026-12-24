"""Find the gateway an agent should use.

The kryptcode binary is the one source of truth: `kryptcode env --agent NAME`
prints the proxy address with the agent's token, the CA files and every
placeholder. This module runs it and reads its output, so the library never
parses the config or reads secrets itself.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Dict, List, Mapping, Optional, Tuple

from ._errors import GatewayNotFound

# Variables `kryptcode env` sets that are gateway settings, not placeholders.
GATEWAY_VARS = frozenset(
    {
        "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
        "NO_PROXY", "no_proxy", "NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY", "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "CODEX_CA_CERTIFICATE",
        "CURL_HOME", "KRYPTCODE_AGENT",
    }
)


def is_gateway_var(name: str) -> bool:
    """GATEWAY_VARS, and the numbered GIT_CONFIG_* settings set on Windows."""
    return name in GATEWAY_VARS or name.startswith("GIT_CONFIG_")


def _unquote(v: str) -> str:
    """Undo kryptcode's shell quoting: '...' with ' written as '\\''."""
    if len(v) < 2 or v[0] != "'" or v[-1] != "'":
        raise ValueError("value is not single-quoted")
    parts = v[1:-1].split("'\\''")
    if any("'" in p for p in parts):
        raise ValueError("stray quote in value")
    return "'".join(parts)


def parse_env_output(text: str) -> Tuple[Dict[str, str], List[str]]:
    """Parse `kryptcode env` output into (exports, unsets)."""
    exports: Dict[str, str] = {}
    unsets: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("unset "):
            name = line[len("unset "):].strip()
            if name:
                unsets.append(name)
            continue
        if not line.startswith("export "):
            raise GatewayNotFound(f"unexpected line from kryptcode env: {line[:40]!r}")
        name, sep, value = line[len("export "):].partition("=")
        if not sep or not name:
            raise GatewayNotFound("unexpected export line from kryptcode env")
        try:
            exports[name] = _unquote(value)
        except ValueError:
            raise GatewayNotFound(f"could not read the value of {name} from kryptcode env") from None
    if "HTTPS_PROXY" not in exports:
        raise GatewayNotFound("kryptcode env printed no HTTPS_PROXY")
    return exports, unsets


def find_binary(binary: Optional[str]) -> Optional[str]:
    b = binary or os.environ.get("KRYPTCODE_BIN") or "kryptcode"
    if os.path.sep in b or (os.altsep and os.altsep in b):
        return b if os.path.exists(b) else None
    return shutil.which(b)


def run_env(agent: str, *, config: Optional[str], binary: Optional[str], timeout: float,
            environ: Optional[Mapping[str, str]] = None) -> Tuple[Dict[str, str], List[str]]:
    path = find_binary(binary)
    if path is None:
        raise GatewayNotFound(
            "kryptcode is not on PATH. Install it (https://kryptcode.com/docs/install), "
            "pass binary=..., or set KRYPTCODE_BIN.")
    args = [path, "env", "--agent", agent]
    if config:
        args += ["--config", config]
    try:
        p = subprocess.run(args, capture_output=True, encoding="utf-8", errors="surrogateescape", timeout=timeout,
                           env=dict(environ) if environ is not None else None)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise GatewayNotFound(f"could not run kryptcode env: {e}") from None
    if p.returncode != 0:
        msg = (p.stderr or "").strip().splitlines()
        raise GatewayNotFound("kryptcode env failed: " + (msg[-1] if msg else f"exit {p.returncode}"))
    return parse_env_output(p.stdout)


def from_environ(environ: Mapping[str, str]) -> Optional[Tuple[Dict[str, str], List[str]]]:
    """Settings from the current environment, when the process was started by `kryptcode exec`."""
    if not environ.get("KRYPTCODE_AGENT") or not environ.get("HTTPS_PROXY"):
        return None
    exports = {k: environ[k] for k in GATEWAY_VARS if k in environ}
    return exports, []
