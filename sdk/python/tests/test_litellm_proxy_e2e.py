"""LiteLLM proxy server holding only placeholders, started the way the docs say:
the KryptCode secret manager in its config, and the process run through the
gateway. Child processes skip the gateway for 127.0.0.1 (NO_PROXY), so the
fake API listens on 127.0.0.2 here: Linux only.
"""

import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

import kryptcode

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs 127.0.0.2")

CONFIG = """\
model_list:
  - model_name: lab
    litellm_params:
      model: openai/m
      api_base: {api_base}
      api_key: os.environ/OPENAI_API_KEY
  - model_name: other
    litellm_params:
      model: openai/m
      api_base: {api_base}
      api_key: os.environ/OTHER_REAL_KEY
general_settings:
  key_management_system: custom
  key_management_settings:
    custom_secret_manager: kryptcode_litellm.KryptCodeSecretManager
"""


@pytest.fixture(scope="module")
def lab2():
    pytest.importorskip("litellm.proxy.proxy_server")
    from lab import Lab

    lab = Lab(host="127.0.0.2").start()
    # connect() in this process finds kryptcode through KRYPTCODE_BIN, whatever ran before.
    old = os.environ.get("KRYPTCODE_BIN")
    os.environ["KRYPTCODE_BIN"] = lab.bin
    yield lab
    if old is None:
        os.environ.pop("KRYPTCODE_BIN", None)
    else:
        os.environ["KRYPTCODE_BIN"] = old
    lab.cleanup()


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_litellm_proxy_with_placeholders_only(lab2, tmp_path):
    (tmp_path / "config.yaml").write_text(CONFIG.format(api_base=f"https://127.0.0.2:{lab2.up_port}/v1"))
    (tmp_path / "kryptcode_litellm.py").write_text("from kryptcode.integrations.litellm import KryptCodeSecretManager\n")
    gw = kryptcode.connect("alpha", config=str(lab2.config))
    env = gw.env()  # what `kryptcode exec --agent alpha` would give the proxy
    master = "sk-test-" + secrets.token_hex(16)  # LiteLLM's own client auth, not a provider key
    # KryptCode does not know this one. It is the key the fake API accepts, so a call that used it would work.
    env["OTHER_REAL_KEY"] = lab2.openai_key
    env.update(LITELLM_MASTER_KEY=master, KRYPTCODE_CONFIG=str(lab2.config), KRYPTCODE_BIN=lab2.bin, LITELLM_LOCAL_MODEL_COST_MAP="True",
               LITELLM_TELEMETRY="False")
    port = _port()
    litellm_bin = os.path.join(os.path.dirname(sys.executable), "litellm")
    log = open(tmp_path / "litellm.log", "wb")
    p = subprocess.Popen([litellm_bin, "--config", str(tmp_path / "config.yaml"), "--host", "127.0.0.1", "--port", str(port)],
                         env=env, cwd=tmp_path, stdout=log, stderr=subprocess.STDOUT)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.time() + 120
        while True:
            try:
                opener.open(f"http://127.0.0.1:{port}/health/liveliness", timeout=2).read()
                break
            except OSError:
                if p.poll() is not None or time.time() > deadline:
                    pytest.fail("litellm proxy did not start:\n" + (tmp_path / "litellm.log").read_text()[-3000:])
                time.sleep(1)
        def ask(model):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/chat/completions",
                                         data=json.dumps({"model": model, "messages": [{"role": "user", "content": "ping"}]}).encode(),
                                         headers={"Content-Type": "application/json", "Authorization": f"Bearer {master}"})
            return json.loads(opener.open(req, timeout=60).read())

        assert ask("lab")["choices"][0]["message"]["content"] == "pong from lab"
        seen = lab2.upstream.seen
        assert seen and all(s["key_ok"] for s in seen)
        n = len(seen)
        with pytest.raises(urllib.error.HTTPError):
            ask("other")
        assert len(seen) > n and not any(s["key_ok"] for s in seen[n:])
    finally:
        p.terminate()
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()
        log.close()
