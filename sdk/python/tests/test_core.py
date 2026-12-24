import os
import socket
import ssl
import subprocess
import sys
import time

import httpx
import pytest

import kryptcode
from kryptcode import _discover
from kryptcode._gateway import Gateway

from conftest import audit_lines

MODULES = ["httpx", "httpx2"]


def _mod(name):
    return pytest.importorskip(name)


# ----- discovery -----

def test_parse_env_output_quotes_and_unsets():
    text = (
        "unset GLOBAL_AGENT_HTTPS_PROXY\n"
        "export HTTPS_PROXY='http://a:t@127.0.0.1:1'\n"
        "export WEIRD='it'\\''s a \"test\"'\n"
        "export EMPTY=''\n"
    )
    exports, unsets = _discover.parse_env_output(text)
    assert unsets == ["GLOBAL_AGENT_HTTPS_PROXY"]
    assert exports["WEIRD"] == "it's a \"test\""
    assert exports["EMPTY"] == ""


@pytest.mark.parametrize("bad", [
    "export X=unquoted\nexport HTTPS_PROXY='http://a@1.2.3.4:1'\n",
    "export X='a'b'\nexport HTTPS_PROXY='http://a@1.2.3.4:1'\n",
    "echo hi\n",
    "export X='a'\n",  # no HTTPS_PROXY
])
def test_parse_env_output_rejects_bad_input(bad):
    with pytest.raises(kryptcode.GatewayNotFound):
        _discover.parse_env_output(bad)


def test_connect_reads_placeholders(alpha):
    assert alpha.agent == "alpha"
    assert alpha.placeholder("OPENAI_API_KEY") == "kcp_openai"
    assert alpha.placeholder("ANTHROPIC_API_KEY") == "sk-ant-kryptcode-lab"  # custom placeholder
    assert "HTTPS_PROXY" not in alpha.placeholders


def test_repr_never_shows_token(alpha, lab):
    token = (lab.config.parent / "agents" / "alpha.token").read_text().strip()
    assert token not in repr(alpha) and token not in str(alpha)


def test_missing_placeholder_is_a_clear_error(alpha):
    with pytest.raises(KeyError, match="export_as"):
        alpha.placeholder("NOPE_API_KEY")


def test_unknown_agent(lab):
    with pytest.raises(kryptcode.GatewayNotFound, match="not in the config"):
        kryptcode.connect("nobody", config=str(lab.config))


def test_missing_binary(lab, monkeypatch):
    monkeypatch.delenv("KRYPTCODE_AGENT", raising=False)
    with pytest.raises(kryptcode.GatewayNotFound, match="not on PATH"):
        kryptcode.connect("alpha", config=str(lab.config), binary="/nonexistent/kryptcode")


def test_no_agent_named(monkeypatch):
    monkeypatch.delenv("KRYPTCODE_AGENT", raising=False)
    with pytest.raises(kryptcode.GatewayNotFound, match="name the agent"):
        kryptcode.connect()


def test_no_warning_when_nothing_to_remove(lab, monkeypatch):
    import warnings

    for k in list(os.environ):
        if "proxy" in k.lower() or k.startswith("LAB_"):
            monkeypatch.delenv(k)
    with warnings.catch_warnings():
        warnings.simplefilter("error", kryptcode.KryptCodeWarning)
        kryptcode.connect("alpha", config=str(lab.config))


def test_inside_kryptcode_exec_without_binary(alpha, monkeypatch):
    # kryptcode exec sets these; with no binary on PATH the environment is used.
    for k, v in alpha._exports.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("KRYPTCODE_BIN", "/nonexistent/kryptcode")
    gw = kryptcode.connect("alpha")
    assert gw.address == alpha.address
    assert gw.placeholder("OPENAI_API_KEY") == "kcp_openai"
    # A different agent name than the one exec set is not guessed.
    with pytest.raises(kryptcode.GatewayNotFound):
        kryptcode.connect("beta")


# ----- requests through the gateway -----

@pytest.mark.parametrize("modname", MODULES)
def test_real_key_swapped_in_and_echo_scrubbed(alpha, upstream, seen, lab, modname):
    _mod(modname)
    with alpha.client(modname) as c:
        r = c.post(f"{upstream}/v1/chat/completions", json={"model": "m"},
                   headers={"Authorization": f"Bearer {alpha.placeholder('OPENAI_API_KEY')}"})
        assert r.status_code == 200
        assert seen.all()[-1]["key_ok"] is True
        r = c.get(f"{upstream}/echo", headers={"Authorization": "Bearer kcp_openai"})
        assert r.json() == {"authorization": "Bearer kcp_openai"}
        assert lab.openai_key not in r.text


@pytest.mark.parametrize("modname", MODULES)
async def test_async_client(alpha, upstream, seen, modname):
    _mod(modname)
    async with alpha.client(modname, is_async=True) as c:
        r = await c.post(f"{upstream}/v1/chat/completions", json={"model": "m"},
                         headers={"Authorization": "Bearer kcp_openai"})
        assert r.status_code == 200 and seen.all()[-1]["key_ok"]
        r = await c.get("https://example.com/")
        d = kryptcode.denial(r)
        assert d and d.reason == "host_not_allowed"


@pytest.mark.parametrize("modname", MODULES)
def test_policy_denial_is_readable(alpha, upstream, seen, lab, modname):
    _mod(modname)
    with alpha.client(modname) as c:
        r = c.post(f"{upstream}/admin/drop", json={})
    assert r.status_code == 403
    d = kryptcode.denial(r)
    assert d.reason == "policy" and d.rule == "admin" and d.status == 403
    assert any(e.get("id") == d.audit_id and e["decision"] == "deny" for e in audit_lines(lab))
    assert seen.all() == []  # never reached the API
    with pytest.raises(kryptcode.Denied) as ei:
        kryptcode.raise_for_denial(r)
    assert ei.value.denial == d


@pytest.mark.parametrize("modname", MODULES)
def test_host_not_allowed_is_a_final_403(alpha, lab, modname):
    mod = _mod(modname)
    before = len(audit_lines(lab))
    with alpha.client(modname) as c:
        r = c.get("https://evil.example/upload")
    assert r.status_code == 403
    d = kryptcode.denial(r)
    assert d.reason == "host_not_allowed" and d.host == "evil.example:443"
    assert isinstance(r, mod.Response)
    new = audit_lines(lab)[before:]
    assert [e["reason"] for e in new] == ["host_not_allowed"]


def test_loop_to_gateway(alpha):
    with alpha.httpx_client() as c:
        r = c.get(f"https://{alpha.address}/")
    d = kryptcode.denial(r)
    assert d.reason == "loop_to_kryptcode"


def test_wrong_agent_token_is_407(alpha):
    exports = dict(alpha._exports)
    exports["HTTPS_PROXY"] = exports["HTTPS_PROXY"].replace("alpha:", "alpha:wrong", 1)
    gw = Gateway(exports)
    with gw.httpx_client() as c:
        r = c.get("https://example.com/")
    assert r.status_code == 407
    assert kryptcode.denial(r).reason == "agent_auth_failed"


def test_agents_get_their_own_rules_and_audit_names(alpha, beta, upstream, lab, seen):
    body = {"model": "m", "max_tokens": 5, "messages": []}
    with alpha.httpx_client() as a, beta.httpx_client() as b:
        ra = a.post(f"{upstream}/v1/messages", json=body, headers={"x-api-key": alpha.placeholder("ANTHROPIC_API_KEY")})
        rb = b.post(f"{upstream}/v1/messages", json=body, headers={"x-api-key": beta.placeholder("ANTHROPIC_API_KEY")})
    assert ra.status_code == 200
    assert kryptcode.denial(rb).rule == "beta-no-messages"
    agents = {e["agent"] for e in audit_lines(lab)[-2:]}
    assert agents == {"alpha", "beta"}


def test_secret_bound_to_other_agent_is_not_swapped(beta, upstream, seen, lab):
    # The anthropic secret is only for alpha: beta's placeholder reaches the API unchanged.
    with beta.httpx_client() as c:
        r = c.get(f"{upstream}/echo", headers={"Authorization": "Bearer sk-ant-kryptcode-lab"})
    assert r.json()["authorization"] == "Bearer sk-ant-kryptcode-lab"
    assert lab.anthropic_key not in r.text


def test_streaming_arrives_in_pieces(alpha, upstream):
    pytest.importorskip("httpx2")
    t0 = time.monotonic()
    stamps = []
    with alpha.httpx2_client() as c:
        with c.stream("POST", f"{upstream}/v1/chat/completions", json={"model": "m", "stream": True},
                      headers={"Authorization": "Bearer kcp_openai"}) as r:
            assert r.status_code == 200
            for line in r.iter_lines():
                if line.startswith("data:"):
                    stamps.append(time.monotonic() - t0)
    assert len(stamps) >= 5
    # The fake API waits 50 ms between events; buffered output would arrive all at once.
    assert stamps[-1] - stamps[0] > 0.15


# ----- failure paths -----

def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.parametrize("modname", MODULES)
def test_gateway_down_never_goes_direct(alpha, upstream, seen, modname):
    mod = _mod(modname)
    exports = dict(alpha._exports)
    exports["HTTPS_PROXY"] = f"http://alpha:x@127.0.0.1:{_closed_port()}"
    gw = Gateway(exports)
    with gw.client(modname) as c:
        with pytest.raises(kryptcode.GatewayUnavailable) as ei:
            c.get(f"{upstream}/echo")
    assert isinstance(ei.value, mod.ConnectError)  # SDKs see a connection error
    assert seen.all() == []
    with pytest.raises(kryptcode.GatewayUnavailable):
        gw.check(timeout=1)


@pytest.mark.parametrize("modname", MODULES)
def test_untrusted_ca_fails_closed(alpha, upstream, lab, seen, modname):
    mod = _mod(modname)
    exports = dict(alpha._exports)
    exports["SSL_CERT_FILE"] = str(lab.work / "pki" / "ca.pem")  # not the KryptCode CA
    gw = Gateway(exports)
    with gw.client(modname) as c:
        with pytest.raises(kryptcode.UntrustedCertificate) as ei:
            c.get(f"{upstream}/echo")
    assert isinstance(ei.value, mod.ConnectError)
    assert kryptcode.kryptcode_error(ei.value) is ei.value


def test_missing_ca_file(alpha):
    exports = dict(alpha._exports)
    exports["SSL_CERT_FILE"] = "/nonexistent/ca-bundle.pem"
    with pytest.raises(kryptcode.GatewayNotFound, match="CA bundle"):
        Gateway(exports)


@pytest.mark.parametrize("arg", ["proxy", "transport", "verify", "trust_env", "mounts"])
def test_client_refuses_bypass_arguments(alpha, arg):
    with pytest.raises(TypeError, match="route around"):
        alpha.httpx_client(**{arg: None})


def test_ignores_proxy_environment(alpha, upstream, seen, lab, monkeypatch):
    # NO_PROXY covers 127.0.0.1 and HTTPS_PROXY points elsewhere: the client must still use the gateway.
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{_closed_port()}")
    before = len(audit_lines(lab))
    with alpha.httpx_client() as c:
        r = c.get(f"{upstream}/echo", headers={"Authorization": "Bearer kcp_openai"})
    assert r.status_code == 200
    assert len(audit_lines(lab)) == before + 1


def test_requests_session(alpha, upstream, seen):
    requests = pytest.importorskip("requests")
    s = alpha.requests_session()
    r = s.post(f"{upstream}/v1/chat/completions", json={"model": "m"}, headers={"Authorization": "Bearer kcp_openai"})
    assert r.status_code == 200 and seen.all()[-1]["key_ok"]
    r = s.post(f"{upstream}/admin/x")
    assert kryptcode.denial(r).rule == "admin"


def test_upstream_403_is_not_a_denial(alpha, upstream):
    with alpha.httpx_client() as c:
        r = c.post(f"{upstream}/v1beta/models/x:generateContent", json={}, headers={"x-goog-api-key": "wrong"})
    assert r.status_code == 403 and kryptcode.denial(r) is None


def test_config_folder_outside_ascii(lab, tmp_path):
    d = tmp_path / "Zoë Müller 日本"  # a user's name, on Windows
    subprocess.run([lab.bin, "init", "--config", str(d / "kryptcode.yaml")], check=True, capture_output=True)
    gw = kryptcode.connect("codex", config=str(d / "kryptcode.yaml"), check=False)
    assert os.path.samefile(gw.ca_bundle, d / "ca-bundle.pem")
    with gw.httpx_client():  # loads the CA from there
        pass


# ----- subprocess environment -----

@pytest.mark.skipif(os.name != "nt", reason="only Windows takes two spellings of a name for one")
def test_env_ignores_case_on_windows(alpha):
    gw = kryptcode.Gateway(alpha._exports, ["lab_openai_key", "npm_config_https_proxy"])
    base = {"LAB_OPENAI_KEY": "a-real-key", "NPM_CONFIG_HTTPS_PROXY": "http://bypass:1", "openai_api_key": "another-real-key", "Path": "kept"}
    env = gw.env(base)
    assert not {"a-real-key", "another-real-key", "http://bypass:1"} & set(env.values())
    assert env["Path"] == "kept" and env["OPENAI_API_KEY"] == "kcp_openai"


def test_env_for_child_process(alpha, lab, monkeypatch):
    monkeypatch.setenv("LAB_OPENAI_KEY", lab.openai_key)  # a real secret in the parent
    monkeypatch.setenv("npm_config_https_proxy", "http://bypass:1")
    monkeypatch.setenv("npm_config_noproxy", "")  # npm sets it to nothing in every script it runs
    with pytest.warns(kryptcode.KryptCodeWarning) as rec:
        gw = kryptcode.connect("alpha", config=str(lab.config))  # `kryptcode env` sees the parent's environment
    msg = str(rec[0].message)
    assert "LAB_OPENAI_KEY" in msg and "npm_config_https_proxy" in msg.lower()  # Python on Windows sets names in upper case
    assert lab.openai_key not in msg  # names only, never values
    assert "npm_config_noproxy" not in msg.lower()
    env = gw.env()
    assert "LAB_OPENAI_KEY" not in env
    assert "npm_config_https_proxy" not in {k.lower() for k in env}
    assert env["OPENAI_API_KEY"] == "kcp_openai"
    assert env["HTTPS_PROXY"] == gw._proxy_url and env["KRYPTCODE_AGENT"] == "alpha"
    out = subprocess.run(
        [sys.executable, "-c", "import os, urllib.request, json;"
         "print(json.dumps([os.environ.get('LAB_OPENAI_KEY'), os.environ['OPENAI_API_KEY']]))"],
        env=env, capture_output=True, text=True, check=True).stdout
    assert lab.openai_key not in out and "kcp_openai" in out


def test_child_process_traffic_goes_through_gateway(alpha, upstream, seen, lab):
    code = ("import os, ssl, urllib.request;"
            f"req = urllib.request.Request('{upstream}/echo', headers={{'Authorization': 'Bearer ' + os.environ['OPENAI_API_KEY']}});"
            "ctx = ssl.create_default_context(cafile=os.environ['SSL_CERT_FILE']);"
            "print(urllib.request.urlopen(req, context=ctx).read().decode())")
    # 127.0.0.1 is in NO_PROXY for children, as with kryptcode exec; drop it for this check.
    env = alpha.env()
    env["NO_PROXY"] = env["no_proxy"] = ""
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True).stdout
    assert "kcp_openai" in out and lab.openai_key not in out
