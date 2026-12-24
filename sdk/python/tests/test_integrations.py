"""Each integration against the real gateway and the fake model API.

The fake API only answers when the real key arrives, so a passing call
proves the placeholder was swapped by KryptCode, not sent as is.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import kryptcode

from conftest import audit_lines

MSG = [{"role": "user", "content": "ping"}]


# ----- OpenAI SDK -----

def test_openai_sync_and_stream(alpha, upstream, seen, lab):
    pytest.importorskip("openai")
    from kryptcode.integrations.openai import client

    oai = client(alpha, base_url=f"{upstream}/v1")
    assert oai.api_key == "kcp_openai"
    r = oai.chat.completions.create(model="m", messages=MSG)
    assert r.choices[0].message.content == "pong from lab"
    text = "".join(c.choices[0].delta.content or "" for c in oai.chat.completions.create(model="m", messages=MSG, stream=True))
    assert text.strip() == "pong from lab"
    assert all(s["key_ok"] for s in seen.all()) and len(seen.all()) == 2


async def test_openai_async(alpha, upstream, seen):
    pytest.importorskip("openai")
    from kryptcode.integrations.openai import async_client

    oai = async_client(alpha, base_url=f"{upstream}/v1")
    r = await oai.chat.completions.create(model="m", messages=MSG)
    assert r.choices[0].message.content == "pong from lab"


def test_openai_denial_is_final_and_readable(alpha, lab):
    openai = pytest.importorskip("openai")
    from kryptcode.integrations.openai import client

    oai = client(alpha, base_url="https://api.not-allowed.example/v1", max_retries=2)
    before = len(audit_lines(lab))
    with pytest.raises(openai.PermissionDeniedError) as ei:
        oai.chat.completions.create(model="m", messages=MSG)
    d = kryptcode.denial(ei.value)
    assert d.reason == "host_not_allowed"
    # A refusal is final: the SDK must not retry it.
    assert len(audit_lines(lab)) == before + 1


def test_openai_gateway_down(alpha, upstream, seen):
    openai = pytest.importorskip("openai")
    from kryptcode._gateway import Gateway
    from kryptcode.integrations.openai import client

    exports = dict(alpha._exports)
    exports["HTTPS_PROXY"] = "http://alpha:x@127.0.0.1:9"
    oai = client(Gateway(exports), base_url=f"{upstream}/v1", max_retries=0)
    with pytest.raises(openai.APIConnectionError) as ei:
        oai.chat.completions.create(model="m", messages=MSG)
    assert isinstance(kryptcode.kryptcode_error(ei.value), kryptcode.GatewayUnavailable)
    assert seen.all() == []


def test_explicit_api_key_is_kept(alpha):
    pytest.importorskip("openai")
    from kryptcode.integrations.openai import client

    assert client(alpha, api_key="kcp_other").api_key == "kcp_other"


# ----- Anthropic SDK -----

def test_anthropic_sync_and_stream(alpha, upstream, seen):
    pytest.importorskip("anthropic")
    from kryptcode.integrations.anthropic import client

    c = client(alpha, base_url=upstream)
    r = c.messages.create(model="m", max_tokens=16, messages=MSG)
    assert r.content[0].text == "pong from lab"
    with c.messages.stream(model="m", max_tokens=16, messages=MSG) as s:
        assert "".join(s.text_stream).strip() == "pong from lab"
    assert all(x["key_ok"] for x in seen.all())


def test_anthropic_policy_denial_for_other_agent(beta, upstream):
    anthropic = pytest.importorskip("anthropic")
    from kryptcode.integrations.anthropic import client

    c = client(beta, base_url=upstream, max_retries=0)
    with pytest.raises(anthropic.PermissionDeniedError) as ei:
        c.messages.create(model="m", max_tokens=16, messages=MSG)
    assert kryptcode.denial(ei.value).rule == "beta-no-messages"


# ----- OpenAI Agents SDK -----

async def test_openai_agents_runner(alpha, upstream, seen):
    pytest.importorskip("agents")
    from agents import Agent, Runner, set_tracing_disabled

    from kryptcode.integrations.openai_agents import model

    set_tracing_disabled(True)
    agent = Agent(name="helper", instructions="Answer.",
                  model=model(alpha, "m", api="chat_completions", base_url=f"{upstream}/v1"))
    result = await Runner.run(agent, "ping")
    assert result.final_output == "pong from lab"
    assert seen.all() and all(x["key_ok"] for x in seen.all())


def test_openai_agents_default_client(alpha, upstream):
    pytest.importorskip("agents")
    from agents.models import _openai_shared

    from kryptcode.integrations.openai_agents import use_kryptcode

    prev = _openai_shared.get_default_openai_client()
    try:
        use_kryptcode(alpha, base_url=f"{upstream}/v1")
        c = _openai_shared.get_default_openai_client()
        assert c.api_key == "kcp_openai"
    finally:
        _openai_shared.set_default_openai_client(prev)


async def test_mcp_client_factory_goes_through_gateway(alpha, upstream, lab):
    from kryptcode.integrations.mcp import client_factory

    c = client_factory(alpha)(headers={"Authorization": "Bearer kcp_openai"})
    try:
        from mcp.shared._httpx_utils import create_mcp_http_client
    except ImportError:
        pass
    else:  # the kind of client that this version of the SDK uses
        assert isinstance(c, type(create_mcp_http_client()))
    async with c:
        r = await c.get(f"{upstream}/echo")
    assert r.json()["authorization"] == "Bearer kcp_openai"
    assert audit_lines(lab)[-1]["agent"] == "alpha"


@pytest.mark.parametrize("used, want", [({"httpx"}, "httpx"), ({"httpx2"}, "httpx2"), ({"httpx", "httpx2"}, "httpx2")])
def test_http_module_in(monkeypatch, used, want):
    import types

    from kryptcode.integrations._util import http_module_in

    m = types.ModuleType("made_up_sdk")
    for lib in ("httpx", "httpx2"):
        setattr(m, lib, pytest.importorskip(lib) if lib in used else None)
    monkeypatch.setitem(sys.modules, "made_up_sdk", m)
    assert http_module_in("made_up_sdk").__name__ == want


# ----- LangChain -----

def test_langchain_openai_sync_async_stream(alpha, upstream, seen):
    pytest.importorskip("langchain_openai")
    import asyncio

    from kryptcode.integrations.langchain import chat_openai

    llm = chat_openai(alpha, model="m", base_url=f"{upstream}/v1")
    assert llm.invoke("ping").content == "pong from lab"
    assert asyncio.run(llm.ainvoke("ping")).content == "pong from lab"
    assert "".join(c.content for c in llm.stream("ping")).strip() == "pong from lab"
    assert len(seen.all()) == 3 and all(x["key_ok"] for x in seen.all())


def test_langchain_anthropic(alpha, upstream, seen):
    ChatAnthropic = pytest.importorskip("langchain_anthropic").ChatAnthropic
    from kryptcode.integrations.langchain import chat_anthropic

    if "http_client" not in ChatAnthropic.model_fields:
        # Before 1.7.13, the last one for Python 3.10 included.
        with pytest.raises(ImportError, match="1.7.13"):
            chat_anthropic(alpha, model="m", base_url=upstream, max_tokens=16)
        assert not seen.all()
        return
    llm = chat_anthropic(alpha, model="m", base_url=upstream, max_tokens=16)
    assert llm.invoke("ping").content == "pong from lab"
    assert seen.all()[-1]["key_ok"]


# ----- Pydantic AI -----

def test_pydantic_ai_openai(alpha, upstream, seen):
    pytest.importorskip("pydantic_ai")
    from pydantic_ai import Agent
    from pydantic_ai.models.openai import OpenAIChatModel

    from kryptcode.integrations.pydantic_ai import openai_provider

    agent = Agent(OpenAIChatModel("m", provider=openai_provider(alpha, base_url=f"{upstream}/v1")))
    assert agent.run_sync("ping").output == "pong from lab"
    assert seen.all()[-1]["key_ok"]


def test_pydantic_ai_anthropic(alpha, upstream, seen):
    pytest.importorskip("pydantic_ai")
    from pydantic_ai import Agent
    from pydantic_ai.models.anthropic import AnthropicModel

    from kryptcode.integrations.pydantic_ai import anthropic_provider

    agent = Agent(AnthropicModel("m", provider=anthropic_provider(alpha, base_url=upstream)))
    assert agent.run_sync("ping").output == "pong from lab"
    assert seen.all()[-1]["key_ok"]


# ----- Google ADK / google-genai -----

def test_genai_sync_and_async(alpha, upstream, seen):
    pytest.importorskip("google.genai")
    import asyncio

    from kryptcode.integrations.google_adk import genai_client

    c = genai_client(alpha, base_url=upstream)
    assert c.models.generate_content(model="lab", contents="ping").text == "pong from lab"
    r = asyncio.run(c.aio.models.generate_content(model="lab", contents="ping"))
    assert r.text == "pong from lab"
    assert len(seen.all()) == 2 and all(x["key_ok"] for x in seen.all())


async def test_adk_agent(alpha, upstream, seen):
    pytest.importorskip("google.adk")
    from google.adk.agents import LlmAgent
    from google.adk.models.google_llm import Gemini
    from google.adk.runners import InMemoryRunner
    from google.genai import types

    from kryptcode.integrations.google_adk import gemini

    if "client" not in Gemini.model_fields:
        # Before 2.8.0.
        with pytest.raises(ImportError, match="2.8.0"):
            gemini(alpha, "lab", base_url=upstream)
        return
    agent = LlmAgent(name="helper", model=gemini(alpha, "lab", base_url=upstream), instruction="Answer.")
    runner = InMemoryRunner(agent=agent, app_name="kc")
    session = await runner.session_service.create_session(app_name="kc", user_id="u")
    out = []
    async for ev in runner.run_async(user_id="u", session_id=session.id,
                                     new_message=types.Content(role="user", parts=[types.Part(text="ping")])):
        if ev.content and ev.content.parts:
            out += [p.text for p in ev.content.parts if p.text]
    assert "pong from lab" in "".join(out)
    assert seen.all() and all(x["key_ok"] for x in seen.all())


# ----- Claude Agent SDK -----

def test_claude_agent_sdk_options(alpha, lab, monkeypatch):
    pytest.importorskip("claude_agent_sdk")
    from kryptcode.integrations.claude_agent_sdk import env, options

    monkeypatch.setenv("LAB_ANTHROPIC_KEY", lab.anthropic_key)
    monkeypatch.setenv("global_agent_https_proxy", "http://bypass:1")
    gw = kryptcode.connect("alpha", config=str(lab.config))
    o = options(gw, max_turns=1, env={"MY_VAR": "1", "HTTPS_PROXY": "http://elsewhere:1"})
    assert o.max_turns == 1
    e = o.env
    assert e["LAB_ANTHROPIC_KEY"] == "" and e["global_agent_https_proxy"] == ""
    assert e["ANTHROPIC_API_KEY"] == "sk-ant-kryptcode-lab"
    assert e["HTTPS_PROXY"] == gw._proxy_url  # caller cannot point it elsewhere
    assert e["MY_VAR"] == "1"
    assert e["NODE_EXTRA_CA_CERTS"].endswith("ca.pem")
    # Merged the way the SDK does it, the child sees no real key.
    merged = {**os.environ, **e}
    assert lab.anthropic_key not in merged.values()


# ----- LiteLLM -----

LITELLM_CHILD = r"""
import json, os, sys
import litellm
from kryptcode.integrations import litellm as kc
gw = kc.configure(sys.argv[1] if len(sys.argv) > 1 else None)
up = os.environ["LAB_UPSTREAM"]
r = litellm.completion(model="openai/m", messages=[{"role": "user", "content": "ping"}], api_base=up + "/v1",
                       api_key=os.environ["OPENAI_API_KEY"])
s = litellm.completion(model="openai/m", messages=[{"role": "user", "content": "ping"}], api_base=up + "/v1",
                       api_key=os.environ["OPENAI_API_KEY"], stream=True)
text = "".join((c.choices[0].delta.content or "") for c in s)
print(json.dumps({"content": r.choices[0].message.content, "stream": text.strip(),
                  "key": os.environ["OPENAI_API_KEY"], "real": os.environ.get("LAB_OPENAI_KEY")}))
"""


def test_litellm_configure(lab, upstream, seen):
    pytest.importorskip("litellm")
    env = dict(os.environ)
    env.update(KRYPTCODE_CONFIG=str(lab.config), KRYPTCODE_AGENT="alpha", LAB_UPSTREAM=upstream,
               LAB_OPENAI_KEY=lab.openai_key, LITELLM_LOCAL_MODEL_COST_MAP="True")
    p = subprocess.run([sys.executable, "-c", LITELLM_CHILD], env=env, capture_output=True, text=True, timeout=180)
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out == {"content": "pong from lab", "stream": "pong from lab", "key": "kcp_openai", "real": None}
    assert seen.all() and all(x["key_ok"] for x in seen.all())


def test_litellm_secret_manager(alpha):
    pytest.importorskip("litellm")
    from kryptcode.integrations.litellm import KryptCodeSecretManager
    from litellm.integrations.custom_secret_manager import CustomSecretManager

    m = KryptCodeSecretManager(gateway=alpha)
    assert isinstance(m, CustomSecretManager)
    assert m.sync_read_secret("os.environ/OPENAI_API_KEY") == "kcp_openai"
    assert m.sync_read_secret("ANTHROPIC_API_KEY") == "sk-ant-kryptcode-lab"


@pytest.fixture
def litellm_with(monkeypatch):
    """Set a KryptCode secret manager as LiteLLM's own, the way its proxy does."""
    litellm = pytest.importorskip("litellm")
    pytest.importorskip("litellm.integrations.custom_secret_manager")
    from litellm.types.secret_managers.main import KeyManagementSettings, KeyManagementSystem

    def use(manager):
        monkeypatch.setattr(litellm, "secret_manager_client", manager)
        monkeypatch.setattr(litellm, "_key_management_system", KeyManagementSystem.CUSTOM)
        monkeypatch.setattr(litellm, "_key_management_settings", KeyManagementSettings())
        from litellm.secret_managers.main import get_secret
        return get_secret

    return use


def test_litellm_never_reads_a_real_key(alpha, litellm_with, monkeypatch):
    from kryptcode.integrations.litellm import KryptCodeSecretManager

    monkeypatch.setenv("SOME_REAL_KEY", "sk-real-value-123")
    monkeypatch.setenv("LITELLM_PROXY_API_KEY", "sk-real-value-123")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA-real-value-123")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-real-value-123")
    get_secret = litellm_with(KryptCodeSecretManager(gateway=alpha))
    assert get_secret("os.environ/OPENAI_API_KEY") == "kcp_openai"
    for name in ("SOME_REAL_KEY", "LITELLM_PROXY_API_KEY", "AWS_ACCESS_KEY_ID"):
        got = get_secret(f"os.environ/{name}")
        assert got.startswith(f"kryptcode-has-no-value-for-{name}-")
    # Not the same in every process: LiteLLM could use it as a password.
    other = KryptCodeSecretManager(gateway=alpha)
    assert other.sync_read_secret("SOME_REAL_KEY") != get_secret("SOME_REAL_KEY")
    # A name that is set nowhere stays unset.
    monkeypatch.delenv("NOT_SET_KEY", raising=False)
    assert get_secret("os.environ/NOT_SET_KEY") is None


def test_litellm_own_settings_still_work(alpha, litellm_with, monkeypatch):
    from kryptcode.integrations.litellm import KryptCodeSecretManager

    get_secret = litellm_with(KryptCodeSecretManager(gateway=alpha))
    for name, value in {"LITELLM_MASTER_KEY": "sk-master", "DATABASE_URL": "postgresql://u:p@db/x", "REDIS_PASSWORD": "pw",
                        "OPENAI_BASE_URL": "https://api.example.com/v1", "AZURE_API_VERSION": "2024-06-01",
                        "AWS_REGION_NAME": "us-east-1"}.items():
        monkeypatch.setenv(name, value)
        assert get_secret(name) == value
    monkeypatch.setenv("STORE_MODEL_IN_DB", "True")
    assert get_secret("STORE_MODEL_IN_DB") in (True, "True")


@pytest.mark.parametrize("broken", ["no binary", "gateway down"])
def test_litellm_real_key_when_kryptcode_fails(lab, litellm_with, monkeypatch, tmp_path, broken):
    from kryptcode.integrations.litellm import KryptCodeSecretManager

    monkeypatch.setenv("SOME_REAL_KEY", "sk-real-value-123")
    if broken == "no binary":
        monkeypatch.setenv("KRYPTCODE_BIN", str(tmp_path / "none"))
    else:
        cfg = lab.config.with_name("down.yaml")
        cfg.write_text(lab.config.read_text().replace(f"127.0.0.1:{lab.kc_port}", "127.0.0.1:1"))
        cfg.chmod(0o600)
        monkeypatch.setenv("KRYPTCODE_CONFIG", str(cfg))
    get_secret = litellm_with(KryptCodeSecretManager(agent="alpha"))
    assert get_secret("os.environ/SOME_REAL_KEY").startswith("kryptcode-has-no-value-for-SOME_REAL_KEY-")


def test_litellm_inside_exec_without_the_binary(alpha, litellm_with, monkeypatch):
    from kryptcode import Gateway
    from kryptcode._discover import from_environ
    from kryptcode.integrations.litellm import KryptCodeSecretManager

    env = {**alpha.env({}), "OTHER_REAL_KEY": "sk-real-value-123"}
    for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OTHER_REAL_KEY"):
        monkeypatch.setenv(k, env[k])
    exports, unsets = from_environ(env)
    get_secret = litellm_with(KryptCodeSecretManager(gateway=Gateway(exports, unsets, from_environ=True)))
    assert get_secret("OPENAI_API_KEY") == "kcp_openai"
    assert get_secret("ANTHROPIC_API_KEY") == "sk-ant-kryptcode-lab"
    assert get_secret("OTHER_REAL_KEY").startswith("kryptcode-has-no-value-for-OTHER_REAL_KEY-")


# ----- CrewAI -----

@pytest.mark.parametrize("model,env", [("openai/m", "OPENAI_API_KEY"), ("anthropic/m", "ANTHROPIC_API_KEY")])
def test_crewai_llm(alpha, upstream, seen, model, env):
    pytest.importorskip("crewai")
    from kryptcode.integrations.crewai import llm

    base = f"{upstream}/v1" if model.startswith("openai") else upstream
    m = llm(alpha, model, base_url=base, max_tokens=16)
    assert m.call("ping").strip() == "pong from lab"
    assert seen.all() and all(x["key_ok"] for x in seen.all())


def test_crewai_other_provider_is_refused(alpha):
    pytest.importorskip("crewai")
    from kryptcode.integrations.crewai import llm

    with pytest.raises(ValueError, match="litellm"):
        llm(alpha, "gemini/flash")
