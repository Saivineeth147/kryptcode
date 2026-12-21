"""Real Claude Code CLI, started by the Claude Agent SDK, through KryptCode.

Child processes skip the gateway for 127.0.0.1 (NO_PROXY, as with
`kryptcode exec`), so the fake API listens on 127.0.0.2 here: Linux only.
"""

import os
import shutil
import sys

import pytest

import kryptcode

pytestmark = [
    pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs 127.0.0.2"),
    pytest.mark.skipif(shutil.which("claude") is None, reason="claude CLI not on PATH"),
]


@pytest.fixture(scope="module")
def lab2():
    pytest.importorskip("claude_agent_sdk")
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


async def test_claude_code_through_kryptcode(lab2):
    from claude_agent_sdk import ResultMessage, query

    from kryptcode.integrations.claude_agent_sdk import options

    gw = kryptcode.connect("alpha", config=str(lab2.config))
    o = options(gw, max_turns=1, model="claude-sonnet-4-5", permission_mode="bypassPermissions",
                env={"ANTHROPIC_BASE_URL": f"https://127.0.0.2:{lab2.up_port}",
                     "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "HOME": str(lab2.home)})
    results = [m async for m in query(prompt="ping", options=o) if isinstance(m, ResultMessage)]
    assert results and not results[-1].is_error
    assert "pong from lab" in (results[-1].result or "")
    seen = lab2.upstream.seen
    assert seen and all(s["key_ok"] for s in seen)
    assert all(s["user_agent"].startswith("claude-cli/") for s in seen)
