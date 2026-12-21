import json
import os
import sys
import urllib.request
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "testlab"))

from lab import Lab  # noqa: E402

import kryptcode  # noqa: E402

# Frameworks under test must not send telemetry from the test run.
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")


@pytest.fixture(scope="session")
def lab():
    lab = Lab().start()
    os.environ["KRYPTCODE_BIN"] = lab.bin
    yield lab
    lab.cleanup()


def _get(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as r:
        return json.loads(r.read())


class Seen:
    def __init__(self, lab):
        self.lab = lab

    def reset(self):
        with self.lab.upstream.lock:
            self.lab.upstream.seen.clear()

    def all(self):
        with self.lab.upstream.lock:
            return list(self.lab.upstream.seen)


@pytest.fixture
def seen(lab):
    s = Seen(lab)
    s.reset()
    return s


@pytest.fixture(scope="session")
def alpha(lab):
    return kryptcode.connect("alpha", config=str(lab.config))


@pytest.fixture(scope="session")
def beta(lab):
    return kryptcode.connect("beta", config=str(lab.config))


@pytest.fixture
def upstream(lab):
    return f"https://127.0.0.1:{lab.up_port}"


def audit_lines(lab):
    p = lab.config.parent / "audit.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
