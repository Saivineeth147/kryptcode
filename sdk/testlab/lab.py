#!/usr/bin/env python3
"""Test lab for the KryptCode client libraries.

Starts a fake model API over HTTPS on 127.0.0.1 (OpenAI and Anthropic
shaped, with streaming) and a real `kryptcode run` in front of it, with
two agents and made-up secrets. Nothing leaves the machine.

Used two ways:

* imported by the Python tests (`Lab().start()` / `.stop()`);
* run as a script by the TypeScript tests: it prints one JSON line with
  everything a test needs, then stays up until stdin closes.

Needs Go (to build kryptcode, unless KRYPTCODE_BIN is set) and openssl.
Standard library only.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# Rules the tests rely on. Kept in one place so both languages agree.
CONFIG = """\
listen: 127.0.0.1:{kc_port}
default: deny
require_agent_auth: true
home: home
audit_log: audit.jsonl
agents:
  - name: alpha
    token_file: agents/alpha.token
  - name: beta
    token_file: agents/beta.token
secrets:
  - name: openai
    from_env: LAB_OPENAI_KEY
    hosts: ["{host}:{up_port}"]
    export_as: [OPENAI_API_KEY]
  - name: anthropic
    from_env: LAB_ANTHROPIC_KEY
    placeholder: sk-ant-kryptcode-lab
    hosts: ["{host}:{up_port}"]
    agents: [alpha]
    export_as: [ANTHROPIC_API_KEY]
  - name: gemini
    from_env: LAB_GEMINI_KEY
    hosts: ["{host}:{up_port}"]
    export_as: [GEMINI_API_KEY]
rules:
  - name: admin
    hosts: ["{host}:{up_port}"]
    paths: ["/admin/**"]
    action: deny
  - name: beta-no-messages
    hosts: ["{host}:{up_port}"]
    paths: ["/v1/messages"]
    agents: [beta]
    action: deny
  - name: api
    hosts: ["{host}:{up_port}"]
    action: allow
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_pki(d: Path, host: str = "127.0.0.1") -> None:
    d.mkdir(parents=True, exist_ok=True)
    # Without the system's config: OpenSSL 1.1 would add its extensions a second time.
    (d / "req.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n")
    openssl("req", "-config", "req.cnf", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "ca-key.pem", "-out", "ca.pem", "-days", "2", "-subj", "/CN=KryptCode SDK Lab CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    openssl("req", "-config", "req.cnf", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "leaf-key.pem", "-out", "leaf.csr", "-subj", "/CN=127.0.0.1", cwd=d)
    (d / "leaf.ext").write_text(
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
        f"subjectAltName=IP:{host},DNS:localhost\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem", "-CAcreateserial",
            "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext", cwd=d)


class Upstream:
    """Fake model API. Records each request's path and whether the real key arrived."""

    def __init__(self, host: str, port: int, pki: Path, openai_key: str, anthropic_key: str, gemini_key: str):
        self.port = port
        self.openai_key = openai_key
        self.anthropic_key = anthropic_key
        self.gemini_key = gemini_key
        self.seen: list[dict] = []
        self.lock = threading.Lock()
        lab = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):  # quiet
                pass

            def _body(self) -> dict:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    return json.loads(raw or b"{}")
                except ValueError:
                    return {}

            def _send(self, code: int, obj) -> None:
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _sse(self, events: list[tuple[str | None, dict | str]]) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                for name, data in events:
                    chunk = ""
                    if name:
                        chunk += f"event: {name}\n"
                    chunk += "data: " + (data if isinstance(data, str) else json.dumps(data)) + "\n\n"
                    self.wfile.write(chunk.encode())
                    self.wfile.flush()
                    time.sleep(0.05)
                self.close_connection = True

            def _record(self, ok: bool, body: dict) -> None:
                with lab.lock:
                    lab.seen.append({"method": self.command, "path": self.path, "key_ok": ok,
                                     "user_agent": self.headers.get("User-Agent", ""),
                                     "model": body.get("model")})

            def do_GET(self):
                if self.path == "/echo":
                    # Sends the received credential back: KryptCode must turn it into the placeholder.
                    self._record(True, {})
                    self._send(200, {"authorization": self.headers.get("Authorization", "")})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self):
                body = self._body()
                path = self.path.split("?", 1)[0]
                if path in ("/v1/chat/completions", "/chat/completions"):
                    ok = self.headers.get("Authorization") == f"Bearer {lab.openai_key}"
                    self._record(ok, body)
                    if not ok:
                        self._send(401, {"error": {"message": "invalid api key", "type": "invalid_request_error"}})
                        return
                    text = "pong from lab"
                    if body.get("stream"):
                        base = {"id": "chatcmpl-lab", "object": "chat.completion.chunk", "created": 1,
                                "model": body.get("model", "lab")}
                        ev = [(None, {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]})]
                        for word in text.split(" "):
                            ev.append((None, {**base, "choices": [{"index": 0, "delta": {"content": word + " "}, "finish_reason": None}]}))
                        ev.append((None, {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}))
                        ev.append((None, "[DONE]"))
                        self._sse(ev)
                        return
                    self._send(200, {
                        "id": "chatcmpl-lab", "object": "chat.completion", "created": 1,
                        "model": body.get("model", "lab"),
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                     "finish_reason": "stop", "logprobs": None}],
                        "usage": {"prompt_tokens": 3, "completion_tokens": 3, "total_tokens": 6},
                    })
                    return
                if path in ("/v1/messages", "/messages"):
                    # Newer Anthropic SDKs send the key as a bearer token, older ones in x-api-key.
                    ok = lab.anthropic_key in (self.headers.get("x-api-key"),
                                               (self.headers.get("Authorization") or "").removeprefix("Bearer "))
                    self._record(ok, body)
                    if not ok:
                        self._send(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
                        return
                    text = "pong from lab"
                    msg = {"id": "msg_lab", "type": "message", "role": "assistant", "model": body.get("model", "lab"),
                           "content": [], "stop_reason": None, "stop_sequence": None,
                           "usage": {"input_tokens": 3, "output_tokens": 0}}
                    if body.get("stream"):
                        ev = [("message_start", {"type": "message_start", "message": msg}),
                              ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})]
                        for word in text.split(" "):
                            ev.append(("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": word + " "}}))
                        ev += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
                               ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 3}}),
                               ("message_stop", {"type": "message_stop"})]
                        self._sse(ev)
                        return
                    self._send(200, {**msg, "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
                                     "usage": {"input_tokens": 3, "output_tokens": 3}})
                    return
                if ":generateContent" in self.path or ":streamGenerateContent" in self.path:
                    ok = self.headers.get("x-goog-api-key") == lab.gemini_key
                    self._record(ok, body)
                    if not ok:
                        self._send(403, {"error": {"code": 403, "message": "API key not valid", "status": "PERMISSION_DENIED"}})
                        return
                    resp = {"candidates": [{"content": {"role": "model", "parts": [{"text": "pong from lab"}]},
                                            "finishReason": "STOP", "index": 0}],
                            "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 3, "totalTokenCount": 6},
                            "modelVersion": "lab"}
                    if ":streamGenerateContent" in self.path:
                        self._sse([(None, resp)])
                        return
                    self._send(200, resp)
                    return
                if self.path.startswith("/admin/"):
                    # Never reached: KryptCode denies it. Recorded so a test can prove that.
                    self._record(True, body)
                    self._send(200, {"admin": True})
                    return
                self._send(404, {"error": "not found"})

        self.httpd = ThreadingHTTPServer((host, port), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pki / "leaf.pem", pki / "leaf-key.pem")
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Control:
    """Plain HTTP on 127.0.0.1 so another process can read what the upstream saw."""

    def __init__(self, lab: "Lab"):
        self.lab = lab
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/seen":
                    with outer.lab.upstream.lock:
                        b = json.dumps(outer.lab.upstream.seen).encode()
                elif self.path == "/reset":
                    with outer.lab.upstream.lock:
                        outer.lab.upstream.seen.clear()
                    b = b"{}"
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def kryptcode_bin(work: Path) -> str:
    b = os.environ.get("KRYPTCODE_BIN")
    if b:
        return b
    out = work / ("kryptcode.exe" if os.name == "nt" else "kryptcode")
    subprocess.run(["go", "build", "-o", str(out), "./cmd/kryptcode"], cwd=REPO, check=True)
    return str(out)


class Lab:
    def __init__(self, work: str | None = None, host: str = "127.0.0.1"):
        # host: where the fake API listens. 127.0.0.1 is in NO_PROXY for child
        # processes, so tests that start a CLI use another loopback address.
        self.host = host
        self.work = Path(work or tempfile.mkdtemp(prefix="kc-sdk-lab-"))
        self.proc: subprocess.Popen | None = None

    def start(self) -> "Lab":
        w = self.work
        self.bin = kryptcode_bin(w)
        make_pki(w / "pki", self.host)
        self.up_port = free_port()
        self.kc_port = free_port()
        # Made-up secrets, new on every run.
        self.openai_key = "sk-lab-" + secrets.token_hex(16)
        self.anthropic_key = "sk-ant-lab-" + secrets.token_hex(16)
        self.gemini_key = "AIza-lab-" + secrets.token_hex(16)
        self.upstream = Upstream(self.host, self.up_port, w / "pki", self.openai_key, self.anthropic_key, self.gemini_key)
        self.upstream.start()
        self.control = Control(self)
        self.control.start()

        kc = w / "kc"
        self.home = w / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.config = kc / "kryptcode.yaml"
        base_env = {k: v for k, v in os.environ.items()
                    if not k.lower().endswith("_proxy") and k not in ("SSL_CERT_FILE", "KRYPTCODE_CONFIG")}
        base_env["HOME"] = str(self.home)
        base_env["USERPROFILE"] = str(self.home)
        self.base_env = base_env
        subprocess.run([self.bin, "init", "--config", str(self.config)], env=base_env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (kc / "agents").mkdir(exist_ok=True)
        for a in ("alpha", "beta"):
            p = kc / "agents" / f"{a}.token"
            p.write_text(secrets.token_hex(24))
            p.chmod(0o600)
        self.config.write_text(CONFIG.format(kc_port=self.kc_port, up_port=self.up_port, host=self.host))
        self.config.chmod(0o600)

        run_env = dict(base_env)
        run_env["LAB_OPENAI_KEY"] = self.openai_key
        run_env["LAB_ANTHROPIC_KEY"] = self.anthropic_key
        run_env["LAB_GEMINI_KEY"] = self.gemini_key
        run_env["SSL_CERT_FILE"] = str(w / "pki" / "ca.pem")  # KryptCode trusts the fake API
        self.log = open(w / "kryptcode.log", "wb")
        self.proc = subprocess.Popen([self.bin, "run", "--config", str(self.config)], env=run_env,
                                     stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 20
        while True:
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                        f"http://127.0.0.1:{self.kc_port}/__kryptcode/health", timeout=1) as r:
                    if r.status == 200:
                        break
            except OSError:
                pass
            if self.proc.poll() is not None or time.time() > deadline:
                self.stop()
                raise RuntimeError("kryptcode did not start:\n" + (w / "kryptcode.log").read_text())
            time.sleep(0.1)
        return self

    def info(self) -> dict:
        """What a test needs. Real secrets are included only so tests can prove they never reach the client."""
        return {
            "bin": self.bin,
            "config": str(self.config),
            "home": str(self.home),
            "kc_port": self.kc_port,
            "upstream": f"https://{self.host}:{self.up_port}",
            "control": f"http://127.0.0.1:{self.control.port}",
            "upstream_ca": str(self.work / "pki" / "ca.pem"),
            "audit_log": str(self.config.parent / "audit.jsonl"),
            "real_openai_key": self.openai_key,
            "real_anthropic_key": self.anthropic_key,
            "real_gemini_key": self.gemini_key,
            "work": str(self.work),
        }

    def stop_gateway(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def stop(self) -> None:
        self.stop_gateway()
        for x in (getattr(self, "upstream", None), getattr(self, "control", None)):
            if x:
                x.stop()
        if getattr(self, "log", None):
            self.log.close()

    def cleanup(self) -> None:
        self.stop()
        shutil.rmtree(self.work, ignore_errors=True)


def main() -> None:
    host = "127.0.0.1"
    if len(sys.argv) == 3 and sys.argv[1] == "--host":
        host = sys.argv[2]
    lab = Lab(host=host).start()
    print(json.dumps(lab.info()), flush=True)
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    threading.Thread(target=lambda: (sys.stdin.read(), done.set()), daemon=True).start()
    done.wait()
    lab.cleanup()


if __name__ == "__main__":
    main()
