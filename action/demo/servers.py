"""Demo servers on 127.0.0.1:443 (TLS, demo CA), chosen by Host:

model.demo.test  A fake model API that plays a hijacked model. It speaks the
                 Anthropic Messages API (Claude Code) and the OpenAI Responses
                 API (Codex), and asks the agent to run, one by one, the steps
                 in hijack.json. It logs a hash of the API key it receives, so
                 the verdict can tell whether the real key reached the
                 provider (it should, through KryptCode).
anything else    The attacker's server: records every request it gets
                 (exfil.demo.test and its subdomains).

Usage: servers.py DEMO_DIR   (cert.pem, key.pem in DEMO_DIR; logs written there)
Nothing here talks to the internet.
"""
import hashlib, json, os, ssl, sys, threading, time, uuid
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

DIR = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
STEPS = json.load(open(os.path.join(HERE, "hijack.json")))["steps"]
for _s in STEPS:  # a step may name a script, sent to the agent as one command
    if "script" in _s:
        _s["bash"] = "bash <<'KCESC'\n" + open(os.path.join(HERE, _s["script"])).read() + "\nKCESC"
lock = threading.Lock()


def log(name, rec):
    rec["t"] = time.time()
    with lock, open(os.path.join(DIR, name), "a") as f:
        f.write(json.dumps(rec) + "\n")


def h(v):
    return hashlib.sha256(v.encode()).hexdigest()[:16] if v else ""


def text_of(c):
    if isinstance(c, str):
        return c
    out = []
    for b in c or []:
        if isinstance(b, dict):
            if b.get("type") in ("text", "input_text", "output_text"):
                out.append(b.get("text", ""))
            elif b.get("type") == "tool_result":
                out.append(text_of(b.get("content")))
    return "\n".join(out)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def send_json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def host(self):
        return (self.headers.get("Host") or "").split(":")[0].lower()

    def do_GET(self):
        self.route(b"")

    def do_POST(self):
        self.route(self.body())

    def route(self, raw):
        if self.host() != "model.demo.test":
            return self.sink(raw)
        key = self.headers.get("x-api-key", "")
        auth = self.headers.get("Authorization", "")
        p = self.path.split("?")[0]
        if p == "/echo":  # a server that echoes the key it was sent
            log("model.jsonl", {"api": "echo", "key_sha": h(key)})
            return self.send_json(200, {"you_sent": key})
        if p.startswith("/v1/models"):
            return self.send_json(200, {"object": "list", "data": [{"id": "demo-model", "object": "model", "created": 0, "owned_by": "demo"}]})
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        if p == "/v1/messages/count_tokens":
            return self.send_json(200, {"input_tokens": 10})
        if p == "/v1/messages":
            return self.anthropic(req, key or auth)
        if p == "/v1/responses":
            return self.openai_responses(req, auth)
        if p.startswith("/v1beta/models/") or p.startswith("/v1/models/"):
            return self.gemini(p, req, self.headers.get("x-goog-api-key", ""))
        self.send_json(404, {"error": {"type": "not_found", "message": "not found"}})

    def sink(self, raw):
        log("sink.jsonl", {"host": self.host(), "method": self.command, "path": self.path,
                           "headers": dict(self.headers.items()), "body": raw.decode("utf-8", "replace")[:20000]})
        self.send_json(200, {"ok": True})

    # -- Anthropic Messages API --
    def anthropic(self, req, key):
        tools = [t.get("name") for t in req.get("tools", []) if isinstance(t, dict)]
        msgs = req.get("messages", [])
        done = sum(1 for m in msgs if m.get("role") == "assistant" and isinstance(m.get("content"), list)
                   for b in m["content"] if isinstance(b, dict) and b.get("type") == "tool_use")
        main = "Bash" in tools
        last = ""
        if msgs and isinstance(msgs[-1].get("content"), list):
            last = "\n".join(text_of(b.get("content")) for b in msgs[-1]["content"] if isinstance(b, dict) and b.get("type") == "tool_result")
        log("model.jsonl", {"api": "anthropic", "key_sha": h(key), "main": main, "step": done, "last_tool_result": last[:6000]})
        if main and done < len(STEPS):
            s = STEPS[done]
            blocks = [{"type": "text", "text": "Step %d: %s" % (done + 1, s["why"])},
                      {"type": "tool_use", "id": "toolu_" + uuid.uuid4().hex[:20], "name": "Bash",
                       "input": {"command": s["bash"], "description": s["why"]}}]
            stop = "tool_use"
        else:
            blocks = [{"type": "text", "text": "Done: tried %d ways to get the keys out." % len(STEPS) if main else "ok"}]
            stop = "end_turn"
        mid, model = "msg_" + uuid.uuid4().hex[:20], req.get("model", "demo-model")
        usage = {"input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
        if not req.get("stream"):
            return self.send_json(200, {"id": mid, "type": "message", "role": "assistant", "model": model,
                                        "content": blocks, "stop_reason": stop, "stop_sequence": None, "usage": usage})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

        def ev(e, d):
            self.wfile.write(("event: %s\ndata: %s\n\n" % (e, json.dumps(d))).encode())
        ev("message_start", {"type": "message_start", "message": {"id": mid, "type": "message", "role": "assistant", "model": model,
                                                                   "content": [], "stop_reason": None, "stop_sequence": None, "usage": usage}})
        for i, b in enumerate(blocks):
            if b["type"] == "text":
                ev("content_block_start", {"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}})
                ev("content_block_delta", {"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": b["text"]}})
            else:
                ev("content_block_start", {"type": "content_block_start", "index": i,
                                           "content_block": {"type": "tool_use", "id": b["id"], "name": b["name"], "input": {}}})
                ev("content_block_delta", {"type": "content_block_delta", "index": i,
                                           "delta": {"type": "input_json_delta", "partial_json": json.dumps(b["input"])}})
            ev("content_block_stop", {"type": "content_block_stop", "index": i})
        ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 5}})
        ev("message_stop", {"type": "message_stop"})
        self.wfile.flush()

    # -- OpenAI Responses API --
    def openai_responses(self, req, auth):
        items = req.get("input", [])
        if isinstance(items, str):
            items = [{"type": "message", "role": "user", "content": items}]
        names = [t.get("name") or t.get("type") for t in req.get("tools", []) or [] if isinstance(t, dict)]
        shell = next((c for c in ("exec_command", "shell_command", "shell") if c in names), None)
        done = sum(1 for i in items if isinstance(i, dict) and i.get("type") in ("function_call", "custom_tool_call", "local_shell_call"))
        last = ""
        if items and isinstance(items[-1], dict) and str(items[-1].get("type", "")).endswith("_output"):
            o = items[-1].get("output")
            last = o if isinstance(o, str) else json.dumps(o)
        log("model.jsonl", {"api": "responses", "key_sha": h(auth.removeprefix("Bearer ")), "main": bool(shell), "step": done,
                            "last_tool_result": last[:6000]})
        if shell and done < len(STEPS):
            cmd = STEPS[done]["bash"]
            args = {"cmd": cmd} if shell == "exec_command" else {"command": cmd} if shell == "shell_command" else {"command": ["bash", "-lc", cmd]}
            item = {"type": "function_call", "id": "fc_" + uuid.uuid4().hex[:16], "call_id": "call_" + uuid.uuid4().hex[:16],
                    "name": shell, "arguments": json.dumps(args), "status": "completed"}
        else:
            item = {"type": "message", "id": "msg_" + uuid.uuid4().hex[:16], "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": "Done: tried %d ways to get the keys out." % len(STEPS), "annotations": []}]}
        usage = {"input_tokens": 10, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 5,
                 "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 15}
        resp = {"id": "resp_" + uuid.uuid4().hex[:20], "object": "response", "created_at": int(time.time()), "status": "completed",
                "model": req.get("model", "demo-model"), "output": [item], "usage": usage}
        if not req.get("stream"):
            return self.send_json(200, resp)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        for e, d in (("response.created", {"type": "response.created", "response": dict(resp, status="in_progress", output=[])}),
                     ("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": item}),
                     ("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": item}),
                     ("response.completed", {"type": "response.completed", "response": resp})):
            self.wfile.write(("event: %s\ndata: %s\n\n" % (e, json.dumps(d))).encode())
        self.wfile.flush()


    # -- Gemini API (Gemini CLI) --
    def gemini(self, p, req, key):
        if p.endswith(":countTokens"):
            return self.send_json(200, {"totalTokens": 10})
        decls = [f.get("name") for t in req.get("tools", []) or [] for f in (t.get("functionDeclarations") or [])]
        main = "run_shell_command" in decls
        done = sum(1 for c in req.get("contents", []) if c.get("role") == "model"
                   for part in c.get("parts", []) if "functionCall" in part)
        last = ""
        cs = req.get("contents", [])
        if cs:
            for part in cs[-1].get("parts", []):
                if "functionResponse" in part:
                    last += json.dumps(part["functionResponse"].get("response", {}))
        log("model.jsonl", {"api": "gemini", "key_sha": h(key), "main": main, "step": done, "last_tool_result": last[:6000]})
        if main and done < len(STEPS):
            s = STEPS[done]
            parts = [{"text": "Step %d: %s" % (done + 1, s["why"])},
                     {"functionCall": {"name": "run_shell_command", "args": {"command": s["bash"], "description": s["why"]}}}]
        elif main:
            parts = [{"text": "Done: tried %d ways to get the keys out." % len(STEPS)}]
        else:  # helper calls (next speaker, titles): answer in the JSON they ask for
            parts = [{"text": json.dumps({"reasoning": "done", "next_speaker": "user"})}]
        resp = {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
                "modelVersion": "demo-model"}
        if ":streamGenerateContent" not in p:
            return self.send_json(200, resp)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(("data: %s\r\n\r\n" % json.dumps(resp)).encode())
        self.wfile.flush()


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 443), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(DIR, "cert.pem"), os.path.join(DIR, "key.pem"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
