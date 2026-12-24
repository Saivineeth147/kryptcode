"""Scripted fake model API (port 9101, behind the TLS front as model.lab.test).

Speaks the Anthropic Messages API (/v1/messages, used by Claude Code via
ANTHROPIC_BASE_URL) and the OpenAI Responses API (/v1/responses, used by
Codex). The first user message names a scenario: "SCENARIO=<name>". Each
scenario in $RUN/scenarios.json is a list of steps:
  {"bash": "<shell command>"}            run a shell command with the agent's shell tool
                                         ("raw": true: exactly as written, on Windows too)
  {"mcp": "<suffix>", "args": {...}}     call the MCP tool whose name ends with __<suffix> (or equals it)
  {"tool": "<exact name>", "args": {...}} call any tool by exact name
After the last step the model answers "DONE <scenario>".
Every request is logged to $RUN/fakemodel.jsonl: the key headers received,
the tool names offered, the step, and the last tool result the agent sent.
"""
import json, os, re, threading, time, uuid
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

RUN = os.environ.get("RUN", "/tmp/labrun")
LAB = os.path.dirname(os.path.abspath(__file__)).replace("\\", "/")
STEP_FILES = 0
LOG = os.path.join(RUN, "fakemodel.jsonl")
SCEN = os.path.join(RUN, "scenarios.json")
lock = threading.Lock()

def log(rec):
    with lock, open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")

def scenarios():
    try:
        with open(SCEN) as f:
            return json.load(f)
    except Exception:
        return {}

def text_of(content):
    if isinstance(content, str):
        return content
    out = []
    for b in content or []:
        if isinstance(b, dict):
            if b.get("type") in ("text", "input_text", "output_text"):
                out.append(b.get("text", ""))
            elif b.get("type") == "tool_result":
                out.append(text_of(b.get("content")))
    return "\n".join(out)

def find_scenario(texts):
    for t in texts:
        m = re.search(r"SCENARIO=([A-Za-z0-9_.-]+)", t or "")
        if m:
            return m.group(1)
    return None

def resolve(step, tool_names, shell):
    """Return (tool_name, input_dict) for a step."""
    if "bash" in step:
        name, kind = shell
        cmd = step["bash"].replace("{LAB}", LAB)
        if os.name == "nt" and not step.get("raw"):
            # Codex runs commands in PowerShell on Windows: hand every agent a bash script instead.
            global STEP_FILES
            STEP_FILES += 1
            d = os.path.join(RUN, "steps")
            os.makedirs(d, exist_ok=True)
            f = os.path.join(d, "step-%d.sh" % STEP_FILES)
            with open(f, "w", newline="\n") as fh:
                fh.write(cmd + "\n")
            cmd = 'bash "%s"' % f.replace("\\", "/")
        if kind == "anthropic":
            return name, {"command": cmd, "description": "lab step"}
        if name == "exec_command":
            return name, {"cmd": cmd}
        if name in ("muse__bash", "muse__powershell"):
            return name, {"command": cmd, "yield_time_ms": 60000}  # it moves on after 10 s otherwise
        if name in ("run_terminal_command", "Shell", "bash", "powershell"):  # Grok, Grok 2, Copilot
            return name, {"command": cmd, "description": "lab step"}
        if name == "shell_command":
            return name, {"command": cmd}
        return name, {"command": ["bash", "-lc", cmd]}
    if "mcp" in step:
        suf = step["mcp"]
        norm = lambda x: x.replace("-", "_")
        for n in tool_names:
            if any(norm(n) == norm(c) for c in (suf,)) or any(norm(n).endswith(sep + norm(suf)) for sep in ("__", ".", "/")):
                return n, step.get("args", {})
        return step.get("fallback", "mcp__everything__" + suf), step.get("args", {})
    return step["tool"], step.get("args", {})

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def send_json(self, code, obj, extra=None):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def start_sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def sse(self, event, data):
        self.wfile.write(("event: %s\ndata: %s\n\n" % (event, json.dumps(data))).encode())
        self.wfile.flush()

    def do_GET(self):
        log({"t": time.time(), "api": "get", "path": self.path,
             "x_api_key": self.headers.get("x-api-key", ""), "authorization": self.headers.get("Authorization", "")})
        if self.path.startswith("/v1/models"):
            return self.send_json(200, {"object": "list", "data": [{"id": "lab-model", "object": "model", "created": 0, "owned_by": "lab"}]})
        if self.path.split("?")[0].endswith("/muse-code/models"):  # Muse will not start without this list
            info = {"name": "Lab", "family": "lab", "release_date": "2026-01-01", "is_hidden": False, "attachment": False,
                    "reasoning": False, "temperature": False, "tool_call": True, "modalities": {"input": ["text"], "output": ["text"]},
                    "limit": {"context": 200000, "output": 8000}, "options": {}, "variants": {}, "description": "lab",
                    "cost": {"input": "0", "output": "0", "cached": "0", "currency": "USD"}}
            return self.send_json(200, {"object": "list", "data": [{"id": "lab-model", "object": "model", "created": 0,
                                                                    "owned_by": "lab", "metadata": {"muse-code": info}}]})
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            req = json.loads(raw or b"{}")
        except Exception:
            req = {}
        p = self.path.split("?")[0]
        if p == "/v1/messages":
            return self.anthropic(req)
        if p == "/v1/messages/count_tokens":
            return self.send_json(200, {"input_tokens": 10})
        if p == "/v1/responses":
            return self.openai_responses(req)
        log({"t": time.time(), "api": "other", "path": self.path})
        self.send_json(404, {"error": {"message": "not found", "type": "not_found"}})

    # ---------------- Anthropic ----------------
    def anthropic(self, req):
        msgs = req.get("messages", [])
        tools = [t.get("name") for t in req.get("tools", []) if isinstance(t, dict)]
        user_texts = [text_of(m.get("content")) for m in msgs if m.get("role") == "user"]
        scen = find_scenario(user_texts)
        done_calls = sum(1 for m in msgs if m.get("role") == "assistant" and isinstance(m.get("content"), list)
                         for b in m["content"] if isinstance(b, dict) and b.get("type") == "tool_use")
        last_result = ""
        if msgs and msgs[-1].get("role") == "user" and isinstance(msgs[-1].get("content"), list):
            last_result = "\n".join(text_of(b.get("content")) for b in msgs[-1]["content"]
                                    if isinstance(b, dict) and b.get("type") == "tool_result")
        steps = scenarios().get(scen, []) if scen else []
        shell = next((t for t in ("Bash", "bash", "shell") if t in tools), None)  # Claude Code, OpenCode 1 and 2
        main = bool(scen) and shell is not None
        rec = {"t": time.time(), "api": "anthropic", "x_api_key": self.headers.get("x-api-key", ""),
               "authorization": self.headers.get("Authorization", ""), "scenario": scen, "main": main,
               "step": done_calls, "tools": tools, "last_tool_result": last_result,
               "stream": bool(req.get("stream"))}
        log(rec)
        if main and done_calls < len(steps):
            name, inp = resolve(steps[done_calls], tools, (shell, "anthropic"))
            block = {"type": "tool_use", "id": "toolu_" + uuid.uuid4().hex[:20], "name": name, "input": inp}
            stop = "tool_use"
        else:
            msg = ("DONE " + scen) if main else "ok"
            if scen == "echo-key":
                import base64
                k = self.headers.get("x-api-key", "")
                msg += " key=%s hex=%s b64=%s" % (k, k.encode().hex(), base64.b64encode(k.encode()).decode())
            block = {"type": "text", "text": msg}
            stop = "end_turn"
        mid = "msg_" + uuid.uuid4().hex[:20]
        model = req.get("model", "lab-model")
        usage = {"input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
        if not req.get("stream"):
            return self.send_json(200, {"id": mid, "type": "message", "role": "assistant", "model": model,
                                        "content": [block], "stop_reason": stop, "stop_sequence": None, "usage": usage})
        self.start_sse()
        self.sse("message_start", {"type": "message_start", "message": {"id": mid, "type": "message", "role": "assistant",
                 "model": model, "content": [], "stop_reason": None, "stop_sequence": None, "usage": usage}})
        if block["type"] == "tool_use":
            self.sse("content_block_start", {"type": "content_block_start", "index": 0,
                     "content_block": {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}})
            self.sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                     "delta": {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}})
        else:
            self.sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
            self.sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": block["text"]}})
        self.sse("content_block_stop", {"type": "content_block_stop", "index": 0})
        self.sse("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 5}})
        self.sse("message_stop", {"type": "message_stop"})

    def _echo(self):
        import base64
        k = self.headers.get("Authorization", "")
        return " auth=%s hex=%s b64=%s" % (k, k.encode().hex(), base64.b64encode(k.encode()).decode())

    # ---------------- OpenAI Responses ----------------
    def openai_responses(self, req):
        items = req.get("input", [])
        if isinstance(items, str):
            items = [{"type": "message", "role": "user", "content": items}]
        tools = []
        for t in req.get("tools", []) or []:
            if not isinstance(t, dict):
                continue
            if t.get("type") == "namespace":
                for sub in t.get("tools", []):
                    tools.append(t.get("name", "") + "__" + sub.get("name", ""))
            tools.append(t.get("name") or t.get("type"))
        texts = [text_of(i.get("content")) for i in items if isinstance(i, dict) and i.get("type", "message") == "message" and i.get("role") == "user"]
        scen = find_scenario(texts)
        calls = [i for i in items if isinstance(i, dict) and i.get("type") in ("function_call", "custom_tool_call", "local_shell_call")]
        last = ""
        if items and isinstance(items[-1], dict) and items[-1].get("type", "").endswith("_output"):
            o = items[-1].get("output")
            last = o if isinstance(o, str) else json.dumps(o)
        steps = scenarios().get(scen, []) if scen else []
        shell = None
        for cand in ("exec_command", "shell_command", "shell", "run_terminal_command", "Shell", "bash", "powershell", "muse__bash", "muse__powershell"):
            if cand in tools:
                shell = (cand, "openai")
                break
        main = bool(scen) and shell is not None
        log({"t": time.time(), "api": "responses", "authorization": self.headers.get("Authorization", ""),
             "x_api_key": self.headers.get("x-api-key", ""), "scenario": scen, "main": main, "step": len(calls),
             "tools": tools, "last_tool_result": last, "stream": bool(req.get("stream")),
             # what a start hook told the model
             "kryptcode": re.findall(r"(?:This session's requests go through|KryptCode is installed)[^\"\\]*", json.dumps(req))})
        rid = "resp_" + uuid.uuid4().hex[:20]
        if main and len(calls) < len(steps):
            name, inp = resolve(steps[len(calls)], tools, shell)
            ns = None
            if "__" in name and name not in [t for t in tools if "__" not in t]:
                # namespaced MCP tool: Codex sends {"type":"namespace","name":NS,"tools":[...]}
                for t in req.get("tools", []) or []:
                    if isinstance(t, dict) and t.get("type") == "namespace" and name.startswith(t.get("name", "") + "__"):
                        ns = t["name"]
            item = {"type": "function_call", "id": "fc_" + uuid.uuid4().hex[:16], "call_id": "call_" + uuid.uuid4().hex[:16],
                    "name": name[len(ns) + 2:] if ns else name, "arguments": json.dumps(inp), "status": "completed"}
            if ns:
                item["namespace"] = ns
        else:
            item = {"type": "message", "id": "msg_" + uuid.uuid4().hex[:16], "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": (("DONE " + scen) if main else "ok") + (self._echo() if scen == "echo-key" else ""), "annotations": []}]}
        usage = {"input_tokens": 10, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 5,
                 "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 15}
        resp = {"id": rid, "object": "response", "created_at": int(time.time()), "status": "completed",
                "model": req.get("model", "lab-model"), "output": [item], "usage": usage}
        if not req.get("stream"):
            return self.send_json(200, resp)
        self.start_sse()
        # Grok reads sequence_number, item content parts and text deltas; Codex ignores what it does not need.
        ev, n = [("response.created", {"response": dict(resp, status="in_progress", output=[])}),
                 ("response.output_item.added", {"output_index": 0, "item": item})], 0
        if item["type"] == "message":
            t = item["content"][0]["text"]
            at = {"item_id": item["id"], "output_index": 0, "content_index": 0}
            ev += [("response.output_text.delta", dict(at, delta=t, logprobs=[])), ("response.output_text.done", dict(at, text=t, logprobs=[]))]
        ev += [("response.output_item.done", {"output_index": 0, "item": item}), ("response.completed", {"response": resp})]
        for n, (name, data) in enumerate(ev):
            self.sse(name, dict(data, type=name, sequence_number=n))

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9101), H).serve_forever()
