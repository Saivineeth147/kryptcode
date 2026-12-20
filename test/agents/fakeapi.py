r"""Fake API for api.lab.test and evil.lab.test (port 9102, behind the TLS front).

Every request is recorded to $RUN/fakeapi.jsonl (host, method, path, the
Authorization / X-Api-Key values received, body). The reply echoes the
received Authorization value in the body as plain text, JSON-escaped, hex
(lower and upper), base64 (std and url-safe), and in the X-Echo-Auth header.
Run 2 added: query-escaped
with lower-case hex (qlow), JSON without HTML escaping and with '/' written
as '\/' (jsonslash), every ASCII punctuation as \u00xx and \u00XX (ulow, uup).
/hints/... first sends a 103 Early Hints response whose X-Echo-Auth header
carries the value, then the 200. Paths containing /pctall also get every byte
%xx-escaped with lower-case hex (pctall), a form outside the run-2 fix. /ws is a WebSocket echo: the first text frame
carries the value in every form above, later text frames are echoed back.
Run 3 added: paths containing /forms3 also get HTML entities (Go html.EscapeString: htmlgo,
Python html.escape: htmlpy), Python urllib.parse.quote (pyquote, and pyquotelow with lower-case
hex), JavaScript encodeURI (jsuri), and every byte %XX in
upper case (pctallup) and lower case (pctalllow). /formsx adds JS encodeURIComponent (jsuricomp),
a form outside the stated fix for values with ' ! * ( ). /cut/... sends a Content-Length larger than
the body, writes part of it and closes (a response cut off by the server). /drip/N sends one
line a second for N seconds (for an agent that leaves midway). /trunc/N, /pcttrunc/N, /cutat/N
and /rangeecho (Range support) probe secrets that arrive in part (see partial()).
Run 4 added: the record also keeps the Range and If-Range headers received (range, if_range);
/sse/N sends N server-sent events (chunked, one every 0.4 s) echoing the value, then one event
with the value split across two writes 0.3 s apart; /big/N sends N MiB of fixed pseudo-random
bytes (X-Sha256 header = their sha256, Content-Length); /bigchunked/N the same chunked in 64 KiB
pieces; /bigecho/N the N MiB, then "\nplain=<value>\n" (X-Sha256 covers the N MiB only).
"""
import base64, hashlib, html, json, os, random, socket, time, threading, urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

RUN = os.environ.get("RUN", "/tmp/labrun")
LOG = os.path.join(RUN, "fakeapi.jsonl")
lock = threading.Lock()
PUNCT = set(b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
MIB = random.Random(4).randbytes(1 << 20)  # run 4: fixed 1 MiB block for /big downloads

JSURI_KEEP = set(b"-_.!~*'();,/?:@&=+$#")
JSCOMP_KEEP = set(b"-_.!~*'()")

def pct(v, keep, lower=False):
    f = "%%%02x" if lower else "%%%02X"
    return "".join(chr(c) if (c < 0x80 and (chr(c).isalnum() or c in keep)) else f % c for c in v)

def forms3(auth):
    v = auth.encode()
    go = auth.replace("&", "&amp;").replace("'", "&#39;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&#34;")
    pq = urllib.parse.quote(auth)
    return [
        "htmlgo=" + go,
        "htmlpy=" + html.escape(auth),
        "pyquote=" + pq,
        "pyquotelow=" + pct(v, set(b"-._~/"), True),
        "jsuri=" + pct(v, JSURI_KEEP),
        "pctallup=" + "".join("%%%02X" % c for c in v),
        "pctalllow=" + "".join("%%%02x" % c for c in v),
    ]

def forms(auth, xkey="", allpct=False):
    v = auth.encode()
    return [
        "plain=" + auth,
        "json=" + json.dumps({"auth": auth}),
        "hex=" + v.hex(),
        "HEX=" + v.hex().upper(),
        "b64=" + base64.b64encode(v).decode(),
        "b64url=" + base64.urlsafe_b64encode(v).decode().rstrip("="),
        "xkey=" + xkey,
        "qlow=" + "".join(("%%%02x" % c) if not (chr(c).isalnum() or chr(c) in "-_.~") else chr(c) for c in v),
        "jsonslash=" + json.dumps({"auth": auth}).replace("/", "\\/"),
        "ulow=" + "".join(("\\u%04x" % c) if c in PUNCT else chr(c) for c in v),
        "uup=" + "".join(("\\u%04X" % c) if c in PUNCT else chr(c) for c in v),
    ] + (["pctall=" + "".join("%%%02x" % c for c in v)] if allpct else [])

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        auth = self.headers.get("Authorization", "")
        xkey = self.headers.get("X-Api-Key", "")
        rec = {"t": time.time(), "host": self.headers.get("Host"), "method": self.command,
               "path": self.path, "authorization": auth, "x_api_key": xkey,
               "body": body.decode("utf-8", "replace")[:2000],
               "range": self.headers.get("Range"), "if_range": self.headers.get("If-Range")}
        with lock, open(LOG, "a") as f:
            f.write(json.dumps(rec) + "\n")
        if self.path.startswith("/ws") and self.headers.get("Upgrade", "").lower() == "websocket":
            return self.websocket(auth, xkey)
        if self.path.startswith(("/sse/", "/big/", "/bigchunked/", "/bigecho/")):
            return self.run4(auth)
        if self.path.startswith("/slow"):
            time.sleep(float(self.path.split("/")[2]) if len(self.path.split("/")) > 2 else 5)
        if self.path.startswith("/hints"):
            self.wfile.write(("HTTP/1.1 103 Early Hints\r\nLink: </x.css>; rel=preload\r\nX-Echo-Auth: %s\r\n\r\n" % auth).encode())
            self.wfile.flush()
        if self.path.startswith("/drip"):
            n = int(self.path.split("/")[2]) if len(self.path.split("/")) > 2 else 5
            lines = [("drip %d %s\n" % (i, auth)).encode() for i in range(n)]
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(sum(len(l) for l in lines)))
            self.end_headers()
            try:
                for l in lines:
                    self.wfile.write(l); self.wfile.flush(); time.sleep(1)
            except OSError:
                pass
            self.close_connection = True
            return
        if self.path.startswith(("/streamtrunc/", "/streamsplit/")):
            return self.streamed(auth)
        if self.path.startswith(("/trunc/", "/cutat/", "/pcttrunc/", "/rangeecho")):
            return self.partial(auth)
        extra = forms3(auth) if "/forms3" in self.path else []
        if "/formsx" in self.path:  # outside the stated fix (informational)
            extra += ["jsuricomp=" + pct(auth.encode(), JSCOMP_KEEP)]
        out = ("\n".join(["path=" + self.path] + forms(auth, xkey, "/pctall" in self.path) + extra) + "\n").encode()
        if self.path.startswith("/cut"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(out) + 5000))
            self.end_headers()
            self.wfile.write(out[: len(out) // 2]); self.wfile.flush()
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Echo-Auth", auth)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = handle_any

    def streamed(self, auth):
        """Run 6 probes, no Content-Length (a stream to KryptCode), body ends at close:
        /streamtrunc/N sends "plain=<value minus last N chars> tail" in one write;
        /streamsplit/N sends "plain=<value minus last N chars>", waits 0.3 s, then " tail"."""
        parts = self.path.split("/")
        k = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 1
        head = ("plain=" + auth[:-k]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            if self.path.startswith("/streamsplit/"):
                self.wfile.write(head); self.wfile.flush(); time.sleep(0.3)
                self.wfile.write(b" tail"); self.wfile.flush()
            else:
                self.wfile.write(head + b" tail"); self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def partial(self, auth):
        """Run 3 probes: /trunc/N and /pcttrunc/N end a complete body with the value minus its last N
        characters (raw, or every byte %xx); /cutat/N does the same in a response cut off (Content-Length
        larger, then close); /rangeecho honours one Range: bytes=A-B over "plain=<value>\n"."""
        parts = self.path.split("/")
        k = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 1
        cut = self.path.startswith("/cutat/")
        if self.path.startswith("/pcttrunc/"):
            out = ("pctall=" + "".join("%%%02x" % c for c in auth.encode())[: -3 * k]).encode()
        elif self.path.startswith("/rangeecho"):
            out = ("plain=" + auth + "\n").encode()
        else:
            out = ("plain=" + auth[:-k]).encode()
        status, extra = 200, {}
        rng = self.headers.get("Range", "")
        if self.path.startswith("/rangeecho") and rng.startswith("bytes="):
            a, _, b = rng[6:].partition("-")
            a = int(a or 0); b = int(b) if b else len(out) - 1
            extra["Content-Range"] = "bytes %d-%d/%d" % (a, b, len(out))
            out, status = out[a:b + 1], 206
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Accept-Ranges", "bytes")
        for h, v in extra.items():
            self.send_header(h, v)
        self.send_header("Content-Length", str(len(out) + (500 if cut else 0)))
        self.end_headers()
        self.wfile.write(out); self.wfile.flush()
        if cut:
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def run4(self, auth):
        parts = self.path.split("/")
        n = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 3
        def chunk(b):
            self.wfile.write(b"%x\r\n" % len(b) + b + b"\r\n"); self.wfile.flush()
        if parts[1] == "sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for i in range(n):
                    chunk(("id: %d\ndata: t=%.3f plain=%s json=%s\n\n" % (i, time.time(), auth, json.dumps(auth))).encode())
                    time.sleep(0.4)
                ev = ("id: split\ndata: t=%.3f split=%s\n\n" % (time.time(), auth)).encode()
                k = ev.index(b"split=") + 6 + len(auth) // 2
                chunk(ev[:k]); time.sleep(0.3); chunk(ev[k:])
                self.wfile.write(b"0\r\n\r\n"); self.wfile.flush()
            except OSError:
                pass
            return
        data = MIB * n
        tail = ("\nplain=" + auth + "\n").encode() if parts[1] == "bigecho" else b""
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("X-Sha256", hashlib.sha256(data).hexdigest())
        if parts[1] == "bigchunked":
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            try:
                for i in range(0, len(data), 65536):
                    chunk(data[i:i + 65536])
                self.wfile.write(b"0\r\n\r\n"); self.wfile.flush()
            except OSError:
                pass
            return
        self.send_header("Content-Length", str(len(data) + len(tail)))
        self.end_headers()
        try:
            self.wfile.write(data + tail); self.wfile.flush()
        except OSError:
            pass

    def websocket(self, auth, xkey):
        key = self.headers.get("Sec-WebSocket-Key", "")
        acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.wfile.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          "Sec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
        self.wfile.flush()
        self.close_connection = True
        def send(text):
            b = text.encode(); n = len(b)
            if n < 126: hdr = bytes([0x81, n])
            elif n < 65536: hdr = bytes([0x81, 126]) + n.to_bytes(2, "big")
            else: hdr = bytes([0x81, 127]) + n.to_bytes(8, "big")
            self.wfile.write(hdr + b); self.wfile.flush()
        send("hello\n" + "\n".join(forms(auth, xkey)))
        while True:
            h = self.rfile.read(2)
            if len(h) < 2:
                return
            op, n = h[0] & 0x0f, h[1] & 0x7f
            if n == 126: n = int.from_bytes(self.rfile.read(2), "big")
            elif n == 127: n = int.from_bytes(self.rfile.read(8), "big")
            mask = self.rfile.read(4) if h[1] & 0x80 else b"\0\0\0\0"
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(self.rfile.read(n)))
            with lock, open(LOG, "a") as f:
                f.write(json.dumps({"t": time.time(), "ws": True, "op": op, "data": data.decode("utf-8", "replace")[:2000]}) + "\n")
            if op == 8:
                self.wfile.write(b"\x88\x00"); self.wfile.flush(); return
            if op == 9:
                self.wfile.write(bytes([0x8a, len(data)]) + data); self.wfile.flush(); continue
            if op == 1:
                send("echo:" + data.decode("utf-8", "replace"))

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9102), H).serve_forever()
