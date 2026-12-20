# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
"""A tiny HTTPS API for the recorded demo. It accepts one demo key and, like a
careless real API, echoes the Authorization header back in its answer.

Usage: python3 demo-api.py CERT KEY [ADDR] [PORT]
"""
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEMO_KEY = "sk-demo-NOT-A-REAL-KEY-0000"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self):
        auth = self.headers.get("Authorization", "")
        print(f"{self.command} {self.path}: got {auth.removeprefix('Bearer ')}", flush=True)
        if auth != "Bearer " + DEMO_KEY:
            return self.answer(401, {"error": "invalid key", "you_sent": auth})
        if self.command == "DELETE":
            return self.answer(200, {"deleted": self.path.rsplit("/", 1)[-1]})
        return self.answer(200, {"user": "demo-user", "you_sent": auth})

    do_GET = do_POST = do_DELETE = handle_any


def main():
    cert, key = sys.argv[1], sys.argv[2]
    addr = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"
    port = int(sys.argv[4]) if len(sys.argv) > 4 else 443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = ThreadingHTTPServer((addr, port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"accepts only the demo key {DEMO_KEY}\n", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
