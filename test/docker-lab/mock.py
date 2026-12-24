# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
"""A stand-in for api.github.com that sends the Authorization header back."""
import http.server, os, ssl, subprocess, sys

d = sys.argv[1]
os.makedirs(d, exist_ok=True)
run = lambda *a: subprocess.run(a, check=True, cwd=d, capture_output=True)
run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
    "-subj", "/CN=lab", "-keyout", "ca.key", "-out", "ca.pem")
run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-subj", "/CN=api.github.com", "-keyout", "s.key", "-out", "s.csr")
open(d + "/ext", "w").write("subjectAltName=DNS:api.github.com\n")
run("openssl", "x509", "-req", "-in", "s.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
    "-days", "2", "-extfile", "ext", "-out", "s.pem")


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        a = self.headers.get("Authorization", "")
        with open(d + "/log", "a") as f:
            f.write(f"{self.path} {a}\n")
        limit = 60 if not a else 5000 if a.startswith("Bearer ghp_made_up_") else 0
        body = f'{{"you_sent": "{a}", "resources": {{"core": {{"limit": {limit}}}}}}}\n'.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


s = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(d + "/s.pem", d + "/s.key")
s.socket = c.wrap_socket(s.socket, server_side=True)
open(d + "/ready", "w").write("1")
s.serve_forever()
