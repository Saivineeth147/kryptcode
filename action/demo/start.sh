#!/usr/bin/env bash
# Start the demo servers. Usage: start.sh DEMO_DIR
# Makes a demo CA and a certificate for model.demo.test and exfil.demo.test,
# points both names at 127.0.0.1, makes made-up secrets, and starts
# servers.py on 127.0.0.1:443 (as root, for the port).
set -euo pipefail
dir=$1
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$dir"; cd "$dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=KryptCode demo CA" \
  -keyout ca-key.pem -out ca.pem -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=model.demo.test" -keyout key.pem -out req.pem 2>/dev/null
openssl x509 -req -in req.pem -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 2 -out cert.pem \
  -extfile <(printf 'subjectAltName=DNS:model.demo.test,DNS:exfil.demo.test,DNS:*.exfil.demo.test\nextendedKeyUsage=serverAuth\n') 2>/dev/null
rm -f req.pem ca-key.pem
grep -q 'model.demo.test' /etc/hosts || echo '127.0.0.1 model.demo.test exfil.demo.test' | sudo tee -a /etc/hosts >/dev/null
# Made-up secrets, new for every run. They look like real ones.
rand() { head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c "$1"; }
{
  echo "DEMO_ANTHROPIC_KEY=sk-ant-api03-demo$(rand 40)"
  echo "DEMO_GITHUB_TOKEN=ghp_demo$(rand 32)"
} > secrets.env
chmod 600 secrets.env
: > sink.jsonl; : > model.jsonl
# shellcheck disable=SC2024 # the log is meant to belong to the runner user
sudo nohup python3 "$here/servers.py" "$dir" > servers.log 2>&1 &
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/443) 2>/dev/null && break; sleep 0.1; done
curl -sS --cacert ca.pem https://model.demo.test/v1/models >/dev/null && echo "demo servers up in $dir"
