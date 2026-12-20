#!/usr/bin/env bash
# Lab CA and one leaf cert for every *.lab.test name. Output in $RUN/pki.
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash on Windows would turn -subj /CN=... into a path
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
P=$RUN/pki; mkdir -p "$P"; cd "$P"
[ -f ca.pem ] || {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca-key.pem -out ca.pem -days 30 -subj "/CN=KryptCode Lab CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf-key.pem -out leaf.csr -subj "/CN=lab.test" 2>/dev/null
cat > leaf.ext <<X
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:lab.test,DNS:*.lab.test
X
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -out leaf.pem -days 30 -extfile leaf.ext 2>/dev/null
cat ca.pem > bundle.pem  # the lab is offline: only the lab CA is needed
echo "pki ready in $P"
