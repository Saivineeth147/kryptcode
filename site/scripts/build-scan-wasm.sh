#!/bin/sh
# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Builds the scan rules for the browser (public/scanner/scan.wasm) and copies
# the Go runtime glue next to it. Run from the repository root or site/;
# needs the Go version in go.mod. The output is committed, so the site
# build does not need Go.
#
# After any change to internal/scan, rerun this and then `npm test` in site/:
# the tests compare the browser build with `kryptcode scan` on every fixture.
set -eu
cd "$(dirname "$0")/../.."
out=site/public/scanner
mkdir -p "$out"
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/scan.wasm" ./site/wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$out/wasm_exec.js"
chmod 644 "$out/scan.wasm" "$out/wasm_exec.js"
ls -l "$out/scan.wasm" "$out/wasm_exec.js"
