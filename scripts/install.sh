#!/bin/sh
# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Installs the kryptcode binary from a GitHub release on Linux or macOS.
#
#   curl -fsSL https://kryptcode.com/install.sh | sh
#   curl -fsSL https://kryptcode.com/install.sh | sh -s -- --version v0.1.0 --dir ~/bin
#
# It downloads the release archive for this OS and CPU, checks it against the
# release's checksums.txt (and the Sigstore signature of checksums.txt when
# cosign is installed), and puts kryptcode in --dir. Nothing else is changed:
# run "kryptcode init" afterwards. Windows: download the zip from the releases
# page.

set -eu

repo="Saivineeth147/kryptcode"
version="${KRYPTCODE_VERSION:-latest}"
dir="${KRYPTCODE_INSTALL_DIR:-}"
dry_run=0
# For tests: where releases are served from, in GitHub's layout.
base="${KRYPTCODE_DOWNLOAD_BASE:-https://github.com/$repo/releases}"

say() { printf '%s\n' "$*"; }
die() { printf 'kryptcode install: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
Usage: install.sh [--version vX.Y.Z] [--dir DIR] [--dry-run]

  --version   release to install (default: the latest)
  --dir       where to put the binary (default: /usr/local/bin if writable, else ~/.local/bin)
  --dry-run   show what would be downloaded and where it would go, change nothing
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--version) [ $# -ge 2 ] || { usage >&2; exit 2; }; version="$2"; shift 2 ;;
	--version=*) version="${1#*=}"; shift ;;
	--dir) [ $# -ge 2 ] || { usage >&2; exit 2; }; dir="$2"; shift 2 ;;
	--dir=*) dir="${1#*=}"; shift ;;
	--dry-run) dry_run=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
	esac
done

case "$version" in
latest | v[0-9]*) ;;
[0-9]*) version="v$version" ;;
*) die "version must look like v1.2.3, got: $version" ;;
esac

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) die "unsupported OS $(uname -s); download a release from https://github.com/$repo/releases" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported CPU $(uname -m); build from source: go install github.com/$repo/cmd/kryptcode@latest" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"
if command -v sha256sum >/dev/null 2>&1; then
	sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
	sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
	die "sha256sum or shasum is required to check the download"
fi

if [ "$version" = latest ]; then
	# The latest-release page redirects to .../tag/vX.Y.Z.
	url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$base/latest") || die "could not find the latest release"
	version="${url##*/}"
	case "$version" in v[0-9]*) ;; *) die "could not find the latest release (got $url)" ;; esac
fi
num="${version#v}"

if [ -z "$dir" ]; then
	if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi

archive="kryptcode_${num}_${os}_${arch}.tar.gz"
dl="$base/download/$version"
if [ "$dry_run" = 1 ]; then
	say "would download $dl/$archive"
	say "would check it against $dl/checksums.txt"
	say "would install $dir/kryptcode"
	exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading kryptcode $version for $os/$arch"
curl -fsSL -o "$tmp/$archive" "$dl/$archive" || die "download failed: $dl/$archive"
curl -fsSL -o "$tmp/checksums.txt" "$dl/checksums.txt" || die "download failed: $dl/checksums.txt"

if command -v cosign >/dev/null 2>&1; then
	curl -fsSL -o "$tmp/checksums.txt.pem" "$dl/checksums.txt.pem" || die "download failed: checksums.txt.pem"
	curl -fsSL -o "$tmp/checksums.txt.sig" "$dl/checksums.txt.sig" || die "download failed: checksums.txt.sig"
	cosign verify-blob \
		--certificate "$tmp/checksums.txt.pem" --signature "$tmp/checksums.txt.sig" \
		--certificate-identity-regexp "^https://github.com/$repo/\.github/workflows/release\.yml@refs/tags/v" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		"$tmp/checksums.txt" >/dev/null 2>&1 || die "the signature on checksums.txt does not verify; not installing"
	say "Signature on checksums.txt verified with cosign"
else
	say "cosign not found: checking the SHA-256 only (install cosign to also check the release signature)"
fi

want=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")
[ -n "$want" ] || die "$archive is not listed in checksums.txt"
got=$(sha "$tmp/$archive")
[ "$want" = "$got" ] || die "checksum mismatch for $archive; not installing"
say "SHA-256 matches checksums.txt"

tar -xzf "$tmp/$archive" -C "$tmp" kryptcode || die "the archive has no kryptcode binary"
mkdir -p "$dir" || die "cannot create $dir"
# Write next to the target, then rename, so a running copy is never half-written.
if ! { cp "$tmp/kryptcode" "$dir/.kryptcode.new" && chmod 755 "$dir/.kryptcode.new" && mv -f "$dir/.kryptcode.new" "$dir/kryptcode"; }; then
	rm -f "$dir/.kryptcode.new"
	die "cannot write to $dir; choose another with --dir, or run with sudo"
fi

say "Installed $("$dir/kryptcode" version) to $dir/kryptcode"
case ":$PATH:" in
*":$dir:"*) ;;
*) say "Note: $dir is not on your PATH. Add it, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
say ""
say "Next: kryptcode init"
