#!/bin/sh
# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Installs the kryptcode binary from its release on Linux or macOS.
#
#   curl -fsSL https://kryptcode.com/install.sh | sh
#   curl -fsSL https://kryptcode.com/install.sh | sh -s -- --version v0.5.1 --dir ~/bin
#
# It downloads the release archive for this OS and CPU, checks it against the
# release's checksums.txt (and the Sigstore signature of checksums.txt when
# cosign is installed), and puts kryptcode in --dir. In a terminal it then asks
# whether to run "kryptcode init". It never edits your shell profile.
# Windows: irm https://kryptcode.com/install.ps1 | iex

set -eu

repo="Saivineeth147/kryptcode"

say() { printf '%s\n' "$*"; }
die() { printf 'kryptcode install: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'USAGE'
Usage: install.sh [--version vX.Y.Z] [--dir DIR] [--no-init] [--no-cosign] [--dry-run]

  --version   release to install (default: the latest)
  --dir       where to put the binary (default: /usr/local/bin if writable, else ~/.local/bin)
  --no-init   do not offer to run "kryptcode init" afterwards
  --no-cosign check the SHA-256 only, also when cosign is installed
  --dry-run   show what would be downloaded and where it would go, change nothing

The same as environment variables: KRYPTCODE_VERSION, KRYPTCODE_INSTALL_DIR, KRYPTCODE_NO_INIT=1,
KRYPTCODE_NO_COSIGN=1.
USAGE
}

on_path() { case ":$PATH:" in *":$1:"*) return 0 ;; *) return 1 ;; esac; }

# path_help DIR: how to put DIR on PATH for the user's own shell.
path_help() {
	d="$1"
	case "$d" in
	*[!A-Za-z0-9_./-]*) say "$d is not on your PATH. Add it in your shell's profile."; return ;;
	esac
	case "$d" in "$HOME"/*) d="\$HOME/${d#"$HOME"/}" ;; esac
	line="export PATH=\"$d:\$PATH\""
	case "${SHELL##*/}" in
	zsh) if [ -n "${ZDOTDIR:-}" ]; then rc="\"$ZDOTDIR/.zshrc\""; else rc='~/.zshrc'; fi ;;
	bash) if [ "$os" = darwin ]; then rc='~/.bash_profile'; else rc='~/.bashrc'; fi ;;
	fish) rc=''; line="fish_add_path \"$d\"" ;;
	*) rc='' ;;
	esac
	if [ -z "$rc" ] && [ "${SHELL##*/}" != fish ]; then
		say "One step left: $1 is not on your PATH. Add this line to your shell's profile, for example ~/.profile, and sign in again:"
	else
		say "One step left: $1 is not on your PATH. Run this, then open a new terminal:"
	fi
	if [ -n "$rc" ]; then say "  echo '$line' >> $rc"; else say "  $line"; fi
}

can_ask() {
	[ -z "${CI:-}" ] && [ -t 1 ] && (exec </dev/tty) 2>/dev/null
}

# Everything runs from main, called on the last line, so a download that is
# cut off half way does nothing.
main() {
	version="${KRYPTCODE_VERSION:-latest}"
	dir="${KRYPTCODE_INSTALL_DIR:-}"
	no_init="${KRYPTCODE_NO_INIT:-0}"
	no_cosign="${KRYPTCODE_NO_COSIGN:-0}"
	dry_run=0
	# For tests: where releases are served from, in GitHub's layout. Plain http
	# only from this computer.
	base="${KRYPTCODE_DOWNLOAD_BASE:-https://github.com/$repo/releases}"
	case "$base" in
	*[!A-Za-z0-9.:/_-]*) die "KRYPTCODE_DOWNLOAD_BASE is not a plain address: $base" ;;
	https://* | http://127.0.0.1:* | http://localhost:*) ;;
	*) die "KRYPTCODE_DOWNLOAD_BASE must start with https://, got: $base" ;;
	esac

	while [ $# -gt 0 ]; do
		case "$1" in
		--version) [ $# -ge 2 ] || { usage >&2; exit 2; }; version="$2"; shift 2 ;;
		--version=*) version="${1#*=}"; shift ;;
		--dir) [ $# -ge 2 ] || { usage >&2; exit 2; }; dir="$2"; shift 2 ;;
		--dir=*) dir="${1#*=}"; shift ;;
		--no-init) no_init=1; shift ;;
		--no-cosign) no_cosign=1; shift ;;
		--dry-run) dry_run=1; shift ;;
		-h | --help) usage; exit 0 ;;
		*) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
		esac
	done

	case "$version" in
	*[!A-Za-z0-9.+-]*) die "version must look like v1.2.3, got: $version" ;;
	latest | v[0-9]*) ;;
	[0-9]*) version="v$version" ;;
	*) die "version must look like v1.2.3, got: $version" ;;
	esac

	case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	MINGW* | MSYS* | CYGWIN*) die "on Windows, run this in PowerShell instead: irm https://kryptcode.com/install.ps1 | iex" ;;
	*) die "unsupported OS $(uname -s); see https://kryptcode.com/docs/install" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "no release for CPU $(uname -m); build from source: https://kryptcode.com/docs/install" ;;
	esac
	# A shell running under Rosetta says x86_64 on an Apple silicon Mac.
	if [ "$os" = darwin ] && [ "$arch" = amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
		arch=arm64
	fi

	[ -n "${HOME:-}" ] || die "HOME is not set"
	SHELL="${SHELL:-sh}"
	command -v curl >/dev/null 2>&1 || die "curl is required"
	command -v tar >/dev/null 2>&1 || die "tar is required"
	command -v gzip >/dev/null 2>&1 || die "gzip is required"
	command -v awk >/dev/null 2>&1 || die "awk is required"
	if command -v sha256sum >/dev/null 2>&1; then
		sha() { sha256sum <"$1" | cut -d' ' -f1; }
	elif command -v shasum >/dev/null 2>&1; then
		sha() { shasum -a 256 <"$1" | cut -d' ' -f1; }
	else
		die "sha256sum or shasum is required to check the download"
	fi
	case "$base" in
	https://*) fetch() { curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --retry 3 "$@"; } ;;
	*) fetch() { curl -fsSL --connect-timeout 20 "$@"; } ;;
	esac

	if [ "$version" = latest ]; then
		# The latest-release page redirects to .../tag/vX.Y.Z.
		url=$(fetch -I -o /dev/null -w '%{url_effective}' "$base/latest") || die "could not find the latest release; check your connection, or pick one with --version"
		version="${url##*/}"
		case "$version" in v[0-9]*) ;; *) die "could not find the latest release (got $url)" ;; esac
	fi
	num="${version#v}"

	if [ -z "$dir" ]; then
		if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
	fi
	# --dir=~/bin reaches us with the ~ still in it in some shells.
	case "$dir" in "~") dir="$HOME" ;; "~/"*) dir="$HOME/${dir#"~/"}" ;; esac

	archive="kryptcode_${num}_${os}_${arch}.tar.gz"
	dl="$base/download/$version"
	if [ "$dry_run" = 1 ]; then
		say "would download $dl/$archive"
		say "would check it against $dl/checksums.txt"
		say "would install $dir/kryptcode"
		exit 0
	fi

	tmp=''
	new=''
	trap 'rm -rf "$tmp" "$new"' EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM
	trap 'exit 129' HUP
	tmp=$(mktemp -d) || die "cannot create a temporary folder"

	say "Downloading kryptcode $version for $os/$arch"
	fetch -o "$tmp/$archive" "$dl/$archive" || die "download failed: $dl/$archive"
	fetch -o "$tmp/checksums.txt" "$dl/checksums.txt" || die "download failed: $dl/checksums.txt"

	if [ "$no_cosign" != 0 ]; then
		say "Not checking the release signature, as asked: checking the SHA-256 only"
	elif command -v cosign >/dev/null 2>&1; then
		fetch -o "$tmp/checksums.txt.pem" "$dl/checksums.txt.pem" || die "download failed: checksums.txt.pem"
		fetch -o "$tmp/checksums.txt.sig" "$dl/checksums.txt.sig" || die "download failed: checksums.txt.sig"
		if said=$(cosign verify-blob \
			--certificate "$tmp/checksums.txt.pem" --signature "$tmp/checksums.txt.sig" \
			--certificate-identity-regexp "^https://github.com/$repo/\.github/workflows/release\.yml@refs/tags/v" \
			--certificate-oidc-issuer https://token.actions.githubusercontent.com \
			"$tmp/checksums.txt" 2>&1 </dev/null); then
			say "Signature on checksums.txt verified with cosign"
		else
			printf '%s\n' "$said" >&2
			# A check that could not be made is not a bad signature. cosign also
			# warns about the network before other errors, so warnings don't count.
			case "$(printf '%s\n' "$said" | grep -v '^WARNING' || true)" in
			*'Get "https://'* | *'Post "https://'* | *'unknown flag'*)
				die "cosign could not check the signature on checksums.txt (its message is above), so nothing was installed. It needs to reach sigstore.dev. To install with the SHA-256 check alone, use --no-cosign or set KRYPTCODE_NO_COSIGN=1" ;;
			*) die "the signature on checksums.txt does not verify (cosign's message is above); not installing" ;;
			esac
		fi
	else
		say "cosign not found: checking the SHA-256 only (install cosign to also check the release signature)"
	fi

	want=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")
	[ -n "$want" ] || die "$archive is not listed in checksums.txt"
	got=$(sha "$tmp/$archive")
	[ "$want" = "$got" ] || die "checksum mismatch for $archive; not installing"
	say "SHA-256 matches checksums.txt"

	tar -xzf "$tmp/$archive" -C "$tmp" kryptcode || die "the archive has no kryptcode binary"
	# With a ./ in front, cd neither searches CDPATH nor reads "-" as an option.
	case "$dir" in /*) ;; *) dir="./$dir" ;; esac
	mkdir -p "$dir" || die "cannot create $dir; choose another with --dir"
	dir=$(CDPATH='' cd "$dir" && pwd) || die "cannot open $dir"
	bin="$dir/kryptcode"
	[ ! -d "$bin" ] || die "$bin is a folder; move it, or choose another place with --dir"
	case "$(readlink "$bin" 2>/dev/null || true)" in
	*/Cellar/* | */Caskroom/*) die "$bin was installed by Homebrew; run: brew upgrade kryptcode" ;;
	esac
	old=$("$bin" version 2>/dev/null </dev/null || true)

	# Write next to the target, try it, then rename, so a running copy is never
	# half-written and a binary that cannot run here never replaces one that can.
	new=$(mktemp "$dir/.kryptcode.XXXXXX") || die "cannot write to $dir; choose another with --dir"
	{ cat "$tmp/kryptcode" >"$new" && chmod 755 "$new"; } || die "cannot write to $dir; choose another with --dir"
	ver=$("$new" version </dev/null) || die "the downloaded binary does not run on this system; nothing was changed"
	mv -f "$new" "$bin" || die "cannot replace $bin"

	if [ -n "$old" ] && [ "$old" != "$ver" ]; then
		say "Replaced $old with ${ver#kryptcode } in $bin"
	else
		say "Installed $ver to $bin"
	fi
	say ""

	cmd=kryptcode
	on_path "$dir" || cmd="$bin"
	config="${KRYPTCODE_CONFIG:-$HOME/.kryptcode/kryptcode.yaml}"
	failed=0
	if [ -e "$config" ]; then
		say "Your setup is unchanged. If kryptcode is running, restart it to use this version."
	elif [ -n "${SUDO_USER:-}" ]; then
		say "Next, as yourself and without sudo: $cmd init"
	elif [ "$no_init" != 0 ] || ! can_ask; then
		say "Next: $cmd init"
	else
		printf 'Set it up now? This runs "kryptcode init", which creates %s. [Y/n] ' "$(dirname "$config")"
		read -r answer </dev/tty || { answer=n; say ""; }
		case "$answer" in
		'' | [Yy]*) say ""; "$bin" init </dev/tty || failed=1 ;;
		*) say "Next: $cmd init" ;;
		esac
	fi

	found=$(command -v kryptcode 2>/dev/null || true)
	if ! on_path "$dir"; then
		say ""
		path_help "$dir"
	elif [ -n "$found" ] && ! [ "$found" -ef "$bin" ]; then
		say ""
		say "Another copy comes first on your PATH: $found. Remove it, or \"kryptcode\" keeps running that one."
	fi
	say ""
	say "Quick start: https://kryptcode.com/docs/quickstart"
	[ "$failed" = 0 ] || die "kryptcode is installed, but \"kryptcode init\" failed; see the message above"
}

main "$@"
