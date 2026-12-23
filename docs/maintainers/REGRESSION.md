# Release regression checklist

Run before every release. Everything here runs on one Linux machine; the agent lab is outside the repo (see the end). Mark each line pass or fail in the release notes draft.

## 1. Code checks (fresh clone)

- [ ] `git clone` into an empty folder; `make tools && make check` (format, vet, lint, staticcheck, dead code, govulncheck, race tests, fuzz).
- [ ] `go test -count=1 ./...` in a fresh `golang:1.27-alpine` container as a non-root user with no network (`go mod vendor` first).
- [ ] Building with an older go command (1.26 image, `GOTOOLCHAIN=auto`) fetches Go 1.27.5; with `GOTOOLCHAIN=local` it stops with a clear error.
- [ ] `go version -m` on the built binary shows go1.27.5 or newer.

## 2. Release build and install

- [ ] `make release-snapshot` builds 6 archives and `checksums.txt` (no publishing).
- [ ] Serve two snapshot versions in GitHub's layout on `127.0.0.1` and set `KRYPTCODE_DOWNLOAD_BASE`. As a new user with no Go on `PATH`:
  - [ ] `scripts/install.sh --dry-run`, then `scripts/install.sh` installs to `~/.local/bin` and says it is not on `PATH`.
  - [ ] On Windows, in Windows PowerShell 5.1 and PowerShell 7: `scripts/install.ps1 -DryRun`, then `scripts/install.ps1`; a new terminal finds `kryptcode`; run it again while `kryptcode run` is running.
  - [ ] `--version vX.Y.Z` installs that version; the latest-release redirect is followed with no flag.
  - [ ] A tampered archive is refused (checksum mismatch); a missing version, a bad version string and an unwritable `--dir` fail with a clear message and exit 1.
  - [ ] With `cosign` installed, a release signed by the release workflow verifies (only possible after a real tagged release). With Sigstore blocked, the installer says it could not check the signature and installs nothing; `--no-cosign` installs.
- [ ] Upgrade over an existing install keeps `~/.kryptcode`.

## 3. Quick start, word for word (README)

- [ ] `kryptcode init` creates the CA (key 0600), agent tokens and starter config; it names agents found on `PATH`.
- [ ] `GITHUB_TOKEN=... kryptcode run` starts and prints listen address, CA fingerprint, audit log and secrets.
- [ ] `kryptcode doctor` passes every check.
- [ ] The `kryptcode exec --agent claude-code -- sh -c ...` line prints `kcp_github` and the API gets the real token (audit line has `secrets_used`).
- [ ] `tail -n 1 ~/.kryptcode/audit.jsonl` has no secret.
- [ ] `kryptcode check` and `kryptcode check --json` in the shell that holds the secrets.

## 4. CLI and failure paths

- [ ] Port already in use; `from_env` variable not set; invalid config (every error listed at once); missing config (`run: kryptcode init`).
- [ ] Agent without the CA: TLS fails, audit says `tls_handshake_failed`, the log hints at the CA. Wrong agent token: 407.
- [ ] Typo in a command suggests the right one (exit 2); `help CMD`, `version`, `completion bash|zsh|fish` (and an unknown shell fails).
- [ ] `env` prints `unset` lines for secret copies and bypass variables, then the exports; `exec` drops the same and names them on stderr.
- [ ] `exec` with an unknown agent, a missing command, and the agent's own exit code.
- [ ] `exec`: Ctrl-C reaches a shell, Python, Claude Code and Codex agent; SIGTERM and SIGHUP to `exec` reach the agent.
- [ ] `login`/`logout` for an unknown connection fail clearly.
- [ ] SIGTERM and Ctrl-C on `run`: idle exit is immediate; an open request finishes and is audited; a waiting ask is refused and audited (`shutting_down`); a request longer than 5 s is cut and audited (`cut_off_at_shutdown`); a second Ctrl-C quits at once.

## 5. Policy

- [ ] Default deny: unlisted host refused at CONNECT, never dialed.
- [ ] Deny and ask rules hold for other path spellings (case, trailing slash, `;params`, `%XX` letters); allow rules stay exact.
- [ ] Lower-case methods refused (`bad_method`); method overrides (three headers and `?_method=`) checked as that method; an empty override ignored.
- [ ] Ambiguous paths (`..`, `//`, `%2f`, `%2e`, double encoding) refused.
- [ ] Ask: y once, a always, n, timeout, no terminal.

## 6. Secrets

- [ ] Swap only for bound hosts, agents and request parts; unbound placeholders pass unchanged by default, refused with `unbound_placeholder: deny`.
- [ ] Echo scrubbing: plain, JSON (with and without HTML escaping, `\/`, `\u00XX`), URL (upper and lower case, Python `quote`, `encodeURI`, `encodeURIComponent`, every byte), HTML entities, hex, base64 (all offsets), gzip, SSE, trailers, WebSocket server messages, a response cut inside a secret.
- [ ] Guessing: for every length, an echoed correct prefix of a secret and a wrong guess come back with the same bytes, the same HTTP chunk sizes (`curl --raw`) and the same WebSocket frames, for complete, cut-off and streamed responses, when a server read ends right after the guess, and when the server pauses there.
- [ ] `Range` removed from requests that carry a secret; 1xx responses not passed on.
- [ ] `exec`: copies of secrets under other names, `from_file` copies and other agents' tokens never reach the agent.

## 7. OAuth and MCP

- [ ] `kryptcode login` for an MCP server: discovery from the 401, client registration, PKCE, resource; grant file 0600.
- [ ] Broker: DPoP proofs, refresh before expiry, rotation saved and kept across restart, one refresh for many parallel calls, forgotten client asks for login, new login used without restart (with and without refresh tokens), revoked access token and grant, `logout` revokes.
- [ ] MCP tool policy: allowed, asked, denied (never reaches the server, hidden from the list), per agent; duplicate or case-variant keys at any depth refused; nested objects and `_meta` accepted; ask prompt shows all arguments, over 16 KB refused.

## 8. Real agents (lab)

- [ ] Claude Code and Codex through `kryptcode exec`, against the lab's fake model API, fake echo API, MCP servers and OAuth servers: every item in sections 5 to 7, plus a restart of KryptCode mid-session.
- [ ] Leak scan over audit log, KryptCode output, agent output and transcripts: no secret or token in any form.

## 9. Docker

- [ ] `docker build` from the repo (base images pinned by digest); runs as `nonroot`.
- [ ] `examples/docker` steps from `docs/HARDENING.md` word for word: `doctor --agent agent` passes; in the agent container `echo $GITHUB_TOKEN` prints the placeholder, direct access fails, the API call goes through KryptCode with the secret swapped.

## 10. Website

- [ ] `node site/scripts/sync-docs.mjs` leaves no diff; every internal link resolves to a page; GitHub links point at files that exist.
- [ ] Install and quick-start commands on the site match the README.
- [ ] After deploying: pages render, Lighthouse scores.

## Not covered by this list

macOS and Windows runs, Cursor, OpenCode and OpenClaw end to end, hosted OAuth providers (GitHub, Google) with real accounts, the Homebrew tap and container image publishing.
