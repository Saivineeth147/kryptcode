# Launch-day checklist

Everything here changes the public repository or turns on automation, so each step waits for the maintainer's go-ahead on the day.

## 1. Fill in the last placeholders

- [x] Mail for conduct@ and security@kryptcode.com reaches a maintainer (`CODE_OF_CONDUCT.md`, `SECURITY.md`).
- [ ] Private vulnerability reporting is on (Settings, Code security).
- [ ] README badges: CI, Scorecard, Go Reference, license (links work once the repo is public).

## 2. Turn on CI and bots

```sh
make enable-ci
# Pin every action to a commit SHA (Scorecard "Pinned-Dependencies").
go run github.com/suzuki-shunsuke/pinact/v3/cmd/pinact@latest run
git commit -s -am "ci: turn on workflows and Dependabot"
```

What each one does once on:

| Config | Runs on | Does |
|---|---|---|
| `ci.yml` | push to `release/**`, or by hand | Already on (in `.github/workflows`, actions pinned). It does not start on `main` or on pull requests: start it by hand for a pull request (Actions, CI, Run workflow), after pushing its code to a branch here. Tests with the race detector on Linux, macOS and Windows (Go stable, and the go.mod minimum on Linux); format, vet, strict lint, staticcheck, dead code, govulncheck; 20-second fuzz of every target; cross-builds for 6 platforms |
| `codeql.yml` | push, PR, weekly | GitHub CodeQL security and quality queries for Go; findings appear in the Security tab and on PRs |
| `scorecard.yml` | push to main, weekly | OpenSSF Scorecard; publishes the score for the README badge and uploads findings to the Security tab |
| `dco.yml` | every PR | Fails if any commit lacks a `Signed-off-by` matching its author (bots exempt) |
| `dependency-review.yml` | every PR | Blocks PRs that add dependencies with known moderate+ vulnerabilities or GPL/AGPL licenses |
| `fuzz.yml` | nightly | Runs each fuzz target for 5 minutes; keeps crashing inputs as an artifact |
| `triage.yml` | PRs, daily | Labels PRs by area (`labeler.yml`); marks issues stale after 60 days and PRs after 30, closes 14 days later, never touching `security`, `pinned`, `good first issue`, `help wanted` or `needs-triage` |
| `release.yml` | `v*.*.*` tags | Tests, builds 6 platform archives with goreleaser, SBOM per archive, keyless Sigstore signature on the checksums, build provenance attestation, draft release |
| `dependabot.yml` | weekly | Grouped PRs for Go module and GitHub Actions updates |

## 3. Repository settings (Settings tab)

- [ ] **Visibility:** public.
- [ ] **Branch protection on `main`** (or a ruleset): require a pull request with 1 approval and code-owner review; require status checks `CodeQL`, `DCO`, `Dependency review`; require branches up to date; require linear history; block force pushes and deletion; include administrators.
- [ ] **Merge buttons:** allow squash only; delete head branches after merge.
- [ ] **Security:** private vulnerability reporting on; Dependabot alerts and security updates on; secret scanning and push protection on; CodeQL default setup off (the workflow covers it).
- [ ] **Actions:** allow GitHub-owned and verified actions only; default workflow token read-only; do not let Actions approve PRs.
- [ ] **Discussions:** on, with Q&A and Ideas categories (the issue form links there).
- [ ] **Labels:** run `scripts/labels.sh` once.
- [ ] **Topics:** ai-agents, security, proxy, secrets, oauth, dpop, mcp, golang.

## 4. Optional apps (each needs a yes)

- An AI pull-request review app, for a first-pass review comment on every PR.
- The OpenSSF Best Practices badge: fill in the form at bestpractices.dev (see `OPENSSF.md` for answers).

## 5. Release

Follow `RELEASING.md` for v0.3.0.

## 6. After the first release

- [ ] **Install script:** serve `scripts/install.sh` at `https://kryptcode.com/install.sh` (copy it into the site's public folder), then try `curl -fsSL https://kryptcode.com/install.sh | sh` on Linux and macOS. `scripts/install.ps1` goes the same way, for `irm https://kryptcode.com/install.ps1 | iex` on Windows.
- [ ] **README:** make the install script the first install line, and keep `go install` as the second.
- [ ] **Homebrew, npm, winget, Scoop:** follow [PACKAGES.md](PACKAGES.md).
- [ ] **Container image:** publish the `Dockerfile` image to `ghcr.io/saivineeth147/kryptcode` from the release workflow, and point `examples/docker/compose.yaml` at it.
