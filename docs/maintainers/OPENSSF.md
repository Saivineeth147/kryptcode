# OpenSSF Scorecard and Best Practices

Where each check stands before launch. "At launch" items become true once `LAUNCH.md` is done.

## Scorecard checks

| Check | Status |
|---|---|
| Binary-Artifacts | Pass: no binaries in the repo |
| Branch-Protection | At launch: rules in `LAUNCH.md` step 3 |
| CI-Tests | Not met: `ci.yml` runs on release branches and by hand, not on every PR |
| CII-Best-Practices | At launch: badge form, answers below |
| Code-Review | At launch: 1 approval required |
| Contributors | Grows with the project |
| Dangerous-Workflow | Pass: no untrusted code checked out in privileged triggers; `triage.yml` uses `pull_request_target` only for the labeler, which reads our config and never checks out PR code |
| Dependency-Update-Tool | At launch: Dependabot |
| Fuzzing | Pass: native Go fuzz targets, nightly fuzz workflow |
| License | Pass: Apache-2.0 |
| Maintained | Grows with activity |
| Packaging | At launch: goreleaser release workflow |
| Pinned-Dependencies | At launch: `pinact run` pins actions to SHAs; Go modules pinned by go.sum |
| SAST | At launch: CodeQL on every PR |
| Security-Policy | Pass: `SECURITY.md` |
| Signed-Releases | At launch: Sigstore signature and provenance on every release |
| Token-Permissions | Pass: every workflow sets read-only defaults and grants writes per job |
| Vulnerabilities | Pass: one dependency (`gopkg.in/yaml.v3`); govulncheck in CI |

## Best Practices (passing level) answers

| Criterion | Answer |
|---|---|
| Project website, description, how to contribute | README, CONTRIBUTING |
| FLOSS license, license location | Apache-2.0 in `LICENSE` |
| Documentation of basics and interface | README, `docs/` |
| HTTPS for the site and repo | GitHub |
| Discussion forum, English, maintained | GitHub Discussions and issues |
| Public version control, unique versions, release notes | Git, SemVer tags, `CHANGELOG.md` |
| Bug reporting process, vulnerability reporting process | Issue forms; `SECURITY.md` with private reporting |
| Working build, automated test suite, tests for new code | `make check`; CONTRIBUTING requires tests |
| Warning flags, static analysis | strict golangci-lint, staticcheck, CodeQL |
| Dynamic analysis | race detector, fuzzing |
| Secure development knowledge | threat model in `docs/THREAT_MODEL.md` |
| Use of basic good crypto practices | standard library crypto only; ECDSA P-256; TLS 1.2+ |
| Secured delivery | signed checksums, provenance |
| Publicly known vulnerabilities fixed | govulncheck in CI; `SECURITY.md` timelines |
