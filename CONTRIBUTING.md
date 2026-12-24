# Contributing to KryptCode

Thanks for helping. KryptCode guards credentials, so we hold changes to a high bar: small, tested, and easy to review.

## Before you start

| You have | Go to |
|---|---|
| A security problem | Not a public issue: follow [SECURITY.md](SECURITY.md). |
| A setup question | [Discussions](https://github.com/Saivineeth147/kryptcode/discussions), after [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) and `kryptcode doctor`. |
| A bug | A bug report issue, with `kryptcode version` and `kryptcode doctor` output. |
| A docs mistake | A docs issue, or a pull request straight away. |
| An idea | A feature request issue. For anything bigger than a small fix, agree on the approach there before writing code. |

Issues marked `good first issue` are a good place to start.

## Set up

You need Go (the version in `go.mod` or newer) and `make`.

```sh
git clone https://github.com/Saivineeth147/kryptcode.git
cd kryptcode
make tools   # installs the pinned lint and security tools into ./bin
make check   # everything CI runs: format, vet, lint, staticcheck, vulnerabilities, tests with the race detector, short fuzzing
```

`make check` must pass before you open a pull request. `make help` lists the other targets.

## Making a change

1. Fork and create a branch from `main`.
2. Write the test first when you can. Every bug fix needs a test that fails without the fix. Security-relevant code (anything in `internal/proxy`, `internal/secrets`, `internal/oauth`) needs tests for the failure paths, not only the happy path.
3. Keep the change focused. No drive-by refactors, no new dependencies without an issue that explains why the standard library is not enough.
4. Update docs and `CHANGELOG.md` (under "Unreleased") when behavior changes.
5. Run `make check`.

## Code style

- `gofumpt` formatting and `goimports` grouping; `make fmt` applies both.
- The lint config (`.golangci.yml`) is strict on purpose. Silence a finding only with `//nolint:<linter> // <reason>`, and only when the reason would convince a reviewer.
- Handle every error. If ignoring one is right, write `_ =` and say why.
- Comments explain why, not what. Exported names need doc comments.
- New files start with the SPDX header used across the repo.

## Commits and sign-off (DCO)

Every commit must be signed off under the [Developer Certificate of Origin](https://developercertificate.org/), which says you wrote the change or have the right to submit it:

```sh
git commit -s -m "proxy: refuse placeholders in trailers"
```

That adds `Signed-off-by: Your Name <you@example.com>` matching your commit author. Pull requests with unsigned commits cannot be merged. To fix the last commit: `git commit --amend -s`.

Commit messages: a short summary line (`area: what changed`), a blank line, then why, if it is not obvious.

## Pull requests

- Fill in the template. Link the issue.
- Run `make check` before you open one: CI does not start on pull requests. A maintainer runs the tests on Linux, macOS and Windows, lint and vulnerability checks before a release. All must pass.
- One maintainer approval is required. Changes to the request pipeline, secret handling or OAuth need a maintainer from [CODEOWNERS](.github/CODEOWNERS).
- We squash-merge; the pull request title becomes the commit summary.

## Reporting bugs

Use the bug report form. Include `kryptcode version`, your OS, the agent you used, the config (with secrets removed) and the relevant audit log lines. Audit lines never contain secrets, but check before you paste.

## Code of Conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By taking part you agree to it.

## License

By contributing you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
