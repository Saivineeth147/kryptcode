# Releasing

Releases are cut from `main` by pushing a signed-off version tag. The release workflow does the rest.

When the agent plugin needs a command that is new in this release, `main` moves last, because agents install the plugin from `main`: tag the release branch, publish the release, then fast-forward `main` to the tag. Otherwise everyone who installs in between gets a plugin that fails. The version in `plugins/kryptcode/.claude-plugin/plugin.json` is the release that last changed the plugin, so raise it to the new tag only in a release that changes `plugins/kryptcode`.

`plugins/kryptcode-directory` is the edition for plugin directories. It is not in our marketplace file. Raise its version with every change to that folder, or people who have it get no update. Its skills repeat the full plugin's lines, except those listed in `cmd/kryptcode/plugin_test.go`, and hold no links and no setup steps; `go test ./cmd/kryptcode` checks that.

1. Make sure `make check` passes locally, and that CI is green on the release branch (it starts when you push one, `release/vX.Y.Z`).
2. Move the "Unreleased" items in `CHANGELOG.md` under the new version with today's date. Set the new tag in the `git clone` line of `docs/HARDENING.md`, in `RELEASE` in `site/scripts/sync-docs.mjs` and in `site/src/content/docs/install.md`. Commit with sign-off.
3. Tag and push:
   ```sh
   git tag -a v0.4.0 -m "v0.4.0"
   git push origin v0.4.0
   ```
4. The workflow tests, builds archives for Linux, macOS and Windows (amd64 and arm64), writes `checksums.txt`, an SPDX SBOM per archive, a Sigstore signature and certificate for the checksums, and a build provenance attestation, then opens a **draft** release.
5. Client libraries: the version in `sdk/python/pyproject.toml` and `sdk/typescript/package.json`, and the tag in the install lines of both READMEs, must match the tag. Attach the TypeScript package to the draft before you publish it, since the README installs it from there until it is on npm:
   ```sh
   (cd sdk/typescript && npm ci && npm pack)
   gh release upload v0.4.0 sdk/typescript/kryptcode-0.4.0.tgz
   ```
   The Python library installs straight from the tag (`#subdirectory=sdk/python`), so it needs no upload.
6. Replace the draft notes with the template below, fill it in from `CHANGELOG.md`, and publish.

## Release notes template

```markdown
## Highlights

- One line per change a user will notice, most important first.

## Upgrading

- Config keys or defaults that changed, and what to do. "Nothing to change" if so.

## Changes

- Everything else from CHANGELOG.md, with issue or pull request links.

## Fixes

- Bugs fixed. Security fixes link their advisory.

## Thanks

- @-mention everyone whose pull request or report is in this release.

## Install and verify

macOS and Linux: curl -fsSL https://kryptcode.com/install.sh | sh -s -- --version vX.Y.Z
Windows: & ([scriptblock]::Create((irm https://kryptcode.com/install.ps1))) -Version vX.Y.Z

Verify by hand: see "Verifying a release" in docs/maintainers/RELEASING.md.
```

## Verifying a release (for users)

```sh
cosign verify-blob \
  --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp 'https://github.com/Saivineeth147/kryptcode/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt
gh attestation verify kryptcode_*_linux_amd64.tar.gz --repo Saivineeth147/kryptcode
```

## Install scripts

`scripts/install.sh` (macOS, Linux) and `scripts/install.ps1` (Windows) download `kryptcode_VERSION_OS_ARCH.tar.gz` or `.zip` and `checksums.txt` from the release, so keep the archive `name_template` in `.goreleaser.yaml` as it is. They check the SHA-256, and the Sigstore signature when `cosign` is installed. The site serves its own copies, made by `site/scripts/sync-docs.mjs`, so a change is live only after a site deploy.

`go test ./scripts` runs them against a local copy of a release. On Windows it uses Windows PowerShell 5.1 and PowerShell 7, whichever are installed, and with `CI` set it also checks the user `PATH` in the registry. To try a script by hand, serve files in GitHub's layout on `http://127.0.0.1:PORT` (or over https) and set `KRYPTCODE_DOWNLOAD_BASE`.

## Package managers

After the release is published, follow [PACKAGES.md](PACKAGES.md).

## Versioning

Semantic Versioning. Before 1.0, minor versions may change config or CLI behavior; the changelog says how to migrate. Security fixes ship as patch releases.

## Dry run

`make release-snapshot` builds every archive locally into `dist/` without signing or publishing.
