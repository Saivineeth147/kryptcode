# Releasing

Releases are cut from `main` by pushing a signed-off version tag. The release workflow does the rest.

1. Make sure `main` is green and `make check` passes locally.
2. Move the "Unreleased" items in `CHANGELOG.md` under the new version with today's date. Commit with sign-off.
3. Tag and push:
   ```sh
   git tag -a v0.3.0 -m "v0.3.0"
   git push origin v0.3.0
   ```
4. The workflow tests, builds archives for Linux, macOS and Windows (amd64 and arm64), writes `checksums.txt`, an SPDX SBOM per archive, a Sigstore signature and certificate for the checksums, and a build provenance attestation, then opens a **draft** release.
5. Read the draft notes, fix anything, publish.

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

## Versioning

Semantic Versioning. Before 1.0, minor versions may change config or CLI behavior; the changelog says how to migrate. Security fixes ship as patch releases.

## Dry run

`make release-snapshot` builds every archive locally into `dist/` without signing or publishing.
