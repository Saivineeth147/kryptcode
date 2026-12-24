# Package managers

Every package below comes from a published release, so do this after the release is public. One command writes all the files into `dist/packages` and checks the archives against `checksums.txt`:

```sh
node scripts/packages.mjs v0.5.0
```

Run it in a checkout of that tag's version, on Linux or macOS with Node, `curl`, `tar` and `unzip`. It publishes nothing. Add a command to the install page only after you have installed with it once.

| Route | People type | Where it is published | Needs |
|---|---|---|---|
| Homebrew | `brew tap saivineeth147/kryptcode https://github.com/Saivineeth147/kryptcode`, then `brew install saivineeth147/kryptcode/kryptcode` | `Formula/` in this repository, on `main` | nothing new |
| npm | `npm install -g kryptcode` | npmjs.com, 7 packages | an npm account and the free npm organization `kryptcode` |
| winget | `winget install KryptCode.KryptCode` | a pull request to `microsoft/winget-pkgs` | Microsoft's contributor agreement, then their review |
| Scoop | `scoop install https://kryptcode.com/scoop/kryptcode.json` | our own site | a site deploy |
| Docker | `docker pull ghcr.io/saivineeth147/kryptcode` | GitHub's container registry | a token that can write packages |

The GitHub name `kryptcode` belongs to someone else. Never write `kryptcode/tap` or `ghcr.io/kryptcode`: they would point at that person's account.

## Homebrew

This repository is its own tap: `Formula/kryptcode.rb` on `main` is all Homebrew needs. The address in `brew tap` is required, because without one Homebrew looks for a repository named `homebrew-kryptcode`.

With each release, after it is published:

```sh
node scripts/packages.mjs v0.5.0
cp dist/packages/homebrew/Formula/kryptcode.rb Formula/
```

Commit that to `main`. `brew update` then sees the new version, so a formula that lags behind means nobody gets the update.

It is a formula and not a cask because macOS blocks unsigned programs from casks, and because casks do not cover Linux. The full name (`saivineeth147/kryptcode/kryptcode`) matters: Homebrew 6 and later trust a formula from someone's own tap only when it is named in full.

Homebrew's own list (`brew install kryptcode`) takes a project its author submits from 225 stars, 90 forks or 90 watchers, and a repository at least 30 days old.

- Update: `brew update`, then `brew upgrade kryptcode`
- Uninstall: `brew uninstall --force kryptcode` (`--force` also removes older versions still on disk), then `brew untap saivineeth147/kryptcode`

## npm

`kryptcode` holds the command and the TypeScript library. It depends on six small packages, `@kryptcode/darwin-arm64` and so on, each with the program for one system, and npm installs only the one that fits. There are no install scripts, which npm 12 blocks by default.

Publish the six first, then `kryptcode`:

```sh
npm login
for d in dist/packages/npm/platforms/* dist/packages/npm/kryptcode; do npm publish "$d"; done
```

A version can never be published twice, so look at `npm publish --dry-run` first. After the first time, npm's trusted publishing can do it from the release workflow without a token.

Afterwards, change the install lines in `sdk/typescript/README.md`, which says the library is not on npm.

- Update: `npm install -g kryptcode@latest`
- Uninstall: `npm uninstall -g kryptcode`

## winget

Not sent yet: it needs a fork of Microsoft's repository. The files are ready.

On a Windows PC, `winget validate dist\packages\winget\manifests\k\KryptCode\KryptCode\VERSION`, then `winget settings --enable LocalManifestFiles` as administrator and `winget install --manifest` with the same folder. If both work, add the `manifests/k/KryptCode/KryptCode/VERSION` folder to a fork of `microsoft/winget-pkgs` and open a pull request. A bot asks the first-time author to accept Microsoft's contributor agreement. Microsoft tests the package and a moderator approves it.

- Update: `winget upgrade KryptCode.KryptCode`
- Uninstall: `winget uninstall KryptCode.KryptCode`

## Scoop

The site serves the manifest, so no extra repository is needed. Refresh it with each release, then deploy the site:

```sh
node scripts/packages.mjs v0.5.0 --scoop site/public/scoop/kryptcode.json
```

Scoop's main list takes tools with about 500 stars and 150 forks.

- Update: `scoop update kryptcode`
- Uninstall: `scoop uninstall kryptcode`

## Docker

```sh
docker login ghcr.io
docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=0.5.0 \
  -t ghcr.io/saivineeth147/kryptcode:0.5.0 -t ghcr.io/saivineeth147/kryptcode:latest --push .
```

Then make the package public in its settings on GitHub, and point `examples/docker/compose.yaml` at it.

- Update: `docker pull ghcr.io/saivineeth147/kryptcode`
- Uninstall: `docker image rm ghcr.io/saivineeth147/kryptcode`, and `docker volume rm` for the volume that holds the setup
