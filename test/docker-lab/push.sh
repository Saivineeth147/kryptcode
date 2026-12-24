#!/usr/bin/env bash
# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Builds the image of a release and uploads it: push.sh SOURCE IMAGE VERSION
set -euo pipefail
src=$1 image=$2 version=$3
rev=$(git -C "$src" rev-parse HEAD)
[ "$rev" = "$(git -C "$src" rev-parse "v$version^{commit}")" ] || { echo "$src is not at v$version"; exit 1; }
[ -z "$(git -C "$src" status --porcelain)" ] || { echo "$src has changes"; exit 1; }
meta() { printf '%s\n' \
  "org.opencontainers.image.title=KryptCode" \
  "org.opencontainers.image.description=The secrets and permissions gateway for AI coding agents" \
  "org.opencontainers.image.url=https://kryptcode.com" \
  "org.opencontainers.image.documentation=https://kryptcode.com/docs/hardening" \
  "org.opencontainers.image.source=https://github.com/Saivineeth147/kryptcode" \
  "org.opencontainers.image.version=$version" \
  "org.opencontainers.image.revision=$rev" \
  "org.opencontainers.image.licenses=Apache-2.0"; }
args=()
while IFS= read -r m; do args+=(--label "$m" --annotation "index:$m"); done < <(meta)
docker buildx build ${NETWORK:+--network "$NETWORK"} --platform linux/amd64,linux/arm64 --build-arg "VERSION=$version" \
  --provenance=false --sbom=false "${args[@]}" -t "$image:$version" -t "$image:latest" \
  --metadata-file /tmp/meta.json --push "$src"
digest=$(jq -r '."containerimage.digest"' /tmp/meta.json)
for t in "$version" latest; do
  got=$(docker buildx imagetools inspect "$image:$t" --format '{{.Manifest.Digest}}')
  echo "$image:$t $got"; [ "$got" = "$digest" ] || { echo "not the digest just built: $digest"; exit 1; }
done
docker buildx imagetools inspect --raw "$image@$digest"
echo "digest=$digest" >> "${GITHUB_OUTPUT:-/dev/stdout}"
