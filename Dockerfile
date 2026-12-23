# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# KryptCode in a container: a static binary on a distroless base, running as
# a non-root user. See docs/HARDENING.md for running an agent next to it with
# no other way out.

# Base images are pinned by digest; bump both together (Go 1.27.5 and
# distroless static-debian12 nonroot as of Dec 2026).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kryptcode ./cmd/kryptcode \
 && mkdir -p /out/home/.kryptcode

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/kryptcode /usr/local/bin/kryptcode
# Owned by the runtime user, so a volume mounted here starts out writable.
COPY --from=build --chown=65532:65532 --chmod=700 /out/home/.kryptcode /home/nonroot/.kryptcode
USER nonroot:nonroot
ENV HOME=/home/nonroot
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/kryptcode"]
CMD ["run"]
