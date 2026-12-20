# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# KryptCode in a container: a static binary on a distroless base, running as
# a non-root user. See docs/HARDENING.md for running an agent next to it with
# no other way out.

FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kryptcode ./cmd/kryptcode \
 && mkdir -p /out/home/.kryptcode

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/kryptcode /usr/local/bin/kryptcode
# Owned by the runtime user, so a volume mounted here starts out writable.
COPY --from=build --chown=65532:65532 --chmod=700 /out/home/.kryptcode /home/nonroot/.kryptcode
USER nonroot:nonroot
ENV HOME=/home/nonroot
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/kryptcode"]
CMD ["run"]
