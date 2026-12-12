# Development toolchain: everything Go-related lives here, not on the host.
FROM golang:1.26-alpine AS dev
RUN apk add --no-cache git make bash && \
    mkdir -p /cache && chmod 1777 /cache
ENV GOMODCACHE=/cache/mod GOCACHE=/cache/build GOPATH=/cache/gopath \
    CGO_ENABLED=0 HOME=/tmp
WORKDIR /src

FROM dev AS build
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/cache go mod download
COPY . .
RUN --mount=type=cache,target=/cache \
    go build -trimpath -ldflags='-s -w' -o /out/portal . && \
    go build -trimpath -ldflags='-s -w' -o /out/portal-infra ./cmd/portal-infra

# Image used by the e2e scenarios: peers, NAT routers and infra share it.
FROM alpine:3.22 AS e2e
RUN apk add --no-cache nftables iproute2 iproute2-tc netcat-openbsd coreutils bash
COPY --from=build /out/ /usr/local/bin/
COPY --chmod=755 test/e2e/nat.sh /usr/local/bin/nat.sh
