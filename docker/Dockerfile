# Development toolchain: everything Go-related lives here, not on the host.
FROM golang:1.26-alpine AS dev
RUN apk add --no-cache git make bash shellcheck && \
    mkdir -p /cache && chmod 1777 /cache
# Linters (make lint). Built here so they understand this Go version.
ARG GOLANGCI_LINT=v2.16.0
RUN GOBIN=/usr/local/bin GOMODCACHE=/tmp/mod GOCACHE=/tmp/build \
      go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$GOLANGCI_LINT && \
    rm -rf /tmp/mod /tmp/build
ENV GOMODCACHE=/cache/mod GOCACHE=/cache/build GOPATH=/cache/gopath \
    CGO_ENABLED=0 HOME=/tmp
WORKDIR /src

FROM dev AS build
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/cache go mod download
COPY . .
RUN --mount=type=cache,target=/cache \
    go build -trimpath -ldflags='-s -w' -o /out/portal . && \
    go build -trimpath -ldflags='-s -w' -o /out/portal-infra ./cmd/portal-infra && \
    go build -trimpath -ldflags='-s -w' -o /out/portal-stream ./cmd/portal-stream

# Image used by the e2e scenarios: peers, NAT routers and infra share it.
FROM alpine:3.22 AS e2e
RUN apk add --no-cache nftables iproute2 iproute2-tc netcat-openbsd coreutils bash \
      miniupnpd iptables iptables-legacy
COPY --from=build /out/ /usr/local/bin/
COPY --chmod=755 test/e2e/nat.sh /usr/local/bin/nat.sh

# Image for test/bench: the e2e image plus the tools portal is compared
# against (fetched by test/bench/tools.sh) and magic-wormhole's servers.
# openssh-client: tailcat cp runs scp.
FROM e2e AS bench
RUN apk add --no-cache python3 py3-pip socat openssh-client ethtool && \
    pip install --no-cache-dir --break-system-packages \
      magic-wormhole==0.19.2 magic-wormhole-mailbox-server==0.5.1 \
      magic-wormhole-transit-relay==0.4.0
COPY test/bench/bin/ /usr/local/bin/
