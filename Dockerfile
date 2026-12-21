# syntax=docker/dockerfile:1.7

# Pinned tool versions, shared by the stages below and read by
# scripts/test-docker.mjs.
ARG OPA_VERSION=1.23.3
ARG REGAL_VERSION=0.45.0
ARG CONFTEST_VERSION=0.71.1

# ----------------------------------------------------------------------
# Build stage: compile TypeScript to dist/
# ----------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build
WORKDIR /app

COPY package.json package-lock.json* ./
# `npm install` rather than `npm ci` so the build is robust to
# cross-platform lockfile drift - npm's platform-specific optional
# dependencies (e.g. @emnapi on Linux) are written into the lockfile
# only on the platform where `npm install` was last run, which makes
# `npm ci` brittle when the Dockerfile is built locally on Windows /
# macOS. CI installs the same way. This install is for the build stage
# only, and `npm prune --omit=dev`
# below trims it back to the production tree before the runtime
# stage copies node_modules in.
RUN npm install --no-audit --no-fund --loglevel=error

COPY tsconfig.json tsconfig.build.json ./
COPY scripts/prune-dist.mjs ./scripts/
COPY src ./src
RUN npm run build

# Trim to production-only deps for the runtime stage. The OPA the npm
# package brings (@orygn/opa-mcp-<platform>) is dropped too: the image has
# its own pinned OPA on PATH, which the server uses first, so that copy was
# never run and only doubled the OPA in the image.
RUN npm prune --omit=dev && rm -rf node_modules/@orygn

# ----------------------------------------------------------------------
# OPA: the released binary, built with go1.27.5.
# ----------------------------------------------------------------------
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS binaries

ARG OPA_VERSION
ARG TARGETARCH

RUN apk add --no-cache curl ca-certificates

# OPA binary, checked against the digest published beside the release. Bump
# the digests with the version. The plain linux builds are statically linked,
# so they run on this musl base; the `_static` copies OPA also publishes are
# the same build under a deprecated name.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) OPA_ASSET="opa_linux_amd64"; \
             OPA_SHA256="c6baaefd4d426a92ec01dad00aa0602c5c7feada316d6d0939b1222adfeda022" ;; \
      arm64) OPA_ASSET="opa_linux_arm64"; \
             OPA_SHA256="8b9501c680ffe9dc083fc396a530ae7e6992e57c99b09ef50b52a14ce95dffec" ;; \
      *) echo "Unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/opa \
      "https://openpolicyagent.org/downloads/v${OPA_VERSION}/${OPA_ASSET}"; \
    echo "${OPA_SHA256}  /usr/local/bin/opa" | sha256sum -c -; \
    chmod +x /usr/local/bin/opa; \
    /usr/local/bin/opa version

# ----------------------------------------------------------------------
# Regal and Conftest, built from their release tags with a current Go.
#
# Their released binaries were built with older Go releases (Regal 0.45.0
# with go1.27.0, Conftest 0.71.1 with go1.27.1), and Conftest 0.71.1 embeds
# OPA 1.21.1; both have published security fixes since. Each is built with
# the build tags and version flags of its .goreleaser config, so `regal
# version` and `conftest --version` report the release, and without
# -trimpath, which would drop the version flags from the build information
# image scanners read. Every module is checked against the Go checksum
# database.
# ----------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS gotools

ARG OPA_VERSION
ARG REGAL_VERSION
ARG CONFTEST_VERSION
ARG TARGETARCH
# Current releases of Go libraries that scanners flag in Conftest 0.71.1.
# `go get` raises these, OPA, and what OPA in turn requires, much as
# Conftest's own main branch has.
ARG CONFTEST_GO_UPDATES="golang.org/x/net@v0.65.0 golang.org/x/crypto@v0.62.0 github.com/go-jose/go-jose/v4@v4.1.9 github.com/klauspost/compress@v1.21.0"

ENV CGO_ENABLED=0 GOTOOLCHAIN=local

# Regal as tagged. `go install` of the module records its version in the
# binary; the commit and time of the tag come from the module proxy.
RUN set -eux; \
    info="$(go mod download -json "github.com/open-policy-agent/regal@v${REGAL_VERSION}")"; \
    commit="$(printf '%s' "$info" | sed -n 's/^[[:space:]]*"Hash": "\([0-9a-f]\{40\}\)".*/\1/p')"; \
    infofile="$(printf '%s' "$info" | sed -n 's/^[[:space:]]*"Info": "\([^"]*\)".*/\1/p')"; \
    time="$(sed -n 's/.*"Time":"\([^"]*\)".*/\1/p' "$infofile")"; \
    test -n "$time"; \
    printf '%s' "$info" | grep -q "\"Ref\": \"refs/tags/v${REGAL_VERSION}\""; \
    test -n "$commit"; \
    GOOS=linux GOARCH="${TARGETARCH}" go install \
      -tags regal_standalone,regal_enable_novelty \
      -ldflags "-s -w -X github.com/open-policy-agent/regal/pkg/version.Version=${REGAL_VERSION} -X github.com/open-policy-agent/regal/pkg/version.Commit=${commit} -X github.com/open-policy-agent/regal/pkg/version.Timestamp=${time}" \
      "github.com/open-policy-agent/regal@v${REGAL_VERSION}"; \
    mkdir -p /out; \
    cp "$(go env GOPATH)/bin/linux_${TARGETARCH}/regal" /out/regal 2>/dev/null || cp "$(go env GOPATH)/bin/regal" /out/regal

# Conftest from its tag's source, with OPA_VERSION and the libraries above.
RUN set -eux; \
    go mod download "github.com/open-policy-agent/conftest@v${CONFTEST_VERSION}"; \
    cp -R "$(go env GOMODCACHE)/github.com/open-policy-agent/conftest@v${CONFTEST_VERSION}" /src; \
    chmod -R u+w /src; \
    cd /src; \
    go get "github.com/open-policy-agent/opa@v${OPA_VERSION}" ${CONFTEST_GO_UPDATES}; \
    go mod tidy; \
    test "$(go list -m -f '{{.Version}}' github.com/open-policy-agent/opa)" = "v${OPA_VERSION}"; \
    GOOS=linux GOARCH="${TARGETARCH}" go build -mod=readonly \
      -ldflags "-s -w -X github.com/open-policy-agent/conftest/internal/version.Version=${CONFTEST_VERSION}" \
      -o /out/conftest .

# ----------------------------------------------------------------------
# Runtime stage: minimal Node + bundled binaries
# ----------------------------------------------------------------------
FROM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runtime

LABEL org.opencontainers.image.title="orygn-opa-mcp"
LABEL org.opencontainers.image.description="Model Context Protocol server for Open Policy Agent (OPA)"
LABEL org.opencontainers.image.source="https://github.com/OrygnsCode/opa-mcp-server"
LABEL org.opencontainers.image.url="https://github.com/OrygnsCode/opa-mcp-server"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.vendor="Orygn LLC"

# Ownership marker required by the official MCP Registry to validate
# OCI packages. Without this label, `mcp-publisher publish` rejects
# the OCI entry in server.json with HTTP 400.
LABEL io.modelcontextprotocol.server.name="io.github.OrygnsCode/opa-mcp"

# Alpine fixes published after the base image was built, and git, which
# conftest pull runs to fetch Git URLs, github.com ones included. npm and npx
# come with the base image; the server never runs them, and the packages they
# bundle carry known vulnerabilities of their own.
RUN apk upgrade --no-cache && apk add --no-cache git && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

# Run as non-root.
RUN addgroup -g 1001 -S app && adduser -u 1001 -S app -G app

WORKDIR /app

COPY --from=build --chown=app:app /app/dist ./dist
COPY --from=build --chown=app:app /app/node_modules ./node_modules
COPY --from=build --chown=app:app /app/package.json ./
COPY --from=binaries /usr/local/bin/opa /usr/local/bin/opa
COPY --from=gotools /out/regal /usr/local/bin/regal
COPY --from=gotools /out/conftest /usr/local/bin/conftest

USER app

# Tells usage stats this copy is the Docker image (see docs/privacy.md).
ENV OPA_MCP_PACKAGING=docker

# stdio transport - no port to expose.
ENTRYPOINT ["node", "/app/dist/server.js"]
