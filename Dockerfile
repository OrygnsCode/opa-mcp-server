# syntax=docker/dockerfile:1.7

# ----------------------------------------------------------------------
# Build stage: compile TypeScript to dist/
# ----------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:26-alpine AS build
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
COPY src ./src
RUN npm run build

# Trim to production-only deps for the runtime stage.
RUN npm prune --omit=dev

# ----------------------------------------------------------------------
# OPA, Regal and Conftest binary stage
# ----------------------------------------------------------------------
# Pinned versions. Bumped via Dependabot or manual PR.
FROM alpine:3.24 AS binaries

ARG OPA_VERSION=1.23.0
ARG REGAL_VERSION=0.43.0
ARG CONFTEST_VERSION=0.71.1
ARG TARGETARCH

RUN apk add --no-cache curl ca-certificates

# OPA binary, checked against the digest published beside the release. Bump
# the digests with the version. The plain linux builds are statically linked,
# so they run on this musl base; the `_static` copies OPA also publishes are
# the same build under a deprecated name.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) OPA_ASSET="opa_linux_amd64"; \
             OPA_SHA256="e017efe78c61f66c2a242b8493ddad9a94dd704d839cb806a857d7cdfed41ee5" ;; \
      arm64) OPA_ASSET="opa_linux_arm64"; \
             OPA_SHA256="ece9528770475698999b38b8372182e5d93e8d64b718a3e95afb87fc81ecd8a6" ;; \
      *) echo "Unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/opa \
      "https://openpolicyagent.org/downloads/v${OPA_VERSION}/${OPA_ASSET}"; \
    echo "${OPA_SHA256}  /usr/local/bin/opa" | sha256sum -c -; \
    chmod +x /usr/local/bin/opa; \
    /usr/local/bin/opa version

# Regal binary, checked against the release's checksums.txt.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) REGAL_ASSET="regal_Linux_x86_64"; \
             REGAL_SHA256="5e7d030064e307d54e6ffa3d85b8d9052d3d40b7afa10262c86c886f8a76559d" ;; \
      arm64) REGAL_ASSET="regal_Linux_arm64"; \
             REGAL_SHA256="d4fd44a191d5b12a5ab980f56d7eddfed0718129c43d1ede5e8dbc9d217fdcb8" ;; \
      *) echo "Unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/regal \
      "https://github.com/open-policy-agent/regal/releases/download/v${REGAL_VERSION}/${REGAL_ASSET}"; \
    echo "${REGAL_SHA256}  /usr/local/bin/regal" | sha256sum -c -; \
    chmod +x /usr/local/bin/regal; \
    /usr/local/bin/regal version

# Conftest, checked against the release's checksums.txt. The digest covers the
# archive, so it is checked before the binary is unpacked.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) CONFTEST_ASSET="conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz"; \
             CONFTEST_SHA256="c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985" ;; \
      arm64) CONFTEST_ASSET="conftest_${CONFTEST_VERSION}_Linux_arm64.tar.gz"; \
             CONFTEST_SHA256="218c682e110ae7e826dc14a746a6f9b43eb782643dbe730b771fd305634e3f47" ;; \
      *) echo "Unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/conftest.tar.gz \
      "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/${CONFTEST_ASSET}"; \
    echo "${CONFTEST_SHA256}  /tmp/conftest.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/conftest.tar.gz -C /usr/local/bin conftest; \
    rm /tmp/conftest.tar.gz; \
    chmod +x /usr/local/bin/conftest; \
    /usr/local/bin/conftest --version

# ----------------------------------------------------------------------
# Runtime stage: minimal Node + bundled binaries
# ----------------------------------------------------------------------
FROM node:26-alpine AS runtime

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

# conftest pull fetches Git URLs, github.com ones included, by running git.
RUN apk add --no-cache git

# Run as non-root.
RUN addgroup -g 1001 -S app && adduser -u 1001 -S app -G app

WORKDIR /app

COPY --from=build --chown=app:app /app/dist ./dist
COPY --from=build --chown=app:app /app/node_modules ./node_modules
COPY --from=build --chown=app:app /app/package.json ./
COPY --from=binaries /usr/local/bin/opa /usr/local/bin/opa
COPY --from=binaries /usr/local/bin/regal /usr/local/bin/regal
COPY --from=binaries /usr/local/bin/conftest /usr/local/bin/conftest

USER app

# Tells usage stats this copy is the Docker image (see docs/privacy.md).
ENV OPA_MCP_PACKAGING=docker

# stdio transport - no port to expose.
ENTRYPOINT ["node", "/app/dist/server.js"]
