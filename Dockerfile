# syntax=docker/dockerfile:1
FROM node:26.15.1-bookworm-slim AS build-base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
RUN npm install -g pnpm@10.34.10

FROM build-base AS build
WORKDIR /usr/src/app
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ git pkg-config libsecret-1-dev && rm -rf /var/lib/apt/lists/*

COPY . .
RUN --mount=type=cache,id=pnpm,target=/pnpm/store pnpm install --frozen-lockfile

ENV NODE_ENV=production
RUN pnpm --filter=./apps/dokploy run build

# Only the API server's externals are runtime dependencies; the UI and the SSR bundle are self-contained.
RUN --mount=type=cache,id=pnpm,target=/pnpm/store \
    pnpm --filter=./apps/dokploy --prod deploy --legacy /prod/app

# Strip unused optional peers and legacy Node C++ native addons replaced by native Bun APIs (Bun.password, Bun.spawn PTY).
RUN cd /prod/app/node_modules/.pnpm && rm -rf \
    next@* @next+* prisma@* @prisma+* effect@* typescript@* @typescript+* \
    @electric-sql+pglite@* better-sqlite3@* sharp@* @img+* rolldown@* @rolldown+* drizzle-kit@* \
    bcrypt@* node-pty@* cpu-features@* nan@* \
    ssh2@*/node_modules/ssh2/lib/protocol/crypto/build \
    && rm -rf /prod/app/node_modules/bcrypt /prod/app/node_modules/node-pty /prod/app/node_modules/cpu-features /prod/app/node_modules/nan \
    && find /prod/app/node_modules -name '*.node' -delete

# Pure Bun production runtime — zero Node.js / V8 / pnpm / tsx / C++ addons.
FROM oven/bun:1.5.0-slim AS dokploy
WORKDIR /app
ENV NODE_ENV=production
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates tzdata tini procps curl unzip zip apache2-utils iproute2 rsync git git-lfs openssh-client \
    && git lfs install \
    && rm -rf /var/lib/apt/lists/*

# Dokploy drives the host's Docker through the mounted socket: the CLI and its plugins are enough, no engine.
ARG DOCKER_APT_GPG_SHA256=1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570
RUN install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && echo "${DOCKER_APT_GPG_SHA256}  /etc/apt/keyrings/docker.asc" | sha256sum -c - \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && . /etc/os-release \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends docker-ce-cli docker-buildx-plugin docker-compose-plugin \
    && rm -rf /var/lib/apt/lists/*

# Copy pinned static multi-arch rclone binary instead of running an unpinned curl|bash installer.
COPY --from=rclone/rclone:1.73.0 /usr/local/bin/rclone /usr/local/bin/rclone

ARG NIXPACKS_VERSION=1.41.0
ARG NIXPACKS_SHA256_AMD64=0f55de7874507b9cf7502113120bd96f2ab6979f78d10eaf2eb2ade9207b3af6
ARG NIXPACKS_SHA256_ARM64=912bd02dd2bb6f9c3a9ed965fe8a68b4aa318dc7a2546e2eca6f2806a894ba39
RUN set -eu; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
        amd64) target="x86_64-unknown-linux-musl"; sha="$NIXPACKS_SHA256_AMD64" ;; \
        arm64) target="aarch64-unknown-linux-musl"; sha="$NIXPACKS_SHA256_ARM64" ;; \
        *) echo "Unsupported architecture for nixpacks: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/railwayapp/nixpacks/releases/download/v${NIXPACKS_VERSION}/nixpacks-v${NIXPACKS_VERSION}-${target}.tar.gz" -o /tmp/nixpacks.tar.gz; \
    echo "${sha}  /tmp/nixpacks.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/nixpacks.tar.gz -C /usr/local/bin --no-same-owner nixpacks; \
    chmod 0755 /usr/local/bin/nixpacks; \
    rm -f /tmp/nixpacks.tar.gz

ARG RAILPACK_VERSION=0.46.1
ARG RAILPACK_SHA256_AMD64=3430e5a918f53b8a55aa3a9ee7f8265c1438947ecc587bc7491397cf1d372a60
ARG RAILPACK_SHA256_ARM64=caec7d54b001862d87df480fe6b1d27991bc91910c16dfbc4cb4e65179d355ba
RUN set -eu; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
        amd64) target="x86_64-unknown-linux-musl"; sha="$RAILPACK_SHA256_AMD64" ;; \
        arm64) target="arm64-unknown-linux-musl"; sha="$RAILPACK_SHA256_ARM64" ;; \
        *) echo "Unsupported architecture for railpack: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/railwayapp/railpack/releases/download/v${RAILPACK_VERSION}/railpack-v${RAILPACK_VERSION}-${target}.tar.gz" -o /tmp/railpack.tar.gz; \
    echo "${sha}  /tmp/railpack.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/railpack.tar.gz -C /usr/local/bin --no-same-owner railpack; \
    chmod 0755 /usr/local/bin/railpack; \
    rm -f /tmp/railpack.tar.gz

COPY --from=buildpacksio/pack:0.41.0 /usr/local/bin/pack /usr/local/bin/pack

COPY --from=build /prod/app/node_modules ./node_modules
COPY --from=build /prod/app/package.json ./package.json
COPY --from=build /usr/src/app/apps/dokploy/dist ./dist
COPY --from=build /usr/src/app/apps/dokploy/dist-server ./dist-server
COPY --from=build /usr/src/app/apps/dokploy/drizzle ./drizzle
COPY apps/dokploy/.env.production.example ./.env

LABEL org.opencontainers.image.title="dokploy-haproxy-panel" \
      org.opencontainers.image.description="Hardened Bun 1.5 Dokploy panel powered by HAProxy 3.5 with Ghost Mode" \
      org.opencontainers.image.source="https://github.com/jawaddepp/dokploy-haproxy" \
      org.opencontainers.image.licenses="Apache-2.0"

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=5 \
  CMD ["sh", "-c", "curl -fs --max-time 4 \"http://127.0.0.1:${PORT:-3000}/api/trpc/settings.health\" >/dev/null"]

# tini -g reaps child processes and forwards signals to the entire process group as PID 1.
ENTRYPOINT ["/usr/bin/tini", "-g", "--"]

CMD ["sh", "-c", "bun dist-server/wait-for-postgres.mjs && bun dist-server/migration.mjs && exec bun dist-server/server.mjs"]
