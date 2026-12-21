# syntax=docker/dockerfile:1
FROM node:26.15.1-bookworm-slim AS build-base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
RUN npm install -g pnpm@10.34.10

FROM build-base AS build
WORKDIR /usr/src/app
RUN apt-get update && apt-get install -y python3 make g++ git pkg-config libsecret-1-dev && rm -rf /var/lib/apt/lists/*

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
    bcrypt@* node-pty@* \
    && rm -rf /prod/app/node_modules/bcrypt /prod/app/node_modules/node-pty

# Pure Bun production runtime — zero Node.js / V8 / pnpm / tsx / C++ addons.
FROM oven/bun:1.5.0-slim AS dokploy
WORKDIR /app
ENV NODE_ENV=production
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates tini procps curl unzip zip apache2-utils iproute2 rsync git git-lfs openssh-client \
    && git lfs install \
    && rm -rf /var/lib/apt/lists/*

# Dokploy drives the host's Docker through the mounted socket: the CLI and its plugins are enough, no engine.
RUN install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && . /etc/os-release \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends docker-ce-cli docker-buildx-plugin docker-compose-plugin \
    && rm -rf /var/lib/apt/lists/*

# Copy pinned static multi-arch rclone binary instead of running an unpinned curl|bash installer.
COPY --from=rclone/rclone:1.73.0 /usr/local/bin/rclone /usr/local/bin/rclone

ARG NIXPACKS_VERSION=1.41.0
RUN curl -fsSL https://nixpacks.com/install.sh -o /tmp/nixpacks-install.sh \
    && chmod +x /tmp/nixpacks-install.sh \
    && /tmp/nixpacks-install.sh \
    && rm -f /tmp/nixpacks-install.sh

ARG RAILPACK_VERSION=0.46.1
RUN curl -fsSL https://railpack.com/install.sh -o /tmp/railpack-install.sh \
    && bash /tmp/railpack-install.sh \
    && rm -f /tmp/railpack-install.sh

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
  CMD curl -fs http://localhost:3000/api/trpc/settings.health || exit 1

# tini reaps HEALTHCHECK child processes cleanly as PID 1.
ENTRYPOINT ["/usr/bin/tini", "--"]

CMD ["sh", "-c", "bun dist-server/wait-for-postgres.mjs && bun dist-server/migration.mjs && exec bun dist-server/server.mjs"]
