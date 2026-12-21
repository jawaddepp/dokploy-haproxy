# Dokploy + HAProxy 3.5 + Bun 1.5 Native Runtime (Hardened High-Performance Fork)

High-speed, security-hardened fork of **Dokploy** replacing Traefik with **HAProxy 3.5.1** (`ghcr.io/jawaddepp/dokploy-haproxy/proxy:3.5.1`) + a statically compiled **Go 1.27.5** control plane, and running the control panel natively on **Bun 1.5.0** (`ghcr.io/jawaddepp/dokploy-haproxy/panel:latest`, **zero Node.js / zero C++ addons** — native `Bun.password`, `Bun.spawn` PTY, `Bun.file`, `Bun.CryptoHasher`), with **100% Dokploy UI, YAML, Docker/Swarm label, ACME, and multi-server compatibility**, **Linux TCP BBR**, and **Edge Ghost Mode**.

### ⚡ One-Command Installation (Linux VPS — AMD64 & ARM64)

```bash
curl -sSL https://raw.githubusercontent.com/jawaddepp/dokploy-haproxy/main/install.sh | sudo sh
```

With your own fixed custom magic entry string:

```bash
curl -sSL https://raw.githubusercontent.com/jawaddepp/dokploy-haproxy/main/install.sh | sudo DOKPLOY_ENTRY_PATH=hereisamagicstring sh
```

### 🔒 Edge Ghost Mode & Stealth Entry Path Gate

- Port `3000` is **never published** to the internet (`dokploy` stays strictly internal on `dokploy-network`).
- **Zero-byte HAProxy `silent-drop`:** Any probe to `http://<SERVER_IP>/`, `/register`, `/dashboard`, `/api/*`, malformed HTTP/1.1 probes, forged cookies, or unknown hostnames is **dropped immediately inside HAProxy's C engine with 0 response bytes** — the Bun panel is never even woken up, making the server look completely offline to scanners.
- **Zero-cert TLS `strict-sni`:** Connecting to port `443` by IP or unknown SNI (including `localhost`) immediately aborts the TLS handshake without presenting any fallback certificate.
- Opening your fixed secret URL (`http://<SERVER_IP>/<MAGIC_STRING>`, persisted in `/etc/dokploy/entry-path` with `chmod 600` and mounted as a Docker Swarm secret) sets an HMAC-signed `HttpOnly; SameSite=Lax` (and `Secure` over HTTPS) session cookie verified in C by HAProxy and unlocks the login/register portal.
- Works identically even after assigning a custom HTTPS domain in Dokploy Settings (`https://panel.example.com/<MAGIC_STRING>`), with zero impact on co-hosted projects.
- See [HAPROXY_FORK.md](./HAPROXY_FORK.md) for full architecture, tuning, security hardening, and benchmark details.

---

<div align="center">
  <a href="https://dokploy.com">
    <img src=".github/sponsors/logo.png" alt="Dokploy - Open Source Alternative to Vercel, Heroku and Netlify." width="100%"  />
  </a>
  </br>
  </br>
  <p>Join us on Discord for help, feedback, and discussions!</p>
  <a href="https://discord.gg/2tBnJ3jDJc">
    <img src="https://discordapp.com/api/guilds/1234073262418563112/widget.png?style=banner2" alt="Discord Shield"/>
  </a>
</div>
<br />


Dokploy is a free, self-hostable Platform as a Service (PaaS) that simplifies the deployment and management of applications, databases, and servers, for your team and for your AI agents.

## ✨ Features

Dokploy includes multiple features to make your life easier.

- **Applications**: Deploy any type of application (Node.js, PHP, Python, Go, Ruby, etc.) using Nixpacks, Railpack, Heroku or Paketo Buildpacks, a Dockerfile, or as a static site.
- **Git & Image Sources**: Deploy from GitHub, GitLab, Bitbucket, Gitea, any Git repository, a Docker image, or a drag-and-drop upload, with automatic deploys on push.
- **Preview Deployments**: Get an isolated preview deployment for every GitHub pull request.
- **Rollbacks**: Roll back an application to a previous deployment in one click.
- **Databases**: Create and manage databases with support for PostgreSQL, MySQL, MariaDB, MongoDB, Redis, and libSQL.
- **Backups**: Schedule backups of databases, Docker volumes, and Dokploy itself to S3-compatible destinations, with optional encryption and restore.
- **Docker Compose**: Native support for Docker Compose and Docker Swarm stacks to manage complex applications.
- **Templates**: Deploy open-source templates (Plausible, Pocketbase, Calcom, etc.) with a single click +700 Templates.
- **AI Assistant**: Describe what you want to run and get a ready-to-deploy setup, or let AI analyze your logs, using your own AI provider.
- **Domains & HTTPS**: Route traffic with HAProxy 3.5 (100% Traefik YAML & label compatible), with automatic Let's Encrypt certificates, HTTP/2 & HTTP/3 QUIC, custom certificates, redirects, basic auth, and middlewares.
- **DNS Providers**: Manage DNS records in Cloudflare, Route 53, OVH, Porkbun, and Infomaniak from the dashboard.
- **Projects & Environments**: Organize services into projects with separate environments (production, staging, etc.), and duplicate, export, or import them.
- **Environment Variables & Secrets**: Shared project and environment variables encrypted at rest, with secrets pulled from HashiCorp Vault, Infisical, AWS Secrets Manager, AWS Parameter Store, Doppler, Azure Key Vault, Scaleway, or Phase.
- **Volumes, Ports & Networks**: Manage mounts, published ports, and custom Docker networks for every service.
- **Patches**: Modify files in your repository at build time without touching the source.
- **Schedules**: Run cron jobs inside your applications, compose services, or directly on your servers.
- **Real-time Monitoring**: Monitor CPU, memory, storage, and network usage for every resource, plus HAProxy request logs and native Prometheus metrics.
- **Logs & Metrics**: Ship container logs and host/container metrics to Grafana (Loki, Prometheus/Mimir), Datadog, New Relic, InfluxDB, VictoriaMetrics, Better Stack, Elasticsearch/OpenSearch, Splunk, or AWS CloudWatch, tagged by project/environment/application.
- **Docker Management**: Manage containers, images, and volumes, browse their files, and open a web terminal into any container.
- **Notifications**: Get notified about deployments, backups, and server events via Slack, Discord, Telegram, Email, Resend, Gotify, Ntfy, Pushover, Mattermost, Microsoft Teams, Lark, or a custom webhook.
- **Multi Server**: Deploy to remote servers, offload builds to dedicated build servers, move services between servers, and harden them with Fail2ban and SSH settings.
- **Multi Node & High Availability**: Scale applications across multiple nodes using Docker Swarm and run stateless apps with high availability.
- **Sandboxes**: Launch ephemeral, isolated containers on demand through the API.
- **Built for AI Agents**: Let agents like Claude, Cursor, or Codex deploy and operate your infrastructure through the official [MCP server](https://github.com/Dokploy/mcp), which exposes the Dokploy API as tools.
- **CLI/API/SDK**: Manage everything from the [CLI](https://github.com/Dokploy/cli), the REST API (with OpenAPI docs and API keys), or the [TypeScript SDK](https://github.com/Dokploy/sdk), or run Dokploy headless with `DOKPLOY_HEADLESS=true` to serve only the API.
- **Users & Permissions**: Invite your team to organizations with owner, admin, and member roles, plus custom roles (Enterprise).
- **Authentication**: Secure accounts with 2FA and passkeys, plus SSO (OIDC/SAML), SCIM provisioning, and SSO-protected services via forward auth (Enterprise).
- **Audit Logs & Whitelabeling**: Track every action in your organization and brand Dokploy as your own (Enterprise).
- **Self-Hosted**: Self-host Dokploy on your VPS.

## 🚀 Getting Started

To install **Dokploy + HAProxy 3.5** on a Linux VPS, run:

```bash
curl -sSL https://raw.githubusercontent.com/jawaddepp/dokploy-haproxy/main/install.sh | sudo sh
```

For full fork architecture, security hardening, and HAProxy tuning guides, see [HAPROXY_FORK.md](./HAPROXY_FORK.md) and upstream [docs.dokploy.com](https://docs.dokploy.com).


[Github Sponsors](https://github.com/sponsors/Siumauricio)

### Contributors 🤝

<a href="https://github.com/dokploy/dokploy/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=dokploy/dokploy" alt="Contributors" />
</a>

## 📺 Video Tutorial

<a href="https://youtu.be/mznYKPvhcfw">
  <img src="https://dokploy.com/banner.png" alt="Watch the video" width="400"/>
</a>

## 🤝 Contributing

Check out the [Contributing Guide](CONTRIBUTING.md) for more information.
