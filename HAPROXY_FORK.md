# Dokploy + HAProxy 3.5 Fork

This fork replaces Traefik with **HAProxy 3.5.1** (`epoll` + `splice` + `PCRE2-JIT` + `libslz` + `OpenSSL 3.5.10 QUIC/HTTP3`) paired with an ultra-lightweight statically compiled **Go 1.27.5** control-plane daemon (`apps/haproxy`), while keeping **100% compatibility** with Dokploy's exact UI, routing, TLS/ACME, Docker/Swarm discovery, middlewares, access logs, and multi-server management.

## Architecture & Best Practices

- **Data plane (100% pure C HAProxy 3.5.1):**
  - Handles all HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebSockets, SSE, gRPC (`h2c`), and L4 TCP/SNI passthrough traffic natively.
  - **Enabled by default for maximum raw HAProxy speed:** **O(1) hash-map routing (`map_str`)** for all pure `Host()` / `Host() && PathPrefix('/')` routes (constant ~10ns lookup whether hosting 1 or 1,000+ projects), zero per-request `set-var` or Lua overhead on normal traffic, TCP Fast Open (`tfo`), stateless `libslz` Gzip compression with `maxcompcpuusage 85` CPU protection (zero per-connection RAM; preserves pre-compressed Brotli `.br` from Next.js/Nginx), `http-reuse safe` backend keep-alive connection pooling, `option splice-auto` zero-copy kernel splicing, `option tcp-smart-accept` / `option tcp-smart-connect` / `option tcpka`, 100k TLS session resumption cache, `maxconn 20000`, and `hard-stop-after 30s` (prevents worker memory drift across rapid multi-project deployments).
  - **Hardened by default for security:** worker privilege drop (`user haproxy` / `group haproxy` + `chroot auto`), TLS 1.2/1.3 AEAD-only ciphers (`no-tls-tickets`), default security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`), `Proxy` header stripping (HTTPoxy protection), Slowloris/FIN timeouts, and verified backend TLS when `serversTransport.insecureSkipVerify` is false.
- **Control plane (`dokploy-haproxy-ctrl`, statically compiled Go binary):**
  - Watches `/etc/traefik/traefik.yml`, `/etc/dokploy/traefik/dynamic/*.yml` (recursively with per-file fault isolation), and `/var/run/docker.sock` (Docker Compose containers, scaled multi-replica services, unhealthy container filtering, and Swarm services; supports `traefik.*` and native `haproxy.*` labels).
  - Compiles rules (full recursive-descent AST -> DNF -> HAProxy ACLs) and middlewares (`redirectScheme`, `redirectRegex`, `stripPrefix`, `stripPrefixRegex`, `addPrefix`, `replacePath`, `replacePathRegex`, `basicAuth` with bcrypt/APR1-MD5/SHA1, `forwardAuth` + `errors` with spoofed-header stripping & per-boot internal auth token, `headers`/CORS/HSTS, `ipAllowList`, `rateLimit` via native stick-tables, `inFlightReq`, `compress`, `buffering` with Content-Length + chunked enforcement, `retry`, `chain`).
  - Validates every candidate configuration with `haproxy -c -f` before swapping atomically and issuing a **hitless Master-Worker reload (`SIGUSR2` + `expose-fd listeners`)**. An invalid file never disrupts active projects.
  - **Embedded ACME (`lego`):** Stores certs in Dokploy's exact `acme.json` format (HTTP-01 always exempted from HTTP->HTTPS redirects + DNS-01 wildcards for 13 lightweight providers + `exec`/`httpreq`) and hot-pushes new/renewed certs directly into HAProxy memory via the Runtime API socket with **zero reloads**.
  - **Access Logs:** Receives non-blocking local UDP syslog datagrams (`json(utf8s)`-escaped against header tab/newline injection) and writes Dokploy's exact JSON `LogEntry` schema to `/etc/dokploy/traefik/dynamic/access.log` (with `SIGUSR1` log reopen support).
  - **Observability (`:8080` only when Dashboard is enabled):** Native HAProxy Stats UI (`/stats`), native C Prometheus exporter (`/metrics`), Traefik-compatible JSON API (`/api/overview`, `/api/rawdata`, `/api/http/*` with BasicAuth password hashes redacted), and HAProxy live status (`/api/haproxy/status`, `/api/haproxy/config`).

## Quick Build & Multi-Server Setup

```bash
# 1. Build the lightweight dokploy-haproxy image (~82.6 MB)
bash scripts/build-haproxy.sh

# 2. For multi-server (remote VPS) deployments, push to your registry and set on Dokploy:
# HAPROXY_IMAGE=ghcr.io/your-org/dokploy-haproxy
# HAPROXY_VERSION=3.5.1
# DOKPLOY_PROXY_ENGINE=haproxy   # (default; set to "traefik" to fall back)
```

## Native `haproxy.*` Container Labels

In addition to all `traefik.*` labels, containers and Compose services can tune HAProxy natively:

- `haproxy.enable=true`
- `haproxy.balance=leastconn|roundrobin|source|uri|random`
- `haproxy.maxconn=5000`
- `haproxy.backend.proto=h2` (gRPC / HTTP/2 backend)
- `haproxy.timeout.server=120s`
- `haproxy.timeout.tunnel=2h`
- `haproxy.ratelimit.rate=100`
- `haproxy.ratelimit.period=10s`

## Global Tuning (`haproxy-tuning.yml` or Dokploy UI)

Open **Settings -> Web Server -> HAProxy -> Status, Tuning & Config** (or the **HAProxy** dropdown on any remote server) in the Dokploy dashboard to inspect live HAProxy Runtime API metrics, tune global `maxconn`, worker threads, HTTP/3 (QUIC), TLS 1.2/1.3 minimum, timeouts, stateless Gzip compression, and security headers, or view the live compiled `haproxy.cfg`.
