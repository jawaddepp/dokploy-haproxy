# Dokploy + HAProxy 3.5 Fork

This fork replaces Traefik with **HAProxy 3.5.1** (`epoll` + `splice` + `PCRE2-JIT` + `libslz` + `OpenSSL 3.5 QUIC/HTTP3`) paired with an ultra-lightweight statically compiled **Go 1.27.5** control-plane daemon (`apps/haproxy`), while keeping **100% compatibility** with Dokploy's exact UI, routing, TLS/ACME, Docker/Swarm discovery, middlewares, access logs, and multi-server management.

## Architecture & Best Practices

- **Data plane (100% pure C HAProxy 3.5.1):**
  - Handles all HTTP/1.1, HTTP/2, HTTP/3 (QUIC), WebSockets, SSE, gRPC (`h2c`), and L4 TCP/SNI passthrough traffic natively.
  - A host-only frontend dispatches through one native `map_str` lookup, or one equality test for a single host. Literal host and path rules use an exact map and a longest-prefix map. The compiler drops shadowed entries and preserves rule priority across ACLs for headers, regexes, methods and other matchers. Only mixed frontends build a transaction key. Routing and edge limits require no Lua.
  - The protocol profile uses HTTP/2 windows of 256 KiB toward clients and 1 MiB toward backends, with 100 and 64 concurrent streams respectively. HTTP/3 uses QUIC BBR, pacing, UDP GSO, 100 concurrent streams, early `quic-initial` datagram filtering for flooded IPs, and a dynamic idle timeout matching `max(60s, timeoutClient, timeoutServer)` (capped at 300s, overridable via `customGlobal`). To disable UDP segmentation offload on an incompatible network, add `tune.quic.fe.tx.udp-gso off` to `customGlobal`.
  - HAProxy uses native zero-copy forwarding when supported by the protocol and filters. `http-reuse safe` pools up to 128 idle connections per server with a low watermark of 8 and a 10-second purge delay. The default header and HTTP keep-alive timeouts are 10 seconds each. Queued requests and half-closed sockets have 5 seconds. WebSocket tunnels, SSE and gRPC streams use the tunnel timeout (1 hour by default, including frontend client-stream timeout for `application/grpc`). An explicit service server timeout applies to gRPC unless the service sets a tunnel timeout too.
  - The HTTP hardening profile rejects ambiguous framing and duplicate Host headers. It preserves browser authentication headers, repeated Set-Cookie fields, upgrades, trailers and underscore metadata. Paths retain their original case, escapes, repeated slashes and dot segments so signed requests reach the application unchanged.
  - **Hardened by default for security:** worker privilege drop (`user haproxy` / `group haproxy` + `chroot auto`), TLS 1.2/1.3 AEAD-only ciphers (`no-tls-tickets`), default security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`), `Proxy` header stripping (HTTPoxy protection), Slowloris/FIN timeouts, and verified backend TLS when `serversTransport.insecureSkipVerify` is false.
- **Control plane (`dokploy-haproxy-ctrl`, statically compiled Go binary):**
  - Watches `/etc/traefik/traefik.yml`, `/etc/dokploy/traefik/dynamic/*.yml` (recursively with per-file fault isolation), and `/var/run/docker.sock` (Docker Compose containers, scaled multi-replica services, unhealthy container filtering, and Swarm services; supports `traefik.*` and native `haproxy.*` labels).
  - Compiles rules (recursive-descent AST to HAProxy maps and ordered ACLs) and middlewares (`redirectScheme`, `redirectRegex`, `stripPrefix`, `stripPrefixRegex`, `addPrefix`, `replacePath`, `replacePathRegex`, `basicAuth` with bcrypt/APR1-MD5/SHA1, `forwardAuth` + `errors` with spoofed-header stripping & per-boot internal auth token, `headers`/CORS/HSTS, `ipAllowList`, `rateLimit` via native stick-tables, `inFlightReq`, `compress`, `buffering` with Content-Length + chunked enforcement, `retry`, `chain`).
  - Validates every candidate configuration with `haproxy -c -f` (surfacing any `[WARNING]` lines in live status without freezing deployments; CI enforces strict `-dW` zero-warning validation) before swapping atomically and issuing a **hitless Master-Worker reload (`SIGUSR2` + `expose-fd listeners`)**. An invalid file never disrupts active projects.
  - **Embedded ACME (`lego`):** Stores certs in Dokploy's exact `acme.json` format (HTTP-01 always exempted from HTTP->HTTPS redirects + DNS-01 wildcards for 13 lightweight providers, including `exec` and `httpreq`) and hot-pushes new/renewed certs directly into HAProxy memory via the Runtime API socket with **zero reloads**.
  - **Access Logs:** Receives non-blocking local UDP syslog datagrams (`json(utf8s)`-escaped against header tab/newline injection) and writes Dokploy's exact JSON `LogEntry` schema to `/etc/dokploy/traefik/dynamic/access.log` (with `SIGUSR1` log reopen support).
  - **Observability (`:8080` only when Dashboard is enabled):** Native HAProxy Stats UI (`/stats`), native C Prometheus exporter (`/metrics`), Traefik-compatible JSON API (`/api/overview`, `/api/rawdata`, `/api/http/*` with BasicAuth password hashes redacted), and HAProxy live status (`/api/haproxy/status`, `/api/haproxy/config`).

## Quick Build & Multi-Server Setup

```bash
# 1. Build the lightweight dokploy-haproxy image (~89 MB)
bash scripts/build-haproxy.sh

# 2. For multi-server (remote VPS) deployments, push to your registry and set on Dokploy:
# HAPROXY_IMAGE_FULL=ghcr.io/your-org/dokploy-haproxy/proxy:3.5.1  # highest precedence (full repo:tag or digest)
# HAPROXY_IMAGE=ghcr.io/your-org/dokploy-haproxy/proxy             # used with HAPROXY_VERSION when HAPROXY_IMAGE_FULL is unset
# HAPROXY_VERSION=3.5.1
# DOKPLOY_PROXY_ENGINE=haproxy                                     # (default; set to "traefik" to fall back)
```

## Native `haproxy.*` Container Labels

In addition to all `traefik.*` labels, containers and Compose services can tune HAProxy natively:

- `haproxy.enable=true`
- `haproxy.balance=leastconn|roundrobin|source|uri|random|first|static-rr`
- `haproxy.maxconn=5000`
- `haproxy.backend.proto=h2` (gRPC / HTTP/2 backend)
- `haproxy.timeout.server=120s`
- `haproxy.timeout.tunnel=2h`
- `haproxy.ratelimit.rate=100`
- `haproxy.ratelimit.period=10s`

## Global Tuning (`haproxy-tuning.yml` or Dokploy UI)

Open **Settings -> Web Server -> HAProxy -> Status, Tuning & Config** (or the **HAProxy** dropdown on any remote server) in the Dokploy dashboard to inspect live HAProxy Runtime API metrics, tune global `maxconn`, worker threads, HTTP/3 (QUIC), TLS 1.2/1.3 minimum, timeouts, stateless Gzip compression, and security headers, or view the live compiled `haproxy.cfg`.

### Traffic limits

The controller merges built-in defaults, the `haproxy` block in `traefik.yml`, then `/etc/dokploy/traefik/dynamic/haproxy-tuning.yml`. The following example shows the defaults for connection and traffic limits.

```yaml
maxconn: 20000
maxServerConn: 8192
enableFloodProtection: true
floodTableSize: 100000
maxConnPerIP: 1024
connRatePerIP: 3000
httpReqRatePerIP: 20000
httpErrRatePerIP: 2000
trustedProxies: []
cloudflareMode: false
cloudflareOriginLock: false
```

### Cloudflare Compatibility & Origin Lock

Enable **Cloudflare Proxy Mode** (`cloudflareMode: true`) from **Settings -> Web Server -> HAProxy -> Performance & TLS** (or via `DOKPLOY_CLOUDFLARE_MODE=1` on install) when proxying domains behind Cloudflare (Orange Cloud):

- **Official CIDR Auto-Sync:** Bundles Cloudflare's verified IPv4 (15) and IPv6 (7) ranges and refreshes them automatically over HTTPS every 24 hours with strict CIDR validation and atomic disk caching (`/var/lib/dokploy-haproxy/cloudflare-ips.json`).
- **Anti-Spoofing Real Client IP Restoration:** Evaluates Cloudflare peer membership once per TCP/QUIC session (`sess.orig_src`), authoritatively restores the real visitor IP from `CF-Connecting-IP` into HAProxy's `src`, `X-Real-IP`, and `X-Forwarded-For` (preventing attacker-injected `X-Forwarded-For` spoofing through Cloudflare), and strips spoofed `CF-Connecting-IP`, `True-Client-IP`, `CF-Visitor`, `CF-IPCountry`, and `CF-RAY` headers on all non-Cloudflare requests.
- **L4 PoP Exemption + L7 Per-Visitor Flood Protection:** Cloudflare PoP IPs are exempted from L4 connection limits so multiplexed HTTP/2 keep-alive pools never drop, while L7 `httpReqRatePerIP`, `httpErrRatePerIP`, per-route `rateLimit`, `inFlightReq`, `ipAllowList`, and access logs operate on each real visitor's restored IP.
- **Zero-Loop SSL & Always Use HTTPS ACME:** Supports Cloudflare **Full (Strict)** (recommended), **Full**, and **Flexible** SSL without redirect loops, routes ACME HTTP-01 challenges on both `:80` and `:443` (for renewals behind "Always Use HTTPS"), and supports Cloudflare DNS-01 wildcards (`CF_DNS_API_TOKEN`) and Cloudflare Origin Certificates out of the box.
- **Strict Origin Lock (`cloudflareOriginLock: true`):** Optionally drops all non-Cloudflare direct-to-IP domain traffic silently at TCP L4 (`:443`) and HTTP (`:80`) to block Cloudflare WAF bypass while keeping the secret IP break-glass panel entry URL reachable.

- Each peer shares its HTTP and HTTPS counters across sites. HAProxy tracks IPv4 per `/32` and IPv6 per `/64` (`src,ipmask(32,64)`) in a bounded table with 30-second expiry so IPv6 suffix rotation cannot bypass ceilings or churn the table. Rates use rolling 10-second windows. A multiplexed TLS passthrough listener has a separate connection table so internal forwarding does not charge the client twice.
- Excess connections are silently dropped (including pre-handshake `quic-initial dgram-drop` for HTTP/3). Excess requests and error floods receive HTTP 429 (`http-request return`, which does not feed back into `http_err_rate`), or a silent drop in Ghost Mode. The error limit applies to the request following the ceiling. Route-specific `rateLimit` and `inFlightReq` policies keep their own counters (`inFlightReq` tracks concurrent active requests per source IP, including multiplexed HTTP/2 and HTTP/3 streams).
- Loopback, `trustedProxies`, and the entry point's `forwardedHeaders.trustedIPs` bypass edge limits. Entry points using `proxyProtocol` track decoded end-user IPs at `tcp-request session` (never auto-exempting `proxyProtocol.trustedIPs`, since `src` is already the real client). Only add addresses you operate to `trustedProxies`. This list does not grant permission to supply forwarded headers. Clients behind NAT or a shared IPv6 `/64` share the same limits.
- Set a ceiling to `0` to disable that check. `enableFloodProtection: false` removes the edge table and its tracking rules. The independent `maxServerConn` cap still applies and an explicit positive `haproxy.maxconn` service label takes precedence.
- Table capacity accepts 1,024 to 1,000,000 entries. Connection ceilings accept up to 1,000,000 and rate ceilings up to 10,000,000. The proxy list accepts up to 256 IPs or CIDRs. Invalid tuning edits retain the last applied file-level override layer while fresh `traefik.yml` changes still apply.

### Linux and container sizing

The installer sets supported kernel queue limits and raises the UDP socket buffer ceilings to at least 16 MiB. It selects BBR with fq when BBR is available, enables SYN cookies and TCP Fast Open, and expands the standard ephemeral port range to 16384–65535 (preserving wider operator ranges). TCP TIME_WAIT reuse is enabled only with TCP timestamps. Namespaced TCP sysctls (`somaxconn`, `tcp_syncookies`, `tcp_max_syn_backlog`, `tcp_fastopen`, `tcp_slow_start_after_idle`, `tcp_tw_reuse`, `ip_local_port_range`) are also propagated directly into the `dokploy-haproxy` container network namespace (`install.sh` and remote server provisioning in `server-setup.ts` apply the same host TCP/QUIC sysctls, clamp `nofile` against `/proc/sys/fs/nr_open`, and probe each container sysctl dynamically against the host kernel, while panel-managed recreates via `proxy-config.ts` apply the container defaults and fall back automatically on restricted hosts). Set `DOKPLOY_SKIP_SYSCTL=1` to manage them yourself. An unchanged host profile skips `sysctl --system` unless `DOKPLOY_FORCE_SYSCTL=1` is set.

The runtime image uses the HAProxy base image’s CA trust store and the Go builder’s IANA timezone files. With both base images and Go modules cached, the build can run offline (requires Docker 23+ / BuildKit).

Standalone and Swarm launches target soft and hard `nofile` limits of 1,048,576 (overridable via `HAPROXY_NOFILE`; `0` inherits the daemon default). The installer preflights both `nofile` and container sysctls with a disposable check before touching any running proxy and falls back cleanly on restricted hosts. When the requested connection count approaches the inherited descriptor limit, the controller sets `fd-hard-limit` to the full available descriptor budget so HAProxy sizes `global.maxconn` without starving listeners. Check `haproxy.info.Maxconn` in the runtime status for the effective ceiling.

### Offline verification

Run `sh apps/haproxy/scripts/network_test.sh` to check installer behavior with simulated kernel settings. From `apps/haproxy`, run `go vet ./...` and `go test -count=1 ./...`. The controller test `TestHAProxy351` exercises the real parser when HAProxy 3.5.1 is present. You can also compile it with `CGO_ENABLED=0 go test -c ./cmd/dokploy-haproxy-ctrl` for the target Linux architecture and run the test binary inside the HAProxy image. The compiler benchmark is available via `go test -run '^$' -bench BenchmarkCompileIndexedRoutes -benchmem ./internal/compiler`.
