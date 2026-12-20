#!/usr/bin/env bash
set -euo pipefail

NET="dokploy-hp-e2e-net"
INT_NET="dokploy-hp-e2e-internal"
PROXY="dokploy-hp-e2e-proxy"
APP1="dokploy-hp-e2e-app1"
APP2="dokploy-hp-e2e-compose"
REP1="dokploy-hp-e2e-rep1"
REP2="dokploy-hp-e2e-rep2"
FWD="dokploy-hp-e2e-fwdauth"
INT_APP="dokploy-hp-e2e-internal-only"
MULTI_APP="dokploy-hp-e2e-multi-net"
TMPDIR="$(mktemp -d)"

cleanup() {
  docker rm -f "$PROXY" "$APP1" "$APP2" "$REP1" "$REP2" "$FWD" "$INT_APP" "$MULTI_APP" >/dev/null 2>&1 || true
  docker network rm "$NET" "$INT_NET" >/dev/null 2>&1 || true
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; echo "--- PROXY LOGS ---"; docker logs "$PROXY" 2>&1 | tail -n 50; exit 1; }

echo "=== 1. Setting up isolated Docker network & echo/WS/ForwardAuth backends ==="
docker network create --subnet=10.249.249.0/24 "$NET" >/dev/null
docker network create --internal --subnet=10.249.248.0/24 "$INT_NET" >/dev/null

# Node HTTP + WebSocket echo server returning JSON (includes large compressible padding when ?big=1 and 3 Set-Cookies when ?cookies=1)
ECHO_SCRIPT='
const http = require("http");
const crypto = require("crypto");
const port = Number(process.env.PORT || 3000);
const srv = http.createServer((req, res) => {
  let bodyLen = 0;
  req.on("data", c => bodyLen += c.length);
  req.on("end", () => {
    const payload = {
      app: process.env.APP_ID,
      method: req.method,
      url: req.url,
      host: req.headers.host,
      auth: req.headers.authorization || null,
      authUser: req.headers["x-auth-user"] || null,
      fwdEmail: req.headers["x-auth-request-email"] || null,
      fwdRole: req.headers["x-auth-request-role"] || null,
      xfProto: req.headers["x-forwarded-proto"] || null,
      xfFor: req.headers["x-forwarded-for"] || null,
      xRealIp: req.headers["x-real-ip"] || null,
      forwarded: req.headers["forwarded"] || null,
      origin: req.headers["origin"] || null,
      secFetchSite: req.headers["sec-fetch-site"] || null,
      cookie: req.headers["cookie"] || null,
      xfPrefix: req.headers["x-forwarded-prefix"] || null,
      customReq: req.headers["x-req-injected"] || null,
      bodyLen,
      pad: req.url.includes("big=1") ? "dokploy-haproxy-fast-compression-".repeat(200) : ""
    };
    const hdrs = {"content-type": "application/json", "x-powered-by": "secret"};
    if (req.url.includes("cookies=1")) {
      hdrs["set-cookie"] = [
        "xk_session=s1; HttpOnly; Secure; SameSite=Strict; Path=/",
        "xk_csrf=c2; SameSite=Lax; Path=/",
        "xk_refresh=r3; HttpOnly; Secure; SameSite=Strict; Path=/auth"
      ];
    }
    res.writeHead(200, hdrs);
    res.end(JSON.stringify(payload));
  });
});
srv.on("upgrade", (req, socket) => {
  const key = req.headers["sec-websocket-key"] || "";
  const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n");
  socket.on("data", chunk => {
    socket.write(chunk);
    socket.end();
  });
});
srv.listen(port);
'

# Node ForwardAuth server (accepts Cookie: session=ok, rejects otherwise with 401 + multiple Set-Cookie)
FWD_SCRIPT='
const http = require("http");
http.createServer((req, res) => {
  if ((req.headers.cookie || "").includes("session=ok")) {
    res.writeHead(200, {"X-Auth-Request-Email": "alice@corp.com"});
    res.end("ok");
  } else {
    res.writeHead(401, {"Content-Type": "text/plain", "Set-Cookie": ["c1=a; Path=/", "c2=b; Path=/"]});
    res.end("unauthorized");
  }
}).listen(4180);
'

docker run -d --name "$APP1" --network "$NET" -e APP_ID=file-app node:24-alpine node -e "$ECHO_SCRIPT" >/dev/null
docker run -d --name "$FWD"  --network "$NET" node:24-alpine node -e "$FWD_SCRIPT" >/dev/null

mkdir -p "$TMPDIR/dynamic"

cat > "$TMPDIR/traefik.yml" <<'EOF'
providers:
  docker:
    exposedByDefault: false
    watch: true
    network: dokploy-hp-e2e-net
  file:
    directory: /etc/dokploy/traefik/dynamic
    watch: true
entryPoints:
  web:
    address: ":80"
  websecure:
    address: ":443"
    http3:
      advertisedPort: 443
api:
  insecure: true
accessLog:
  filePath: /etc/dokploy/traefik/dynamic/access.log
  format: json
EOF

BCRYPT_HASH='$2a$04$RzaFcmOypEzPOh5SRFNrKOIY8dVRfVPmmoJJzoiHmeVrHWnCXpL7S'
APR1_HASH='$apr1$a1b2c3d4$DfGeyPqAAor.m67u34fB//'

cat > "$TMPDIR/dynamic/middlewares.yml" <<EOF
http:
  middlewares:
    redirect-to-https:
      redirectScheme:
        scheme: https
        permanent: true
    stripprefix-app-1:
      stripPrefix:
        prefixes:
          - /api
    addprefix-app-1:
      addPrefix:
        prefix: /internal
    auth-app:
      basicAuth:
        removeHeader: true
        realm: "DokploySecret"
        headerField: "X-Auth-User"
        users:
          - 'alice:${BCRYPT_HASH}'
          - 'bob:${APR1_HASH}'
    sso-auth:
      forwardAuth:
        address: "http://dokploy-hp-e2e-fwdauth:4180/oauth2/auth"
        trustForwardHeader: true
        authResponseHeaders:
          - "X-Auth-Request-Email"
          - "X-Auth-Request-Role"
    sso-auth-errors:
      errors:
        status:
          - "401"
        query: "/oauth2/sign_in?rd={url}"
        statusRewrites:
          "401": 302
    custom-hdrs:
      headers:
        customRequestHeaders:
          X-Req-Injected: "from-haproxy"
        customResponseHeaders:
          X-Powered-By: ""
          X-Edge-Proxy: "dokploy-haproxy"
        contentTypeNosniff: true
        frameDeny: true
        stsSeconds: 31536000
    redirect-www:
      redirectRegex:
        regex: "^http://www\\\\.demo\\\\.local(.*)"
        replacement: "https://demo.local\$1"
        permanent: true
    strict-rate:
      rateLimit:
        average: 3
        period: 10s
    body-cap:
      buffering:
        maxRequestBodyBytes: 64
    panel-vpn-deny:
      ipAllowList:
        sourceRange:
          - "203.0.113.1/32"
    panel-vpn-allow:
      ipAllowList:
        sourceRange:
          - "10.0.0.0/8"
          - "172.16.0.0/12"
          - "192.168.0.0/16"
          - "127.0.0.1/32"
    panel-vpn-empty:
      ipAllowList:
        sourceRange: []
    cors-app:
      headers:
        accessControlAllowOriginList:
          - "https://trusted.app"
        accessControlAllowMethods:
          - "GET"
          - "POST"
        accessControlAllowHeaders:
          - "Authorization"
          - "Content-Type"
        accessControlAllowCredentials: true
        addVaryHeader: true
    strip-ver-rx:
      stripPrefixRegex:
        regex:
          - "/v{ver:[0-9]+}"
    redir-idempotent:
      redirectRegex:
        regex: "^http://canon\\\\.local(.*)"
        replacement: "http://canon.local\$1"
        permanent: true
EOF

cat > "$TMPDIR/dynamic/file-app.yml" <<'EOF'
http:
  routers:
    app-http-redirect:
      rule: "Host(`secure.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["redirect-to-https"]
    app-https-strip-add:
      rule: "Host(`secure.local`) && PathPrefix(`/api`)"
      entryPoints: ["websecure"]
      service: app-svc
      middlewares: ["stripprefix-app-1", "addprefix-app-1", "custom-hdrs"]
      tls: {}
    app-https-root:
      rule: "Host(`secure.local`)"
      entryPoints: ["websecure"]
      service: app-svc
      middlewares: ["custom-hdrs"]
      tls: {}
    app-basic-auth:
      rule: "Host(`auth.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["auth-app"]
    app-forward-auth:
      rule: "Host(`sso.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["sso-auth", "sso-auth-errors"]
    app-regex-redir:
      rule: "Host(`www.demo.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["redirect-www"]
    app-ratelimit:
      rule: "Host(`limit.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["strict-rate"]
    app-body-cap:
      rule: "Host(`upload.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["body-cap"]
    app-ws:
      rule: "Host(`ws.local`)"
      entryPoints: ["web"]
      service: app-svc
    app-ip-deny:
      rule: "Host(`panel-deny.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["panel-vpn-deny"]
    app-ip-allow:
      rule: "Host(`panel-allow.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["panel-vpn-allow"]
    app-ip-empty:
      rule: "Host(`panel-empty.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["panel-vpn-empty"]
    app-cors:
      rule: "Host(`cors.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["cors-app"]
    app-striprx:
      rule: "Host(`striprx.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["strip-ver-rx"]
    app-canon-noloop:
      rule: "Host(`canon.local`)"
      entryPoints: ["web"]
      service: app-svc
      middlewares: ["redir-idempotent"]
    app-fallback-path:
      rule: "PathPrefix(`/fallback-health`)"
      priority: 1
      entryPoints: ["web"]
      service: app-svc
  services:
    app-svc:
      loadBalancer:
        servers:
          - url: "http://dokploy-hp-e2e-app1:3000"
        passHostHeader: true
EOF

echo "=== 2. Starting dokploy-haproxy:3.5.1 ==="
docker run -d --name "$PROXY" --network "$NET" \
  -v "$TMPDIR/traefik.yml:/etc/traefik/traefik.yml:ro" \
  -v "$TMPDIR/dynamic:/etc/dokploy/traefik/dynamic" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -p 28080:8080 -p 28081:80 -p 28443:443 \
  dokploy-haproxy:3.5.1 >/dev/null

sleep 2

echo "=== 3. Testing Core Routing, Compression, Security Headers, TLS & Redirects ==="

REDIR=$(curl -sS -o /dev/null -w "%{http_code}|%{redirect_url}" -H "Host: secure.local" http://127.0.0.1:28081/hello)
[[ "$REDIR" == "301|https://secure.local/hello" ]] && pass "HTTP->HTTPS 301 redirect ($REDIR)" || fail "HTTP->HTTPS redirect got $REDIR"

BODY=$(curl -skS --resolve secure.local:28443:127.0.0.1 -D "$TMPDIR/hdrs.txt" https://secure.local:28443/hello)
echo "$BODY" | grep -q '"app":"file-app"' && echo "$BODY" | grep -q '"url":"/hello"' && echo "$BODY" | grep -q '"customReq":"from-haproxy"' && echo "$BODY" | grep -q '"xfProto":"https"' \
  && pass "HTTPS routing + X-Forwarded-Proto + custom request header" || fail "HTTPS body mismatch: $BODY"
grep -iq "x-edge-proxy: dokploy-haproxy" "$TMPDIR/hdrs.txt" && ! grep -iq "x-powered-by:" "$TMPDIR/hdrs.txt" && grep -iq "strict-transport-security: max-age=31536000" "$TMPDIR/hdrs.txt" && grep -iq "alt-svc: h3=" "$TMPDIR/hdrs.txt" \
  && pass "Response headers (add/del/HSTS/alt-svc HTTP3)" || fail "Headers mismatch: $(cat "$TMPDIR/hdrs.txt")"

# Default stateless libslz gzip compression + default security headers
COMP_ENC=$(curl -skS --compressed --resolve secure.local:28443:127.0.0.1 -D "$TMPDIR/comp.txt" https://secure.local:28443/hello?big=1)
grep -iq "content-encoding: gzip" "$TMPDIR/comp.txt" && grep -iq "x-content-type-options: nosniff" "$TMPDIR/comp.txt" && grep -iq "referrer-policy: strict-origin-when-cross-origin" "$TMPDIR/comp.txt" && echo "$COMP_ENC" | grep -q "dokploy-haproxy-fast-compression" \
  && pass "Default stateless libslz Gzip compression + default security headers" || fail "Compression/security headers failed: $(cat "$TMPDIR/comp.txt")"

STRIP_BODY=$(curl -skS --resolve secure.local:28443:127.0.0.1 https://secure.local:28443/api/users/42?ok=1)
echo "$STRIP_BODY" | grep -q '"url":"/internal/users/42?ok=1"' && echo "$STRIP_BODY" | grep -q '"xfPrefix":"/api"' \
  && pass "stripPrefix + addPrefix + router priority + query preserved" || fail "strip+add mismatch: $STRIP_BODY"

RX_REDIR=$(curl -sS -o /dev/null -w "%{http_code}|%{redirect_url}" -H "Host: www.demo.local" http://127.0.0.1:28081/pricing?x=1)
[[ "$RX_REDIR" == "301|https://demo.local/pricing?x=1" ]] && pass "redirectRegex capture group ($RX_REDIR)" || fail "redirectRegex got $RX_REDIR"

# redirectRegex loop guard: identical replacement must pass through (200) instead of looping 301
CANON_CODE=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: canon.local" http://127.0.0.1:28081/ok)
[[ "$CANON_CODE" == "200" ]] && pass "redirectRegex self-redirect loop guard (HTTP 200, no infinite loop)" || fail "redirectRegex looped: $CANON_CODE"

# Guarded O(1) map_str fallthrough to lower-priority PathPrefix router
FALLBACK_BODY=$(curl -sS -H "Host: unknown-host.local" http://127.0.0.1:28081/fallback-health)
echo "$FALLBACK_BODY" | grep -q '"url":"/fallback-health"' && pass "O(1) map_str falls through cleanly to lower-priority PathPrefix router" || fail "map_str fallthrough failed: $FALLBACK_BODY"

# Non-capturing stripPrefixRegex preserves remainder capture group
STRIPRX_BODY=$(curl -sS -H "Host: striprx.local" http://127.0.0.1:28081/v42/orders)
echo "$STRIPRX_BODY" | grep -q '"url":"/orders"' && pass "stripPrefixRegex non-capturing {name:pat} placeholder (/v42/orders -> /orders)" || fail "stripPrefixRegex failed: $STRIPRX_BODY"

# CORS preflight OPTIONS short-circuit + origin guard
CORS_PRE=$(curl -sS -X OPTIONS -D "$TMPDIR/cors_ok.txt" -o /dev/null -w "%{http_code}" \
  -H "Host: cors.local" -H "Origin: https://trusted.app" -H "Access-Control-Request-Method: POST" \
  http://127.0.0.1:28081/api)
CORS_BAD=$(curl -sS -D "$TMPDIR/cors_bad.txt" -o /dev/null -w "%{http_code}" \
  -H "Host: cors.local" -H "Origin: https://evil.attacker" http://127.0.0.1:28081/api)
[[ "$CORS_PRE" == "200" && "$CORS_BAD" == "200" ]] \
  && grep -iq "access-control-allow-origin: https://trusted.app" "$TMPDIR/cors_ok.txt" \
  && grep -iq "access-control-allow-credentials: true" "$TMPDIR/cors_ok.txt" \
  && ! grep -iq "access-control-allow-credentials:" "$TMPDIR/cors_bad.txt" \
  && pass "CORS preflight OPTIONS 200 + strict Origin guard on credentials" || fail "CORS check failed: pre=$CORS_PRE ok=$(cat "$TMPDIR/cors_ok.txt") bad=$(cat "$TMPDIR/cors_bad.txt")"

echo "=== 4. Testing Auth Security (BasicAuth bcrypt+APR1, ForwardAuth anti-spoofing, Internal Token, API Redaction) ==="

CODE_NOAUTH=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: auth.local" http://127.0.0.1:28081/)
CODE_BAD=$(curl -sS -o /dev/null -w "%{http_code}" -u alice:wrong -H "Host: auth.local" http://127.0.0.1:28081/)
AUTH_BODY=$(curl -sS -w "\n%{http_code}" -u alice:secret -H "Host: auth.local" http://127.0.0.1:28081/secret-page)
AUTH_CODE=$(echo "$AUTH_BODY" | tail -n 1)
APR1_CODE=$(curl -sS -o /dev/null -w "%{http_code}" -u bob:mypassword -H "Host: auth.local" http://127.0.0.1:28081/apr1)
[[ "$CODE_NOAUTH" == "401" && "$CODE_BAD" == "401" && "$AUTH_CODE" == "200" && "$APR1_CODE" == "200" ]] \
  && echo "$AUTH_BODY" | grep -q '"auth":null' && echo "$AUTH_BODY" | grep -q '"authUser":"alice"' \
  && pass "BasicAuth bcrypt + APR1-MD5 (401/401/200/200 + removeHeader + X-Auth-User)" || fail "BasicAuth failed: noauth=$CODE_NOAUTH bad=$CODE_BAD ok=$AUTH_CODE apr1=$APR1_CODE"

# Internal auth endpoint MUST reject requests without internal boot token (403)
DIRECT_AUTH=$(docker exec "$PROXY" sh -c 'wget -S -O /dev/null "http://127.0.0.1:9401/internal/basic-auth?mw=auth-app@file" 2>&1 || true')
echo "$DIRECT_AUTH" | grep -q "403" && pass "Internal auth endpoint enforces per-boot secret token (403)" || fail "Internal auth endpoint did not return 403: $DIRECT_AUTH"

# Admin API MUST redact BasicAuth password hashes
RAWDATA=$(curl -fsS http://127.0.0.1:28080/api/rawdata)
MWDATA=$(curl -fsS http://127.0.0.1:28080/api/http/middlewares)
! echo "$RAWDATA$MWDATA" | grep -q "RzaFcmOypEzPOh5" && ! echo "$RAWDATA$MWDATA" | grep -q "DfGeyPqAAor" && echo "$RAWDATA" | grep -q 'alice:\[redacted\]' \
  && pass "Admin API redacts BasicAuth bcrypt & APR1 hashes (/api/rawdata & /api/http/middlewares)" || fail "Secret leak in API!"

# ForwardAuth unauthenticated -> paired errors middleware rewrites 401 -> 302 sign_in redirect
FWD_REDIR=$(curl -sS -o /dev/null -w "%{http_code}|%{redirect_url}" -H "Host: sso.local" http://127.0.0.1:28081/admin?p=1)
[[ "$FWD_REDIR" == 302\|*/oauth2/sign_in?rd=* ]] && pass "ForwardAuth + paired errors middleware 401->302 rewrite ($FWD_REDIR)" || fail "ForwardAuth redirect failed: $FWD_REDIR"

# ForwardAuth authenticated with SPOOFED client header -> verified header copied AND spoofed header STRIPPED!
FWD_OK=$(curl -sS -H "Host: sso.local" -H "Cookie: session=ok" -H "X-Auth-Request-Role: superadmin-spoof" http://127.0.0.1:28081/dashboard)
echo "$FWD_OK" | grep -q '"fwdEmail":"alice@corp.com"' && echo "$FWD_OK" | grep -q '"fwdRole":null' \
  && pass "ForwardAuth verified header injection + spoofed client header stripped ($FWD_OK)" || fail "ForwardAuth spoofing check failed: $FWD_OK"

echo "=== 5. Testing Rate Limiting, Body Size Buffering & WebSocket Upgrade ==="

RL_CODES=""
for i in 1 2 3 4 5; do
  RL_CODES+="$(curl -sS -o /dev/null -w "%{http_code}," -H "Host: limit.local" http://127.0.0.1:28081/)"
done
echo "$RL_CODES" | grep -q "200," && echo "$RL_CODES" | grep -q "429," \
  && pass "Native HAProxy stick-table rateLimit ($RL_CODES)" || fail "RateLimit did not trigger 429: $RL_CODES"

SMALL_POST=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: upload.local" -d "small-ok" http://127.0.0.1:28081/upload)
BIG_POST=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: upload.local" -d "$(printf 'A%.0s' {1..128})" http://127.0.0.1:28081/upload)
[[ "$SMALL_POST" == "200" && "$BIG_POST" == "413" ]] && pass "Buffering maxRequestBodyBytes (small=200, oversized=413)" || fail "Body cap failed: small=$SMALL_POST big=$BIG_POST"

WS_RESP=$(node -e '
const net = require("net");
const s = net.connect(28081, "127.0.0.1", () => {
  s.write("GET /ws HTTP/1.1\r\nHost: ws.local\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
});
let buf = "";
let upgraded = false;
s.on("data", d => {
  buf += d.toString();
  if (!upgraded && buf.includes("\r\n\r\n")) {
    upgraded = true;
    s.write("WS_PING_OK");
  }
  if (buf.includes("WS_PING_OK")) {
    console.log(buf.split("\r\n")[0] + " + tunnel_echo=OK");
    s.destroy();
    process.exit(0);
  }
});
setTimeout(() => { console.error("WS timeout:", buf); process.exit(1); }, 4000);
')
[[ "$WS_RESP" == *"101 Switching Protocols"* && "$WS_RESP" == *"tunnel_echo=OK"* ]] && pass "Live WebSocket upgrade + bidirectional tunnel ($WS_RESP)" || fail "WebSocket upgrade failed: $WS_RESP"

echo "=== 6. Testing Multi-Project Docker Discovery & Scaled Multi-Replica Load Balancing ==="

docker run -d --name "$APP2" --network "$NET" -e APP_ID=docker-compose-app \
  --label "traefik.enable=true" \
  --label "traefik.docker.network=$NET" \
  --label "traefik.http.routers.compose-web.rule=Host(\`compose.local\`)" \
  --label "traefik.http.routers.compose-web.entrypoints=web" \
  --label "traefik.http.services.compose-web.loadbalancer.server.port=3000" \
  --label "haproxy.balance=roundrobin" \
  node:24-alpine node -e "$ECHO_SCRIPT" >/dev/null

# Two scaled replicas sharing the same router & service name
for idx in 1 2; do
  cname="$REP1"
  [[ "$idx" == "2" ]] && cname="$REP2"
  docker run -d --name "$cname" --network "$NET" -e "APP_ID=replica-$idx" \
    --label "traefik.enable=true" \
    --label "traefik.docker.network=$NET" \
    --label "traefik.http.routers.scaled.rule=Host(\`scaled.local\`)" \
    --label "traefik.http.routers.scaled.entrypoints=web" \
    --label "traefik.http.services.scaled.loadbalancer.server.port=3000" \
    --label "haproxy.balance=roundrobin" \
    node:24-alpine node -e "$ECHO_SCRIPT" >/dev/null
done

# Isolated internal-only backend (simulating signer/postgres/rabbitmq/LedgerCore) on --internal network -> MUST NOT be routed even with traefik.enable=true!
docker run -d --name "$INT_APP" --network "$INT_NET" -e APP_ID=internal-signer \
  --label "traefik.enable=true" \
  --label "traefik.http.routers.signer.rule=Host(\`signer.local\`)" \
  --label "traefik.http.routers.signer.entrypoints=web" \
  --label "traefik.http.services.signer.loadbalancer.server.port=3000" \
  node:24-alpine node -e "$ECHO_SCRIPT" >/dev/null

# Multi-network edge API (simulating crypto-api:4210 on BOTH internal + proxy network) -> MUST route ONLY via $NET on port 4210!
docker run -d --name "$MULTI_APP" --network "$INT_NET" -e APP_ID=crypto-api -e PORT=4210 \
  --label "traefik.enable=true" \
  --label "traefik.docker.network=$NET" \
  --label "traefik.http.routers.cpp-api.rule=Host(\`pay-api.local\`)" \
  --label "traefik.http.routers.cpp-api.entrypoints=web" \
  --label "traefik.http.services.cpp-api.loadbalancer.server.port=4210" \
  node:24-alpine node -e "$ECHO_SCRIPT" >/dev/null
docker network connect "$NET" "$MULTI_APP"

sleep 2.8
DOCKER_BODY=$(curl -sS -H "Host: compose.local" http://127.0.0.1:28081/from-docker)
echo "$DOCKER_BODY" | grep -q '"app":"docker-compose-app"' && pass "Live Docker container label auto-discovery" || fail "Docker label routing failed: $DOCKER_BODY"

SIGNER_CODE=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: signer.local" http://127.0.0.1:28081/)
[[ "$SIGNER_CODE" == "404" ]] && pass "Docker internal:true isolation: internal-only container refused (HTTP 404)" || fail "Internal-only container was exposed ($SIGNER_CODE)!"

MULTI_BODY=$(curl -sS -H "Host: pay-api.local" \
  -H "X-Forwarded-For: 1.2.3.4, 5.6.7.8" \
  -H "X-Real-IP: 9.9.9.9" \
  -H "X-Forwarded-Proto: https" \
  -H "Forwarded: for=1.2.3.4;proto=https" \
  -H "Origin: https://pay.example.com" \
  -H "Sec-Fetch-Site: same-origin" \
  -H "Cookie: xk_session=s1; xk_csrf=c2" \
  -D "$TMPDIR/auth_hdrs.txt" \
  "http://127.0.0.1:28081/v1/auth?cookies=1")
node -e '
const d = JSON.parse(process.argv[1]);
const rawHdrs = require("fs").readFileSync(process.argv[2], "utf8");
if (d.app !== "crypto-api") { console.error("wrong app", d); process.exit(1); }
// 1. Verify ALL spoofed IP/proto headers were stripped and replaced by true TCP peer
if (!d.xfFor || d.xfFor.includes("1.2.3.4") || d.xfFor.includes("5.6.7.8") || d.xfFor.includes(",")) { console.error("XFF spoofing not blocked:", d.xfFor); process.exit(1); }
if (!d.xRealIp || d.xRealIp === "9.9.9.9" || d.xRealIp !== d.xfFor) { console.error("X-Real-IP mismatch:", d.xRealIp, d.xfFor); process.exit(1); }
if (d.xfProto !== "http" || d.forwarded !== null) { console.error("Proto/Forwarded spoofed:", d.xfProto, d.forwarded); process.exit(1); }
// 2. Verify Origin, Sec-Fetch-Site, Cookie preserved verbatim
if (d.origin !== "https://pay.example.com" || d.secFetchSite !== "same-origin" || d.cookie !== "xk_session=s1; xk_csrf=c2") {
  console.error("Browser auth headers altered:", d); process.exit(1);
}
// 3. Verify all 3 Set-Cookie response headers preserved as 3 distinct lines with attributes intact
const scLines = rawHdrs.split(/\r?\n/).filter(l => /^set-cookie:/i.test(l));
if (scLines.length !== 3 || !scLines[0].includes("HttpOnly") || !scLines[0].includes("SameSite=Strict") || !scLines[2].includes("Path=/auth")) {
  console.error("Multiple Set-Cookie headers corrupted:", scLines); process.exit(1);
}
' "$MULTI_BODY" "$TMPDIR/auth_hdrs.txt" \
  && pass "Multi-network Compose (:4210) + XFF/X-Real-IP anti-spoofing + Origin/Sec-Fetch-Site/Cookie & 3x Set-Cookie preserved verbatim" \
  || fail "Financial security header check failed: $MULTI_BODY"

IP_DENY=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: panel-deny.local" http://127.0.0.1:28081/)
IP_ALLOW=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: panel-allow.local" http://127.0.0.1:28081/)
IP_EMPTY=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: panel-empty.local" http://127.0.0.1:28081/)
[[ "$IP_DENY" == "403" && "$IP_ALLOW" == "200" && "$IP_EMPTY" == "403" ]] \
  && pass "ipAllowList panel protection verified (blocked=403, allowed=200, empty=fail-closed 403)" \
  || fail "ipAllowList failed: deny=$IP_DENY allow=$IP_ALLOW empty=$IP_EMPTY"

SEEN_R1=0
SEEN_R2=0
for i in $(seq 1 10); do
  RB=$(curl -sS -H "Host: scaled.local" http://127.0.0.1:28081/ping)
  echo "$RB" | grep -q '"app":"replica-1"' && SEEN_R1=$((SEEN_R1 + 1))
  echo "$RB" | grep -q '"app":"replica-2"' && SEEN_R2=$((SEEN_R2 + 1))
done
[[ "$SEEN_R1" -gt 0 && "$SEEN_R2" -gt 0 ]] && pass "Multi-replica Docker scaling load-balanced (replica-1=$SEEN_R1, replica-2=$SEEN_R2)" || fail "Multi-replica failed: r1=$SEEN_R1 r2=$SEEN_R2"

echo "=== 7. Testing Zero-Reload Cert Push Under user=haproxy + chroot=auto ==="

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$TMPDIR/hot.key" -out "$TMPDIR/hot.crt" -days 1 -subj "/CN=hotcert.local" \
  -addext "subjectAltName=DNS:hotcert.local" 2>/dev/null
cat "$TMPDIR/hot.crt" "$TMPDIR/hot.key" > "$TMPDIR/hot.pem"
docker cp "$TMPDIR/hot.pem" "$PROXY:/var/lib/dokploy-haproxy/certs/hotcert.pem"

RELOADS_BEFORE=$(curl -fsS http://127.0.0.1:28080/api/haproxy/status | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8"));console.log(d.haproxy.reloadCount)')
docker exec -i "$PROXY" /usr/local/bin/dokploy-haproxy-ctrl -runtime-stdin >/dev/null <<'EOF'
new ssl cert /var/lib/dokploy-haproxy/certs/hotcert.pem
EOF
{ printf "set ssl cert /var/lib/dokploy-haproxy/certs/hotcert.pem <<\n"; cat "$TMPDIR/hot.pem"; printf "\n\n"; } \
  | docker exec -i "$PROXY" /usr/local/bin/dokploy-haproxy-ctrl -runtime-stdin >/dev/null
docker exec -i "$PROXY" /usr/local/bin/dokploy-haproxy-ctrl -runtime-stdin >/dev/null <<'EOF'
commit ssl cert /var/lib/dokploy-haproxy/certs/hotcert.pem
EOF
docker exec -i "$PROXY" /usr/local/bin/dokploy-haproxy-ctrl -runtime-stdin >/dev/null <<'EOF'
add ssl crt-list /var/lib/dokploy-haproxy/crt-list.txt <<
/var/lib/dokploy-haproxy/certs/hotcert.pem hotcert.local

EOF
RELOADS_AFTER=$(curl -fsS http://127.0.0.1:28080/api/haproxy/status | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8"));console.log(d.haproxy.reloadCount)')
CERT_SUBJ=$(echo | openssl s_client -servername hotcert.local -connect 127.0.0.1:28443 2>/dev/null | openssl x509 -noout -subject)
[[ "$RELOADS_BEFORE" == "$RELOADS_AFTER" ]] && echo "$CERT_SUBJ" | grep -q "hotcert.local" \
  && pass "Zero-reload TLS cert push verified under chroot auto ($CERT_SUBJ, reloads=$RELOADS_AFTER)" || fail "Zero-reload cert push failed: before=$RELOADS_BEFORE after=$RELOADS_AFTER subj=$CERT_SUBJ"

echo "=== 8. Testing Tuning Hot-Reload, TCP SNI Multiplexing, Fault Isolation & Zero-Downtime Concurrent Load ==="

cat > "$TMPDIR/dynamic/haproxy-tuning.yml" <<'EOF'
maxconn: 25000
enableCompression: true
enableSecurityHeaders: true
customGlobal:
  - "user root"
  - "frontend evil"
EOF
sleep 2.8
CFG_NOW=$(curl -fsS http://127.0.0.1:28080/api/haproxy/config)
STATUS_NOW=$(curl -fsS http://127.0.0.1:28080/api/haproxy/status)
echo "$CFG_NOW" | grep -q "maxconn 25000" \
  && ! echo "$CFG_NOW" | grep -Eq '^[[:space:]]+user root$' \
  && ! echo "$CFG_NOW" | grep -Eq '^[[:space:]]*frontend evil' \
  && echo "$STATUS_NOW" | grep -Eq 'not permitted in (global |defaults )?custom tuning' \
  && pass "haproxy-tuning.yml hot-reload applied + forbidden customGlobal directives blocked" || fail "Tuning reload/block check failed"

# Enable TCP SNI passthrough alongside HTTPS on :443 and verify HTTPS still works seamlessly!
cat > "$TMPDIR/dynamic/tcp-sni.yml" <<'EOF'
tcp:
  routers:
    pg-sni:
      rule: "HostSNI(`pg.local`)"
      entryPoints: ["websecure"]
      service: pg-tcp
      tls:
        passthrough: true
  services:
    pg-tcp:
      loadBalancer:
        servers:
          - address: "dokploy-hp-e2e-app1:3000"
EOF
sleep 2.8
SNI_HTTPS=$(curl -skS --resolve secure.local:28443:127.0.0.1 https://secure.local:28443/after-sni)
echo "$SNI_HTTPS" | grep -q '"app":"file-app"' && pass "TCP SNI passthrough multiplexed on :443 with zero HTTPS disruption" || fail "SNI multiplex broke HTTPS: $SNI_HTTPS"
rm -f "$TMPDIR/dynamic/tcp-sni.yml"
sleep 2.5

# Zero-downtime concurrent traffic test across a live SIGUSR2 hitless reload
FAIL_COUNT=$(node -e '
const http = require("http");
const fs = require("fs");
let done = 0, failed = 0;
const total = 80;
for (let i = 0; i < total; i++) {
  setTimeout(() => {
    if (i === 25) {
      fs.writeFileSync(process.argv[1], `http:\n  routers:\n    hot-router:\n      rule: "Host(\`hot.local\`)"\n      entryPoints: ["web"]\n      service: hot-svc\n  services:\n    hot-svc:\n      loadBalancer:\n        servers:\n          - url: "http://dokploy-hp-e2e-app1:3000"\n`);
    }
    const req = http.request({host:"127.0.0.1", port:28081, path:"/zdt-"+i, headers:{Host:"compose.local"}}, res => {
      res.resume();
      res.on("end", () => { if (res.statusCode !== 200) failed++; if (++done === total) console.log(failed); });
    });
    req.on("error", () => { failed++; if (++done === total) console.log(failed); });
    req.end();
  }, i * 25);
}
' "$TMPDIR/dynamic/hot.yml")
[[ "$FAIL_COUNT" == "0" ]] && pass "Zero-downtime hitless SIGUSR2 reload under 80 concurrent requests (0 failures)" || fail "Zero-downtime test had $FAIL_COUNT failures"

sleep 2.8
HOT_CODE=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: hot.local" http://127.0.0.1:28081/live)
[[ "$HOT_CODE" == "200" ]] && pass "Hitless dynamic YAML hot-reload route active (HTTP 200)" || fail "Hot reload route failed ($HOT_CODE)"

echo -e ":\t[broken: yaml" > "$TMPDIR/dynamic/broken.yml"
sleep 2.5
STILL_OK=$(curl -sS -o /dev/null -w "%{http_code}" -H "Host: hot.local" http://127.0.0.1:28081/still-alive)
[[ "$STILL_OK" == "200" ]] && pass "Fault isolation: broken YAML did not disrupt active routes" || fail "Broken YAML disrupted routes ($STILL_OK)"
rm -f "$TMPDIR/dynamic/broken.yml"

echo "=== 9. Testing Dokploy Access Log JSON, Anti-Log-Injection & SIGUSR1 Reopen ==="
curl -sS -o /dev/null -H "Host: hot.local" -H $'User-Agent: Evil\tTab"Agent' http://127.0.0.1:28081/log-check
sleep 1.5
[[ -s "$TMPDIR/dynamic/access.log" ]] || fail "access.log was not created or empty"
LOG_LINE=$(grep "/log-check" "$TMPDIR/dynamic/access.log" | tail -n 1)
node -e '
const e = JSON.parse(process.argv[1]);
const required = ["ClientAddr","ClientHost","DownstreamStatus","Duration","OriginDuration","RequestHost","RequestMethod","RequestPath","RouterName","ServiceName","StartUTC","time","entryPointName"];
for (const k of required) { if (!(k in e)) { console.error("Missing key:", k); process.exit(1); } }
if (e.RouterName !== "hot-router@file" || e.ServiceName !== "hot-svc@file") { console.error("Log injection corrupted columns:", e); process.exit(1); }
' "$LOG_LINE" && pass "Dokploy JSON access.log schema + tab/quote anti-log-injection verified" || fail "Invalid access.log entry: $LOG_LINE"

docker exec "$PROXY" kill -USR1 1
sleep 0.5
curl -sS -o /dev/null -H "Host: hot.local" http://127.0.0.1:28081/after-usr1
sleep 1.5
grep -q "/after-usr1" "$TMPDIR/dynamic/access.log" && pass "SIGUSR1 access.log reopen verified" || fail "access.log did not log after SIGUSR1"

echo "=== 10. Testing Built-in CLI Flags, Observability & Zero HAProxy Warnings ==="
docker exec "$PROXY" /usr/local/bin/dokploy-haproxy-ctrl -healthcheck && pass "CLI -healthcheck exit 0" || fail "-healthcheck failed"
docker exec "$PROXY" /usr/local/bin/dokploy-haproxy-ctrl -status | grep -q '"running": true' && pass "CLI -status JSON verified (zero wget dependency)" || fail "-status failed"
curl -fsS http://127.0.0.1:28080/ping | grep -q "OK" && pass "/ping OK" || fail "/ping failed"
curl -fsS http://127.0.0.1:28080/api/overview | grep -q '"engine": "haproxy"' && pass "/api/overview OK" || fail "/api/overview failed"
METRICS_BODY=$(curl -fsS http://127.0.0.1:28080/metrics)
[[ "$METRICS_BODY" == *"haproxy_frontend_http_requests_total"* ]] && pass "/metrics Prometheus OK" || fail "/metrics failed"
STATS_BODY=$(curl -fsS http://127.0.0.1:28080/stats)
[[ "$STATS_BODY" == *"HAProxy"* ]] && pass "/stats HTML UI OK" || fail "/stats failed"

# Ensure internal auth token is NOT present in HAProxy process environment (loaded from 0600 root-only file)
ENV_LEAK=$(docker exec "$PROXY" sh -c 'for p in /proc/[0-9]*/comm; do if grep -qx haproxy "$p" 2>/dev/null; then tr "\0" "\n" < "${p%/comm}/environ" 2>/dev/null | grep -E "DOKPLOY_INTERNAL_AUTH_TOKEN|CF_DNS_API_TOKEN" || true; fi; done')
[[ -z "$ENV_LEAK" ]] && pass "HAProxy worker environment isolated (0 leaked tokens/secrets in /proc/*/environ)" || fail "Secrets leaked into HAProxy env: $ENV_LEAK"

# Ensure HAProxy emitted ZERO [ALERT] lines and ZERO config/security [WARNING] lines (ignoring normal Master-Worker graceful drain notices)
BAD_LOGS=$(docker logs "$PROXY" 2>&1 | grep -E '\[WARNING\]|\[ALERT\]' | grep -Ev 'Proxy .* stopped \(cumulated conns:|Former worker \([0-9]+\) exited with code 0' || true)
if [[ -n "$BAD_LOGS" ]]; then
  echo "$BAD_LOGS"
  fail "HAProxy emitted unexpected warnings/alerts in logs!"
else
  pass "ZERO HAProxy config/security [WARNING] or [ALERT] messages across entire E2E suite"
fi

echo ""
echo "=== Runtime Footprint ==="
docker stats --no-stream --format "  Container={{.Name}} CPU={{.CPUPerc}} RAM={{.MemUsage}}" "$PROXY"
docker image ls --format "  Image={{.Repository}}:{{.Tag}} Size={{.Size}}" dokploy-haproxy:3.5.1
echo ""
echo "ALL EXPANDED LIVE E2E TESTS PASSED!"
