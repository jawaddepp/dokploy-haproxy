#!/bin/sh
set -eu

# ==============================================================================
# Dokploy + HAProxy 3.5 — One-Command Production Installer
# Repository: https://github.com/jawaddepp/dokploy-haproxy
#
# Usage:
#   curl -sSL https://raw.githubusercontent.com/jawaddepp/dokploy-haproxy/main/install.sh | sudo sh
#
# Optional environment variables:
#   DOKPLOY_ENTRY_PATH   Custom fixed secret path segment (8-128 chars, e.g. mySecretPortal2026)
#                        If omitted, a cryptographically random 24-char string is generated once
#                        and persisted in /etc/dokploy/entry-path across restarts and upgrades.
#   DOKPLOY_SKIP_SYSCTL          Set to 1 to leave Linux network settings untouched.
#   DOKPLOY_FORCE_SYSCTL         Set to 1 to reapply an unchanged network profile.
#   DOKPLOY_CLOUDFLARE_MODE      Set to 1/true to bootstrap HAProxy in Cloudflare Proxy Mode.
#   DOKPLOY_CLOUDFLARE_ORIGIN_LOCK Set to 1/true (with CLOUDFLARE_MODE) to block direct non-Cloudflare domain traffic.
#   HAPROXY_NOFILE               Override HAProxy RLIMIT_NOFILE target (default: 1048576; 0 = inherit daemon default).
#   ADVERTISE_ADDR       Override Docker Swarm / server IP address.
#   DOKPLOY_IMAGE        Override panel image (default: ghcr.io/jawaddepp/dokploy-haproxy/panel:latest)
#   HAPROXY_IMAGE_FULL   Override HAProxy image (default: ghcr.io/jawaddepp/dokploy-haproxy/proxy:3.5.1)
# ==============================================================================

HAPROXY_IMAGE_EXPLICIT=0
if [ -n "${HAPROXY_IMAGE_FULL:-}" ]; then
    HAPROXY_IMAGE_EXPLICIT=1
fi
HAPROXY_NOFILE_EXPLICIT=0
if [ -n "${HAPROXY_NOFILE:-}" ]; then
    HAPROXY_NOFILE_EXPLICIT=1
fi

REPO_URL="${DOKPLOY_REPO_URL:-https://github.com/jawaddepp/dokploy-haproxy.git}"
DOKPLOY_IMAGE_REPO="${DOKPLOY_IMAGE_REPO:-ghcr.io/jawaddepp/dokploy-haproxy/panel}"
DOKPLOY_IMAGE_TAG="${DOKPLOY_IMAGE_TAG:-latest}"
DOKPLOY_IMAGE="${DOKPLOY_IMAGE:-${DOKPLOY_IMAGE_REPO}:${DOKPLOY_IMAGE_TAG}}"
HAPROXY_IMAGE_FULL="${HAPROXY_IMAGE_FULL:-ghcr.io/jawaddepp/dokploy-haproxy/proxy:3.5.1}"

DOKPLOY_DIR="/etc/dokploy"
PROXY_DIR="${DOKPLOY_DIR}/haproxy"
DYNAMIC_DIR="${PROXY_DIR}/dynamic"
ENTRY_PATH_FILE="${DOKPLOY_DIR}/entry-path"
PG_PASS_FILE="${DOKPLOY_DIR}/.postgres_password"
AUTH_SECRET_FILE="${DOKPLOY_DIR}/.better_auth_secret"

log()  { printf '\033[1;34m[dokploy-haproxy]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[dokploy-haproxy]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[dokploy-haproxy]\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[1;31m[dokploy-haproxy] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

rand_hex() {
    bytes="${1:-32}"
    expected_len=$((bytes * 2))
    out=""
    if command_exists openssl; then
        out="$(openssl rand -hex "$bytes" 2>/dev/null | tr -dc '0-9a-fA-F' | head -c "$expected_len" || true)"
    elif [ -r /dev/urandom ]; then
        out="$(od -An -tx1 -N "$bytes" /dev/urandom 2>/dev/null | tr -dc '0-9a-fA-F' | head -c "$expected_len" || true)"
    else
        fail "Neither openssl nor /dev/urandom is available to generate secure secrets."
    fi
    if [ "$(printf '%s' "$out" | wc -c | tr -d ' ')" -ne "$expected_len" ]; then
        fail "Failed to generate ${bytes} random bytes of entropy."
    fi
    printf '%s\n' "$out"
}

rand_magic_path() {
    attempt=0
    while [ "$attempt" -lt 5 ]; do
        if command_exists openssl; then
            out="$(openssl rand -base64 48 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 24 || true)"
        elif [ -r /dev/urandom ]; then
            out="$(dd if=/dev/urandom bs=256 count=1 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 24 || true)"
        else
            fail "Cannot generate random magic entry path."
        fi
        if [ "$(printf '%s' "$out" | wc -c | tr -d ' ')" -eq 24 ]; then
            printf '%s' "$out"
            return 0
        fi
        attempt=$((attempt + 1))
    done
    fail "Failed to generate a 24-character random magic entry path."
}

has_crlf() {
    val="$1"
    nl="$(printf '\n_')"
    nl="${nl%_}"
    cr="$(printf '\r')"
    case "$val" in
        *"$nl"*|*"$cr"*) return 0 ;;
        *) return 1 ;;
    esac
}

normalize_and_validate_entry_path() (
    raw="$1"
    if has_crlf "$raw"; then
        fail "DOKPLOY_ENTRY_PATH must not contain newline or carriage-return characters."
    fi
    LC_ALL=C
    export LC_ALL
    cleaned="$(printf '%s' "$raw" | sed 's:^/*::; s:/*$::')"
    case "$cleaned" in
        *[!A-Za-z0-9._~-]*|"")
            fail "DOKPLOY_ENTRY_PATH must contain only [A-Za-z0-9._~-] characters (no slashes or spaces)."
            ;;
    esac
    len="$(printf '%s' "$cleaned" | wc -c | tr -d ' ')"
    if [ "$len" -lt 8 ] || [ "$len" -gt 128 ]; then
        fail "DOKPLOY_ENTRY_PATH must be between 8 and 128 characters long (got ${len})."
    fi
    lower="$(printf '%s' "$cleaned" | tr '[:upper:]' '[:lower:]')"
    case "$lower" in
        api|assets|dashboard|register|login|logout|swagger|invitation|accept-invitation|reset-password|send-reset-password|sign-in-requirement|ownership-transfer|drawer-logs|docker-container-logs|docker-container-terminal|docker-stats|terminal|listen-deployment|sandbox-exec|.well-known)
            fail "DOKPLOY_ENTRY_PATH '${cleaned}' is a reserved route name. Choose another value."
            ;;
    esac
    printf '%s' "$cleaned"
)

is_valid_port() {
    val="$1"
    [ -n "$val" ] || return 1
    has_crlf "$val" && return 1
    printf '%s\n' "$val" | awk 'NR==1 && $0 ~ /^[1-9][0-9]*$/ && $0+0 <= 65535 { ok=1 } NR>1 { ok=0 } END { exit !ok }'
}

is_valid_ipv4() {
    val="$1"
    [ -n "$val" ] || return 1
    has_crlf "$val" && return 1
    printf '%s\n' "$val" | awk -F. '
        NR==1 && NF==4 {
            ok = 1
            for (i = 1; i <= 4; i++) {
                if ($i !~ /^(0|[1-9][0-9]*)$/ || $i+0 > 255) ok = 0
            }
        }
        NR>1 { ok = 0 }
        END { exit !ok }
    '
}

is_valid_ipv6() {
    val="$1"
    [ -n "$val" ] || return 1
    has_crlf "$val" && return 1
    printf '%s\n' "$val" | awk '
        function valid_v4(s,    a, n, i) {
            n = split(s, a, ".")
            if (n != 4) return 0
            for (i = 1; i <= 4; i++) {
                if (a[i] !~ /^(0|[1-9][0-9]*)$/ || a[i]+0 > 255) return 0
            }
            return 1
        }
        function valid_hextet(h) {
            return (length(h) >= 1 && length(h) <= 4 && h ~ /^[0-9a-fA-F]+$/)
        }
        NR==1 {
            s = $0
            if (s !~ /^[0-9a-fA-F:.]+$/ || index(s, ":::") > 0 || index(s, ":") == 0) { ok = 0; next }
            if (s == "::") { ok = 1; next }
            if ((substr(s, 1, 1) == ":" && substr(s, 1, 2) != "::") ||
                (substr(s, length(s), 1) == ":" && substr(s, length(s)-1, 2) != "::")) {
                ok = 0; next
            }
            pos = index(s, "::")
            has_dc = 0
            if (pos > 0) {
                has_dc = 1
                left = substr(s, 1, pos - 1)
                right = substr(s, pos + 2)
                if (index(right, "::") > 0 || index(left, ".") > 0) { ok = 0; next }
            } else {
                left = s
                right = ""
            }
            groups = 0
            ok = 1
            if (left != "") {
                nl = split(left, la, ":")
                for (i = 1; i <= nl; i++) {
                    if (i == nl && !has_dc && index(la[i], ".") > 0) {
                        if (!valid_v4(la[i])) { ok = 0; break }
                        groups += 2
                    } else if (valid_hextet(la[i])) {
                        groups += 1
                    } else {
                        ok = 0; break
                    }
                }
            }
            if (ok && right != "") {
                nr = split(right, ra, ":")
                for (i = 1; i <= nr; i++) {
                    if (i == nr && index(ra[i], ".") > 0) {
                        if (!valid_v4(ra[i])) { ok = 0; break }
                        groups += 2
                    } else if (valid_hextet(ra[i])) {
                        groups += 1
                    } else {
                        ok = 0; break
                    }
                }
            }
            if (ok) {
                if (has_dc) {
                    if (groups >= 8) ok = 0
                } else {
                    if (groups != 8) ok = 0
                }
            }
        }
        NR>1 { ok = 0 }
        END { exit !ok }
    '
}

is_valid_ip() {
    is_valid_ipv4 "$1" || is_valid_ipv6 "$1"
}

is_valid_iface() (
    val="$1"
    [ -n "$val" ] || exit 1
    has_crlf "$val" && exit 1
    LC_ALL=C
    export LC_ALL
    case "$val" in
        -*|*[!A-Za-z0-9._-]*) exit 1 ;;
        [A-Za-z0-9]*)
            len="$(printf '%s' "$val" | wc -c | tr -d ' ')"
            [ "$len" -ge 1 ] && [ "$len" -le 15 ] && exit 0
            exit 1
            ;;
        *) exit 1 ;;
    esac
)

is_valid_advertise_addr() {
    val="$1"
    [ -n "$val" ] || return 1
    has_crlf "$val" && return 1
    case "$val" in
        -*) return 1 ;;
    esac
    if is_valid_ip "$val"; then
        return 0
    fi
    # Accept [ipv6]:port, ipv4:port, or iface:port forms supported by docker swarm init
    case "$val" in
        \[*\]:*)
            ip_part="${val#\[}"
            ip_part="${ip_part%\]:*}"
            port_part="${val##*\]:}"
            is_valid_ipv6 "$ip_part" && is_valid_port "$port_part"
            return $?
            ;;
        *:*)
            host_part="${val%:*}"
            port_part="${val##*:}"
            if is_valid_port "$port_part" && (is_valid_ipv4 "$host_part" || is_valid_iface "$host_part"); then
                return 0
            fi
            return 1
            ;;
    esac
    # Accept Linux network interface names (e.g. eth0, ens3, wg0)
    is_valid_iface "$val"
}

format_preserved_ports() {
    awk -F'|' '
        NF == 3 {
            hip = $1
            hport = $2
            tproto = $3
            if (hport !~ /^[1-9][0-9]*$/ || hport+0 > 65535) next
            if (tproto == "80/tcp" || tproto == "443/tcp" || tproto == "443/udp") next
            split(tproto, tp, "/")
            proto = (tp[2] != "" ? tp[2] : "tcp")
            if ((hport == "80" && proto == "tcp") || (hport == "443" && (proto == "tcp" || proto == "udp"))) next
            if (hip == "" || hip == "0.0.0.0" || hip == "::") {
                spec = hport ":" tproto
            } else if (index(hip, ":") > 0 && substr(hip, 1, 1) != "[") {
                spec = "[" hip "]:" hport ":" tproto
            } else {
                spec = hip ":" hport ":" tproto
            }
            if (!seen[spec]++) print spec
        }
    '
}

filter_preserved_env() {
    base_env_file="$1"
    awk -v RS="$(printf '\036')" '
        FILENAME == ARGV[1] {
            if (length($0) > 0) base[$0] = 1
            next
        }
        length($0) == 0 { next }
        {
            if ($0 in base) next
            eq = index($0, "=")
            if (eq <= 1) next
            key = substr($0, 1, eq - 1)
            if (key == "PATH" || key == "DOKPLOY_ENTRY_ALLOW_WEBHOOKS" ||
                key == "HAPROXY_VERSION" || key == "HAPROXY_SHA256" ||
                key == "HAPROXY_URL" || key == "HAPROXY_UID" || key == "HAPROXY_GID") {
                next
            }
            if (index($0, "\n") > 0 || index($0, "\r") > 0) {
                printf "Skipping multiline proxy env var '\''%s'\'' (not supported by --env-file); re-apply via Dokploy UI if needed.\n", key > "/dev/stderr"
                next
            }
            if (!seen_key[key]++) print $0
        }
    ' "$base_env_file" -
}

detect_private_ip() {
    ip_addr=""
    if command_exists ip; then
        ip_addr="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
        if [ -z "$ip_addr" ]; then
            ip_addr="$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
        fi
    fi
    if [ -z "$ip_addr" ] && command_exists hostname; then
        for cand in $(hostname -I 2>/dev/null || true); do
            case "$cand" in
                127.*|172.17.*|fe80:*|::1) continue ;;
            esac
            if is_valid_ip "$cand"; then
                ip_addr="$cand"
                break
            fi
        done
    fi
    if is_valid_ip "$ip_addr"; then
        printf '%s' "$ip_addr"
    else
        printf '%s' ""
    fi
}

detect_public_ip() {
    pub=""
    for flag in -4 -6; do
        for url in "https://ifconfig.io" "https://icanhazip.com" "https://api.ipify.org"; do
            pub="$(curl "$flag" -fsS --max-time 5 "$url" 2>/dev/null | tr -d ' \r\n' || true)"
            if is_valid_ip "$pub"; then
                printf '%s' "$pub"
                return 0
            fi
        done
    done
    printf '%s' ""
}

enable_tcp_bbr() (
    if [ "${DOKPLOY_SKIP_SYSCTL:-0}" = "1" ]; then
        log "Skipping host sysctl tuning (DOKPLOY_SKIP_SYSCTL=1)."
        return 0
    fi
    command_exists sysctl || return 0

    # Probe actual kernel support, including minimal kernels without BBR.
    has_bbr() {
        sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr
    }
    if ! has_bbr && command_exists modprobe; then
        modprobe tcp_bbr 2>/dev/null || true
    fi
    network_setting() {
        current="$(sysctl -n "$1" 2>/dev/null)" || return 0
        value="$2"
        if [ "${3:-}" = "minimum" ] && [ "$current" -gt "$value" ] 2>/dev/null; then
            value="$current"
        fi
        printf '%s = %s\n' "$1" "$value"
    }

    cfg=/etc/sysctl.d/99-dokploy-haproxy.conf
    if ! mkdir -p /etc/sysctl.d || ! tmp="$(mktemp "$cfg.XXXXXX")"; then
        warn "Cannot write the Linux network profile. Keeping current settings."
        return 0
    fi
    trap 'rm -f "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    {
        if has_bbr; then
            network_setting net.core.default_qdisc fq
            network_setting net.ipv4.tcp_congestion_control bbr
        fi
        network_setting net.ipv4.tcp_syncookies 1
        network_setting net.core.somaxconn 65535 minimum
        network_setting net.core.netdev_max_backlog 32768 minimum
        network_setting net.ipv4.tcp_max_syn_backlog 65535 minimum
        # Raise socket buffer ceilings for QUIC without reserving memory per socket.
        network_setting net.core.rmem_max 16777216 minimum
        network_setting net.core.wmem_max 16777216 minimum
        network_setting net.ipv4.tcp_fastopen 3
        network_setting net.ipv4.tcp_slow_start_after_idle 0
        if [ "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || true)" = 1 ]; then
            network_setting net.ipv4.tcp_tw_reuse 1
        fi
        # Respect any custom ephemeral range, including a wider operator-set range.
        case "$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null || true)" in
            32768[[:space:]]*60999|16384[[:space:]]*65535)
                network_setting net.ipv4.ip_local_port_range "16384 65535" ;;
        esac
    } > "$tmp" || { warn "Cannot prepare the Linux network profile."; return 0; }

    if [ ! -s "$tmp" ]; then
        warn "No supported Linux network settings found."
        return 0
    elif cmp -s "$tmp" "$cfg"; then
        if [ "${DOKPLOY_FORCE_SYSCTL:-0}" != 1 ]; then
            log "Linux network profile unchanged."
            return 0
        fi
    elif ! chmod 0644 "$tmp" || ! mv -f "$tmp" "$cfg"; then
        warn "Cannot install the Linux network profile."
        return 0
    fi
    if sysctl --system >/dev/null 2>&1 || sysctl -p "$cfg" >/dev/null 2>&1; then
        ok "Applied Linux TCP and QUIC network settings."
    else
        warn "Some sysctl settings failed. Check sysctl --system and $cfg."
    fi
)

format_host_literal() {
    case "$1" in
        \[*\]) printf '%s' "$1" ;;
        *:*)   printf '[%s]' "$1" ;;
        *)     printf '%s' "$1" ;;
    esac
}

strip_image_ref() {
    ref="${1%%@*}"
    last_slash="${ref##*/}"
    case "$last_slash" in
        *:*) printf '%s' "${ref%:*}" ;;
        *)   printf '%s' "$ref" ;;
    esac
}

check_port_conflict() {
    port="$1"
    # Skip if dokploy-haproxy or dokploy-traefik (standalone or Swarm service/task) is already present (idempotent re-install)
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -Eq '^(dokploy-haproxy|dokploy-traefik)(\.|$)' || \
       docker service inspect dokploy-haproxy >/dev/null 2>&1 || \
       docker service inspect dokploy-traefik >/dev/null 2>&1; then
        return 0
    fi
    if command_exists ss; then
        if ss -tulpn 2>/dev/null | grep -Eq "[:.]${port}[[:space:]]"; then
            fail "Port ${port} is already in use by another process. Stop the service using port ${port} and re-run."
        fi
    elif command_exists netstat; then
        if netstat -tuln 2>/dev/null | grep -Eq "[:.]${port}[[:space:]]"; then
            fail "Port ${port} is already in use by another process. Stop the service using port ${port} and re-run."
        fi
    fi
}

ensure_docker_secret() {
    secret_name="$1"
    secret_file="$2"
    if ! docker secret inspect "$secret_name" >/dev/null 2>&1; then
        docker secret create "$secret_name" "$secret_file" >/dev/null
    fi
}

pull_or_build_images() {
    need_build_panel=0
    need_build_proxy=0

    log "Pulling PostgreSQL 16 image..."
    docker pull postgres:16 >/dev/null

    log "Pulling HAProxy 3.5 engine (${HAPROXY_IMAGE_FULL})..."
    if ! docker pull "$HAPROXY_IMAGE_FULL"; then
        warn "Could not pull ${HAPROXY_IMAGE_FULL}; will build HAProxy image from source."
        need_build_proxy=1
    fi

    log "Pulling Dokploy panel (${DOKPLOY_IMAGE})..."
    if ! docker pull "$DOKPLOY_IMAGE"; then
        warn "Could not pull ${DOKPLOY_IMAGE}; will build Dokploy panel image from source."
        need_build_panel=1
    fi

    if [ "$need_build_proxy" -eq 1 ] || [ "$need_build_panel" -eq 1 ]; then
        if ! command_exists git; then
            fail "git is required to fall back to building from source. Install git or verify registry access."
        fi
        (
            build_dir="$(mktemp -d /tmp/dokploy-haproxy-build.XXXXXX)"
            trap 'rm -rf "$build_dir"' EXIT
            trap 'exit 1' HUP INT TERM
            log "Cloning ${REPO_URL} for local fallback build..."
            git clone --depth 1 "$REPO_URL" "$build_dir"
            if [ "$need_build_proxy" -eq 1 ]; then
                log "Building ${HAPROXY_IMAGE_FULL} locally (requires Docker BuildKit)..."
                DOCKER_BUILDKIT=1 docker build -f "${build_dir}/Dockerfile.haproxy" -t "$HAPROXY_IMAGE_FULL" "$build_dir" || \
                    fail "Local HAProxy build failed. Ensure Docker 23+ or BuildKit is enabled (DOCKER_BUILDKIT=1)."
            fi
            if [ "$need_build_panel" -eq 1 ]; then
                log "Building ${DOKPLOY_IMAGE} locally (this may take a few minutes, requires Docker BuildKit)..."
                DOCKER_BUILDKIT=1 docker build -f "${build_dir}/Dockerfile" -t "$DOKPLOY_IMAGE" "$build_dir" || \
                    fail "Local panel build failed. Ensure Docker 23+ or BuildKit is enabled (DOCKER_BUILDKIT=1)."
            fi
        )
    fi
}

main() {
    ENTRY_STAGE_FILE=""
    ENTRY_YML_TMP=""
    PRESERVED_PROXY_ENV_FILE=""
    BASE_PROXY_ENV_FILE=""
    cleanup_main() {
        [ -n "${ENTRY_STAGE_FILE:-}" ] && rm -f "$ENTRY_STAGE_FILE" || true
        [ -n "${ENTRY_YML_TMP:-}" ] && rm -f "$ENTRY_YML_TMP" || true
        [ -n "${PRESERVED_PROXY_ENV_FILE:-}" ] && rm -f "$PRESERVED_PROXY_ENV_FILE" || true
        [ -n "${BASE_PROXY_ENV_FILE:-}" ] && rm -f "$BASE_PROXY_ENV_FILE" || true
        return 0
    }
    trap cleanup_main EXIT
    trap 'exit 1' HUP INT TERM

    if [ "$(id -u)" -ne 0 ]; then
        fail "This installer must be run as root (use: curl -sSL ... | sudo sh)."
    fi

    os_name="$(uname -s)"
    if [ "$os_name" != "Linux" ]; then
        fail "Unsupported OS '${os_name}'. Dokploy + HAProxy requires Linux."
    fi

    if [ -f /.dockerenv ]; then
        fail "Running inside a Docker container is not supported. Run this on the host VPS."
    fi

    if ! command_exists curl; then
        fail "curl is required. Install curl and re-run."
    fi

    if ! command_exists docker; then
        log "Docker not found — installing Docker Engine..."
        (
            docker_install_tmp="$(mktemp /tmp/get-docker.XXXXXX)"
            trap 'rm -f "$docker_install_tmp"' EXIT
            trap 'exit 1' HUP INT TERM
            curl -fsSL -o "$docker_install_tmp" https://get.docker.com
            sh "$docker_install_tmp"
        )
        if command_exists systemctl; then
            systemctl enable --now docker >/dev/null 2>&1 || true
        fi
    else
        ok "Docker is already installed."
    fi

    check_port_conflict 80
    check_port_conflict 443

    if [ -n "${PRIVATE_IP:-}" ]; then
        if ! is_valid_ip "$PRIVATE_IP"; then
            warn "Ignoring invalid PRIVATE_IP ('${PRIVATE_IP}'); auto-detecting private IP."
            PRIVATE_IP="$(detect_private_ip)"
        fi
    else
        PRIVATE_IP="$(detect_private_ip)"
    fi
    if [ -n "${PUBLIC_IP:-}" ]; then
        if ! is_valid_ip "$PUBLIC_IP"; then
            fail "Invalid PUBLIC_IP ('${PUBLIC_IP}'). Provide a valid IPv4 or IPv6 address."
        fi
    else
        PUBLIC_IP="$(detect_public_ip)"
    fi
    ADVERTISE_ADDR="${ADVERTISE_ADDR:-${PRIVATE_IP:-${PUBLIC_IP}}}"
    if ! is_valid_advertise_addr "$ADVERTISE_ADDR"; then
        fail "Could not detect a valid advertise address ('${ADVERTISE_ADDR}'). Re-run with ADVERTISE_ADDR=<your-server-ip>."
    fi
    if ! is_valid_ip "$PUBLIC_IP"; then
        if is_valid_ip "$ADVERTISE_ADDR"; then
            PUBLIC_IP="$ADVERTISE_ADDR"
        elif is_valid_ip "$PRIVATE_IP"; then
            PUBLIC_IP="$PRIVATE_IP"
        else
            fail "Could not detect a valid server IP for panel routing. Re-run with PUBLIC_IP=<your-server-ip>."
        fi
    fi

    REQ_NOFILE="${HAPROXY_NOFILE:-1048576}"
    if has_crlf "$REQ_NOFILE" || ! printf '%s\n' "$REQ_NOFILE" | awk 'NR==1 && $0 ~ /^[0-9]+$/ { ok=1 } NR>1 { ok=0 } END { exit !ok }'; then
        fail "HAPROXY_NOFILE must be a non-negative integer (got '${REQ_NOFILE}')."
    fi

    # Detect active existing proxy source (standalone or Swarm, HAProxy or legacy Traefik) to preserve operator settings.
    PREV_PROXY_KIND=""
    PREV_PROXY_NAME=""
    if docker container inspect dokploy-haproxy >/dev/null 2>&1; then
        PREV_PROXY_KIND="container"
        PREV_PROXY_NAME="dokploy-haproxy"
    elif docker container inspect dokploy-traefik >/dev/null 2>&1; then
        PREV_PROXY_KIND="container"
        PREV_PROXY_NAME="dokploy-traefik"
    elif docker service inspect dokploy-haproxy >/dev/null 2>&1; then
        PREV_PROXY_KIND="service"
        PREV_PROXY_NAME="dokploy-haproxy"
    elif docker service inspect dokploy-traefik >/dev/null 2>&1; then
        PREV_PROXY_KIND="service"
        PREV_PROXY_NAME="dokploy-traefik"
    fi

    # Preserve existing DOKPLOY_ENTRY_ALLOW_WEBHOOKS from live proxy when not explicitly overridden in env.
    if [ -z "${DOKPLOY_ENTRY_ALLOW_WEBHOOKS+x}" ] && [ -n "$PREV_PROXY_NAME" ]; then
        if [ "$PREV_PROXY_KIND" = "container" ]; then
            prev_wh="$(docker container inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$PREV_PROXY_NAME" 2>/dev/null | awk -F= '$1=="DOKPLOY_ENTRY_ALLOW_WEBHOOKS"{print $2; exit}' || true)"
        else
            prev_wh="$(docker service inspect --format '{{range .Spec.TaskTemplate.ContainerSpec.Env}}{{println .}}{{end}}' "$PREV_PROXY_NAME" 2>/dev/null | awk -F= '$1=="DOKPLOY_ENTRY_ALLOW_WEBHOOKS"{print $2; exit}' || true)"
        fi
        if [ -n "$prev_wh" ]; then
            DOKPLOY_ENTRY_ALLOW_WEBHOOKS="$prev_wh"
        fi
    fi
    case "$(printf '%s' "${DOKPLOY_ENTRY_ALLOW_WEBHOOKS:-false}" | tr '[:upper:]' '[:lower:]')" in
        1|true) ALLOW_WEBHOOKS="true" ;;
        *)      ALLOW_WEBHOOKS="false" ;;
    esac

    enable_tcp_bbr
    log "Server IP detected: public=${PUBLIC_IP} advertise=${ADVERTISE_ADDR}"

    # 1. Initialize Docker Swarm & overlay network
    swarm_state="$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null || echo inactive)"
    if [ "$swarm_state" != "active" ]; then
        live_restore="$(docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null || echo false)"
        if [ "$live_restore" = "true" ] && [ -f /etc/docker/daemon.json ]; then
            warn "Docker live-restore is enabled (incompatible with Swarm mode). Disabling live-restore in /etc/docker/daemon.json..."
            if command_exists python3; then
                python3 -c '
import json
p = "/etc/docker/daemon.json"
with open(p, "r") as f:
    d = json.load(f)
d["live-restore"] = False
with open(p, "w") as f:
    json.dump(d, f, indent=2)
    f.write("\n")
'
            else
                sed -i 's/"live-restore"[[:space:]]*:[[:space:]]*true/"live-restore": false/g' /etc/docker/daemon.json
            fi
            if command_exists systemctl; then
                systemctl restart docker
            elif command_exists rc-service; then
                rc-service docker restart
            elif command_exists service; then
                service docker restart
            fi
            d_wait=0
            while [ "$d_wait" -lt 30 ]; do
                if docker info >/dev/null 2>&1; then
                    break
                fi
                d_wait=$((d_wait + 1))
                sleep 1
            done
            docker info >/dev/null 2>&1 || fail "Docker daemon did not become ready after restarting to disable live-restore."
        fi
        log "Initializing Docker Swarm on ${ADVERTISE_ADDR}..."
        docker swarm init --advertise-addr "$ADVERTISE_ADDR" >/dev/null
    else
        ok "Docker Swarm already active."
    fi

    if ! docker network inspect dokploy-network >/dev/null 2>&1; then
        log "Creating dokploy-network overlay network..."
        docker network create --driver overlay --attachable dokploy-network >/dev/null
    else
        ok "dokploy-network already exists."
    fi

    # 2. Prepare directories & persistent secrets
    # Migrate legacy /etc/dokploy/traefik -> /etc/dokploy/haproxy on existing hosts
    if [ -d "${DOKPLOY_DIR}/traefik" ] && [ ! -e "$PROXY_DIR" ]; then
        log "Migrating ${DOKPLOY_DIR}/traefik -> ${PROXY_DIR}..."
        mv "${DOKPLOY_DIR}/traefik" "$PROXY_DIR"
    fi
    if [ -f "${PROXY_DIR}/traefik.yml" ] && [ ! -f "${PROXY_DIR}/haproxy.yml" ]; then
        mv "${PROXY_DIR}/traefik.yml" "${PROXY_DIR}/haproxy.yml"
        sed -i 's|/etc/dokploy/traefik/|/etc/dokploy/haproxy/|g' "${PROXY_DIR}/haproxy.yml"
    fi
    if [ -d "${DYNAMIC_DIR}/certificates" ]; then
        for cert_yml in "${DYNAMIC_DIR}/certificates"/*/certificate.yml; do
            [ -f "$cert_yml" ] || continue
            sed -i 's|/etc/dokploy/traefik/|/etc/dokploy/haproxy/|g' "$cert_yml"
        done
    fi
    mkdir -p \
        "$DOKPLOY_DIR" \
        "$PROXY_DIR" \
        "$DYNAMIC_DIR" \
        "${DYNAMIC_DIR}/certificates" \
        "${DOKPLOY_DIR}/logs" \
        "${DOKPLOY_DIR}/applications" \
        "${DOKPLOY_DIR}/compose" \
        "${DOKPLOY_DIR}/ssh" \
        "${DOKPLOY_DIR}/monitoring" \
        "${DOKPLOY_DIR}/registry" \
        "${DOKPLOY_DIR}/schedules" \
        "${DOKPLOY_DIR}/volume-backups"
    chmod 700 "$DOKPLOY_DIR"

    if [ ! -f "${DYNAMIC_DIR}/acme.json" ]; then
        touch "${DYNAMIC_DIR}/acme.json"
    fi
    chmod 600 "${DYNAMIC_DIR}/acme.json"

    if [ ! -s "$PG_PASS_FILE" ]; then
        if docker service inspect dokploy-postgres >/dev/null 2>&1; then
            # Recover password from legacy dokploy-postgres (env var, POSTGRES_PASSWORD_FILE, or existing Swarm secret) instead of breaking DB auth.
            legacy_pg_pass="$(docker service inspect --format '{{range .Spec.TaskTemplate.ContainerSpec.Env}}{{println .}}{{end}}' dokploy-postgres 2>/dev/null | awk -F= '$1=="POSTGRES_PASSWORD"{sub(/^POSTGRES_PASSWORD=/,""); print; exit}' || true)"
            if [ -z "$legacy_pg_pass" ]; then
                pg_cid="$(docker ps --filter "name=^/?dokploy-postgres\." -q 2>/dev/null | head -n 1 || true)"
                if [ -n "$pg_cid" ]; then
                    legacy_pg_pass="$(docker exec "$pg_cid" sh -c 'if [ -n "${POSTGRES_PASSWORD_FILE:-}" ] && [ -r "${POSTGRES_PASSWORD_FILE}" ]; then cat "${POSTGRES_PASSWORD_FILE}"; elif [ -r /run/secrets/dokploy_postgres_password ]; then cat /run/secrets/dokploy_postgres_password; elif [ -r /run/secrets/postgres_password ]; then cat /run/secrets/postgres_password; else printf "%s" "${POSTGRES_PASSWORD:-}"; fi' 2>/dev/null | tr -d '\r\n' || true)"
                fi
            fi
            if [ -n "$legacy_pg_pass" ]; then
                (umask 077 && printf '%s\n' "$legacy_pg_pass" > "$PG_PASS_FILE")
                chmod 600 "$PG_PASS_FILE"
                ok "Recovered existing PostgreSQL password into ${PG_PASS_FILE}."
            elif ! docker secret inspect dokploy_postgres_password >/dev/null 2>&1 && ! docker secret inspect postgres_password >/dev/null 2>&1; then
                fail "Existing dokploy-postgres service found without ${PG_PASS_FILE} or dokploy_postgres_password secret. Restore ${PG_PASS_FILE} and re-run."
            else
                fail "${PG_PASS_FILE} is missing while dokploy-postgres is running. Restore ${PG_PASS_FILE} (or ensure dokploy-postgres is running to recover it) and re-run."
            fi
        elif docker secret inspect dokploy_postgres_password >/dev/null 2>&1 || docker secret inspect postgres_password >/dev/null 2>&1 || docker volume inspect dokploy-postgres >/dev/null 2>&1; then
            fail "${PG_PASS_FILE} is missing while an existing dokploy-postgres volume or secret is present. Refusing to generate a mismatched password that would break database access. Restore ${PG_PASS_FILE} and re-run."
        else
            (umask 077 && rand_hex 24 > "$PG_PASS_FILE")
            chmod 600 "$PG_PASS_FILE"
        fi
    fi
    chmod 600 "$PG_PASS_FILE"

    if [ ! -s "$AUTH_SECRET_FILE" ]; then
        recovered_auth=""
        dokploy_cid="$(docker ps --filter "name=^/?dokploy\." -q 2>/dev/null | head -n 1 || true)"
        if [ -n "$dokploy_cid" ]; then
            recovered_auth="$(docker exec "$dokploy_cid" sh -c 'if [ -n "${BETTER_AUTH_SECRET_FILE:-}" ] && [ -r "${BETTER_AUTH_SECRET_FILE}" ]; then cat "${BETTER_AUTH_SECRET_FILE}"; elif [ -r /run/secrets/dokploy_better_auth_secret ]; then cat /run/secrets/dokploy_better_auth_secret; elif [ -r /run/secrets/dokploy_auth_secret ]; then cat /run/secrets/dokploy_auth_secret; else printf "%s" "${BETTER_AUTH_SECRET:-}"; fi' 2>/dev/null | tr -d '\r\n' || true)"
        fi
        if [ -z "$recovered_auth" ] && docker service inspect dokploy >/dev/null 2>&1; then
            recovered_auth="$(docker service inspect --format '{{range .Spec.TaskTemplate.ContainerSpec.Env}}{{println .}}{{end}}' dokploy 2>/dev/null | awk -F= '$1=="BETTER_AUTH_SECRET"{sub(/^BETTER_AUTH_SECRET=/,""); print; exit}' | tr -d '\r\n' || true)"
        fi
        if [ -n "$recovered_auth" ]; then
            (umask 077 && printf '%s\n' "$recovered_auth" > "$AUTH_SECRET_FILE")
            chmod 600 "$AUTH_SECRET_FILE"
            ok "Recovered existing auth secret into ${AUTH_SECRET_FILE}."
        elif docker secret inspect dokploy_better_auth_secret >/dev/null 2>&1 || docker secret inspect dokploy_auth_secret >/dev/null 2>&1; then
            fail "${AUTH_SECRET_FILE} is missing while an existing Dokploy auth secret is present. Refusing to generate a mismatched secret that would break Ghost Mode. Restore ${AUTH_SECRET_FILE} or remove the stale secret after stopping dokploy."
        else
            (umask 077 && rand_hex 32 > "$AUTH_SECRET_FILE")
            chmod 600 "$AUTH_SECRET_FILE"
        fi
    fi
    chmod 600 "$AUTH_SECRET_FILE"

    ENTRY_PATH_CHANGED=0
    ENTRY_PATH_GENERATED=0
    if [ -n "${DOKPLOY_ENTRY_PATH:-}" ]; then
        MAGIC_PATH="$(normalize_and_validate_entry_path "$DOKPLOY_ENTRY_PATH")"
        if [ -s "$ENTRY_PATH_FILE" ]; then
            OLD_PATH="$(tr -d '\r\n' < "$ENTRY_PATH_FILE")"
            if [ "$OLD_PATH" != "$MAGIC_PATH" ]; then
                ENTRY_PATH_CHANGED=1
                # Stage to a temporary 0600 file and only commit after images are ready and Swarm secret rotation succeeds.
                ENTRY_STAGE_FILE="$(umask 077 && mktemp "${ENTRY_PATH_FILE}.XXXXXX")"
                (umask 077 && printf '%s\n' "$MAGIC_PATH" > "$ENTRY_STAGE_FILE")
                chmod 600 "$ENTRY_STAGE_FILE"
            else
                ok "Keeping existing fixed secret entry path from ${ENTRY_PATH_FILE}."
            fi
        else
            # ENTRY_PATH_FILE was missing/empty; rotate any pre-existing dokploy_entry_path secret so file & secret stay in sync.
            ENTRY_PATH_CHANGED=1
            ENTRY_STAGE_FILE="$(umask 077 && mktemp "${ENTRY_PATH_FILE}.XXXXXX")"
            (umask 077 && printf '%s\n' "$MAGIC_PATH" > "$ENTRY_STAGE_FILE")
            chmod 600 "$ENTRY_STAGE_FILE"
        fi
    elif [ -s "$ENTRY_PATH_FILE" ]; then
        chmod 600 "$ENTRY_PATH_FILE"
        MAGIC_PATH="$(normalize_and_validate_entry_path "$(tr -d '\r\n' < "$ENTRY_PATH_FILE")")"
        ok "Reusing existing fixed secret entry path from ${ENTRY_PATH_FILE}."
        # Detect out-of-band edits to /etc/dokploy/entry-path vs the currently mounted Swarm secret.
        dokploy_cid="$(docker ps --filter "name=^/?dokploy\." -q 2>/dev/null | head -n 1 || true)"
        if [ -n "$dokploy_cid" ]; then
            live_secret_path="$(docker exec "$dokploy_cid" cat /run/secrets/dokploy_entry_path 2>/dev/null | tr -d '\r\n' || true)"
            if [ -n "$live_secret_path" ] && [ "$live_secret_path" != "$MAGIC_PATH" ]; then
                warn "Detected drift between ${ENTRY_PATH_FILE} and Swarm secret dokploy_entry_path; rotating secret to match file."
                ENTRY_PATH_CHANGED=1
            fi
        fi
    else
        MAGIC_PATH="$(rand_magic_path)"
        ENTRY_PATH_CHANGED=1
        ENTRY_PATH_GENERATED=1
        ENTRY_STAGE_FILE="$(umask 077 && mktemp "${ENTRY_PATH_FILE}.XXXXXX")"
        (umask 077 && printf '%s\n' "$MAGIC_PATH" > "$ENTRY_STAGE_FILE")
        chmod 600 "$ENTRY_STAGE_FILE"
    fi

    # 3. Write default HAProxy config + IP stealth entry router
    if [ ! -f "${PROXY_DIR}/haproxy.yml" ]; then
        cat > "${PROXY_DIR}/haproxy.yml" <<'EOF'
providers:
  swarm:
    exposedByDefault: false
    watch: true
  docker:
    exposedByDefault: false
    watch: true
    network: dokploy-network
  file:
    directory: /etc/dokploy/haproxy/dynamic
    watch: true
entryPoints:
  web:
    address: ":80"
  websecure:
    address: ":443"
    http3:
      advertisedPort: 443
    http:
      tls:
        certResolver: letsencrypt
api:
  insecure: false
certificatesResolvers:
  letsencrypt:
    acme:
      email: ""
      storage: /etc/dokploy/haproxy/dynamic/acme.json
      httpChallenge:
        entryPoint: web
EOF
    fi

    if [ ! -f "${DYNAMIC_DIR}/middlewares.yml" ]; then
        cat > "${DYNAMIC_DIR}/middlewares.yml" <<'EOF'
http:
  middlewares:
    redirect-to-https:
      redirectScheme:
        scheme: https
        permanent: true
EOF
    fi

    case "$(printf '%s' "${DOKPLOY_CLOUDFLARE_MODE:-false}" | tr '[:upper:]' '[:lower:]')" in
        1|true)
            if [ ! -f "${DYNAMIC_DIR}/haproxy-tuning.yml" ]; then
                cf_lock="false"
                case "$(printf '%s' "${DOKPLOY_CLOUDFLARE_ORIGIN_LOCK:-false}" | tr '[:upper:]' '[:lower:]')" in
                    1|true) cf_lock="true" ;;
                esac
                cat > "${DYNAMIC_DIR}/haproxy-tuning.yml" <<EOF
cloudflareMode: true
cloudflareOriginLock: ${cf_lock}
timeoutClient: 100s
timeoutServer: 100s
timeoutHttpKeepAlive: 65s
EOF
                chmod 644 "${DYNAMIC_DIR}/haproxy-tuning.yml"
                ok "Bootstrapped Cloudflare Proxy Mode in ${DYNAMIC_DIR}/haproxy-tuning.yml (originLock=${cf_lock})."
            fi
            ;;
    esac

    # Route direct server IP traffic on port 80 through HAProxy's Edge Ghost Mode,
    # which silently drops unauthorized requests with 0 bytes and forwards only /<MAGIC_PATH>
    # or sessions carrying the signed gate cookie to Dokploy. Hosted project domains are unaffected.
    ENTRY_RULE="Host(\`$(format_host_literal "$PUBLIC_IP")\`)"
    if [ -n "$PRIVATE_IP" ] && [ "$PRIVATE_IP" != "$PUBLIC_IP" ]; then
        ENTRY_RULE="${ENTRY_RULE} || Host(\`$(format_host_literal "$PRIVATE_IP")\`)"
    fi

    ENTRY_YML_TMP="$(mktemp "${DYNAMIC_DIR}/dokploy-entry.yml.XXXXXX")"
    cat > "$ENTRY_YML_TMP" <<EOF
# managed-by: dokploy-haproxy-installer
http:
  routers:
    dokploy-ip-entry:
      rule: "${ENTRY_RULE}"
      entryPoints:
        - web
      service: dokploy-entry-service
      priority: 100000
  services:
    dokploy-entry-service:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: "http://dokploy:3000"
EOF
    chmod 644 "$ENTRY_YML_TMP"
    mv -f "$ENTRY_YML_TMP" "${DYNAMIC_DIR}/dokploy-entry.yml"
    ENTRY_YML_TMP=""

    # 4. Pull (or fallback-build) images and preflight container limits BEFORE rotating secrets or removing live services
    pull_or_build_images

    # Preflight container RLIMIT_NOFILE and network-namespace sysctls BEFORE removing any running proxy
    # so restricted hosts (low fs.nr_open, LXC, rootless Docker) degrade gracefully without causing downtime.
    PROBE_NOFILE=""
    probe_target="$REQ_NOFILE"
    if [ "$probe_target" -gt 0 ] 2>/dev/null; then
        nr_open="$(cat /proc/sys/fs/nr_open 2>/dev/null || true)"
        if ! has_crlf "$nr_open" && printf '%s\n' "$nr_open" | awk 'NR==1 && $0 ~ /^[0-9]+$/ && $0+0 > 0 { ok=1 } NR>1 { ok=0 } END { exit !ok }'; then
            if [ "$probe_target" -gt "$nr_open" ] 2>/dev/null; then
                probe_target="$nr_open"
            fi
        fi
        for cand in "$probe_target" 524288 262144 65536; do
            if [ "$cand" -gt "$probe_target" ] 2>/dev/null; then
                continue
            fi
            if docker run --rm --entrypoint /bin/true --ulimit "nofile=${cand}:${cand}" "$HAPROXY_IMAGE_FULL" >/dev/null 2>&1; then
                PROBE_NOFILE="${cand}"
                break
            fi
        done
        if [ -z "$PROBE_NOFILE" ]; then
            warn "Container daemon rejected elevated nofile ulimit; inheriting Docker default (HAProxy will auto-size maxconn)."
        elif [ "$PROBE_NOFILE" != "$REQ_NOFILE" ]; then
            warn "Clamped local HAProxy nofile ulimit to ${PROBE_NOFILE} to fit host/daemon limits."
        fi
    fi

    # Probe namespaced Linux network sysctls (which Docker resets per container netns instead of inheriting host sysctl).
    PROBE_SYSCTL_PORT_RANGE=""
    if [ "${DOKPLOY_SKIP_SYSCTL:-0}" != "1" ]; then
        host_ports="$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null | tr '\t' ' ' | sed 's/  */ /g; s/^ //; s/ $//' || true)"
        case "$host_ports" in
            "32768 60999"|"") PROBE_SYSCTL_PORT_RANGE="16384 65535" ;;
            *)                PROBE_SYSCTL_PORT_RANGE="$host_ports" ;;
        esac
    fi

    # Capture any user-configured proxy env vars & extra published ports (e.g. :8080 dashboard, ACME DNS credentials)
    # BEFORE recreating dokploy-haproxy so idempotent re-runs & Traefik migrations never discard operator settings.
    PRESERVED_PROXY_PORTS=""
    if [ -n "$PREV_PROXY_NAME" ]; then
        PRESERVED_PROXY_ENV_FILE="$(umask 077 && mktemp /tmp/dokploy-proxy-env.XXXXXX)"
        BASE_PROXY_ENV_FILE="$(umask 077 && mktemp /tmp/dokploy-proxy-base-env.XXXXXX)"
        RS_CHAR="$(printf '\036')"
        if [ "$PREV_PROXY_KIND" = "container" ]; then
            old_img="$(docker container inspect --format '{{.Image}}' "$PREV_PROXY_NAME" 2>/dev/null || true)"
            if [ -n "$old_img" ]; then
                docker image inspect --format "{{range .Config.Env}}{{.}}${RS_CHAR}{{end}}" "$old_img" > "$BASE_PROXY_ENV_FILE" 2>/dev/null || true
            fi
            docker container inspect --format "{{range .Config.Env}}{{.}}${RS_CHAR}{{end}}" "$PREV_PROXY_NAME" 2>/dev/null | \
                filter_preserved_env "$BASE_PROXY_ENV_FILE" > "$PRESERVED_PROXY_ENV_FILE" || true
            PRESERVED_PROXY_PORTS="$(docker container inspect --format '{{range $p, $conf := .HostConfig.PortBindings}}{{range $conf}}{{if .HostPort}}{{.HostIp}}|{{.HostPort}}|{{$p}}{{"\n"}}{{end}}{{end}}{{end}}' "$PREV_PROXY_NAME" 2>/dev/null | \
                format_preserved_ports || true)"
        else
            old_img="$(docker service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "$PREV_PROXY_NAME" 2>/dev/null || true)"
            if [ -n "$old_img" ]; then
                docker image inspect --format "{{range .Config.Env}}{{.}}${RS_CHAR}{{end}}" "$old_img" > "$BASE_PROXY_ENV_FILE" 2>/dev/null || true
            fi
            docker service inspect --format "{{range .Spec.TaskTemplate.ContainerSpec.Env}}{{.}}${RS_CHAR}{{end}}" "$PREV_PROXY_NAME" 2>/dev/null | \
                filter_preserved_env "$BASE_PROXY_ENV_FILE" > "$PRESERVED_PROXY_ENV_FILE" || true
            PRESERVED_PROXY_PORTS="$(docker service inspect --format '{{range .Spec.EndpointSpec.Ports}}{{if .PublishedPort}}|{{.PublishedPort}}|{{.TargetPort}}/{{if .Protocol}}{{.Protocol}}{{else}}tcp{{end}}{{"\n"}}{{end}}{{end}}' "$PREV_PROXY_NAME" 2>/dev/null | \
                format_preserved_ports || true)"
        fi
    fi

    # Build validated docker run argument list cleanly via POSIX positional parameters (preserves spaces in port range).
    set -- \
        --name dokploy-haproxy \
        --restart unless-stopped \
        --network dokploy-network \
        --network-alias dokploy-haproxy \
        --network-alias dokploy-traefik \
        -e "DOKPLOY_ENTRY_ALLOW_WEBHOOKS=${ALLOW_WEBHOOKS}" \
        -p 80:80/tcp \
        -p 443:443/tcp \
        -p 443:443/udp \
        -v "${PROXY_DIR}/haproxy.yml:/etc/haproxy/haproxy.yml:ro" \
        -v "${DYNAMIC_DIR}:/etc/dokploy/haproxy/dynamic" \
        -v "${ENTRY_PATH_FILE}:/etc/dokploy/entry-path:ro" \
        -v "${AUTH_SECRET_FILE}:/etc/dokploy/.better_auth_secret:ro" \
        -v /var/run/docker.sock:/var/run/docker.sock
    if [ -n "$PRESERVED_PROXY_ENV_FILE" ] && [ -s "$PRESERVED_PROXY_ENV_FILE" ]; then
        set -- --env-file "$PRESERVED_PROXY_ENV_FILE" "$@"
    fi
    if [ -n "$PRESERVED_PROXY_PORTS" ]; then
        old_ifs="$IFS"
        nl="$(printf '\n_')"
        IFS="${nl%_}"
        set -f
        for port_spec in $PRESERVED_PROXY_PORTS; do
            [ -n "$port_spec" ] && set -- -p "$port_spec" "$@"
        done
        set +f
        IFS="$old_ifs"
    fi
    if [ -n "$PROBE_NOFILE" ]; then
        set -- --ulimit "nofile=${PROBE_NOFILE}:${PROBE_NOFILE}" "$@"
    fi
    if [ "${DOKPLOY_SKIP_SYSCTL:-0}" != "1" ]; then
        tw_reuse_val=""
        if [ "$(sysctl -n net.ipv4.tcp_timestamps 2>/dev/null || true)" = "1" ]; then
            tw_reuse_val="1"
        fi
        for kv in \
            "net.core.somaxconn=65535" \
            "net.ipv4.tcp_syncookies=1" \
            "net.ipv4.tcp_max_syn_backlog=65535" \
            "net.ipv4.tcp_fastopen=3" \
            "net.ipv4.tcp_slow_start_after_idle=0"; do
            if docker run --rm --entrypoint /bin/true --sysctl "$kv" "$HAPROXY_IMAGE_FULL" >/dev/null 2>&1; then
                set -- --sysctl "$kv" "$@"
            fi
        done
        if [ -n "$tw_reuse_val" ] && docker run --rm --entrypoint /bin/true --sysctl "net.ipv4.tcp_tw_reuse=${tw_reuse_val}" "$HAPROXY_IMAGE_FULL" >/dev/null 2>&1; then
            set -- --sysctl "net.ipv4.tcp_tw_reuse=${tw_reuse_val}" "$@"
        fi
        if [ -n "$PROBE_SYSCTL_PORT_RANGE" ] && docker run --rm --entrypoint /bin/true --sysctl "net.ipv4.ip_local_port_range=${PROBE_SYSCTL_PORT_RANGE}" "$HAPROXY_IMAGE_FULL" >/dev/null 2>&1; then
            set -- --sysctl "net.ipv4.ip_local_port_range=${PROBE_SYSCTL_PORT_RANGE}" "$@"
        fi
    fi

    # 5. Ensure base Docker secrets & deploy PostgreSQL (internal only, Docker secret password)
    ensure_docker_secret "dokploy_postgres_password" "$PG_PASS_FILE"
    ensure_docker_secret "dokploy_better_auth_secret" "$AUTH_SECRET_FILE"

    if ! docker service inspect dokploy-postgres >/dev/null 2>&1; then
        log "Starting dokploy-postgres service..."
        docker service create \
            --name dokploy-postgres \
            --constraint 'node.role==manager' \
            --network dokploy-network \
            --env POSTGRES_USER=dokploy \
            --env POSTGRES_DB=dokploy \
            --env POSTGRES_PASSWORD_FILE=/run/secrets/dokploy_postgres_password \
            --secret dokploy_postgres_password \
            --mount type=volume,source=dokploy-postgres,target=/var/lib/postgresql/data \
            postgres:16 >/dev/null
    else
        ok "dokploy-postgres service already running."
    fi

    # Ensure ENTRY_PATH_FILE exists as a regular 0600 file before bind-mounting into dokploy-haproxy.
    ENTRY_FILE_CREATED_FRESH=0
    if [ ! -f "$ENTRY_PATH_FILE" ] && [ -n "$ENTRY_STAGE_FILE" ]; then
        (umask 077 && cat "$ENTRY_STAGE_FILE" > "$ENTRY_PATH_FILE")
        chmod 600 "$ENTRY_PATH_FILE"
        ENTRY_FILE_CREATED_FRESH=1
    fi

    # 6. Deploy HAProxy 3.5 standalone reverse proxy (ports 80/443/443udp), preserving extra user networks with rollback
    SYSTEM_NET_IDS=""
    for sys_net in dokploy-network ingress docker_gwbridge bridge host none; do
        sys_id="$(docker network inspect --format '{{.Id}}' "$sys_net" 2>/dev/null || true)"
        [ -n "$sys_id" ] && SYSTEM_NET_IDS="${SYSTEM_NET_IDS} ${sys_id}"
    done
    RAW_EXTRA_NETS=""
    SWARM_PROXY_REMOVED=0
    if docker service inspect dokploy-traefik >/dev/null 2>&1; then
        RAW_EXTRA_NETS="${RAW_EXTRA_NETS} $(docker service inspect --format '{{range .Spec.TaskTemplate.Networks}}{{.Target}} {{end}}' dokploy-traefik 2>/dev/null || true)"
        for cid in $(docker ps --filter "name=^/?dokploy-traefik\." -q 2>/dev/null || true); do
            RAW_EXTRA_NETS="${RAW_EXTRA_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null || true)"
        done
        log "Removing legacy dokploy-traefik Swarm service..."
        docker service rm dokploy-traefik >/dev/null 2>&1 || true
        SWARM_PROXY_REMOVED=1
    fi
    if docker service inspect dokploy-haproxy >/dev/null 2>&1; then
        RAW_EXTRA_NETS="${RAW_EXTRA_NETS} $(docker service inspect --format '{{range .Spec.TaskTemplate.Networks}}{{.Target}} {{end}}' dokploy-haproxy 2>/dev/null || true)"
        for cid in $(docker ps --filter "name=^/?dokploy-haproxy\." -q 2>/dev/null || true); do
            RAW_EXTRA_NETS="${RAW_EXTRA_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null || true)"
        done
        log "Removing existing dokploy-haproxy Swarm service..."
        docker service rm dokploy-haproxy >/dev/null 2>&1 || true
        SWARM_PROXY_REMOVED=1
    fi
    if [ "$SWARM_PROXY_REMOVED" -eq 1 ]; then
        w=0
        while [ "$w" -lt 20 ]; do
            if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -Eq '^(dokploy-traefik|dokploy-haproxy)\.'; then
                break
            fi
            w=$((w + 1))
            sleep 1
        done
    fi

    PROXY_PREV_RENAMED=0
    PREV_PROXY_RESTORE_NAME=""
    PREV_PROXY_BACKUP_NAME=""
    HAS_STANDALONE_HAPROXY=0
    if docker ps -a --format '{{.Names}}' | grep -qx 'dokploy-haproxy'; then
        HAS_STANDALONE_HAPROXY=1
    fi
    if docker ps -a --format '{{.Names}}' | grep -qx 'dokploy-traefik'; then
        RAW_EXTRA_NETS="${RAW_EXTRA_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{if ne $k "dokploy-network"}}{{$k}}|{{if $v.IPAMConfig}}{{$v.IPAMConfig.IPv4Address}}{{end}} {{end}}{{end}}' dokploy-traefik 2>/dev/null || true)"
        if [ "$HAS_STANDALONE_HAPROXY" -eq 0 ]; then
            log "Migrating legacy dokploy-traefik container to dokploy-haproxy (keeping previous for rollback)..."
            docker rm -f dokploy-traefik-previous >/dev/null 2>&1 || true
            docker stop dokploy-traefik >/dev/null 2>&1 || true
            if docker rename dokploy-traefik dokploy-traefik-previous >/dev/null 2>&1; then
                PROXY_PREV_RENAMED=1
                PREV_PROXY_RESTORE_NAME="dokploy-traefik"
                PREV_PROXY_BACKUP_NAME="dokploy-traefik-previous"
            else
                docker rm -f dokploy-traefik >/dev/null 2>&1 || true
            fi
        else
            log "Removing legacy dokploy-traefik container..."
            docker rm -f dokploy-traefik >/dev/null 2>&1 || true
        fi
    fi
    if [ "$HAS_STANDALONE_HAPROXY" -eq 1 ]; then
        # Preserve any additional user project networks (and static IPv4 addresses) attached to the standalone proxy before recreating it.
        RAW_EXTRA_NETS="${RAW_EXTRA_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{if ne $k "dokploy-network"}}{{$k}}|{{if $v.IPAMConfig}}{{$v.IPAMConfig.IPv4Address}}{{end}} {{end}}{{end}}' dokploy-haproxy 2>/dev/null || true)"
        log "Recreating dokploy-haproxy container with ${HAPROXY_IMAGE_FULL} (keeping previous for rollback)..."
        docker rm -f dokploy-haproxy-previous >/dev/null 2>&1 || true
        docker stop dokploy-haproxy >/dev/null 2>&1 || true
        if docker rename dokploy-haproxy dokploy-haproxy-previous >/dev/null 2>&1; then
            PROXY_PREV_RENAMED=1
            PREV_PROXY_RESTORE_NAME="dokploy-haproxy"
            PREV_PROXY_BACKUP_NAME="dokploy-haproxy-previous"
        else
            docker rm -f dokploy-haproxy >/dev/null 2>&1 || true
        fi
    fi

    # Deduplicate extra networks by canonical network ID so name+ID references are never attached twice,
    # preserving any configured static IPv4 address (e.g. isolated gateway-edge 10.120.52.2).
    EXTRA_PROXY_NETS=""
    SEEN_NET_IDS=" ${SYSTEM_NET_IDS} "
    set -f
    for cand_spec in $RAW_EXTRA_NETS; do
        cand_net="${cand_spec%%|*}"
        case "$cand_spec" in
            *\|*) cand_ip="${cand_spec#*|}" ;;
            *)    cand_ip="" ;;
        esac
        case "$cand_net" in
            ""|dokploy-network|ingress|docker_gwbridge|bridge|host|none) continue ;;
        esac
        if [ -n "$cand_ip" ]; then
            if ! printf '%s\n' "$cand_ip" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
                cand_ip=""
            fi
        fi
        canon_id="$(docker network inspect --format '{{.Id}}' "$cand_net" 2>/dev/null || true)"
        [ -n "$canon_id" ] || continue
        case "$SEEN_NET_IDS" in
            *" ${canon_id} "*) continue ;;
        esac
        SEEN_NET_IDS="${SEEN_NET_IDS}${canon_id} "
        if [ -z "$EXTRA_PROXY_NETS" ]; then
            EXTRA_PROXY_NETS="${cand_net}|${cand_ip}"
        else
            EXTRA_PROXY_NETS="${EXTRA_PROXY_NETS}
${cand_net}|${cand_ip}"
        fi
    done
    set +f

    rollback_proxy() {
        if [ "$PROXY_PREV_RENAMED" -eq 1 ] && [ -n "$PREV_PROXY_BACKUP_NAME" ]; then
            warn "New dokploy-haproxy failed health check; restoring previous ${PREV_PROXY_RESTORE_NAME} container..."
            docker rm -f dokploy-haproxy >/dev/null 2>&1 || true
            docker rename "$PREV_PROXY_BACKUP_NAME" "$PREV_PROXY_RESTORE_NAME" >/dev/null 2>&1 || true
            docker start "$PREV_PROXY_RESTORE_NAME" >/dev/null 2>&1 || true
        fi
    }

    log "Starting dokploy-haproxy (HAProxy 3.5 with Edge Ghost Mode)..."
    if ! docker run -d "$@" "$HAPROXY_IMAGE_FULL" >/dev/null; then
        rollback_proxy
        fail "Failed to start dokploy-haproxy (${HAPROXY_IMAGE_FULL})."
    fi

    # Verify the new proxy stays alive across initial startup before discarding the rollback container.
    sleep 3
    proxy_running="$(docker container inspect -f '{{.State.Running}}' dokploy-haproxy 2>/dev/null || echo false)"
    proxy_restarts="$(docker container inspect -f '{{.RestartCount}}' dokploy-haproxy 2>/dev/null || echo 1)"
    if [ "$proxy_running" != "true" ] || [ "$proxy_restarts" != "0" ]; then
        rollback_proxy
        fail "New dokploy-haproxy exited or crashed immediately after start (running=${proxy_running}, restarts=${proxy_restarts})."
    fi
    if [ "$PROXY_PREV_RENAMED" -eq 1 ] && [ -n "$PREV_PROXY_BACKUP_NAME" ]; then
        docker rm -f "$PREV_PROXY_BACKUP_NAME" >/dev/null 2>&1 || true
    fi

    if [ -n "$EXTRA_PROXY_NETS" ]; then
        printf '%s\n' "$EXTRA_PROXY_NETS" | while IFS='|' read -r net_name net_ip; do
            [ -n "$net_name" ] || continue
            if [ -n "$net_ip" ]; then
                log "Re-attaching preserved network '${net_name}' (static IP ${net_ip}) to dokploy-haproxy..."
                docker network connect --ip "$net_ip" "$net_name" dokploy-haproxy >/dev/null 2>&1 || warn "Could not re-attach network '${net_name}' with static IP ${net_ip}."
            else
                log "Re-attaching preserved network '${net_name}' to dokploy-haproxy..."
                docker network connect "$net_name" dokploy-haproxy >/dev/null 2>&1 || warn "Could not re-attach network '${net_name}'."
            fi
        done
    fi

    # 7. Rotate dokploy_entry_path secret & update /etc/dokploy/entry-path in-place AFTER dokploy-haproxy is verified running
    if [ "$ENTRY_PATH_CHANGED" -eq 1 ] && docker secret inspect dokploy_entry_path >/dev/null 2>&1; then
        log "Updating dokploy_entry_path secret..."
        if docker service inspect dokploy >/dev/null 2>&1; then
            docker service rm dokploy >/dev/null 2>&1 || true
        fi
        rm_ok=0
        r=0
        while [ "$r" -lt 15 ]; do
            if docker secret rm dokploy_entry_path >/dev/null 2>&1; then
                rm_ok=1
                break
            fi
            r=$((r + 1))
            sleep 1
        done
        if [ "$rm_ok" -ne 1 ]; then
            fail "Could not rotate Docker secret dokploy_entry_path (still in use). Wait a few seconds and re-run."
        fi
    fi
    if [ -n "$ENTRY_STAGE_FILE" ]; then
        if ! ensure_docker_secret "dokploy_entry_path" "$ENTRY_STAGE_FILE"; then
            fail "Failed to create Docker secret dokploy_entry_path."
        fi
        # Update in-place to preserve the bind-mounted inode already attached to dokploy-haproxy.
        (umask 077 && cat "$ENTRY_STAGE_FILE" > "$ENTRY_PATH_FILE")
        chmod 600 "$ENTRY_PATH_FILE"
        rm -f "$ENTRY_STAGE_FILE"
        ENTRY_STAGE_FILE=""
        if [ "$ENTRY_FILE_CREATED_FRESH" -eq 0 ]; then
            docker kill --signal=HUP dokploy-haproxy >/dev/null 2>&1 || true
        fi
        if [ "$ENTRY_PATH_GENERATED" -eq 1 ]; then
            ok "Generated new fixed secret entry path (saved in ${ENTRY_PATH_FILE})."
        fi
    else
        ensure_docker_secret "dokploy_entry_path" "$ENTRY_PATH_FILE"
    fi

    # 8. Deploy Dokploy panel (internal only — NO public port 3000 exposed!)
    if docker service inspect dokploy >/dev/null 2>&1; then
        log "Updating existing dokploy service to ${DOKPLOY_IMAGE}..."
        docker service rm dokploy >/dev/null 2>&1 || true
        dw=0
        while [ "$dw" -lt 25 ]; do
            if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -Eq '^dokploy\.'; then
                break
            fi
            dw=$((dw + 1))
            sleep 1
        done
    fi

    DOKPLOY_IMAGE_EFFECTIVE_REPO="$(strip_image_ref "$DOKPLOY_IMAGE")"
    log "Starting dokploy service (internal-only, guarded by Stealth Entry Gate)..."
    set -- \
        --name dokploy \
        --replicas 1 \
        --constraint 'node.role==manager' \
        --network dokploy-network \
        --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock \
        --mount type=bind,source="${DOKPLOY_DIR}",target=/etc/dokploy \
        --mount type=volume,source=dokploy-docker-config,target=/root/.docker \
        --secret dokploy_postgres_password \
        --secret dokploy_better_auth_secret \
        --secret dokploy_entry_path \
        --env NODE_ENV=production \
        --env PORT=3000 \
        --env ADVERTISE_ADDR="${ADVERTISE_ADDR}" \
        --env DOKPLOY_PUBLIC_IP="${PUBLIC_IP}" \
        --env DOKPLOY_PRIVATE_IP="${PRIVATE_IP}" \
        --env DOKPLOY_PROXY_ENGINE=haproxy \
        --env DOKPLOY_SKIP_SYSCTL="${DOKPLOY_SKIP_SYSCTL:-0}" \
        --env DOKPLOY_IMAGE="${DOKPLOY_IMAGE_EFFECTIVE_REPO}" \
        --env POSTGRES_PASSWORD_FILE=/run/secrets/dokploy_postgres_password \
        --env BETTER_AUTH_SECRET_FILE=/run/secrets/dokploy_better_auth_secret \
        --env DOKPLOY_ENTRY_PATH_FILE=/run/secrets/dokploy_entry_path \
        --env DOKPLOY_ENTRY_ALLOW_WEBHOOKS="${ALLOW_WEBHOOKS}"
    if [ "$HAPROXY_IMAGE_EXPLICIT" -eq 1 ]; then
        set -- "$@" --env HAPROXY_IMAGE_FULL="${HAPROXY_IMAGE_FULL}"
    fi
    if [ "$HAPROXY_NOFILE_EXPLICIT" -eq 1 ] || [ "${PROBE_NOFILE:-0}" != "$REQ_NOFILE" ]; then
        set -- "$@" --env HAPROXY_NOFILE="${PROBE_NOFILE:-0}"
    fi
    docker service create "$@" "$DOKPLOY_IMAGE" >/dev/null

    # 9. Wait for Dokploy + HAProxy end-to-end readiness (bounded timeouts)
    log "Waiting for Dokploy + HAProxy to initialize database and come online..."
    URL_HOST="$(format_host_literal "$PUBLIC_IP")"
    ready=0
    i=0
    while [ "$i" -lt 45 ]; do
        # Verify both HAProxy worker readiness and end-to-end panel entry redirect.
        # Pass magic URL via curl stdin config (-K -) so MAGIC_PATH never appears in /proc/<pid>/cmdline.
        if docker exec dokploy-haproxy dokploy-haproxy-ctrl --healthcheck >/dev/null 2>&1; then
            code="$(printf 'url = "http://127.0.0.1/%s"\n' "$MAGIC_PATH" | curl -s --connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code}' -H "Host: ${URL_HOST}" -K - 2>/dev/null || true)"
            code="${code:-000}"
            if [ "$code" = "302" ]; then
                ready=1
                break
            fi
        fi
        i=$((i + 1))
        sleep 2
    done

    root_code="$(curl -s --connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code}' -H "Host: ${URL_HOST}" "http://127.0.0.1/" 2>/dev/null || true)"
    root_code="${root_code:-000}"

    printf '\n'
    printf '======================================================================\n'
    if [ "$ready" -eq 1 ]; then
        ok "Dokploy + HAProxy 3.5 is UP and READY!"
    else
        warn "Services were started and are still finishing migrations."
        warn "Check logs with: docker service logs -f dokploy"
    fi
    printf '======================================================================\n'
    root_status="HTTP ${root_code}"
    if [ "$root_code" = "000" ]; then
        root_status="SILENT-DROP (0 bytes — server looks completely offline to scanners)"
    fi
    printf '  Fixed Secret Login URL : \033[1;32mhttp://%s/%s\033[0m\n' "$URL_HOST" "$MAGIC_PATH"
    printf '  Unauthorized Traffic   : %s\n' "$root_status"
    printf '  Port 3000 Exposure     : CLOSED (internal dokploy-network only)\n'
    printf '  TLS Unknown SNI (:443) : STRICT-SNI REJECT (0 certs exposed)\n'
    printf '  Reverse Proxy Engine   : %s (HTTP/2, HTTP/3 QUIC, Gzip)\n' "$HAPROXY_IMAGE_FULL"
    printf '  Saved Entry Path File  : %s (chmod 600)\n' "$ENTRY_PATH_FILE"
    printf '======================================================================\n'
    printf '  Keep your secret URL safe. To view it later, run:\n'
    printf '    sudo cat %s\n' "$ENTRY_PATH_FILE"
    printf '======================================================================\n\n'
}

main "$@"
