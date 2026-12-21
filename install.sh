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
#   DOKPLOY_SKIP_SYSCTL  Set to 1 to leave Linux network settings untouched.
#   DOKPLOY_FORCE_SYSCTL Set to 1 to reapply an unchanged network profile.
#   HAPROXY_NOFILE       Override HAProxy RLIMIT_NOFILE target (default: 1048576; 0 = inherit daemon default).
#   ADVERTISE_ADDR       Override Docker Swarm / server IP address.
#   DOKPLOY_IMAGE        Override panel image (default: ghcr.io/jawaddepp/dokploy-haproxy/panel:latest)
#   HAPROXY_IMAGE_FULL   Override HAProxy image (default: ghcr.io/jawaddepp/dokploy-haproxy/proxy:3.5.1)
# ==============================================================================

REPO_URL="${DOKPLOY_REPO_URL:-https://github.com/jawaddepp/dokploy-haproxy.git}"
DOKPLOY_IMAGE_REPO="${DOKPLOY_IMAGE_REPO:-ghcr.io/jawaddepp/dokploy-haproxy/panel}"
DOKPLOY_IMAGE_TAG="${DOKPLOY_IMAGE_TAG:-latest}"
DOKPLOY_IMAGE="${DOKPLOY_IMAGE:-${DOKPLOY_IMAGE_REPO}:${DOKPLOY_IMAGE_TAG}}"
HAPROXY_IMAGE_FULL="${HAPROXY_IMAGE_FULL:-ghcr.io/jawaddepp/dokploy-haproxy/proxy:3.5.1}"

DOKPLOY_DIR="/etc/dokploy"
TRAEFIK_DIR="${DOKPLOY_DIR}/traefik"
DYNAMIC_DIR="${TRAEFIK_DIR}/dynamic"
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
    if command_exists openssl; then
        openssl rand -hex "$bytes"
    elif [ -r /dev/urandom ]; then
        od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
    else
        fail "Neither openssl nor /dev/urandom is available to generate secure secrets."
    fi
}

rand_magic_path() {
    if command_exists openssl; then
        openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c 24
    elif [ -r /dev/urandom ]; then
        LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
    else
        fail "Cannot generate random magic entry path."
    fi
}

normalize_and_validate_entry_path() {
    raw="$1"
    cleaned="$(printf '%s' "$raw" | sed 's:^/*::; s:/*$::')"
    LC_ALL=C
    case "$cleaned" in
        *[!A-Za-z0-9._~-]*|"")
            fail "DOKPLOY_ENTRY_PATH must contain only [A-Za-z0-9._~-] characters (no slashes or spaces)."
            ;;
    esac
    len="$(printf '%s' "$cleaned" | wc -c | tr -d ' ')"
    if [ "$len" -lt 8 ] || [ "$len" -gt 128 ]; then
        fail "DOKPLOY_ENTRY_PATH must be between 8 and 128 characters long (got ${len})."
    fi
    lower="$(printf '%s' "$cleaned" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
    case "$lower" in
        api|assets|dashboard|register|login|logout|swagger|invitation|accept-invitation|reset-password|send-reset-password|sign-in-requirement|ownership-transfer|drawer-logs|docker-container-logs|docker-container-terminal|docker-stats|terminal|listen-deployment|sandbox-exec|.well-known)
            fail "DOKPLOY_ENTRY_PATH '${cleaned}' is a reserved route name. Choose another value."
            ;;
    esac
    printf '%s' "$cleaned"
}

is_valid_ip() {
    val="$1"
    if [ -z "$val" ]; then
        return 1
    fi
    # Reject embedded CR/LF so multiline input can never fool line-oriented validators.
    nl="$(printf '\n_')"
    nl="${nl%_}"
    cr="$(printf '\r')"
    case "$val" in
        *"$nl"*|*"$cr"*) return 1 ;;
    esac
    # Strict IPv4 validation (four 0..255 octets)
    if printf '%s\n' "$val" | awk -F. 'NF==4 { for(i=1;i<=4;i++){ if($i !~ /^[0-9]+$/ || $i+0 < 0 || $i+0 > 255) exit 1 } exit 0 } { exit 1 }'; then
        return 0
    fi
    # Strict IPv6 literal validation (hex digits + colons, at least one hex digit, no ":::", at most one "::")
    case "$val" in
        *:*:*)
            case "$val" in
                *[!0-9a-fA-F:]*|*:::*) return 1 ;;
                *[0-9a-fA-F]*)
                    # Reject more than one "::" compression group
                    rest="${val#*::}"
                    if [ "$rest" != "$val" ]; then
                        case "$rest" in
                            *::*) return 1 ;;
                        esac
                    fi
                    return 0
                    ;;
                *) return 1 ;;
            esac
            ;;
    esac
    return 1
}

is_valid_advertise_addr() {
    val="$1"
    if [ -z "$val" ]; then
        return 1
    fi
    if is_valid_ip "$val"; then
        return 0
    fi
    # Accept [ipv6]:port or ipv4:port forms supported by docker swarm init
    case "$val" in
        \[*\]:*)
            ip_part="${val#\[}"
            ip_part="${ip_part%\]:*}"
            port_part="${val##*\]:}"
            if is_valid_ip "$ip_part" && printf '%s\n' "$port_part" | awk '$0 ~ /^[0-9]+$/ && $0+0 >= 1 && $0+0 <= 65535 { exit 0 } { exit 1 }'; then
                return 0
            fi
            return 1
            ;;
        *:*)
            ip_part="${val%:*}"
            port_part="${val##*:}"
            if is_valid_ip "$ip_part" && printf '%s\n' "$port_part" | awk '$0 ~ /^[0-9]+$/ && $0+0 >= 1 && $0+0 <= 65535 { exit 0 } { exit 1 }'; then
                return 0
            fi
            return 1
            ;;
    esac
    # Accept Linux network interface names (e.g. eth0, ens3, wg0)
    case "$val" in
        *[!A-Za-z0-9._:-]*) return 1 ;;
        *) return 0 ;;
    esac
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
    PUBLIC_IP="${PUBLIC_IP:-$(detect_public_ip)}"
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
    if ! printf '%s\n' "$REQ_NOFILE" | awk '$0 ~ /^[0-9]+$/ { exit 0 } { exit 1 }'; then
        fail "HAPROXY_NOFILE must be a non-negative integer (got '${REQ_NOFILE}')."
    fi

    # Preserve existing DOKPLOY_ENTRY_ALLOW_WEBHOOKS from live proxy when not explicitly overridden in env.
    if [ -z "${DOKPLOY_ENTRY_ALLOW_WEBHOOKS+x}" ] && docker container inspect dokploy-haproxy >/dev/null 2>&1; then
        prev_wh="$(docker container inspect --format '{{range .Config.Env}}{{println .}}{{end}}' dokploy-haproxy 2>/dev/null | awk -F= '$1=="DOKPLOY_ENTRY_ALLOW_WEBHOOKS"{print $2; exit}' || true)"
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
    mkdir -p \
        "$DOKPLOY_DIR" \
        "$TRAEFIK_DIR" \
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
            # Recover password from legacy dokploy-postgres (env var or existing Swarm secret) instead of breaking DB auth.
            legacy_pg_pass="$(docker service inspect --format '{{range .Spec.TaskTemplate.ContainerSpec.Env}}{{println .}}{{end}}' dokploy-postgres 2>/dev/null | awk -F= '$1=="POSTGRES_PASSWORD"{sub(/^POSTGRES_PASSWORD=/,""); print; exit}' || true)"
            if [ -z "$legacy_pg_pass" ]; then
                pg_cid="$(docker ps --filter "name=^/?dokploy-postgres\." -q 2>/dev/null | head -n 1 || true)"
                if [ -n "$pg_cid" ]; then
                    legacy_pg_pass="$(docker exec "$pg_cid" sh -c 'cat /run/secrets/dokploy_postgres_password 2>/dev/null || printf "%s" "${POSTGRES_PASSWORD:-}"' 2>/dev/null | tr -d '\r\n' || true)"
                fi
            fi
            if [ -n "$legacy_pg_pass" ]; then
                (umask 077 && printf '%s\n' "$legacy_pg_pass" > "$PG_PASS_FILE")
                chmod 600 "$PG_PASS_FILE"
                ok "Recovered existing PostgreSQL password into ${PG_PASS_FILE}."
            elif ! docker secret inspect dokploy_postgres_password >/dev/null 2>&1; then
                fail "Existing dokploy-postgres service found without ${PG_PASS_FILE} or dokploy_postgres_password secret. Restore ${PG_PASS_FILE} and re-run."
            else
                fail "${PG_PASS_FILE} is missing while dokploy-postgres is running. Restore ${PG_PASS_FILE} (or ensure dokploy-postgres is running to recover it) and re-run."
            fi
        else
            (umask 077 && rand_hex 24 > "$PG_PASS_FILE")
            chmod 600 "$PG_PASS_FILE"
        fi
    fi
    chmod 600 "$PG_PASS_FILE"

    if [ ! -s "$AUTH_SECRET_FILE" ]; then
        if docker secret inspect dokploy_better_auth_secret >/dev/null 2>&1; then
            # Never generate a mismatched auth secret while Swarm holds dokploy_better_auth_secret (would cause Edge Ghost Mode cookie lockout).
            dokploy_cid="$(docker ps --filter "name=^/?dokploy\." -q 2>/dev/null | head -n 1 || true)"
            recovered_auth=""
            if [ -n "$dokploy_cid" ]; then
                recovered_auth="$(docker exec "$dokploy_cid" cat /run/secrets/dokploy_better_auth_secret 2>/dev/null | tr -d '\r\n' || true)"
            fi
            if [ -n "$recovered_auth" ]; then
                (umask 077 && printf '%s\n' "$recovered_auth" > "$AUTH_SECRET_FILE")
                chmod 600 "$AUTH_SECRET_FILE"
                ok "Recovered existing auth secret from running dokploy container into ${AUTH_SECRET_FILE}."
            else
                fail "${AUTH_SECRET_FILE} is missing while Docker secret 'dokploy_better_auth_secret' already exists. Refusing to generate a mismatched secret that would break Ghost Mode. Restore ${AUTH_SECRET_FILE} or remove the stale secret after stopping dokploy."
            fi
        else
            (umask 077 && rand_hex 32 > "$AUTH_SECRET_FILE")
            chmod 600 "$AUTH_SECRET_FILE"
        fi
    fi
    chmod 600 "$AUTH_SECRET_FILE"

    ENTRY_PATH_CHANGED=0
    ENTRY_PATH_GENERATED=0
    ENTRY_STAGE_FILE=""
    trap 'if [ -n "${ENTRY_STAGE_FILE:-}" ]; then rm -f "$ENTRY_STAGE_FILE"; fi' EXIT
    trap 'exit 1' HUP INT TERM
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
    else
        MAGIC_PATH="$(rand_magic_path)"
        ENTRY_PATH_CHANGED=1
        ENTRY_PATH_GENERATED=1
        ENTRY_STAGE_FILE="$(umask 077 && mktemp "${ENTRY_PATH_FILE}.XXXXXX")"
        (umask 077 && printf '%s\n' "$MAGIC_PATH" > "$ENTRY_STAGE_FILE")
        chmod 600 "$ENTRY_STAGE_FILE"
    fi

    # 3. Write default HAProxy/Traefik config + IP stealth entry router
    if [ ! -f "${TRAEFIK_DIR}/traefik.yml" ]; then
        cat > "${TRAEFIK_DIR}/traefik.yml" <<'EOF'
providers:
  swarm:
    exposedByDefault: false
    watch: true
  docker:
    exposedByDefault: false
    watch: true
    network: dokploy-network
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
    http:
      tls:
        certResolver: letsencrypt
api:
  insecure: false
certificatesResolvers:
  letsencrypt:
    acme:
      email: admin@localhost.localdomain
      storage: /etc/dokploy/traefik/dynamic/acme.json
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

    # Route direct server IP traffic on port 80 to Dokploy, where the Stealth Entry Gate
    # returns 404 for every path except /<MAGIC_PATH>. Hosted project domains are unaffected.
    ENTRY_RULE="Host(\`$(format_host_literal "$PUBLIC_IP")\`)"
    if [ -n "$PRIVATE_IP" ] && [ "$PRIVATE_IP" != "$PUBLIC_IP" ]; then
        ENTRY_RULE="${ENTRY_RULE} || Host(\`$(format_host_literal "$PRIVATE_IP")\`)"
    fi

    cat > "${DYNAMIC_DIR}/dokploy-entry.yml" <<EOF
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

    # 4. Pull (or fallback-build) images and preflight container limits BEFORE rotating secrets or removing live services
    pull_or_build_images

    # Preflight container RLIMIT_NOFILE and network-namespace sysctls BEFORE removing any running proxy
    # so restricted hosts (low fs.nr_open, LXC, rootless Docker) degrade gracefully without causing downtime.
    PROBE_NOFILE=""
    probe_target="$REQ_NOFILE"
    if [ "$probe_target" -gt 0 ] 2>/dev/null; then
        nr_open="$(cat /proc/sys/fs/nr_open 2>/dev/null || true)"
        if printf '%s\n' "$nr_open" | awk '$0 ~ /^[0-9]+$/ && $0+0 > 0 { exit 0 } { exit 1 }'; then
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
    # BEFORE recreating dokploy-haproxy so idempotent re-runs never discard operator settings.
    PRESERVED_PROXY_ENV_FILE=""
    PRESERVED_PROXY_PORTS=""
    if docker container inspect dokploy-haproxy >/dev/null 2>&1; then
        PRESERVED_PROXY_ENV_FILE="$(umask 077 && mktemp /tmp/dokploy-proxy-env.XXXXXX)"
        docker container inspect --format '{{range .Config.Env}}{{println .}}{{end}}' dokploy-haproxy 2>/dev/null | \
            awk -F= 'NF && $1!="PATH" && $1!="DOKPLOY_ENTRY_ALLOW_WEBHOOKS" && $1!="HAPROXY_VERSION" && $1!="HAPROXY_SHA256" && $1!="HAPROXY_URL" && $1!="HAPROXY_UID" && $1!="HAPROXY_GID" { print }' > "$PRESERVED_PROXY_ENV_FILE" || true
        PRESERVED_PROXY_PORTS="$(docker container inspect --format '{{range $p, $conf := .HostConfig.PortBindings}}{{range $conf}}{{if .HostPort}}{{.HostPort}}:{{$p}} {{end}}{{end}}{{end}}' dokploy-haproxy 2>/dev/null | \
            tr ' ' '\n' | awk 'NF && $0!="80:80/tcp" && $0!="443:443/tcp" && $0!="443:443/udp" && !seen[$0]++' || true)"
    fi
    trap 'if [ -n "${ENTRY_STAGE_FILE:-}" ]; then rm -f "$ENTRY_STAGE_FILE"; fi; if [ -n "${PRESERVED_PROXY_ENV_FILE:-}" ]; then rm -f "$PRESERVED_PROXY_ENV_FILE"; fi' EXIT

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
        -v "${TRAEFIK_DIR}/traefik.yml:/etc/traefik/traefik.yml:ro" \
        -v "${DYNAMIC_DIR}:/etc/dokploy/traefik/dynamic" \
        -v "${ENTRY_PATH_FILE}:/etc/dokploy/entry-path:ro" \
        -v "${AUTH_SECRET_FILE}:/etc/dokploy/.better_auth_secret:ro" \
        -v /var/run/docker.sock:/var/run/docker.sock
    if [ -n "$PRESERVED_PROXY_ENV_FILE" ] && [ -s "$PRESERVED_PROXY_ENV_FILE" ]; then
        set -- --env-file "$PRESERVED_PROXY_ENV_FILE" "$@"
    fi
    if [ -n "$PRESERVED_PROXY_PORTS" ]; then
        for port_spec in $PRESERVED_PROXY_PORTS; do
            set -- -p "$port_spec" "$@"
        done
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

    # 5. Create/rotate Docker Swarm secrets now that images and preflight probes succeeded
    ensure_docker_secret "dokploy_postgres_password" "$PG_PASS_FILE"
    ensure_docker_secret "dokploy_better_auth_secret" "$AUTH_SECRET_FILE"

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
        mv -f "$ENTRY_STAGE_FILE" "$ENTRY_PATH_FILE"
        ENTRY_STAGE_FILE=""
        chmod 600 "$ENTRY_PATH_FILE"
        if [ "$ENTRY_PATH_GENERATED" -eq 1 ]; then
            ok "Generated new fixed secret entry path (saved in ${ENTRY_PATH_FILE})."
        fi
    else
        ensure_docker_secret "dokploy_entry_path" "$ENTRY_PATH_FILE"
    fi

    # 6. Deploy PostgreSQL (internal only, Docker secret password)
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

    # 7. Deploy HAProxy 3.5 standalone reverse proxy (ports 80/443/443udp), preserving extra user networks
    DOKPLOY_NET_ID="$(docker network inspect --format '{{.Id}}' dokploy-network 2>/dev/null || true)"
    EXTRA_PROXY_NETS=""
    SWARM_PROXY_REMOVED=0
    if docker service inspect dokploy-traefik >/dev/null 2>&1; then
        EXTRA_PROXY_NETS="${EXTRA_PROXY_NETS} $(docker service inspect --format '{{range .Spec.TaskTemplate.Networks}}{{.Target}} {{end}}' dokploy-traefik 2>/dev/null || true)"
        for cid in $(docker ps --filter "name=^/?dokploy-traefik\." -q 2>/dev/null || true); do
            EXTRA_PROXY_NETS="${EXTRA_PROXY_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null || true)"
        done
        log "Removing legacy dokploy-traefik Swarm service..."
        docker service rm dokploy-traefik >/dev/null 2>&1 || true
        SWARM_PROXY_REMOVED=1
    fi
    if docker service inspect dokploy-haproxy >/dev/null 2>&1; then
        EXTRA_PROXY_NETS="${EXTRA_PROXY_NETS} $(docker service inspect --format '{{range .Spec.TaskTemplate.Networks}}{{.Target}} {{end}}' dokploy-haproxy 2>/dev/null || true)"
        for cid in $(docker ps --filter "name=^/?dokploy-haproxy\." -q 2>/dev/null || true); do
            EXTRA_PROXY_NETS="${EXTRA_PROXY_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null || true)"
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
    if docker ps -a --format '{{.Names}}' | grep -qx 'dokploy-traefik'; then
        EXTRA_PROXY_NETS="${EXTRA_PROXY_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{if ne $k "dokploy-network"}}{{$k}} {{end}}{{end}}' dokploy-traefik 2>/dev/null || true)"
        log "Removing legacy dokploy-traefik container..."
        docker rm -f dokploy-traefik >/dev/null 2>&1 || true
    fi
    if docker ps -a --format '{{.Names}}' | grep -qx 'dokploy-haproxy'; then
        # Preserve any additional user project networks attached to the standalone proxy before recreating it.
        EXTRA_PROXY_NETS="${EXTRA_PROXY_NETS} $(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{if ne $k "dokploy-network"}}{{$k}} {{end}}{{end}}' dokploy-haproxy 2>/dev/null || true)"
        log "Recreating dokploy-haproxy container with ${HAPROXY_IMAGE_FULL}..."
        docker rm -f dokploy-haproxy >/dev/null 2>&1 || true
    fi
    EXTRA_PROXY_NETS="$(printf '%s\n' $EXTRA_PROXY_NETS | awk -v skip_id="$DOKPLOY_NET_ID" 'NF && $0 != "dokploy-network" && $0 != skip_id && $0 != "ingress" && $0 != "docker_gwbridge" && $0 != "bridge" && $0 != "host" && $0 != "none" && !seen[$0]++')"

    log "Starting dokploy-haproxy (HAProxy 3.5 with Edge Ghost Mode)..."
    docker run -d "$@" "$HAPROXY_IMAGE_FULL" >/dev/null

    if [ -n "$EXTRA_PROXY_NETS" ]; then
        for net_name in $EXTRA_PROXY_NETS; do
            log "Re-attaching preserved network '${net_name}' to dokploy-haproxy..."
            docker network connect "$net_name" dokploy-haproxy >/dev/null 2>&1 || warn "Could not re-attach network '${net_name}'."
        done
    fi

    # 8. Deploy Dokploy panel (internal only — NO public port 3000 exposed!)
    if docker service inspect dokploy >/dev/null 2>&1; then
        log "Updating existing dokploy service to ${DOKPLOY_IMAGE}..."
        docker service rm dokploy >/dev/null 2>&1 || true
        sleep 2
    fi

    DOKPLOY_IMAGE_EFFECTIVE_REPO="$(strip_image_ref "$DOKPLOY_IMAGE")"
    log "Starting dokploy service (internal-only, guarded by Stealth Entry Gate)..."
    docker service create \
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
        --env HAPROXY_IMAGE_FULL="${HAPROXY_IMAGE_FULL}" \
        --env HAPROXY_NOFILE="${REQ_NOFILE}" \
        --env DOKPLOY_SKIP_SYSCTL="${DOKPLOY_SKIP_SYSCTL:-0}" \
        --env DOKPLOY_IMAGE="${DOKPLOY_IMAGE_EFFECTIVE_REPO}" \
        --env POSTGRES_PASSWORD_FILE=/run/secrets/dokploy_postgres_password \
        --env BETTER_AUTH_SECRET_FILE=/run/secrets/dokploy_better_auth_secret \
        --env DOKPLOY_ENTRY_PATH_FILE=/run/secrets/dokploy_entry_path \
        --env DOKPLOY_ENTRY_ALLOW_WEBHOOKS="${ALLOW_WEBHOOKS}" \
        "$DOKPLOY_IMAGE" >/dev/null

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
