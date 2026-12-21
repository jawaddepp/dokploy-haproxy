#!/bin/sh
# Exercise installer helper functions and network profile without invoking main(),
# touching /etc, Docker, or applying real sysctls.
set -eu
root="$(cd "$(dirname "$0")/../../.." && pwd)"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
trap 'exit 1' HUP INT TERM
profile="$tmpdir/sysctl.d/99-dokploy-haproxy.conf"

# Extract everything before main() so we test the real helper functions directly.
awk -v target="$tmpdir/sysctl.d" '
    /^main\(\)/ { exit }
    { gsub(/\/etc\/sysctl\.d/, target); print }
' "$root/install.sh" > "$tmpdir/functions.sh"
# shellcheck disable=SC1091
. "$tmpdir/functions.sh"

log() { :; }
ok() { :; }
warn() { echo "unexpected warning: $*" >&2; exit 1; }
command_exists() { [ "$1" = sysctl ]; }
sysctl() {
    echo "$*" >> "$tmpdir/calls"
    case "$1" in
        --system) echo applied >> "$tmpdir/applied"; return 0 ;;
        -n) ;;
        *) return 1 ;;
    esac
    case "$2" in
        net.ipv4.tcp_available_congestion_control) echo "$algorithms" ;;
        net.ipv4.ip_local_port_range) echo "$ports" ;;
        net.ipv4.tcp_timestamps) echo 1 ;;
        net.core.wmem_max) echo 33554432 ;;
        net.core.netdev_max_backlog) return 1 ;;
        *) echo 0 ;;
    esac
}

algorithms="reno cubic bbr"
ports="32768 60999"
unset DOKPLOY_SKIP_SYSCTL DOKPLOY_FORCE_SYSCTL
(DOKPLOY_SKIP_SYSCTL=1 enable_tcp_bbr)
test ! -e "$tmpdir/calls"
test ! -e "$profile"

enable_tcp_bbr
grep -qx 'net.ipv4.tcp_congestion_control = bbr' "$profile"
grep -qx 'net.core.default_qdisc = fq' "$profile"
grep -qx 'net.ipv4.tcp_syncookies = 1' "$profile"
grep -qx 'net.ipv4.tcp_max_syn_backlog = 65535' "$profile"
grep -qx 'net.core.somaxconn = 65535' "$profile"
grep -qx 'net.core.rmem_max = 16777216' "$profile"
grep -qx 'net.core.wmem_max = 33554432' "$profile"
grep -qx 'net.ipv4.ip_local_port_range = 16384 65535' "$profile"
if grep -q 'netdev_max_backlog' "$profile"; then exit 1; fi
ports="16384 65535"
enable_tcp_bbr
test "$(wc -l < "$tmpdir/applied")" -eq 1
(DOKPLOY_FORCE_SYSCTL=1 enable_tcp_bbr)
test "$(wc -l < "$tmpdir/applied")" -eq 2

algorithms="reno cubic"
ports="10000 65535"
enable_tcp_bbr
test "$(wc -l < "$tmpdir/applied")" -eq 3
if grep -Eq 'congestion_control|default_qdisc|ip_local_port_range' "$profile"; then exit 1; fi
grep -qx 'net.core.somaxconn = 65535' "$profile"

# Kernel /proc/sys/net/ipv4/ip_local_port_range uses a tab separator; verify tab matching too.
algorithms="reno cubic bbr"
ports="$(printf '32768\t60999')"
enable_tcp_bbr
grep -qx 'net.ipv4.ip_local_port_range = 16384 65535' "$profile"
test "$(wc -l < "$tmpdir/applied")" -eq 4

# Verify BusyBox/Alpine fallback (`sysctl -p`) when `sysctl --system` is unsupported.
sysctl() {
    echo "$*" >> "$tmpdir/calls"
    case "$1" in
        --system) return 1 ;;
        -p) echo applied_p >> "$tmpdir/applied"; return 0 ;;
        -n) ;;
        *) return 1 ;;
    esac
    case "$2" in
        net.ipv4.tcp_available_congestion_control) echo "$algorithms" ;;
        net.ipv4.ip_local_port_range) echo "$ports" ;;
        net.ipv4.tcp_timestamps) echo 1 ;;
        net.core.wmem_max) echo 33554432 ;;
        net.core.netdev_max_backlog) return 1 ;;
        *) echo 0 ;;
    esac
}
(DOKPLOY_FORCE_SYSCTL=1 enable_tcp_bbr)
test "$(wc -l < "$tmpdir/applied")" -eq 5
grep -qx 'applied_p' "$tmpdir/applied"

test "$(find "$tmpdir/sysctl.d" -type f | wc -l)" -eq 1

# Exercise IP, port, advertise-addr, entry-path, port-preservation, and env-preservation helpers.
is_valid_ipv4 "187.126.31.113"
is_valid_ipv4 "0.0.0.0"
! is_valid_ipv4 "010.0.0.1"
! is_valid_ipv4 "256.0.0.1"
! is_valid_ipv4 "$(printf '1.2.3.4\n5.6.7.8')"

is_valid_ipv6 "::1"
is_valid_ipv6 "::"
is_valid_ipv6 "2001:db8::1"
is_valid_ipv6 "2001:0db8:0000:0000:0000:ff00:0042:8329"
is_valid_ipv6 "::ffff:192.0.2.128"
! is_valid_ipv6 "1::2::3"
! is_valid_ipv6 "12345::1"
! is_valid_ipv6 ":1:2:3:4:5:6:7"
! is_valid_ipv6 "1:2:3"
! is_valid_ipv6 "1:2:3:4:5:6:7::8"

is_valid_advertise_addr "10.0.0.5"
is_valid_advertise_addr "10.0.0.5:2377"
is_valid_advertise_addr "[2001:db8::1]:2377"
is_valid_advertise_addr "eth0"
is_valid_advertise_addr "eth0:2377"
! is_valid_advertise_addr "--force-new-cluster"
! is_valid_advertise_addr "eth0:99999"
! is_valid_advertise_addr "eth0:0"

test "$(format_host_literal "2001:db8::1")" = "[2001:db8::1]"
test "$(format_host_literal "187.126.31.113")" = "187.126.31.113"
test "$(strip_image_ref "ghcr.io/jawaddepp/dokploy-haproxy/panel:latest@sha256:abc")" = "ghcr.io/jawaddepp/dokploy-haproxy/panel"
test "$(strip_image_ref "localhost:5000/dokploy/panel:v1")" = "localhost:5000/dokploy/panel"

test "$(normalize_and_validate_entry_path "/mySecretPath2026/")" = "mySecretPath2026"
! (normalize_and_validate_entry_path "short" >/dev/null 2>&1)
! (normalize_and_validate_entry_path "dashboard" >/dev/null 2>&1)
! (normalize_and_validate_entry_path "$(printf 'abc12345\nxyz')" >/dev/null 2>&1)

# Verify preserved ports keep explicit HostIp, bracket IPv6, skip 80/443 collisions, and dedupe 0.0.0.0/::.
ports_out="$(printf '0.0.0.0|80|80/tcp\n::|80|80/tcp\n0.0.0.0|443|443/tcp\n0.0.0.0|443|443/udp\n127.0.0.1|8080|8080/tcp\n0.0.0.0|9000|9000/tcp\n::|9000|9000/tcp\n::1|8443|8443/tcp\n0.0.0.0|80|8081/tcp\n' | format_preserved_ports)"
expected_ports="$(printf '127.0.0.1:8080:8080/tcp\n9000:9000/tcp\n[::1]:8443:8443/tcp')"
test "$ports_out" = "$expected_ports"

# Verify preserved env subtracts unmodified base-image env (including GOMEMLIMIT), keeps customized ones, and skips multiline safely.
rs="$(printf '\036')"
printf 'PATH=/usr/bin%sGOMEMLIMIT=64MiB%sGOMAXPROCS=2%s' "$rs" "$rs" "$rs" > "$tmpdir/base.env"
env_out="$(printf 'PATH=/custom%sGOMEMLIMIT=64MiB%sGOMAXPROCS=4%sCF_DNS_API_TOKEN=tok#123%sMULTI=line1\nline2%sDOKPLOY_ENTRY_ALLOW_WEBHOOKS=true%s' "$rs" "$rs" "$rs" "$rs" "$rs" "$rs" | filter_preserved_env "$tmpdir/base.env" 2>"$tmpdir/env.err")"
expected_env="$(printf 'GOMAXPROCS=4\nCF_DNS_API_TOKEN=tok#123')"
test "$env_out" = "$expected_env"
grep -q "Skipping multiline proxy env var 'MULTI'" "$tmpdir/env.err"

# Verify filter_preserved_env works when base.env is 0 bytes (e.g. old image already pruned from local cache).
: > "$tmpdir/empty.env"
env_empty_base="$(printf 'CF_DNS_API_TOKEN=tok#999%sAWS_REGION=eu-central-1%s' "$rs" "$rs" | filter_preserved_env "$tmpdir/empty.env")"
expected_empty_base="$(printf 'CF_DNS_API_TOKEN=tok#999\nAWS_REGION=eu-central-1')"
test "$env_empty_base" = "$expected_empty_base"

# Verify cleanup_main exits 0 under set -eu when temp variables are empty, and preserves non-zero failure status.
awk '/cleanup_main\(\)/,/^    \}/ { print }' "$root/install.sh" > "$tmpdir/cleanup.sh"
sh -eu -c '. "$1"; ENTRY_STAGE_FILE=""; ENTRY_YML_TMP=""; PRESERVED_PROXY_ENV_FILE=""; BASE_PROXY_ENV_FILE=""; trap cleanup_main EXIT' -- "$tmpdir/cleanup.sh"
if sh -eu -c '. "$1"; ENTRY_STAGE_FILE=""; ENTRY_YML_TMP=""; PRESERVED_PROXY_ENV_FILE=""; BASE_PROXY_ENV_FILE=""; trap cleanup_main EXIT; exit 1' -- "$tmpdir/cleanup.sh"; then
    echo "cleanup_main masked non-zero exit status" >&2
    exit 1
fi

# Verify rand_hex & rand_magic_path produce exact lengths.
command_exists() { command -v "$1" >/dev/null 2>&1; }
test "$(rand_hex 16 | tr -d '\n' | wc -c | tr -d ' ')" -eq 32
test "$(rand_magic_path | wc -c | tr -d ' ')" -eq 24

# Verify extra proxy network preservation keeps static IPv4 addresses (e.g. gateway-edge|10.120.52.2)
# and drops invalid IPs cleanly when re-attaching dokploy-haproxy.
grep -qF '{{if $v.IPAMConfig}}{{$v.IPAMConfig.IPv4Address}}{{end}}' "$root/install.sh"
grep -qF 'docker network connect --ip "$net_ip" "$net_name" dokploy-haproxy' "$root/install.sh"
net_test_out="$(sh -eu -c '
    SYSTEM_NET_IDS=" sys1 "
    RAW_EXTRA_NETS="gateway-edge|10.120.52.2 gateway-edge| app-net| bad-ip|not-an-ip dokploy-network|10.0.0.5"
    docker() {
        if [ "$1" = "network" ] && [ "$2" = "inspect" ]; then
            case "$5" in
                gateway-edge) echo "id-gw" ;;
                app-net)      echo "id-app" ;;
                bad-ip)       echo "id-bad" ;;
                *)            return 1 ;;
            esac
            return 0
        fi
        printf "CONNECT:%s\n" "$*"
    }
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
            if ! printf "%s\n" "$cand_ip" | grep -Eq "^[0-9]{1,3}(\.[0-9]{1,3}){3}$"; then
                cand_ip=""
            fi
        fi
        canon_id="$(docker network inspect --format "{{.Id}}" "$cand_net" 2>/dev/null || true)"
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
    printf "%s\n" "$EXTRA_PROXY_NETS" | while IFS="|" read -r net_name net_ip; do
        [ -n "$net_name" ] || continue
        if [ -n "$net_ip" ]; then
            docker network connect --ip "$net_ip" "$net_name" dokploy-haproxy
        else
            docker network connect "$net_name" dokploy-haproxy
        fi
    done
')"
printf '%s\n' "$net_test_out" | grep -qxF 'CONNECT:network connect --ip 10.120.52.2 gateway-edge dokploy-haproxy'
printf '%s\n' "$net_test_out" | grep -qxF 'CONNECT:network connect app-net dokploy-haproxy'
printf '%s\n' "$net_test_out" | grep -qxF 'CONNECT:network connect bad-ip dokploy-haproxy'
test "$(printf '%s\n' "$net_test_out" | wc -l | tr -d ' ')" -eq 3

echo "Installer network profile & helper tests passed"
