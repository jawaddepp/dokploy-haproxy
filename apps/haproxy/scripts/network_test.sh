#!/bin/sh
# Exercise only the installer's network profile, without invoking the installer,
# touching /etc or applying a real sysctl.
set -eu
root="$(cd "$(dirname "$0")/../../.." && pwd)"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
profile="$tmpdir/sysctl.d/99-dokploy-haproxy.conf"

sed -n '/^enable_tcp_bbr() (/,/^)/p' "$root/install.sh" |
    sed "s|/etc/sysctl.d|$tmpdir/sysctl.d|g" > "$tmpdir/functions.sh"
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
echo "Installer network profile passed"
