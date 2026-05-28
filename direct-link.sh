#!/usr/bin/env bash
# direct-link.sh — configure a point-to-point ethernet link for `exchange`.
#
# Plug a cable directly between two machines, then run this on each end:
#   sender:    ./direct-link.sh up sender      # -> 192.168.50.1
#   receiver:  ./direct-link.sh up receiver    # -> 192.168.50.2
# or give an explicit address:
#   ./direct-link.sh up 192.168.50.7
#
# Tear it back down (restores DHCP):  ./direct-link.sh down
# Inspect the wired link:             ./direct-link.sh status
#
# The link carries no gateway/DNS, so internet keeps flowing over WiFi.

set -euo pipefail

SUBNET_PREFIX="192.168.50"
CIDR=24
PROFILE="exchange-direct"     # NetworkManager profile name we own

die() { echo "error: $*" >&2; exit 1; }

# Pick the wired interface: skip loopback, wireless, and virtual devices.
# Prefer one with a cable plugged in (carrier == 1).
detect_iface() {
    local best="" name
    for path in /sys/class/net/*; do
        name=$(basename "$path")
        [ "$name" = lo ] && continue
        [ -d "$path/wireless" ] && continue
        case "$name" in
            docker*|br-*|veth*|virbr*|tun*|tap*|bond*|dummy*) continue ;;
        esac
        if [ "$(cat "$path/carrier" 2>/dev/null || echo 0)" = 1 ]; then
            echo "$name"; return 0
        fi
        [ -z "$best" ] && best="$name"
    done
    [ -n "$best" ] && { echo "$best"; return 0; }
    return 1
}

# True if NetworkManager is running and should own this interface.
using_nm() {
    command -v nmcli >/dev/null 2>&1 && nmcli -t -f RUNNING general 2>/dev/null | grep -q running
}

# Map a friendly role or explicit IP to a full address.
resolve_ip() {
    case "$1" in
        sender)   echo "$SUBNET_PREFIX.1" ;;
        receiver) echo "$SUBNET_PREFIX.2" ;;
        *.*.*.*)  echo "$1" ;;
        *) die "give 'sender', 'receiver', or an explicit IP like $SUBNET_PREFIX.7" ;;
    esac
}

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "(needs root — re-running with sudo)" >&2
        exec sudo -- "$0" "$@"
    fi
}

cmd_up() {
    [ $# -ge 1 ] || die "usage: $0 up <sender|receiver|IP> [iface]"
    local ip iface
    ip=$(resolve_ip "$1")
    iface=${2:-$(detect_iface)} || die "no wired interface found — is the cable plugged in?"
    need_root up "$@"

    echo ">> interface : $iface"
    echo ">> address    : $ip/$CIDR  (point-to-point, no gateway)"

    if using_nm; then
        nmcli connection delete "$PROFILE" >/dev/null 2>&1 || true
        nmcli connection add type ethernet ifname "$iface" con-name "$PROFILE" \
            ipv4.method manual ipv4.addresses "$ip/$CIDR" ipv4.never-default yes \
            ipv6.method link-local autoconnect no >/dev/null
        nmcli connection up "$PROFILE" >/dev/null
        echo ">> brought up via NetworkManager profile '$PROFILE'"
    else
        ip link set "$iface" up
        ip address flush dev "$iface"
        ip address add "$ip/$CIDR" dev "$iface"
        echo ">> brought up via iproute2 (NetworkManager not active)"
    fi

    local speed; speed=$(cat "/sys/class/net/$iface/speed" 2>/dev/null || echo '?')
    echo ">> link speed : ${speed} Mb/s"
    [ "$speed" = 100 ] && echo "   note: 100 Mb/s — try a Cat5e/Cat6 cable for gigabit (~110 MB/s)."
    echo
    echo "Next:"
    echo "  this machine ($ip):  ping -c4 $SUBNET_PREFIX.X   # X = the other end"
    echo "  receiver:            ./exchange serve"
    echo "  sender:              ./exchange send $SUBNET_PREFIX.X <files>"
}

cmd_down() {
    local iface; iface=${1:-$(detect_iface)} || die "no wired interface found"
    need_root down "$@"
    if using_nm; then
        nmcli connection down "$PROFILE" >/dev/null 2>&1 || true
        nmcli connection delete "$PROFILE" >/dev/null 2>&1 || true
        nmcli device connect "$iface" >/dev/null 2>&1 || true
        echo ">> removed '$PROFILE'; '$iface' back on its default (DHCP) profile"
    else
        ip address flush dev "$iface"
        echo ">> flushed addresses on '$iface' (restart DHCP/NetworkManager to get a lease)"
    fi
}

cmd_status() {
    local iface; iface=${1:-$(detect_iface)} || die "no wired interface found"
    echo "interface : $iface"
    echo "carrier   : $(cat "/sys/class/net/$iface/carrier" 2>/dev/null || echo 'down') (1 = cable connected)"
    echo "speed     : $(cat "/sys/class/net/$iface/speed" 2>/dev/null || echo '?') Mb/s"
    ip -brief address show "$iface"
}

case "${1:-}" in
    up)     shift; cmd_up "$@" ;;
    down)   shift; cmd_down "$@" ;;
    status) shift; cmd_status "$@" ;;
    *) cat >&2 <<EOF
direct-link.sh — point-to-point ethernet for exchange

  $0 up <sender|receiver|IP> [iface]   assign a static IP on the wired link
  $0 down [iface]                      tear it down, restore DHCP
  $0 status [iface]                    show the wired interface state

sender   -> $SUBNET_PREFIX.1
receiver -> $SUBNET_PREFIX.2
EOF
        exit 1 ;;
esac
