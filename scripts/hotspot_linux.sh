#!/usr/bin/env bash
# AetherLink Linux Wi-Fi Access Point (Hotspot) manager.
#
# Turns a Linux machine / thin client with a Wi-Fi adapter into a WPA2 wireless
# access point whose client traffic and DNS are routed through AetherLink (`aether0`).
#
# Supports two backends automatically:
#   1. NetworkManager (`nmcli`) — Ubuntu / Mint / Debian / Fedora desktops
#   2. Standalone `hostapd` + `dnsmasq` — headless / minimal Debian / Armbian
#
# Usage:
#   sudo ./scripts/hotspot_linux.sh up [--iface wlan0|auto] [--wan eth0|auto] \
#        --ssid "AetherLink-AP" [--password "..."] [--band bg|a] \
#        [--cidr 192.168.50.1/24] [--vpn-only|--allow-wan]
#   sudo ./scripts/hotspot_linux.sh down
#   ./scripts/hotspot_linux.sh status [--json]
#   ./scripts/hotspot_linux.sh list-ifaces
#
# Secret handling: pass WPA2 passphrase via env `AETHERLINK_HOTSPOT_PASSWORD`
# (preferred; avoids argv exposure) or `--password`. Never logged or persisted
# in status files.

set -euo pipefail

export PATH="/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}"
export LC_ALL=C

STATE_DIR="${AETHERLINK_HOTSPOT_STATE_DIR:-/run/aetherlink-hotspot}"
STATE_FILE="${STATE_DIR}/state.env"
NM_CON_NAME="AetherLink-Hotspot"
AP_IN_CHAIN="AETHERLINK_AP_IN"
GUARD_CHAIN="AETHERLINK_AP_GUARD"
GUARD6_CHAIN="AETHERLINK_AP_GUARD6"
AP_NAT_CHAIN="AETHERLINK_AP_NAT"
AP_DNS_CHAIN="AETHERLINK_AP_DNS"

json_escape() {
    local s="${1:-}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/ }"
    s="${s//$'\r'/}"
    printf '%s' "$s"
}

detect_wan_iface() {
    ip -4 route show default 2>/dev/null \
        | awk '$0 !~ /dev aether0/ { for (i=1;i<=NF;i++) if ($i=="dev") { print $(i+1); exit } }'
}

list_wifi_ifaces() {
    local found=()
    local dev name
    for dev in /sys/class/net/*; do
        [[ -e "$dev" ]] || continue
        name="$(basename "$dev")"
        [[ "$name" == "lo" || "$name" == "aether0" || "$name" == p2p-* ]] && continue
        if [[ -d "${dev}/wireless" || -d "${dev}/phy80211" ]]; then
            found+=("$name")
        fi
    done
    if [[ ${#found[@]} -eq 0 ]] && command -v iw >/dev/null 2>&1; then
        while IFS= read -r name; do
            [[ -n "$name" && "$name" != p2p-* ]] && found+=("$name")
        done < <(iw dev 2>/dev/null | awk '$1=="Interface"{print $2}')
    fi
    if [[ ${#found[@]} -gt 0 ]]; then
        printf '%s\n' "${found[@]}" | awk '!seen[$0]++'
    fi
}

pick_wifi_iface() {
    local requested="${1:-auto}"
    local wan="${2:-}"
    if [[ -n "$requested" && "$requested" != "auto" ]]; then
        if [[ ! -d "/sys/class/net/${requested}" ]] && ! ip link show dev "$requested" >/dev/null 2>&1; then
            echo "Wi-Fi interface '${requested}' does not exist" >&2
            return 1
        fi
        printf '%s\n' "$requested"
        return 0
    fi
    local iface
    while IFS= read -r iface; do
        [[ -z "$iface" ]] && continue
        if [[ -n "$wan" && "$iface" == "$wan" ]]; then
            continue
        fi
        printf '%s\n' "$iface"
        return 0
    done < <(list_wifi_ifaces)
    echo "no unused Wi-Fi interface found (connect a Wi-Fi adapter or specify --iface)" >&2
    return 1
}

count_clients() {
    local iface="${1:-}"
    if [[ -z "$iface" ]]; then
        echo 0
        return 0
    fi
    if command -v iw >/dev/null 2>&1; then
        local c
        c="$(iw dev "$iface" station dump 2>/dev/null | grep -c '^Station ' || true)"
        echo "${c:-0}"
        return 0
    fi
    if [[ -f "${STATE_DIR}/dnsmasq.leases" ]]; then
        wc -l < "${STATE_DIR}/dnsmasq.leases" | tr -d ' '
        return 0
    fi
    echo 0
}

remove_chain() {
    local tbl="$1" parent="$2" chain="$3"
    local t_args=()
    [[ "$tbl" != "filter" ]] && t_args=(-t "$tbl")
    local i
    for i in 1 2 3 4 5; do
        iptables -w 5 "${t_args[@]}" -D "$parent" -j "$chain" >/dev/null 2>&1 || break
    done
    if iptables -w 5 "${t_args[@]}" -L "$chain" -n >/dev/null 2>&1; then
        iptables -w 5 "${t_args[@]}" -F "$chain" >/dev/null 2>&1 || true
        iptables -w 5 "${t_args[@]}" -X "$chain" >/dev/null 2>&1 || true
    fi
}

remove_ap_firewall() {
    if command -v iptables >/dev/null 2>&1; then
        remove_chain nat PREROUTING "$AP_DNS_CHAIN"
        remove_chain nat POSTROUTING "$AP_NAT_CHAIN"
        remove_chain filter FORWARD "$GUARD_CHAIN"
        remove_chain filter INPUT "$AP_IN_CHAIN"
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        local i
        for i in 1 2 3 4 5; do
            ip6tables -w 5 -D FORWARD -j "$GUARD6_CHAIN" >/dev/null 2>&1 || break
        done
        if ip6tables -w 5 -L "$GUARD6_CHAIN" -n >/dev/null 2>&1; then
            ip6tables -w 5 -F "$GUARD6_CHAIN" >/dev/null 2>&1 || true
            ip6tables -w 5 -X "$GUARD6_CHAIN" >/dev/null 2>&1 || true
        fi
    fi
}

install_ap_firewall() {
    local ap_iface="$1" wan_iface="$2" vpn_only="$3"
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv4/ip_forward

    remove_ap_firewall

    # 0. Allow DHCP (:67/:68) & ICMP on ap_iface even when host UFW/firewalld drops INPUT
    iptables -w 5 -N "$AP_IN_CHAIN" 2>/dev/null || true
    iptables -w 5 -F "$AP_IN_CHAIN"
    iptables -w 5 -A "$AP_IN_CHAIN" -i "$ap_iface" -p udp --dport 67:68 -j ACCEPT
    iptables -w 5 -A "$AP_IN_CHAIN" -i "$ap_iface" -p icmp -j ACCEPT
    iptables -w 5 -I INPUT 1 -j "$AP_IN_CHAIN"

    # 1. FORWARD guard for wireless clients on ap_iface
    iptables -w 5 -N "$GUARD_CHAIN" 2>/dev/null || true
    iptables -w 5 -F "$GUARD_CHAIN"
    iptables -w 5 -A "$GUARD_CHAIN" -i "$ap_iface" -o aether0 -j ACCEPT
    iptables -w 5 -A "$GUARD_CHAIN" -i aether0 -o "$ap_iface" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    if [[ "$vpn_only" == "true" ]]; then
        iptables -w 5 -A "$GUARD_CHAIN" -i "$ap_iface" ! -o aether0 -j REJECT
    elif [[ -n "$wan_iface" ]]; then
        iptables -w 5 -A "$GUARD_CHAIN" -i "$ap_iface" -o "$wan_iface" -j ACCEPT
        iptables -w 5 -A "$GUARD_CHAIN" -i "$wan_iface" -o "$ap_iface" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    fi
    iptables -w 5 -I FORWARD 1 -j "$GUARD_CHAIN"

    # 1b. Block IPv6 forwarding from ap_iface even if VPN is temporarily down
    if command -v ip6tables >/dev/null 2>&1 && [[ -d /proc/sys/net/ipv6 ]]; then
        ip6tables -w 5 -N "$GUARD6_CHAIN" 2>/dev/null || true
        ip6tables -w 5 -F "$GUARD6_CHAIN"
        ip6tables -w 5 -A "$GUARD6_CHAIN" -i "$ap_iface" -j REJECT
        ip6tables -w 5 -I FORWARD 1 -j "$GUARD6_CHAIN"
    fi

    # 2. NAT MASQUERADE into aether0 (and WAN if allow-wan)
    iptables -w 5 -t nat -N "$AP_NAT_CHAIN" 2>/dev/null || true
    iptables -w 5 -t nat -F "$AP_NAT_CHAIN"
    iptables -w 5 -t nat -A "$AP_NAT_CHAIN" -o aether0 -j MASQUERADE
    if [[ "$vpn_only" != "true" && -n "$wan_iface" ]]; then
        iptables -w 5 -t nat -A "$AP_NAT_CHAIN" -o "$wan_iface" -j MASQUERADE
    fi
    iptables -w 5 -t nat -I POSTROUTING 1 -j "$AP_NAT_CHAIN"

    # 3. DNS no-leak redirect: all UDP/TCP :53 from ap_iface -> 10.255.0.1:53
    iptables -w 5 -t nat -N "$AP_DNS_CHAIN" 2>/dev/null || true
    iptables -w 5 -t nat -F "$AP_DNS_CHAIN"
    iptables -w 5 -t nat -A "$AP_DNS_CHAIN" -i "$ap_iface" -p udp --dport 53 -j DNAT --to-destination 10.255.0.1:53
    iptables -w 5 -t nat -A "$AP_DNS_CHAIN" -i "$ap_iface" -p tcp --dport 53 -j DNAT --to-destination 10.255.0.1:53
    iptables -w 5 -t nat -I PREROUTING 1 -j "$AP_DNS_CHAIN"
}

nm_manages_iface() {
    local iface="$1"
    command -v nmcli >/dev/null 2>&1 || return 1
    systemctl is-active --quiet NetworkManager 2>/dev/null || return 1
    local state
    state="$(nmcli -t -f DEVICE,STATE device status 2>/dev/null | awk -F: -v d="$iface" '$1==d{print $2; exit}')"
    [[ -n "$state" && "$state" != "unmanaged" && "$state" != "unavailable" ]]
}

cmd_status() {
    local as_json="false"
    [[ "${1:-}" == "--json" ]] && as_json="true"

    local running="false" backend="" iface="" ssid="" gw_ip="" vpn_only="true"
    if [[ -f "$STATE_FILE" ]]; then
        # shellcheck disable=SC1090
        source "$STATE_FILE"
        backend="${HOTSPOT_BACKEND:-}"
        iface="${HOTSPOT_IFACE:-}"
        ssid="${HOTSPOT_SSID:-}"
        gw_ip="${HOTSPOT_GW_IP:-}"
        vpn_only="${HOTSPOT_VPN_ONLY:-true}"

        if [[ "$backend" == "nmcli" ]] && command -v nmcli >/dev/null 2>&1; then
            if nmcli -t -f NAME connection show --active 2>/dev/null | grep -Fxq "$NM_CON_NAME"; then
                running="true"
            fi
        elif [[ "$backend" == "hostapd" ]]; then
            if [[ -f "${STATE_DIR}/hostapd.pid" ]] && kill -0 "$(cat "${STATE_DIR}/hostapd.pid")" 2>/dev/null; then
                running="true"
            fi
        fi
    fi

    local clients=0
    if [[ "$running" == "true" ]]; then
        clients="$(count_clients "$iface")"
    fi

    if [[ "$as_json" == "true" ]]; then
        printf '{"running":%s,"backend":"%s","iface":"%s","ssid":"%s","gateway_ip":"%s","clients":%s,"vpn_only":%s}\n' \
            "$running" \
            "$(json_escape "$backend")" \
            "$(json_escape "$iface")" \
            "$(json_escape "$ssid")" \
            "$(json_escape "$gw_ip")" \
            "${clients:-0}" \
            "$vpn_only"
    else
        if [[ "$running" == "true" ]]; then
            echo "Hotspot: ACTIVE (${backend}) iface=${iface} ssid='${ssid}' gw=${gw_ip} clients=${clients} vpn_only=${vpn_only}"
        else
            echo "Hotspot: STOPPED"
        fi
    fi
}

cmd_down() {
    local quiet="${1:-}"
    if [[ $EUID -ne 0 ]]; then
        echo "hotspot down requires root (run with sudo)" >&2
        exit 1
    fi

    local prev_iface="" prev_cidr=""
    if [[ -f "$STATE_FILE" ]]; then
        # shellcheck disable=SC1090
        source "$STATE_FILE"
        prev_iface="${HOTSPOT_IFACE:-}"
        prev_cidr="${HOTSPOT_CIDR:-}"
    fi

    if command -v nmcli >/dev/null 2>&1; then
        nmcli connection down "$NM_CON_NAME" >/dev/null 2>&1 || true
        nmcli connection delete "$NM_CON_NAME" >/dev/null 2>&1 || true
    fi

    local pidfile pid
    for pidfile in "${STATE_DIR}/hostapd.pid" "${STATE_DIR}/dnsmasq.pid"; do
        if [[ -f "$pidfile" ]]; then
            pid="$(cat "$pidfile" 2>/dev/null || true)"
            if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
                kill "$pid" 2>/dev/null || true
                sleep 0.2
                kill -9 "$pid" 2>/dev/null || true
            fi
            rm -f "$pidfile"
        fi
    done

    if [[ -n "$prev_iface" && -n "$prev_cidr" ]] && ip link show dev "$prev_iface" >/dev/null 2>&1; then
        ip -4 addr del "$prev_cidr" dev "$prev_iface" >/dev/null 2>&1 || true
    fi

    remove_ap_firewall
    rm -rf "$STATE_DIR"
    [[ "$quiet" == "--quiet" ]] || echo "Hotspot stopped"
}

cmd_up() {
    if [[ $EUID -ne 0 ]]; then
        echo "hotspot up requires root (run with sudo)" >&2
        exit 1
    fi

    local req_iface="auto" req_wan="auto" ssid="AetherLink-AP"
    local password="${AETHERLINK_HOTSPOT_PASSWORD:-}"
    local band="bg" cidr="192.168.50.1/24" vpn_only="true"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iface) req_iface="${2:-}"; shift 2 ;;
            --wan) req_wan="${2:-}"; shift 2 ;;
            --ssid) ssid="${2:-}"; shift 2 ;;
            --password) password="${2:-}"; shift 2 ;;
            --band) band="${2:-}"; shift 2 ;;
            --cidr) cidr="${2:-}"; shift 2 ;;
            --vpn-only) vpn_only="true"; shift ;;
            --allow-wan) vpn_only="false"; shift ;;
            *) echo "unknown option: $1" >&2; exit 2 ;;
        esac
    done

    if [[ -z "$ssid" || ${#ssid} -gt 32 || "$ssid" == *$'\n'* ]]; then
        echo "invalid SSID (must be 1..32 characters)" >&2
        exit 2
    fi
    if [[ ${#password} -lt 8 || ${#password} -gt 63 || "$password" == *$'\n'* ]]; then
        echo "invalid WPA2 password length (must be 8..63 characters)" >&2
        exit 2
    fi
    if [[ "$band" != "bg" && "$band" != "a" ]]; then
        echo "invalid --band '${band}' (expected 'bg' for 2.4GHz or 'a' for 5GHz)" >&2
        exit 2
    fi
    if [[ ! "$cidr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/(1[6-9]|2[0-9]|30)$ ]]; then
        echo "invalid --cidr '${cidr}' (expected IPv4/16..30, e.g. 192.168.50.1/24)" >&2
        exit 2
    fi

    local wan_iface="$req_wan"
    if [[ "$wan_iface" == "auto" ]]; then
        wan_iface="$(detect_wan_iface || true)"
    fi
    local ap_iface
    ap_iface="$(pick_wifi_iface "$req_iface" "$wan_iface")"
    local gw_ip="${cidr%/*}"
    local subnet_prefix="${gw_ip%.*}"

    cmd_down --quiet

    mkdir -p "$STATE_DIR"
    chmod 0700 "$STATE_DIR"
    command -v rfkill >/dev/null 2>&1 && rfkill unblock wifi >/dev/null 2>&1 || true

    local backend=""
    if nm_manages_iface "$ap_iface"; then
        backend="nmcli"
        nmcli connection add type wifi ifname "$ap_iface" con-name "$NM_CON_NAME" autoconnect no ssid "$ssid" \
            802-11-wireless.mode ap \
            802-11-wireless.band "$band" \
            ipv4.method shared \
            ipv4.addresses "$cidr" \
            ipv6.method ignore >/dev/null

        nmcli connection modify "$NM_CON_NAME" \
            wifi-sec.key-mgmt wpa-psk \
            wifi-sec.proto rsn \
            wifi-sec.pairwise ccmp \
            wifi-sec.group ccmp \
            wifi-sec.psk "$password" >/dev/null
        nmcli connection up "$NM_CON_NAME" >/dev/null
    else
        backend="hostapd"
        for tool in hostapd dnsmasq; do
            if ! command -v "$tool" >/dev/null 2>&1; then
                echo "missing '${tool}' for standalone AP mode; install with: sudo apt-get install -y hostapd dnsmasq" >&2
                exit 1
            fi
        done

        local hw_mode="g" channel="6"
        if [[ "$band" == "a" ]]; then
            hw_mode="a"
            channel="36"
        fi

        sysctl -w "net.ipv6.conf.${ap_iface}.disable_ipv6=1" >/dev/null 2>&1 || true
        ip link set dev "$ap_iface" up
        ip -4 addr replace "$cidr" dev "$ap_iface"

        umask 0077
        cat > "${STATE_DIR}/hostapd.conf" <<EOF
interface=${ap_iface}
driver=nl80211
ssid=${ssid}
hw_mode=${hw_mode}
channel=${channel}
ieee80211n=1
wmm_enabled=1
auth_algs=1
ignore_broadcast_ssid=0
wpa=2
wpa_passphrase=${password}
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF

        cat > "${STATE_DIR}/dnsmasq.conf" <<EOF
interface=${ap_iface}
except-interface=lo
bind-dynamic
port=0
dhcp-range=${subnet_prefix}.10,${subnet_prefix}.200,255.255.255.0,12h
dhcp-option=option:router,${gw_ip}
dhcp-option=option:dns-server,10.255.0.1
dhcp-leasefile=${STATE_DIR}/dnsmasq.leases
pid-file=${STATE_DIR}/dnsmasq.pid
EOF

        hostapd -B -P "${STATE_DIR}/hostapd.pid" "${STATE_DIR}/hostapd.conf"
        dnsmasq --conf-file="${STATE_DIR}/dnsmasq.conf"
        sleep 0.4
        if [[ ! -f "${STATE_DIR}/hostapd.pid" ]] || ! kill -0 "$(cat "${STATE_DIR}/hostapd.pid")" 2>/dev/null; then
            cmd_down --quiet
            echo "hostapd failed to stay up on '${ap_iface}' (verify AP mode support with 'iw list')" >&2
            exit 1
        fi
    fi

    install_ap_firewall "$ap_iface" "$wan_iface" "$vpn_only"

    cat > "$STATE_FILE" <<EOF
HOTSPOT_BACKEND=$(printf '%q' "$backend")
HOTSPOT_IFACE=$(printf '%q' "$ap_iface")
HOTSPOT_WAN=$(printf '%q' "$wan_iface")
HOTSPOT_SSID=$(printf '%q' "$ssid")
HOTSPOT_GW_IP=$(printf '%q' "$gw_ip")
HOTSPOT_CIDR=$(printf '%q' "$cidr")
HOTSPOT_VPN_ONLY=$(printf '%q' "$vpn_only")
EOF

    echo "Hotspot started (${backend}) on ${ap_iface}: SSID='${ssid}' gw=${gw_ip} vpn_only=${vpn_only}"
}

case "${1:-status}" in
    up) shift; cmd_up "$@" ;;
    down) shift; cmd_down "${1:-}" ;;
    status) shift; cmd_status "${1:-}" ;;
    list-ifaces) list_wifi_ifaces ;;
    -h|--help|help)
        echo "usage: $0 {up|down|status [--json]|list-ifaces}"
        exit 0
        ;;
    *)
        echo "usage: $0 {up|down|status [--json]|list-ifaces}" >&2
        exit 2
        ;;
esac
