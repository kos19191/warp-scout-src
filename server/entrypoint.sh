#!/bin/sh
set -eu
umask 077

: "${WG_ENDPOINT:?Set WG_ENDPOINT to this server's public IPv4 address or DNS name}"
WG_PORT="${WG_PORT:-51820}"
WG_INTERFACE="${WG_INTERFACE:-wg0}"
WG_SERVER_CIDR="${WG_SERVER_CIDR:-10.77.0.1/24}"
WG_CLIENT_CIDR="${WG_CLIENT_CIDR:-10.77.0.2/32}"
WG_CLIENT_DNS="${WG_CLIENT_DNS:-1.1.1.1}"
WG_CLIENT_MTU="${WG_CLIENT_MTU:-1420}"
WG_KEEPALIVE="${WG_KEEPALIVE:-25}"
WG_SUBNET="${WG_SUBNET:-10.77.0.0/24}"
DATA_DIR="${DATA_DIR:-/data}"
CONFIG_DIR="${CONFIG_DIR:-/etc/wireguard}"

case "$WG_ENDPOINT" in
    *[!A-Za-z0-9.-]*|'') echo "WG_ENDPOINT must be an IPv4 address or DNS name (no scheme or port)" >&2; exit 2 ;;
esac
case "$WG_PORT" in *[!0-9]*|'') echo "WG_PORT must be a number" >&2; exit 2 ;; esac
[ "$WG_PORT" -ge 1 ] && [ "$WG_PORT" -le 65535 ] || { echo "WG_PORT must be between 1 and 65535" >&2; exit 2; }
case "$WG_INTERFACE" in *[!A-Za-z0-9_.-]*|'') echo "WG_INTERFACE contains invalid characters" >&2; exit 2 ;; esac
case "$WG_SERVER_CIDR$WG_CLIENT_CIDR$WG_SUBNET" in *[!0-9./]*) echo "WireGuard addresses must use numeric IPv4 CIDR notation" >&2; exit 2 ;; esac
case "$WG_CLIENT_DNS" in *[!0-9.,:]*|'') echo "WG_CLIENT_DNS must contain IPv4/IPv6 address literals" >&2; exit 2 ;; esac
case "$WG_CLIENT_MTU$WG_KEEPALIVE" in *[!0-9]*) echo "MTU and keepalive must be numeric" >&2; exit 2 ;; esac
[ "$WG_CLIENT_MTU" -ge 576 ] && [ "$WG_CLIENT_MTU" -le 9000 ] || { echo "WG_CLIENT_MTU must be between 576 and 9000" >&2; exit 2; }
[ "$WG_KEEPALIVE" -ge 0 ] && [ "$WG_KEEPALIVE" -le 65535 ] || { echo "WG_KEEPALIVE must be between 0 and 65535" >&2; exit 2; }

mkdir -p "$DATA_DIR" "$CONFIG_DIR/client"
chmod 0700 "$DATA_DIR" "$CONFIG_DIR" "$CONFIG_DIR/client"

SERVER_PRIVATE="$DATA_DIR/server_private.key"
CLIENT_PRIVATE="$DATA_DIR/client_private.key"
SERVER_PUBLIC="$DATA_DIR/server_public.key"
CLIENT_PUBLIC="$DATA_DIR/client_public.key"

if [ ! -s "$SERVER_PRIVATE" ]; then wg genkey > "$SERVER_PRIVATE"; fi
if [ ! -s "$CLIENT_PRIVATE" ]; then wg genkey > "$CLIENT_PRIVATE"; fi
chmod 0600 "$SERVER_PRIVATE" "$CLIENT_PRIVATE"
wg pubkey < "$SERVER_PRIVATE" > "$SERVER_PUBLIC"
wg pubkey < "$CLIENT_PRIVATE" > "$CLIENT_PUBLIC"
chmod 0600 "$SERVER_PUBLIC" "$CLIENT_PUBLIC"

SERVER_PUBLIC_VALUE=$(cat "$SERVER_PUBLIC")
SERVER_PRIVATE_VALUE=$(cat "$SERVER_PRIVATE")
CLIENT_PUBLIC_VALUE=$(cat "$CLIENT_PUBLIC")
CLIENT_PRIVATE_VALUE=$(cat "$CLIENT_PRIVATE")

cat > "$CONFIG_DIR/$WG_INTERFACE.conf" <<EOF
[Interface]
Address = $WG_SERVER_CIDR
ListenPort = $WG_PORT
PrivateKey = $SERVER_PRIVATE_VALUE
SaveConfig = false
PostUp = iptables -A FORWARD -i $WG_INTERFACE -j ACCEPT; iptables -A FORWARD -o $WG_INTERFACE -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; iptables -t nat -A POSTROUTING -s $WG_SUBNET -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i $WG_INTERFACE -j ACCEPT; iptables -D FORWARD -o $WG_INTERFACE -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; iptables -t nat -D POSTROUTING -s $WG_SUBNET -o eth0 -j MASQUERADE

[Peer]
# Single development/beta peer. Do not expose this generated profile to multiple installations.
PublicKey = $CLIENT_PUBLIC_VALUE
AllowedIPs = $WG_CLIENT_CIDR
EOF
chmod 0600 "$CONFIG_DIR/$WG_INTERFACE.conf"

cat > "$DATA_DIR/client.conf" <<EOF
[Interface]
Address = $WG_CLIENT_CIDR
PrivateKey = $CLIENT_PRIVATE_VALUE
DNS = $WG_CLIENT_DNS
MTU = $WG_CLIENT_MTU

[Peer]
PublicKey = $SERVER_PUBLIC_VALUE
AllowedIPs = 0.0.0.0/0
Endpoint = $WG_ENDPOINT:$WG_PORT
PersistentKeepalive = $WG_KEEPALIVE
EOF
chmod 0600 "$DATA_DIR/client.conf"

if [ -e "/sys/module/wireguard" ]; then
    echo "WireGuard kernel module detected"
else
    echo "WireGuard kernel module is not visible; wg-quick will report whether the host can provide it" >&2
fi

echo "Starting WilyScout WireGuard egress gateway on UDP/$WG_PORT"
echo "Client profile written to persistent volume: $DATA_DIR/client.conf (contains a private key; keep it secret)"
wg-quick up "$CONFIG_DIR/$WG_INTERFACE.conf"

stop() {
    wg-quick down "$CONFIG_DIR/$WG_INTERFACE.conf" || true
}
trap stop INT TERM EXIT

# Keep the container alive while wg-quick owns the interface; fail if the interface disappears.
while ip link show "$WG_INTERFACE" >/dev/null 2>&1; do
    sleep 5
done

echo "WireGuard interface disappeared; exiting so Docker can restart the gateway" >&2
exit 1
