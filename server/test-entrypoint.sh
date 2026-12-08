#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
MOCK_BIN="$TMP/bin"
mkdir -p "$MOCK_BIN"

cat > "$MOCK_BIN/wg" <<'MOCK'
#!/bin/sh
set -eu
case "${1:-}" in
    genkey) cat /proc/sys/kernel/random/uuid | tr -d '-' ;;
    pubkey) IFS= read -r key; printf 'public-%s\n' "$key" ;;
    *) echo "unexpected wg call: $*" >&2; exit 2 ;;
esac
MOCK
cat > "$MOCK_BIN/wg-quick" <<'MOCK'
#!/bin/sh
set -eu
[ "$#" -eq 2 ]
[ "$1" = up ] || [ "$1" = down ]
[ -s "$2" ]
MOCK
cat > "$MOCK_BIN/ip" <<'MOCK'
#!/bin/sh
# The fake interface vanishes immediately after startup to end the service loop in this test.
exit 1
MOCK
chmod 0755 "$MOCK_BIN"/*

set +e
PATH="$MOCK_BIN:/usr/bin:/bin" \
DATA_DIR="$TMP/data" \
CONFIG_DIR="$TMP/etc/wireguard" \
WG_ENDPOINT="vpn.example.net" \
WG_PORT=51820 \
"$ROOT/entrypoint.sh" >"$TMP/log" 2>&1
status=$?
set -e
# The service intentionally exits nonzero if its interface disappears; the test fake does that.
[ "$status" -eq 1 ] || { cat "$TMP/log" >&2; echo "unexpected entrypoint exit: $status" >&2; exit 1; }

SERVER_CONF="$TMP/etc/wireguard/wg0.conf"
CLIENT_CONF="$TMP/data/client.conf"
[ -s "$SERVER_CONF" ]
[ -s "$CLIENT_CONF" ]
grep -q '^ListenPort = 51820$' "$SERVER_CONF"
grep -q '^AllowedIPs = 10.77.0.2/32$' "$SERVER_CONF"
grep -q '^AllowedIPs = 0.0.0.0/0$' "$CLIENT_CONF"
grep -q '^Endpoint = vpn.example.net:51820$' "$CLIENT_CONF"
[ "$(stat -c '%a' "$TMP/data/server_private.key")" = 600 ]
[ "$(stat -c '%a' "$TMP/data/client_private.key")" = 600 ]
[ "$(stat -c '%a' "$CLIENT_CONF")" = 600 ]
echo 'gateway profile generation checks passed'
