#!/usr/bin/env sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root to create and start the wg0 interface." >&2
  exit 1
fi

if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1; then
  echo "Install WireGuard tools (wg and wg-quick) before running this script." >&2
  exit 1
fi

ENDPOINT=
SERVER_ADDRESS=10.77.0.1/24
CLIENT_ADDRESS=10.77.0.2/32
CLIENT_ALLOWED=10.77.0.0/24
LISTEN_PORT=51820

while [ "$#" -gt 0 ]; do
  case "$1" in
    --endpoint)
      [ "$#" -ge 2 ] || { echo "--endpoint requires a public-host:port value." >&2; exit 2; }
      ENDPOINT=$2
      shift 2
      ;;
    --server-address)
      [ "$#" -ge 2 ] || { echo "--server-address requires an IP/CIDR." >&2; exit 2; }
      SERVER_ADDRESS=$2
      shift 2
      ;;
    --client-address)
      [ "$#" -ge 2 ] || { echo "--client-address requires an IP/CIDR." >&2; exit 2; }
      CLIENT_ADDRESS=$2
      shift 2
      ;;
    --client-allowed-ips)
      [ "$#" -ge 2 ] || { echo "--client-allowed-ips requires an IP/CIDR." >&2; exit 2; }
      CLIENT_ALLOWED=$2
      shift 2
      ;;
    --listen-port)
      [ "$#" -ge 2 ] || { echo "--listen-port requires a port number." >&2; exit 2; }
      LISTEN_PORT=$2
      shift 2
      ;;
    *)
      echo "Usage: $0 --endpoint HOST:PORT [--server-address IP/CIDR] [--client-address IP/CIDR] [--client-allowed-ips IP/CIDR] [--listen-port PORT]" >&2
      exit 2
      ;;
  esac
done

if [ -z "$ENDPOINT" ] || ! printf '%s' "$ENDPOINT" | grep -Eq '^[A-Za-z0-9.:[\]-]+:[0-9]{1,5}$'; then
  echo "Provide the reachable WireGuard endpoint, for example vpn.example.net:51820." >&2
  exit 2
fi
case "$SERVER_ADDRESS:$CLIENT_ADDRESS:$CLIENT_ALLOWED:$LISTEN_PORT" in
  *[!0-9./:]*)
    echo "Tunnel addresses must be IPv4 CIDRs and the listen port must be numeric." >&2
    exit 2
    ;;
esac
case "$LISTEN_PORT" in
  ''|*[!0-9]*) echo "The listen port must be numeric." >&2; exit 2 ;;
esac
if [ "$LISTEN_PORT" -lt 1 ] || [ "$LISTEN_PORT" -gt 65535 ]; then
  echo "The listen port must be between 1 and 65535." >&2
  exit 2
fi
ENDPOINT_PORT=${ENDPOINT##*:}
case "$ENDPOINT_PORT" in
  ''|*[!0-9]*) echo "The endpoint port must be numeric." >&2; exit 2 ;;
esac
if [ "$ENDPOINT_PORT" -lt 1 ] || [ "$ENDPOINT_PORT" -gt 65535 ]; then
  echo "The endpoint port must be between 1 and 65535." >&2
  exit 2
fi
python3 - "$SERVER_ADDRESS" "$CLIENT_ADDRESS" "$CLIENT_ALLOWED" <<'PY'
import ipaddress
import sys

for value in sys.argv[1:]:
    try:
        address = ipaddress.ip_interface(value)
    except ValueError as exc:
        raise SystemExit(f"Invalid tunnel address {value!r}: {exc}")
    if address.version != 4:
        raise SystemExit(f"Tunnel address {value!r} must be IPv4.")
PY

CONFIG_DIR=/etc/wireguard
SERVER_CONFIG=$CONFIG_DIR/wg0.conf
CLIENT_CONFIG=/root/sectornova-wireguard-client.conf
if [ -e "$SERVER_CONFIG" ] || [ -e "$CLIENT_CONFIG" ]; then
  echo "Refusing to overwrite an existing wg0 or client configuration." >&2
  exit 1
fi
install -d -m 700 "$CONFIG_DIR"

SERVER_PRIVATE=$(wg genkey)
SERVER_PUBLIC=$(printf '%s' "$SERVER_PRIVATE" | wg pubkey)
CLIENT_PRIVATE=$(wg genkey)
CLIENT_PUBLIC=$(printf '%s' "$CLIENT_PRIVATE" | wg pubkey)
umask 077
cat > "$SERVER_CONFIG" <<EOF
[Interface]
Address = $SERVER_ADDRESS
ListenPort = $LISTEN_PORT
PrivateKey = $SERVER_PRIVATE

[Peer]
PublicKey = $CLIENT_PUBLIC
AllowedIPs = $CLIENT_ADDRESS
EOF

cat > "$CLIENT_CONFIG" <<EOF
[Interface]
Address = $CLIENT_ADDRESS
PrivateKey = $CLIENT_PRIVATE

[Peer]
PublicKey = $SERVER_PUBLIC
Endpoint = $ENDPOINT
AllowedIPs = $CLIENT_ALLOWED
PersistentKeepalive = 25
EOF

chmod 600 "$SERVER_CONFIG" "$CLIENT_CONFIG"
wg-quick up wg0
printf 'wg0 is up. Server public key: %s\n' "$SERVER_PUBLIC"
printf 'Client configuration created at %s; transfer it securely to the authorized peer.\n' "$CLIENT_CONFIG"
printf 'Allow inbound UDP/%s only from authorized VPN peers in the host/router firewall.\n' "$LISTEN_PORT"
printf 'Verify the interface with: ip address show wg0\n'
