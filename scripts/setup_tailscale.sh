#!/usr/bin/env sh
set -eu

if ! command -v tailscale >/dev/null 2>&1; then
  echo "Install Tailscale from https://tailscale.com/download first." >&2
  exit 1
fi
tailscale up "$@"
IP=$(tailscale ip -4 | head -n 1)
if [ -z "$IP" ]; then
  echo "Tailscale connected but did not report an IPv4 address." >&2
  exit 1
fi
DNS=$(tailscale status --json | python -c "import json,sys; print((json.load(sys.stdin).get('Self',{}).get('DNSName') or '').rstrip('.'))")
printf 'Tailscale IPv4: %s\n' "$IP"
if [ -n "$DNS" ]; then
  printf 'MagicDNS: %s\n' "$DNS"
fi
printf 'Open the Academy at http://%s:8000/\n' "$IP"
