#!/usr/bin/env sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root to install/remove the optional SECTORNOVA-DROP logging rule." >&2
  exit 1
fi

if [ "${1:-}" = "--disable" ]; then
  iptables -D INPUT -m conntrack --ctstate INVALID -m limit --limit 10/second --limit-burst 20 -j LOG --log-prefix "SECTORNOVA-DROP " 2>/dev/null || true
  echo "Removed the optional invalid-packet logging rule when present."
  exit 0
fi

if iptables -C INPUT -m conntrack --ctstate INVALID -m limit --limit 10/second --limit-burst 20 -j LOG --log-prefix "SECTORNOVA-DROP " 2>/dev/null; then
  echo "SECTORNOVA-DROP rule already exists."
  exit 0
fi

iptables -I INPUT 1 -m conntrack --ctstate INVALID -m limit --limit 10/second --limit-burst 20 -j LOG --log-prefix "SECTORNOVA-DROP "
echo "Installed rate-limited logging for INVALID inbound packets only."
echo "This does not log every firewall drop; place equivalent logging in your firewall's actual drop/reject rules for complete drop visibility."
