#!/usr/bin/env sh
set -eu

ALLOW_FROM=any
while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-from)
      [ "$#" -ge 2 ] || {
        echo "Usage: $0 [--allow-from CIDR|any]" >&2
        exit 2
      }
      ALLOW_FROM=$2
      shift 2
      ;;
    *)
      echo "Usage: $0 [--allow-from CIDR|any]" >&2
      exit 2
      ;;
  esac
done

if [ "$ALLOW_FROM" = any ]; then
  exec sudo ufw allow 8000/tcp
fi

exec sudo ufw allow from "$ALLOW_FROM" to any port 8000 proto tcp
