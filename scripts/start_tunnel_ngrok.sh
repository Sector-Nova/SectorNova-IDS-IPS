#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
if ! command -v ngrok >/dev/null 2>&1; then
  echo "Install ngrok, configure its authtoken, and make it available on PATH." >&2
  exit 1
fi
exec python -m backend.app.services.tunnel_manager ngrok
