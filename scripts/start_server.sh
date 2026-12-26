#!/usr/bin/env sh
set -eu
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"
python -m pip install -r backend/requirements.txt
if ! command -v npm >/dev/null 2>&1; then
  echo "Node.js and npm are required to build the frontend." >&2
  exit 1
fi
cd frontend
npm install
npm run build
cd "$ROOT_DIR"
python scripts/seed_admin.py
export PYTHONPATH="$ROOT_DIR${PYTHONPATH:+:$PYTHONPATH}"
exec python scripts/run_server.py
