#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Run the Focus Group tool locally and expose it via ngrok.
#
# Dev mode (AUTH_DISABLED=true) skips Microsoft SSO so you get a working public
# demo fast. The backend serves the HTML frontend on the same port, so you only
# need ONE ngrok tunnel.
#
# SECURITY: dev mode leaves /api/feedback open. We protect the tunnel with
# ngrok basic-auth so randoms can't hit your endpoint and burn API credits.
# Never use AUTH_DISABLED in production (the app refuses to start if you do).
#
# Usage:
#   export GROQ_API_KEY=gsk_...
#   ./run-ngrok.sh
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

PORT="${PORT:-3001}"
BASIC_AUTH_USER="${BASIC_AUTH_USER:-demo}"
BASIC_AUTH_PASS="${BASIC_AUTH_PASS:-changeme-$(date +%s)}"

if [ -z "${GROQ_API_KEY:-}" ]; then
  echo "ERROR: set GROQ_API_KEY first:  export GROQ_API_KEY=gsk_..."
  exit 1
fi

if ! command -v ngrok >/dev/null 2>&1; then
  echo "ERROR: ngrok not found. Install from https://ngrok.com/download and run 'ngrok config add-authtoken <token>'."
  exit 1
fi

# ── Backend in dev mode (SSO bypassed, frontend served from same origin) ──────
cd "$(dirname "$0")/backend"
if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt

export ENVIRONMENT=development
export AUTH_DISABLED=true
export PORT
export SESSIONS_DIR="./sessions"

echo "Starting backend on http://localhost:${PORT} (SSO disabled for testing)..."
python -m uvicorn main:app --host 0.0.0.0 --port "${PORT}" &
BACKEND_PID=$!
trap 'kill $BACKEND_PID 2>/dev/null || true' EXIT
sleep 3

echo
echo "Opening ngrok tunnel (protected with basic auth)..."
echo "  Username: ${BASIC_AUTH_USER}"
echo "  Password: ${BASIC_AUTH_PASS}"
echo
ngrok http "${PORT}" --basic-auth "${BASIC_AUTH_USER}:${BASIC_AUTH_PASS}"
