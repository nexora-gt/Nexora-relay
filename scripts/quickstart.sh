#!/usr/bin/env bash
# Build and run the Nexora relay natively.
#
# Requirements: Go 1.27+.
#
# Environment overrides:
#   NEXORA_RELAY_EXTERNAL_URL   http://localhost:19090
#   NEXORA_RELAY_REGISTRATION_TOKEN
#   NEXORA_RELAY_ADMIN_TOKEN
#   NEXORA_RELAY_CONFIG         path to a JSON config (defaults to configs/relay.local.json, then configs/relay.example.json)
#
# Usage:
#   ./scripts/quickstart.sh                 # build and start
#   ./scripts/quickstart.sh --build-only    # build binary only
set -euo pipefail

cd "$(dirname "$0")/.."

BUILD_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --build-only) BUILD_ONLY=1 ;;
    -h|--help)
      sed -n '1,17p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (try --help)" >&2
      exit 2
      ;;
  esac
done

if ! command -v go >/dev/null 2>&1; then
  echo "Missing required command: go" >&2
  exit 1
fi

mkdir -p bin
BIN="bin/nexora-relay"
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*) BIN="bin/nexora-relay.exe" ;;
esac

echo "==> Building relay binary ($BIN)"
go build -trimpath -o "$BIN" ./cmd/nexora-relay

if [ "$BUILD_ONLY" -eq 1 ]; then
  echo "Built $BIN"
  exit 0
fi

CONFIG="${NEXORA_RELAY_CONFIG:-}"
if [ -z "$CONFIG" ]; then
  if [ -f configs/relay.local.json ]; then
    CONFIG="configs/relay.local.json"
  else
    CONFIG="configs/relay.example.json"
  fi
fi

export NEXORA_RELAY_EXTERNAL_URL="${NEXORA_RELAY_EXTERNAL_URL:-http://localhost:19090}"
echo "==> Starting Nexora relay"
echo "    URL:     $NEXORA_RELAY_EXTERNAL_URL"
echo "    Config:  $CONFIG"
echo "    Admin:   ${NEXORA_RELAY_EXTERNAL_URL%/}/admin (set admin_token to enable)"
echo "    Health:  ${NEXORA_RELAY_EXTERNAL_URL%/}/healthz"

exec "$BIN" --config "$CONFIG"
