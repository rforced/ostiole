#!/bin/sh
# Starts the real ostiole binary against a throwaway config directory for
# Playwright. Set OSTIOLE_BIN to reuse a prebuilt binary (CI does),
# E2E_PORT to listen elsewhere than 18090, E2E_SEED to start from a copy of
# a directory, and E2E_DIR to use a directory and keep it.
set -eu
cd "$(dirname "$0")/.."
BIN="${OSTIOLE_BIN:-../bin/ostiole}"
if [ ! -x "$BIN" ]; then
  echo "building $BIN" >&2
  (cd .. && go build -o bin/ostiole ./cmd/ostiole)
fi
DIR="${E2E_DIR:-$(mktemp -d)}"
if [ -n "${E2E_SEED:-}" ]; then
  cp -a "$E2E_SEED/." "$DIR"
fi
# A named package manager rather than whatever the host happens to have,
# so the updates card looks the same everywhere. The server is not root,
# so nothing is ever run through it. Releases are asked of the stand-in
# 28-updates.spec.ts runs, never of GitHub, and dynamic DNS writes to the
# one 29-ddns.spec.ts runs, never to Cloudflare, and the AI assistant asks
# the one 31-ai.spec.ts runs on the loopback, which a router never reads.
# Backups and log files go beside the configuration, since the server may
# not write /var. Lists come from servers the specs run on the loopback too.
# Gateways answer as probes.json in the directory says, since the server
# cannot probe.
set -- \
  --config-dir "$DIR" --nft "$PWD/e2e/nft-stub.sh" --tc "$PWD/e2e/tc-stub.sh" \
  --smartctl "$PWD/e2e/smartctl-stub.sh" \
  --network-backend none \
  --package-manager dnf \
  --update-api http://127.0.0.1:18096 \
  --cloudflare-api http://127.0.0.1:18097 \
  --ai-on-loopback \
  --lists-on-loopback \
  --fake-probes "$DIR/probes.json" \
  --backup-dir "$DIR/backups" \
  --log-dir "$DIR/log"
if [ -n "${E2E_FAKE_FIREWALL_LOG:-}" ]; then
  set -- "$@" --fake-firewall-log "$E2E_FAKE_FIREWALL_LOG"
fi
if [ -n "${E2E_FAKE_WAF_LOG:-}" ]; then
  set -- "$@" --fake-waf-log "$E2E_FAKE_WAF_LOG"
fi
if [ -n "${E2E_FAKE_REQUEST_LOG:-}" ]; then
  set -- "$@" --fake-request-log "$E2E_FAKE_REQUEST_LOG"
fi
"$BIN" "$@" serve --listen "127.0.0.1:${E2E_PORT:-18090}" --log-level warn &
pid=$!
# The e2e fixtures stop the server with SIGTERM. The shell stays to remove
# the directory once the server has gone, which an exec would not; it
# passes the signal on, since a background child ignores SIGINT.
trap 'kill "$pid" 2>/dev/null || true' INT TERM
wait "$pid" || true
# A trapped signal ends the first wait at once; this one waits for the
# server to exit.
wait "$pid" 2>/dev/null || true
if [ -z "${E2E_DIR:-}" ]; then
  rm -rf "$DIR"
fi
