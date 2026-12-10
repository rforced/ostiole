#!/usr/bin/env bash
# Live smoke test of the AI assistant against DeepInfra. By hand only: no CI
# job and no gate runs it, since it spends a few cents of the key's credit.
#
#   OSTIOLE_AI_LIVE_KEY=... scripts/ai-smoke.sh
#
# It starts a throwaway daemon in a scratch directory, saves the key there,
# sends one invented configuration and five questions through the real
# preview and ask endpoints, and prints pass or fail for each, with tokens
# and latency. It also says whether DeepInfra took the strict schema with
# its nullable objects. Every name and address in it is made up. The key
# comes from the environment, is never printed or passed on a command line,
# and goes with the scratch directory when the script ends.
#
# Optional: OSTIOLE_AI_LIVE_MODEL (default: the router's default model),
# OSTIOLE_BIN (default bin/ostiole, built when missing) and
# OSTIOLE_SMOKE_PORT (default 18197).
set -euo pipefail
# The last command of a pipeline runs here, so call can set what its caller reads.
shopt -s lastpipe
cd "$(dirname "$0")/.."

if [ -z "${OSTIOLE_AI_LIVE_KEY:-}" ]; then
  echo "Set OSTIOLE_AI_LIVE_KEY to a DeepInfra key." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as a normal user: the scratch daemon must not manage this machine." >&2
  exit 2
fi
for tool in curl jq; do
  command -v "$tool" >/dev/null || { echo "$tool is needed." >&2; exit 2; }
done

BIN="${OSTIOLE_BIN:-bin/ostiole}"
PORT="${OSTIOLE_SMOKE_PORT:-18197}"
BASE="http://127.0.0.1:$PORT/api/v1"
if [ ! -x "$BIN" ]; then
  echo "building $BIN" >&2
  go build -o "$BIN" ./cmd/ostiole
fi

DIR="$(mktemp -d)"
pid=""
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  rm -rf "$DIR"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The configuration the questions are asked of. It is posted as a draft and
# never applied. Names the closed list of kind words does not hold (lobelia,
# quartz, example.net) and the documentation ranges must not reach DeepInfra.
FIXTURE="$(
  jq -c . <<'JSON'
{
  "version": 16,
  "system": {
    "hostname": "router",
    "management": {"webPort": 8443, "sshPort": 22, "sshPasswords": false}
  },
  "zones": [{"name": "lan"}, {"name": "guest"}, {"name": "wan", "external": true}],
  "interfaces": [
    {"name": "lan0", "zone": "lan", "enabled": true,
     "ipv4": {"mode": "static", "address": "192.0.2.1/24"}, "ipv6": {"mode": "none"}},
    {"name": "guest0", "zone": "guest", "enabled": true,
     "ipv4": {"mode": "static", "address": "198.51.100.1/24"}, "ipv6": {"mode": "none"}},
    {"name": "wan0", "zone": "wan", "enabled": true,
     "ipv4": {"mode": "static", "address": "203.0.113.2/24", "gateway": "203.0.113.1"},
     "ipv6": {"mode": "none"}}
  ],
  "aliases": [
    {"name": "lobelia_printers", "type": "hosts", "entries": ["192.0.2.30", "192.0.2.31"]}
  ],
  "rules": [
    {"id": "r1", "enabled": true, "zone": "lan", "action": "accept", "protocol": "any",
     "source": {}, "destination": {}}
  ],
  "nat": {"outbound": {"mode": "hybrid"}},
  "services": {
    "dhcp": {
      "enabled": true,
      "servers": [
        {"interface": "lan0", "enabled": true, "rangeStart": "192.0.2.100", "rangeEnd": "192.0.2.200"}
      ],
      "staticLeases": [{"mac": "00:00:5e:00:53:14", "ip": "192.0.2.20", "hostname": "quartz-nas"}]
    },
    "dns": {"enabled": true, "interfaces": ["lan0"], "domain": "lab.example.net"},
    "upnp": {"enabled": false}
  },
  "blocking": {"enforce": {}},
  "updates": {"system": {}, "ostiole": {}}
}
JSON
)"

# What must not appear in the text that goes out, whatever the question says.
LEAKS=(lobelia quartz example.net 192.0.2. 198.51.100. 203.0.113. 00:00:5e)

QUESTIONS=(
  'let guest reach lobelia_printers on port 631'
  'forward port 8443 on the wan to quartz-nas on port 443'
  'make an alias called cctv with 192.0.2.40 and 192.0.2.41'
  'masquerade guest traffic leaving through wan'
  'allow ssh from lan to the router'
)
# One jq test per question, on what the router answered: the item it should hold.
CHECKS=(
  '.items | any(.kind == "rule" and .value.zone == "guest" and .value.action == "accept" and ((.value.destination.ports // []) | index("631")))'
  '.items | any(.kind == "portForward" and .value.zone == "wan" and .value.target == "192.0.2.20" and (.value.ports | index("8443")) and .value.targetPort == "443")'
  '.items | any(.kind == "alias" and .value.type == "hosts" and (.value.entries | sort) == ["192.0.2.40", "192.0.2.41"])'
  '.items | any(.kind == "outboundRule" and .value.zone == "wan")'
  '.items | any(.kind == "rule" and .value.zone == "lan" and .value.destination.self == true and ((.value.destination.ports // []) | index("22")))'
)

# The daemon gets neither the key nor the host's network: a stub for each
# tool it would run as root, no network backend, and the stand-in flags
# web/e2e/serve.sh passes. Releases and dynamic DNS go to a loopback port
# nothing listens on, so only the AI assistant can reach DeepInfra, and only
# once the key is saved.
env -u OSTIOLE_AI_LIVE_KEY "$BIN" --config-dir "$DIR" \
  --nft "$PWD/web/e2e/nft-stub.sh" --tc "$PWD/web/e2e/tc-stub.sh" \
  --smartctl "$PWD/web/e2e/smartctl-stub.sh" --network-backend none \
  --package-manager dnf \
  --update-api http://127.0.0.1:1 --cloudflare-api http://127.0.0.1:1 \
  --lists-on-loopback --fake-probes "$DIR/probes.json" \
  --backup-dir "$DIR/backups" --log-dir "$DIR/log" \
  serve --listen "127.0.0.1:$PORT" --log-level warn >"$DIR/daemon.log" 2>&1 &
pid=$!
for _ in $(seq 100); do
  curl -sf "$BASE/health" >/dev/null 2>&1 && break
  kill -0 "$pid" 2>/dev/null || { echo "the daemon did not start" >&2; exit 1; }
  sleep 0.1
done

JAR="$DIR/cookies"
OUT="$DIR/out.json"
STATUS=""
SECONDS_TAKEN=""

# call METHOD PATH [body on stdin]: the answer lands in $OUT, its status in
# $STATUS and its time in $SECONDS_TAKEN. A body never reaches an argument
# list, so a key stays out of ps.
call() {
  local method="$1" path="$2" body="$DIR/body.json" result
  : >"$body"
  [ "$method" = GET ] || cat >"$body"
  result="$(curl -sS -o "$OUT" -w '%{http_code} %{time_total}' -X "$method" \
    -b "$JAR" -c "$JAR" -H 'X-Requested-With: ostiole' -H 'Content-Type: application/json' \
    --data-binary @"$body" "$BASE$path")"
  rm -f "$body"
  STATUS="${result%% *}"
  SECONDS_TAKEN="${result##* }"
}

ok() { [[ "$STATUS" == 2* ]]; }

refused() {
  echo "$1: $(jq -r '.error // "no reason given"' "$OUT") (HTTP $STATUS)" >&2
  exit 1
}

PASSWORD="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
jq -n --arg password "$PASSWORD" '{username: "smoke", password: $password}' | call POST /setup
ok || refused "could not set up the scratch daemon"
jq -n --arg password "$PASSWORD" '{username: "smoke", password: $password}' | call POST /auth/login
ok || refused "could not sign in to the scratch daemon"

call GET /ai/settings
MODEL="${OSTIOLE_AI_LIVE_MODEL:-$(jq -r .model "$OUT")}"
echo "model: $MODEL"

# Saving turns it on, which asks DeepInfra about the key and the model.
jq -n --arg model "$MODEL" '{enabled: true, model: $model, key: env.OSTIOLE_AI_LIVE_KEY}' |
  call PUT /ai/settings
ok || refused "DeepInfra did not accept the key or the model"

failed=0
accepted=0
tokens_in=0
tokens_out=0
for i in "${!QUESTIONS[@]}"; do
  n=$((i + 1))
  question="${QUESTIONS[$i]}" check="${CHECKS[$i]}"
  request="$(jq -n --arg q "$question" --argjson config "$FIXTURE" '{question: $q, config: $config}')"

  # The text that would go out holds nothing of the fixture.
  printf '%s' "$request" | call POST /ai/preview
  if ! ok; then
    echo "FAIL  Q$n  preview refused: $(jq -r '.error // "no reason given"' "$OUT")"
    failed=$((failed + 1))
    continue
  fi
  hash="$(jq -r .hash "$OUT")"
  jq -r .text "$OUT" >"$DIR/text"
  leaked=""
  for word in "${LEAKS[@]}"; do
    if grep -qiF -- "$word" "$DIR/text"; then leaked="$leaked $word"; fi
  done
  if [ -n "$leaked" ]; then
    echo "FAIL  Q$n  the text that goes out holds:$leaked"
    failed=$((failed + 1))
    continue
  fi

  printf '%s' "$request" | jq --arg hash "$hash" '. + {previewHash: $hash}' | call POST /ai/ask
  if ! ok; then
    echo "FAIL  Q$n  HTTP $STATUS: $(jq -r '.error // "no reason given"' "$OUT")"
    failed=$((failed + 1))
    continue
  fi
  accepted=1
  in="$(jq -r '.usage.in // 0' "$OUT")"
  out="$(jq -r '.usage.out // 0' "$OUT")"
  tokens_in=$((tokens_in + in))
  tokens_out=$((tokens_out + out))
  flags="$(jq -r '[.items[]?.flags[]?.code] | unique | join(",")' "$OUT")"
  if jq -e "$check" "$OUT" >/dev/null 2>&1; then
    verdict=PASS
  else
    verdict=FAIL
    failed=$((failed + 1))
  fi
  printf '%s  Q%s  %s  in=%s out=%s  %ss  flags=%s\n' "$verdict" "$n" \
    "$(jq -r '.status + (if .reason then " (" + .reason + ")" else "" end)' "$OUT")" \
    "$in" "$out" "$SECONDS_TAKEN" "${flags:--}"
  if [ "$verdict" = FAIL ]; then
    jq -r '(.explanation // empty), (.issues[]? | "  " + .path + ": " + .message)' "$OUT" | sed 's/^/      /'
  fi
done

if [ "$accepted" = 1 ]; then
  echo "strict schema with nullable objects: accepted"
else
  echo "strict schema with nullable objects: not shown to be accepted (no ask got an answer)"
  failed=$((failed + 1))
fi
echo "tokens: $tokens_in in, $tokens_out out"
if [ "$failed" -ne 0 ]; then
  echo "$failed problem(s)"
  exit 1
fi
echo "all passed"
