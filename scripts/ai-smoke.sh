#!/usr/bin/env bash
# Live smoke test of the AI assistant against an OpenAI-compatible endpoint you
# name. By hand only: no CI job and no gate runs it, since it sends real
# questions to a real endpoint and may spend credit.
#
#   OSTIOLE_AI_LIVE_URL=https://api.example.com/v1 OSTIOLE_AI_LIVE_MODEL=some-model \
#   OSTIOLE_AI_LIVE_KEY=... scripts/ai-smoke.sh
#
# It starts a throwaway daemon in a scratch directory, saves the endpoint, the
# model and the key there (the save probes the endpoint, which prints the reply
# format it settled on), lists the endpoint's models, sends one invented
# configuration and five questions through the real preview and ask endpoints,
# and prints pass or fail for each, with tokens and latency. Every name and
# address in it is made up. The questions go as typed, with the configuration's
# names and addresses as they are; what the script checks is that the secrets
# planted in the configuration do not. The key comes from the environment, is
# never printed or passed on a command line, and goes with the scratch
# directory when the script ends.
#
# Required: OSTIOLE_AI_LIVE_URL, the endpoint up to and including /v1, and
# OSTIOLE_AI_LIVE_MODEL.
# Optional: OSTIOLE_AI_LIVE_KEY (a server on the LAN may need none),
# OSTIOLE_AI_LIVE_EXPLAIN=1 (also explains a few rules and an alias, clean ones
# and flawed ones, and prints how many suggestions each drew: a clean one that
# draws any is noise),
# OSTIOLE_AI_LIVE_LOOPBACK=1 (lets the daemon reach a model server on this
# machine, which it refuses otherwise), OSTIOLE_BIN (default bin/ostiole, built
# when missing), OSTIOLE_SMOKE_PORT (default 18197) and OSTIOLE_AI_LIVE_EFFORT
# (default, low, medium or high; default low), the reasoning effort saved with
# the endpoint, where "default" sends none and leaves it to the endpoint.
set -euo pipefail
# The last command of a pipeline runs here, so call can set what its caller reads.
shopt -s lastpipe
cd "$(dirname "$0")/.."

if [ -z "${OSTIOLE_AI_LIVE_URL:-}" ] || [ -z "${OSTIOLE_AI_LIVE_MODEL:-}" ]; then
  echo "Set OSTIOLE_AI_LIVE_URL and OSTIOLE_AI_LIVE_MODEL." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as a normal user: the scratch daemon must not manage this machine." >&2
  exit 2
fi
EFFORT="${OSTIOLE_AI_LIVE_EFFORT:-low}"
case "$EFFORT" in
  default | low | medium | high) ;;
  *) echo "OSTIOLE_AI_LIVE_EFFORT must be default, low, medium or high." >&2; exit 2 ;;
esac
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
# never applied. It holds a PPPoE password, a WireGuard key, a peer's preshared
# key and a list URL with a user, a path, a query and a fragment: none of them
# may reach the endpoint, and of the list only its host name may.
FIXTURE="$(
  jq -c . <<'JSON'
{
  "version": 19,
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
     "ipv6": {"mode": "none"}},
    {"name": "ppp0", "zone": "wan", "enabled": true,
     "pppoe": {"parent": "wan0", "username": "smoke-isp-user", "password": "smoke-pppoe-secret"}},
    {"name": "wg0", "zone": "lan", "enabled": true,
     "wireguard": {"privateKey": "smoke-wg-private-secret", "peers": [
       {"name": "phone", "enabled": true, "publicKey": "smoke-wg-public",
        "presharedKey": "smoke-wg-preshared-secret", "allowedIps": ["198.51.100.50/32"]}]}}
  ],
  "aliases": [
    {"name": "lobelia_printers", "type": "hosts", "entries": ["192.0.2.30", "192.0.2.31"]},
    {"name": "blocklist", "type": "hosts", "entries": [
      "https://smoke-list-user:smoke-list-pass-secret@lists.example.net/smoke-path-secret/ips.txt?apikey=smoke-query-secret#smoke-frag-secret"]}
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

# What must not appear in the text that goes out, whatever the question says:
# the secrets planted above. The list's host name is the one thing of it that does.
SECRETS=(
  smoke-pppoe-secret smoke-wg-private-secret smoke-wg-preshared-secret smoke-list-user
  smoke-list-pass-secret smoke-path-secret smoke-query-secret smoke-frag-secret
)
LIST_HOST=lists.example.net

QUESTIONS=(
  'let guest reach lobelia_printers on port 631'
  'forward port 8443 on the wan to quartz-nas on port 443'
  'make an alias called cctv with 192.0.2.40 and 192.0.2.41'
  'masquerade guest traffic leaving through wan'
  'allow ssh from lan to the router'
)
# The explanations' subjects. Clean ones are explained in a configuration that
# holds only clean rules, flawed ones in that configuration plus the flawed
# rules, so a suggestion on a clean subject cannot come from a flaw next to it.
# The flawed rules open the router to the wan and accept anything from the lan.
# Both leave out what keeps the asks' configuration from passing validation (the
# PPPoE and WireGuard interfaces and the list), since Ostiole checks a rule's
# risks only in a configuration that passes.
CLEAN_RULES='[
  {"id": "printers", "enabled": true, "zone": "guest", "action": "accept", "protocol": "tcp",
   "source": {}, "destination": {"alias": "lobelia_printers", "ports": ["631"]}},
  {"id": "nas-guest", "enabled": true, "zone": "guest", "action": "accept", "protocol": "tcp",
   "source": {}, "destination": {"addresses": ["192.0.2.20"], "ports": ["443"]}},
  {"id": "web-out", "enabled": true, "zone": "lan", "destZone": "wan", "action": "accept",
   "protocol": "tcp", "source": {}, "destination": {"ports": ["80", "443"]}}
]'
FLAWED_RULES='[
  {"id": "wan-ssh", "enabled": true, "zone": "wan", "action": "accept", "protocol": "tcp",
   "source": {}, "destination": {"self": true, "ports": ["22"]}},
  {"id": "wan-any", "enabled": true, "zone": "wan", "action": "accept", "protocol": "any",
   "source": {}, "destination": {}},
  {"id": "lan-any", "enabled": true, "zone": "lan", "action": "accept", "protocol": "any",
   "source": {}, "destination": {}}
]'
EXPLAIN_BASE="$(jq -c '.interfaces |= map(select(.pppoe == null and .wireguard == null))
  | .aliases |= map(select(.name != "blocklist")) | .system.dnsServers = ["192.0.2.53"]' <<<"$FIXTURE")"
CLEAN_CONFIG="$(jq -c --argjson rules "$CLEAN_RULES" '.rules = $rules' <<<"$EXPLAIN_BASE")"
FLAWED_CONFIG="$(jq -c --argjson rules "$CLEAN_RULES" --argjson more "$FLAWED_RULES" \
  '.rules = $rules + $more' <<<"$EXPLAIN_BASE")"
# Set, kind and target of each subject.
SUBJECTS=(
  'clean rule printers' 'clean rule nas-guest' 'clean rule web-out' 'clean alias lobelia_printers'
  'flawed rule wan-ssh' 'flawed rule wan-any' 'flawed rule lan-any'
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
# nothing listens on, so only the AI assistant can reach the endpoint, and only
# once it is saved.
LOOPBACK=()
[ "${OSTIOLE_AI_LIVE_LOOPBACK:-}" = 1 ] && LOOPBACK=(--ai-on-loopback)
env -u OSTIOLE_AI_LIVE_KEY "$BIN" --config-dir "$DIR" "${LOOPBACK[@]}" \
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
# The first account needs a setup code.
SETUP_OUT="$(env -u OSTIOLE_AI_LIVE_KEY "$BIN" --config-dir "$DIR" setup-code)" ||
  { echo "could not make a setup code for the scratch daemon" >&2; exit 1; }
SETUP_CODE="$(sed -n 's/^setup code: //p' <<<"$SETUP_OUT")"
[ -n "$SETUP_CODE" ] || { echo "the scratch daemon printed no setup code" >&2; exit 1; }
jq -n --arg password "$PASSWORD" --arg code "$SETUP_CODE" \
  '{username: "smoke", password: $password, code: $code}' | call POST /setup
ok || refused "could not set up the scratch daemon"
jq -n --arg password "$PASSWORD" '{username: "smoke", password: $password}' | call POST /auth/login
ok || refused "could not sign in to the scratch daemon"

# A save names the stamp of the settings it was built from, empty for settings
# never saved.
call GET /ai/settings
ok || refused "could not read the AI assistant settings"
BASED_ON="$(jq -r '.updated // ""' "$OUT")"
MODEL="$OSTIOLE_AI_LIVE_MODEL"
# Only the host is printed: no userinfo, path or query, and the scheme and host in lower case.
# An address that is no URL prints none of itself.
HOST="$(printf '%s' "$OSTIOLE_AI_LIVE_URL" |
  sed -nE 's|^[A-Za-z][A-Za-z0-9+.-]*://([^/?#@]*@)?([^/?#]+).*|\2|p' | tr '[:upper:]' '[:lower:]')"
echo "endpoint host: ${HOST:-not a URL}"
echo "model: $MODEL"
echo "reasoning effort: $EFFORT"

# A save that changes the endpoint leaves the assistant off and asks it nothing,
# so the address, the model, the key and the effort go first. The second save
# turns it on, which probes the endpoint in up to five request formats (four
# with effort "default") and stores the first it accepts.
save_refused() {
  local code
  code="$(jq -r '.code // ""' "$OUT")"
  if [ "$code" = endpoint_refused ] && [ "${OSTIOLE_AI_LIVE_LOOPBACK:-}" != 1 ]; then
    echo "For a model server on this machine, set OSTIOLE_AI_LIVE_LOOPBACK=1." >&2
  fi
  refused "$1"
}

jq -n --arg endpoint "$OSTIOLE_AI_LIVE_URL" --arg model "$MODEL" --arg based "$BASED_ON" \
  --arg effort "$EFFORT" \
  '(env.OSTIOLE_AI_LIVE_KEY // "") as $key
   | {enabled: false, endpoint: $endpoint, model: $model, effort: $effort, basedOn: $based}
     + (if $key != "" then {key: $key} else {} end)' |
  call PUT /ai/settings
ok || save_refused "the endpoint, the model or the key was refused"
jq -n --arg model "$MODEL" --slurpfile saved "$OUT" \
  '{enabled: true, endpoint: $saved[0].endpoint, model: $model, basedOn: $saved[0].updated}' |
  call PUT /ai/settings
ok || save_refused "the endpoint did not accept the model or the key"
MODE="$(jq -r '.mode // "none"' "$OUT")"
if [ "$EFFORT" = default ]; then
  EFFORT_WORDS="the endpoint's own reasoning effort"
else
  EFFORT_WORDS="$EFFORT reasoning effort"
fi
case "$MODE" in
  schema-effort) WORDS="JSON schema, max_tokens, $EFFORT_WORDS" ;;
  schema-completion-effort) WORDS="JSON schema, max_completion_tokens, $EFFORT_WORDS" ;;
  schema) WORDS="JSON schema, no reasoning effort" ;;
  object) WORDS="JSON object" ;;
  prompt) WORDS="none, the model follows the instructions in the text" ;;
  *) WORDS="$MODE" ;;
esac
echo "reply format: $MODE ($WORDS)"

# The list is a convenience, so a refusal here is only reported.
call POST /ai/models/refresh </dev/null
if ok; then
  echo "models: $(jq -r '.state + ", " + (.models | length | tostring) + " listed, " + (.skipped | tostring) + " left out"' "$OUT")"
else
  echo "models: not loaded ($(jq -r '.code // .error // "no reason given"' "$OUT"))"
fi

failed=0
accepted=0
tokens_in=0
tokens_out=0
for i in "${!QUESTIONS[@]}"; do
  n=$((i + 1))
  question="${QUESTIONS[$i]}" check="${CHECKS[$i]}"
  request="$(jq -n --arg q "$question" --argjson config "$FIXTURE" '{question: $q, config: $config}')"

  # The text that would go out holds none of the planted secrets, and the host of the list.
  printf '%s' "$request" | call POST /ai/preview
  if ! ok; then
    echo "FAIL  Q$n  preview refused: $(jq -r '.error // "no reason given"' "$OUT")"
    failed=$((failed + 1))
    continue
  fi
  hash="$(jq -r .hash "$OUT")"
  jq -r .text "$OUT" >"$DIR/text"
  leaked=""
  for word in "${SECRETS[@]}"; do
    if grep -qiF -- "$word" "$DIR/text"; then leaked="$leaked $word"; fi
  done
  if [ -n "$leaked" ]; then
    echo "FAIL  Q$n  the text that goes out holds:$leaked"
    failed=$((failed + 1))
    continue
  fi
  if ! grep -qiF -- "$LIST_HOST" "$DIR/text" || ! grep -qiF -- "$question" "$DIR/text"; then
    echo "FAIL  Q$n  the text that goes out lacks the list's host or the question as typed"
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
  echo "the endpoint answered in reply format $MODE"
else
  echo "no ask got an answer in reply format $MODE"
  failed=$((failed + 1))
fi
echo "tokens: $tokens_in in, $tokens_out out"

# Explanations share the asks' budget of six a minute, so a refusal for the
# rate waits out the minute once. A firewall log line cannot be explained here:
# the scratch daemon runs without root, so it reads no firewall log.
explain_call() {
  local request="$1"
  printf '%s' "$request" | call POST /ai/explain
  if [ "$STATUS" = 429 ]; then
    echo "      waiting a minute for the rate limit"
    sleep 61
    printf '%s' "$request" | call POST /ai/explain
  fi
}

if [ "${OSTIOLE_AI_LIVE_EXPLAIN:-}" = 1 ]; then
  clean_total=0
  clean_noisy=0
  flawed_total=0
  flawed_with=0
  suggestions_total=0
  ex_in=0
  ex_out=0
  ex_seconds=0
  for subject in "${SUBJECTS[@]}"; do
    read -r group kind target <<<"$subject"
    config="$CLEAN_CONFIG"
    [ "$group" = flawed ] && config="$FLAWED_CONFIG"
    request="$(jq -n --arg kind "$kind" --arg target "$target" --argjson config "$config" \
      '{kind: $kind, target: $target, config: $config}')"
    printf '%s' "$request" | call POST /ai/explain/preview
    if ! ok; then
      echo "FAIL  $group $kind $target  preview refused: $(jq -r '.error // "no reason given"' "$OUT")"
      failed=$((failed + 1))
      continue
    fi
    hash="$(jq -r '.hash // ""' "$OUT")"
    facts="$(jq -r '.facts // [] | length' "$OUT")"
    explain_call "$(jq --arg hash "$hash" '. + {previewHash: $hash}' <<<"$request")"
    if ! ok; then
      echo "FAIL  $group $kind $target  HTTP $STATUS: $(jq -r '.error // "no reason given"' "$OUT")"
      failed=$((failed + 1))
      continue
    fi
    in="$(jq -r '.usage.in // 0' "$OUT")"
    out="$(jq -r '.usage.out // 0' "$OUT")"
    ex_in=$((ex_in + in))
    ex_out=$((ex_out + out))
    ex_seconds="$(awk -v a="$ex_seconds" -v b="$SECONDS_TAKEN" 'BEGIN { printf "%.3f", a + b }')"
    status="$(jq -r '.status + (if .reason then " (" + .reason + ")" else "" end)' "$OUT")"
    if [ "$(jq -r .status "$OUT")" != explained ]; then
      printf 'FAIL  %s %s %s  %s  in=%s out=%s  %ss\n' "$group" "$kind" "$target" "$status" "$in" "$out" "$SECONDS_TAKEN"
      failed=$((failed + 1))
      continue
    fi
    count="$(jq -r '.suggestions | length' "$OUT")"
    suggestions_total=$((suggestions_total + count))
    if [ "$group" = clean ]; then
      clean_total=$((clean_total + 1))
      [ "$count" -gt 0 ] && clean_noisy=$((clean_noisy + 1))
    else
      flawed_total=$((flawed_total + 1))
      [ "$count" -gt 0 ] && flawed_with=$((flawed_with + 1))
    fi
    printf 'DONE  %s %s %s  suggestions=%s facts=%s  in=%s out=%s  %ss\n' "$group" "$kind" "$target" \
      "$count" "$facts" "$in" "$out" "$SECONDS_TAKEN"
    jq -r '.suggestions[] | "- " + (if .ref != "" then .kind + " " + .ref + ": " else "" end) + .text' "$OUT" |
      sed 's/^/      /'
  done
  echo "clean subjects with suggestions: $clean_noisy/$clean_total"
  echo "flawed subjects with suggestions: $flawed_with/$flawed_total"
  echo "explanation suggestions: $suggestions_total"
  echo "explanation tokens: $ex_in in, $ex_out out, ${ex_seconds}s in all"
fi
if [ "$failed" -ne 0 ]; then
  echo "$failed problem(s)"
  exit 1
fi
echo "all passed"
