#!/bin/sh
# Capacity scenario: steps one edge through fixed request rates
# with scenario-shaped traffic (loadtest/k6/scenario.js) and reports, per
# step, p99 against BUDGET_MS, the edge's CPU, Valkey calls per request, and
# Valkey bytes per key. These per-unit figures feed capacity sizing.
# STREAMS=N first opens N streams (half SSE, half WebSocket), reports the
# edge's memory per stream, and keeps them open while the steps run.
# SENSORS=N adds N log-only rules shaped like the autopilot's sensors, so
# two runs (SENSORS=0 and SENSORS=10) give the cost of a sensor.
# BODY=1 sends the /login requests (5% of the load) as JSON POSTs of about 200 bytes; BODY_RULE=1 (with it) adds a rule
# that reads the body, so two runs give the cost of body matching.
# CAPTURE=1 holds a live test of a rule open while the steps run and prints what
# it checked, so two runs give its cost. CAPTURE_AFTER=N starts it N seconds into
# the first step, CAPTURE_LARGE=1 fills its draft to 200 rules, and BIG_HEADER=N
# sends a header of N bytes and tests the slowest rule on it.
# Not a CI gate: the edge shares the Docker VM with k6 and Valkey.
#
#   STEPS="500 1000 2000" BUDGET_MS=10 IPS=100000 DURATION=30s STREAMS=2000 SENSORS=10 BODY=1 BODY_RULE=1 scripts/capacity-scenario.sh
set -eu
cd "$(dirname "$0")/../loadtest"

STEPS="${STEPS:-500 1000 2000 3000 4000 5000}"
BUDGET_MS="${BUDGET_MS:-10}"
IPS="${IPS:-100000}"
DURATION="${DURATION:-30s}"
STREAMS="${STREAMS:-0}"
SENSORS="${SENSORS:-0}"
BODY="${BODY:-0}"
BODY_RULE="${BODY_RULE:-0}"
CAPTURE="${CAPTURE:-0}"
CAPTURE_AFTER="${CAPTURE_AFTER:-}"
CAPTURE_LARGE="${CAPTURE_LARGE:-0}"
BIG_HEADER="${BIG_HEADER:-0}"

project="edge-scenario"
cpu_log="$(mktemp)"
compose() { docker compose -p "${project}" "$@"; }
trap 'docker rm -f "${project}-capture" >/dev/null 2>&1; compose --profile k6 down -v >/dev/null 2>&1; rm -f "${cpu_log}"' EXIT

compose --profile k6 build --quiet
compose up -d --wait collector edge-1 upstream >/dev/null 2>&1
k6() { compose run --rm --no-deps k6 run --quiet -e BUDGET_MS="${BUDGET_MS}" -e IPS="${IPS}" -e BIG_HEADER="${BIG_HEADER}" "$@" /scripts/scenario.js; }
capture() { compose run -d --no-deps --name "${project}-capture" k6 run --quiet -e BIG_HEADER="${BIG_HEADER}" -e LARGE="${CAPTURE_LARGE}" -e AFTER="${CAPTURE_AFTER:-0}" /scripts/capture.js >/dev/null; }
checked() { docker logs "${project}-capture" 2>&1 | sed -n 's/.*msg="\(CAPTURE[^"]*\)".*/\1/p' | tail -1; }
vk() { compose exec -T valkey valkey-cli "$@" | tr -d '\r'; }
evalsha() { vk INFO commandstats | sed -n 's/^cmdstat_evalsha:calls=\([0-9]*\),.*/\1/p'; }

k6 -e PUBLISH=1 -e SENSORS="${SENSORS}" -e BODY="${BODY}" -e BODY_RULE="${BODY_RULE}" -e RATE=20 -e DURATION=5s >/dev/null
# Warm connections and pools before measuring; the result is discarded.
k6 -e BODY="${BODY}" -e RATE=500 -e DURATION=20s >/dev/null 2>&1 || true
edge="$(compose ps -q edge-1)"
cores="$(docker info --format '{{.NCPU}}')"
mib() { docker stats --no-stream --format '{{.MemUsage}}' "${edge}" | awk '{ v = $1 + 0; if ($1 ~ /GiB/) v *= 1024; if ($1 ~ /KiB/) v /= 1024; printf "%.0f", v }'; }

if [ "${STREAMS}" -gt 0 ]; then
  metric() { compose exec -T valkey wget -qO- http://edge-1:9090/metrics | sed -n "s/^$1 //p"; }
  before="$(mib)"
  compose run --rm --no-deps upstream streams -url http://edge-1:8080 -sse $((STREAMS / 2)) -ws $((STREAMS - STREAMS / 2)) -for 24h >/dev/null 2>&1 &
  for _ in $(seq 120); do
    [ "$(metric edge_streams)" -ge "${STREAMS}" ] 2>/dev/null && break
    sleep 1
  done
  sleep 5 # let memory settle
  after="$(mib)"
  echo "Streams: $(metric edge_streams) of ${STREAMS} open, edge memory ${before} -> ${after} MiB, $(( (after - before) * 1024 / STREAMS )) KiB per stream"
fi

if [ "${CAPTURE}" = 1 ] && [ -z "${CAPTURE_AFTER}" ]; then
  capture
  for _ in $(seq 30); do
    checked | grep -q 'edges=1' && break
    sleep 1
  done
  checked | grep -q 'edges=1' || {
    echo "the live test did not start:" >&2
    docker logs "${project}-capture" >&2
    exit 1
  }
fi

echo "Live test: CAPTURE=${CAPTURE} CAPTURE_AFTER=${CAPTURE_AFTER} CAPTURE_LARGE=${CAPTURE_LARGE} BIG_HEADER=${BIG_HEADER} $(checked)"
echo "Sensors: ${SENSORS} ($(( (SENSORS + 1) / 2 )) count, $(( SENSORS / 2 )) distinct)"
echo "Body: BODY=${BODY} BODY_RULE=${BODY_RULE}"
echo "Budget p99 ${BUDGET_MS} ms, ${IPS} client IPs, ${DURATION} per step, Docker VM ${cores} vCPUs"
echo "  target  achieved   p50 ms   p99 ms  errors  dropped  verdict  edge CPU  Valkey calls/req  login p50  login p99  edge MiB"
for rate in ${STEPS}; do
  before="$(evalsha)"
  # With CAPTURE_AFTER the first step starts it.
  if [ "${CAPTURE}" = 1 ] && [ -n "${CAPTURE_AFTER}" ] && [ -z "$(docker ps -aq -f "name=${project}-capture")" ]; then capture; fi
  # Sample the edge's CPU while the step runs; docker stats reports 100% per core.
  (while :; do docker stats --no-stream --format '{{.CPUPerc}}' "${edge}" | tr -d '%'; done) > "${cpu_log}" &
  sampler=$!
  line="$(k6 -e BODY="${BODY}" -e RATE="${rate}" -e DURATION="${DURATION}" 2>/dev/null | sed -n 's/^RESULT //p')"
  kill "${sampler}" 2>/dev/null
  wait "${sampler}" 2>/dev/null || true
  calls=$(( $(evalsha) - before ))
  cpu="$(awk 'NR>1 { s += $1; n++ } END { if (n) printf "%.0f%%", s / n; else print "n/a" }' "${cpu_log}")"
  # shellcheck disable=SC2086 # split the result fields into $1..$9
  set -- ${line}
  per_req="$(awk -v c="${calls}" -v r="$2" -v d="${DURATION%s}" 'BEGIN { if (r > 0) printf "%.2f", c / (r * d); else print "n/a" }')"
  printf '%8s %9s %8s %8s %6s%% %8s %8s %9s %17s %10s %10s %9s\n' "$1" "$2" "$3" "$4" "$5" "$6" "$7" "${cpu}" "${per_req}" "$8" "$9" "$(mib)"
done
[ "${CAPTURE}" = 1 ] && checked

keys="$(vk DBSIZE)"
mem="$(vk INFO memory | sed -n 's/^used_memory_dataset:\([0-9]*\)/\1/p')"
usec="$(vk INFO commandstats | sed -n 's/^cmdstat_evalsha:.*usec_per_call=\([0-9.]*\).*/\1/p')"
echo "Valkey: ${keys} keys, ${mem} bytes of data, $(( mem / (keys > 0 ? keys : 1) )) bytes per key, ${usec} µs of Valkey CPU per call"
