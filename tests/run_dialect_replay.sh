#!/usr/bin/env bash
# Dialect replay: one known-good stratum behaviour per dialect,
# replayed by the CPU testminer against a live mock+bridge, asserting the bridge
# honours it and still verifies real shares:
#   kobold        mining.set_difficulty [attempts]  (diff = attempts / 2^32)
#   sdiff         mining.suggest_difficulty [diff]
#   dpw           authorize password "d=<diff>"
#   nosubparams   subscribe with empty params
# Each dialect uses its own username so worker state cannot leak between runs.
# Loopback only, throwaway regtest address, no secrets.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
B="$ROOT/build"

MPORT=18071     # mock node JSON-RPC
SPORT=18072     # stratum
PPORT=18073     # prometheus

ADDR="mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
SPK="5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
RUSER="e2euser"
RPASS="e2epass"

# Dialect difficulty is chosen adaptively: first benchmark the CPU test miner
# for BENCH_SECS at the minimum difficulty, then set the dialect difficulty so
# each 45 s dialect is expected to produce ~EXPECTED shares on this machine.
# (On a throttled sandbox CPU ~200 H/s, diff 0.1 would never hit a share.)
SECS=45
BENCH_SECS=12
EXPECTED=3
BENCH_MIN_DIFF=1e-7
DIFF_MAX=0.1

WORK=$(mktemp -d)
MOCKLOG="$WORK/mock.log"
BRLOG="$WORK/bridge.log"
STATUS="$WORK/status.jsonl"
CFG="$WORK/config.yaml"

MOCK_PID=""
BRIDGE_PID=""
FAILS=0

say() { printf '[dialect] %s\n' "$*"; }
fail() { say "FAIL: $*"; FAILS=$((FAILS+1)); }
ok() { say "ok: $*"; }

cleanup() {
  [ -n "$BRIDGE_PID" ] && kill "$BRIDGE_PID" 2>/dev/null
  [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

say "building"
make -s build/mercabridge build/powcheck build/testminer || { say "build failed"; exit 1; }

say "starting mock node on 127.0.0.1:$MPORT"
python3 tests/mocknode.py --port "$MPORT" --user "$RUSER" --pass "$RPASS" \
  --payout-spk "$SPK" --payout-addr "$ADDR" --status "$STATUS" \
  --powcheck "$B/powcheck" >"$MOCKLOG" 2>&1 &
MOCK_PID=$!
for _ in $(seq 1 50); do
  grep -q "listening" "$MOCKLOG" 2>/dev/null && break
  kill -0 "$MOCK_PID" 2>/dev/null || { say "mock node died"; cat "$MOCKLOG"; exit 1; }
  sleep 0.1
done
grep -q "listening" "$MOCKLOG" 2>/dev/null || { say "mock node did not start"; cat "$MOCKLOG"; exit 1; }
ok "mock node up"

cat > "$CFG" <<EOF
rpc_url: http://127.0.0.1:$MPORT
rpc_user: $RUSER
rpc_pass: $RPASS
payout_address: $ADDR
listen: 127.0.0.1:$SPORT
prom_port: $PPORT
prom_host: 127.0.0.1
init_share_diff: 3e-7
min_share_diff: 1e-7
var_diff: 0
extranonce_size: 4
verifier_threads: 2
idle_timeout_s: 3600
stall_timeout_s: 3600
EOF
chmod 600 "$CFG"

say "starting bridge (stratum :$SPORT)"
"$B/mercabridge" --config "$CFG" >"$BRLOG" 2>&1 &
BRIDGE_PID=$!
for _ in $(seq 1 100); do
  grep -q "stratum listening" "$BRLOG" 2>/dev/null && break
  kill -0 "$BRIDGE_PID" 2>/dev/null || { say "bridge died at startup"; cat "$BRLOG"; exit 1; }
  sleep 0.1
done
grep -q "stratum listening" "$BRLOG" 2>/dev/null || { say "bridge did not start"; cat "$BRLOG"; exit 1; }
ok "bridge up"

# --- benchmark the CPU miner, then pick the dialect difficulty -------------
say "benchmarking test miner for ${BENCH_SECS}s (min diff ${BENCH_MIN_DIFF})..."
BENCH=$("$B/testminer" 127.0.0.1 "$SPORT" "dial.bench" 4 "$BENCH_SECS" \
    --diff "$BENCH_MIN_DIFF" 2>/dev/null) || { say "FAIL: benchmark miner crashed"; exit 1; }
HASHES=$(printf '%s' "$BENCH" | python3 -c 'import sys,json; print(json.load(sys.stdin)["hashes"])')
HPS=$(python3 -c "print(${HASHES:-0} / $BENCH_SECS)")
DIFF=$(python3 -c "
hps, secs, exp, mn, mx = $HPS, $SECS, $EXPECTED, $BENCH_MIN_DIFF, $DIFF_MAX
# hashes per share for ~exp shares over secs: hps*secs/exp -> diff = that/2^32
d = (hps * secs / exp) / 4294967296.0
d = max(mn, min(mx, d))
print('%.3e' % d)
")
say "miner ~${HPS} H/s -> dialect diff ${DIFF} (~${EXPECTED} shares per ${SECS}s dialect)"

run_dialect() {
  local name="$1"; shift
  local user="dial.$name"
  say "replaying dialect: $name ($user)"
  local summary
  summary=$("$B/testminer" 127.0.0.1 "$SPORT" "$user" 4 "$SECS" "$@") || {
    fail "$name: testminer exited non-zero"
    return
  }
  say "miner: $summary"
  read -r ACC SUB < <(printf '%s' "$summary" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print(d["accepted"], d["submitted"])
')
  if [ "$ACC" -ge 1 ]; then ok "$name: accepted share (acc=$ACC sub=$SUB)"; else
    fail "$name: no accepted share (summary: $summary)"
  fi
}

run_dialect kobold      --kobold --diff "$DIFF"
run_dialect sdiff       --suggest --diff "$DIFF"
run_dialect dpw         --dpw --diff "$DIFF"
run_dialect nosubparams --nosubparams

if kill -0 "$BRIDGE_PID" 2>/dev/null; then
  ok "bridge alive after all dialects"
else
  fail "bridge died during dialect replay"
fi

# Every dialect worker must have contributed at least one valid share to the
# metrics (checked per worker, not in aggregate, so one hot worker cannot
# mask a dead one).
METRICS=$(curl -s "http://127.0.0.1:$PPORT/metrics" || echo "curl-failed")
PERWORKER=$(printf '%s\n' "$METRICS" | grep -E '^mca_valid_shares\{' | \
    python3 -c '
import sys
for line in sys.stdin:
    line = line.strip()
    if not line or "{" not in line:
        continue
    body, val = line.rsplit(" ", 1)
    _, labels = body.split("{", 1)
    m = dict(kv.split("=", 1) for kv in labels.rstrip("}").split(chr(34)+","))
    print(m.get("worker", "?").strip(chr(34)), float(val))
')
MISSING=0
for w in dial.kobold dial.sdiff dial.dpw dial.nosub; do
  n=$(printf '%s\n' "$PERWORKER" | awk -v w="$w" '$1 ~ "^"w {s+=$2} END{print s+0}')
  if [ "$n" -ge 1 ]; then ok "prometheus $w valid shares: $n"; else
    fail "prometheus $w valid shares: $n (expected >= 1)"; MISSING=1
  fi
done
[ "$MISSING" -eq 0 ] || fail "per-worker prometheus check failed"

say "stopping bridge (SIGTERM)"
kill -TERM "$BRIDGE_PID" 2>/dev/null
for _ in $(seq 1 100); do
  kill -0 "$BRIDGE_PID" 2>/dev/null || break
  sleep 0.1
done
kill -0 "$BRIDGE_PID" 2>/dev/null && fail "bridge did not exit on SIGTERM" || ok "bridge exited cleanly"

if [ "$FAILS" -eq 0 ]; then
  say "DIALECT REPLAY PASS"
  exit 0
else
  say "DIALECT REPLAY FAILED ($FAILS failures)"
  echo "----- bridge log (tail) -----"
  tail -n 40 "$BRLOG"
  exit 1
fi
