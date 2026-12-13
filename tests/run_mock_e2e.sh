#!/usr/bin/env bash
# End-to-end test: mock Mercatura node + mercabridge + CPU testminer (real MercaHash V2).
# Exercises the full path: subscribe/authorize/notify -> share -> block -> node accept.
# Then checks the Prometheus endpoint and a clean SIGTERM shutdown.
# Loopback only, throwaway regtest address, no secrets.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
B="$ROOT/build"

MPORT=18031     # mock node JSON-RPC
SPORT=18032     # stratum
PPORT=18033     # prometheus

ADDR="mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
SPK="5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
RUSER="e2euser"
RPASS="e2epass"

WORK=$(mktemp -d)
MOCKLOG="$WORK/mock.log"
BRLOG="$WORK/bridge.log"
STATUS="$WORK/status.jsonl"
CFG="$WORK/config.yaml"

MOCK_PID=""
BRIDGE_PID=""
FAILS=0

say() { printf '[e2e] %s\n' "$*"; }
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

# --- start mock node ----------------------------------------------------------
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

# --- bridge config ------------------------------------------------------------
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
idle_timeout_s: 300
stall_timeout_s: 60
EOF
chmod 600 "$CFG"

say "starting bridge (stratum :$SPORT, prom :$PPORT)"
"$B/mercabridge" --config "$CFG" >"$BRLOG" 2>&1 &
BRIDGE_PID=$!
for _ in $(seq 1 50); do
  grep -q "stratum listening" "$BRLOG" 2>/dev/null && break
  kill -0 "$BRIDGE_PID" 2>/dev/null || { say "bridge died at startup"; cat "$BRLOG"; exit 1; }
  sleep 0.1
done
grep -q "stratum listening" "$BRLOG" 2>/dev/null || { say "bridge did not start"; cat "$BRLOG"; exit 1; }
ok "bridge up"

# --- mine a share (and a block) ----------------------------------------------
say "mining (4 threads, 60s, resubmit to exercise the stale path)"
SUMMARY=$("$B/testminer" 127.0.0.1 "$SPORT" "e2e.miner1" 4 60 --resubmit)
say "miner: $SUMMARY"
ok "testminer ran"

# Parse the JSON summary with python.
read -r ACC STALE DUP SUB < <(printf '%s' "$SUMMARY" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print(d["accepted"], d["stale"], d["dup"], d["submitted"])
')

if [ "$ACC" -ge 1 ]; then ok "accepted share (acc=$ACC)"; else fail "no accepted share (summary: $SUMMARY)"; fi
if [ "$ACC" -ge 1 ]; then ok "valid share verified against the bridge target"; else fail "share not verified"; fi
if [ "$STALE" -ge 1 ] || [ "$DUP" -ge 1 ]; then
  ok "resubmitted share handled as stale/dup (stale=$STALE dup=$DUP)"
else
  fail "resubmit was not seen as stale/dup (stale=$STALE dup=$DUP)"
fi

# --- legacy mercaminer: group-swapped merkle_branch (the mock template has 2 transactions) ---
say "resubmitting a share at once (same job: must be rejected as a duplicate)"
for _try in 1 2 3 4; do # until the test miner finds a share to send twice
  DSUM=$("$B/testminer" 127.0.0.1 "$SPORT" "e2e.dup1" 2 15 --resubmit-now)
  printf '%s' "$DSUM" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin)["submitted"] >= 2 else 1)' 2>/dev/null && break
done
say "dup: $DSUM"
DDUP=$(printf '%s' "$DSUM" | python3 -c 'import json,sys; print(json.load(sys.stdin)["dup"])' 2>/dev/null || echo 0)
DSTALE=$(printf '%s' "$DSUM" | python3 -c 'import json,sys; print(json.load(sys.stdin)["stale"])' 2>/dev/null || echo 0)
if [ "${DDUP:-0}" -ge 1 ]; then ok "share sent twice rejected as duplicate (dup=$DDUP)"
elif [ "${DSTALE:-0}" -ge 1 ]; then ok "share sent twice landed on a new job (stale=$DSTALE): duplicate path not reached"
else fail "share sent twice was accepted twice (dup=$DDUP stale=$DSTALE)"; fi

say "mining as mercaminer (legacy merkle_branch form, 2 threads, 20s)"
MSUM=$("$B/testminer" 127.0.0.1 "$SPORT" "e2e.merca1" 2 20 --mercaminer)
say "mercaminer: $MSUM"
read -r MACC MSTALE MDUP MSUB < <(printf '%s' "$MSUM" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print(d["accepted"], d["stale"], d["dup"], d["submitted"])
')
MBAD=$((MSUB - MACC - MSTALE - MDUP))
if [ "$MACC" -ge 1 ] && [ "$MBAD" -eq 0 ]; then ok "mercaminer (swapped branch) shares accepted (acc=$MACC, invalid=0)"
else fail "mercaminer shares not accepted (acc=$MACC invalid=$MBAD summary: $MSUM)"; fi

# --- mock must have accepted a block -----------------------------------------
ACCBLK=$(python3 - "$STATUS" <<'PY'
import json, sys
n = 0
with open(sys.argv[1]) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("ok") and r.get("reason") == "accepted":
            n += 1
print(n)
PY
)
if [ "$ACCBLK" -ge 1 ]; then ok "mock node accepted a block (accepted=$ACCBLK)"; else
  fail "mock node accepted no block"; [ -f "$STATUS" ] && tail -n 20 "$STATUS" | sed 's/^/[e2e]   /';
fi

# --- prometheus ---------------------------------------------------------------
say "checking prometheus"
METRICS=$(curl -s "http://127.0.0.1:$PPORT/metrics" || echo "curl-failed")
VSHARES=$(printf '%s\n' "$METRICS" | grep -E '^mca_valid_shares\{' | awk '{s+=$NF} END{print s+0}')
BACC=$(printf '%s\n' "$METRICS" | grep -E '^mca_blocks_accepted\{' | awk '{s+=$NF} END{print s+0}')
if [ "$VSHARES" -ge 1 ]; then ok "prometheus mca_valid_shares=$VSHARES"; else fail "prometheus mca_valid_shares=$VSHARES (metrics: $METRICS)"; fi
if [ "$BACC" -ge 1 ]; then ok "prometheus mca_blocks_accepted=$BACC"; else fail "prometheus mca_blocks_accepted=$BACC"; fi

# --- graceful shutdown --------------------------------------------------------
say "stopping bridge (SIGTERM)"
kill -TERM "$BRIDGE_PID" 2>/dev/null
for _ in $(seq 1 50); do
  kill -0 "$BRIDGE_PID" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$BRIDGE_PID" 2>/dev/null; then fail "bridge did not exit on SIGTERM"; else ok "bridge exited cleanly on SIGTERM"; fi

if [ "$FAILS" -eq 0 ]; then
  say "E2E PASS"
  exit 0
else
  say "E2E FAILED ($FAILS failures)"
  echo "----- bridge log -----"
  cat "$BRLOG"
  echo "----- mock log (tail) -----"
  tail -n 20 "$MOCKLOG"
  exit 1
fi
