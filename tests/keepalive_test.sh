#!/usr/bin/env bash
# Quiet-chain keepalive test (addendum k): with no new block for the whole run
# (the mock keeps serving the same template / longpollid), a connected miner
# must keep receiving mining.notify keepalives so its "no progress for 90 s"
# rule never fires. Runs for >3 minutes (190 s) for longer than the stall window.
# Loopback only, throwaway regtest address, no secrets.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
B="$ROOT/build"

MPORT=18041     # mock node JSON-RPC
SPORT=18042     # stratum
PPORT=18043     # prometheus

ADDR="mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
SPK="5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
RUSER="e2euser"
RPASS="e2epass"

DURATION=190    # > 3 minutes of quiet chain
MIN_NOTIFIES=4  # 1 initial + at least 3 keepalives
MAX_GAP=30      # keepalive is 15 s with a 10 s tick; allow slack

WORK=$(mktemp -d)
MOCKLOG="$WORK/mock.log"
BRLOG="$WORK/bridge.log"
STATUS="$WORK/status.jsonl"
CFG="$WORK/config.yaml"
CLIENT_OUT="$WORK/client.json"

MOCK_PID=""
BRIDGE_PID=""
FAILS=0

say() { printf '[keepalive] %s\n' "$*"; }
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
make -s build/mercabridge build/powcheck || { say "build failed"; exit 1; }

# --- start mock node (quiet: it never advances the tip unless a block is
# accepted, and nothing submits one here) -------------------------------------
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
idle_timeout_s: 3600
stall_timeout_s: 3600
EOF
chmod 600 "$CFG"

say "starting bridge (stratum :$SPORT)"
"$B/mercabridge" --config "$CFG" >"$BRLOG" 2>&1 &
BRIDGE_PID=$!
for _ in $(seq 1 50); do
  grep -q "stratum listening" "$BRLOG" 2>/dev/null && break
  kill -0 "$BRIDGE_PID" 2>/dev/null || { say "bridge died at startup"; cat "$BRLOG"; exit 1; }
  sleep 0.1
done
grep -q "stratum listening" "$BRLOG" 2>/dev/null || { say "bridge did not start"; cat "$BRLOG"; exit 1; }
ok "bridge up"

# --- passive listener for the whole quiet window ------------------------------
say "listening for $DURATION s (quiet chain, no blocks)"
python3 tests/keepalive_client.py 127.0.0.1 "$SPORT" "keepalive.miner1" \
  --duration "$DURATION" --min-notifies "$MIN_NOTIFIES" --max-gap "$MAX_GAP" \
  >"$CLIENT_OUT" 2>&1
RC=$?
say "client: $(cat "$CLIENT_OUT")"
if [ "$RC" -eq 0 ]; then
  ok "keepalive delivered over the quiet window (session survived)"
else
  fail "keepalive test failed (rc=$RC)"
fi

# The mock must still be at height 1: nothing was ever mined.
BLK=$(python3 - "$STATUS" <<'PY'
import json, sys
n = 0
try:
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
except FileNotFoundError:
    pass
print(n)
PY
)
if [ "$BLK" -eq 0 ]; then ok "chain stayed quiet (0 blocks accepted)"; else fail "chain advanced (blocks=$BLK), test invalid"; fi

say "stopping bridge (SIGTERM)"
kill -TERM "$BRIDGE_PID" 2>/dev/null
for _ in $(seq 1 50); do
  kill -0 "$BRIDGE_PID" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$BRIDGE_PID" 2>/dev/null; then fail "bridge did not exit on SIGTERM"; else ok "bridge exited cleanly on SIGTERM"; fi

if [ "$FAILS" -eq 0 ]; then
  say "KEEPALIVE PASS"
  exit 0
else
  say "KEEPALIVE FAILED ($FAILS failures)"
  echo "----- bridge log -----"
  cat "$BRLOG"
  echo "----- client result -----"
  cat "$CLIENT_OUT"
  exit 1
fi
