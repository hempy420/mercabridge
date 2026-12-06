#!/usr/bin/env bash
# Load test: 500 fake workers x 1 share/s x 5 min against an
# AddressSanitizer bridge. Passes when the bridge stays up, the client loses no
# connections, and ASan/LSan report nothing on clean shutdown.
# Loopback only, throwaway regtest address, no secrets.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
B="$ROOT/build"

MPORT=18051     # mock node JSON-RPC
SPORT=18052     # stratum
PPORT=18053     # prometheus

ADDR="mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
SPK="5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
RUSER="e2euser"
RPASS="e2epass"

NWORKERS=500
SECS=300

WORK=$(mktemp -d)
MOCKLOG="$WORK/mock.log"
BRLOG="$WORK/bridge.log"
STATUS="$WORK/status.jsonl"
CFG="$WORK/config.yaml"
CLIENT_OUT="$WORK/client.json"

MOCK_PID=""
BRIDGE_PID=""
FAILS=0

say() { printf '[loadtest] %s\n' "$*"; }
fail() { say "FAIL: $*"; FAILS=$((FAILS+1)); }
ok() { say "ok: $*"; }

cleanup() {
  [ -n "$BRIDGE_PID" ] && kill "$BRIDGE_PID" 2>/dev/null
  [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

say "building (asan bridge + loadtest client)"
gcc -O1 -g -std=gnu11 -Wall -Wextra -D_GNU_SOURCE -fsanitize=address \
  -o "$B/mercabridge_asan" src/mercabridge.c src/mercahash2.c src/sha3.c src/sha256.c \
  -lpthread -lm || { say "asan bridge build failed"; exit 1; }
make -s build/loadtest build/powcheck || { say "loadtest build failed"; exit 1; }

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

# --- asan bridge config --------------------------------------------------------
# 8 verifier threads (~128 MiB scratchpads) to sustain ~500 shares/s under the
# ASan slowdown; generous idle/stall windows and per-IP cap for 500 loopback
# connections.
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
verifier_threads: 8
share_queue: 8192
max_conns_per_ip: 600
idle_timeout_s: 3600
stall_timeout_s: 3600
EOF
chmod 600 "$CFG"

say "starting asan bridge (stratum :$SPORT, 8 verifier threads)"
"$B/mercabridge_asan" --config "$CFG" >"$BRLOG" 2>&1 &
BRIDGE_PID=$!
for _ in $(seq 1 100); do
  grep -q "stratum listening" "$BRLOG" 2>/dev/null && break
  kill -0 "$BRIDGE_PID" 2>/dev/null || { say "bridge died at startup"; cat "$BRLOG"; exit 1; }
  sleep 0.1
done
grep -q "stratum listening" "$BRLOG" 2>/dev/null || { say "bridge did not start"; cat "$BRLOG"; exit 1; }
ok "bridge up"

# --- load ----------------------------------------------------------------------
say "applying load: $NWORKERS workers x 1 share/s x ${SECS}s"
"$B/loadtest" 127.0.0.1 "$SPORT" "loadtest.worker" "$NWORKERS" "$SECS" >"$CLIENT_OUT" 2>&1
RC=$?
say "client: $(cat "$CLIENT_OUT")"
if [ "$RC" -eq 0 ]; then ok "no lost connections"; else fail "client lost connections (rc=$RC)"; fi

if kill -0 "$BRIDGE_PID" 2>/dev/null; then ok "bridge alive after load"; else fail "bridge died under load"; fi

# --- clean shutdown + sanitizer verdict ----------------------------------------
say "stopping bridge (SIGTERM); waiting for ASan/LSan exit report"
kill -TERM "$BRIDGE_PID" 2>/dev/null
for _ in $(seq 1 100); do
  kill -0 "$BRIDGE_PID" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$BRIDGE_PID" 2>/dev/null; then
  fail "bridge did not exit on SIGTERM"
else
  ok "bridge exited"
fi
if grep -q "AddressSanitizer\|LeakSanitizer\|runtime error" "$BRLOG"; then
  fail "sanitizer reported an error"
  grep -n "AddressSanitizer\|LeakSanitizer\|runtime error" "$BRLOG" | head -5
else
  ok "no ASan/LSan errors on exit"
fi

if [ "$FAILS" -eq 0 ]; then
  say "LOADTEST PASS"
  exit 0
else
  say "LOADTEST FAILED ($FAILS failures)"
  echo "----- bridge log (tail) -----"
  tail -n 40 "$BRLOG"
  echo "----- client result -----"
  cat "$CLIENT_OUT"
  exit 1
fi
