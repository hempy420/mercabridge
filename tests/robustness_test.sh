#!/usr/bin/env bash
# Robustness suite: one scenario per hardening item.
#  phase 1 (bridge, normal per-IP cap):
#   - object > 16 KiB          -> closed (OBJ_CAP)
#   - non-JSON first byte      -> closed
#   - invalid JSON object      -> closed (counted)
#   - valid JSON, bad params   -> error 20, connection kept
#   - idle timeout             -> closed after idle_timeout_s
#   - slow loris (dribbled)    -> closed after stall_timeout_s
#  phase 2 (fresh bridge, per-IP cap 3):
#   - per-IP connection cap    -> excess connections refused
#
# Two bridge instances because the bridge reaps dead connections only on its
# 10 s tick and dead connections still count against the per-IP cap, so the
# cap check needs a bridge with no dead peers left over.
# Loopback only, throwaway regtest address, no secrets.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
B="$ROOT/build"

MPORT=18061     # mock node JSON-RPC
ADDR="mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
SPK="5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
RUSER="e2euser"
RPASS="e2epass"

IDLE=5          # short timeouts: the 10 s tick bounds actual close to ~15 s
STALL=5
WAIT=28         # read window per timeout check (timeout + tick + margin)

WORK=$(mktemp -d)
MOCKLOG="$WORK/mock.log"
BRLOG1="$WORK/bridge1.log"
BRLOG2="$WORK/bridge2.log"
STATUS="$WORK/status.jsonl"

MOCK_PID=""
BRIDGE_PID=""
FAILS=0

say() { printf '[robust] %s\n' "$*"; }
fail() { say "FAIL: $*"; FAILS=$((FAILS+1)); }
ok() { say "ok: $*"; }

cleanup() {
  [ -n "$BRIDGE_PID" ] && kill "$BRIDGE_PID" 2>/dev/null
  [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

# start_bridge CFG_EXTRA... -> sets BRIDGE_PID, BRLOGn, SPORT/PPORT
start_bridge() {
  local sport="$1" pport="$2" ipcap="$3" idle="$4" stall="$5" brlog="$6"
  local cfg="$WORK/config.$sport.yaml"
  cat > "$cfg" <<EOF
rpc_url: http://127.0.0.1:$MPORT
rpc_user: $RUSER
rpc_pass: $RPASS
payout_address: $ADDR
listen: 127.0.0.1:$sport
prom_port: $pport
prom_host: 127.0.0.1
init_share_diff: 3e-7
min_share_diff: 1e-7
var_diff: 0
extranonce_size: 4
verifier_threads: 2
idle_timeout_s: $idle
stall_timeout_s: $stall
max_conns_per_ip: $ipcap
EOF
  chmod 600 "$cfg"
  say "starting bridge (stratum :$sport, ipcap=$ipcap idle=${idle}s stall=${stall}s)"
  "$B/mercabridge" --config "$cfg" >"$brlog" 2>&1 &
  BRIDGE_PID=$!
  for _ in $(seq 1 100); do
    grep -q "stratum listening" "$brlog" 2>/dev/null && break
    kill -0 "$BRIDGE_PID" 2>/dev/null || { say "bridge died at startup"; cat "$brlog"; exit 1; }
    sleep 0.1
  done
  grep -q "stratum listening" "$brlog" 2>/dev/null || { say "bridge did not start"; cat "$brlog"; exit 1; }
  ok "bridge up"
}

stop_bridge() {
  say "stopping bridge (SIGTERM)"
  kill -TERM "$BRIDGE_PID" 2>/dev/null
  for _ in $(seq 1 100); do
    kill -0 "$BRIDGE_PID" 2>/dev/null || break
    sleep 0.1
  done
  kill -0 "$BRIDGE_PID" 2>/dev/null && fail "bridge did not exit on SIGTERM" || ok "bridge exited cleanly"
  BRIDGE_PID=""
}

say "building"
make -s build/mercabridge build/powcheck || { say "build failed"; exit 1; }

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

# --- phase 1: abuse checks against a bridge with the normal per-IP cap --------
start_bridge 18062 18063 16 "$IDLE" "$STALL" "$BRLOG1"
say "phase 1: abuse checks (timeout checks take ~$((2 * WAIT + 6)) s)"
python3 tests/robustness_check.py 127.0.0.1 18062 "$RUSER" "$WAIT" 16 abuse >"$WORK/c1.json" 2>&1
RC=$?
cat "$WORK/c1.json"
if [ "$RC" -eq 0 ]; then ok "phase 1 checks passed"; else fail "phase 1 check failed (rc=$RC)"; fi
for pat in "object too large" "non-JSON input" "idle timeout" "stalled"; do
  if grep -q "$pat" "$BRLOG1"; then ok "log shows: $pat"; else fail "log missing: $pat"; fi
done
stop_bridge

# --- phase 2: per-IP cap against a fresh bridge (no dead peers) ----------------
start_bridge 18064 18065 3 3600 3600 "$BRLOG2"
say "phase 2: per-IP cap (3) check"
python3 tests/robustness_check.py 127.0.0.1 18064 "$RUSER" "$WAIT" 3 ipcap >"$WORK/c2.json" 2>&1
RC=$?
cat "$WORK/c2.json"
if [ "$RC" -eq 0 ]; then ok "phase 2 check passed"; else fail "phase 2 check failed (rc=$RC)"; fi
if grep -q "per-IP connection cap" "$BRLOG2"; then ok "log shows: per-IP connection cap"; else
  fail "log missing: per-IP connection cap"
fi
stop_bridge

# --- phase 3: solo difficulty: a silent rig is not an idle one ------------------
# On solo difficulty a rig only reports blocks, so it may say nothing for hours. It must stay connected
# (dead connections are found by the TCP keepalive instead).
BRLOG3="$WORK/bridge3.log"
MCA_SOLO_MINING=true start_bridge 18066 18067 16 "$IDLE" 3600 "$BRLOG3"
say "phase 3: solo difficulty, silent rig for $WAIT s (idle timeout ${IDLE}s)"
python3 - "$WAIT" >"$WORK/c3.txt" 2>&1 <<'PYEOF'
import json, socket, sys, time
wait = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", 18066), timeout=5)
s.sendall(b'{"id":1,"method":"mining.subscribe","params":["quietrig/1.0"]}\n')
s.sendall(b'{"id":2,"method":"mining.authorize","params":["quietrig","x"]}\n')
end = time.time() + wait
buf = b""
s.settimeout(1)
closed = False
while time.time() < end:
    try:
        d = s.recv(65536)
        if not d:
            closed = True
            break
        buf += d
    except socket.timeout:
        pass
msgs = [json.loads(l) for l in buf.decode().splitlines() if l.strip()]
diffs = [m["params"][0] for m in msgs if m.get("method") == "mining.set_difficulty"]
print("closed" if closed else "open", "difficulty", diffs[-1] if diffs else None)
sys.exit(1 if closed or not diffs else 0)
PYEOF
RC=$?
cat "$WORK/c3.txt"
if [ "$RC" -eq 0 ]; then ok "silent rig still connected on solo difficulty"; else fail "silent rig was closed on solo difficulty"; fi
if grep -q "idle timeout" "$BRLOG3"; then fail "log shows an idle timeout on solo difficulty"; else ok "no idle timeout logged"; fi
stop_bridge

if [ "$FAILS" -eq 0 ]; then
  say "ROBUSTNESS PASS"
  exit 0
else
  say "ROBUSTNESS FAILED ($FAILS failures)"
  echo "----- bridge1 log (tail) -----"; tail -n 30 "$BRLOG1"
  echo "----- bridge2 log (tail) -----"; tail -n 30 "$BRLOG2"
  echo "----- bridge3 log (tail) -----"; tail -n 30 "$BRLOG3"
  exit 1
fi
