#!/usr/bin/env bash
# Backup node test: two mock nodes (main + backup), the bridge, and the CPU test miner.
#   1. main healthy            -> bridge mines on main
#   2. main in initial sync    -> bridge moves to the backup; shares and blocks keep going (blocks to the backup)
#   3. main synced again       -> bridge moves back to main
#   4. main killed             -> bridge moves to the backup
#   5. main restarted          -> bridge moves back to main
# Loopback only, throwaway regtest address, no secrets.
set -u
cd "$(dirname "$0")/.."
ROOT=$(pwd)
B="$ROOT/build"

PA=18081   # main mock node
PB=18082   # backup mock node
SPORT=18083
PPORT=18084

ADDR="mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
SPK="5220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
RUSER="e2euser"
RPASS="e2epass"

WORK=$(mktemp -d)
CFG="$WORK/config.yaml"
BRLOG="$WORK/bridge.log"
IBD="$WORK/main.ibd"

A_PID=""
B_PID=""
BRIDGE_PID=""
MINER_PID=""
FAILS=0

say() { printf '[failover] %s\n' "$*"; }
fail() { say "FAIL: $*"; FAILS=$((FAILS+1)); }
ok() { say "ok: $*"; }

cleanup() {
  for p in "$MINER_PID" "$BRIDGE_PID" "$A_PID" "$B_PID"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

start_mock() { # port status-file -> pid in MOCK_PID
  python3 tests/mocknode.py --port "$1" --user "$RUSER" --pass "$RPASS" \
    --payout-spk "$SPK" --payout-addr "$ADDR" --status "$2" --ibd-file "${3:-}" \
    --powcheck "$B/powcheck" >"$2.log" 2>&1 &
  MOCK_PID=$!
  for _ in $(seq 1 50); do
    grep -q "listening" "$2.log" 2>/dev/null && return 0
    sleep 0.1
  done
  say "mock node on $1 did not start"; cat "$2.log"; exit 1
}

metric() { # name{labels} -> value (0 if missing)
  curl -s "http://127.0.0.1:$PPORT/metrics" | awk -v k="$1" 'index($0, k) == 1 { print $NF; f=1 } END { if (!f) print 0 }'
}

active_role() {
  curl -s "http://127.0.0.1:$PPORT/metrics" | awk '/^mca_node_active\{/ && $NF == 1 { match($0, /role="[^"]*"/); print substr($0, RSTART + 6, RLENGTH - 7) }'
}

wait_role() { # role seconds
  for _ in $(seq 1 "$2"); do
    [ "$(active_role)" = "$1" ] && return 0
    sleep 1
  done
  return 1
}

shares() { curl -s "http://127.0.0.1:$PPORT/metrics" | grep -E '^mca_valid_shares\{' | awk '{s+=$NF} END{print s+0}'; }

accepted_blocks() { # status file
  python3 - "$1" <<'PY'
import json, sys
n = 0
try:
    for line in open(sys.argv[1]):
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
}

say "building"
make -s build/mercabridge build/powcheck build/testminer || { say "build failed"; exit 1; }

start_mock "$PA" "$WORK/a.jsonl" "$IBD"; A_PID=$MOCK_PID
start_mock "$PB" "$WORK/b.jsonl" ""; B_PID=$MOCK_PID
ok "mock nodes up (main :$PA, backup :$PB)"

# YAML list form for the backups, booleans as words, a quoted value with a # in it (must not be cut).
cat > "$CFG" <<EOF
rpc_url: "http://127.0.0.1:$PA"
rpc_user: $RUSER
rpc_pass: "$RPASS"
payout_address: $ADDR
backup_nodes:
  - http://127.0.0.1:$PB    # the backup
listen: 127.0.0.1:$SPORT
prom_port: $PPORT
prom_host: 127.0.0.1
init_share_diff: 5e-8
min_share_diff: 1e-8
var_diff: false
verifier_threads: 2
log_dir: $WORK
tui: false
EOF
chmod 600 "$CFG"

"$B/mercabridge" --config "$CFG" >"$BRLOG" 2>&1 &
BRIDGE_PID=$!
for _ in $(seq 1 100); do
  grep -q "stratum listening" "$BRLOG" 2>/dev/null && break
  kill -0 "$BRIDGE_PID" 2>/dev/null || { say "bridge died at startup"; cat "$BRLOG"; exit 1; }
  sleep 0.1
done
grep -q "stratum listening" "$BRLOG" || { say "bridge did not start"; cat "$BRLOG"; exit 1; }
grep -q "backup nodes: 1" "$BRLOG" && ok "backup node read from the YAML list" || fail "backup node list not read"
ok "bridge up"

"$B/testminer" 127.0.0.1 "$SPORT" "fo.miner1" 2 150 >"$WORK/miner.json" 2>/dev/null &
MINER_PID=$!

# 1. main
if wait_role main 15; then ok "mining on main"; else fail "not on main at start (role '$(active_role)')"; fi
sleep 6
S1=$(shares)
[ "$S1" -ge 1 ] && ok "shares on main ($S1)" || fail "no shares on main"

# 2. main in initial block download -> backup
touch "$IBD"
if wait_role backup_1 25; then ok "moved to the backup when main went into initial sync"; else fail "did not move to the backup (role '$(active_role)')"; fi
grep -q "switching node: 127.0.0.1:$PA (main, initial block download" "$BRLOG" && ok "switch logged with the reason" || fail "switch reason not logged"
BB0=$(accepted_blocks "$WORK/b.jsonl")
sleep 15
S2=$(shares)
[ "$S2" -gt "$S1" ] && ok "shares continue on the backup ($S1 -> $S2)" || fail "no shares on the backup ($S1 -> $S2)"
BB1=$(accepted_blocks "$WORK/b.jsonl")
[ "$BB1" -gt "$BB0" ] && ok "blocks went to the backup ($BB0 -> $BB1)" || fail "no block reached the backup ($BB0 -> $BB1)"
R=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PPORT/readyz")
[ "$R" = "200" ] && ok "/readyz 200 on the backup" || fail "/readyz $R on the backup"

# 3. main synced again -> back to main (after 3 good checks)
rm -f "$IBD"
if wait_role main 30; then ok "moved back to main once it was synced"; else fail "did not move back to main (role '$(active_role)')"; fi
BA0=$(accepted_blocks "$WORK/a.jsonl")
sleep 12
BA1=$(accepted_blocks "$WORK/a.jsonl")
[ "$BA1" -gt "$BA0" ] && ok "blocks go to main again ($BA0 -> $BA1)" || fail "no block reached main after the move back"

# 4. main killed -> backup
kill "$A_PID"; wait "$A_PID" 2>/dev/null; A_PID=""
if wait_role backup_1 25; then ok "moved to the backup when main stopped"; else fail "did not move to the backup after main stopped (role '$(active_role)')"; fi
grep -q "node 127.0.0.1:$PA (main) is not answering" "$BRLOG" && ok "main down logged" || fail "main down not logged"
S3=$(shares)
sleep 10
S4=$(shares)
[ "$S4" -gt "$S3" ] && ok "shares continue with main down ($S3 -> $S4)" || fail "no shares with main down"

# 5. main back -> main
start_mock "$PA" "$WORK/a.jsonl" "$IBD"; A_PID=$MOCK_PID
if wait_role main 30; then ok "moved back to main after it restarted"; else fail "did not move back after main restarted (role '$(active_role)')"; fi
SW=$(metric mca_node_switches_total)
[ "$SW" -eq 4 ] && ok "4 switches counted" || fail "switch count $SW (want 4)"

kill -TERM "$BRIDGE_PID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$BRIDGE_PID" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$BRIDGE_PID" 2>/dev/null; then fail "bridge did not exit on SIGTERM"; else ok "bridge exited cleanly"; BRIDGE_PID=""; fi

if [ "$FAILS" -eq 0 ]; then
  say "FAILOVER PASS"
  exit 0
fi
say "FAILOVER FAILED ($FAILS failures)"
echo "----- bridge log -----"
grep -E "^[0-9]{4}-" "$BRLOG" | grep -v vardiff | tail -n 60
exit 1
