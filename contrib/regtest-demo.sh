#!/usr/bin/env bash
# Regtest demo: start a throwaway regtest node, the bridge, and the CPU test
# miner, and watch real blocks flow end to end. Everything is synthetic:
# a fresh wallet and payout address are generated at runtime, loopback only,
# no secrets, no real chain data.
#
#   MERCATURAD=/path/to/mercaturad bash contrib/regtest-demo.sh
#   MCA_DL=~/dl/mercatura bash contrib/regtest-demo.sh
#
# Needs: gcc, python3, curl, and the mercaturad/mercatura-cli binaries.
# Press Ctrl-C to stop; all processes and the scratch tree are cleaned up.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DL="${MCA_DL:-$HOME/dl/mercatura}"
RPC_PORT="${RPC_PORT:-29211}"
ST_PORT="${ST_PORT:-29212}"
PROM_PORT="${PROM_PORT:-29213}"
MINER_THREADS="${MINER_THREADS:-4}"

NODE=""
LIBDIR=""
if [ -n "${MERCATURAD:-}" ]; then
    [ -x "$MERCATURAD" ] || { echo "MERCATURAD=$MERCATURAD is not executable" >&2; exit 1; }
    NODE="$MERCATURAD"
elif [ -x "$DL/bin/mercaturad" ]; then
    NODE="$DL/bin/mercaturad"
    LIBDIR="$DL/lib"
else
    echo "need mercaturad: set MERCATURAD=/path/to/mercaturad or MCA_DL=/path/to/dir" >&2
    exit 1
fi
CLI="$DL/bin/mercatura-cli"

TMP="$(mktemp -d /tmp/rte2e-demo.XXXXXX)"
NODE_PID=""
BRIDGE_PID=""
MINER_PID=""
cleanup() {
    for p in "$MINER_PID" "$BRIDGE_PID" "$NODE_PID"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null
    done
    wait 2>/dev/null
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

# minimal cookie-auth JSON-RPC helper (same format the bridge uses:
# Basic base64(<whole cookie line>))
cat > "$TMP/rpc.py" <<'PY'
#!/usr/bin/env python3
import base64, json, sys, urllib.request, urllib.error
port, cookiefile, method = sys.argv[1], sys.argv[2], sys.argv[3]
params = json.loads(sys.argv[4]) if len(sys.argv) > 4 else []
cookie = open(cookiefile, 'rb').read().strip()
auth = 'Basic ' + base64.b64encode(cookie).decode()
body = json.dumps({"id": 1, "method": method, "params": params}).encode()
req = urllib.request.Request('http://127.0.0.1:%s' % port, data=body,
    headers={'Content-Type': 'application/json', 'Authorization': auth})
try:
    r = json.load(urllib.request.urlopen(req, timeout=20))
except urllib.error.HTTPError as e:
    r = {"result": None, "error": {"code": -32000,
         "message": "http %d: %s" % (e.code, e.read().decode()[:200])}}
print(json.dumps(r.get("result", r)))
PY
chmod +x "$TMP/rpc.py"
RPC=("$TMP/rpc.py" "$RPC_PORT" "$TMP/node/regtest/.cookie")

make -s build/mercabridge build/testminer

echo "== starting regtest node (127.0.0.1:$RPC_PORT) =="
mkdir -p "$TMP/node"
env LD_LIBRARY_PATH="${LIBDIR}${LD_LIBRARY_PATH:+:$LIBDIR}" \
    "$NODE" \
    -datadir="$TMP/node" -regtest -mercahashv2height=0 \
    -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport="$RPC_PORT" \
    -listen=0 -printtoconsole >"$TMP/node.log" 2>&1 &
NODE_PID=$!
for _ in $(seq 1 120); do
    if [ -f "$TMP/node/regtest/.cookie" ]; then
        "$TMP/rpc.py" "$RPC_PORT" "$TMP/node/regtest/.cookie" getblockcount >/dev/null 2>&1 && break
    fi
    sleep 0.5
done

echo "== wallet + fresh payout address (generated, not stored) =="
"$TMP/rpc.py" "$RPC_PORT" "$TMP/node/regtest/.cookie" createwallet '["demo"]' >/dev/null
ADDR=$("$TMP/rpc.py" "$RPC_PORT" "$TMP/node/regtest/.cookie" getnewaddress '["demo","bech32m"]')
echo "payout address: $ADDR"

CFG="$TMP/config.yaml"
cat > "$CFG" <<EOF
rpc_url: http://127.0.0.1:$RPC_PORT
rpc_cookie: $TMP/node/regtest/.cookie
payout_address: $ADDR
listen: 127.0.0.1:$ST_PORT
prom_port: $PROM_PORT
prom_host: 127.0.0.1
init_share_diff: 1e-9
min_share_diff: 1e-9
var_diff: 0
extranonce_size: 4
verifier_threads: 2
log_to_file: $TMP/bridge.log
block_dir: $TMP/blocks
EOF
chmod 600 "$CFG"

echo "== starting bridge (stratum 127.0.0.1:$ST_PORT, prometheus :$PROM_PORT) =="
"$ROOT/build/mercabridge" --config "$CFG" >"$TMP/bridge.out" 2>&1 &
BRIDGE_PID=$!
for _ in $(seq 1 60); do
    grep -q "address check ok" "$TMP/bridge.log" 2>/dev/null && break
    sleep 0.5
done
grep -q "address check ok" "$TMP/bridge.log" 2>/dev/null || {
    echo "bridge failed the address check; see $TMP/bridge.log" >&2; exit 1; }

echo "== starting CPU test miner ($MINER_THREADS threads) =="
"$ROOT/build/testminer" "127.0.0.1:$ST_PORT" "demo.miner" "$MINER_THREADS" 3600 \
    >"$TMP/miner.out" 2>&1 &
MINER_PID=$!

echo ""
echo "running. block height: $("${RPC[@]}" getblockcount)"
echo "prometheus:    http://127.0.0.1:$PROM_PORT/metrics"
echo "bridge log:    $TMP/bridge.log"
echo "press Ctrl-C to stop."
tail -n +1 -F "$TMP/bridge.log" 2>/dev/null || tail -f "$TMP/bridge.log"
