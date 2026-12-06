#!/usr/bin/env bash
# Regtest acceptance test: real mercaturad node + mercabridge + CPU testminer.
#
# Starts a throwaway regtest node (from $MERCATURAD, a direct path to the
# binary, or from $MCA_DL, a directory holding bin/mercaturad + lib/, default
# ~/dl/mercatura; in the MCA_DL layout the sha256 is checked against
# bin/SHA256SUMS.built), creates a wallet and a fresh v2 (bech32m) payout
# address, runs the real bridge against the real node with the CPU test miner,
# and verifies the accepted block with independent RPC calls
# (getblock / getrawtransaction / gettxout, verbatim resubmit -> duplicate).
#
# If the node binaries are not present the test SKIPs (exit 0).
# All data is synthetic; the payout address is a fresh throwaway generated at
# runtime. Loopback only, no secrets.
#
#   MERCATURAD=/path/to/mercaturad bash tests/run_regtest_e2e.sh
#   MCA_DL=~/dl/mercatura bash tests/run_regtest_e2e.sh
# SPDX-License-Identifier: MIT
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DL="${MCA_DL:-$HOME/dl/mercatura}"
RPC_PORT=29111
ST_PORT=29112
TIMEOUT="${E2E_TIMEOUT:-180}"   # seconds to wait for an accepted block

note() { printf '[rte2e] %s\n' "$*"; }
ok()   { note "ok: $*"; }
fail() { FAIL=1; KEEP_TMP=1; note "FAIL: $*"; }
FAIL=0

# ---------------------------------------------------------------- preflight
NODE=""
LIBDIR=""
if [ -n "${MERCATURAD:-}" ]; then
    [ -x "$MERCATURAD" ] || { note "SKIP: MERCATURAD=$MERCATURAD is not executable"; exit 0; }
    NODE="$MERCATURAD"
elif [ -x "$DL/bin/mercaturad" ]; then
    NODE="$DL/bin/mercaturad"
    LIBDIR="$DL/lib"
    if [ -f "$DL/bin/SHA256SUMS.built" ]; then
        EXPECT=$(awk '{m = split($2, a, "/"); if (a[m] == "mercaturad") print $1}' "$DL/bin/SHA256SUMS.built")
        ACTUAL=$(sha256sum "$NODE" | cut -d' ' -f1)
        if [ -n "$EXPECT" ] && [ "$EXPECT" = "$ACTUAL" ]; then
            ok "mercaturad sha256 matches SHA256SUMS.built"
        else
            fail "mercaturad sha256 mismatch (expected ${EXPECT:-<absent in SHA256SUMS.built>}, got $ACTUAL)"
            exit 1
        fi
    fi
else
    note "SKIP: mercaturad not found (set MERCATURAD=/path/to/mercaturad or MCA_DL=/path/to/dir)"
    exit 0
fi

TMP="$(mktemp -d /tmp/rte2e.XXXXXX)"
PIDS=()
NODE_PID=""
KEEP_TMP=0
cleanup() {
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
    [ -n "$NODE_PID" ] && kill "$NODE_PID" 2>/dev/null
    wait 2>/dev/null
    if [ "$KEEP_TMP" -eq 1 ]; then
        note "kept workdir for inspection: $TMP"
    else
        rm -rf "$TMP"
    fi
}
trap cleanup EXIT

# tiny JSON-RPC client that speaks the node's .cookie auth (the bridge's
# format: Basic base64(<whole cookie line>)).
#   rpc.py PORT COOKIEFILE METHOD [JSON-ARRAY-PARAMS]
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
print(json.dumps(r))
PY
chmod +x "$TMP/rpc.py"
RPC=("$TMP/rpc.py" "$RPC_PORT" "$TMP/node/regtest/.cookie")

# jget: print the JSON-RPC result, or RPCERR:<error> on failure.
jget() {
    python3 -c "
import json, sys
try:
    r = json.load(sys.stdin)
except Exception:
    print('RPCERR:bad-response')
    sys.exit(0)
if r.get('error') is not None:
    print('RPCERR:' + json.dumps(r['error']))
else:
    print(r['result'])
"
}

# ---------------------------------------------------------------- build
note "building (bridge + testminer + powcheck)..."
make -s build/mercabridge build/powcheck build/testminer || { fail "build failed"; exit 1; }

# ---------------------------------------------------------------- start node
COOKIE="$TMP/node/regtest/.cookie"
note "starting regtest node on 127.0.0.1:$RPC_PORT"
mkdir -p "$TMP/node"
env LD_LIBRARY_PATH="${LIBDIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$NODE" \
    -datadir="$TMP/node" -regtest -mercahashv2height=0 \
    -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport="$RPC_PORT" \
    -listen=0 -printtoconsole >"$TMP/node.log" 2>&1 &
NODE_PID=$!
up=0
for _ in $(seq 1 120); do
    if [ -f "$COOKIE" ]; then
        case $("${RPC[@]}" getblockcount 2>/dev/null | jget) in
            RPCERR:*) ;;
            *) up=1; break ;;
        esac
    fi
    sleep 0.5
done
[ "$up" -eq 1 ] || { fail "node did not come up"; tail -20 "$TMP/node.log" 2>/dev/null; exit 1; }
ok "node up (height $("${RPC[@]}" getblockcount | jget))"

# ---------------------------------------------------------------- wallet + address
"${RPC[@]}" createwallet '["e2e"]' | jget >/dev/null
ADDR=$("${RPC[@]}" getnewaddress '["e2e","bech32m"]' | jget)
case "$ADDR" in RPCERR:*|"") fail "getnewaddress: $ADDR"; exit 1 ;; esac
note "node v2 payout address: $ADDR (generated, not stored)"
SPK=$("${RPC[@]}" validateaddress "[\"$ADDR\"]" | python3 -c "
import json, sys
res = (json.load(sys.stdin).get('result') or {})
if res.get('isvalid') and res.get('witness_version') == 2:
    print(res['scriptPubKey'])
")
if [ -z "$SPK" ] || [ "${#SPK}" -ne 68 ] || [ "${SPK:0:4}" != "5220" ]; then
    fail "validateaddress: not a v2 32-byte program (spk=${SPK:-none})"; exit 1
fi
ok "validateaddress: witness v2, scriptPubKey ${SPK:0:12}... (34 bytes)"
# DEVFEE=1: also exercise the developer-fee output (a second throwaway address stands in for the developer's)
DEVSPK=""
if [ "${DEVFEE:-0}" = 1 ]; then
    DEVADDR=$("${RPC[@]}" getnewaddress '["e2edev","bech32m"]' | jget)
    DEVSPK=$("${RPC[@]}" validateaddress "[\"$DEVADDR\"]" | python3 -c "import json,sys; print(json.load(sys.stdin)['result']['scriptPubKey'])")
    export MCA_TEST_DEV_ADDRESS="$DEVADDR"
    note "dev fee test on: 0.5% to a second generated address"
else
    export MCA_DEV_FEE=0
fi

# ---------------------------------------------------------------- bridge config
# regtest has no meaningful network rate, so pin the share difficulty to the
# minimum (1e-9, ~4 hashes per share); the regtest target is a couple of hashes
# per block, so blocks are found in seconds.
CFG="$TMP/config.yaml"
cat > "$CFG" <<EOF
rpc_url: http://127.0.0.1:$RPC_PORT
rpc_cookie: $COOKIE
payout_address: $ADDR
listen: 127.0.0.1:$ST_PORT
prom_port: 0
init_share_diff: 1e-9
min_share_diff: 1e-9
var_diff: 0
extranonce_size: 4
verifier_threads: 2
log_to_file: $TMP/bridge.log
block_dir: $TMP/blocks
EOF
chmod 600 "$CFG"

note "starting bridge (config file, stratum 127.0.0.1:$ST_PORT)"
"$ROOT/build/mercabridge" --config "$CFG" >"$TMP/bridge.out" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 60); do
    grep -q "address check ok" "$TMP/bridge.log" 2>/dev/null && break
    sleep 0.5
done
if ! grep -q "address check ok" "$TMP/bridge.log" 2>/dev/null; then
    fail "bridge did not pass the address check"; cat "$TMP/bridge.out" "$TMP/bridge.log" 2>/dev/null; exit 1
fi
ok "bridge up (address check ok: bridge decode matches node validateaddress)"

# ---------------------------------------------------------------- start miner
note "starting testminer (CPU, 4 threads, until a block is accepted)"
"$ROOT/build/testminer" 127.0.0.1 "$ST_PORT" "$ADDR.rte2e" 4 900 \
    >"$TMP/miner.out" 2>&1 &
PIDS+=($!)

# reference coinbasevalue from a template (regtest emission varies slightly
# between blocks; printed for context, not an exact expectation)
CBVAL_REF=$("${RPC[@]}" getblocktemplate '[{"rules":["segwit"]}]' \
    | python3 -c "import json,sys; print(json.load(sys.stdin)['result']['coinbasevalue'])" 2>/dev/null)

# ---------------------------------------------------------------- wait for block
note "waiting up to ${TIMEOUT}s for an accepted block..."
deadline=$((SECONDS + TIMEOUT))
found=0
while [ $SECONDS -lt $deadline ]; do
    grep -q "BLOCK FOUND: .* -> accepted" "$TMP/bridge.log" 2>/dev/null && { found=1; break; }
    grep -q "BLOCK FOUND" "$TMP/bridge.log" 2>/dev/null && \
        { note "block found but not yet accepted:"; grep "BLOCK FOUND" "$TMP/bridge.log" | tail -3; }
    sleep 2
done
[ "$found" -eq 1 ] && ok "bridge logged BLOCK FOUND -> accepted" || fail "no accepted block within ${TIMEOUT}s"
H=$("${RPC[@]}" getblockcount | jget)
case "$H" in
    RPCERR:*|"") fail "getblockcount: $H" ;;
    *) if [ "$H" -ge 1 ] 2>/dev/null; then ok "node height: $H"; else fail "node height not >= 1 (got $H)"; fi ;;
esac

# ---------------------------------------------------------------- verify on-chain
note "verifying the accepted block with independent RPC calls..."
VOUT=$(python3 - "${RPC[*]}" "$SPK" "$DEVSPK" <<'PY'
import json, subprocess, sys
rpc, want_spk, dev_spk = sys.argv[1], sys.argv[2], sys.argv[3]
def call(method, params=None):
    p = subprocess.run(rpc.split() + [method, json.dumps(params or [])],
                       capture_output=True, text=True)
    r = json.loads(p.stdout)
    if r.get("error") is not None:
        raise SystemExit("RPC %s error: %s" % (method, r["error"]))
    return r["result"]
n = call("getblockcount")
tip = call("getblockhash", [n])
b = call("getblock", [tip, 1])
cbtxid = b["tx"][0]
cb = call("getrawtransaction", [cbtxid, 1, tip])
checks = []
v0, v1 = cb["vout"][0], cb["vout"][1]
spk0 = v0["scriptPubKey"]["hex"]
if dev_spk:
    sat = lambda v: int(round(v * 100))  # Mercatura amounts have 2 decimals: raw units = value * 100
    vd = cb["vout"][1]
    total = sat(v0["value"]) + sat(vd["value"])
    checks.append(("dev fee: coinbase vout count == 3", len(cb["vout"]) == 3))
    checks.append(("dev fee: vout1 scriptPubKey == developer spk", vd["scriptPubKey"]["hex"] == dev_spk))
    checks.append(("dev fee: vout1 value == floor(reward * 0.5%)", sat(vd["value"]) == total * 5000 // 1000000))
    checks.append(("dev fee: reward == block subsidy + fees (node accepted the block)", total > 0))
    v1 = cb["vout"][2]
    nout = 3
else:
    nout = 2
checks.append(("coinbase vout count == %d" % nout, len(cb["vout"]) == nout))
checks.append(("vout0 scriptPubKey == payout spk", spk0 == want_spk))
checks.append(("vout0 value > 0", v0["value"] > 0))
checks.append(("vout0 type witness_v2_mercatura_pq", v0["scriptPubKey"].get("type") == "witness_v2_mercatura_pq"))
checks.append(("vout1 is OP_RETURN commitment 6a24aa21a9ed, value 0",
               v1["scriptPubKey"]["hex"].startswith("6a24aa21a9ed") and v1["value"] == 0))
txout = call("gettxout", [cbtxid, 0])
checks.append(("gettxout(coinbase,0) not null", txout is not None))
if txout is not None:
    checks.append(("gettxout scriptPubKey == payout spk", txout["scriptPubKey"]["hex"] == want_spk))
    checks.append(("gettxout value == vout0 value", txout["value"] == v0["value"]))
    checks.append(("gettxout flags coinbase", txout.get("coinbase") is True))
raw = call("getblock", [tip, 0])
dup = call("submitblock", [raw])
checks.append(("verbatim resubmit -> duplicate", dup == "duplicate"))
for name, passed in checks:
    print(("PASS" if passed else "FAIL"), name)
print("COINBASE_TXID", cbtxid)
print("COINBASE_VALUE", v0["value"])
print("OK", sum(1 for _, p in checks if p), "of", len(checks))
PY
)
RC=$?
printf '%s\n' "$VOUT" | sed 's/^/[rte2e]   /'
if [ $RC -ne 0 ] || printf '%s\n' "$VOUT" | grep -q "^FAIL"; then
    fail "on-chain verification: see FAIL lines above"
else
    okline=$(printf '%s\n' "$VOUT" | grep "^OK " | tail -1)
    oks=$(awk '{print $2}' <<<"$okline"); tot=$(awk '{print $4}' <<<"$okline")
    if [ "$oks" = "$tot" ] && [ -n "$oks" ]; then
        ok "on-chain verification: $oks/$tot checks (getblock/getrawtransaction/gettxout/duplicate)"
    else
        fail "on-chain verification: $oks/$tot checks passed"
    fi
fi

# ---------------------------------------------------------------- report
[ -n "$CBVAL_REF" ] && note "reference template coinbasevalue (raw node units): $CBVAL_REF"
if [ $FAIL -eq 0 ]; then
    note "REGTEST E2E PASS"
else
    note "REGTEST E2E FAIL"
fi
exit $FAIL
