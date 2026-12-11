#!/usr/bin/env python3
# Mock Mercatura node for the mercabridge e2e test (merca/tests/run_mock_e2e.sh).
#
# Serves getblocktemplate / submitblock / validateaddress / getnetworkhashps on
# 127.0.0.1 with HTTP Basic auth. Every submitted block is decoded and checked
# independently of the bridge:
#   - header fields, prev hash chain, nbits, ntime range
#   - coinbase: tx version 2, BIP34 height, sequence 0xfffffffe, locktime height-1,
#     payout scriptPubKey, witness commitment (recomputed from witness txids)
#   - txid / wtxid recompute for every template transaction
#   - merkle root recompute over [coinbase, txs]
#   - proof of work via the C powcheck helper (digest <= target)
# Accepted blocks append to an in-memory chain; each submitblock attempt is
# recorded as one JSON line in the --status file.
#
# Standard library only. Test data only: synthetic transactions, throwaway
# payout address supplied at runtime. No real keys or personal data.
# SPDX-License-Identifier: MIT
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NBITS = 0x207FFFFF  # regtest-easy, ~512 hashes expected
CB_VALUE = 5000000000
COMMIT_PREFIX = bytes.fromhex("6a24aa21a9ed")
MAX_NT = 86400


def d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def le32(x: int) -> bytes:
    return x.to_bytes(4, "little")


def le64(x: int) -> bytes:
    return x.to_bytes(8, "little")


def nbits_to_target(nbits: int) -> int:
    exp = (nbits >> 24) & 0xFF
    mant = nbits & 0x00FFFFFF
    if mant & 0x00800000:
        mant &= 0x007FFFFF
        exp += 1
    return mant * (256 ** (exp - 3))


def bip34(h: int) -> bytes:
    # CScriptNum::serialize as used by CScript::push_int64
    if h == 0:
        return b"\x00"
    if h <= 16:
        return bytes([0x50 + h])
    bs = h.to_bytes((h.bit_length() + 7) // 8, "little")
    if bs[-1] & 0x80:
        bs += b"\x00"
    return bytes([len(bs)]) + bs


def bip34_decode(b: bytes, pos: int):
    """Decode the leading BIP34 height push of a coinbase scriptSig.

    Returns (height, end_pos). Accepts OP_1..OP_16 (0x51..0x60) and
    <len><CScriptNum> pushes, mirroring CScript::push_int64 output.
    """
    n = b[pos]
    if 0x51 <= n <= 0x60:
        return n - 0x51 + 1, pos + 1
    if not 1 <= n <= 8:
        raise ValueError("bad BIP34 push length %d" % n)
    out = 0
    shift = 0
    for i in range(n):
        out |= b[pos + 1 + i] << shift
        shift += 8
    if b[pos + n] & 0x80:
        raise ValueError("negative BIP34 height")
    return out, pos + 1 + n


def merkle(leaves):
    lvl = [bytes(l) for l in leaves]
    while len(lvl) > 1:
        if len(lvl) % 2:
            lvl.append(lvl[-1])
        lvl = [d(lvl[i] + lvl[i + 1]) for i in range(0, len(lvl), 2)]
    return lvl[0]


# ---------------------------------------------------------------- synthetic txs

# Synthetic template transactions: single source of truth is vectors_gen.mktx,
# so the selftest and the mock agree byte-for-byte.
from vectors_gen import mktx


def tx_base(w: bytes) -> bytes:
    return w[:4] + w[6:]


def txid(w: bytes) -> bytes:
    return d(tx_base(w))


# ---------------------------------------------------------------- varint reader

class R:
    def __init__(self, b: bytes):
        self.b = b
        self.p = 0

    def u8(self) -> int:
        v = self.b[self.p]
        self.p += 1
        return v

    def take(self, n: int) -> bytes:
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def varint(self) -> int:
        v = self.u8()
        if v < 0xFD:
            return v
        if v == 0xFD:
            v = int.from_bytes(self.take(2), "little")
        elif v == 0xFE:
            v = int.from_bytes(self.take(4), "little")
        else:
            v = int.from_bytes(self.take(8), "little")
        return v


def parse_tx(r: R):
    version = int.from_bytes(r.take(4), "little")
    marker = r.u8()
    flag = r.u8()
    assert marker == 0 and flag == 1, "expected witness marker"
    nvin = r.varint()
    for _ in range(nvin):
        r.take(32)
        int.from_bytes(r.take(4), "little")
    # mktx() layout: no scriptSig bytes, one sequence per input
    for _ in range(nvin):
        int.from_bytes(r.take(4), "little")
    nvout = r.varint()
    total_value = 0
    scripts = []
    for _ in range(nvout):
        val = int.from_bytes(r.take(8), "little")
        total_value += val
        sl = r.u8()
        scripts.append(r.take(sl))
    nwit = r.varint()
    for _ in range(nwit):
        wl = r.u8()
        r.take(wl)
    locktime = int.from_bytes(r.take(4), "little")
    return version, scripts, locktime


# ---------------------------------------------------------------- mock node

class MockNode:
    def __init__(self, ap):
        self.user = ap.user
        self.password = ap.password
        self.payout_spk = bytes.fromhex(ap.payout_spk)
        self.payout_addr = ap.payout_addr
        self.powcheck = ap.powcheck
        self.status = open(ap.status, "a")
        self.height = 1
        self.tip = b"\x00" * 32  # storage order
        self.chain = []
        self.lpid = 1
        self.tx1, self.tx2 = mktx(1), mktx(2)
        self.job = None
        self.jobs = {}
        self.ibd_file = getattr(ap, "ibd_file", "")

    def ibd(self):
        return bool(self.ibd_file) and os.path.exists(self.ibd_file)

    def new_template(self):
        now = int(time.time())
        w1, w2 = txid(self.tx1), txid(self.tx2)
        w1h, w2h = d(self.tx1), d(self.tx2)
        witroot = merkle([b"\x00" * 32, w1h, w2h])
        commit = d(witroot + b"\x00" * 32)
        tgt = nbits_to_target(NBITS)
        self.job = {
            "height": self.height,
            "mintime": now - 600,
            "curtime": now,
            "witroot": witroot,
            "commit": commit,
            "target": tgt,
            "cb_value": CB_VALUE,
        }
        self.jobs[self.height] = self.job
        return {
            "version": 0x20000000,
            "previousblockhash": self.tip[::-1].hex(),
            "transactions": [
                {"data": self.tx1.hex(), "txid": w1[::-1].hex(), "hash": w1h[::-1].hex()},
                {"data": self.tx2.hex(), "txid": w2[::-1].hex(), "hash": w2h[::-1].hex()},
            ],
            "coins": 0,
            "height": self.height,
            "mediantime": now,
            "nonce": 0,
            "headerversion": 0x20000000,
            "mergedbip9": {},
            "mutable": ["time", "prevblock", "pow", "version"],
            "noncerange": "00000000-ffffffff",
            "target": "%064x" % tgt,
            "bits": "%08x" % NBITS,
            "curtime": now,
            "bits_fallback": True,
            "default_witness_commitment": (COMMIT_PREFIX + commit).hex(),
            "min_tx_feerate": 0.001,
            "max_tx_fee_rate": 1000.0,
            "max_block_weight": 4000000,
            "max_block_header_space": 4000,
            "longpollid": str(self.lpid),
            "sigoplimit": 80000,
            "siblevel": 0,
            "coinbasevalue": CB_VALUE,
            "coinbaserawvalue": CB_VALUE,
            "mintime": now - 600,
            "maxtime": now + 900,
            "rules": ["segwit"],
            "vbavailable": {},
            "vbwitness": 2,
        }

    # -- submitblock: independent decode + check -------------------------------

    def _status(self, ok, reason, blk=None):
        rec = {"ts": round(time.time(), 3), "ok": ok, "reason": reason}
        if blk is not None:
            rec.update(blk)
        self.status.write(json.dumps(rec) + "\n")
        self.status.flush()

    def submitblock(self, params):
        blk = bytes.fromhex(params[0])
        if len(blk) < 80:
            self._status(False, "block too short")
            return "mock: block too short"
        hdr = blk[:80]
        version = int.from_bytes(hdr[0:4], "little")
        prev = hdr[4:36]
        mroot = hdr[36:68]
        ntime = int.from_bytes(hdr[68:72], "little")
        nbits = int.from_bytes(hdr[72:76], "little")
        nonce = int.from_bytes(hdr[76:80], "little")
        bh = d(hdr)

        # Decode everything first, then check.
        body = blk[80:]
        try:
            c = R(body)
            ntx = c.varint()
            if ntx < 1:
                raise ValueError("no coinbase")
            cb_start = c.p
            cbver = int.from_bytes(c.take(4), "little")
            # witness marker (0x00) and flag (0x01), as emitted by the bridge
            if c.u8() != 0x00 or c.u8() != 0x01:
                raise ValueError("coinbase missing witness marker/flag")
            nvin = c.varint()
            prevout_ok = True
            for _ in range(nvin):
                if c.take(32) != b"\x00" * 32 or int.from_bytes(c.take(4), "little") != 0xFFFFFFFF:
                    prevout_ok = False
            ssl = c.u8()
            ss = c.take(ssl)
            sequences = [int.from_bytes(c.take(4), "little") for _ in range(nvin)]
            nvout = c.varint()
            vouts = []
            for _ in range(nvout):
                val = int.from_bytes(c.take(8), "little")
                sl = c.u8()
                vouts.append((val, c.take(sl)))
            wit_pos = c.p  # witness section starts here (item-count varint)
            nwit = c.varint()
            wititems = []
            for _ in range(nwit):
                wl = c.u8()
                wititems.append(c.take(wl))
            cb_lock = int.from_bytes(c.take(4), "little")
            cb_end = c.p
            height_dec, spos = bip34_decode(ss, 0)
            if spos != len(ss) - 8:
                raise ValueError("coinbase scriptSig shape")
            for _ in range(ntx - 1):
                parse_tx(c)
            if c.p != len(body):
                raise ValueError("trailing bytes after last tx")
        except Exception as e:
            self._status(False, "parse: %s" % e)
            return "mock: decode failed"

        job = self.jobs.get(height_dec)
        if job is None:
            self._status(False, "unknown height %d" % height_dec)
            return "mock: unknown height"

        # Structural checks against the template job (run even for stale tips,
        # so a tampered resubmission gets the specific reason).
        if nbits != NBITS:
            self._status(False, "bad nbits %08x" % nbits)
            return "mock: bad bits"
        if not (job["mintime"] <= ntime <= job["mintime"] + MAX_NT):
            self._status(False, "ntime out of range")
            return "mock: bad time"
        if cbver != 2:
            self._status(False, "coinbase tx version %d != 2" % cbver, {"version": cbver})
            return "mock: coinbase version"
        if not prevout_ok or nvin != 1 or any(s != 0xFFFFFFFE for s in sequences):
            self._status(False, "coinbase prevout/sequence shape")
            return "mock: coinbase prevout"
        if ntx != 3 or nvout != 2:
            self._status(False, "unexpected tx/vout counts")
            return "mock: bad counts"
        v0val, spk0 = vouts[0]
        if spk0 != self.payout_spk:
            self._status(False, "payout scriptPubKey mismatch")
            return "mock: bad payout spk"
        if v0val != job["cb_value"]:
            self._status(False, "coinbase value %d != %d" % (v0val, job["cb_value"]))
            return "mock: coinbase value"
        _, sc1 = vouts[1]
        if len(sc1) != 38 or sc1[:6] != COMMIT_PREFIX:
            self._status(False, "commitment shape")
            return "mock: commitment shape"
        commit_actual = sc1[6:]
        if wititems != [b"\x00" * 32]:
            self._status(False, "coinbase witness not one 32-byte zero element")
            return "mock: coinbase witness"
        if cb_lock != job["height"] - 1:
            self._status(False, "locktime %d != height-1" % cb_lock)
            return "mock: bad locktime"

        # Coinbase txid: base form = version + (skip marker/flag) + everything
        # before the witness section + locktime.
        cb_raw = body[cb_start:cb_end]
        cb_base = cb_raw[:4] + cb_raw[6:wit_pos - cb_start] + cb_raw[-4:]
        cbtxid = d(cb_base)

        # Template transactions must be exactly ours, in order.
        expect = [self.tx1, self.tx2]
        leaves = [cbtxid]
        wleaves = [b"\x00" * 32]
        c.p = cb_end
        for i in range(ntx - 1):
            tstart = c.p
            parse_tx(c)
            raw = body[tstart:c.p]
            if raw != expect[i]:
                self._status(False, "template tx %d bytes mismatch" % i)
                return "mock: bad tx %d" % i
            leaves.append(txid(raw))
            wleaves.append(d(raw))

        # Commitment check first: it only depends on the coinbase, so a
        # tampered commitment gets a specific reason (the merkle check would
        # also fail, since the commitment is inside the coinbase txid).
        witroot = merkle(wleaves)
        if d(witroot + b"\x00" * 32) != commit_actual:
            self._status(False, "witness commitment mismatch",
                         {"got": commit_actual.hex(), "want": d(witroot + b"\x00" * 32).hex()})
            return "mock: bad commitment"
        if merkle(leaves) != mroot:
            self._status(False, "merkle root mismatch",
                         {"got": mroot.hex(), "want": merkle(leaves).hex()})
            return "mock: bad merkle root"

        # PoW (via the C reference, independent of bridge and miner).
        digest = None
        if self.powcheck is not None:
            try:
                out = subprocess.run(
                    [self.powcheck, hdr.hex()], capture_output=True, text=True, timeout=120)
                digest = bytes.fromhex(out.stdout.strip())
            except Exception as e:
                self._status(False, "powcheck failed: %s" % e)
                return "mock: powcheck failed"
            # powcheck prints the digest in LE storage byte order; the target is
            # a plain integer, so compare the LE-interpreted value.
            if int.from_bytes(digest, "little") > job["target"]:
                self._status(False, "pow: digest above target", {"digest": digest.hex()})
                return "mock: high hashes"

        if any(c["hash"] == bh[::-1].hex() for c in self.chain):
            self._status(False, "duplicate block")
            return "duplicate"
        if prev != self.tip:
            # Valid against an old tip: inconclusive per BIP22.
            self._status(False, "stale prev (tip moved)", {"height": job["height"]})
            return "inconclusive"

        self._status(True, "accepted", {
            "height": job["height"],
            "hash": bh[::-1].hex(),
            "version": version,
            "ntime": ntime,
            "nonce": nonce,
            "digest": digest.hex() if digest is not None else None,
            "cbtxid": cbtxid[::-1].hex(),
            "txids": [l[::-1].hex() for l in leaves],
            "block": blk.hex(),
        })
        self.chain.append({"height": job["height"], "hash": bh[::-1].hex(), "prev": prev[::-1].hex()})
        self.tip = bh
        self.height = job["height"] + 1
        self.job = None
        self.lpid += 1
        return None  # null result = accepted


    # -- rpc dispatch -----------------------------------------------------------

    def handle(self, method, params, auth_ok):
        if not auth_ok:
            return None, {"code": -32600, "message": "auth failed"}
        if self.ibd():
            # --ibd-file exists: behave like a node in initial block download
            if method == "getblocktemplate":
                return None, {"code": -10, "message": "Mercatura is in initial sync and waiting for blocks..."}
            if method == "getblockchaininfo":
                return {"chain": "regtest", "blocks": self.height - 1, "headers": self.height + 50,
                        "initialblockdownload": True}, None
        if method == "getconnectioncount":
            return 8, None
        if method == "getblocktemplate":
            if self.job is None:
                self.job = self.new_template()
            return self.job, None
        if method == "submitblock":
            res = self.submitblock(params)
            return res, None
        if method == "validateaddress":
            addr = params[0] if params else ""
            if addr == self.payout_addr:
                return {
                    "isvalid": True,
                    "address": addr,
                    "scriptPubKey": self.payout_spk.hex(),
                    "iswitness": True,
                    "witnessversion": 2,
                    "witnessprogram": self.payout_spk[2:].hex(),
                }, None
            return {"isvalid": False, "address": addr}, None
        if method == "getnetworkhashps":
            return 1000000.0, None
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.height - 1, "headers": self.height - 1,
                    "initialblockdownload": False}, None
        return None, {"code": -32601, "message": "Method not found: %s" % method}


# ---------------------------------------------------------------- http

def make_handler(node):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            sys.stderr.write("mocknode: " + (fmt % args) + "\n")

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(ln)
            auth = self.headers.get("Authorization", "")
            want = "Basic " + base64.b64encode(
                ("%s:%s" % (node.user, node.password)).encode()).decode()
            import hmac
            auth_ok = hmac.compare_digest(auth, want)
            try:
                req = json.loads(body)
            except Exception:
                self._reply({"error": {"code": -32700, "message": "parse error"}})
                return
            method = req.get("method")
            params = req.get("params") or []
            if isinstance(params, dict):
                params = [params]
            res, err = node.handle(method, params, auth_ok)
            if err is not None:
                out = {"id": req.get("id"), "error": err}
            else:
                out = {"id": req.get("id"), "result": res}
            self._reply(out)

        def _reply(self, obj):
            data = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--pass", required=True, dest="password")
    ap.add_argument("--payout-spk", required=True)
    ap.add_argument("--payout-addr", required=True)
    ap.add_argument("--status", required=True)
    ap.add_argument("--powcheck", required=True)
    ap.add_argument("--ibd-file", default="", help="while this file exists, act as a node in initial block download")
    ap = ap.parse_args()
    node = MockNode(ap)
    srv = ThreadingHTTPServer(("127.0.0.1", ap.port), make_handler(node))
    sys.stderr.write("mocknode: listening 127.0.0.1:%d\n" % ap.port)
    sys.stderr.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
