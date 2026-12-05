#!/usr/bin/env python3
# Unit test for the mock node's independent block decoder, using the golden
# block from vectors_gen.py. Run as:
#   python3 merca/tests/mock_selfcheck.py
# Exits 0 on PASS, 1 on failure.
# SPDX-License-Identifier: MIT
import os
import sys
import tempfile
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mocknode as mn
import vectors_gen as vg

FAILS = 0


def check(name, got, want):
    global FAILS
    ok = got == want
    if not ok:
        FAILS += 1
    print(("ok  " if ok else "FAIL") + " %s: got %r want %r" % (name, got, want))


def make_node():
    g = vg.golden()
    ap = types.SimpleNamespace(
        user="u", password="p",
        payout_spk="5220" + bytes(range(32)).hex(),
        payout_addr="test",
        powcheck=None,  # no PoW: golden block nonce is not mined
        status=tempfile.mktemp(),
    )
    node = mn.MockNode(ap)
    node.tip = g["prev"]  # golden block's prev (storage order)
    job = {
        "height": g["height"], "mintime": 1700000000, "curtime": 1700000200,
        "witroot": g["witroot"], "commit": g["commit"],
        "target": mn.nbits_to_target(g["nbits"]), "cb_value": g["value"],
    }
    node.jobs[g["height"]] = job
    return node, g


def main():
    node, g = make_node()
    blk = bytearray(g["block"])

    # 1. Valid golden block is accepted (null result).
    check("golden block accepted", node.submitblock([bytes(blk).hex()]), None)
    check("chain grew", len(node.chain), 1)
    check("tip moved", node.tip, mn.d(bytes(blk[:80])))
    check("height advanced", node.height, g["height"] + 1)

    # 2. Verbatim resubmission is a duplicate.
    check("verbatim resubmit is duplicate",
          node.submitblock([bytes(blk).hex()]), "duplicate")

    # 3. Tampered merkle root is rejected with the specific reason.
    t = bytearray(blk)
    t[40] ^= 1  # merkle root starts at byte 36
    check("tampered merkle root rejected",
          node.submitblock([bytes(t).hex()]), "mock: bad merkle root")

    # 4. Tampered payout scriptPubKey.
    # Find the spk in the coinbase: version(4)+nvin(1)+prevout(36)+sslen(1)+ss(9+8? no)
    # Easier: locate SPK bytes in the block (they are unique: 5220 00..1f).
    spk = bytes([0x52, 0x20]) + bytes(range(32))
    off = bytes(blk).find(spk)
    assert off > 0
    t = bytearray(blk)
    t[off + 2] ^= 1
    check("tampered payout spk rejected",
          node.submitblock([bytes(t).hex()]), "mock: bad payout spk")

    # 5. Tampered coinbase value (8 bytes after vout count 0x02).
    vout0 = bytes(blk).find(b"\x02" + (g["value"]).to_bytes(8, "little") + bytes([34]))
    assert vout0 > 0
    t = bytearray(blk)
    t[vout0 + 1] ^= 1
    check("tampered coinbase value rejected",
          node.submitblock([bytes(t).hex()]), "mock: coinbase value")

    # 6. Tampered witness commitment.
    cm = mn.d(g["witroot"] + 32 * b"\x00")
    coff = bytes(blk).find(b"\x6a\x24\xaa\x21\xa9\xed" + cm)
    assert coff > 0
    t = bytearray(blk)
    t[coff + 6 + 10] ^= 1
    check("tampered commitment rejected",
          node.submitblock([bytes(t).hex()]), "mock: bad commitment")

    # 7. Unknown height: rewrite the BIP34 push 1234 -> 999 (02 d2 04 -> 02 e7 03).
    t = bytearray(blk)
    push = bytes(blk).find(b"\x02\xd2\x04")
    assert push > 0
    t[push:push + 3] = b"\x02\xe7\x03"
    check("unknown height rejected",
          node.submitblock([bytes(t).hex()]), "mock: unknown height")

    # 8. Valid block for the old tip after the tip moved: inconclusive.
    # Change only the nonce so the hash differs from the accepted block.
    t = bytearray(blk)
    t[76:80] = (0x01020304).to_bytes(4, "little")
    check("old-tip valid block is inconclusive",
          node.submitblock([bytes(t).hex()]), "inconclusive")

    # 9. Garbage input: decode failure, no crash.
    check("short block rejected", node.submitblock(["0011"]), "mock: block too short")
    check("garbage rejected", node.submitblock(["00" * 300]), "mock: decode failed")

    print("FAILS: %d" % FAILS)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
