// Unit checks for mercabridge's consensus-critical building blocks.
// No node required. Expected values were computed with an independent Python
// implementation (hashlib sha256d, bech32/bech32m, CScriptNum push_int64,
// Bitcoin merkle) and are embedded below. The address vectors come from the
// node's own test suite: src/test/key_io_tests.cpp (v2 PQ round trip) and
// src/test/data/key_io_valid.json (v0 P2WPKH).
// Build: see Makefile target merca-bridge-test (gcc -Dmain=bridge_main).
// SPDX-License-Identifier: MIT
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/mercabridge.c"
#undef main

static int g_fails;

#define CHECK(cond, name)                                            \
    do {                                                             \
        if (cond) {                                                  \
            printf("ok   %s\n", name);                               \
        } else {                                                     \
            printf("FAIL %s (line %d)\n", name, __LINE__);           \
            g_fails++;                                               \
        }                                                            \
    } while (0)

static int hexeq(const uint8_t *b, size_t n, const char *hx)
{
    char tmp[2 * 4096];
    if (n >= sizeof tmp / 2) return 0;
    bin2hex(b, (int)n, tmp);
    return strcmp(tmp, hx) == 0;
}

static void fromhex(const char *hx, uint8_t *out, size_t n)
{
    hex2bin(hx, out, (int)n);
}

// node: src/test/key_io_tests.cpp mercatura_pq_v2_address_roundtrip
#define V2_REGTEST_ADDR "mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg"
#define V2_PROG "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
#define V2_SPK "5220" V2_PROG
// node: src/test/data/key_io_valid.json (regtest v0 P2WPKH)
#define V0_REGTEST_ADDR "mcrt1qdavt4j2sd7dlhqsavtnfxvzppw6k7qy9z4dral"
#define V0_SPK "00146f58bac9506f9bfb821d62e69330410bb56f0085"
// node: key_io_tests.cpp - v2 program with a bech32 (not bech32m) checksum
#define V2_BAD_CHK "mca1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sk8f85u"

static void test_bech32(void)
{
    char hrp[16];
    int witver = -1, progl = -1;
    uint8_t prog[64];
    uint8_t spk[64];
    int spkl = 0;

    CHECK(bech32_decode(V2_REGTEST_ADDR, hrp, sizeof hrp, &witver, prog, &progl) == 0,
          "bech32m v2 regtest vector decodes");
    CHECK(!strcmp(hrp, "mcrt") && witver == 2 && progl == 32, "v2 vector: hrp/witver/len");
    CHECK(hexeq(prog, (size_t)progl, V2_PROG), "v2 vector: 32-byte program 00..1f");
    CHECK(witness_spk(witver, prog, progl, spk, &spkl) == 0 && spkl == 34, "v2 spk length 34");
    CHECK(hexeq(spk, (size_t)spkl, V2_SPK), "v2 spk = OP_2 <program>");

    CHECK(bech32_decode(V0_REGTEST_ADDR, hrp, sizeof hrp, &witver, prog, &progl) == 0,
          "bech32 v0 regtest vector decodes");
    CHECK(!strcmp(hrp, "mcrt") && witver == 0 && progl == 20, "v0 vector: hrp/witver/len");
    CHECK(witness_spk(witver, prog, progl, spk, &spkl) == 0 && spkl == 22, "v0 spk length 22");
    CHECK(hexeq(spk, (size_t)spkl, V0_SPK), "v0 spk = OP_0 <20B> OP_1 <20B>");

    CHECK(bech32_decode(V2_BAD_CHK, hrp, sizeof hrp, &witver, prog, &progl) != 0,
          "v2 with bech32 (not bech32m) checksum rejected");
    char mixed[128];
    strcpy(mixed, V2_REGTEST_ADDR);
    mixed[0] = 'M';
    CHECK(bech32_decode(mixed, hrp, sizeof hrp, &witver, prog, &progl) != 0,
          "mixed case rejected");
    CHECK(bech32_decode("mcrt1q", hrp, sizeof hrp, &witver, prog, &progl) != 0,
          "too short rejected");
}

// CScriptNum::serialize via CScript::push_int64 (BIP34 height prefix).
static void test_bip34(void)
{
    struct {
        uint64_t h;
        const char *hx;
    } vec[] = {
        {0, "00"},            {1, "51"},          {16, "60"},
        {17, "0111"},         {255, "02ff00"},    {256, "020001"},
        {65535, "03ffff00"},  {65536, "03000001"}, {0x123456789u, "058967452301"},
        {1234, "02d204"},
    };
    for (size_t i = 0; i < sizeof vec / sizeof vec[0]; i++) {
        uint8_t out[10];
        int n = bip34_encode(vec[i].h, out);
        char nm[64];
        snprintf(nm, sizeof nm, "bip34(%llu) = %s", (unsigned long long)vec[i].h, vec[i].hx);
        CHECK(n == (int)(strlen(vec[i].hx) / 2) && hexeq(out, (size_t)n, vec[i].hx), nm);
    }
}

// Bitcoin merkle over N leaves; the coinbase (leaf 0) folds through the branch.
static void test_merkle(void)
{
    static const char *LEAF[5] = {
        "4d5a9584d985e8fb44015a8affa9b76f1ff16f65e61df7156d8e8159e1448978",
        "d103cfb5e499c566904787533afbdec56f95492d67fc00e2c0d0161ba99653f1",
        "5038da95330ba16edb486954197e37eb777c3047327ca54df4199c35c5edc17a",
        "f2764fd79fdab5132fc349ba555c9c56ff0c935c889c17ebe3d61315d780934e",
        "565fb0e0cefe32cf4000e4a67ddec8820111a733aa8ba010d242a5fe477e04c4",
    };
    static const struct {
        int n;
        const char *root;
    } vec[] = {
        {1, "4d5a9584d985e8fb44015a8affa9b76f1ff16f65e61df7156d8e8159e1448978"},
        {2, "88ae06d4e79d7a574f4eeba5a8285cc6f7b9e1905710e548d59ef24a684dcf42"},
        {3, "a1fe7f5def45dc1aba0cdfe3ff51f1e80ba3db1a2b2ef2b047cf617b471be10a"},
        {5, "01005137f4b7eab2891fa19bcd3fb0a370c7c34968a79626bb26076225804cb0"},
    };
    for (size_t v = 0; v < sizeof vec / sizeof vec[0]; v++) {
        int n = vec[v].n;
        uint8_t leaves[MAXTX][32];
        for (int i = 0; i < n; i++) fromhex(LEAF[i], leaves[i], 32);
        uint8_t root[32], branch[MAXTX][32], fr[32];
        merkle_path(leaves, n, root, branch);
        int c = n, depth = 0;
        while (c > 1) {
            c = (c + 1) / 2;
            depth++;
        }
        fold_root(leaves[0], branch, depth, fr);
        char nm[64];
        snprintf(nm, sizeof nm, "merkle n=%d: path root", n);
        CHECK(hexeq(root, 32, vec[v].root), nm);
        snprintf(nm, sizeof nm, "merkle n=%d: fold matches", n);
        CHECK(hexeq(fr, 32, vec[v].root), nm);
    }
}

// Golden coinbase parts and full block for a synthetic job. Generated by
// merca/tests/vectors_gen.py (independent Python implementation, not the
// bridge). Regenerate with: python3 merca/tests/vectors_gen.py --update
#define GOLDEN_HEIGHT 1234
#define GOLDEN_VALUE 5000000000ull
#define GOLDEN_WITROOT "db0a8b326019445b5684b6d465d788942d6e08844c560741ef9fc5a824c8098c"
#define GOLDEN_COMMIT "70f006f684b9c69d5b6095c885b69b95fb04b3505ed39db8c4e63736acc21c43"
#define GOLDEN_CB1 "02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0b02d204"
#define GOLDEN_CB2 "feffffff0200f2052a01000000225220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000000000000266a24aa21a9ed70f006f684b9c69d5b6095c885b69b95fb04b3505ed39db8c4e63736acc21c43d1040000"
#define GOLDEN_TX1 "02000000000101a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a100000000ffffffff013a300000000000001976a9142122232425262728292a2b2c2d2e2f303132333488ac014881818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818100000000"
#define GOLDEN_TX2 "02000000000101a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a200000000ffffffff013b300000000000001976a9143132333435363738393a3b3c3d3e3f404142434488ac014882828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828200000000"
#define GOLDEN_CB_TXID "bec8513df145ed40f5a3b6f0d3b43d630039de18fa93edae7defbcc7fd7df92b"
#define GOLDEN_MERKLE "90f08886d521e58ab57ddae95422dffc8ac70ff11b1a05956fa2dc146db82fe5"
#define GOLDEN_BLOCK "000000400102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2090f08886d521e58ab57ddae95422dffc8ac70ff11b1a05956fa2dc146db82fe57bf15365ffff7f20efbeadde03020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff0b02d20401020304deadbeeffeffffff0200f2052a01000000225220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000000000000266a24aa21a9ed70f006f684b9c69d5b6095c885b69b95fb04b3505ed39db8c4e63736acc21c4301200000000000000000000000000000000000000000000000000000000000000000d104000002000000000101a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a100000000ffffffff013a300000000000001976a9142122232425262728292a2b2c2d2e2f303132333488ac01488181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181818181810000000002000000000101a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a200000000ffffffff013b300000000000001976a9143132333435363738393a3b3c3d3e3f404142434488ac014882828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828200000000"

static void test_coinbase_and_block(void)
{
    static uint8_t spk[64];
    int spkl;
    uint8_t prog[64];
    int witver, progl;
    bech32_decode(V2_REGTEST_ADDR, (char[16]){0}, 16, &witver, prog, &progl);
    witness_spk(witver, prog, progl, spk, &spkl);
    memcpy(g_spk, spk, (size_t)spkl);
    g_spklen = spkl;

    job_t j;
    memset(&j, 0, sizeof j);
    j.version = 0x40000000u;
    fromhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", j.prev, 32);
    j.nbits = 0x207fffffu;
    j.height = GOLDEN_HEIGHT;
    j.mintime = 1700000000u;
    j.curtime = 1700000200u;
    j.value = GOLDEN_VALUE;
    fromhex(GOLDEN_WITROOT, j.witroot, 32);
    {
        uint8_t chk[64];
        memcpy(chk, j.witroot, 32);
        memset(chk + 32, 0, 32);
        sha256d(chk, 64, j.commit);
    }

    build_coinbase_parts(&j);
    CHECK(hexeq(j.cb1, j.cb1_len, GOLDEN_CB1), "coinbase cb1 (version 2, BIP34, gap)");
    CHECK(hexeq(j.cb2, j.cb2_len, GOLDEN_CB2), "coinbase cb2 (payout + commitment + locktime)");

    // Full block: header + coinbase (witness spliced) + 2 template txs.
    static uint8_t tx1[512], tx2[512];
    j.ntx = 2;
    j.tx[0].len = strlen(GOLDEN_TX1) / 2;
    j.tx[0].data = tx1;
    fromhex(GOLDEN_TX1, tx1, j.tx[0].len);
    j.tx[1].len = strlen(GOLDEN_TX2) / 2;
    j.tx[1].data = tx2;
    fromhex(GOLDEN_TX2, tx2, j.tx[1].len);

    uint8_t merkle[32];
    fromhex(GOLDEN_MERKLE, merkle, 32);
    uint8_t en1[4] = {1, 2, 3, 4};
    uint8_t en2[4] = {0xde, 0xad, 0xbe, 0xef};
    uint8_t *blk = NULL;
    size_t blen = 0;
    int rc = build_block(&j, en1, en2, 4, 1700000123u, 0xdeadbeefu, merkle, &blk, &blen);
    CHECK(rc == 0, "build_block succeeds");
    CHECK(blk && blen == strlen(GOLDEN_BLOCK) / 2, "block length 481");
    if (rc == 0 && blk) {
        CHECK(hexeq(blk, blen, GOLDEN_BLOCK), "full block byte-identical to golden");
        free(blk);
    }

    // Coinbase txid (what the miner folds through the branch) must match the
    // independent value, and the branch fold must reproduce the merkle root.
    static uint8_t cbase[256]; // cb1(<=96) + en1/en2(8) + cb2(<=128)
    size_t cbl = j.cb1_len + 8 + j.cb2_len;
    CHECK(cbl <= sizeof cbase, "coinbase fits cbase");
    memcpy(cbase, j.cb1, j.cb1_len);
    memcpy(cbase + j.cb1_len, en1, 4);
    memcpy(cbase + j.cb1_len + 4, en2, 4);
    memcpy(cbase + j.cb1_len + 8, j.cb2, j.cb2_len);
    uint8_t cbtxid[32];
    sha256d(cbase, cbl, cbtxid);
    CHECK(hexeq(cbtxid, 32, GOLDEN_CB_TXID), "coinbase txid matches independent value");

    // Branch/fold on the real tx set: [cb, tx1, tx2] -> golden merkle root.
    static uint8_t tleaves[3][32];
    fromhex(GOLDEN_CB_TXID, tleaves[0], 32);
    {
        // txid = sha256d of the base serialization (witness marker + flag removed)
        static uint8_t base[2][512];
        for (int i = 0; i < 2; i++) {
            size_t len = (i ? j.tx[1].len : j.tx[0].len) - 2;
            memcpy(base[i], i ? tx2 : tx1, 4);
            memcpy(base[i] + 4, (i ? tx2 : tx1) + 6, len - 4);
            sha256d(base[i], len, tleaves[i + 1]);
        }
    }
    {
        uint8_t root[32], branch[MAXTX][32], fr[32];
        merkle_path(tleaves, 3, root, branch);
        fold_root(tleaves[0], branch, 2, fr);
        CHECK(hexeq(root, 32, GOLDEN_MERKLE), "merkle over [cb, tx1, tx2] matches");
        CHECK(hexeq(fr, 32, GOLDEN_MERKLE), "fold through job branch matches");
    }
}

// Network difficulty is in share-difficulty units: the share target of that difficulty is the block target.
static void test_netdiff(void)
{
    CHECK(fabs(nbits_to_diff(0x1d00ffffu) - 1.0) < 1e-12, "netdiff: 0x1d00ffff is difficulty 1");
    CHECK(fabs(nbits_to_diff(0x1c00ffffu) - 256.0) < 1e-9, "netdiff: one byte smaller target is 256 times harder");
    CHECK(nbits_to_diff(0x1d000000u) == 0.0, "netdiff: zero mantissa");
    static const uint32_t nb[] = { 0x1d11ad7fu, 0x1e0ffff0u, 0x1b0404cbu, 0x1c7fff80u };
    for (size_t i = 0; i < sizeof nb / sizeof nb[0]; i++) {
        u256 net, sh;
        u256_set_compact(nb[i], &net);
        u256_share_target(nbits_to_diff(nb[i]), &sh);
        int top = 3;
        while (top > 0 && net.w[top] == 0) top--;
        // the two top words (share targets are rounded to 1e-9 of a difficulty: compare to 2e-5)
        double a = (double)net.w[top] * 18446744073709551616.0 + (top ? (double)net.w[top - 1] : 0.0);
        double b = (double)sh.w[top] * 18446744073709551616.0 + (top ? (double)sh.w[top - 1] : 0.0);
        char nm[80];
        snprintf(nm, sizeof nm, "netdiff: share target at that difficulty = block target (%08x)", nb[i]);
        CHECK(a > 0 && fabs(a - b) / a < 2e-5, nm);
    }
}

int main(void)
{
    printf("bridge_selftest\n");
    test_bech32();
    test_bip34();
    test_netdiff();
    test_merkle();
    test_coinbase_and_block();
    printf("%s (%d failure%s)\n", g_fails ? "FAIL" : "PASS", g_fails, g_fails == 1 ? "" : "s");
    return g_fails ? 1 : 0;
}
