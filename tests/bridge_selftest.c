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


// 0.4.0: solo difficulty must never turn a block into a "low difficulty" share.
static void test_solo_margin(void)
{
    // down to 0x2000ffff (difficulty 6e-8, 59 steps of 1e-9) and 0x1f7fffff (1.2e-7, 119 steps), where the rounding
    // is coarse; 0x2100ffff and 0x20ffffff are below 1e-9 (regtest-like) and only use the smallest step
    static const uint32_t nb[] = { 0x1d11ad7fu, 0x1e0ffff0u, 0x1b0404cbu, 0x1c7fff80u, 0x1e04189cu, 0x2100ffffu,
                                   0x20ffffffu, 0x1f7fffffu, 0x2000ffffu };
    for (size_t i = 0; i < sizeof nb / sizeof nb[0]; i++) {
        u256 net, sh;
        u256_set_compact(nb[i], &net);
        char sent[40];   // the difficulty as the miner reads it from mining.set_difficulty
        snprintf(sent, sizeof sent, "%.9e", solo_diff_for(nb[i]));
        u256_share_target(strtod(sent, NULL), &sh);
        char nm[96];
        snprintf(nm, sizeof nm, "solo: share target at the solo difficulty covers the block target (%08x)", nb[i]);
        CHECK(nbits_to_diff(nb[i]) < 1e-9 || u256_leq(&net, &sh), nm);
    }
    CHECK(solo_diff_for(0x207fffffu) == 1e-9, "solo: regtest difficulty below 1e-9 uses the smallest step");
}

// Auto-tune: a starting difficulty far too high comes down within seconds, not one window at a time; a rig that is
// roughly right is left alone; the result is remembered for the rig's next connection.
static void test_vardiff_fast_start(void)
{
    cfg_t keep = cfg;
    cfg.var_diff = 1;
    cfg.var_diff_stats = 0;
    cfg.shares_per_min = 20;
    cfg.min_share_diff = 1e-6;
    atomic_store(&g_solo, 0);
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "vardiff: socketpair");
    conn_t *c = conn_new(sp[0], 0);
    c->authorized = c->subscribed = 1;
    c->wk = worker_get("vdtest");
    c->diff = 1e-3;

    c->vd_t0 = time(NULL) - 15; // 5 shares due: too early to judge
    vardiff_eval(c);
    CHECK(c->diff == 1e-3, "vardiff: no change before 7 shares were due");

    c->vd_t0 = time(NULL) - 25; // 8.3 due, none came
    vardiff_eval(c);
    CHECK(fabs(c->diff - 1e-4) < 1e-12, "vardiff: no shares when 7 were due -> a tenth, without waiting for the window");
    CHECK(c->wk && fabs(c->wk->tuned_diff - 1e-4) < 1e-12, "vardiff: the tuned difficulty is remembered for the rig");
    CHECK(c->vd_t0 >= time(NULL) - 1, "vardiff: the clock restarts after a change");

    c->vd_t0 = time(NULL) - 25; // 8.3 due, 3 came: slow but within reason, the ladder decides
    atomic_store(&c->vd_shares, 3);
    vardiff_eval(c);
    CHECK(fabs(c->diff - 1e-4) < 1e-12, "vardiff: 3 of 8 shares is not 'far too few'");

    c->diff = 1e-6; // already at the lowest: stays
    c->vd_t0 = time(NULL) - 25;
    atomic_store(&c->vd_shares, 0);
    vardiff_eval(c);
    CHECK(c->diff == 1e-6, "vardiff: never below the lowest share difficulty");

    atomic_store(&g_solo, 1); // solo: auto-tune stands still
    c->diff = 1e-3;
    c->vd_t0 = time(NULL) - 25;
    vardiff_eval(c);
    CHECK(c->diff == 1e-3, "vardiff: off while solo difficulty is on");
    atomic_store(&g_solo, 0);

    pthread_mutex_lock(&g_conl_lock);
    conn_unlink(c);
    pthread_mutex_unlock(&g_conl_lock);
    close(sp[0]);
    close(sp[1]);
    cfg = keep;
}

// Stratum v1 wire check: prevhash is 4-byte group-swapped, whereas merkle_branch hashes are raw internal
// byte order (not group-swapped). Also verify broadcast push_job does not reset an active vardiff window
// when the connection's difficulty did not change.
static void test_stratum_notify_wire(void)
{
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "notify_wire: socketpair");
    conn_t *c = conn_new(sp[0], 0);
    c->subscribed = c->authorized = 1;
    c->diff = 1e-4;
    time_t orig_t0 = time(NULL) - 25;
    c->vd_t0 = orig_t0;
    c->vd_widx = 2;
    atomic_store(&c->vd_shares, 5);
    atomic_store(&g_solo, 0);

    job_t j;
    memset(&j, 0, sizeof j);
    snprintf(j.id, sizeof j.id, "0123456789abcdef");
    fromhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", j.prev, 32);
    j.version = 0x20000000u;
    j.nbits = 0x1d00ffffu;
    j.curtime = 1700000200u;
    j.height = 1234;
    j.cb1_len = 4;
    j.cb2_len = 4;

    uint8_t leaves[3][32], root[32];
    fromhex(GOLDEN_CB_TXID, leaves[0], 32);
    fromhex("11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff", leaves[1], 32);
    fromhex("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100", leaves[2], 32);
    merkle_path(leaves, 3, root, j.branch);
    j.branch_depth = 2;

    pthread_mutex_lock(&g_joblock);
    push_job(&j, 1, 1, NULL);
    pthread_mutex_unlock(&g_joblock);

    CHECK(c->vd_t0 == orig_t0 && c->vd_widx == 2 && atomic_load(&c->vd_shares) == 5,
          "notify_wire: broadcast push_job preserves vardiff window when diff unchanged");

    char buf[4096] = {0};
    ssize_t n = recv(sp[1], buf, sizeof buf - 1, MSG_DONTWAIT);
    CHECK(n > 0, "notify_wire: received push_job payload");
    char *nl = strstr(buf, "\"mining.notify\"");
    CHECK(nl != NULL, "notify_wire: mining.notify present");
    if (nl) {
        char *eol = strchr(nl, '\n');
        if (eol) *eol = 0;
        char *obj = strrchr(buf, '{');
        if (obj > nl) obj = NULL;
        // nl points inside the second line; find the start of that JSON line
        const char *line = buf;
        for (const char *p = buf; p < nl; p++) if (*p == '\n') line = p + 1;
        jnode r;
        CHECK(jn_parse(line, &r) == 0, "notify_wire: notify parses");
        jnode *p = jn_get(&r, "params");
        jnode *prevn = p ? jn_at(p, 1) : NULL;
        jnode *brn = p ? jn_at(p, 4) : NULL;
        CHECK(prevn && prevn->t == JN_STR &&
              !strcmp(prevn->s, "04030201080706050c0b0a09100f0e0d14131211181716151c1b1a19201f1e1d"),
              "notify_wire: prevhash is 4-byte group-swapped");
        CHECK(brn && brn->t == JN_ARR && brn->n == 2, "notify_wire: merkle_branch has 2 entries");
        if (brn && brn->n == 2) {
            uint8_t wire_br[2][32], got_root[32];
            jnode *b0 = jn_at(brn, 0), *b1 = jn_at(brn, 1);
            CHECK(b0 && b0->t == JN_STR && hexeq(j.branch[0], 32, b0->s),
                  "notify_wire: merkle_branch[0] is raw internal order (not group-swapped)");
            CHECK(b1 && b1->t == JN_STR && hexeq(j.branch[1], 32, b1->s),
                  "notify_wire: merkle_branch[1] is raw internal order (not group-swapped)");
            fromhex(b0->s, wire_br[0], 32);
            fromhex(b1->s, wire_br[1], 32);
            fold_root(leaves[0], wire_br, 2, got_root);
            CHECK(memcmp(got_root, root, 32) == 0,
                  "notify_wire: folding coinbase txid through wire merkle_branch reproduces root");
        }
        jn_free_root(&r);
    }

    pthread_mutex_lock(&g_conl_lock);
    conn_unlink(c);
    pthread_mutex_unlock(&g_conl_lock);
    close(sp[0]);
    close(sp[1]);
}

// Legacy mercaminer gets merkle_branch group-swapped (what it parses); everyone else gets raw order.
static void test_branch_order_per_agent(void)
{
    {
        struct in_addr a;
        char ipb[32];
        inet_pton(AF_INET, "192.168.100.218", &a);
        ip_to_str(a.s_addr, ipb, sizeof ipb);
        CHECK(!strcmp(ipb, "192.168.100.218"), "prom: worker ip label prints first octet first");
    }
    CHECK(branch_swapped_for_agent("mercaminer/0.8.3"), "branch_agent: mercaminer/0.8.3 gets swapped form");
    CHECK(branch_swapped_for_agent("MercaMiner/0.7.2"), "branch_agent: match ignores case");
    CHECK(!branch_swapped_for_agent("hoo_gpu/1.5.1"), "branch_agent: hoo_gpu gets raw form");
    CHECK(!branch_swapped_for_agent("cpuminer-opt/23.15"), "branch_agent: cpuminer-opt gets raw form");
    CHECK(!branch_swapped_for_agent(""), "branch_agent: no agent gets raw form");
    CHECK(!branch_swapped_for_agent("mercaminerx"), "branch_agent: needs the mercaminer/ prefix");

    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, "branch_agent: socketpair");
    conn_t *c = conn_new(sp[0], 0);
    c->subscribed = c->authorized = 1;
    c->diff = 1e-4;
    c->swap_branch = 1;
    atomic_store(&g_solo, 0);
    job_t j;
    memset(&j, 0, sizeof j);
    snprintf(j.id, sizeof j.id, "fedcba9876543210");
    j.version = 0x20000000u;
    j.nbits = 0x1d00ffffu;
    j.curtime = 1700000300u;
    j.cb1_len = 4;
    j.cb2_len = 4;
    fromhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20", j.branch[0], 32);
    j.branch_depth = 1;
    pthread_mutex_lock(&g_joblock);
    push_job(&j, 1, 1, NULL);
    pthread_mutex_unlock(&g_joblock);
    char buf[4096] = {0};
    ssize_t n = recv(sp[1], buf, sizeof buf - 1, MSG_DONTWAIT);
    CHECK(n > 0 && strstr(buf, "\"04030201080706050c0b0a09100f0e0d14131211181716151c1b1a19201f1e1d\"") != NULL,
          "branch_agent: legacy mercaminer connection gets group-swapped merkle_branch");
    // The subscribe answer's "mca" tag is what mercaminer keys the swapped form on.
    c->swap_branch = 0;
    handle_object(c, "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"mercaminer/0.8.4a\"]}");
    memset(buf, 0, sizeof buf);
    n = recv(sp[1], buf, sizeof buf - 1, MSG_DONTWAIT);
    CHECK(n > 0 && strstr(buf, "[[[\"mining.set_difficulty\",\"mca\"],[\"mining.notify\",\"mca\"]],") != NULL,
          "branch_agent: subscribe answer carries the \"mca\" tag mercaminer detects a bridge by");
    CHECK(c->swap_branch == 1, "branch_agent: subscribe as mercaminer/ sets the swapped form");
    pthread_mutex_lock(&g_conl_lock);
    conn_unlink(c);
    pthread_mutex_unlock(&g_conl_lock);
    close(sp[0]);
    close(sp[1]);
}

static void test_node_url(void)
{
    nodeaddr_t a;
    char e[120];
    CHECK(node_parse_url("http://127.0.0.1:27776", &a, e, sizeof e) == 0 && !strcmp(a.host, "127.0.0.1") &&
          a.port == 27776 && !strcmp(a.path, "/") && !a.auth[0] && !strcmp(a.show, "127.0.0.1:27776"),
          "url: plain http://host:port");
    CHECK(node_parse_url("10.0.0.5", &a, e, sizeof e) == 0 && a.port == DEFAULT_RPC_PORT, "url: no port = 27776");
    CHECK(node_parse_url("http://user:pa:ss@node-2.lan:1234/wallet/x", &a, e, sizeof e) == 0 &&
          !strcmp(a.host, "node-2.lan") && a.port == 1234 && !strcmp(a.path, "/wallet/x") &&
          !strcmp(a.auth, "Authorization: Basic dXNlcjpwYTpzcw==\r\n") && !strcmp(a.show, "node-2.lan:1234"),
          "url: login in the URL becomes the node's own Authorization header, not shown");
    CHECK(node_parse_url("https://h:1", &a, e, sizeof e) < 0, "url: https refused");
    CHECK(node_parse_url("http://:123", &a, e, sizeof e) < 0, "url: no host refused");
    CHECK(node_parse_url("http://h:99999", &a, e, sizeof e) < 0, "url: bad port refused");
    CHECK(node_parse_url("http://h:12x", &a, e, sizeof e) < 0, "url: junk port refused");
    CHECK(node_parse_url("http://user@h:1", &a, e, sizeof e) < 0, "url: login without a password refused");
    char m[200];
    url_masked("http://user:secret@10.0.0.2:27776/", m, sizeof m);
    CHECK(!strcmp(m, "http://***@10.0.0.2:27776/"), "url: login masked on screen");
    url_masked("http://10.0.0.2:27776", m, sizeof m);
    CHECK(!strcmp(m, "http://10.0.0.2:27776"), "url: no login, shown as it is");
}

static unsigned ver_of(int i) { return g_nodes[i].ver; }
static void rec(int i, int ok) { node_record(i, ver_of(i), ok, ok, 1.0, 10, 10, 8, "main", ok ? "" : "down"); }

// The failover rules: wait for the main node's first check, leave after 2 failed checks, go back after 3 good.
static void test_node_failover(void)
{
    atomic_store(&g_tui_on, 1); // keep the switch log lines off the test output
    char backups[MAX_NODES - 1][256] = { "http://127.0.0.1:2" };
    nodes_set("http://127.0.0.1:1", backups, 1);
    CHECK(g_nnodes == 2 && g_active == -1, "failover: two nodes, none in use before a check");
    rec(1, 1);
    CHECK(g_active == -1, "failover: a synced backup is not used before the main node has been checked");
    rec(0, 1);
    CHECK(g_active == 0, "failover: main node used once checked");
    unsigned gen0 = atomic_load(&g_node_gen);
    rec(0, 0);
    CHECK(g_active == 0, "failover: one failed check is not enough to leave");
    rec(1, 1);
    rec(0, 0);
    CHECK(g_active == 1 && atomic_load(&g_node_gen) != gen0, "failover: second failed check -> backup (generation changes)");
    rec(0, 1);
    rec(0, 1);
    CHECK(g_active == 1, "failover: main healthy for 2 checks: still on the backup");
    rec(0, 1);
    CHECK(g_active == 0, "failover: main healthy for 3 checks: back to main");
    node_record(0, ver_of(0) + 1000, 0, 0, 1.0, -1, -1, -1, "", "old");
    CHECK(g_nodes[0].connected && g_active == 0, "failover: a result for an old URL in the slot is dropped");
    rec(0, 0);
    rec(0, 0);
    rec(1, 0);
    CHECK(g_active == 1, "failover: stays on the backup when it is the only one left");
    rec(1, 0);
    rec(1, 0);
    CHECK(g_active == 1, "failover: nothing healthy anywhere: keeps the node it has");
    rec(0, 1);
    CHECK(g_active == 0, "failover: the backup is failing: the first healthy node is taken at once");
    // A new list keeps what is known about nodes that stay, and the node in use.
    char b2[MAX_NODES - 1][256] = { "http://127.0.0.1:3", "http://127.0.0.1:2" };
    unsigned v2 = g_nodes[1].ver;
    nodes_set("http://127.0.0.1:1", b2, 2);
    CHECK(g_nnodes == 3 && g_active == 0 && g_nodes[2].ver == v2 && g_nodes[2].checked && !g_nodes[1].checked,
          "failover: list change keeps the node in use and the known nodes");
    char b3[MAX_NODES - 1][256] = { "http://127.0.0.1:3" };
    nodes_set("http://127.0.0.1:9", b3, 1);
    CHECK(g_active == -1 && g_nnodes == 2, "failover: main node replaced: nothing in use until checked");
    char none[MAX_NODES - 1][256] = { "" };
    nodes_set("http://127.0.0.1:1", none, 0);
    atomic_store(&g_tui_on, 0);
}

// Config file: words for booleans, quotes, # comments, YAML lists; and what W writes reads back the same.
static void test_config(void)
{
    cfg_t saved = cfg;
    char path[] = "/tmp/mb_selftest_XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0, "config: temp file");
    if (fd < 0) return;
    const char *text =
        "# comment\n"
        "rpc_url: http://127.0.0.1:27776\n"
        "rpc_pass: \"pa#ss \\\"q\\\"\"   # quoted, with a hash and quotes\n"
        "rpc_user: bob # inline comment\n"
        "var_diff: true\n"
        "solo_mining: yes\n"
        "tui: off\n"
        "color: auto\n"
        "backup_nodes:\n"
        "  - http://a:b@10.0.0.2:27776   # with a login\n"
        "  - \"http://10.0.0.3\"\n"
        "listen = 0.0.0.0:3334\n"
        "remove_disconnected_from_stats: 1\n"
        "init_share_diff: auto\n"
        "payout_address: mcrt1zqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s2m3gwg\n";
    CHECK(write(fd, text, strlen(text)) == (ssize_t)strlen(text), "config: written");
    close(fd);
    chmod(path, 0600);
    cfg.var_diff = 0;
    cfg.tui = 1;
    CHECK(cfg_parse_file(path) == 0, "config: parses");
    CHECK(cfg.var_diff == 1, "config: var_diff: true is on (0.3.x read it as 0)");
    CHECK(cfg.solo_mining == 1 && cfg.tui == 0 && cfg.color == 2 && cfg.remove_disconnected == 1, "config: yes/off/auto/1");
    CHECK(!strcmp(cfg.rpc_pass, "pa#ss \"q\""), "config: quoted value keeps # and quotes");
    CHECK(!strcmp(cfg.rpc_user, "bob"), "config: inline comment removed");
    CHECK(cfg.nbackup == 2 && !strcmp(cfg.backup_nodes[0], "http://a:b@10.0.0.2:27776") &&
          !strcmp(cfg.backup_nodes[1], "http://10.0.0.3"), "config: backup_nodes YAML list");
    CHECK(!strcmp(cfg.listen, "0.0.0.0:3334"), "config: key = value with a colon in the value");
    CHECK(cfg.init_share_diff == 0, "config: init_share_diff auto");
    {
        char p2[] = "/tmp/mb_selftest_b_XXXXXX";
        int f2 = mkstemp(p2);
        const char *t2 = "rpc_url: http://127.0.0.1:27776\nbackup_nodes: http://a:b@10.0.0.2:27776\n";
        CHECK(f2 >= 0 && write(f2, t2, strlen(t2)) == (ssize_t)strlen(t2), "config: second temp file");
        if (f2 >= 0) close(f2);
        chmod(p2, 0644);
        cfg_t keep = cfg; // as at startup: defaults (no login) + this file
        cfg.rpc_user[0] = cfg.rpc_pass[0] = cfg.rpc_cookie[0] = 0;
        atomic_store(&g_tui_on, 1); // the refusal is logged; keep it off the test output
        CHECK(cfg_parse_file(p2) < 0, "config: a login in a backup URL needs mode 0600 too");
        const char *t3 = "rpc_url: http://127.0.0.1:27776\nbackup_nodes: http://10.0.0.2:27776\n";
        f2 = open(p2, O_WRONLY | O_TRUNC);
        CHECK(f2 >= 0 && write(f2, t3, strlen(t3)) == (ssize_t)strlen(t3), "config: rewritten");
        if (f2 >= 0) close(f2);
        CHECK(cfg_parse_file(p2) == 0, "config: backup URL without a login is fine at 0644");
        atomic_store(&g_tui_on, 0);
        cfg = keep;
        unlink(p2);
    }
    cfg_set_backups("[http://10.0.0.7:1, http://10.0.0.8:2]");
    CHECK(cfg.nbackup == 2 && !strcmp(cfg.backup_nodes[1], "http://10.0.0.8:2"), "config: backup_nodes as [a, b]");
    cfg_set_backups("http://10.0.0.7:1, http://a:b@10.0.0.2:27776");
    cfg.shares_per_min = 30;

    char out[] = "/tmp/mb_selftest_out_XXXXXX";
    int ofd = mkstemp(out);
    close(ofd);
    unlink(out);
    char msg[400];
    CHECK(cfg_save(&cfg, out, msg, sizeof msg) == 0, "config: save");
    struct stat st;
    CHECK(stat(out, &st) == 0 && (st.st_mode & 0777) == 0600, "config: saved file is mode 0600");
    cfg_t want = cfg;
    cfg = saved;
    cfg.nbackup = 0;
    CHECK(cfg_parse_file(out) == 0, "config: saved file parses");
    CHECK(!strcmp(cfg.rpc_pass, want.rpc_pass) && !strcmp(cfg.rpc_user, want.rpc_user) &&
          !strcmp(cfg.rpc_url, want.rpc_url) && !strcmp(cfg.payout_address, want.payout_address),
          "config: logins and address read back the same");
    CHECK(cfg.nbackup == 2 && !strcmp(cfg.backup_nodes[1], want.backup_nodes[1]) && cfg.shares_per_min == 30 &&
          cfg.solo_mining == 1 && cfg.var_diff == 1 && cfg.tui == 0 && cfg.color == 2 &&
          !strcmp(cfg.listen, "0.0.0.0:3334") && cfg.remove_disconnected == 1,
          "config: settings read back the same");
    // A login that came from the environment is not written to the file.
    g_secret_in_file[SEC_PASS] = 0;
    CHECK(cfg_save(&cfg, out, msg, sizeof msg) == 0, "config: save again");
    FILE *f = fopen(out, "r");
    char body[16384] = {0};
    if (f) { size_t k = fread(body, 1, sizeof body - 1, f); body[k] = 0; fclose(f); }
    CHECK(!strstr(body, "pa#ss") && strstr(body, "# rpc_pass: set by the environment"), "config: environment login not written");
    char bak[600];
    snprintf(bak, sizeof bak, "%s.bak", out);
    CHECK(stat(bak, &st) == 0 && (st.st_mode & 0777) == 0600, "config: previous file kept once as .bak (0600)");
    unlink(out);
    unlink(bak);
    unlink(path);
    memset(g_secret_in_file, 0, sizeof g_secret_in_file);
    cfg = saved;
}

// The shipped example must parse, with no unknown keys (copied to a 0600 file: it carries a placeholder login).
static void test_example_config(void)
{
    FILE *in = fopen("contrib/config.example.yaml", "r");
    if (!in) { printf("skip example config (run from the repo root)\n"); return; }
    char body[16384];
    size_t n = fread(body, 1, sizeof body, in);
    fclose(in);
    char path[] = "/tmp/mb_selftest_ex_XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && write(fd, body, n) == (ssize_t)n, "example config: copied");
    if (fd >= 0) close(fd);
    cfg_t saved = cfg;
    int lfd[2];
    CHECK(pipe(lfd) == 0, "example config: pipe");
    FILE *old = g_logf;
    g_logf = fdopen(lfd[1], "w");
    atomic_store(&g_tui_on, 1);
    int rc = cfg_parse_file(path);
    fclose(g_logf);
    g_logf = old;
    atomic_store(&g_tui_on, 0);
    char logbuf[4096] = {0};
    ssize_t k = read(lfd[0], logbuf, sizeof logbuf - 1);
    if (k > 0) logbuf[k] = 0;
    close(lfd[0]);
    CHECK(rc == 0, "example config: parses");
    CHECK(!strstr(logbuf, "(ignored)"), "example config: no unknown keys or stray list items");
    if (strstr(logbuf, "(ignored)")) printf("%s", logbuf);
    CHECK(cfg.var_diff == 1 && cfg.solo_mining == 0 && cfg.tui == 1 && cfg.color == 2 && cfg.print_stats == 1 &&
          cfg.dev_fee == 0.5 && !strcmp(cfg.rpc_url, "http://127.0.0.1:27776"), "example config: values");
    cfg = saved;
    unlink(path);
}

static void test_screen(void)
{
    sline_t l = {0};
    sl_add(&l, S_RED, "ab");
    char o[256];
    sl_emit(&l, 5, 1, o, sizeof o);
    CHECK(!strcmp(o, "\x1b[31mab\x1b[0m   "), "screen: colour codes and padding");
    sl_emit(&l, 1, 1, o, sizeof o);
    CHECK(!strcmp(o, "\x1b[31ma\x1b[0m"), "screen: cut to width");
    sl_emit(&l, 5, 0, o, sizeof o);
    CHECK(!strcmp(o, "ab   "), "screen: no colour codes when colour is off");
    sl_add(&l, S_NONE, "   ");
    sl_emit(&l, 0, 0, o, sizeof o);
    CHECK(!strcmp(o, "ab"), "screen: log lines without trailing spaces");
    int on[C_N];
    int n = table_cols(80, on), has_rig = 0, has_miner = 0;
    for (int i = 0; i < n; i++) { has_rig |= on[i] == C_RIG; has_miner |= on[i] == C_MINER; }
    CHECK(has_rig && !has_miner && n < C_N, "screen: narrow terminal drops the least useful columns");
    CHECK(table_cols(0, on) == C_N, "screen: the log gets every column");
}

int main(void)
{
    printf("bridge_selftest\n");
    test_bech32();
    test_bip34();
    test_netdiff();
    test_merkle();
    test_coinbase_and_block();
    test_solo_margin();
    test_vardiff_fast_start();
    test_stratum_notify_wire();
    test_branch_order_per_agent();
    test_node_url();
    test_node_failover();
    test_config();
    test_example_config();
    test_screen();
    printf("%s (%d failure%s)\n", g_fails ? "FAIL" : "PASS", g_fails, g_fails == 1 ? "" : "s");
    return g_fails ? 1 : 0;
}
