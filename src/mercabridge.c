// mercabridge: turns a Mercatura node's JSON-RPC into the stratum v1 dialect mercaminer
// speaks, for solo mining. Long-polls getblocktemplate, builds coinbase/merkle/witness
// commitment, verifies shares with the reference MercaHash V2, submits blocks on a
// network-target hit.
// Protocol ground truth: merca/src/mercaminer.c (stratum side), Mercatura-Core sources
// (getblocktemplate, consensus side). See docs/merca-solo.md.
// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/random.h>

#include "mercahash2.h"
#include "sha256.h"
#include "u256.h"
#include "json_mini.h"

#define MB_VER "0.2.0"
#define MAXTX 512
#define TXD_MAX (384 * 1024)
#define BLK_MAX (8 * 1024 * 1024)
#define EN1_SZ 4
#define EN2_SZ 4
#define REPUSH_MS 15000   // same previousblockhash: re-push a job at most once per 15 s
#define MAXSESS 64
#define MAXWORKERS 32

// ---------------------------------------------------------------- logging

static FILE *g_logf = NULL;
static atomic_int g_stop = 0;

static void logf_(const char *fmt, ...)
{
    char t[32];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(t, sizeof t, "%Y-%m-%d %H:%M:%S", &tm);
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%s ", t);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    if (g_logf) {
        va_start(ap, fmt);
        fprintf(g_logf, "%s ", t);
        vfprintf(g_logf, fmt, ap);
        fputc('\n', g_logf);
        fflush(g_logf);
        va_end(ap);
    }
}

// ---------------------------------------------------------------- hex / byte utils

static int hex2bin(const char *hex, uint8_t *out, int outlen)
{
    if ((int)strlen(hex) != outlen * 2) return -1;
    for (int i = 0; i < outlen; i++) {
        int hi = hex[2 * i], lo = hex[2 * i + 1];
        int a = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
        int b = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
        if (a < 0 || a > 15 || b < 0 || b > 15) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 0;
}

static void bin2hex(const uint8_t *in, int len, char *out)
{
    static const char *H = "0123456789abcdef";
    for (int i = 0; i < len; i++) {
        out[2 * i] = H[in[i] >> 4];
        out[2 * i + 1] = H[in[i] & 15];
    }
    out[2 * len] = 0;
}

// Node GetHex() = full reversal of the internal (LE) byte order. Template hex fields are
// in that display order; the miner's job hex fields are group-swapped (each 4-byte group
// reversed, an involution).
static void reverse32(uint8_t h[32])
{
    for (int i = 0; i < 16; i++) {
        uint8_t t = h[i];
        h[i] = h[31 - i];
        h[31 - i] = t;
    }
}

static void group_swap(uint8_t h[32])
{
    for (int g = 0; g < 8; g++) {
        uint8_t *p = h + 4 * g;
        uint8_t t = p[0]; p[0] = p[3]; p[3] = t;
        t = p[1]; p[1] = p[2]; p[2] = t;
    }
}

// template display hex -> storage bytes
static int hex_disp_to_storage(const char *hex, uint8_t out[32])
{
    if (hex2bin(hex, out, 32)) return -1;
    reverse32(out);
    return 0;
}

// storage bytes -> miner job display hex
static void storage_to_hex(const uint8_t in[32], char out[65])
{
    uint8_t h[32];
    memcpy(h, in, 32);
    group_swap(h);
    bin2hex(h, 32, out);
}

static void put_le32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void put_le64(uint8_t *p, uint64_t v) { put_le32(p, (uint32_t)v); put_le32(p + 4, (uint32_t)(v >> 32)); }

static int hex_disp_to_storage_hex(const char *hex, uint8_t out[32]);
static void share_stamp(void);

// ---------------------------------------------------------------- bech32 / bech32m (BIP-0017 / BIP-0035) decode

static const char *B32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static uint32_t b32_polymod(const uint32_t *v, size_t n)
{
    static const uint32_t GEN[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    uint32_t chk = 1;
    for (size_t i = 0; i < n; i++) {
        uint32_t b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v[i];
        for (int j = 0; j < 5; j++)
            chk ^= ((b >> j) & 1) ? GEN[j] : 0;
    }
    return chk;
}

// Decodes hrp, witness version, program. BIP-0017/0035: the polymod runs over the HRP
// expansion plus the data (including the 6-char checksum), starting from chk = 1; the
// remainder selects bech32 (1, v0) vs bech32m (0x2bc830a3, v1+), and the pair is enforced.
static int bech32_decode(const char *addr, char *hrp, size_t hrpcap, int *witver, uint8_t *prog, int *progl)
{
    size_t n = strlen(addr);
    if (n < 8 || n > 1023) return -1;
    int lower = 1, upper = 1;
    for (size_t i = 0; i < n; i++) {
        if (addr[i] >= 'a' && addr[i] <= 'z') upper = 0;
        if (addr[i] >= 'A' && addr[i] <= 'Z') lower = 0;
    }
    if (!lower && !upper) return -1; // mixed case (BIP173: reject)
    char lc[1024];
    for (size_t i = 0; i < n; i++) lc[i] = (char)(addr[i] | 32);
    lc[n] = 0;

    const char *sep = strrchr(lc, '1');
    if (!sep || sep == lc || sep[1] == 0) return -1;
    size_t hrpn = (size_t)(sep - lc);
    if (hrpn + 1 + 6 > n) return -1;
    if (hrpn >= hrpcap) return -1;
    memcpy(hrp, lc, hrpn);
    hrp[hrpn] = 0;

    size_t dn = n - hrpn - 1;              // data + 6-char checksum, as 5-bit values
    uint32_t data[1024];
    for (size_t i = 0; i < dn; i++) {
        const char *c = strchr(B32_CHARSET, lc[hrpn + 1 + i]);
        if (!c) return -1;
        data[i] = (uint32_t)(c - B32_CHARSET);
    }
    // HRP expansion + data, polymod from 1.
    uint32_t seq[4096];
    size_t sn = 0;
    for (size_t i = 0; i < hrpn; i++) seq[sn++] = (uint32_t)(lc[i] >> 5);
    seq[sn++] = 0; // BIP-0017 hrp_expand middle value (the chk=1 is separate, in b32_polymod)
    for (size_t i = 0; i < hrpn; i++) seq[sn++] = (uint32_t)(lc[i] & 31);
    for (size_t i = 0; i < dn; i++) seq[sn++] = data[i];
    uint32_t pm = b32_polymod(seq, sn);
    int is_m = (pm == 0x2bc830a3);
    if (pm != 1 && !is_m) return -1;

    int ver = (int)data[0];
    if (ver > 16) return -1;
    if (ver == 0 && is_m) return -1;
    if (ver != 0 && !is_m) return -1;

    // 5-bit -> 8-bit; leftover bits must be zero (and fewer than 5).
    int pl = 0;
    uint64_t acc = 0;
    int bits = 0;
    for (size_t i = 1; i < dn - 6; i++) {
        acc = (acc << 5) | data[i];
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (pl >= 64) return -1;
            prog[pl++] = (uint8_t)(acc >> bits);
            acc &= (bits ? (1ULL << bits) - 1 : 0);
        }
    }
    if (bits >= 5) return -1;
    if (bits && (acc & ((1ULL << bits) - 1))) return -1;
    if (pl < 2 || pl > 40) return -1;
    *witver = ver;
    *progl = pl;
    return 0;
}

static int witness_spk(int witver, const uint8_t *prog, int progl, uint8_t *out, int *outl)
{
    int n = 0;
    if (witver == 0) {
        if (progl != 20) return -1; // v0 witness is P2WPKH only (20-byte program)
        // scriptPubKey for a v0 20-byte program is OP_0 <20> <program>.
        out[n++] = 0x00; out[n++] = 0x14;
        memcpy(out + n, prog, 20); n += 20;
    } else {
        if (progl < 2 || progl > 40) return -1;
        out[n++] = (uint8_t)(0x50 + witver);
        out[n++] = (uint8_t)progl;
        memcpy(out + n, prog, progl); n += progl;
    }
    *outl = n;
    return 0;
}

// ---------------------------------------------------------------- BIP-0034 script number (coinbase height prefix)

// BIP34: the coinbase scriptSig must start with the block height pushed exactly
// the way the node builds it, `CScript() << nHeight` (CScript::push_int64):
//   0       -> OP_0            (1 byte 0x00)
//   1..16   -> OP_1 .. OP_16   (1 byte 0x50 + h)
//   else    -> [len] [little-endian minimal signed-magnitude bytes]
// Max height 2^64-1 needs 1 + 9 bytes.
static int bip34_encode(uint64_t h, uint8_t out[10])
{
    if (h == 0) {
        out[0] = 0x00; // OP_0
        return 1;
    }
    if (h <= 16) {
        out[0] = (uint8_t)(0x50 + h); // OP_1 .. OP_16
        return 1;
    }
    uint8_t num[9];
    int n = 0;
    while (h) {
        num[n++] = (uint8_t)(h & 0xff);
        h >>= 8;
    }
    if (n && (num[n - 1] & 0x80)) num[n++] = 0x00; // keep the value positive
    out[0] = (uint8_t)n;
    memcpy(out + 1, num, n);
    return n + 1;
}

// ---------------------------------------------------------------- merkle (coinbase = leaf 0, always left)

// Node 0's path: at each level its right sibling is branch[depth]; odd level duplicates
// the last node, which never affects node 0. Matches consensus/merkle.cpp.
static void merkle_path(const uint8_t leaves[][32], int n, uint8_t root[32], uint8_t branch[][32])
{
    static uint8_t lvl[2][MAXTX + 1][32];
    int cur = 0, cnt = n;
    for (int i = 0; i < n; i++) memcpy(lvl[cur][i], leaves[i], 32);
    int depth = 0;
    while (cnt > 1) {
        int nxt = 0;
        for (int i = 0; i < cnt; i += 2) {
            const uint8_t *L = lvl[cur][i];
            const uint8_t *R = lvl[cur][i + 1 < cnt ? i + 1 : i];
            uint8_t h[64];
            memcpy(h, L, 32);
            memcpy(h + 32, R, 32);
            sha256d(h, 64, lvl[1 - cur][nxt]);
            if (i == 0) memcpy(branch[depth], R, 32);
            nxt++;
        }
        cur = 1 - cur;
        cnt = nxt;
        depth++;
    }
    memcpy(root, lvl[cur][0], 32);
}

// Fold a leaf through a precomputed branch (coinbase is always the left child).
static void fold_root(const uint8_t leaf[32], const uint8_t (*branch)[32], int depth, uint8_t out[32])
{
    uint8_t h[32], tmp[64];
    memcpy(h, leaf, 32);
    for (int i = 0; i < depth; i++) {
        memcpy(tmp, h, 32);
        memcpy(tmp + 32, branch[i], 32);
        sha256d(tmp, 64, h);
    }
    memcpy(out, h, 32);
}

// ---------------------------------------------------------------- job / template

typedef struct {
    size_t len;
    uint8_t *data; // raw tx serialization from the template ("data" field)
    uint8_t txid[32];   // storage order (merkle)
    uint8_t wtxid[32];  // storage order (witness merkle)
} rtx;

typedef struct {
    int used;
    uint64_t seq;
    char id[17]; // job_id: 16 hex chars
    uint8_t prev[32];
    uint32_t version, nbits;
    uint64_t height;
    uint32_t mintime, curtime;
    uint64_t value; // coinbasevalue, satoshis
    uint8_t net_target[32]; // from the template "target"
    rtx tx[MAXTX];
    int ntx;
    uint8_t branch[MAXTX][32];
    uint8_t merkle[32];
    uint8_t witroot[32];
    uint8_t commit[32]; // witness commitment payload
    uint8_t cb1[96];
    size_t cb1_len;
    uint8_t cb2[128];
    size_t cb2_len;
    char longpoll[128];
    int branch_depth;
    time_t t_made;
} job_t;

static job_t g_cur, g_prev;
static pthread_mutex_t g_joblock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_spk[44];
static int g_spklen;
static double g_share_diff = 1e-4;
static uint8_t g_share_target[32];
static pthread_mutex_t g_padlock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_pad[MERCA2_SCRATCHPAD_BYTES];

// Mercatura commitment output: OP_RETURN 0x24 0xaa 0x21 0xa9 0xed <32-byte payload>.
static const uint8_t COMMIT_PREFIX[6] = {0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};

// The node's own miner (node/miner.cpp) builds the coinbase from a default
// CMutableTransaction, i.e. tx version CTransaction::CURRENT_VERSION (2,
// primitives/transaction.h). The block header keeps the template's block
// version; do not confuse the two.
#define CB_TX_VERSION 2u

// Build the coinbase base serialization as two halves with an en1/en2 gap:
//   cb1 = version + vin(1) + prevout(32 zero + 0xffffffff) + scriptSig len + BIP34
//   cb2 = sequence + vout(2) + vout0(reward) + vout1(commitment) + locktime
// Base coinbase = cb1 + en1 + en2 + cb2 (version, vin, vout, locktime only: no
// dummies, no witness, no length prefix). The block form (build_block) splices in
// the 00 01 flag after version and the witness before locktime.
static void build_coinbase_parts(job_t *j)
{
    uint8_t ss[10];
    int sslen = bip34_encode(j->height, ss);
    int scriptlen = sslen + EN1_SZ + EN2_SZ;

    uint8_t *p = j->cb1;
    size_t n = 0;
    put_le32(p + n, CB_TX_VERSION); n += 4;
    p[n++] = 1; // vin
    memset(p + n, 0, 32); n += 32;        // prevout txid = 32 zero bytes
    put_le32(p + n, 0xffffffffu); n += 4; // prevout vout index
    p[n++] = (uint8_t)scriptlen;          // scriptSig length (BIP34 + en1 + en2)
    memcpy(p + n, ss, sslen); n += sslen; // BIP34 encoded height
    j->cb1_len = n;

    p = j->cb2;
    n = 0;
    put_le32(p + n, 0xfffffffeu); n += 4; // sequence (BIP69: 0xfffffffe)
    p[n++] = 2; // vout
    put_le64(p + n, j->value); n += 8;    // vout0: reward
    p[n++] = (uint8_t)g_spklen;           // vout0: script length
    memcpy(p + n, g_spk, g_spklen); n += g_spklen;
    put_le64(p + n, 0); n += 8;           // vout1: commitment, value 0
    p[n++] = 38;                          // vout1: script length (6 + 32)
    memcpy(p + n, COMMIT_PREFIX, 6); n += 6;
    memcpy(p + n, j->commit, 32); n += 32;
    put_le32(p + n, (uint32_t)(j->height - 1)); n += 4; // locktime = height - 1
    j->cb2_len = n;
}

// Fill j from a parsed getblocktemplate result. Returns 0 on success.
static int tpl_to_job(jnode *tpl, job_t *j)
{
    memset(j, 0, sizeof *j);
    jnode *x;

    if ((x = jn_get(tpl, "previousblockhash")) && x->t == JN_STR && x->s) {
        if (hex_disp_to_storage(x->s, j->prev)) { logf_("template: bad previousblockhash"); return -1; }
    } else { logf_("template: missing previousblockhash"); return -1; }

    j->version = (uint32_t)strtoull(jn_get(tpl, "version") ? jn_get(tpl, "version")->s : "0", NULL, 0);
    x = jn_get(tpl, "bits");
    if (!x || x->t != JN_STR || !x->s || strlen(x->s) != 8) { logf_("template: bad bits"); return -1; }
    j->nbits = (uint32_t)strtoul(x->s, NULL, 16);
    j->height = (uint64_t)strtoull(jn_get(tpl, "height") ? jn_get(tpl, "height")->s : "0", NULL, 10);
    j->mintime = (uint32_t)strtoull(jn_get(tpl, "mintime") ? jn_get(tpl, "mintime")->s : "0", NULL, 10);
    j->curtime = (uint32_t)strtoull(jn_get(tpl, "curtime") ? jn_get(tpl, "curtime")->s : "0", NULL, 10);
    j->value = (uint64_t)strtoull(jn_get(tpl, "coinbasevalue") ? jn_get(tpl, "coinbasevalue")->s : "0", NULL, 10);

    x = jn_get(tpl, "target");
    if (!x || x->t != JN_STR || hex_disp_to_storage_hex(x->s, j->net_target)) {
        // fallback: nbits
        u256 t;
        u256_set_compact(j->nbits, &t);
        u256_to_le_bytes(&t, j->net_target);
    }
    x = jn_get(tpl, "longpollid");
    if (x && x->t == JN_STR && x->s) {
        size_t n = strlen(x->s);
        if (n >= sizeof j->longpoll) n = sizeof j->longpoll - 1;
        memcpy(j->longpoll, x->s, n);
        j->longpoll[n] = 0;
    }

    // The node's own commitment: cross-check only. We compute our own below
    // (same witness root; the node may choose a different 32-byte witness nonce,
    // so a mismatch is a warning, not fatal).
    uint8_t tpl_commit[32];
    int have_tpl_commit = 0;
    x = jn_get(tpl, "default_witness_commitment");
    if (x && x->t == JN_STR && strlen(x->s) == 76) {
        uint8_t cm[38];
        hex2bin(x->s, cm, 38);
        if (!memcmp(cm, COMMIT_PREFIX, 6)) {
            memcpy(tpl_commit, cm + 6, 32);
            have_tpl_commit = 1;
        }
    }

    x = jn_get(tpl, "transactions");
    if (x && x->t == JN_ARR) {
        for (int i = 0; i < x->n && i < MAXTX; i++) {
            jnode *t = jn_at(x, i);
            const jnode *d = jn_get(t, "data");
            const jnode *tx = jn_get(t, "txid");
            const jnode *wt = jn_get(t, "hash");
            if (!d || d->t != JN_STR || !tx || tx->t != JN_STR || !wt || wt->t != JN_STR) {
                logf_("template: transaction %d missing fields", i);
                return -1;
            }
            if (strlen(d->s) > 2 * (size_t)TXD_MAX) { logf_("template: transaction %d too large", i); return -1; }
            j->tx[i].len = (size_t)strlen(d->s) / 2;
            j->tx[i].data = (uint8_t *)malloc(j->tx[i].len);
            hex2bin(d->s, j->tx[i].data, (int)j->tx[i].len);
            if (hex_disp_to_storage(tx->s, j->tx[i].txid) || hex_disp_to_storage(wt->s, j->tx[i].wtxid)) {
                logf_("template: transaction %d bad ids", i);
                return -1;
            }
            j->ntx++;
        }
        if (x->n > MAXTX) { logf_("template: too many transactions (%d)", x->n); return -1; }
    }

    // Txid merkle: the full tree is [coinbase, t1..tN] (ntx+1 leaves). The
    // coinbase is leaf 0, always the left child, so its branch is the right
    // sibling at each level. The branch does not depend on the coinbase leaf
    // value, so a zero placeholder is fine; the miner folds the real
    // coinbase_txid through it.
    static uint8_t tleaves[MAXTX + 1][32];
    memset(tleaves[0], 0, 32);
    for (int i = 0; i < j->ntx; i++) memcpy(tleaves[i + 1], j->tx[i].txid, 32);
    merkle_path(tleaves, j->ntx + 1, j->merkle, j->branch);
    j->branch_depth = 0;
    {
        int c = j->ntx + 1;
        while (c > 1) { c = (c + 1) / 2; j->branch_depth++; }
    }

    // Witness merkle: [32 zeros, w1..wN]. The coinbase leaf is 32 zero bytes
    // (consensus BlockWitnessMerkleRoot), so the root is independent of the
    // extranonces. Only the root is needed; use a temp branch so j->branch
    // (the txid branch) is not clobbered.
    static uint8_t wleaves[MAXTX + 1][32];
    static uint8_t wbranch[MAXTX][32];
    memset(wleaves[0], 0, 32);
    for (int i = 0; i < j->ntx; i++) memcpy(wleaves[i + 1], j->tx[i].wtxid, 32);
    merkle_path(wleaves, j->ntx + 1, j->witroot, wbranch);

    // Our witness commitment: SHA256d(witroot || 32-byte witness nonce). We emit
    // the coinbase witness element as 32 zero bytes, so this is exactly what the
    // node's CheckWitnessMalleation recomputes.
    {
        uint8_t chk[64];
        memcpy(chk, j->witroot, 32);
        memset(chk + 32, 0, 32);
        sha256d(chk, 64, j->commit);
    }
    if (have_tpl_commit && memcmp(tpl_commit, j->commit, 32)) {
        logf_("template: commitment differs from node default_witness_commitment (node used a different witness nonce); using ours");
    }

    build_coinbase_parts(j);
    return 0;
}

static void job_free_tx(job_t *j)
{
    for (int i = 0; i < j->ntx; i++) free(j->tx[i].data);
    j->ntx = 0;
}

// hex string (even length, any size) display -> storage. For the 256-bit target.
static int hex_disp_to_storage_hex(const char *hex, uint8_t out[32])
{
    if (strlen(hex) != 64) return -1;
    if (hex2bin(hex, out, 32)) return -1;
    reverse32(out);
    return 0;
}

// ---------------------------------------------------------------- stratum sessions

typedef struct {
    int used, id, fd;
    uint8_t en1[EN1_SZ];
    char en1hex[EN1_SZ * 2 + 1];
    char worker[128];
    int subscribed, authorized;
    pthread_mutex_t wlock;
    uint64_t shares, found, rejected;
} sess_t;

static sess_t g_sess[MAXSESS];
static pthread_mutex_t g_slock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    char name[128];
    uint64_t shares, found, rejected;
    time_t last;
} worker_t;

static worker_t g_workers[MAXWORKERS];
static pthread_mutex_t g_wlock = PTHREAD_MUTEX_INITIALIZER;

static worker_t *worker_get(const char *name)
{
    for (int i = 0; i < MAXWORKERS; i++) {
        if (g_workers[i].name[0] && !strcmp(g_workers[i].name, name)) return &g_workers[i];
    }
    for (int i = 0; i < MAXWORKERS; i++) {
        if (!g_workers[i].name[0]) {
            memset(&g_workers[i], 0, sizeof g_workers[i]);
            snprintf(g_workers[i].name, sizeof g_workers[i].name, "%s", name);
            return &g_workers[i];
        }
    }
    return NULL;
}

static void sess_send_locked(sess_t *s, const char *line)
{
    size_t n = strlen(line), off = 0;
    while (off < n) {
        int k = send(s->fd, line + off, n - off, MSG_NOSIGNAL);
        if (k <= 0) return;
        off += (size_t)k;
    }
}

static void sess_send(sess_t *s, const char *line)
{
    pthread_mutex_lock(&s->wlock);
    sess_send_locked(s, line);
    pthread_mutex_unlock(&s->wlock);
}

static void sess_close(sess_t *s)
{
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
}

static void push_job_locked(job_t *j, double share_diff, sess_t *only)
{
    // Caller holds g_joblock. Sends set_difficulty + notify to every subscribed
    // session, or to `only` when non-NULL (used when a session first subscribes).
    char prevhex[65], cb1h[256], cb2h[256];
    storage_to_hex(j->prev, prevhex);
    bin2hex(j->cb1, (int)j->cb1_len, cb1h);
    bin2hex(j->cb2, (int)j->cb2_len, cb2h);

    pthread_mutex_lock(&g_slock);
    for (int i = 0; i < MAXSESS; i++) {
        sess_t *s = &g_sess[i];
        if (only && s != only) continue;
        if (!s->used || !s->subscribed || s->fd < 0) continue;

        char buf[8192];
        int off = snprintf(buf, sizeof buf,
                           "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[%.9e]}",
                           share_diff);
        off += snprintf(buf + off, sizeof buf - (size_t)off,
                        "\n{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"%s\",\"%s\",\"%s\",\"%s\",[",
                        j->id, prevhex, cb1h, cb2h);
        for (int b = 0; b < j->branch_depth; b++) {
            char bh[65];
            storage_to_hex(j->branch[b], bh);
            off += snprintf(buf + off, sizeof buf - (size_t)off, "%s\"%s\"", b ? "," : "", bh);
        }
        snprintf(buf + off, sizeof buf - (size_t)off,
                 "],\"%08x\",\"%08x\",\"%08x\",true]}\n",
                 j->version, j->nbits, j->curtime);

        pthread_mutex_lock(&s->wlock);
        sess_send_locked(s, buf);
        pthread_mutex_unlock(&s->wlock);
    }
    pthread_mutex_unlock(&g_slock);
}

// ---------------------------------------------------------------- RPC client

static char g_rpc_host[128] = "127.0.0.1";
static int g_rpc_port = 8332;
static char g_cookiefile[512];
static char g_rpc_user[256], g_rpc_pass[256];
static int g_poll_timeout = 70;

static int base64_enc(const uint8_t *in, int n, char *out)
{
    static const char *T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = i + 1 < n ? T[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

// Builds "Basic <b64>" from the cookie file (re-read) or user/pass.
static void auth_header(char *out, size_t cap)
{
    if (g_cookiefile[0]) {
        FILE *f = fopen(g_cookiefile, "r");
        char line[1024] = {0};
        if (f && fgets(line, sizeof line, f)) {
            line[strcspn(line, "\r\n")] = 0;
            char b64[1536];
            base64_enc((const uint8_t *)line, (int)strlen(line), b64);
            snprintf(out, cap, "Authorization: Basic %s\r\n", b64);
            fclose(f);
            return;
        }
        if (f) fclose(f);
    }
    char up[512];
    snprintf(up, sizeof up, "%s:%s", g_rpc_user, g_rpc_pass);
    char b64[768];
    base64_enc((const uint8_t *)up, (int)strlen(up), b64);
    snprintf(out, cap, "Authorization: Basic %s\r\n", b64);
}

static int http_post(const char *body, char **out, char **err, int *http_code, int timeout_s)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_rpc_port);
    if (inet_pton(AF_INET, g_rpc_host, &sa.sin_addr) != 1) {
        *err = strdup("bad RPC host");
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        *err = strdup("RPC connect failed");
        if (fd >= 0) close(fd);
        return -1;
    }
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    char auth[2048];
    auth_header(auth, sizeof auth);
    int rn = snprintf(NULL, 0,
                      "POST / HTTP/1.1\r\n"
                      "Host: %s:%d\r\n"
                      "User-Agent: mercabridge/%s\r\n"
                      "Content-Type: application/json\r\n"
                      "%s"
                      "Connection: close\r\n"
                      "Content-Length: %zu\r\n"
                      "\r\n"
                      "%s",
                      g_rpc_host, g_rpc_port, MB_VER, auth, strlen(body), body);
    if (rn < 0) {
        close(fd);
        *err = strdup("RPC format error");
        return -1;
    }
    char *reqbuf = (char *)malloc((size_t)rn + 1);
    if (!reqbuf) {
        close(fd);
        *err = strdup("out of memory");
        return -1;
    }
    snprintf(reqbuf, (size_t)rn + 1,
             "POST / HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "User-Agent: mercabridge/%s\r\n"
             "Content-Type: application/json\r\n"
             "%s"
             "Connection: close\r\n"
             "Content-Length: %zu\r\n"
             "\r\n"
             "%s",
             g_rpc_host, g_rpc_port, MB_VER, auth, strlen(body), body);
    size_t off = 0;
    while (off < (size_t)rn) {
        int k = send(fd, reqbuf + off, (size_t)rn - off, MSG_NOSIGNAL);
        if (k <= 0) {
            free(reqbuf);
            close(fd);
            *err = strdup("RPC send failed");
            return -1;
        }
        off += (size_t)k;
    }
    free(reqbuf);

    // Read the full response (headers + body), tolerating 10 s recv gaps.
    size_t cap = 8192, len = 0;
    char *rb = (char *)malloc(cap);
    time_t deadline = time(NULL) + timeout_s;
    int code = 0;
    for (;;) {
        if (atomic_load_explicit(&g_stop, memory_order_relaxed)) {
            free(rb);
            close(fd);
            *err = strdup("stopping");
            return -1;
        }
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(fd, &rf);
        struct timeval stv = {10, 0};
        int r = select(fd + 1, &rf, NULL, NULL, &stv);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(rb);
            close(fd);
            *err = strdup("RPC select failed");
            return -1;
        }
        if (r == 0) {
            if (time(NULL) > deadline) {
                free(rb);
                close(fd);
                *err = strdup("RPC timeout");
                return -1;
            }
            continue;
        }
        if (len + 65536 > cap) {
            while (cap < len + 65536) {
                cap *= 2;
                if (cap > 64u * 1024 * 1024) {
                    free(rb);
                    close(fd);
                    *err = strdup("RPC response too large");
                    return -1;
                }
            }
            rb = (char *)realloc(rb, cap);
        }
        int k = recv(fd, rb + len, 65536, 0);
        if (k <= 0) break;
        len += (size_t)k;
    }
    close(fd);
    if (len < 5) {
        free(rb);
        *err = strdup("RPC empty response");
        return -1;
    }
    rb[len] = 0;
    if (sscanf(rb, "HTTP/1.1 %d", &code) != 1) {
        free(rb);
        *err = strdup("RPC bad status line");
        return -1;
    }
    *http_code = code;
    char *he = strstr(rb, "\r\n\r\n");
    if (!he) {
        free(rb);
        *err = strdup("RPC bad headers");
        return -1;
    }
    char *bodyp = he + 4;
    int chunked = 0;
    char *cl = strstr(rb, "Content-Length:");
    char *te = strstr(rb, "Transfer-Encoding:");
    if (te && strstr(te, "chunked"))
        chunked = 1;
    if (!chunked) {
        if (!cl) {
            free(rb);
            *err = strdup("RPC missing content-length");
            return -1;
        }
        size_t bl = (size_t)strtoul(cl + 15, NULL, 10);
        if ((size_t)(bodyp - rb) + bl > len) {
            free(rb);
            *err = strdup("RPC short body");
            return -1;
        }
        *out = (char *)malloc(bl + 1);
        memcpy(*out, bodyp, bl);
        (*out)[bl] = 0;
        free(rb);
        return 0;
    }
    // chunked: dechunk
    char *o = (char *)malloc(len + 1);
    size_t ol = 0;
    char *p = bodyp;
    for (;;) {
        char *eol = strstr(p, "\r\n");
        if (!eol) break;
        *eol = 0;
        size_t sz = strtoul(p, NULL, 16);
        p = eol + 2;
        if (sz == 0) break;
        if (ol + sz > len) break;
        memcpy(o + ol, p, sz);
        ol += sz;
        p += sz + 2;
    }
    o[ol] = 0;
    *out = o;
    free(rb);
    return 0;
}

// RPC call. On success *out_root holds a heap jnode with the parsed response
// (caller frees with jn_free_root, then free). On failure returns -1 with
// *errmsg (malloc).
static int rpc_call(const char *method, const char *params, jnode **out_root, char **errmsg)
{
    // submitblock carries a full block hex (>2 KB), so size the body for the
    // params instead of a fixed 1 KiB (snprintf would truncate and the node
    // would answer -32700 parse error).
    size_t blen = strlen(method) + strlen(params) + 64;
    char *body = (char *)malloc(blen);
    if (!body) { *errmsg = strdup("out of memory"); return -1; }
    snprintf(body, blen, "{\"id\":1,\"method\":\"%s\",\"params\":%s}", method, params);
    char *resp = NULL, *err = NULL;
    int http_code = 0;
    int rc = http_post(body, &resp, &err, &http_code, g_poll_timeout);
    if (rc < 0) {
        free(body);
        *errmsg = err;
        return -1;
    }
    if (http_code == 401 || http_code == 403) {
        free(resp);
        if (g_cookiefile[0]) {
            // cookie may have been rotated; retry after re-reading it
            sleep(1);
            rc = http_post(body, &resp, &err, &http_code, g_poll_timeout);
            if (rc == 0 && (http_code == 401 || http_code == 403)) {
                free(resp);
                free(body);
                *errmsg = strdup("RPC auth failed (cookie rotated twice?)");
                return -1;
            }
            if (rc < 0) { free(body); *errmsg = err; return -1; }
        } else {
            free(body);
            *errmsg = strdup("RPC auth failed (401)");
            return -1;
        }
    }
    free(body);
    if (http_code != 200) {
        char e[256];
        snprintf(e, sizeof e, "RPC http %d", http_code);
        *errmsg = strdup(e);
        free(resp);
        return -1;
    }
    jnode *root = (jnode *)calloc(1, sizeof *root);
    if (!root) {
        *errmsg = strdup("out of memory");
        free(resp);
        return -1;
    }
    if (jn_parse(resp, root)) {
        *errmsg = strdup("RPC bad JSON");
        free(root);
        free(resp);
        return -1;
    }
    jnode *e = jn_get(root, "error");
    if (e && e->t != JN_NULL) {
        char buf[512];
        jnode *em = jn_get(e, "message");
        snprintf(buf, sizeof buf, "RPC error: %s", em && em->t == JN_STR ? em->s : "?");
        *errmsg = strdup(buf);
        jn_free_root(root);
        free(root);
        free(resp);
        return -1;
    }
    *out_root = root;
    free(resp);
    return 0;
}

// ---------------------------------------------------------------- block submission

// p is the start of the block buffer; the varint is written at p[*n] and *n
// advances past it.
static void write_varint(uint8_t *p, uint64_t v, size_t *n)
{
    if (v < 0xfd) {
        p[(*n)++] = (uint8_t)v;
    } else if (v < 0x10000) {
        p[(*n)++] = 0xfd;
        p[(*n)++] = (uint8_t)v;
        p[(*n)++] = (uint8_t)(v >> 8);
    } else {
        p[(*n)++] = 0xfe;
        for (int i = 0; i < 4; i++) p[(*n)++] = (uint8_t)(v >> (8 * i));
    }
}

// Full block: header + varint ntx + coinbase (witness: one 32-byte reserved value) + txs.
static int build_block(job_t *j, const uint8_t en1[EN1_SZ], const uint8_t en2[EN2_SZ],
                       uint32_t ntime, uint32_t nonce, const uint8_t merkle[32],
                       uint8_t **out, size_t *outlen)
{
    size_t txsum = 0;
    for (int i = 0; i < j->ntx; i++) txsum += j->tx[i].len;
    // header(80) + varint(<=5) + coinbase witness form + txs.
    // coinbase = cb1 + 00 01 + en1 + en2 + cb2, with the witness spliced before
    // the locktime: total = cb1_len + cb2_len + EN1_SZ + EN2_SZ + 36.
    size_t need = 80 + 5 + (j->cb1_len + j->cb2_len + EN1_SZ + EN2_SZ + 36) + txsum;
    if (need > BLK_MAX) return -1;
    uint8_t *b = (uint8_t *)malloc(need);
    size_t n = 0;
    put_le32(b + n, j->version); n += 4;
    memcpy(b + n, j->prev, 32); n += 32;
    memcpy(b + n, merkle, 32); n += 32;
    put_le32(b + n, ntime); n += 4;
    put_le32(b + n, j->nbits); n += 4;
    put_le32(b + n, nonce); n += 4;

    write_varint(b, (uint64_t)j->ntx + 1, &n); // p is the buffer start; indexed by *n

    // Coinbase (per-transaction witness format): version, 00 01, vin, vout,
    // witness, locktime. The base is cb1 + en1 + en2 + cb2; splice the 00 01
    // marker right after the version (cb1's first 4 bytes) and the witness
    // right before the locktime (cb2's last 4 bytes).
    memcpy(b + n, j->cb1, 4); n += 4;                    // version
    b[n++] = 0x00; b[n++] = 0x01;                        // witness marker
    memcpy(b + n, j->cb1 + 4, j->cb1_len - 4); n += j->cb1_len - 4; // vin + scriptSig(BIP34)
    memcpy(b + n, en1, EN1_SZ); n += EN1_SZ;
    memcpy(b + n, en2, EN2_SZ); n += EN2_SZ;
    memcpy(b + n, j->cb2, j->cb2_len - 4); n += j->cb2_len - 4;     // sequence + vout
    b[n++] = 0x01;                                       // witness: 1 element
    b[n++] = 0x20;                                       // ...32 bytes
    memset(b + n, 0, 32); n += 32;                       // reserved value = zero
    memcpy(b + n, j->cb2 + j->cb2_len - 4, 4); n += 4;   // locktime

    for (int i = 0; i < j->ntx; i++) {
        memcpy(b + n, j->tx[i].data, j->tx[i].len);
        n += j->tx[i].len;
    }
    *out = b;
    *outlen = n;
    return 0;
}

static void submit_block(job_t *j, sess_t *s, const uint8_t en2[EN2_SZ],
                         uint32_t ntime, uint32_t nonce, const uint8_t merkle[32])
{
    uint8_t *blk = NULL;
    size_t blen = 0;
    if (build_block(j, s->en1, en2, ntime, nonce, merkle, &blk, &blen)) {
        logf_("block build failed for job %s", j->id);
        return;
    }
    char *hex = (char *)malloc(2 * blen + 1);
    if (!hex) { free(blk); logf_("submit: hex alloc failed"); return; }
    bin2hex(blk, (int)blen, hex);
    free(blk);

    char *params = (char *)malloc(2 * blen + 8);
    if (!params) { free(hex); logf_("submit: params alloc failed"); return; }
    snprintf(params, 2 * blen + 8, "[\"%s\"]", hex);
    free(hex);

    jnode *root = NULL;
    char *err = NULL;
    if (rpc_call("submitblock", params, &root, &err) < 0) {
        logf_("submitblock RPC failed: %s", err);
        free(err);
        free(params);
        return;
    }
    free(params);
    jnode *res = jn_get(root, "result");
    if (res && res->t == JN_NULL) {
        uint8_t hdr[80];
        put_le32(hdr, j->version);
        memcpy(hdr + 4, j->prev, 32);
        memcpy(hdr + 36, merkle, 32);
        put_le32(hdr + 68, ntime);
        put_le32(hdr + 72, j->nbits);
        put_le32(hdr + 76, nonce);
        uint8_t bh[32];
        sha256d(hdr, 80, bh);
        uint8_t disp[32];
        memcpy(disp, bh, 32);
        reverse32(disp);
        char bhx[65];
        bin2hex(disp, 32, bhx);
        pthread_mutex_lock(&s->wlock);
        s->found++;
        pthread_mutex_unlock(&s->wlock);
        worker_t *w = worker_get(s->worker);
        if (w) { pthread_mutex_lock(&g_wlock); w->found++; w->last = time(NULL); pthread_mutex_unlock(&g_wlock); }
        logf_("BLOCK FOUND: job %s hash %s (worker %s)", j->id, bhx, s->worker[0] ? s->worker : "-");
    } else {
        // BIP22: submitblock returns null when the block was accepted and a
        // string otherwise. "duplicate" (already in the chain) and
        // "inconclusive" are not failures; any other string is the reject
        // reason. A JSON-RPC error object is a protocol/decode failure.
        jnode *em = jn_get(root, "error");
        if (em && em->t == JN_OBJ) {
            jnode *mm = jn_get(em, "message");
            logf_("submitblock RPC error for job %s: %s",
                  j->id, mm && mm->t == JN_STR ? mm->s : "(no message)");
        } else if (res && res->t == JN_STR) {
            if (!strcmp(res->s, "duplicate"))
                logf_("submitblock: job %s already accepted (duplicate)", j->id);
            else if (!strcmp(res->s, "inconclusive"))
                logf_("submitblock inconclusive for job %s", j->id);
            else
                logf_("submitblock REJECTED for job %s: %s", j->id, res->s);
        } else {
            logf_("submitblock unexpected result for job %s", j->id);
        }
    }
    jn_free_root(root);
    free(root);
}

// ---------------------------------------------------------------- stratum server

// Accumulates the byte stream from one miner. The buffer always starts at the
// next object (a '{') or is empty, so each rstream_next call rescans from the
// start with fresh local state; no parser state is carried across calls.
typedef struct {
    uint8_t buf[256 * 1024];
    size_t len;
} rstream_t;

static int rstream_append(rstream_t *rs, const uint8_t *p, size_t n)
{
    if (rs->len + n > sizeof rs->buf) return -1;
    memcpy(rs->buf + rs->len, p, n);
    rs->len += n;
    return 0;
}

// Extract the next complete top-level JSON object (brace-balanced, string- and
// escape-aware). Returns 1 (object copied to out, NUL-terminated), 0 (none
// complete yet), or -1 (object does not fit in outcap).
static int rstream_next(rstream_t *rs, char *out, size_t outcap, size_t *outlen)
{
    int depth = 0, in_str = 0, esc = 0, started = 0;
    size_t obj_start = 0;
    for (size_t i = 0; i < rs->len; i++) {
        char c = (char)rs->buf[i];
        if (in_str) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') in_str = 0;
            continue;
        }
        if (c == '"') in_str = 1;
        else if (c == '{') {
            if (!started) { obj_start = i; started = 1; }
            depth++;
        } else if (c == '}') {
            if (!started) continue;
            depth--;
            if (depth == 0) {
                size_t o = i + 1 - obj_start;
                if (o + 1 > outcap) return -1;
                memcpy(out, rs->buf + obj_start, o);
                out[o] = 0;
                *outlen = o;
                size_t next = i + 1;
                while (next < rs->len && (char)rs->buf[next] != '{') next++;
                memmove(rs->buf, rs->buf + next, rs->len - next);
                rs->len -= next;
                return 1;
            }
        }
    }
    return 0;
}

static void reply(sess_t *s, uint64_t rid, const char *result, const char *errjson)
{
    char line[512];
    snprintf(line, sizeof line, "{\"id\":%llu,\"result\":%s,\"error\":%s}\n",
             (unsigned long long)rid, result, errjson);
    sess_send(s, line);
}

static void reply_err(sess_t *s, uint64_t rid, int code, const char *msg)
{
    char e[256], line[512];
    snprintf(e, sizeof e, "{\"code\":%d,\"message\":\"%s\"}", code, msg);
    snprintf(line, sizeof line, "{\"id\":%llu,\"result\":null,\"error\":%s}\n",
             (unsigned long long)rid, e);
    sess_send(s, line);
}

static void handle_subscribe(sess_t *s, uint64_t rid)
{
    uint8_t r[EN1_SZ];
    if (getrandom(r, EN1_SZ, 0) != (ssize_t)EN1_SZ) {
        for (int i = 0; i < EN1_SZ; i++) r[i] = (uint8_t)(rand() & 0xff);
    }
    memcpy(s->en1, r, EN1_SZ);
    bin2hex(s->en1, EN1_SZ, s->en1hex);
    s->subscribed = 1;
    char line[512];
    snprintf(line, sizeof line,
             "{\"id\":%llu,\"result\":[[\"mining.set_difficulty\",\"mca\"],[\"mining.notify\",\"mca\"],\"%s\",%d],\"error\":null}\n",
             (unsigned long long)rid, s->en1hex, EN2_SZ);
    sess_send(s, line);
    logf_("session %d: subscribed", s->id);

    // Push the current job so a (re)connecting miner starts hashing at once.
    pthread_mutex_lock(&g_joblock);
    if (g_cur.used)
        push_job_locked(&g_cur, g_share_diff, s);
    pthread_mutex_unlock(&g_joblock);
}

static void handle_authorize(sess_t *s, uint64_t rid, jnode *root)
{
    jnode *p = jn_get(root, "params");
    jnode *u = p && p->t == JN_ARR ? jn_at(p, 0) : NULL;
    if (!u || u->t != JN_STR || !u->s || !u->s[0]) {
        reply_err(s, rid, 24, "unauthorized: empty user");
        return;
    }
    snprintf(s->worker, sizeof s->worker, "%s", u->s);
    s->authorized = 1;
    reply(s, rid, "true", "null");
    logf_("session %d: authorized worker", s->id);
}

static void handle_submit(sess_t *s, uint64_t rid, jnode *root)
{
    jnode *p = jn_get(root, "params");
    jnode *a0 = p && p->t == JN_ARR ? jn_at(p, 0) : NULL; // worker
    jnode *a1 = p && p->t == JN_ARR ? jn_at(p, 1) : NULL; // job_id
    jnode *a2 = p && p->t == JN_ARR ? jn_at(p, 2) : NULL; // en2 hex
    jnode *a3 = p && p->t == JN_ARR ? jn_at(p, 3) : NULL; // ntime hex
    jnode *a4 = p && p->t == JN_ARR ? jn_at(p, 4) : NULL; // nonce hex
    if (!a0 || !a1 || !a2 || !a3 || !a4 ||
        a0->t != JN_STR || a1->t != JN_STR || a2->t != JN_STR ||
        a3->t != JN_STR || a4->t != JN_STR) {
        reply_err(s, rid, 20, "malformed submit");
        return;
    }
    if (!s->subscribed) { reply_err(s, rid, 25, "not subscribed"); return; }
    if (!s->authorized) { reply_err(s, rid, 24, "unauthorized"); return; }

    // en2 is exactly EN2_SZ bytes; ntime/nonce are big-endian uint32 sent as %08x
    // (parse as hex, not byte-reversed).
    if (strlen(a2->s) != 2 * EN2_SZ || strlen(a3->s) > 8 || strlen(a4->s) > 8) {
        reply_err(s, rid, 20, "malformed submit");
        return;
    }
    uint8_t en2[EN2_SZ];
    if (hex2bin(a2->s, en2, EN2_SZ)) { reply_err(s, rid, 20, "malformed submit"); return; }
    char *end;
    unsigned long nt_ul = strtoul(a3->s, &end, 16);
    if (*end) { reply_err(s, rid, 20, "malformed submit"); return; }
    unsigned long nc_ul = strtoul(a4->s, &end, 16);
    if (*end) { reply_err(s, rid, 20, "malformed submit"); return; }
    uint32_t ntime = (uint32_t)nt_ul;
    uint32_t nonce = (uint32_t)nc_ul;

    pthread_mutex_lock(&g_joblock);
    job_t *j = NULL;
    if (g_cur.used && !strcmp(g_cur.id, a1->s)) j = &g_cur;
    else if (g_prev.used && !strcmp(g_prev.id, a1->s)) j = &g_prev;
    if (!j) {
        pthread_mutex_unlock(&g_joblock);
        reply_err(s, rid, 21, "stale job");
        return;
    }
    time_t now = time(NULL);
    if ((uint64_t)ntime < j->mintime || (uint64_t)ntime > (uint64_t)now + 7200) {
        pthread_mutex_unlock(&g_joblock);
        reply_err(s, rid, 21, "stale ntime");
        return;
    }

    // Build the coinbase base once, then derive txid + merkle root + header hash.
    uint8_t cb[64 + 8 + 128];
    size_t n = 0;
    memcpy(cb + n, j->cb1, j->cb1_len); n += j->cb1_len;
    memcpy(cb + n, s->en1, EN1_SZ); n += EN1_SZ;
    memcpy(cb + n, en2, EN2_SZ); n += EN2_SZ;
    memcpy(cb + n, j->cb2, j->cb2_len); n += j->cb2_len;
    uint8_t txid[32];
    sha256d(cb, n, txid);
    uint8_t merkle[32];
    fold_root(txid, j->branch, j->branch_depth, merkle);
    uint8_t hdr[80];
    put_le32(hdr, j->version);
    memcpy(hdr + 4, j->prev, 32);
    memcpy(hdr + 36, merkle, 32);
    put_le32(hdr + 68, ntime);
    put_le32(hdr + 72, j->nbits);
    put_le32(hdr + 76, nonce);
    uint8_t digest[32];
    pthread_mutex_lock(&g_padlock);
    mercahash2_hash(hdr, g_pad, digest);
    pthread_mutex_unlock(&g_padlock);

    if (!u256_leq_bytes(digest, g_share_target)) {
        pthread_mutex_unlock(&g_joblock);
        s->rejected++;
        worker_t *w = worker_get(s->worker);
        if (w) { pthread_mutex_lock(&g_wlock); w->rejected++; w->last = now; pthread_mutex_unlock(&g_wlock); }
        reply_err(s, rid, 23, "low difficulty");
        return;
    }
    s->shares++;
    worker_t *w = worker_get(s->worker);
    if (w) { pthread_mutex_lock(&g_wlock); w->shares++; w->last = now; pthread_mutex_unlock(&g_wlock); }
    share_stamp();
    if (u256_leq_bytes(digest, j->net_target)) {
        // Block found: submit while still holding the job (template may rotate away).
        submit_block(j, s, en2, ntime, nonce, merkle);
    }
    pthread_mutex_unlock(&g_joblock);
    reply(s, rid, "true", "null");
}

// share timestamps for the hashrate estimate
static pthread_mutex_t g_rtlock = PTHREAD_MUTEX_INITIALIZER;
static double g_rt[4096];
static int g_rth, g_rtn;

static void share_stamp(void)
{
    pthread_mutex_lock(&g_rtlock);
    if (g_rtn == (int)sizeof(g_rt) / sizeof(g_rt[0])) {
        // drop the oldest
        g_rth = (g_rth + 1) % (int)sizeof(g_rt) / sizeof(g_rt[0]);
        g_rtn--;
    }
    int i = (g_rth + g_rtn) % (int)sizeof(g_rt) / sizeof(g_rt[0]);
    g_rt[i] = (double)time(NULL);
    g_rtn++;
    pthread_mutex_unlock(&g_rtlock);
}

static int count_shares_recent(double secs)
{
    double cutoff = (double)time(NULL) - secs;
    int c = 0;
    pthread_mutex_lock(&g_rtlock);
    for (int i = 0; i < g_rtn; i++)
        if (g_rt[i] >= cutoff) c++;
    pthread_mutex_unlock(&g_rtlock);
    return c;
}

static void *conn_thread(void *arg)
{
    sess_t *s = (sess_t *)arg;
    rstream_t rs;
    memset(&rs, 0, sizeof rs);
    logf_("session %d: miner connected", s->id);
    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s->fd, &rf);
        struct timeval tv = {1, 0};
        int r = select(s->fd + 1, &rf, NULL, NULL, &tv);
        if (r < 0) break;
        if (r == 0) continue;
        uint8_t tmp[8192];
        int k = recv(s->fd, tmp, sizeof tmp, 0);
        if (k <= 0) break;
        if (rstream_append(&rs, tmp, (size_t)k) < 0) {
            logf_("session %d: input buffer overflow, closing", s->id);
            break;
        }
        // Process every complete object now in the buffer (a segment may carry
        // several).
        int dead = 0;
        for (;;) {
            char obj[65536];
            size_t objlen = 0;
            int rc = rstream_next(&rs, obj, sizeof obj, &objlen);
            if (rc == -1) { logf_("session %d: message too large, closing", s->id); dead = 1; break; }
            if (rc == 0) break; // no more complete objects
            jnode root;
            if (jn_parse(obj, &root) == 0) {
                jnode *id = jn_get(&root, "id");
                uint64_t rid = 0;
                int have_rid = id && id->t == JN_NUM && id->s &&
                               strtoull(id->s, NULL, 10) > 0;
                if (have_rid) rid = (uint64_t)strtoull(id->s, NULL, 10);
                jnode *m = jn_get(&root, "method");
                if (m && m->t == JN_STR) {
                    if (!strcmp(m->s, "mining.subscribe")) handle_subscribe(s, rid);
                    else if (!strcmp(m->s, "mining.authorize")) handle_authorize(s, rid, &root);
                    else if (!strcmp(m->s, "mining.submit")) handle_submit(s, rid, &root);
                    else {
                        // unknown method with a numeric id: answer null to unblock
                        if (have_rid) reply(s, rid, "null", "null");
                    }
                }
                jn_free_root(&root);
            }
        }
        if (dead) break;
    }
    sess_close(s);
    pthread_mutex_lock(&g_slock);
    s->used = 0;
    pthread_mutex_unlock(&g_slock);
    logf_("session %d: miner disconnected (shares=%llu found=%llu rejected=%llu)",
          s->id, (unsigned long long)s->shares, (unsigned long long)s->found,
          (unsigned long long)s->rejected);
    return NULL;
}

// ---------------------------------------------------------------- poller

static void status_line(void)
{
    int workers = 0;
    uint64_t ws = 0, wf = 0, wr = 0;
    pthread_mutex_lock(&g_wlock);
    for (int i = 0; i < MAXWORKERS; i++) {
        if (g_workers[i].name[0]) {
            workers++;
            ws += g_workers[i].shares;
            wf += g_workers[i].found;
            wr += g_workers[i].rejected;
        }
    }
    pthread_mutex_unlock(&g_wlock);
    int recent = count_shares_recent(60.0);
    double khs = 0;
    if (g_share_diff > 0)
        khs = (double)recent / 60.0 * 4294967296.0 * g_share_diff / 1000.0;
    uint64_t height = 0;
    char jid[17] = "-";
    pthread_mutex_lock(&g_joblock);
    if (g_cur.used) {
        height = g_cur.height;
        memcpy(jid, g_cur.id, 16);
        jid[16] = 0;
    }
    pthread_mutex_unlock(&g_joblock);
    logf_("status: workers=%d shares_60s=%d est=%.1f kH/s shares_total=%llu found=%llu rejected=%llu height=%llu job=%s",
          workers, recent, khs, (unsigned long long)ws, (unsigned long long)wf,
          (unsigned long long)wr, (unsigned long long)height, jid);
}

// Publish j as the new current job (prev = old current). Caller holds g_joblock.
// j's tx data moves into g_cur (shallow copy); the caller frees only the j struct.
// The old current's tx data moves into g_prev and stays valid (a late submit for
// the previous job may still build a block from it). The job two steps back is
// released.
static void publish_job(job_t *j)
{
    job_free_tx(&g_prev);          // release the job two steps back
    if (g_cur.used)
        g_prev = g_cur;            // old current becomes prev (tx pointers move with it)
    else
        g_prev.used = 0;
    g_cur = *j;                    // new current (tx pointers come from j)
    g_cur.used = 1;
    push_job_locked(&g_cur, g_share_diff, NULL);
    logf_("job %s published (height %llu, %d txs)",
          g_cur.id, (unsigned long long)g_cur.height, g_cur.ntx);
}

static void *poller_thread(void *arg)
{
    (void)arg;
    char *lp = NULL;
    uint8_t last_prev[32];
    int have_last = 0;
    time_t last_status = 0;
    int backoff = 0;

    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        char params[256];
        // The node takes template_request as a positional object, so params must be a
        // JSON array wrapping it (a bare object is read as named params and rejected).
        if (lp)
            snprintf(params, sizeof params, "[{\"rules\":[\"segwit\"],\"longpollid\":\"%s\"}]", lp);
        else
            snprintf(params, sizeof params, "[{\"rules\":[\"segwit\"]}]");

        jnode *root = NULL;
        char *err = NULL;
        if (rpc_call("getblocktemplate", params, &root, &err) < 0) {
            logf_("getblocktemplate failed: %s", err);
            free(err);
            int d = backoff < 3 ? backoff * 5 : 30;
            for (int i = 0; i < d && !atomic_load_explicit(&g_stop, memory_order_relaxed); i++) sleep(1);
            if (backoff < 3) backoff++;
            continue;
        }
        backoff = 0;

        jnode *tpl = jn_get(root, "result");
        if (!tpl || tpl->t != JN_OBJ) {
            logf_("getblocktemplate: no template in result");
            jn_free_root(root);
            free(root);
            sleep(2);
            continue;
        }

        // Peek at prevhash / longpollid before the full parse.
        uint8_t prev[32] = {0};
        char newlp[128] = {0};
        int have_prev = 0;
        jnode *ph = jn_get(tpl, "previousblockhash");
        if (ph && ph->t == JN_STR && ph->s && hex2bin(ph->s, prev, 32) == 0) {
            reverse32(prev);
            have_prev = 1;
        }
        jnode *lpi = jn_get(tpl, "longpollid");
        if (lpi && lpi->t == JN_STR && lpi->s) {
            size_t n = strlen(lpi->s);
            if (n >= sizeof newlp) n = sizeof newlp - 1;
            memcpy(newlp, lpi->s, n);
            newlp[n] = 0;
        }

        int rotate = 0, clean_reason = 0;
        pthread_mutex_lock(&g_joblock);
        if (have_prev) {
            if (!g_cur.used) {
                rotate = 1;
                clean_reason = 1;
            } else if (!have_last || memcmp(prev, last_prev, 32) != 0) {
                rotate = 1;
                clean_reason = 1; // new tip: push immediately
            } else if (lp && strcmp(newlp, lp) != 0 && time(NULL) - g_cur.t_made >= REPUSH_MS / 1000) {
                rotate = 1; // same tip, new template: at most once per 15 s
                clean_reason = 2;
            }
        }
        time_t cur_made = g_cur.used ? g_cur.t_made : 0;
        pthread_mutex_unlock(&g_joblock);

        if (rotate && have_prev) {
            job_t *j = (job_t *)calloc(1, sizeof *j);
            if (!j) { sleep(1); continue; }
            if (tpl_to_job(tpl, j) == 0) {
                j->seq = 1;
                uint8_t h[80];
                memcpy(h, j->prev, 32);
                put_le64(h + 32, 1);
                uint8_t digest[32];
                sha256d(h, 40, digest);
                bin2hex(digest, 8, j->id); // 16 hex chars + NUL
                j->t_made = time(NULL);
                char jid[17];
                memcpy(jid, j->id, 16);
                jid[16] = 0;
                int published = 0;
                pthread_mutex_lock(&g_joblock);
                // Re-check the rotation condition under the lock (a submit may have raced).
                if (!g_cur.used || memcmp(j->prev, g_cur.prev, 32) != 0) {
                    publish_job(j);
                    published = 1;
                } else if (clean_reason == 2 && time(NULL) - g_cur.t_made >= REPUSH_MS / 1000) {
                    publish_job(j);
                    published = 1;
                }
                pthread_mutex_unlock(&g_joblock);
                if (published) {
                    free(j); // struct only; g_cur now owns the tx data
                    if (clean_reason == 2)
                        logf_("job %s re-pushed (same tip, new template)", jid);
                } else {
                    job_free_tx(j);
                    free(j);
                }
            } else {
                job_free_tx(j);
                free(j);
                sleep(5);
            }
        }

        // Advance the longpollid even when we skipped publishing.
        if (newlp[0]) {
            free(lp);
            lp = strdup(newlp);
        } else if (lp) {
            free(lp);
            lp = NULL;
        }
        if (have_prev) {
            memcpy(last_prev, prev, 32);
            have_last = 1;
        }

        if (time(NULL) - last_status >= 60) {
            status_line();
            last_status = time(NULL);
        }
        jn_free_root(root);
        free(root);
        // Pace the poll: no change -> 2 s, just re-pushed -> 1 s, rotated -> 1 s.
        int nap = rotate || clean_reason == 2 ? 1 : 2;
        for (int i = 0; i < nap && !atomic_load_explicit(&g_stop, memory_order_relaxed); i++) sleep(1);
        if (clean_reason == 2) continue; // consumed; next longpoll
        (void)cur_made;
    }
    return NULL;
}

// ---------------------------------------------------------------- startup checks

static int check_address(const char *addr)
{
    char params[320]; // addr (<=255) + ["..."] + NUL
    snprintf(params, sizeof params, "[\"%s\"]", addr);
    jnode *root = NULL;
    char *err = NULL;
    if (rpc_call("validateaddress", params, &root, &err) < 0) {
        logf_("validateaddress failed: %s", err);
        free(err);
        return -1;
    }
    jnode *res = jn_get(root, "result");
    jnode *iv = res ? jn_get(res, "isvalid") : NULL;
    jnode *sp = res ? jn_get(res, "scriptPubKey") : NULL;
    int ok = 0;
    if (iv && iv->t == JN_BOOL && iv->b && sp && sp->t == JN_STR && sp->s) {
        uint8_t nspk[128];
        int nl = (int)strlen(sp->s) / 2;
        if (nl <= (int)sizeof nspk && hex2bin(sp->s, nspk, nl) == 0 && nl == g_spklen &&
            memcmp(nspk, g_spk, nl) == 0) {
            ok = 1;
        }
    }
    if (!ok) {
        char sh[9] = {0};
        bin2hex(g_spk, 4, sh);
        logf_("address check FAILED: node scriptPubKey does not match bridge decode (starts %s...)", sh);
    } else {
        logf_("address check ok (scriptPubKey %d bytes, matches node)", g_spklen);
    }
    jn_free_root(root);
    free(root);
    return ok ? 0 : -1;
}

static int fetch_network_rate(double *rate)
{
    jnode *root = NULL;
    char *err = NULL;
    if (rpc_call("getnetworkhashps", "[]", &root, &err) < 0) {
        logf_("getnetworkhashps failed: %s", err);
        free(err);
        return -1;
    }
    jnode *res = jn_get(root, "result");
    *rate = res && res->t == JN_NUM && res->s ? strtod(res->s, NULL) : 0.0;
    jn_free_root(root);
    free(root);
    return 0;
}

// ---------------------------------------------------------------- main

static void usage(FILE *f)
{
    fprintf(f,
            "mercabridge %s - JSON-RPC -> stratum bridge for mercaminer (solo mining)\n"
            "  RPC endpoint and credentials come from the environment only, never the\n"
            "  command line: $MCA_RPC_URL (http://host:port), $MCA_RPC_USER + $MCA_RPC_PASS,\n"
            "  or a node .cookie file (below).\n"
            "  --rpc-cookie FILE    .cookie file; re-read on 401 (or $MCA_RPC_COOKIE)\n"
            "  --address ADDR       payout address (Bech32 witness v2), validated at startup\n"
            "  --listen ADDR:PORT   stratum listen address (default 0.0.0.0:3333)\n"
            "  --share-diff D       share difficulty (default: ~1 share / 20 s at network rate)\n"
            "  --poll-timeout S     long-poll client timeout seconds (default 70)\n"
            "  --log FILE           also log to FILE\n"
            "  --version            print version and exit\n",
            MB_VER);
}

static void on_signal(int sig)
{
    (void)sig;
    atomic_store_explicit(&g_stop, 1, memory_order_relaxed);
}

int main(int argc, char **argv)
{
    char rpc_url[256] = {0};
    char listen_addr[128] = "0.0.0.0:3333";
    char addr[256] = {0};
    char logfile[512] = {0};
    int share_diff_set = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        // Note: the RPC URL / user / password are deliberately NOT command-line
        // flags (brief: they come from a file or the environment, never argv).
        // Only the .cookie file path is a flag, per the reviewer's addendum.
        if (!strcmp(a, "--rpc-cookie")) snprintf(g_cookiefile, sizeof g_cookiefile, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--address")) snprintf(addr, sizeof addr, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--listen")) snprintf(listen_addr, sizeof listen_addr, "%s", i + 1 < argc ? argv[++i] : "");
        else if (!strcmp(a, "--share-diff")) {
            if (i + 1 < argc) {
                g_share_diff = strtod(argv[++i], NULL);
                share_diff_set = 1;
            }
        } else if (!strcmp(a, "--poll-timeout")) {
            if (i + 1 < argc) g_poll_timeout = atoi(argv[++i]);
        } else if (!strcmp(a, "--log")) {
            if (i + 1 < argc) snprintf(logfile, sizeof logfile, "%s", argv[++i]);
        } else if (!strcmp(a, "--version")) {
            printf("mercabridge %s\n", MB_VER);
            return 0;
        } else if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            usage(stdout);
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", a);
            usage(stderr);
            return 1;
        }
    }
    if (!rpc_url[0] && getenv("MCA_RPC_URL")) snprintf(rpc_url, sizeof rpc_url, "%s", getenv("MCA_RPC_URL"));
    if (!g_rpc_user[0] && getenv("MCA_RPC_USER")) snprintf(g_rpc_user, sizeof g_rpc_user, "%s", getenv("MCA_RPC_USER"));
    if (!g_rpc_pass[0] && getenv("MCA_RPC_PASS")) snprintf(g_rpc_pass, sizeof g_rpc_pass, "%s", getenv("MCA_RPC_PASS"));
    if (!g_cookiefile[0] && getenv("MCA_RPC_COOKIE")) snprintf(g_cookiefile, sizeof g_cookiefile, "%s", getenv("MCA_RPC_COOKIE"));

    if (logfile[0]) {
        g_logf = fopen(logfile, "a");
        if (!g_logf) {
            fprintf(stderr, "cannot open log file %s\n", logfile);
            return 1;
        }
    }

    // parse RPC url
    const char *u = rpc_url;
    if (!strncmp(u, "http://", 7)) u += 7;
    if (strchr(u, '@')) u = strchr(u, '@') + 1; // ignore embedded credentials
    char hostport[256];
    snprintf(hostport, sizeof hostport, "%s", u);
    char *cp = strchr(hostport, ':');
    size_t hlen = cp ? (size_t)(cp - hostport) : strlen(hostport);
    if (hlen >= sizeof g_rpc_host) {
        logf_("RPC host too long");
        return 1;
    }
    memcpy(g_rpc_host, hostport, hlen);
    g_rpc_host[hlen] = 0;
    g_rpc_port = cp ? atoi(cp + 1) : 8332;
    if (g_rpc_port <= 0 || g_rpc_port > 65535) {
        logf_("bad RPC port");
        return 1;
    }

    if (!rpc_url[0] || !addr[0]) {
        usage(stderr);
        return 1;
    }
    if (!g_cookiefile[0] && !(g_rpc_user[0] && g_rpc_pass[0])) {
        logf_("need --rpc-cookie FILE or $MCA_RPC_COOKIE, and $MCA_RPC_USER + $MCA_RPC_PASS");
        return 1;
    }

    // decode the payout address and build the scriptPubKey
    char hrp[32];
    int witver = 0, progl = 0;
    uint8_t prog[40];
    if (bech32_decode(addr, hrp, sizeof hrp, &witver, prog, &progl)) {
        logf_("cannot decode --address (bech32/bech32m)");
        return 1;
    }
    if (witness_spk(witver, prog, progl, g_spk, &g_spklen)) {
        logf_("unsupported witness program (version %d, %d bytes)", witver, progl);
        return 1;
    }
    // Never log the full address (brief: address is a run-time argument only).
    // Show the first 4 chars (the hrp), then mask the rest.
    char amask[8];
    snprintf(amask, sizeof amask, "%.4s", addr);
    logf_("mercabridge %s: payout address %s*** (witness v%d, script %d bytes)",
          MB_VER, amask, witver, g_spklen);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if (check_address(addr)) return 2;

    if (!share_diff_set) {
        double rate = 0;
        if (fetch_network_rate(&rate) == 0 && rate > 0.0) {
            // hashes/share = 2^32 * diff, so ~1 share / 20 s at rate H means
            // diff = 20 * H / 2^32.
            g_share_diff = rate * 20.0 / 4294967296.0;
            logf_("network rate %.0f H/s -> share diff %.3e (~1 share / 20 s)", rate, g_share_diff);
        } else {
            logf_("network rate unavailable or zero; using default share diff %.3e", g_share_diff);
        }
    }
    if (g_share_diff < 1e-9) g_share_diff = 1e-9;
    u256 st;
    u256_share_target(g_share_diff, &st);
    u256_to_le_bytes(&st, g_share_target);
    logf_("share difficulty %.3e", g_share_diff);

    // stratum listen socket
    struct sockaddr_in la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET;
    const char *lcp = strrchr(listen_addr, ':');
    char lhost[64] = "0.0.0.0";
    int lport = 3333;
    if (lcp) {
        size_t hl = (size_t)(lcp - listen_addr);
        if (hl == 0 || hl >= sizeof lhost) hl = sizeof lhost - 1;
        memcpy(lhost, listen_addr, hl);
        lhost[hl] = 0;
        lport = atoi(lcp + 1);
    }
    if (!strcmp(lhost, "0.0.0.0") || !strcmp(lhost, "*") || !lhost[0])
        la.sin_addr.s_addr = htonl(INADDR_ANY);
    else if (inet_pton(AF_INET, lhost, &la.sin_addr) != 1) {
        logf_("bad listen host %s", lhost);
        return 1;
    }
    la.sin_port = htons((uint16_t)lport);
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        logf_("listen socket failed: %s", strerror(errno));
        return 1;
    }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(lfd, (struct sockaddr *)&la, sizeof la) < 0 || listen(lfd, 16) < 0) {
        logf_("bind %s:%d failed: %s", lhost, lport, strerror(errno));
        return 1;
    }
    logf_("stratum listening on %s:%d", lhost, lport);

    pthread_t pt;
    pthread_create(&pt, NULL, poller_thread, NULL);
    pthread_detach(pt);

    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(lfd, &rf);
        struct timeval tv = {1, 0};
        int r = select(lfd + 1, &rf, NULL, NULL, &tv);
        if (r < 0) break;
        if (r == 0) continue;
        struct sockaddr_in ca;
        socklen_t clen = sizeof ca;
        int cfd = accept(lfd, (struct sockaddr *)&ca, &clen);
        if (cfd < 0) continue;
        int one2 = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one2, sizeof one2);
        struct timeval stv = {5, 0};
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof stv);

        pthread_mutex_lock(&g_slock);
        int slot = -1;
        for (int i = 0; i < MAXSESS; i++)
            if (!g_sess[i].used) { slot = i; break; }
        if (slot < 0) {
            pthread_mutex_unlock(&g_slock);
            close(cfd);
            logf_("session limit reached, dropping connection");
            continue;
        }
        memset(&g_sess[slot], 0, sizeof g_sess[slot]);
        g_sess[slot].used = 1;
        g_sess[slot].id = slot + 1;
        g_sess[slot].fd = cfd;
        pthread_mutex_init(&g_sess[slot].wlock, NULL);
        pthread_mutex_unlock(&g_slock);

        pthread_t th;
        if (pthread_create(&th, NULL, conn_thread, &g_sess[slot]) == 0)
            pthread_detach(th);
        else
            close(cfd);
    }

    close(lfd);
    logf_("shutting down");
    return 0;
}
